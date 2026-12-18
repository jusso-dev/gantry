use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Write};

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::header::{
    CONTENT_DISPOSITION, CONTENT_SECURITY_POLICY, CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use gantry_models::{
    AnalysisError, AnalysisResult, ApiEnvelope, FileInfo, OntologyRecord, ResultSection, User,
};
use gantry_services::cdr::{disarm_bytes, CdrReport};
use gantry_store::BlobStore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zip::unstable::write::FileOptionsExt;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

use crate::auth::AuthUser;
use crate::error::{ApiError, ApiResult};
use crate::response::{ok, ApiJson};
use crate::state::AppState;

/// `GET /api/v4/file/info/{sha256}`
pub async fn get_file_info(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(sha256): Path<String>,
) -> ApiResult<ApiJson<FileInfo>> {
    let file = state
        .db()
        .get_file(&sha256)?
        .ok_or_else(|| ApiError::NotFound(format!("File '{sha256}' not found")))?;
    state.ensure_accessible(&user, &file.classification)?;
    ok(file)
}

/// `GET /api/v4/file/result/{sha256}`
pub async fn get_file_result(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(sha256): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let file_info = state
        .db()
        .get_file(&sha256)?
        .ok_or_else(|| ApiError::NotFound(format!("File '{sha256}' not found")))?;
    state.ensure_accessible(&user, &file_info.classification)?;

    let results: Vec<AnalysisResult> = state
        .db()
        .get_results_for_sha256(&sha256)?
        .into_iter()
        .filter(|r| state.ensure_accessible(&user, &r.classification).is_ok())
        .collect();

    let errors: Vec<AnalysisError> = state
        .db()
        .get_errors_for_sha256(&sha256)?
        .into_iter()
        .filter(|e| state.ensure_accessible(&user, &e.classification).is_ok())
        .collect();

    let mut heuristics: Vec<Value> = Vec::new();
    let mut tags: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for res in &results {
        for sec in &res.sections {
            collect_file_intel(sec, &res.service_name, &mut heuristics, &mut tags);
        }
    }
    let tags_map: BTreeMap<String, Vec<String>> = tags
        .into_iter()
        .map(|(k, v)| (k, v.into_iter().collect()))
        .collect();

    let childrens =
        state
            .db()
            .get_file_children_accessible(&sha256, &user.classification, state.markings())?;
    let parents =
        state
            .db()
            .get_file_parents_accessible(&sha256, &user.classification, state.markings())?;

    ok(json!({
        "file_info": file_info,
        "results": results,
        "errors": errors,
        "heuristics": heuristics,
        "tags": tags_map,
        "childrens": childrens,
        "parents": parents,
    }))
}

fn collect_file_intel(
    sec: &ResultSection,
    service_name: &str,
    heuristics: &mut Vec<Value>,
    tags: &mut BTreeMap<String, BTreeSet<String>>,
) {
    if let Some(ref h) = sec.heuristic {
        heuristics.push(json!({
            "heur_id": h.heur_id,
            "name": h.name,
            "score": h.score,
            "service_name": service_name,
            "attack_ids": h.attack_ids,
        }));
    }
    for (k, vals) in &sec.tags {
        let entry = tags.entry(k.clone()).or_default();
        for v in vals {
            entry.insert(v.clone());
        }
    }
    for sub in &sec.subsections {
        collect_file_intel(sub, service_name, heuristics, tags);
    }
}

#[derive(Debug, Deserialize, Default)]
pub struct HexQuery {
    #[serde(default)]
    pub offset: u64,
    #[serde(default)]
    pub length: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct HexLine {
    pub offset: u64,
    pub hex: String,
    pub ascii: String,
}

fn validate_sha256_path(raw: &str) -> ApiResult<String> {
    let sha_lower = raw.trim().to_ascii_lowercase();
    if sha_lower.len() != 64 || !sha_lower.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ApiError::BadRequest(format!(
            "Invalid SHA-256 digest: '{raw}'"
        )));
    }
    Ok(sha_lower)
}

/// Safe raster image MIME types allowed for inline preview (never `image/svg+xml`).
fn is_safe_inline_raster_mime(mime: &str) -> bool {
    matches!(
        mime.trim().to_ascii_lowercase().as_str(),
        "image/png" | "image/jpeg" | "image/gif" | "image/webp" | "image/bmp"
    )
}

fn attach_download_security_headers(headers: &mut axum::http::HeaderMap) {
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; sandbox"),
    );
}

/// `GET /api/v4/file/hex/{sha256}`
pub async fn get_file_hex(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(sha256): Path<String>,
    Query(query): Query<HexQuery>,
) -> ApiResult<ApiJson<Value>> {
    let sha_lower = validate_sha256_path(&sha256)?;
    let file_info = state
        .db()
        .get_file(&sha_lower)?
        .ok_or_else(|| ApiError::NotFound(format!("File '{sha_lower}' not found")))?;
    state.ensure_accessible(&user, &file_info.classification)?;

    let length = query.length.unwrap_or(4096).min(65_536);
    let Some((bytes, total_size)) = state
        .filestore()
        .get_range(&sha_lower, query.offset, length)
        .await?
    else {
        return Err(ApiError::NotFound(format!(
            "File blob '{sha_lower}' not found"
        )));
    };

    let mut hex_lines = Vec::new();
    for (idx, chunk) in bytes.chunks(16).enumerate() {
        let row_offset = query.offset + (idx as u64) * 16;
        let hex_str = chunk
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" ");
        let ascii_str: String = chunk
            .iter()
            .map(|&b| {
                if (0x20..=0x7E).contains(&b) {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        hex_lines.push(HexLine {
            offset: row_offset,
            hex: hex_str,
            ascii: ascii_str,
        });
    }

    ok(json!({
        "sha256": sha_lower,
        "offset": query.offset,
        "length": bytes.len(),
        "total_size": total_size,
        "hex_lines": hex_lines,
    }))
}

#[derive(Debug, Deserialize, Default)]
pub struct StringsQuery {
    #[serde(default)]
    pub min_len: Option<usize>,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct ExtractedStringItem {
    pub offset: usize,
    pub encoding: &'static str,
    pub value: String,
}

/// `GET /api/v4/file/strings/{sha256}`
pub async fn get_file_strings(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(sha256): Path<String>,
    Query(query): Query<StringsQuery>,
) -> ApiResult<ApiJson<Value>> {
    let sha_lower = validate_sha256_path(&sha256)?;
    let file_info = state
        .db()
        .get_file(&sha_lower)?
        .ok_or_else(|| ApiError::NotFound(format!("File '{sha_lower}' not found")))?;
    state.ensure_accessible(&user, &file_info.classification)?;

    let Some(bytes) = state.filestore().get(&sha_lower).await? else {
        return Err(ApiError::NotFound(format!(
            "File blob '{sha_lower}' not found"
        )));
    };

    let min_len = query.min_len.unwrap_or(4).clamp(2, 128);
    let limit = query.limit.unwrap_or(500).clamp(1, 5000);
    let strings = extract_printable_strings(&bytes, min_len, limit);

    ok(json!({
        "sha256": sha_lower,
        "strings": strings,
    }))
}

fn extract_printable_strings(
    data: &[u8],
    min_len: usize,
    limit: usize,
) -> Vec<ExtractedStringItem> {
    let mut out = Vec::new();

    // 1. ASCII printable strings
    let mut start: Option<usize> = None;
    for (i, &b) in data.iter().enumerate() {
        let printable = (0x20..=0x7E).contains(&b) || b == b'\t';
        if printable {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take() {
            if i - s >= min_len {
                if let Ok(val) = std::str::from_utf8(&data[s..i]) {
                    let trimmed = val.trim();
                    if trimmed.len() >= min_len {
                        out.push(ExtractedStringItem {
                            offset: s,
                            encoding: "ascii",
                            value: trimmed.to_string(),
                        });
                        if out.len() >= limit {
                            return out;
                        }
                    }
                }
            }
        }
    }
    if let Some(s) = start {
        if data.len() - s >= min_len && out.len() < limit {
            if let Ok(val) = std::str::from_utf8(&data[s..]) {
                let trimmed = val.trim();
                if trimmed.len() >= min_len {
                    out.push(ExtractedStringItem {
                        offset: s,
                        encoding: "ascii",
                        value: trimmed.to_string(),
                    });
                }
            }
        }
    }

    // 2. UTF-16LE printable strings (if room remains)
    if out.len() < limit && data.len() >= min_len * 2 {
        let mut i = 0usize;
        while i + 1 < data.len() && out.len() < limit {
            let b0 = data[i];
            let b1 = data[i + 1];
            if (0x20..=0x7E).contains(&b0) && b1 == 0 {
                let start_off = i;
                let mut buf = Vec::new();
                while i + 1 < data.len() && (0x20..=0x7E).contains(&data[i]) && data[i + 1] == 0 {
                    buf.push(data[i]);
                    i += 2;
                }
                if buf.len() >= min_len {
                    if let Ok(val) = String::from_utf8(buf) {
                        out.push(ExtractedStringItem {
                            offset: start_off,
                            encoding: "utf-16le",
                            value: val,
                        });
                    }
                }
            } else {
                i += 1;
            }
        }
    }

    out.sort_by_key(|s| s.offset);
    out.truncate(limit);
    out
}

#[derive(Debug, Deserialize, Default)]
pub struct DownloadQuery {
    #[serde(default)]
    pub encoding: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
}

/// `GET /api/v4/file/download/{sha256}`
pub async fn download_file(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(sha256): Path<String>,
    Query(query): Query<DownloadQuery>,
) -> ApiResult<Response> {
    let sha_lower = validate_sha256_path(&sha256)?;
    let file_info = state
        .db()
        .get_file(&sha_lower)?
        .ok_or_else(|| ApiError::NotFound(format!("File '{sha_lower}' not found")))?;
    state.ensure_accessible(&user, &file_info.classification)?;

    let Some(bytes) = state.filestore().get(&sha_lower).await? else {
        return Err(ApiError::NotFound(format!(
            "File blob '{sha_lower}' not found"
        )));
    };

    let encoding = query
        .encoding
        .as_deref()
        .unwrap_or("raw")
        .trim()
        .to_ascii_lowercase();

    if file_info
        .classification
        .to_ascii_uppercase()
        .starts_with("TLP:RED")
    {
        let _ = state.db().append_audit_log(
            &user.username,
            "file.download.restricted",
            &sha_lower,
            "success",
            json!({
                "classification": file_info.classification,
                "encoding": encoding,
                "size": bytes.len(),
            }),
        );
    }

    let safe_name = sanitize_download_name(query.name.as_deref().unwrap_or(&sha_lower));

    if encoding == "cart" {
        let cart_filename = if safe_name.ends_with(".cart") {
            safe_name
        } else {
            format!("{safe_name}.cart")
        };
        let cart_bytes = pack_cart_v1(&bytes)
            .map_err(|e| ApiError::Internal(format!("Failed packing CaRT container: {e}")))?;
        let mut resp = Response::new(Body::from(cart_bytes));
        *resp.status_mut() = StatusCode::OK;
        resp.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        if let Ok(cd) = HeaderValue::from_str(&format!("attachment; filename=\"{cart_filename}\""))
        {
            resp.headers_mut().insert(CONTENT_DISPOSITION, cd);
        }
        attach_download_security_headers(resp.headers_mut());
        return Ok(resp);
    }

    if encoding == "zip" {
        let inner_name = safe_name
            .strip_suffix(".zip")
            .filter(|s| !s.is_empty())
            .unwrap_or(&safe_name)
            .to_string();
        let zip_filename = if safe_name.ends_with(".zip") {
            safe_name
        } else {
            format!("{safe_name}.zip")
        };

        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default()
                .with_deprecated_encryption(b"infected")
                .map_err(|e| {
                    ApiError::Internal(format!("Failed configuring ZIP encryption: {e}"))
                })?;
            zw.start_file(inner_name, opts)
                .map_err(|e| ApiError::Internal(format!("Failed creating ZIP entry: {e}")))?;
            zw.write_all(&bytes)
                .map_err(|e| ApiError::Internal(format!("Failed writing ZIP bytes: {e}")))?;
            zw.finish()
                .map_err(|e| ApiError::Internal(format!("Failed finalizing ZIP archive: {e}")))?;
        }

        let zip_bytes = cursor.into_inner();
        let mut resp = Response::new(Body::from(zip_bytes));
        *resp.status_mut() = StatusCode::OK;
        resp.headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/zip"));
        if let Ok(cd) = HeaderValue::from_str(&format!("attachment; filename=\"{zip_filename}\"")) {
            resp.headers_mut().insert(CONTENT_DISPOSITION, cd);
        }
        attach_download_security_headers(resp.headers_mut());
        return Ok(resp);
    }

    let safe_inline_mime = file_info
        .mime
        .as_deref()
        .filter(|m| is_safe_inline_raster_mime(m));
    let content_type = safe_inline_mime.unwrap_or("application/octet-stream");

    let mut resp = Response::new(Body::from(bytes));
    *resp.status_mut() = StatusCode::OK;
    if let Ok(ct) = HeaderValue::from_str(content_type) {
        resp.headers_mut().insert(CONTENT_TYPE, ct);
    }
    if safe_inline_mime.is_none() {
        if let Ok(cd) = HeaderValue::from_str(&format!("attachment; filename=\"{safe_name}\"")) {
            resp.headers_mut().insert(CONTENT_DISPOSITION, cd);
        }
    }
    attach_download_security_headers(resp.headers_mut());
    Ok(resp)
}

/// Pack raw bytes into a standard Assemblyline / CSE CaRT v1 neutered malware container.
///
/// Format:
/// - 38-byte mandatory header: `b"CART"`, `version=1 (u16 LE)`, `reserved=0 (u64 LE)`,
///   16-byte default RC4 key (digits of pi), `opt_header_len=0 (u64 LE)`
/// - Body: RC4-encrypted zlib-compressed payload
/// - 28-byte mandatory footer: `b"TRAC"`, `reserved=0 (u64 LE)`,
///   `opt_footer_pos (u64 LE)`, `opt_footer_len=0 (u64 LE)`
pub(crate) fn pack_cart_v1(raw: &[u8]) -> std::io::Result<Vec<u8>> {
    const CART_DEFAULT_RC4_KEY: [u8; 16] = [
        0x03, 0x01, 0x04, 0x01, 0x05, 0x09, 0x02, 0x06, 0x03, 0x01, 0x04, 0x01, 0x05, 0x09, 0x02,
        0x06,
    ];

    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(raw)?;
    let mut encrypted_body = encoder.finish()?;
    rc4_apply(&CART_DEFAULT_RC4_KEY, &mut encrypted_body);

    let footer_pos = 38u64 + encrypted_body.len() as u64;
    let mut out = Vec::with_capacity(38 + encrypted_body.len() + 28);
    // 38-byte header
    out.extend_from_slice(b"CART");
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes());
    out.extend_from_slice(&CART_DEFAULT_RC4_KEY);
    out.extend_from_slice(&0u64.to_le_bytes());
    // Encrypted zlib payload
    out.extend_from_slice(&encrypted_body);
    // 28-byte trailer
    out.extend_from_slice(b"TRAC");
    out.extend_from_slice(&0u64.to_le_bytes());
    out.extend_from_slice(&footer_pos.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes());
    Ok(out)
}

fn rc4_apply(key: &[u8], data: &mut [u8]) {
    let mut s = [0u8; 256];
    for (i, slot) in s.iter_mut().enumerate() {
        *slot = i as u8;
    }
    let mut j = 0u8;
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, j as usize);
    }
    let mut i = 0u8;
    let mut j = 0u8;
    for b in data.iter_mut() {
        i = i.wrapping_add(1);
        j = j.wrapping_add(s[i as usize]);
        s.swap(i as usize, j as usize);
        let k = s[s[i as usize].wrapping_add(s[j as usize]) as usize];
        *b ^= k;
    }
}

fn sanitize_download_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "sample.bin".to_string()
    } else {
        cleaned
    }
}

#[derive(Debug, Deserialize, Default)]
pub struct DisarmQuery {
    #[serde(default)]
    pub name: Option<String>,
}

fn default_disarm_filename(sha256: &str, file_type: &str) -> String {
    let ext = match file_type {
        "document/pdf" => Some("pdf"),
        "code/html" => Some("html"),
        "image/svg" | "image/svg+xml" => Some("svg"),
        "document/office/word" => Some("docx"),
        "document/office/excel" => Some("xlsx"),
        "document/office/powerpoint" => Some("pptx"),
        _ => None,
    };
    match ext {
        Some(e) => format!("{sha256}.{e}"),
        None => sha256.to_string(),
    }
}

pub(crate) async fn run_file_cdr(
    state: &AppState,
    user: &User,
    sha256: &str,
    name_hint: Option<&str>,
) -> ApiResult<CdrReport> {
    let sha_lower = sha256.trim().to_ascii_lowercase();
    let file_info = state
        .db()
        .get_file(&sha_lower)?
        .ok_or_else(|| ApiError::NotFound(format!("File '{sha_lower}' not found")))?;
    state.ensure_accessible(user, &file_info.classification)?;

    if file_info
        .classification
        .to_ascii_uppercase()
        .starts_with("TLP:RED")
    {
        let _ = state.db().append_audit_log(
            &user.username,
            "file.disarm.restricted",
            &sha_lower,
            "success",
            json!({ "classification": file_info.classification }),
        );
    }

    let Some(bytes) = state.filestore().get(&sha_lower).await? else {
        return Err(ApiError::NotFound(format!(
            "File blob '{sha_lower}' not found"
        )));
    };

    let filename = name_hint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| default_disarm_filename(&sha_lower, &file_info.file_type));
    let file_type = file_info.file_type.clone();

    tokio::task::spawn_blocking(move || disarm_bytes(&bytes, &file_type, &filename))
        .await
        .map_err(|e| ApiError::Internal(format!("CDR sanitization task failed: {e}")))
}

/// `GET /api/v4/file/disarm/{sha256}/info`
pub async fn disarm_file_info(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(sha256): Path<String>,
    Query(query): Query<DisarmQuery>,
) -> ApiResult<ApiJson<CdrReport>> {
    let report = run_file_cdr(&state, &user, &sha256, query.name.as_deref()).await?;
    ok(report)
}

/// `GET /api/v4/file/disarm/{sha256}`
pub async fn disarm_file(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(sha256): Path<String>,
    Query(query): Query<DisarmQuery>,
) -> ApiResult<Response> {
    let report = run_file_cdr(&state, &user, &sha256, query.name.as_deref()).await?;

    // Fail closed: never serve original unsanitized bytes when CDR disallowed the file.
    if report.supported && report.original_size > 0 && report.sanitized_bytes.is_empty() {
        let envelope = ApiEnvelope::with_status(
            StatusCode::UNPROCESSABLE_ENTITY.as_u16(),
            &report,
            format!(
                "File '{}' was disallowed by CDR policy and cannot be downloaded",
                report.sanitized_filename
            ),
        );
        return Ok((StatusCode::UNPROCESSABLE_ENTITY, Json(envelope)).into_response());
    }

    let safe_filename = sanitize_download_name(&report.sanitized_filename);
    let disarmed_count = report.disarmed_items.len();
    let engine_header = report.engine;
    let mime = report.mime;

    let mut resp = Response::new(Body::from(report.sanitized_bytes));
    *resp.status_mut() = StatusCode::OK;

    if let Ok(ct) = HeaderValue::from_str(&mime) {
        resp.headers_mut().insert(CONTENT_TYPE, ct);
    } else {
        resp.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
    }
    if let Ok(cd) = HeaderValue::from_str(&format!("attachment; filename=\"{safe_filename}\"")) {
        resp.headers_mut().insert(CONTENT_DISPOSITION, cd);
    }
    if let Ok(val) = HeaderValue::from_str(&engine_header) {
        resp.headers_mut()
            .insert(HeaderName::from_static("x-gantry-cdr-engine"), val);
    }
    if let Ok(val) = HeaderValue::from_str(&disarmed_count.to_string()) {
        resp.headers_mut()
            .insert(HeaderName::from_static("x-gantry-cdr-disarmed-count"), val);
    }
    attach_download_security_headers(resp.headers_mut());

    Ok(resp)
}

/// `GET /api/v4/result/{key}`
pub async fn get_result(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(key): Path<String>,
) -> ApiResult<ApiJson<AnalysisResult>> {
    let res = state
        .db()
        .get_result(&key)?
        .ok_or_else(|| ApiError::NotFound(format!("Result '{key}' not found")))?;
    state.ensure_accessible(&user, &res.classification)?;
    ok(res)
}

/// `GET /api/v4/error/{key}`
pub async fn get_error(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(key): Path<String>,
) -> ApiResult<ApiJson<AnalysisError>> {
    let err = state
        .db()
        .get_error(&key)?
        .ok_or_else(|| ApiError::NotFound(format!("Error '{key}' not found")))?;
    state.ensure_accessible(&user, &err.classification)?;
    ok(err)
}

/// `GET /api/v4/hash_search/{hash}`
pub async fn hash_search(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(hash): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let res = state
        .db()
        .hash_search(&hash, Some(&user.classification), Some(state.markings()))?;
    ok(json!({
        "hash": res.hash,
        "sha256": res.sha256.unwrap_or_else(|| res.hash.clone()),
        "files": res.files,
        "badlist": res.badlist,
        "safelist": res.safelist,
        "submissions": res.submissions,
    }))
}

/// `GET /api/v4/ontology/submission/{sid}`
pub async fn get_submission_ontology(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(sid): Path<String>,
) -> ApiResult<ApiJson<Vec<OntologyRecord>>> {
    let sub = state
        .db()
        .get_submission(&sid)?
        .ok_or_else(|| ApiError::NotFound(format!("Submission '{sid}' not found")))?;
    state.ensure_accessible(&user, &sub.classification)?;

    let records: Vec<OntologyRecord> = state
        .db()
        .get_ontologies_for_submission(&sid)?
        .into_iter()
        .filter(|rec| state.ensure_accessible(&user, &rec.classification).is_ok())
        .collect();
    ok(records)
}
