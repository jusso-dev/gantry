use axum::body::{Body, Bytes};
use axum::extract::{FromRequest, Multipart, Path, Query, Request, State};
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::Engine as _;
use chrono::Utc;
use gantry_models::{
    ApiEnvelope, ArchivePolicyRules, CdrAnalysisReport, CdrOutcome, CdrPolicy, HtmlSvgPolicyRules,
    ImagePolicyRules, OoxmlPolicyRules, PdfPolicyRules, PolicyAction,
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::{AdminUser, AuthUser};
use crate::error::{ApiError, ApiResult};
use crate::response::{ok, ApiJson};
use crate::state::AppState;

const BUILTIN_POLICY_NAMES: [&str; 3] = ["default", "strict", "permissive"];

fn is_builtin_policy_name(name: &str) -> bool {
    BUILTIN_POLICY_NAMES
        .iter()
        .any(|b| b.eq_ignore_ascii_case(name))
}

fn builtin_preset(name: &str) -> Option<CdrPolicy> {
    match name.trim().to_ascii_lowercase().as_str() {
        "default" => Some(CdrPolicy::preset_default()),
        "strict" => Some(CdrPolicy::preset_strict()),
        "permissive" => Some(CdrPolicy::preset_permissive()),
        _ => None,
    }
}

fn parse_policy_action_str(raw: &str) -> ApiResult<PolicyAction> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "sanitise" | "sanitize" | "remove" => Ok(PolicyAction::Sanitise),
        "allow" | "pass_through" | "passthrough" => Ok(PolicyAction::Allow),
        "disallow" | "disallow_archive" | "block" => Ok(PolicyAction::Disallow),
        other => Err(ApiError::BadRequest(format!(
            "Invalid CDR policy action '{other}'; expected 'sanitise', 'allow', or 'disallow'"
        ))),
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
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "cleaned.bin".to_string()
    } else {
        cleaned
    }
}

fn sanitize_header_val(raw: &str) -> String {
    raw.chars()
        .filter(|&c| c != '\r' && c != '\n' && !c.is_control())
        .collect()
}

/// Serialize a `CdrPolicy` preserving 100% of canonical `gantry_models::CdrPolicy` fields
/// while also including non-conflicting frontend compatibility aliases (`builtin`, `images`,
/// `ooxml.dde`, `archive.recursive`, `archive.executables`).
pub(crate) fn policy_to_json(policy: &CdrPolicy) -> Value {
    let mut val = serde_json::to_value(policy).unwrap_or_else(|_| json!({}));
    if let Some(obj) = val.as_object_mut() {
        obj.insert("builtin".to_string(), json!(policy.is_builtin));
        obj.insert("images".to_string(), json!(policy.image));

        if let Some(ooxml) = obj.get_mut("ooxml").and_then(Value::as_object_mut) {
            ooxml.insert("dde".to_string(), json!(policy.ooxml.dde_connections));
        }
        if let Some(archive) = obj.get_mut("archive").and_then(Value::as_object_mut) {
            archive.insert("recursive".to_string(), json!(policy.archive.recursive_cdr));
            archive.insert(
                "executables".to_string(),
                json!(policy.archive.strip_executables),
            );
        }
    }
    val
}

/// Serialize a `CdrAnalysisReport` preserving 100% of canonical `gantry_models::CdrAnalysisReport`
/// fields while also providing frontend compatibility aliases (`filename`, `processing_time_ms`,
/// `modified`, `supported`, item `severity`/`action`, archive member `sanitisation_count`).
pub(crate) fn report_to_json(report: &CdrAnalysisReport) -> Value {
    let mut val = serde_json::to_value(report).unwrap_or_else(|_| json!({}));
    if let Some(obj) = val.as_object_mut() {
        obj.insert("filename".to_string(), json!(report.original_filename));
        obj.insert("processing_time_ms".to_string(), json!(report.elapsed_ms));
        obj.insert(
            "modified".to_string(),
            json!(report.outcome == CdrOutcome::Sanitised),
        );
        obj.insert(
            "supported".to_string(),
            json!(report.outcome != CdrOutcome::Unsupported),
        );

        for list_key in [
            "content_items",
            "sanitisation_items",
            "remedy_items",
            "issue_items",
        ] {
            if let Some(arr) = obj.get_mut(list_key).and_then(Value::as_array_mut) {
                for item in arr.iter_mut() {
                    if let Some(item_obj) = item.as_object_mut() {
                        if let Some(risk) = item_obj.get("risk_level").cloned() {
                            item_obj.insert("severity".to_string(), risk);
                        }
                        if let Some(act) = item_obj.get("action_taken").cloned() {
                            item_obj.insert("action".to_string(), act);
                        }
                    }
                }
            }
        }

        if let Some(members) = obj.get_mut("archive_members").and_then(Value::as_array_mut) {
            for member in members.iter_mut() {
                if let Some(m_obj) = member.as_object_mut() {
                    if let Some(cnt) = m_obj.get("sanitised_count").cloned() {
                        m_obj.insert("sanitisation_count".to_string(), cnt);
                    }
                    m_obj.entry("original_size".to_string()).or_insert(json!(0));
                    m_obj
                        .entry("sanitized_size".to_string())
                        .or_insert(json!(0));
                }
            }
        }
    }
    val
}

#[derive(Debug, Deserialize, Default)]
struct OoxmlPolicyInput {
    #[serde(default)]
    macros: Option<PolicyAction>,
    #[serde(default)]
    activex: Option<PolicyAction>,
    #[serde(default)]
    embedded_files: Option<PolicyAction>,
    #[serde(default)]
    external_links: Option<PolicyAction>,
    #[serde(default)]
    dde_connections: Option<PolicyAction>,
    #[serde(default)]
    dde: Option<PolicyAction>,
    #[serde(default)]
    metadata: Option<PolicyAction>,
}

#[derive(Debug, Deserialize, Default)]
struct ArchivePolicyInput {
    #[serde(default)]
    recursive_cdr: Option<bool>,
    #[serde(default)]
    recursive: Option<bool>,
    #[serde(default)]
    max_depth: Option<u32>,
    #[serde(default)]
    max_files: Option<usize>,
    #[serde(default)]
    on_disallowed_member: Option<String>,
    #[serde(default)]
    strip_executables: Option<PolicyAction>,
    #[serde(default)]
    executables: Option<PolicyAction>,
}

/// Flexible input payload for `PUT /api/v4/cdr/policy/{name}` accepting both canonical
/// `gantry_models::CdrPolicy` and React UI (`frontend/src/api/types.ts`) field names.
#[derive(Debug, Deserialize, Default)]
pub struct CdrPolicyInput {
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub pdf: Option<PdfPolicyRules>,
    #[serde(default)]
    ooxml: Option<OoxmlPolicyInput>,
    #[serde(default)]
    pub html_svg: Option<HtmlSvgPolicyRules>,
    #[serde(default)]
    pub image: Option<ImagePolicyRules>,
    #[serde(default)]
    pub images: Option<ImagePolicyRules>,
    #[serde(default)]
    archive: Option<ArchivePolicyInput>,
}

/// `GET /api/v4/cdr/policy`
pub async fn list_policies(
    State(state): State<AppState>,
    AuthUser(_user): AuthUser,
) -> ApiResult<ApiJson<Vec<Value>>> {
    let policies = state.db().list_cdr_policies()?;
    let payload = policies.iter().map(policy_to_json).collect();
    ok(payload)
}

/// `GET /api/v4/cdr/policy/{name}`
pub async fn get_policy(
    State(state): State<AppState>,
    AuthUser(_user): AuthUser,
    Path(name): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let trimmed = name.trim();
    let policy = state
        .db()
        .get_cdr_policy(trimmed)?
        .ok_or_else(|| ApiError::NotFound(format!("CDR policy '{trimmed}' not found")))?;
    ok(policy_to_json(&policy))
}

/// `PUT /api/v4/cdr/policy/{name}` (Admin only)
pub async fn put_policy(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
    Path(name): Path<String>,
    Json(input): Json<CdrPolicyInput>,
) -> ApiResult<ApiJson<Value>> {
    let normalized_name = name.trim().to_string();
    if normalized_name.is_empty()
        || !normalized_name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(ApiError::BadRequest(
            "CDR policy name must be non-empty and contain only alphanumeric, '-', '_', or '.' characters".to_string(),
        ));
    }

    let existing = state.db().get_cdr_policy(&normalized_name)?;
    let base = existing
        .or_else(|| builtin_preset(&normalized_name))
        .unwrap_or_else(CdrPolicy::preset_default);

    let ooxml = match input.ooxml {
        Some(o) => OoxmlPolicyRules {
            macros: o.macros.unwrap_or(base.ooxml.macros),
            activex: o.activex.unwrap_or(base.ooxml.activex),
            embedded_files: o.embedded_files.unwrap_or(base.ooxml.embedded_files),
            external_links: o.external_links.unwrap_or(base.ooxml.external_links),
            dde_connections: o
                .dde_connections
                .or(o.dde)
                .unwrap_or(base.ooxml.dde_connections),
            metadata: o.metadata.unwrap_or(base.ooxml.metadata),
        },
        None => base.ooxml,
    };

    let image = input.image.or(input.images).unwrap_or(base.image);

    let archive = match input.archive {
        Some(a) => {
            let on_disallowed_member = match a.on_disallowed_member {
                Some(raw) => parse_policy_action_str(&raw)?,
                None => base.archive.on_disallowed_member,
            };
            ArchivePolicyRules {
                recursive_cdr: a
                    .recursive_cdr
                    .or(a.recursive)
                    .unwrap_or(base.archive.recursive_cdr),
                max_depth: a.max_depth.unwrap_or(base.archive.max_depth).clamp(1, 16),
                max_files: a.max_files.unwrap_or(base.archive.max_files).clamp(1, 5000),
                on_disallowed_member,
                strip_executables: a
                    .strip_executables
                    .or(a.executables)
                    .unwrap_or(base.archive.strip_executables),
            }
        }
        None => base.archive,
    };

    let policy = CdrPolicy {
        name: normalized_name.clone(),
        description: input.description.unwrap_or(base.description),
        is_builtin: is_builtin_policy_name(&normalized_name),
        pdf: input.pdf.unwrap_or(base.pdf),
        ooxml,
        html_svg: input.html_svg.unwrap_or(base.html_svg),
        image,
        archive,
        updated_at: Utc::now(),
    };

    state.db().put_cdr_policy(&policy)?;
    ok(policy_to_json(&policy))
}

/// `DELETE /api/v4/cdr/policy/{name}` (Admin only)
pub async fn delete_policy(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
    Path(name): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let trimmed = name.trim();
    if is_builtin_policy_name(trimmed) {
        return Err(ApiError::BadRequest(format!(
            "Cannot delete built-in CDR policy '{trimmed}'"
        )));
    }

    let deleted = state.db().delete_cdr_policy(trimmed)?;
    if !deleted {
        return Err(ApiError::NotFound(format!(
            "CDR policy '{trimmed}' not found"
        )));
    }
    ok(json!({ "success": true }))
}

/// `POST /api/v4/cdr/policy/{name}/reset` (Admin only)
pub async fn reset_policy(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
    Path(name): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let trimmed = name.trim();
    let preset = builtin_preset(trimmed).ok_or_else(|| {
        ApiError::BadRequest(format!(
            "Only built-in CDR policies ('default', 'strict', 'permissive') can be reset; got '{trimmed}'"
        ))
    })?;

    state.db().put_cdr_policy(&preset)?;
    ok(policy_to_json(&preset))
}

#[derive(Debug, Deserialize, Default)]
pub struct ProtectQuery {
    #[serde(default)]
    pub policy: Option<String>,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
}

fn non_empty(opt: Option<String>) -> Option<String> {
    opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn inject_cdr_headers(headers: &mut axum::http::HeaderMap, report: &CdrAnalysisReport) {
    if let Ok(v) = HeaderValue::from_str(report.outcome.as_str()) {
        headers.insert(HeaderName::from_static("x-gantry-cdr-outcome"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&sanitize_header_val(&report.engine)) {
        headers.insert(HeaderName::from_static("x-gantry-cdr-engine"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&sanitize_header_val(&report.policy_name)) {
        headers.insert(HeaderName::from_static("x-gantry-cdr-policy"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&report.sanitisation_items.len().to_string()) {
        headers.insert(HeaderName::from_static("x-gantry-cdr-sanitised-count"), v);
    }
}

/// `POST /api/v4/cdr/protect` — Synchronous policy-driven Content Disarm & Reconstruction.
///
/// Accepts `multipart/form-data` (`bin` or `file` part) OR raw body bytes with query parameters:
/// `?policy=default&format=json|xml|binary&name=...`
pub async fn protect(
    State(state): State<AppState>,
    AuthUser(_user): AuthUser,
    Query(query): Query<ProtectQuery>,
    req: Request,
) -> ApiResult<Response> {
    let content_type = req
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    let header_filename = req
        .headers()
        .get("x-filename")
        .or_else(|| req.headers().get("x-file-name"))
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let mut policy_name = non_empty(query.policy);
    let mut format = non_empty(query.format);
    let mut filename = non_empty(query.name).or(header_filename);

    let bytes: Vec<u8> = if content_type.starts_with("multipart/form-data") {
        let mut multipart = Multipart::from_request(req, &state)
            .await
            .map_err(|e| ApiError::BadRequest(format!("Invalid multipart CDR payload: {e}")))?;

        let mut uploaded: Option<(Option<String>, Vec<u8>)> = None;

        while let Some(field) = multipart
            .next_field()
            .await
            .map_err(|e| ApiError::BadRequest(format!("Failed reading multipart field: {e}")))?
        {
            let field_name = field.name().unwrap_or("").to_string();
            let part_filename = field.file_name().map(str::to_string);

            if field_name == "bin" || field_name == "file" || part_filename.is_some() {
                if uploaded.is_none() {
                    let data = field.bytes().await.map_err(|e| {
                        ApiError::BadRequest(format!("Failed reading multipart file bytes: {e}"))
                    })?;
                    uploaded = Some((part_filename, data.to_vec()));
                }
            } else {
                let text = field.text().await.unwrap_or_default();
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    continue;
                }
                match field_name.as_str() {
                    "policy" if policy_name.is_none() => policy_name = Some(trimmed.to_string()),
                    "format" if format.is_none() => format = Some(trimmed.to_string()),
                    "name" if filename.is_none() => filename = Some(trimmed.to_string()),
                    _ => {}
                }
            }
        }

        let Some((part_name, data)) = uploaded else {
            return Err(ApiError::BadRequest(
                "Multipart CDR protect request requires a `bin` or `file` part".to_string(),
            ));
        };
        if filename.is_none() {
            filename = non_empty(part_name);
        }
        data
    } else {
        let raw = Bytes::from_request(req, &state)
            .await
            .map_err(|e| ApiError::BadRequest(format!("Failed reading CDR request body: {e}")))?;
        raw.to_vec()
    };

    if bytes.is_empty() {
        return Err(ApiError::BadRequest(
            "CDR protect payload cannot be empty".to_string(),
        ));
    }

    let resolved_policy_name = policy_name.unwrap_or_else(|| "default".to_string());
    let policy = state
        .db()
        .get_cdr_policy(&resolved_policy_name)?
        .ok_or_else(|| {
            ApiError::NotFound(format!("CDR policy '{resolved_policy_name}' not found"))
        })?;

    let resolved_format = format
        .unwrap_or_else(|| "json".to_string())
        .to_ascii_lowercase();
    if !matches!(resolved_format.as_str(), "json" | "xml" | "binary") {
        return Err(ApiError::BadRequest(format!(
            "Unsupported format '{resolved_format}'; expected 'json', 'xml', or 'binary'"
        )));
    }

    let final_filename = filename.unwrap_or_else(|| "upload.bin".to_string());
    let bytes_for_cdr = bytes.clone();
    let filename_for_cdr = final_filename.clone();
    let policy_for_cdr = policy.clone();

    let (report, sanitized_opt) = tokio::task::spawn_blocking(move || {
        let ident =
            gantry_identify::identify_bytes_with_name(&bytes_for_cdr, Some(&filename_for_cdr));
        gantry_services::cdr::protect_bytes(
            &bytes_for_cdr,
            &ident.file_type,
            &filename_for_cdr,
            &policy_for_cdr,
        )
    })
    .await
    .map_err(|e| ApiError::Internal(format!("CDR protect worker task failed: {e}")))?;

    match resolved_format.as_str() {
        "binary" => {
            if report.outcome == CdrOutcome::Disallowed {
                let xml_report = report.to_xml();
                let payload = json!({
                    "report": report_to_json(&report),
                    "sanitized_base64": Value::Null,
                    "xml_report": xml_report,
                });
                let envelope = ApiEnvelope::with_status(
                    StatusCode::UNPROCESSABLE_ENTITY.as_u16(),
                    payload,
                    format!(
                        "File '{}' was disallowed by CDR policy '{}'",
                        report.original_filename, report.policy_name
                    ),
                );
                let mut resp = (StatusCode::UNPROCESSABLE_ENTITY, Json(envelope)).into_response();
                inject_cdr_headers(resp.headers_mut(), &report);
                return Ok(resp);
            }

            let out_bytes = sanitized_opt.unwrap_or(bytes);
            let safe_name = sanitize_download_name(&report.sanitized_filename);
            let mut resp = Response::new(Body::from(out_bytes));
            *resp.status_mut() = StatusCode::OK;

            if let Ok(ct) = HeaderValue::from_str(&report.mime) {
                resp.headers_mut().insert(CONTENT_TYPE, ct);
            } else {
                resp.headers_mut().insert(
                    CONTENT_TYPE,
                    HeaderValue::from_static("application/octet-stream"),
                );
            }
            if let Ok(cd) = HeaderValue::from_str(&format!("attachment; filename=\"{safe_name}\""))
            {
                resp.headers_mut().insert(CONTENT_DISPOSITION, cd);
            }
            inject_cdr_headers(resp.headers_mut(), &report);
            Ok(resp)
        }
        "xml" => {
            let xml = report.to_xml();
            let mut resp = Response::new(Body::from(xml));
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut().insert(
                CONTENT_TYPE,
                HeaderValue::from_static("application/xml; charset=utf-8"),
            );
            inject_cdr_headers(resp.headers_mut(), &report);
            Ok(resp)
        }
        _ => {
            let xml_report = report.to_xml();
            let sanitized_base64 = if report.outcome == CdrOutcome::Disallowed {
                None
            } else {
                sanitized_opt
                    .as_deref()
                    .map(|b| base64::engine::general_purpose::STANDARD.encode(b))
            };
            let payload = json!({
                "report": report_to_json(&report),
                "sanitized_base64": sanitized_base64,
                "xml_report": xml_report,
            });
            let mut resp = ApiJson::ok(payload).into_response();
            inject_cdr_headers(resp.headers_mut(), &report);
            Ok(resp)
        }
    }
}
