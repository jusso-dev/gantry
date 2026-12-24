use std::collections::BTreeMap;

use axum::body::Bytes;
use axum::extract::{FromRequest, Multipart, Query, Request, State};
use axum::http::header::CONTENT_TYPE;
use axum::Json;
use base64::Engine as _;
use gantry_core::gatekeeper::evaluate_gatekeeper_with_cdr;
use gantry_core::{IngressOptions, PersistMode, ReleaseScan, StrelkaScanEvent};
use gantry_models::{CdrAnalysisReport, CdrOutcome, CdrPolicy, GatekeeperDecision};
use gantry_services::cdr::{CdrReport, DisarmedElement};
use gantry_services::dlp::DlpPolicy;
use serde::{Deserialize, Serialize};

use crate::auth::AuthUser;
use crate::error::{ApiError, ApiResult};
use crate::response::{ok, ApiJson};
use crate::state::AppState;

const DEFAULT_INGEST_TIMEOUT_SECS: u64 = 30;
const MAX_INGEST_TIMEOUT_SECS: u64 = 300;
const MAX_INGEST_METADATA_BYTES: usize = 64 * 1024;
const MAX_INGEST_METADATA_ENTRIES: usize = 256;
const MAX_INGEST_METADATA_VALUE_BYTES: usize = 4 * 1024;
const MAX_INGEST_FIELD_BYTES: usize = 4 * 1024;

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum ScalarMetadataValue {
    String(String),
    Int(i64),
    Uint(u64),
    Float(f64),
    Bool(bool),
}

impl ScalarMetadataValue {
    fn into_string(self) -> String {
        match self {
            Self::String(s) => s,
            Self::Int(n) => n.to_string(),
            Self::Uint(n) => n.to_string(),
            Self::Float(n) => n.to_string(),
            Self::Bool(b) => b.to_string(),
        }
    }
}

async fn read_bounded_multipart_text(
    mut field: axum::extract::multipart::Field<'_>,
    max_bytes: usize,
    label: &str,
) -> ApiResult<String> {
    let mut buf = Vec::new();
    while let Some(chunk) = field
        .chunk()
        .await
        .map_err(|e| ApiError::BadRequest(format!("Failed reading {label} field: {e}")))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(ApiError::PayloadTooLarge(format!(
                "Multipart '{label}' field exceeds maximum allowed size ({max_bytes} bytes)"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    String::from_utf8(buf)
        .map_err(|e| ApiError::BadRequest(format!("Invalid UTF-8 in '{label}' field: {e}")))
}

fn insert_bounded_metadata(
    target: &mut BTreeMap<String, String>,
    key: String,
    val: String,
) -> ApiResult<()> {
    if key.len() > 256 || val.len() > MAX_INGEST_METADATA_VALUE_BYTES {
        return Err(ApiError::BadRequest(
            "Metadata key or value exceeds maximum allowed length".to_string(),
        ));
    }
    if !target.contains_key(&key) && target.len() >= MAX_INGEST_METADATA_ENTRIES {
        return Err(ApiError::BadRequest(format!(
            "Metadata exceeds maximum allowed entry count ({MAX_INGEST_METADATA_ENTRIES})"
        )));
    }
    target.insert(key, val);
    Ok(())
}

fn cdr_report_from_analysis(
    analysis: CdrAnalysisReport,
    sanitized_opt: Option<Vec<u8>>,
) -> CdrReport {
    let mut disarmed_items = Vec::with_capacity(
        analysis.sanitisation_items.len()
            + analysis.remedy_items.len()
            + analysis.issue_items.len(),
    );
    for item in analysis
        .sanitisation_items
        .iter()
        .chain(analysis.remedy_items.iter())
        .chain(analysis.issue_items.iter())
    {
        disarmed_items.push(DisarmedElement {
            code: item.code.clone(),
            location: item.location.clone(),
            description: item.description.clone(),
            severity: item.risk_level.clone(),
        });
    }

    let is_disallowed = analysis.outcome == CdrOutcome::Disallowed;
    let is_supported = analysis.outcome != CdrOutcome::Unsupported;
    let sanitized_bytes = if is_disallowed || !is_supported {
        Vec::new()
    } else {
        sanitized_opt.unwrap_or_default()
    };
    let sanitized_size = sanitized_bytes.len();

    CdrReport {
        supported: is_supported,
        modified: analysis.outcome == CdrOutcome::Sanitised,
        disallowed: is_disallowed,
        engine: analysis.engine,
        sanitized_filename: analysis.sanitized_filename,
        mime: analysis.mime,
        original_size: analysis.original_size,
        sanitized_size,
        disarmed_items,
        sanitized_bytes,
    }
}

fn resolve_cdr_policy_strict(state: &AppState, raw_name: &str) -> ApiResult<CdrPolicy> {
    let norm = raw_name.trim().to_ascii_lowercase();
    let effective = if norm.is_empty() {
        "default"
    } else {
        norm.as_str()
    };
    if let Some(pol) = state.db().get_cdr_policy(effective)? {
        return Ok(pol);
    }
    if effective == "default" {
        return Ok(CdrPolicy::preset_default());
    }
    Err(ApiError::NotFound(format!(
        "CDR policy '{effective}' not found"
    )))
}

fn resolve_dlp_policy_strict(state: &AppState, raw_name: &str) -> ApiResult<DlpPolicy> {
    let norm = raw_name.trim().to_ascii_lowercase();
    let effective = if norm.is_empty() {
        "default"
    } else {
        norm.as_str()
    };
    if let Some(val) = state.db().get_dlp_policy_json(effective)? {
        let parsed = serde_json::from_value::<DlpPolicy>(val)
            .map_err(|e| ApiError::Internal(format!("Corrupted DLP policy '{effective}': {e}")))?;
        return Ok(parsed);
    }
    if matches!(effective, "default" | "strict" | "redact") {
        return Ok(DlpPolicy::from_mode(effective));
    }
    Err(ApiError::NotFound(format!(
        "DLP policy '{effective}' not found"
    )))
}

#[derive(Debug, Deserialize, Default)]
pub struct IngestQuery {
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub persist: Option<String>,
    #[serde(default)]
    pub cdr: Option<bool>,
    #[serde(default)]
    pub timeout: Option<u64>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub classification: Option<String>,
    #[serde(default)]
    pub profile: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
struct JsonIngestRequest {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    content_base64: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    persist: Option<String>,
    #[serde(default)]
    cdr: Option<bool>,
    #[serde(default)]
    timeout_secs: Option<u64>,
    #[serde(default)]
    timeout: Option<u64>,
    #[serde(default)]
    classification: Option<String>,
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    metadata: BTreeMap<String, String>,
}

#[derive(Debug, Serialize)]
pub struct IngestResponse {
    #[serde(flatten)]
    pub event: StrelkaScanEvent,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cdr: Option<CdrReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sanitized_base64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gatekeeper: Option<GatekeeperDecision>,
}

fn parse_persist_mode(raw: &str) -> ApiResult<PersistMode> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "always" => Ok(PersistMode::Always),
        "malicious_only" | "malicious" => Ok(PersistMode::MaliciousOnly),
        "never" => Ok(PersistMode::Never),
        other => Err(ApiError::BadRequest(format!(
            "Invalid persist mode '{other}'; expected 'malicious_only', 'always', or 'never'"
        ))),
    }
}

fn parse_bool_str(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn non_empty(opt: Option<String>) -> Option<String> {
    opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// `POST /api/v4/ingest` — Strelka-inspired synchronous fast-path scanning endpoint.
///
/// Accepts:
/// - `multipart/form-data`: file part (`bin` or `file`) + optional metadata/options fields
/// - `application/json`: `{ content | content_base64, name?, source?, persist?, cdr?, timeout_secs?, classification?, metadata? }`
/// - Raw binary/text body (e.g. `application/octet-stream`, `text/plain`, `text/html`, `application/pdf`)
///
/// Query parameters: `?source=...&persist=malicious_only|always|never&cdr=true|false&timeout=30&name=...&classification=...`
pub async fn ingest(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Query(query): Query<IngestQuery>,
    req: Request,
) -> ApiResult<ApiJson<IngestResponse>> {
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

    let mut filename = non_empty(query.name).or(header_filename);
    let mut source = non_empty(query.source);
    let mut persist_raw = non_empty(query.persist);
    let mut cdr_enabled = query.cdr;
    let mut timeout_secs = query.timeout_secs.or(query.timeout);
    let mut classification_raw = non_empty(query.classification);
    let mut profile_name = non_empty(query.profile);
    let mut metadata: BTreeMap<String, String> = BTreeMap::new();

    let bytes: Vec<u8> = if content_type.starts_with("multipart/form-data") {
        let mut multipart = Multipart::from_request(req, &state)
            .await
            .map_err(|e| ApiError::BadRequest(format!("Invalid multipart ingest payload: {e}")))?;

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
            } else if field_name == "json" || field_name == "params" {
                let text =
                    read_bounded_multipart_text(field, MAX_INGEST_METADATA_BYTES, &field_name)
                        .await?;
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    let patch: JsonIngestRequest = serde_json::from_str(trimmed)?;
                    if let Some(n) = non_empty(patch.name) {
                        filename = Some(n);
                    }
                    if let Some(s) = non_empty(patch.source) {
                        source = Some(s);
                    }
                    if let Some(p) = non_empty(patch.persist) {
                        persist_raw = Some(p);
                    }
                    if let Some(c) = patch.cdr {
                        cdr_enabled = Some(c);
                    }
                    if let Some(t) = patch.timeout_secs.or(patch.timeout) {
                        timeout_secs = Some(t);
                    }
                    if let Some(cl) = non_empty(patch.classification) {
                        classification_raw = Some(cl);
                    }
                    if let Some(pr) = non_empty(patch.profile) {
                        profile_name = Some(pr);
                    }
                    for (k, v) in patch.metadata {
                        insert_bounded_metadata(&mut metadata, k, v)?;
                    }
                }
            } else if field_name == "metadata" {
                let text =
                    read_bounded_multipart_text(field, MAX_INGEST_METADATA_BYTES, "metadata")
                        .await?;
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    let map: BTreeMap<String, ScalarMetadataValue> = serde_json::from_str(trimmed)
                        .map_err(|e| {
                            ApiError::BadRequest(format!(
                                "Invalid metadata JSON (expected flat key->scalar object): {e}"
                            ))
                        })?;
                    for (k, v) in map {
                        insert_bounded_metadata(&mut metadata, k, v.into_string())?;
                    }
                }
            } else {
                let text =
                    read_bounded_multipart_text(field, MAX_INGEST_FIELD_BYTES, &field_name).await?;
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    continue;
                }
                match field_name.as_str() {
                    "source" => source = Some(trimmed.to_string()),
                    "persist" => persist_raw = Some(trimmed.to_string()),
                    "cdr" => {
                        if let Some(b) = parse_bool_str(trimmed) {
                            cdr_enabled = Some(b);
                        }
                    }
                    "timeout" | "timeout_secs" => {
                        if let Ok(t) = trimmed.parse::<u64>() {
                            timeout_secs = Some(t);
                        }
                    }
                    "name" => filename = Some(trimmed.to_string()),
                    "classification" => classification_raw = Some(trimmed.to_string()),
                    "profile" => profile_name = Some(trimmed.to_string()),
                    _ => {}
                }
            }
        }

        let Some((part_name, data)) = uploaded else {
            return Err(ApiError::BadRequest(
                "Multipart ingest requires a `bin` or `file` part".to_string(),
            ));
        };
        if filename.is_none() {
            filename = non_empty(part_name);
        }
        data
    } else if content_type.starts_with("application/json") {
        let Json(payload) = Json::<JsonIngestRequest>::from_request(req, &state)
            .await
            .map_err(|e| ApiError::BadRequest(format!("Invalid JSON ingest request: {e}")))?;

        let (decoded, default_name) = if let Some(b64) = non_empty(payload.content_base64) {
            let raw = base64::engine::general_purpose::STANDARD
                .decode(b64.as_bytes())
                .map_err(|e| ApiError::BadRequest(format!("Invalid content_base64: {e}")))?;
            (raw, "ingest.bin")
        } else if let Some(text) = payload.content {
            (text.into_bytes(), "ingest.txt")
        } else {
            return Err(ApiError::BadRequest(
                "JSON ingest payload must specify `content` or `content_base64`".to_string(),
            ));
        };

        if let Some(n) = non_empty(payload.name) {
            filename = Some(n);
        }
        if filename.is_none() {
            filename = Some(default_name.to_string());
        }
        if let Some(s) = non_empty(payload.source) {
            source = Some(s);
        }
        if let Some(p) = non_empty(payload.persist) {
            persist_raw = Some(p);
        }
        if let Some(c) = payload.cdr {
            cdr_enabled = Some(c);
        }
        if let Some(t) = payload.timeout_secs.or(payload.timeout) {
            timeout_secs = Some(t);
        }
        if let Some(cl) = non_empty(payload.classification) {
            classification_raw = Some(cl);
        }
        if let Some(pr) = non_empty(payload.profile) {
            profile_name = Some(pr);
        }
        for (k, v) in payload.metadata {
            insert_bounded_metadata(&mut metadata, k, v)?;
        }
        decoded
    } else {
        let raw = Bytes::from_request(req, &state)
            .await
            .map_err(|e| ApiError::BadRequest(format!("Failed reading ingest body: {e}")))?;
        if raw.is_empty() {
            return Err(ApiError::BadRequest(
                "Ingest request body cannot be empty".to_string(),
            ));
        }
        raw.to_vec()
    };

    let persist = match persist_raw.as_deref() {
        Some(raw) => parse_persist_mode(raw)?,
        None => PersistMode::MaliciousOnly,
    };

    let normalized_classification =
        state.normalize_and_check_classification(&user, classification_raw.as_deref())?;

    let final_filename = filename.unwrap_or_else(|| "ingest.bin".to_string());
    let final_timeout = timeout_secs
        .unwrap_or(DEFAULT_INGEST_TIMEOUT_SECS)
        .clamp(1, MAX_INGEST_TIMEOUT_SECS);
    let run_cdr = cdr_enabled.unwrap_or(false);
    let post_bytes = if run_cdr || profile_name.is_some() {
        Some(bytes.clone())
    } else {
        None
    };

    let opts = IngressOptions {
        filename: final_filename,
        source,
        classification: Some(normalized_classification.clone()),
        persist,
        timeout_secs: final_timeout,
        metadata,
        ..Default::default()
    };

    let event = state
        .engine
        .scan_ingress_for_user(bytes, opts, &user.username, Some(&user.classification))
        .await?;

    // Callers forward the sanitized copy, so it is withheld unless the scan finished.
    let scan = ReleaseScan::from_event(&event);
    let (cdr, sanitized_base64, gatekeeper) = if let Some(prof_name) = profile_name {
        // When a Gatekeeper profile is specified, it strictly governs CDR/DLP/sanitized output
        // so standalone `cdr=true` can never override or leak blocked/unredacted bytes (F-929ba0c5f9).
        let prof_norm = prof_name.trim().to_ascii_lowercase();
        let profile = state
            .db()
            .get_gatekeeper_profile(&prof_norm)?
            .ok_or_else(|| {
                ApiError::NotFound(format!("Gatekeeper profile '{prof_norm}' not found"))
            })?;
        let cdr_policy = resolve_cdr_policy_strict(&state, &profile.cdr_policy_name)?;
        let dlp_policy = resolve_dlp_policy_strict(&state, &profile.dlp_policy_name)?;
        let gk_bytes = post_bytes.unwrap_or_default();
        let fname = event.file.name.clone();
        let score = event.scan.score;
        let cls = normalized_classification;
        let sandbox = state.cdr_sandbox;
        let mut eval = evaluate_gatekeeper_with_cdr(
            &gk_bytes,
            &fname,
            score,
            &cls,
            &profile,
            &cdr_policy,
            &dlp_policy,
            move |b, ft, fnm, pol| async move {
                crate::cdr_sandbox::protect_bytes_with_isolation(b, ft, fnm, pol, sandbox).await
            },
        )
        .await;
        scan.enforce(&mut eval.decision);

        let sanitized_b64 = if eval.decision.allowed {
            eval.output_bytes
                .as_ref()
                .map(|b| base64::engine::general_purpose::STANDARD.encode(b))
        } else {
            None
        };
        let cdr_rep = if run_cdr {
            eval.cdr_report
                .map(|analysis| cdr_report_from_analysis(analysis, None))
        } else {
            None
        };
        (cdr_rep, sanitized_b64, Some(eval.decision))
    } else if run_cdr {
        if let Some(raw_bytes) = post_bytes {
            let default_policy = resolve_cdr_policy_strict(&state, "default")?;
            let ftype = event.file.file_type.clone();
            let fname = event.file.name.clone();
            let (analysis, sanitized_opt) = crate::cdr_sandbox::protect_bytes_with_isolation(
                raw_bytes,
                ftype,
                fname,
                default_policy,
                state.cdr_sandbox,
            )
            .await
            .map_err(|e| ApiError::Internal(format!("CDR sanitization task failed: {e}")))?;
            let report = cdr_report_from_analysis(analysis, sanitized_opt);
            // Fail closed on Disallowed or Unsupported: never return raw unsanitized bytes (X-a7271c4ff6).
            let encoded = if !report.supported
                || report.disallowed
                || report.sanitized_bytes.is_empty()
                || scan.hold_reason.is_some()
            {
                None
            } else {
                Some(base64::engine::general_purpose::STANDARD.encode(&report.sanitized_bytes))
            };
            (Some(report), encoded, None)
        } else {
            (None, None, None)
        }
    } else {
        (None, None, None)
    };

    ok(IngestResponse {
        event,
        cdr,
        sanitized_base64,
        gatekeeper,
    })
}
