use std::collections::BTreeMap;

use axum::body::Bytes;
use axum::extract::{FromRequest, Multipart, Query, Request, State};
use axum::http::header::CONTENT_TYPE;
use axum::Json;
use base64::Engine as _;
use gantry_core::{evaluate_gatekeeper, IngressOptions, PersistMode, StrelkaScanEvent};
use gantry_models::{CdrPolicy, GatekeeperDecision};
use gantry_services::cdr::{disarm_bytes, CdrReport};
use gantry_services::dlp::DlpPolicy;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::auth::AuthUser;
use crate::error::{ApiError, ApiResult};
use crate::response::{ok, ApiJson};
use crate::state::AppState;

const DEFAULT_INGEST_TIMEOUT_SECS: u64 = 30;
const MAX_INGEST_TIMEOUT_SECS: u64 = 300;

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
                let text = field.text().await.map_err(|e| {
                    ApiError::BadRequest(format!("Failed reading multipart json field: {e}"))
                })?;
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
                    metadata.extend(patch.metadata);
                }
            } else if field_name == "metadata" {
                let text = field.text().await.map_err(|e| {
                    ApiError::BadRequest(format!("Failed reading metadata field: {e}"))
                })?;
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    let map: BTreeMap<String, Value> = serde_json::from_str(trimmed)?;
                    for (k, v) in map {
                        let s = match v {
                            Value::String(st) => st,
                            other => other.to_string(),
                        };
                        metadata.insert(k, s);
                    }
                }
            } else {
                let text = field.text().await.unwrap_or_default();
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
        metadata.extend(payload.metadata);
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
    };

    let event = state
        .engine
        .scan_ingress(bytes, opts, &user.username)
        .await?;

    let (cdr, mut sanitized_base64) = if run_cdr {
        if let Some(raw_bytes) = post_bytes.clone() {
            let ftype = event.file.file_type.clone();
            let fname = event.file.name.clone();
            let report =
                tokio::task::spawn_blocking(move || disarm_bytes(&raw_bytes, &ftype, &fname))
                    .await
                    .map_err(|e| {
                        ApiError::Internal(format!("CDR sanitization task failed: {e}"))
                    })?;
            let encoded = if report.supported
                && report.original_size > 0
                && report.sanitized_bytes.is_empty()
            {
                None
            } else {
                Some(base64::engine::general_purpose::STANDARD.encode(&report.sanitized_bytes))
            };
            (Some(report), encoded)
        } else {
            (None, None)
        }
    } else {
        (None, None)
    };

    let gatekeeper = if let Some(prof_name) = profile_name {
        let profile = state
            .db()
            .get_gatekeeper_profile(&prof_name)?
            .ok_or_else(|| {
                ApiError::NotFound(format!("Gatekeeper profile '{prof_name}' not found"))
            })?;
        let cdr_policy = state
            .db()
            .get_cdr_policy(&profile.cdr_policy_name)?
            .unwrap_or_else(CdrPolicy::preset_default);
        let dlp_policy = state
            .db()
            .get_dlp_policy_json(&profile.dlp_policy_name)?
            .and_then(|v| serde_json::from_value::<DlpPolicy>(v).ok())
            .unwrap_or_else(|| DlpPolicy::from_mode(&profile.dlp_policy_name));
        let gk_bytes = post_bytes.unwrap_or_default();
        let fname = event.file.name.clone();
        let score = event.scan.score;
        let cls = normalized_classification;
        let eval = tokio::task::spawn_blocking(move || {
            evaluate_gatekeeper(
                &gk_bytes,
                &fname,
                score,
                &cls,
                &profile,
                &cdr_policy,
                &dlp_policy,
            )
        })
        .await
        .map_err(|e| ApiError::Internal(format!("Gatekeeper evaluation failed: {e}")))?;
        if sanitized_base64.is_none() {
            sanitized_base64 = eval
                .output_bytes
                .as_ref()
                .map(|b| base64::engine::general_purpose::STANDARD.encode(b));
        }
        Some(eval.decision)
    } else {
        None
    };

    ok(IngestResponse {
        event,
        cdr,
        sanitized_base64,
        gatekeeper,
    })
}
