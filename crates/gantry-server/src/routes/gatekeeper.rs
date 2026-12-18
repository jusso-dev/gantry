use std::collections::BTreeMap;
use std::net::IpAddr;

use axum::body::Bytes;
use axum::extract::{FromRequest, Multipart, Path, Query, Request, State};
use axum::http::header::CONTENT_TYPE;
use axum::Json;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::Utc;
use gantry_core::{evaluate_gatekeeper, IngressOptions, PersistMode};
use gantry_identify::identify_bytes_with_name;
use gantry_models::{
    BadlistEntry, CdrPolicy, CveSeverityGate, DlpGateMode, EncryptedArchiveAction,
    GatekeeperAction, GatekeeperProfile, IocReputationResult, MetaDefenderQuotaBucket,
    MetaDefenderStatusSnapshot, ThreatFeedKind, ThreatFeedSyncSummary,
};
use gantry_services::dlp::{redact_bytes_dlp, scan_bytes_dlp, DlpAction, DlpPolicy};
use gantry_services::external_intel::is_tlp_red;
use gantry_services::sbom_vuln::{assess_bytes_sbom_vuln, OfflineVulnDb};
use gantry_services::threat_feeds::{
    fetch_metadefender_status, lookup_metadefender_ioc, parse_malwarebazaar_sha256_feed,
    parse_threatfox_json_feed, parse_yara_bundle,
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::{AdminUser, AuthUser};
use crate::error::{ApiError, ApiResult};
use crate::response::{ok, ApiJson};
use crate::state::AppState;

const BUILTIN_PROFILE_NAMES: [&str; 4] = ["default", "zero-trust", "email-gateway", "kiosk"];
const BUILTIN_DLP_POLICY_NAMES: [&str; 3] = ["default", "strict", "redact"];
const DEFAULT_INLINE_SCAN_LIMIT_BYTES: usize = 10 * 1024 * 1024;
const MAX_FEED_IMPORT_ENTRIES: usize = 10_000;
const DEFAULT_FEED_IMPORT_ENTRIES: usize = 5_000;
const MAX_FEED_ERRORS: usize = 50;
const MAX_IOC_VALUE_LEN: usize = 2048;
const METADEFENDER_DEFAULT_BASE_URL: &str = "https://api.metadefender.com";
const METADEFENDER_STATUS_CACHE_KEY: &str = "metadefender:status";
const METADEFENDER_STATUS_TTL_SECS: i64 = 60;
const IOC_CACHE_TTL_KNOWN_SECS: i64 = 3_600;
const IOC_CACHE_TTL_UNKNOWN_SECS: i64 = 300;

fn is_builtin_profile_name(name: &str) -> bool {
    BUILTIN_PROFILE_NAMES
        .iter()
        .any(|b| b.eq_ignore_ascii_case(name))
}

fn builtin_profile_preset(name: &str) -> Option<GatekeeperProfile> {
    match name.trim().to_ascii_lowercase().as_str() {
        "default" => Some(GatekeeperProfile::preset_default()),
        "zero-trust" => Some(GatekeeperProfile::preset_zero_trust()),
        "email-gateway" => Some(GatekeeperProfile::preset_email_gateway()),
        "kiosk" => Some(GatekeeperProfile::preset_kiosk()),
        _ => None,
    }
}

fn builtin_cdr_preset(name: &str) -> Option<CdrPolicy> {
    match name.trim().to_ascii_lowercase().as_str() {
        "default" => Some(CdrPolicy::preset_default()),
        "strict" => Some(CdrPolicy::preset_strict()),
        "permissive" => Some(CdrPolicy::preset_permissive()),
        _ => None,
    }
}

fn is_builtin_dlp_policy_name(name: &str) -> bool {
    BUILTIN_DLP_POLICY_NAMES
        .iter()
        .any(|b| b.eq_ignore_ascii_case(name))
}

fn validate_identifier_name(raw: &str, label: &str) -> ApiResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return Err(ApiError::BadRequest(format!(
            "{label} name must be 1-64 characters and contain only ASCII alphanumeric, '-', or '_' characters"
        )));
    }
    Ok(trimmed.to_string())
}

fn non_empty(opt: Option<String>) -> Option<String> {
    opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn parse_bool_str(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn header_filename(req: &Request) -> Option<String> {
    req.headers()
        .get("x-filename")
        .or_else(|| req.headers().get("x-file-name"))
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn request_content_type(req: &Request) -> String {
    req.headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn ensure_payload_bounds(state: &AppState, bytes: &[u8], context: &str) -> ApiResult<()> {
    if bytes.is_empty() {
        return Err(ApiError::BadRequest(format!(
            "{context} payload cannot be empty"
        )));
    }
    let max_size = state.engine.config().max_file_size;
    if (bytes.len() as u64) > max_size {
        return Err(ApiError::PayloadTooLarge(format!(
            "Payload size {} bytes exceeds maximum allowed {max_size} bytes",
            bytes.len()
        )));
    }
    Ok(())
}

fn decode_json_bytes(
    content: Option<String>,
    content_base64: Option<String>,
    context: &str,
) -> ApiResult<Vec<u8>> {
    if let Some(b64) = content_base64 {
        let trimmed = b64.trim();
        let cleaned: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
        STANDARD
            .decode(cleaned)
            .map_err(|e| ApiError::BadRequest(format!("Invalid base64 in {context} request: {e}")))
    } else if let Some(text) = content {
        Ok(text.into_bytes())
    } else {
        Err(ApiError::BadRequest(format!(
            "JSON {context} request requires 'content' or 'content_base64'"
        )))
    }
}

fn resolve_dlp_policy(state: &AppState, policy_name: &str) -> ApiResult<DlpPolicy> {
    let trimmed = policy_name.trim();
    let effective_name = if trimmed.is_empty() {
        "default"
    } else {
        trimmed
    };
    if let Some(val) = state.db().get_dlp_policy_json(effective_name)? {
        if let Ok(parsed) = serde_json::from_value::<DlpPolicy>(val) {
            return Ok(parsed);
        }
    }
    Ok(DlpPolicy::from_mode(effective_name))
}

fn policy_has_enforce_action(policy: &DlpPolicy) -> bool {
    let is_enforce = |a: DlpAction| matches!(a, DlpAction::Redact | DlpAction::Block);
    is_enforce(policy.secrets_action)
        || is_enforce(policy.financial_action)
        || is_enforce(policy.gov_id_action)
        || is_enforce(policy.pii_action)
        || policy.custom_rules.iter().any(|r| is_enforce(r.action))
}

fn resolve_metadefender_api_key() -> Option<String> {
    for var in ["GANTRY_METADEFENDER_API_KEY", "GANTRY_METADEFENDER_APIKEY"] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn resolve_metadefender_base_url() -> String {
    if let Ok(val) = std::env::var("GANTRY_METADEFENDER_URL") {
        let trimmed = val.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    METADEFENDER_DEFAULT_BASE_URL.to_string()
}

fn push_capped_error(errors: &mut Vec<String>, msg: String) {
    if errors.len() < MAX_FEED_ERRORS {
        errors.push(msg);
    }
}

// ============================================================================
// 1. Gatekeeper Profiles & Unified Evaluation Pipeline
// ============================================================================

/// Partial or full request payload for `PUT /api/v4/gatekeeper/profile/{name}`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct GatekeeperProfileInput {
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub channel: Option<String>,
    #[serde(default)]
    pub verify_true_type: Option<bool>,
    #[serde(default)]
    pub block_on_type_mismatch: Option<bool>,
    #[serde(default)]
    pub max_threat_score: Option<i32>,
    #[serde(default)]
    pub dlp_mode: Option<DlpGateMode>,
    #[serde(default)]
    pub dlp_policy_name: Option<String>,
    #[serde(default)]
    pub cdr_enabled: Option<bool>,
    #[serde(default)]
    pub cdr_policy_name: Option<String>,
    #[serde(default)]
    pub cdr_watermark: Option<bool>,
    #[serde(default)]
    pub cve_gate: Option<CveSeverityGate>,
    #[serde(default)]
    pub encrypted_archive_action: Option<EncryptedArchiveAction>,
    #[serde(default)]
    pub on_threat_action: Option<GatekeeperAction>,
}

/// Query parameters for `POST /api/v4/gatekeeper/evaluate`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct EvaluateQuery {
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub filename: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub classification: Option<String>,
    #[serde(default)]
    pub run_scan: Option<bool>,
    #[serde(default)]
    pub scan_threat: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
struct EvaluateJsonBody {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    content_base64: Option<String>,
    #[serde(default)]
    filename: Option<String>,
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    classification: Option<String>,
    #[serde(default)]
    run_scan: Option<bool>,
    #[serde(default)]
    scan_threat: Option<bool>,
}

/// `GET /api/v4/gatekeeper/profile` — List all Gatekeeper workflow profiles.
pub async fn list_profiles(
    State(state): State<AppState>,
    AuthUser(_user): AuthUser,
) -> ApiResult<ApiJson<Value>> {
    let profiles = state.db().list_gatekeeper_profiles()?;
    let total = profiles.len();
    ok(json!({
        "items": profiles,
        "total": total,
    }))
}

/// `GET /api/v4/gatekeeper/profile/{name}` — Fetch a single Gatekeeper profile by name.
pub async fn get_profile(
    State(state): State<AppState>,
    AuthUser(_user): AuthUser,
    Path(name): Path<String>,
) -> ApiResult<ApiJson<GatekeeperProfile>> {
    let trimmed = name.trim();
    let profile = state
        .db()
        .get_gatekeeper_profile(trimmed)?
        .ok_or_else(|| ApiError::NotFound(format!("Gatekeeper profile '{trimmed}' not found")))?;
    ok(profile)
}

/// `PUT /api/v4/gatekeeper/profile/{name}` — Create or update a Gatekeeper profile (Admin only).
pub async fn put_profile(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(name): Path<String>,
    Json(input): Json<GatekeeperProfileInput>,
) -> ApiResult<ApiJson<GatekeeperProfile>> {
    let normalized_name = validate_identifier_name(&name, "Gatekeeper profile")?;
    let is_builtin = is_builtin_profile_name(&normalized_name);

    let existing = state.db().get_gatekeeper_profile(&normalized_name)?;
    let is_new_custom = existing.is_none() && !is_builtin;
    let base = existing
        .or_else(|| builtin_profile_preset(&normalized_name))
        .unwrap_or_else(GatekeeperProfile::preset_default);

    let max_threat_score = input.max_threat_score.unwrap_or(base.max_threat_score);
    if max_threat_score < 0 {
        return Err(ApiError::BadRequest(
            "max_threat_score must be >= 0".to_string(),
        ));
    }

    let profile = GatekeeperProfile {
        name: normalized_name,
        description: input.description.unwrap_or_else(|| {
            if is_new_custom {
                String::new()
            } else {
                base.description
            }
        }),
        is_builtin,
        channel: non_empty(input.channel).unwrap_or(base.channel),
        verify_true_type: input.verify_true_type.unwrap_or(base.verify_true_type),
        block_on_type_mismatch: input
            .block_on_type_mismatch
            .unwrap_or(base.block_on_type_mismatch),
        max_threat_score,
        dlp_mode: input.dlp_mode.unwrap_or(base.dlp_mode),
        dlp_policy_name: non_empty(input.dlp_policy_name).unwrap_or(base.dlp_policy_name),
        cdr_enabled: input.cdr_enabled.unwrap_or(base.cdr_enabled),
        cdr_policy_name: non_empty(input.cdr_policy_name).unwrap_or(base.cdr_policy_name),
        cdr_watermark: input.cdr_watermark.unwrap_or(base.cdr_watermark),
        cve_gate: input.cve_gate.unwrap_or(base.cve_gate),
        encrypted_archive_action: input
            .encrypted_archive_action
            .unwrap_or(base.encrypted_archive_action),
        on_threat_action: input.on_threat_action.unwrap_or(base.on_threat_action),
        updated: Utc::now(),
    };

    state.db().put_gatekeeper_profile(&profile)?;
    let _ = state.db().append_audit_log(
        &admin.username,
        "gatekeeper_profile.save",
        &profile.name,
        "success",
        json!({
            "is_builtin": profile.is_builtin,
            "channel": profile.channel,
        }),
    );
    ok(profile)
}

/// `DELETE /api/v4/gatekeeper/profile/{name}` — Delete a Gatekeeper profile (Admin only).
pub async fn delete_profile(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(name): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let trimmed = name.trim();
    let deleted = state.db().delete_gatekeeper_profile(trimmed)?;
    let _ = state.db().append_audit_log(
        &admin.username,
        "gatekeeper_profile.delete",
        trimmed,
        "success",
        json!({ "deleted": deleted }),
    );
    ok(json!({
        "deleted": deleted,
        "name": trimmed,
    }))
}

/// `POST /api/v4/gatekeeper/evaluate` — Evaluate a file through the 5-stage Gatekeeper pipeline.
///
/// Accepts `multipart/form-data` (`bin` or `file`, plus optional `profile`, `classification`,
/// `scan_threat`/`run_scan`, `filename`), `application/json` (`content` or `content_base64`),
/// or raw body bytes with `X-Filename` / `?filename=`.
pub async fn evaluate(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Query(query): Query<EvaluateQuery>,
    req: Request,
) -> ApiResult<ApiJson<Value>> {
    let content_type = request_content_type(&req);
    let hdr_filename = header_filename(&req);

    let mut profile_name = non_empty(query.profile);
    let mut filename = non_empty(query.filename)
        .or_else(|| non_empty(query.name))
        .or(hdr_filename);
    let mut classification_raw = non_empty(query.classification);
    let mut run_scan = query.run_scan.or(query.scan_threat);

    let bytes: Vec<u8> = if content_type.starts_with("multipart/form-data") {
        let mut multipart = Multipart::from_request(req, &state).await.map_err(|e| {
            ApiError::BadRequest(format!("Invalid multipart gatekeeper payload: {e}"))
        })?;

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
                    "profile" if profile_name.is_none() => profile_name = Some(trimmed.to_string()),
                    "classification" if classification_raw.is_none() => {
                        classification_raw = Some(trimmed.to_string());
                    }
                    "filename" | "name" if filename.is_none() => {
                        filename = Some(trimmed.to_string());
                    }
                    "scan_threat" | "run_scan" if run_scan.is_none() => {
                        run_scan = parse_bool_str(trimmed);
                    }
                    _ => {}
                }
            }
        }

        let Some((part_name, data)) = uploaded else {
            return Err(ApiError::BadRequest(
                "Multipart gatekeeper evaluate request requires a `bin` or `file` part".to_string(),
            ));
        };
        if filename.is_none() {
            filename = non_empty(part_name);
        }
        data
    } else if content_type.starts_with("application/json") {
        let raw = Bytes::from_request(req, &state)
            .await
            .map_err(|e| ApiError::BadRequest(format!("Failed reading JSON request body: {e}")))?;
        let body: EvaluateJsonBody = serde_json::from_slice(&raw)?;
        if profile_name.is_none() {
            profile_name = non_empty(body.profile);
        }
        if filename.is_none() {
            filename = non_empty(body.filename);
        }
        if classification_raw.is_none() {
            classification_raw = non_empty(body.classification);
        }
        if run_scan.is_none() {
            run_scan = body.run_scan.or(body.scan_threat);
        }
        decode_json_bytes(body.content, body.content_base64, "gatekeeper evaluate")?
    } else {
        let raw = Bytes::from_request(req, &state).await.map_err(|e| {
            ApiError::BadRequest(format!("Failed reading gatekeeper request body: {e}"))
        })?;
        raw.to_vec()
    };

    ensure_payload_bounds(&state, &bytes, "Gatekeeper evaluate")?;

    let final_filename = filename.unwrap_or_else(|| "upload.bin".to_string());

    let profile = if let Some(requested_name) = profile_name {
        if let Some(found) = state.db().get_gatekeeper_profile(&requested_name)? {
            found
        } else if let Some(preset) = builtin_profile_preset(&requested_name) {
            preset
        } else {
            return Err(ApiError::NotFound(format!(
                "Gatekeeper profile '{requested_name}' not found"
            )));
        }
    } else {
        state
            .db()
            .get_gatekeeper_profile("default")?
            .unwrap_or_else(GatekeeperProfile::preset_default)
    };

    let cdr_policy = state
        .db()
        .get_cdr_policy(&profile.cdr_policy_name)?
        .or_else(|| builtin_cdr_preset(&profile.cdr_policy_name))
        .unwrap_or_else(CdrPolicy::preset_default);

    let dlp_policy = resolve_dlp_policy(&state, &profile.dlp_policy_name)?;

    let classification =
        state.normalize_and_check_classification(&user, classification_raw.as_deref())?;

    let should_scan = run_scan.unwrap_or(bytes.len() <= DEFAULT_INLINE_SCAN_LIMIT_BYTES);
    let threat_score = if should_scan {
        let opts = IngressOptions {
            filename: final_filename.clone(),
            source: Some(format!("gatekeeper:{}", profile.name)),
            classification: Some(classification.clone()),
            persist: PersistMode::Never,
            timeout_secs: 30,
            metadata: BTreeMap::new(),
        };
        let scan_event = state
            .engine
            .scan_ingress(bytes.clone(), opts, &user.username)
            .await?;
        scan_event.scan.score
    } else {
        0
    };

    let eval = tokio::task::spawn_blocking(move || {
        evaluate_gatekeeper(
            &bytes,
            &final_filename,
            threat_score,
            &classification,
            &profile,
            &cdr_policy,
            &dlp_policy,
        )
    })
    .await
    .map_err(|e| ApiError::Internal(format!("Gatekeeper evaluation task failed: {e}")))?;

    ok(json!({
        "decision": eval.decision,
        "dlp": eval.dlp_report,
        "cdr": eval.cdr_report,
        "sbom": eval.sbom_report,
        "output_base64": eval.output_bytes.map(|b| STANDARD.encode(b)),
    }))
}

// ============================================================================
// 2. Proactive DLP Policies & On-Demand Scan / Redact
// ============================================================================

/// Query parameters for `POST /api/v4/dlp/scan`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct DlpScanQuery {
    #[serde(default)]
    pub policy: Option<String>,
    #[serde(default)]
    pub filename: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub redact: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
struct DlpScanJsonBody {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    content_base64: Option<String>,
    #[serde(default)]
    filename: Option<String>,
    #[serde(default)]
    policy: Option<String>,
    #[serde(default)]
    redact: Option<bool>,
}

/// `GET /api/v4/dlp/policy` — List built-in and custom Proactive DLP policies.
pub async fn list_dlp_policies(
    State(state): State<AppState>,
    AuthUser(_user): AuthUser,
) -> ApiResult<ApiJson<Value>> {
    let mut by_name: BTreeMap<String, DlpPolicy> = BTreeMap::new();
    for preset in [
        DlpPolicy::preset_default(),
        DlpPolicy::preset_strict(),
        DlpPolicy::preset_redact(),
    ] {
        by_name.insert(preset.name.clone(), preset);
    }

    for row in state.db().list_dlp_policies_json()? {
        if let Ok(policy) = serde_json::from_value::<DlpPolicy>(row) {
            by_name.insert(policy.name.clone(), policy);
        }
    }

    let mut policies = Vec::with_capacity(by_name.len());
    for builtin in BUILTIN_DLP_POLICY_NAMES {
        if let Some(p) = by_name.remove(builtin) {
            policies.push(p);
        }
    }
    policies.extend(by_name.into_values());

    let total = policies.len();
    ok(json!({
        "items": policies,
        "total": total,
    }))
}

/// `PUT /api/v4/dlp/policy/{name}` — Create or update a Proactive DLP policy (Admin only).
pub async fn put_dlp_policy(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(name): Path<String>,
    Json(mut policy): Json<DlpPolicy>,
) -> ApiResult<ApiJson<DlpPolicy>> {
    let normalized_name = validate_identifier_name(&name, "DLP policy")?;
    let is_builtin = is_builtin_dlp_policy_name(&normalized_name);
    policy.name = normalized_name;

    let value = serde_json::to_value(&policy)?;
    state
        .db()
        .put_dlp_policy_json(&policy.name, is_builtin, &value)?;
    let _ = state.db().append_audit_log(
        &admin.username,
        "dlp_policy.save",
        &policy.name,
        "success",
        json!({
            "is_builtin": is_builtin,
            "enabled": policy.enabled,
            "custom_rule_count": policy.custom_rules.len(),
        }),
    );
    ok(policy)
}

/// `DELETE /api/v4/dlp/policy/{name}` — Delete a custom Proactive DLP policy (Admin only).
pub async fn delete_dlp_policy(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(name): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let trimmed = name.trim();
    let deleted = state.db().delete_dlp_policy(trimmed)?;
    let _ = state.db().append_audit_log(
        &admin.username,
        "dlp_policy.delete",
        trimmed,
        "success",
        json!({ "deleted": deleted }),
    );
    ok(json!({
        "deleted": deleted,
        "name": trimmed,
    }))
}

/// `POST /api/v4/dlp/scan` — On-demand Proactive DLP scan and optional inline redaction.
///
/// Accepts `multipart/form-data`, `application/json` (`content` or `content_base64`), or raw bytes.
pub async fn scan_dlp(
    State(state): State<AppState>,
    AuthUser(_user): AuthUser,
    Query(query): Query<DlpScanQuery>,
    req: Request,
) -> ApiResult<ApiJson<Value>> {
    let content_type = request_content_type(&req);
    let hdr_filename = header_filename(&req);

    let mut policy_name = non_empty(query.policy);
    let mut filename = non_empty(query.filename)
        .or_else(|| non_empty(query.name))
        .or(hdr_filename);
    let mut redact_opt = query.redact;

    let bytes: Vec<u8> = if content_type.starts_with("multipart/form-data") {
        let mut multipart = Multipart::from_request(req, &state)
            .await
            .map_err(|e| ApiError::BadRequest(format!("Invalid multipart DLP payload: {e}")))?;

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
                    "filename" | "name" if filename.is_none() => {
                        filename = Some(trimmed.to_string());
                    }
                    "redact" if redact_opt.is_none() => redact_opt = parse_bool_str(trimmed),
                    _ => {}
                }
            }
        }

        let Some((part_name, data)) = uploaded else {
            return Err(ApiError::BadRequest(
                "Multipart DLP scan request requires a `bin` or `file` part".to_string(),
            ));
        };
        if filename.is_none() {
            filename = non_empty(part_name);
        }
        data
    } else if content_type.starts_with("application/json") {
        let raw = Bytes::from_request(req, &state)
            .await
            .map_err(|e| ApiError::BadRequest(format!("Failed reading JSON DLP body: {e}")))?;
        let body: DlpScanJsonBody = serde_json::from_slice(&raw)?;
        if policy_name.is_none() {
            policy_name = non_empty(body.policy);
        }
        if filename.is_none() {
            filename = non_empty(body.filename);
        }
        if redact_opt.is_none() {
            redact_opt = body.redact;
        }
        decode_json_bytes(body.content, body.content_base64, "DLP scan")?
    } else {
        let raw = Bytes::from_request(req, &state)
            .await
            .map_err(|e| ApiError::BadRequest(format!("Failed reading DLP request body: {e}")))?;
        raw.to_vec()
    };

    ensure_payload_bounds(&state, &bytes, "DLP scan")?;

    let final_filename = filename.unwrap_or_else(|| "upload.txt".to_string());
    let mut policy = resolve_dlp_policy(&state, policy_name.as_deref().unwrap_or("default"))?;
    let redact_requested = redact_opt.unwrap_or(false);

    if redact_requested {
        if policy.secrets_action == DlpAction::Detect {
            policy.secrets_action = DlpAction::Redact;
        }
        if policy.financial_action == DlpAction::Detect {
            policy.financial_action = DlpAction::Redact;
        }
        if policy.gov_id_action == DlpAction::Detect {
            policy.gov_id_action = DlpAction::Redact;
        }
        if policy.pii_action == DlpAction::Detect {
            policy.pii_action = DlpAction::Redact;
        }
        for rule in &mut policy.custom_rules {
            if rule.action == DlpAction::Detect {
                rule.action = DlpAction::Redact;
            }
        }
    }

    let run_redact = redact_requested || policy_has_enforce_action(&policy);
    let task_filename = final_filename.clone();

    let (report, maybe_bytes) = tokio::task::spawn_blocking(move || {
        let ident = identify_bytes_with_name(&bytes, Some(&task_filename));
        if run_redact {
            redact_bytes_dlp(&bytes, &ident.file_type, &task_filename, &policy)
        } else {
            let rep = scan_bytes_dlp(&bytes, &ident.file_type, &task_filename, &policy);
            (rep, None)
        }
    })
    .await
    .map_err(|e| ApiError::Internal(format!("DLP scan task failed: {e}")))?;

    ok(json!({
        "report": report,
        "redacted_base64": maybe_bytes.map(|b| STANDARD.encode(b)),
        "filename": final_filename,
    }))
}

// ============================================================================
// 3. File-Based SBOM & Vulnerability Assessment
// ============================================================================

/// Query parameters for `POST /api/v4/sbom/assess`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct SbomQuery {
    #[serde(default)]
    pub filename: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct SbomJsonBody {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    content_base64: Option<String>,
    #[serde(default)]
    filename: Option<String>,
}

/// `POST /api/v4/sbom/assess` — Pure-Rust SBOM extraction, CycloneDX 1.5 generation,
/// and offline vulnerability assessment.
pub async fn assess_sbom(
    State(state): State<AppState>,
    AuthUser(_user): AuthUser,
    Query(query): Query<SbomQuery>,
    req: Request,
) -> ApiResult<ApiJson<Value>> {
    let content_type = request_content_type(&req);
    let hdr_filename = header_filename(&req);

    let mut filename = non_empty(query.filename)
        .or_else(|| non_empty(query.name))
        .or(hdr_filename);

    let bytes: Vec<u8> = if content_type.starts_with("multipart/form-data") {
        let mut multipart = Multipart::from_request(req, &state)
            .await
            .map_err(|e| ApiError::BadRequest(format!("Invalid multipart SBOM payload: {e}")))?;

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
                if !trimmed.is_empty()
                    && matches!(field_name.as_str(), "filename" | "name")
                    && filename.is_none()
                {
                    filename = Some(trimmed.to_string());
                }
            }
        }

        let Some((part_name, data)) = uploaded else {
            return Err(ApiError::BadRequest(
                "Multipart SBOM assess request requires a `bin` or `file` part".to_string(),
            ));
        };
        if filename.is_none() {
            filename = non_empty(part_name);
        }
        data
    } else if content_type.starts_with("application/json") {
        let raw = Bytes::from_request(req, &state)
            .await
            .map_err(|e| ApiError::BadRequest(format!("Failed reading JSON SBOM body: {e}")))?;
        let body: SbomJsonBody = serde_json::from_slice(&raw)?;
        if filename.is_none() {
            filename = non_empty(body.filename);
        }
        decode_json_bytes(body.content, body.content_base64, "SBOM assess")?
    } else {
        let raw = Bytes::from_request(req, &state)
            .await
            .map_err(|e| ApiError::BadRequest(format!("Failed reading SBOM request body: {e}")))?;
        raw.to_vec()
    };

    ensure_payload_bounds(&state, &bytes, "SBOM assess")?;

    let final_filename = filename.unwrap_or_else(|| "upload.bin".to_string());
    let task_filename = final_filename.clone();

    let (sha256, file_type, report) = tokio::task::spawn_blocking(move || {
        let ident = identify_bytes_with_name(&bytes, Some(&task_filename));
        let extra_db = OfflineVulnDb::load_from_env_bundle();
        let report = assess_bytes_sbom_vuln(
            &bytes,
            &ident.file_type,
            &task_filename,
            &ident.sha256,
            extra_db.as_ref(),
        );
        (ident.sha256, ident.file_type, report)
    })
    .await
    .map_err(|e| ApiError::Internal(format!("SBOM assessment task failed: {e}")))?;

    ok(json!({
        "filename": final_filename,
        "sha256": sha256,
        "file_type": file_type,
        "report": report,
    }))
}

// ============================================================================
// 4. Open-Source Threat Feed Import (Admin-only, Zero External Keys Required)
// ============================================================================

/// Request payload for `POST /api/v4/intel/feeds/import`.
#[derive(Debug, Clone, Deserialize)]
pub struct FeedImportRequest {
    pub kind: ThreatFeedKind,
    #[serde(default)]
    pub source: Option<String>,
    pub data: String,
    #[serde(default)]
    pub max_entries: Option<usize>,
}

/// `POST /api/v4/intel/feeds/import` — Import open-source MalwareBazaar, ThreatFox,
/// YARA ruleset, or OSV advisory bundles directly into local Gantry stores (Admin only).
pub async fn import_feed(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Json(body): Json<FeedImportRequest>,
) -> ApiResult<ApiJson<ThreatFeedSyncSummary>> {
    if body.data.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "Threat feed 'data' payload cannot be empty".to_string(),
        ));
    }

    let max_entries = body
        .max_entries
        .unwrap_or(DEFAULT_FEED_IMPORT_ENTRIES)
        .clamp(1, MAX_FEED_IMPORT_ENTRIES);

    let default_source = match body.kind {
        ThreatFeedKind::MalwareBazaarSha256 => "malwarebazaar",
        ThreatFeedKind::ThreatFoxIoc => "threatfox",
        ThreatFeedKind::YaraRuleset => "yara_feed",
        ThreatFeedKind::OsvAdvisoryBundle => "osv_bundle",
    };
    let source = non_empty(body.source).unwrap_or_else(|| default_source.to_string());

    let mut imported = 0usize;
    let mut skipped: usize;
    let errors: Vec<String>;
    let mut audit_note: Option<&'static str> = None;

    match body.kind {
        ThreatFeedKind::MalwareBazaarSha256 => {
            let (entries, parsed_skipped, mut parsed_errors) =
                parse_malwarebazaar_sha256_feed(&body.data, &source, max_entries);
            skipped = parsed_skipped;
            for entry in &entries {
                match state.db().put_badlist(entry) {
                    Ok(()) => imported += 1,
                    Err(err) => {
                        skipped += 1;
                        push_capped_error(
                            &mut parsed_errors,
                            format!("failed storing badlist entry '{}': {err}", entry.id),
                        );
                    }
                }
            }
            errors = parsed_errors;
        }
        ThreatFeedKind::ThreatFoxIoc => {
            let (entries, parsed_skipped, mut parsed_errors) =
                parse_threatfox_json_feed(&body.data, &source, max_entries);
            skipped = parsed_skipped;
            for entry in &entries {
                match state.db().put_badlist(entry) {
                    Ok(()) => imported += 1,
                    Err(err) => {
                        skipped += 1;
                        push_capped_error(
                            &mut parsed_errors,
                            format!("failed storing badlist entry '{}': {err}", entry.id),
                        );
                    }
                }
            }
            errors = parsed_errors;
        }
        ThreatFeedKind::YaraRuleset => {
            let (sigs, parsed_skipped, mut parsed_errors) =
                parse_yara_bundle(&body.data, &source, max_entries);
            skipped = parsed_skipped;
            for sig in &sigs {
                match state.db().put_signature(sig) {
                    Ok(()) => imported += 1,
                    Err(err) => {
                        skipped += 1;
                        push_capped_error(
                            &mut parsed_errors,
                            format!("failed storing YARA signature '{}': {err}", sig.name),
                        );
                    }
                }
            }
            errors = parsed_errors;
        }
        ThreatFeedKind::OsvAdvisoryBundle => match OfflineVulnDb::load_osv_json_str(&body.data) {
            Ok(advisories) => {
                let total = advisories.len();
                imported = total.min(max_entries);
                skipped = total.saturating_sub(imported);
                errors = Vec::new();
                audit_note = Some(
                    "OSV advisory bundle validated; place file at GANTRY_OSV_BUNDLE_PATH for persistent offline loading",
                );
            }
            Err(err) => {
                skipped = 1;
                errors = vec![format!("invalid OSV advisory bundle: {err}")];
            }
        },
    }

    let summary = ThreatFeedSyncSummary {
        kind: body.kind,
        source: source.clone(),
        imported,
        skipped,
        errors,
        synced_at: Utc::now(),
    };

    let _ = state.db().append_audit_log(
        &admin.username,
        "threat_feed.import",
        &source,
        if summary.errors.is_empty() {
            "success"
        } else {
            "partial"
        },
        json!({
            "kind": summary.kind.as_str(),
            "imported": summary.imported,
            "skipped": summary.skipped,
            "error_count": summary.errors.len(),
            "note": audit_note,
        }),
    );

    ok(summary)
}

// ============================================================================
// 5. Live MetaDefender Status & Cached / Offline IOC Reputation Lookup
// ============================================================================

/// Request payload for `POST /api/v4/intel/ioc/lookup`.
#[derive(Debug, Clone, Deserialize)]
pub struct IocLookupRequest {
    pub ioc_type: String,
    pub value: String,
    #[serde(default)]
    pub classification: Option<String>,
}

fn validate_and_normalize_ioc(ioc_type: &str, raw_value: &str) -> ApiResult<(String, String)> {
    let kind = ioc_type.trim().to_ascii_lowercase();
    let val = raw_value.trim();

    if val.is_empty() || val.len() > MAX_IOC_VALUE_LEN || val.chars().any(char::is_control) {
        return Err(ApiError::BadRequest(
            "IOC value must be non-empty, <= 2048 characters, and contain no control characters"
                .to_string(),
        ));
    }

    match kind.as_str() {
        "ip" => {
            let ip: IpAddr = val
                .parse()
                .map_err(|_| ApiError::BadRequest(format!("Invalid IP address IOC '{val}'")))?;
            Ok((kind, ip.to_string()))
        }
        "domain" => {
            let domain = val.trim_end_matches('.').to_ascii_lowercase();
            if domain.is_empty()
                || domain.contains('/')
                || domain.contains('?')
                || domain.contains('#')
                || domain.chars().any(char::is_whitespace)
            {
                return Err(ApiError::BadRequest(format!("Invalid domain IOC '{val}'")));
            }
            Ok((kind, domain))
        }
        "url" => Ok((kind, val.to_string())),
        "hash" => {
            if !matches!(val.len(), 32 | 40 | 64) || !val.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(ApiError::BadRequest(format!(
                    "Invalid hash IOC '{val}'; expected 32 (MD5), 40 (SHA-1), or 64 (SHA-256) hex characters"
                )));
            }
            Ok((kind, val.to_ascii_lowercase()))
        }
        _ => Err(ApiError::BadRequest(format!(
            "Unsupported ioc_type '{kind}'; expected 'ip', 'domain', 'url', or 'hash'"
        ))),
    }
}

fn lookup_local_badlist_ioc(
    state: &AppState,
    ioc_type: &str,
    value: &str,
) -> ApiResult<Option<BadlistEntry>> {
    let found = match ioc_type {
        "hash" => {
            let by_hash = match value.len() {
                64 => state.db().find_badlist_by_hash(Some(value), None, None)?,
                40 => state.db().find_badlist_by_hash(None, Some(value), None)?,
                32 => state.db().find_badlist_by_hash(None, None, Some(value))?,
                _ => None,
            };
            if by_hash.is_some() {
                by_hash
            } else {
                state.db().get_badlist(value)?.filter(|entry| entry.enabled)
            }
        }
        "ip" => state.db().find_badlist_by_tag("network.static.ip", value)?,
        "domain" => state
            .db()
            .find_badlist_by_tag("network.static.domain", value)?,
        "url" => state
            .db()
            .find_badlist_by_tag("network.static.uri", value)?,
        _ => None,
    };
    Ok(found)
}

/// `GET /api/v4/intel/metadefender/status` — Live sanitized MetaDefender Cloud v4 license
/// & quota telemetry (cached 60s; zero network traffic when unconfigured).
pub async fn metadefender_status(
    State(state): State<AppState>,
    AuthUser(_user): AuthUser,
) -> ApiResult<ApiJson<MetaDefenderStatusSnapshot>> {
    let Some(api_key) = resolve_metadefender_api_key() else {
        return ok(MetaDefenderStatusSnapshot {
            configured: false,
            reachable: false,
            license_type: "unconfigured".to_string(),
            paid_user: false,
            enforce_private_scan: false,
            time_interval: "daily".to_string(),
            max_upload_file_size_mb: 0,
            reputation: MetaDefenderQuotaBucket::default(),
            prevention: MetaDefenderQuotaBucket::default(),
            sandbox: MetaDefenderQuotaBucket::default(),
            feed: MetaDefenderQuotaBucket::default(),
            threat_intel_search: MetaDefenderQuotaBucket::default(),
            error: None,
            checked_at: Utc::now(),
        });
    };

    if let Some(cached_val) = state.db().get_intel_cache(METADEFENDER_STATUS_CACHE_KEY)? {
        if let Ok(snapshot) = serde_json::from_value::<MetaDefenderStatusSnapshot>(cached_val) {
            return ok(snapshot);
        }
    }

    let base_url = resolve_metadefender_base_url();
    let snapshot = match fetch_metadefender_status(&api_key, &base_url).await {
        Ok(snap) => {
            if let Ok(val) = serde_json::to_value(&snap) {
                let _ = state.db().put_intel_cache(
                    METADEFENDER_STATUS_CACHE_KEY,
                    "metadefender",
                    METADEFENDER_STATUS_TTL_SECS,
                    &val,
                );
            }
            snap
        }
        Err(err) => MetaDefenderStatusSnapshot {
            configured: true,
            reachable: false,
            license_type: "unknown".to_string(),
            paid_user: false,
            enforce_private_scan: false,
            time_interval: "daily".to_string(),
            max_upload_file_size_mb: 0,
            reputation: MetaDefenderQuotaBucket::default(),
            prevention: MetaDefenderQuotaBucket::default(),
            sandbox: MetaDefenderQuotaBucket::default(),
            feed: MetaDefenderQuotaBucket::default(),
            threat_intel_search: MetaDefenderQuotaBucket::default(),
            error: Some(format!("MetaDefender status check failed: {err}")),
            checked_at: Utc::now(),
        },
    };

    ok(snapshot)
}

/// Shared IOC lookup helper used by both `POST /api/v4/intel/ioc` and MCP `enrich_ioc`.
pub(crate) async fn lookup_ioc_inner(
    state: &AppState,
    user: &gantry_models::User,
    raw_ioc_type: &str,
    raw_value: &str,
    classification_opt: Option<&str>,
) -> ApiResult<IocReputationResult> {
    let (ioc_type, value) = validate_and_normalize_ioc(raw_ioc_type, raw_value)?;

    let raw_classification = classification_opt
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("TLP:CLEAR");
    let classification = state
        .markings()
        .normalize_classification(raw_classification, true)
        .unwrap_or_else(|_| raw_classification.to_string());

    // Enforce TLP:RED / TLP:AMBER+STRICT guardrail immediately with zero network traffic.
    if is_tlp_red(&classification) {
        return Ok(IocReputationResult {
            ioc_type,
            value,
            provider: "tlp_guardrail".to_string(),
            detected_by: 0,
            total_sources: 0,
            verdict: "blocked_tlp".to_string(),
            categories: Vec::new(),
            cached: false,
            raw_summary: json!({
                "blocked": true,
                "classification": classification,
                "reason": "Outbound IOC lookup blocked by TLP:RED / TLP:AMBER+STRICT guardrail",
            }),
        });
    }

    // 1. Check local TTL intel cache first (protects external API quota).
    let cache_key = format!("ioc:{ioc_type}:{value}");
    if let Some(cached_val) = state.db().get_intel_cache(&cache_key)? {
        if let Ok(mut cached_res) = serde_json::from_value::<IocReputationResult>(cached_val) {
            cached_res.cached = true;
            return Ok(cached_res);
        }
    }

    // 2. Check local Badlist so IOC lookups work fully offline (e.g. after MalwareBazaar/ThreatFox import).
    if let Some(entry) = lookup_local_badlist_ioc(state, &ioc_type, &value)? {
        if state.ensure_accessible(user, &entry.classification).is_ok() {
            let source_count = entry.sources.len().max(1) as u64;
            let categories: Vec<String> = entry
                .sources
                .iter()
                .flat_map(|s| s.reason.iter().cloned())
                .collect();
            let sources: Vec<String> = entry.sources.iter().map(|s| s.name.clone()).collect();

            return Ok(IocReputationResult {
                ioc_type,
                value,
                provider: "local_badlist".to_string(),
                detected_by: source_count,
                total_sources: source_count,
                verdict: "malicious".to_string(),
                categories,
                cached: false,
                raw_summary: json!({
                    "badlist_id": entry.id,
                    "sources": sources,
                    "classification": entry.classification,
                }),
            });
        }
    }

    // 3. Query MetaDefender Cloud v4 if an API key is configured.
    if let Some(api_key) = resolve_metadefender_api_key() {
        let base_url = resolve_metadefender_base_url();
        let result =
            lookup_metadefender_ioc(&api_key, &base_url, &ioc_type, &value, &classification)
                .await
                .map_err(|e| ApiError::Internal(format!("MetaDefender IOC lookup failed: {e}")))?;

        if result.verdict != "blocked_tlp" {
            let ttl_secs = if result.verdict == "unknown" {
                IOC_CACHE_TTL_UNKNOWN_SECS
            } else {
                IOC_CACHE_TTL_KNOWN_SECS
            };
            if let Ok(val) = serde_json::to_value(&result) {
                let _ = state
                    .db()
                    .put_intel_cache(&cache_key, "metadefender", ttl_secs, &val);
            }
        }

        return Ok(result);
    }

    // 4. Offline fallback when neither local Badlist nor MetaDefender matched.
    Ok(IocReputationResult {
        ioc_type,
        value,
        provider: "local_badlist".to_string(),
        detected_by: 0,
        total_sources: 1,
        verdict: "unknown".to_string(),
        categories: Vec::new(),
        cached: false,
        raw_summary: json!({
            "local_badlist_match": false,
            "metadefender_configured": false,
        }),
    })
}

/// `POST /api/v4/intel/ioc` — Cached IOC reputation lookup across local Badlist
/// and optional OPSWAT MetaDefender Cloud v4, enforcing TLP:RED fail-closed guardrails.
pub async fn lookup_ioc(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Json(body): Json<IocLookupRequest>,
) -> ApiResult<ApiJson<IocReputationResult>> {
    let res = lookup_ioc_inner(
        &state,
        &user,
        &body.ioc_type,
        &body.value,
        body.classification.as_deref(),
    )
    .await?;
    ok(res)
}
