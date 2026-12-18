use std::collections::BTreeMap;
use std::path::{Path as StdPath, PathBuf};

use axum::body::{Body, Bytes};
use axum::extract::{FromRequest, FromRequestParts, Multipart, Path, Query, Request, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, PRAGMA,
    X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::Response;
use axum::Json;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use chrono::{Duration, Utc};
use gantry_core::{
    deliver_status_callback, evaluate_directional_transfer, evaluate_gatekeeper,
    resolve_confined_transfer_dir, validate_callback_url, GatekeeperEvalOutput, IngressOptions,
    PersistMode,
};
use gantry_models::{
    check_separation_of_duties, user_can_approve, user_can_audit, ApiEnvelope, ApprovalDecision,
    CdrOutcome, CdrPolicy, DirectionalEvalResult, DirectionalPolicy, DirectoryConfig,
    ExternalShare, GatekeeperProfile, MfaStatusResponse, ProcessingResultCode, QuarantineReason,
    QuarantineStatus, ShareMode, ShareUploadedFile, SsoProviderConfig, TransferConnector,
    TransferDirection, TransferQuarantineItem, User,
};
use gantry_services::dlp::DlpPolicy;
use gantry_store::{hash_password, verify_password, BlobStore, OidcStateRecord, UserMfaRecord};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::auth::{extract_session_cookie, AdminUser, AuthUser};
use crate::enterprise_auth;
use crate::error::{ApiError, ApiResult};
use crate::response::{ok, ApiJson};
use crate::state::AppState;

const BUILTIN_DIRECTIONAL_POLICY_NAMES: [&str; 3] = [
    "one-way-low-to-high",
    "bidirectional-controlled",
    "external-exchange",
];
const DEFAULT_INLINE_SCAN_LIMIT_BYTES: usize = 10 * 1024 * 1024;
const IDEMPOTENCY_TTL_SECS: i64 = 86_400;
const MAX_IDEMPOTENCY_KEY_LEN: usize = 128;
const MAX_CONNECTOR_SWEEP_FILES: usize = 32;
const DEFAULT_SHARE_EXPIRY_HOURS: u32 = 72;
const MAX_SHARE_EXPIRY_HOURS: u32 = 24 * 365;
const OIDC_STATE_TTL_MINS: i64 = 10;
const TOTP_ISSUER: &str = "Gantry";
const MAX_SHARE_PASSPHRASE_FAILURES: u32 = 10;
const MAX_MFA_DISABLE_ATTEMPTS: u32 = 5;

// ============================================================================
// Shared Helpers
// ============================================================================

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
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

fn validate_sha256_hex(raw: &str) -> ApiResult<String> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.len() != 64 || !lower.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ApiError::BadRequest(format!(
            "Invalid SHA-256 digest: '{raw}'"
        )));
    }
    Ok(lower)
}

fn is_builtin_directional_policy_name(name: &str) -> bool {
    BUILTIN_DIRECTIONAL_POLICY_NAMES
        .iter()
        .any(|b| b.eq_ignore_ascii_case(name))
}

fn builtin_directional_preset(name: &str) -> Option<DirectionalPolicy> {
    match name.trim().to_ascii_lowercase().as_str() {
        "one-way-low-to-high" => Some(DirectionalPolicy::preset_one_way_low_to_high()),
        "bidirectional-controlled" => Some(DirectionalPolicy::preset_bidirectional_controlled()),
        "external-exchange" => Some(DirectionalPolicy::preset_external_exchange()),
        _ => None,
    }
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

fn resolve_gatekeeper_profile(state: &AppState, name: &str) -> ApiResult<GatekeeperProfile> {
    let trimmed = name.trim();
    let effective = if trimmed.is_empty() {
        "default"
    } else {
        trimmed
    };
    if let Some(found) = state.db().get_gatekeeper_profile(effective)? {
        return Ok(found);
    }
    if let Some(preset) = builtin_profile_preset(effective) {
        return Ok(preset);
    }
    Err(ApiError::NotFound(format!(
        "Gatekeeper profile '{effective}' not found"
    )))
}

fn resolve_directional_policy(state: &AppState, name: &str) -> ApiResult<DirectionalPolicy> {
    let trimmed = name.trim();
    let effective = if trimmed.is_empty() {
        "bidirectional-controlled"
    } else {
        trimmed
    };
    if let Some(found) = state.db().get_directional_policy(effective)? {
        return Ok(found);
    }
    if let Some(preset) = builtin_directional_preset(effective) {
        return Ok(preset);
    }
    Err(ApiError::NotFound(format!(
        "Directional policy '{effective}' not found"
    )))
}

fn resolve_cdr_policy(state: &AppState, name: &str) -> ApiResult<CdrPolicy> {
    let trimmed = name.trim();
    let effective = if trimmed.is_empty() {
        "default"
    } else {
        trimmed
    };
    Ok(state
        .db()
        .get_cdr_policy(effective)?
        .or_else(|| builtin_cdr_preset(effective))
        .unwrap_or_else(CdrPolicy::preset_default))
}

fn resolve_dlp_policy(state: &AppState, name: &str) -> ApiResult<DlpPolicy> {
    let trimmed = name.trim();
    let effective = if trimmed.is_empty() {
        "default"
    } else {
        trimmed
    };
    if let Some(val) = state.db().get_dlp_policy_json(effective)? {
        if let Ok(parsed) = serde_json::from_value::<DlpPolicy>(val) {
            return Ok(parsed);
        }
    }
    Ok(DlpPolicy::from_mode(effective))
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

fn extract_idempotency_key(req: &Request) -> ApiResult<Option<String>> {
    let Some(raw) = req.headers().get("idempotency-key") else {
        return Ok(None);
    };
    let text = raw.to_str().map_err(|_| {
        ApiError::BadRequest("Idempotency-Key header must be valid ASCII".to_string())
    })?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_IDEMPOTENCY_KEY_LEN {
        return Err(ApiError::BadRequest(format!(
            "Idempotency-Key must be at most {MAX_IDEMPOTENCY_KEY_LEN} characters"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(ApiError::BadRequest(
            "Idempotency-Key must not contain control characters".to_string(),
        ));
    }
    Ok(Some(trimmed.to_string()))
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
        let cleaned: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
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

fn sanitize_download_name(raw: &str) -> String {
    let base = StdPath::new(raw)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(raw);
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('.');
    if trimmed.is_empty() {
        "download.bin".to_string()
    } else {
        trimmed.to_string()
    }
}

fn build_download_response(bytes: Vec<u8>, filename: &str) -> Response {
    let safe_name = sanitize_download_name(filename);
    let mut resp = Response::new(Body::from(bytes));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(cd) = HeaderValue::from_str(&format!("attachment; filename=\"{safe_name}\"")) {
        resp.headers_mut().insert(CONTENT_DISPOSITION, cd);
    }
    resp.headers_mut()
        .insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    resp.headers_mut().insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; sandbox"),
    );
    resp
}

fn resolve_data_dir(state: &AppState) -> PathBuf {
    let fs_root = state.filestore().root();
    if fs_root.file_name().and_then(|n| n.to_str()) == Some("filestore") {
        if let Some(parent) = fs_root.parent() {
            return parent.to_path_buf();
        }
    }
    fs_root.to_path_buf()
}

fn can_view_quarantine_item(user: &User, item: &TransferQuarantineItem) -> bool {
    user_can_approve(user)
        || user_can_audit(user)
        || item.submitter.eq_ignore_ascii_case(&user.username)
}

fn compute_transfer_request_hash(parts: &[&str]) -> String {
    let mut hasher = Sha256::new();
    for (idx, part) in parts.iter().enumerate() {
        if idx > 0 {
            hasher.update([0u8]);
        }
        hasher.update(part.as_bytes());
    }
    hex::encode(hasher.finalize())
}

fn push_unique_reason(reasons: &mut Vec<QuarantineReason>, reason: QuarantineReason) {
    if !reasons.contains(&reason) {
        reasons.push(reason);
    }
}

fn collect_quarantine_reasons(
    gk_eval: &GatekeeperEvalOutput,
    dir_eval: Option<&DirectionalEvalResult>,
    urgent: bool,
    urgent_justification: Option<&str>,
) -> (Vec<QuarantineReason>, Vec<String>) {
    let mut reasons = Vec::new();
    let mut details = Vec::new();

    if let Some(dir) = dir_eval {
        if dir.requires_human_approval {
            if dir.direction == TransferDirection::HighToLow {
                push_unique_reason(&mut reasons, QuarantineReason::HighToLowRelease);
            } else {
                push_unique_reason(&mut reasons, QuarantineReason::ManualHold);
            }
        }
        if !dir.allowed {
            push_unique_reason(&mut reasons, QuarantineReason::DirectionalBlocked);
        }
        details.extend(dir.reasons.iter().cloned());
    }

    for stage in &gk_eval.decision.stages {
        match (stage.stage.as_str(), stage.status.as_str()) {
            ("true_type", "blocked") => {
                push_unique_reason(&mut reasons, QuarantineReason::TypeMismatch);
            }
            ("malware_scan", "blocked" | "quarantined") => {
                push_unique_reason(&mut reasons, QuarantineReason::ThreatScoreExceeded);
            }
            ("proactive_dlp", "blocked") => {
                push_unique_reason(&mut reasons, QuarantineReason::DlpViolation);
            }
            ("vuln_sbom", "blocked") => {
                push_unique_reason(&mut reasons, QuarantineReason::CveGateBlocked);
            }
            _ => {}
        }
    }

    if let Some(ref cdr) = gk_eval.cdr_report {
        let is_encrypted = cdr.result_code == ProcessingResultCode::EncryptedArchive.code()
            || cdr.result_code == ProcessingResultCode::PasswordProtectedDocument.code();
        if is_encrypted && !gk_eval.decision.allowed {
            push_unique_reason(&mut reasons, QuarantineReason::EncryptedArchive);
        }
        if cdr.outcome == CdrOutcome::Disallowed {
            push_unique_reason(&mut reasons, QuarantineReason::CdrDisallowed);
        }
        if cdr.outcome == CdrOutcome::Unsupported && !gk_eval.decision.allowed {
            push_unique_reason(&mut reasons, QuarantineReason::UnsupportedFileType);
        }
    }

    for reason in &gk_eval.decision.blocked_reasons {
        if !details.contains(reason) {
            details.push(reason.clone());
        }
    }

    if urgent {
        push_unique_reason(&mut reasons, QuarantineReason::ManualHold);
        let detail = urgent_justification
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|j| format!("Urgent transfer flagged for expedited review: {j}"))
            .unwrap_or_else(|| "Urgent transfer flagged for expedited human review".to_string());
        details.push(detail);
    }

    (reasons, details)
}

/// Council H6: CDR gate passes ONLY when CDR actually ran and returned `Clean` or `Sanitised`.
/// Unsupported formats hold for human review when `require_cdr_before_release` is enabled.
fn is_cdr_clean_or_sanitized(gk_eval: &GatekeeperEvalOutput) -> bool {
    gk_eval
        .cdr_report
        .as_ref()
        .is_some_and(|rep| matches!(rep.outcome, CdrOutcome::Clean | CdrOutcome::Sanitised))
}

/// Council H6: DLP gate fails closed when DLP did not run (`None`) or detected any matches
/// (even in detect-only mode) or blocked the payload.
fn is_dlp_blocked(gk_eval: &GatekeeperEvalOutput) -> bool {
    match gk_eval.dlp_report.as_ref() {
        Some(rep) => rep.blocked || rep.total_matches > 0 || !rep.findings.is_empty(),
        None => true,
    }
}

fn ensure_disjoint_non_nested_dirs(
    watch_dir: &StdPath,
    output_dir: &StdPath,
    quarantine_dir: &StdPath,
) -> ApiResult<()> {
    let pairs = [
        ("watch_subdir", watch_dir, "output_subdir", output_dir),
        (
            "watch_subdir",
            watch_dir,
            "quarantine_subdir",
            quarantine_dir,
        ),
        (
            "output_subdir",
            output_dir,
            "quarantine_subdir",
            quarantine_dir,
        ),
    ];
    for (name_a, a, name_b, b) in pairs {
        if a == b || a.starts_with(b) || b.starts_with(a) {
            return Err(ApiError::BadRequest(format!(
                "{name_a} and {name_b} must be distinct and non-nested directories"
            )));
        }
    }
    Ok(())
}

/// Council H5: Open a connector source file without following symlinks (`O_NOFOLLOW` on Unix),
/// verify `fstat` metadata on the open file descriptor (regular file, bounded size), and read
/// strictly up to `max_size + 1` bytes so a symlink swap cannot read arbitrary server files.
fn read_connector_file_nofollow(path: &StdPath, max_size: u64) -> Result<Vec<u8>, String> {
    use std::io::Read as _;

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("Failed opening file safely: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Failed inspecting open file metadata: {e}"))?;
    if !meta.file_type().is_file() {
        return Err("Target path is not a regular file".to_string());
    }
    if meta.len() == 0 || meta.len() > max_size {
        return Err(format!(
            "File size {} bytes outside allowed bounds (1..={max_size})",
            meta.len()
        ));
    }
    let mut buf = Vec::with_capacity((meta.len() as usize).min(64 * 1024));
    file.take(max_size.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed reading file bytes: {e}"))?;
    if buf.is_empty() || (buf.len() as u64) > max_size {
        return Err(format!(
            "File size {} bytes outside allowed bounds (1..={max_size})",
            buf.len()
        ));
    }
    Ok(buf)
}

async fn write_file_atomic_in_dir(
    dir: &StdPath,
    filename: &str,
    bytes: &[u8],
) -> Result<PathBuf, String> {
    let dest = dir.join(filename);
    if tokio::fs::symlink_metadata(&dest)
        .await
        .is_ok_and(|m| m.file_type().is_symlink())
    {
        return Err(format!(
            "Refusing to overwrite symlink at '{}'",
            dest.display()
        ));
    }
    let tmp_name = format!(".tmp-{}-{filename}", Uuid::new_v4().simple());
    let tmp_path = dir.join(&tmp_name);
    tokio::fs::write(&tmp_path, bytes)
        .await
        .map_err(|e| format!("Failed writing temp output file: {e}"))?;
    if let Err(err) = tokio::fs::rename(&tmp_path, &dest).await {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(format!("Failed finalizing output file: {err}"));
    }
    Ok(dest)
}

fn spawn_callback_delivery(
    callback_url: Option<String>,
    signing_secret: Option<String>,
    payload: Value,
) {
    let Some(url) = callback_url
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty())
    else {
        return;
    };
    tokio::spawn(async move {
        if let Err(err) = deliver_status_callback(&url, signing_secret.as_deref(), &payload).await {
            tracing::warn!(
                callback_url = %url,
                error = %err,
                "transfer status callback delivery failed"
            );
        }
    });
}

/// Council C2: Minimize callback payload to non-sensitive status metadata (no attacker-controlled
/// filename, classification, or quarantine reason strings that could act as a high->low covert channel).
fn build_transfer_callback_payload(
    event: &str,
    item: &TransferQuarantineItem,
    released: bool,
) -> Value {
    json!({
        "event": event,
        "transfer_id": item.id,
        "status": item.status,
        "released": released,
        "direction": item.direction,
        "updated_at": item.updated_at,
    })
}

fn validate_share_access(share: &ExternalShare) -> ApiResult<()> {
    if share.revoked {
        return Err(ApiError::Forbidden(
            "Share link has been revoked".to_string(),
        ));
    }
    if Utc::now() >= share.expires_at {
        return Err(ApiError::Forbidden("Share link has expired".to_string()));
    }
    if share.max_uses.is_some_and(|limit| share.use_count >= limit) {
        return Err(ApiError::Forbidden(
            "Share link usage limit has been reached".to_string(),
        ));
    }
    Ok(())
}

fn ok_no_store<T: Serialize>(data: T) -> ApiResult<Response> {
    let envelope = ApiEnvelope::with_status(StatusCode::OK.as_u16(), data, "");
    let body = serde_json::to_string(&envelope)?;
    let mut resp = Response::new(Body::from(body));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp.headers_mut().insert(
        CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, must-revalidate"),
    );
    resp.headers_mut()
        .insert(PRAGMA, HeaderValue::from_static("no-cache"));
    Ok(resp)
}

async fn verify_share_passphrase(
    state: &AppState,
    share: &ExternalShare,
    headers: &HeaderMap,
) -> ApiResult<()> {
    if !share.has_passphrase {
        return Ok(());
    }
    let provided = headers
        .get("x-share-passphrase")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError::Unauthorized(
                "This share link requires a valid X-Share-Passphrase header".to_string(),
            )
        })?
        .to_string();

    let Some(hash) = share.passphrase_hash.clone() else {
        return Err(ApiError::Unauthorized(
            "Invalid share passphrase".to_string(),
        ));
    };

    // Council M2: Offload Argon2 verification onto the blocking threadpool so bad passphrase
    // floods cannot starve Tokio async workers, and track persistent failures with auto-lockout.
    let valid = tokio::task::spawn_blocking(move || verify_password(&provided, &hash))
        .await
        .map_err(|e| ApiError::Internal(format!("Passphrase verification task failed: {e}")))?;

    if !valid {
        let auto_revoked = state
            .db()
            .record_share_passphrase_failure(&share.id, MAX_SHARE_PASSPHRASE_FAILURES)?;
        if auto_revoked {
            let _ = state.db().append_audit_log(
                &format!("external:{}", share.entity_name),
                "share.passphrase_lockout",
                &share.id,
                "revoked",
                json!({
                    "entity_name": share.entity_name,
                    "max_attempts": MAX_SHARE_PASSPHRASE_FAILURES,
                }),
            );
            return Err(ApiError::Forbidden(
                "Share link has been revoked after repeated failed passphrase attempts".to_string(),
            ));
        }
        return Err(ApiError::Unauthorized(
            "Invalid share passphrase".to_string(),
        ));
    }
    Ok(())
}

// ============================================================================
// 1. Directional Cross-Domain Policies
// ============================================================================

/// Merge built-in directional policy presets with persisted custom overrides.
pub fn merged_directional_policies(state: &AppState) -> ApiResult<Vec<DirectionalPolicy>> {
    let mut by_name: BTreeMap<String, DirectionalPolicy> = BTreeMap::new();
    for preset in DirectionalPolicy::builtins() {
        by_name.insert(preset.name.clone(), preset);
    }
    for stored in state.db().list_directional_policies()? {
        by_name.insert(stored.name.clone(), stored);
    }

    let mut items = Vec::with_capacity(by_name.len());
    for builtin in BUILTIN_DIRECTIONAL_POLICY_NAMES {
        if let Some(p) = by_name.remove(builtin) {
            items.push(p);
        }
    }
    items.extend(by_name.into_values());
    Ok(items)
}

/// `GET /api/v4/transfer/policy` — List built-in and custom directional cross-domain policies.
pub async fn list_directional_policies(
    State(state): State<AppState>,
    AuthUser(_u): AuthUser,
) -> ApiResult<ApiJson<Value>> {
    let items = merged_directional_policies(&state)?;
    let total = items.len();
    ok(json!({
        "items": items,
        "total": total,
    }))
}

/// `PUT /api/v4/transfer/policy/{name}` — Create or update a directional policy (Admin only).
pub async fn put_directional_policy(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(name): Path<String>,
    Json(mut policy): Json<DirectionalPolicy>,
) -> ApiResult<ApiJson<DirectionalPolicy>> {
    let normalized_name =
        validate_identifier_name(&name, "Directional policy")?.to_ascii_lowercase();
    let is_builtin = is_builtin_directional_policy_name(&normalized_name);
    if normalized_name == "one-way-low-to-high"
        && (policy.allow_high_to_low || policy.allow_urgent_override)
    {
        return Err(ApiError::BadRequest(
            "Built-in 'one-way-low-to-high' diode policy cannot enable high-to-low release or urgent_override"
                .to_string(),
        ));
    }
    policy.name = normalized_name;
    policy.is_builtin = is_builtin;
    policy.description = policy.description.trim().to_string();
    policy.source_domain = policy.source_domain.trim().to_string();
    policy.target_domain = policy.target_domain.trim().to_string();
    policy.max_target_classification = policy.max_target_classification.trim().to_string();
    // Council M4: Validate max_target_classification on save if non-empty.
    if !policy.max_target_classification.is_empty() {
        policy.max_target_classification = state
            .markings()
            .normalize_classification(&policy.max_target_classification, true)
            .map_err(|e| ApiError::BadRequest(format!("Invalid max_target_classification: {e}")))?;
    }
    policy.updated_at = Utc::now();

    state.db().put_directional_policy(&policy)?;
    let _ = state.db().append_audit_log(
        &admin.username,
        "directional_policy.save",
        &policy.name,
        "success",
        json!({
            "is_builtin": policy.is_builtin,
            "source_domain": policy.source_domain,
            "target_domain": policy.target_domain,
            "allow_low_to_high": policy.allow_low_to_high,
            "allow_high_to_low": policy.allow_high_to_low,
            "require_human_approval_high_to_low": policy.require_human_approval_high_to_low,
            "require_cdr_before_release": policy.require_cdr_before_release,
            "require_dlp_clean": policy.require_dlp_clean,
        }),
    );

    ok(policy)
}

/// `DELETE /api/v4/transfer/policy/{name}` — Delete a custom directional policy (Admin only).
pub async fn delete_directional_policy(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(name): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let trimmed = name.trim();
    let deleted = state.db().delete_directional_policy(trimmed)?;
    let _ = state.db().append_audit_log(
        &admin.username,
        "directional_policy.delete",
        trimmed,
        "success",
        json!({ "deleted": deleted }),
    );
    ok(json!({
        "deleted": deleted,
        "name": trimmed,
    }))
}

// ============================================================================
// 2. Controlled Transfer Submission
// ============================================================================

/// Query parameters for `POST /api/v4/transfer/submit`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct SubmitTransferQuery {
    #[serde(default)]
    pub filename: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub policy: Option<String>,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub source_domain: Option<String>,
    #[serde(default)]
    pub target_domain: Option<String>,
    #[serde(default)]
    pub classification: Option<String>,
    #[serde(default)]
    pub target_classification: Option<String>,
    #[serde(default)]
    pub urgent: Option<bool>,
    #[serde(default)]
    pub urgent_justification: Option<String>,
    #[serde(default)]
    pub callback_url: Option<String>,
    #[serde(default)]
    pub retention_days: Option<u32>,
    #[serde(default)]
    pub retention_purpose: Option<String>,
    #[serde(default)]
    pub run_scan: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
struct SubmitTransferJsonBody {
    #[serde(default)]
    filename: Option<String>,
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    content_base64: Option<String>,
    #[serde(default)]
    policy: Option<String>,
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    source_domain: Option<String>,
    #[serde(default)]
    target_domain: Option<String>,
    #[serde(default)]
    classification: Option<String>,
    #[serde(default)]
    target_classification: Option<String>,
    #[serde(default)]
    urgent: Option<bool>,
    #[serde(default)]
    urgent_justification: Option<String>,
    #[serde(default)]
    callback_url: Option<String>,
    #[serde(default)]
    retention_days: Option<u32>,
    #[serde(default)]
    retention_purpose: Option<String>,
    #[serde(default)]
    run_scan: Option<bool>,
}

/// `POST /api/v4/transfer/submit` — Submit a controlled cross-domain transfer with optional
/// `Idempotency-Key`, directional policy enforcement, Gatekeeper evaluation, quarantine hold,
/// and HMAC-signed webhook callback delivery.
pub async fn submit_transfer(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Query(query): Query<SubmitTransferQuery>,
    req: Request,
) -> ApiResult<Response> {
    let idempotency_key = extract_idempotency_key(&req)?;
    let content_type = request_content_type(&req);
    let hdr_filename = header_filename(&req);

    let mut filename = non_empty(query.filename)
        .or_else(|| non_empty(query.name))
        .or(hdr_filename);
    let mut policy_name = non_empty(query.policy);
    let mut profile_name = non_empty(query.profile);
    let mut source_domain = non_empty(query.source_domain);
    let mut target_domain = non_empty(query.target_domain);
    let mut classification_raw = non_empty(query.classification);
    let mut target_classification_raw = non_empty(query.target_classification);
    let mut urgent = query.urgent;
    let mut urgent_justification = non_empty(query.urgent_justification);
    let mut callback_url = non_empty(query.callback_url);
    let mut retention_days = query.retention_days;
    let mut retention_purpose = non_empty(query.retention_purpose);
    let mut run_scan = query.run_scan;

    let bytes: Vec<u8> = if content_type.starts_with("multipart/form-data") {
        let mut multipart = Multipart::from_request(req, &state).await.map_err(|e| {
            ApiError::BadRequest(format!("Invalid multipart transfer payload: {e}"))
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
                    "filename" | "name" if filename.is_none() => {
                        filename = Some(trimmed.to_string());
                    }
                    "policy" if policy_name.is_none() => {
                        policy_name = Some(trimmed.to_string());
                    }
                    "profile" if profile_name.is_none() => {
                        profile_name = Some(trimmed.to_string());
                    }
                    "source_domain" if source_domain.is_none() => {
                        source_domain = Some(trimmed.to_string());
                    }
                    "target_domain" if target_domain.is_none() => {
                        target_domain = Some(trimmed.to_string());
                    }
                    "classification" if classification_raw.is_none() => {
                        classification_raw = Some(trimmed.to_string());
                    }
                    "target_classification" if target_classification_raw.is_none() => {
                        target_classification_raw = Some(trimmed.to_string());
                    }
                    "urgent" if urgent.is_none() => {
                        urgent = parse_bool_str(trimmed);
                    }
                    "urgent_justification" if urgent_justification.is_none() => {
                        urgent_justification = Some(trimmed.to_string());
                    }
                    "callback_url" if callback_url.is_none() => {
                        callback_url = Some(trimmed.to_string());
                    }
                    "retention_days" if retention_days.is_none() => {
                        retention_days = trimmed.parse::<u32>().ok();
                    }
                    "retention_purpose" if retention_purpose.is_none() => {
                        retention_purpose = Some(trimmed.to_string());
                    }
                    "run_scan" | "scan_threat" if run_scan.is_none() => {
                        run_scan = parse_bool_str(trimmed);
                    }
                    _ => {}
                }
            }
        }

        let Some((part_name, data)) = uploaded else {
            return Err(ApiError::BadRequest(
                "Multipart transfer request requires a `bin` or `file` part".to_string(),
            ));
        };
        if filename.is_none() {
            filename = non_empty(part_name);
        }
        data
    } else if content_type.starts_with("application/json") {
        let raw = Bytes::from_request(req, &state)
            .await
            .map_err(|e| ApiError::BadRequest(format!("Failed reading JSON transfer body: {e}")))?;
        let body: SubmitTransferJsonBody = serde_json::from_slice(&raw)?;
        if filename.is_none() {
            filename = non_empty(body.filename);
        }
        if policy_name.is_none() {
            policy_name = non_empty(body.policy);
        }
        if profile_name.is_none() {
            profile_name = non_empty(body.profile);
        }
        if source_domain.is_none() {
            source_domain = non_empty(body.source_domain);
        }
        if target_domain.is_none() {
            target_domain = non_empty(body.target_domain);
        }
        if classification_raw.is_none() {
            classification_raw = non_empty(body.classification);
        }
        if target_classification_raw.is_none() {
            target_classification_raw = non_empty(body.target_classification);
        }
        if urgent.is_none() {
            urgent = body.urgent;
        }
        if urgent_justification.is_none() {
            urgent_justification = non_empty(body.urgent_justification);
        }
        if callback_url.is_none() {
            callback_url = non_empty(body.callback_url);
        }
        if retention_days.is_none() {
            retention_days = body.retention_days;
        }
        if retention_purpose.is_none() {
            retention_purpose = non_empty(body.retention_purpose);
        }
        if run_scan.is_none() {
            run_scan = body.run_scan;
        }
        decode_json_bytes(body.content, body.content_base64, "transfer")?
    } else {
        let raw = Bytes::from_request(req, &state)
            .await
            .map_err(|e| ApiError::BadRequest(format!("Failed reading transfer body: {e}")))?;
        raw.to_vec()
    };

    ensure_payload_bounds(&state, &bytes, "Transfer")?;

    let final_filename = filename.unwrap_or_else(|| "transfer.bin".to_string());
    let effective_policy_name = policy_name.unwrap_or_else(|| "one-way-low-to-high".to_string());
    let effective_profile_name = profile_name.unwrap_or_else(|| "default".to_string());

    let mut classification =
        state.normalize_and_check_classification(&user, classification_raw.as_deref())?;
    let orig_sha = sha256_hex(&bytes);
    // Council H2: If this exact artifact already exists in Gantry's file registry with a higher
    // classification, lift the effective source classification so a high-side user cannot relabel
    // a known classified blob down to OFFICIAL/TLP:CLEAR to bypass high-to-low controls.
    if let Some(existing_file) = state.db().get_file(&orig_sha)? {
        if let Ok(lifted) = state
            .markings()
            .max_classification(&classification, &existing_file.classification)
        {
            classification = lifted;
        }
        state.ensure_accessible(&user, &classification)?;
    }

    let target_classification = match target_classification_raw.as_deref() {
        Some(raw) => state
            .markings()
            .normalize_classification(raw, true)
            .map_err(|e| ApiError::BadRequest(format!("Invalid target_classification: {e}")))?,
        None => classification.clone(),
    };

    let urgent_str = urgent.map(|b| b.to_string()).unwrap_or_default();
    let retention_days_str = retention_days.map(|d| d.to_string()).unwrap_or_default();
    let run_scan_str = run_scan.map(|b| b.to_string()).unwrap_or_default();
    let request_hash = compute_transfer_request_hash(&[
        &user.username,
        &final_filename,
        &orig_sha,
        &effective_policy_name,
        &effective_profile_name,
        &classification,
        &target_classification,
        source_domain.as_deref().unwrap_or(""),
        target_domain.as_deref().unwrap_or(""),
        &urgent_str,
        urgent_justification.as_deref().unwrap_or(""),
        callback_url.as_deref().unwrap_or(""),
        &retention_days_str,
        retention_purpose.as_deref().unwrap_or(""),
        &run_scan_str,
    ]);

    let scoped_idem_key = idempotency_key
        .as_ref()
        .map(|k| format!("transfer:{}:{k}", user.username));
    if let Some(ref scoped_key) = scoped_idem_key {
        if !state
            .db()
            .try_claim_idempotency_key(scoped_key, &request_hash, IDEMPOTENCY_TTL_SECS)?
        {
            if let Some(existing) = state.db().get_idempotency_record(scoped_key)? {
                if existing.request_hash != request_hash {
                    return Err(ApiError::Conflict(
                        "Idempotency-Key already used with different request payload".to_string(),
                    ));
                }
                if existing.status_code == 102 {
                    return Err(ApiError::Conflict(
                        "Transfer with this Idempotency-Key is currently in progress; retry shortly"
                            .to_string(),
                    ));
                }
                // Council M1: Re-check user clearance before returning cached metadata.
                state.ensure_accessible(&user, &classification)?;
                let status = StatusCode::from_u16(existing.status_code).unwrap_or(StatusCode::OK);
                let replayed_body = match serde_json::from_str::<Value>(&existing.response_json) {
                    Ok(mut val) => {
                        if let Some(obj) =
                            val.get_mut("api_response").and_then(Value::as_object_mut)
                        {
                            obj.insert("idempotent_replay".to_string(), Value::Bool(true));
                        }
                        serde_json::to_string(&val).unwrap_or(existing.response_json)
                    }
                    Err(_) => existing.response_json,
                };
                let mut resp = Response::new(Body::from(replayed_body));
                *resp.status_mut() = status;
                resp.headers_mut()
                    .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
                resp.headers_mut().insert(
                    HeaderName::from_static("x-idempotency-replayed"),
                    HeaderValue::from_static("true"),
                );
                return Ok(resp);
            }
        }
    }

    if let Some(ref url) = callback_url {
        if let Err(err) = validate_callback_url(url) {
            if let Some(ref scoped_key) = scoped_idem_key {
                let _ = state.db().delete_idempotency_record(scoped_key);
            }
            return Err(ApiError::Forbidden(format!(
                "Transfer callback_url rejected: {err}"
            )));
        }
    }

    let profile = match resolve_gatekeeper_profile(&state, &effective_profile_name) {
        Ok(p) => p,
        Err(e) => {
            if let Some(ref k) = scoped_idem_key {
                let _ = state.db().delete_idempotency_record(k);
            }
            return Err(e);
        }
    };
    let cdr_policy = resolve_cdr_policy(&state, &profile.cdr_policy_name)?;
    let dlp_policy = resolve_dlp_policy(&state, &profile.dlp_policy_name)?;
    let dir_policy = match resolve_directional_policy(&state, &effective_policy_name) {
        Ok(p) => p,
        Err(e) => {
            if let Some(ref k) = scoped_idem_key {
                let _ = state.db().delete_idempotency_record(k);
            }
            return Err(e);
        }
    };

    state.filestore().put(&orig_sha, &bytes).await?;

    let should_scan = run_scan.unwrap_or(bytes.len() <= DEFAULT_INLINE_SCAN_LIMIT_BYTES);
    let (threat_score, scan_skipped_reason) = if should_scan {
        let opts = IngressOptions {
            filename: final_filename.clone(),
            source: Some(format!("transfer:{}", dir_policy.name)),
            classification: Some(classification.clone()),
            persist: PersistMode::Never,
            timeout_secs: 30,
            metadata: BTreeMap::new(),
        };
        let scan_event = state
            .engine
            .scan_ingress(bytes.clone(), opts, &user.username)
            .await?;
        (scan_event.scan.score, None)
    } else if bytes.len() > DEFAULT_INLINE_SCAN_LIMIT_BYTES {
        (
            0,
            Some(format!(
                "Payload ({} bytes) exceeded inline malware scan limit ({} bytes); held fail-closed for manual review",
                bytes.len(),
                DEFAULT_INLINE_SCAN_LIMIT_BYTES
            )),
        )
    } else {
        (
            0,
            Some(
                "Inline malware scan disabled by caller; held fail-closed for manual review"
                    .to_string(),
            ),
        )
    };

    let eval_bytes = bytes.clone();
    let eval_filename = final_filename.clone();
    let eval_classification = classification.clone();
    let eval_profile = profile.clone();
    let eval_cdr = cdr_policy.clone();
    let eval_dlp = dlp_policy.clone();
    let gk_eval = tokio::task::spawn_blocking(move || {
        evaluate_gatekeeper(
            &eval_bytes,
            &eval_filename,
            threat_score,
            &eval_classification,
            &eval_profile,
            &eval_cdr,
            &eval_dlp,
        )
    })
    .await
    .map_err(|e| ApiError::Internal(format!("Gatekeeper evaluation task failed: {e}")))?;

    let cdr_ok = is_cdr_clean_or_sanitized(&gk_eval);
    let dlp_blocked = is_dlp_blocked(&gk_eval);
    let dir_eval = evaluate_directional_transfer(
        state.markings(),
        &dir_policy,
        &classification,
        &target_classification,
        cdr_ok,
        dlp_blocked,
    );

    let clean_sha256 = if let Some(ref clean_bytes) = gk_eval.output_bytes {
        let sha = sha256_hex(clean_bytes);
        state.filestore().put(&sha, clean_bytes).await?;
        Some(sha)
    } else {
        None
    };

    let urgent_flag = urgent.unwrap_or(false);
    // Council H6: Fail closed whenever inline malware scanning was skipped.
    let hold_in_quarantine = !dir_eval.allowed
        || dir_eval.requires_human_approval
        || !gk_eval.decision.allowed
        || urgent_flag
        || scan_skipped_reason.is_some();
    let released = !hold_in_quarantine;

    let (mut reasons, mut reason_details) = collect_quarantine_reasons(
        &gk_eval,
        Some(&dir_eval),
        urgent_flag,
        urgent_justification.as_deref(),
    );
    if let Some(skip_msg) = scan_skipped_reason {
        push_unique_reason(&mut reasons, QuarantineReason::ManualHold);
        reason_details.push(skip_msg);
    }

    let now = Utc::now();
    let expires_at = retention_days.map(|d| now + Duration::days(i64::from(d.clamp(1, 3650))));

    let item = TransferQuarantineItem {
        id: format!("tx-{}", &Uuid::new_v4().simple().to_string()[..16]),
        filename: final_filename,
        sha256: orig_sha,
        clean_sha256,
        size: bytes.len() as u64,
        file_type: gk_eval.decision.true_type.detected_type.clone(),
        source_domain: source_domain.unwrap_or_else(|| dir_policy.source_domain.clone()),
        target_domain: target_domain.unwrap_or_else(|| dir_policy.target_domain.clone()),
        classification,
        target_classification,
        direction: dir_eval.direction,
        policy_name: dir_policy.name.clone(),
        profile_name: profile.name.clone(),
        submitter: user.username.clone(),
        sponsor: None,
        status: if released {
            QuarantineStatus::ApprovedReleased
        } else {
            QuarantineStatus::PendingReview
        },
        reasons,
        reason_details,
        urgent: urgent_flag,
        urgent_justification,
        callback_url,
        retention_purpose,
        expires_at,
        created_at: now,
        updated_at: now,
        approvals: Vec::new(),
        gatekeeper_summary: serde_json::to_value(&gk_eval.decision).unwrap_or_else(|_| json!({})),
    };

    state.db().put_quarantine_item(&item)?;
    let _ = state.db().append_audit_log(
        &user.username,
        "transfer.submit",
        &item.id,
        if released { "released" } else { "quarantined" },
        json!({
            "filename": item.filename,
            "sha256": item.sha256,
            "clean_sha256": item.clean_sha256,
            "direction": item.direction,
            "classification": item.classification,
            "target_classification": item.target_classification,
            "policy_name": item.policy_name,
            "profile_name": item.profile_name,
            "urgent": item.urgent,
            "reasons": item.reasons,
        }),
    );

    // Council C2: Hold callbacks on HighToLow transfers until a human reviewer makes a decision,
    // preventing pre-review exfiltration signals.
    if item.callback_url.is_some() && item.direction != TransferDirection::HighToLow {
        let cb_payload = build_transfer_callback_payload("transfer.submitted", &item, released);
        spawn_callback_delivery(
            item.callback_url.clone(),
            state.callback_signing_secret.clone(),
            cb_payload,
        );
    }

    let clean_base64 = if released {
        gk_eval.output_bytes.as_ref().map(|b| STANDARD.encode(b))
    } else {
        None
    };

    let cached_response_data = json!({
        "transfer": item,
        "directional": dir_eval,
        "gatekeeper": gk_eval.decision,
        "released": released,
        "clean_base64": Value::Null,
        "idempotent_replay": false,
    });
    let mut live_response_data = cached_response_data.clone();
    if let Value::Object(ref mut map) = live_response_data {
        map.insert(
            "clean_base64".to_string(),
            clean_base64.map(Value::String).unwrap_or(Value::Null),
        );
    }
    let live_envelope = ApiEnvelope::with_status(StatusCode::OK.as_u16(), live_response_data, "");
    let live_envelope_json = serde_json::to_string(&live_envelope)?;

    // Council M1: Never persist raw file bytes (`clean_base64`) inside `idempotency_keys`.
    if let Some(ref scoped_key) = scoped_idem_key {
        let cached_envelope =
            ApiEnvelope::with_status(StatusCode::OK.as_u16(), cached_response_data, "");
        if let Ok(cached_json) = serde_json::to_string(&cached_envelope) {
            let _ = state.db().put_idempotency_record(
                scoped_key,
                &request_hash,
                StatusCode::OK.as_u16(),
                &cached_json,
                IDEMPOTENCY_TTL_SECS,
            );
        }
    }

    let mut resp = Response::new(Body::from(live_envelope_json));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    Ok(resp)
}

// ============================================================================
// 3. Quarantine Queue, Separation-of-Duties Approval & Released Download
// ============================================================================

/// Query parameters for `GET /api/v4/transfer/quarantine`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct QuarantineListQuery {
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
}

/// Request payload for `POST /api/v4/transfer/quarantine/{id}/review`.
#[derive(Debug, Clone, Deserialize)]
pub struct ReviewQuarantineRequest {
    pub action: String,
    #[serde(default)]
    pub justification: String,
    #[serde(default)]
    pub urgent_override: bool,
}

/// `GET /api/v4/transfer/quarantine` — List quarantined transfers filtered by clearance and role.
pub async fn list_quarantine(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Query(q): Query<QuarantineListQuery>,
) -> ApiResult<ApiJson<Value>> {
    let all = state
        .db()
        .list_quarantine_items(q.status.as_deref(), q.limit.unwrap_or(100))?;
    let items: Vec<TransferQuarantineItem> = all
        .into_iter()
        .filter(|item| {
            state.ensure_accessible(&user, &item.classification).is_ok()
                && can_view_quarantine_item(&user, item)
        })
        .collect();
    let total = items.len();
    ok(json!({
        "items": items,
        "total": total,
    }))
}

/// `GET /api/v4/transfer/quarantine/{id}` — Fetch a single quarantined transfer item.
pub async fn get_quarantine(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<TransferQuarantineItem>> {
    let trimmed = id.trim();
    let item = state
        .db()
        .get_quarantine_item(trimmed)?
        .ok_or_else(|| ApiError::NotFound(format!("Transfer '{trimmed}' not found")))?;
    state.ensure_accessible(&user, &item.classification)?;
    if !can_view_quarantine_item(&user, &item) {
        return Err(ApiError::Forbidden(
            "Insufficient permissions to view this quarantined transfer".to_string(),
        ));
    }
    ok(item)
}

/// `POST /api/v4/transfer/quarantine/{id}/review` — Approve, reject, or remediate a quarantined
/// transfer with RBAC and strict Separation-of-Duties enforcement.
pub async fn review_quarantine(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
    Json(req): Json<ReviewQuarantineRequest>,
) -> ApiResult<ApiJson<TransferQuarantineItem>> {
    if !user_can_approve(&user) {
        return Err(ApiError::Forbidden(
            "Approver or administrator role required to review quarantined transfers".to_string(),
        ));
    }

    let trimmed = id.trim();
    let mut item = state
        .db()
        .get_quarantine_item(trimmed)?
        .ok_or_else(|| ApiError::NotFound(format!("Transfer '{trimmed}' not found")))?;

    state.ensure_accessible(&user, &item.classification)?;

    if let Err(sod_err) = check_separation_of_duties(&item.submitter, &user.username) {
        let _ = state.db().append_audit_log(
            &user.username,
            "transfer.sod_blocked",
            &item.id,
            "denied",
            json!({
                "submitter": item.submitter,
                "sponsor": item.sponsor,
                "reviewer": user.username,
                "action": req.action,
                "reason": sod_err,
            }),
        );
        return Err(ApiError::Forbidden(
            "Separation of duties violation: submitter cannot review or approve their own transfer"
                .to_string(),
        ));
    }
    // Council M1: Also enforce Separation of Duties against the sponsoring internal user who
    // created the external share dropbox or ran the watched-folder connector.
    if let Some(ref sponsor) = item.sponsor {
        if let Err(sod_err) = check_separation_of_duties(sponsor, &user.username) {
            let _ = state.db().append_audit_log(
                &user.username,
                "transfer.sod_blocked",
                &item.id,
                "denied",
                json!({
                    "submitter": item.submitter,
                    "sponsor": sponsor,
                    "reviewer": user.username,
                    "action": req.action,
                    "reason": sod_err,
                }),
            );
            return Err(ApiError::Forbidden(
                "Separation of duties violation: share or connector sponsor cannot review or approve transfers they sponsored"
                    .to_string(),
            ));
        }
    }

    let now = Utc::now();
    if item.status != QuarantineStatus::PendingReview {
        return Err(ApiError::Conflict(format!(
            "Transfer '{}' is in status '{}' and cannot be reviewed",
            item.id, item.status
        )));
    }
    // Council H4: Reject review of items already past retention expiry even before housekeeping runs.
    if item.expires_at.is_some_and(|exp| exp <= now) {
        return Err(ApiError::Conflict(format!(
            "Transfer '{}' has expired and cannot be reviewed",
            item.id
        )));
    }

    let justification = req.justification.trim();
    if justification.is_empty() {
        return Err(ApiError::BadRequest(
            "Review justification must not be empty".to_string(),
        ));
    }

    let dir_policy = resolve_directional_policy(&state, &item.policy_name)
        .unwrap_or_else(|_| DirectionalPolicy::preset_one_way_low_to_high());

    let action = req.action.trim().to_ascii_lowercase();
    let new_status = match action.as_str() {
        "approve" => {
            // Council H3: Re-enforce directional policy invariants on review. Never allow breaking
            // a unidirectional diode (`allow_high_to_low == false`) or using urgent_override when
            // forbidden by policy.
            if item.direction == TransferDirection::HighToLow && !dir_policy.allow_high_to_low {
                return Err(ApiError::Forbidden(format!(
                    "Policy '{}' prohibits high-to-low release; this unidirectional block cannot be approved",
                    dir_policy.name
                )));
            }
            if req.urgent_override && !dir_policy.allow_urgent_override {
                return Err(ApiError::Forbidden(format!(
                    "Policy '{}' does not permit urgent_override",
                    dir_policy.name
                )));
            }
            if item.reasons.contains(&QuarantineReason::DirectionalBlocked)
                && !(user.is_admin && req.urgent_override && dir_policy.allow_urgent_override)
            {
                return Err(ApiError::Forbidden(
                    "Directional-blocked transfers cannot be approved without an administrator urgent_override permitted by policy"
                        .to_string(),
                ));
            }
            // Council H1: Refuse approving raw unsanitized artifacts blocked for active malware,
            // DLP violation, CDR disallowed, or type mismatch unless explicitly overridden by admin.
            let has_active_hazard = item.reasons.iter().any(|r| {
                matches!(
                    r,
                    QuarantineReason::ThreatScoreExceeded
                        | QuarantineReason::CdrDisallowed
                        | QuarantineReason::DlpViolation
                        | QuarantineReason::TypeMismatch
                )
            });
            if item.clean_sha256.is_none()
                && has_active_hazard
                && !(user.is_admin && req.urgent_override && dir_policy.allow_urgent_override)
            {
                return Err(ApiError::Forbidden(
                    "Cannot approve hazardous transfer without a CDR-cleaned artifact (requires admin urgent_override)"
                        .to_string(),
                ));
            }
            QuarantineStatus::ApprovedReleased
        }
        "reject" => QuarantineStatus::Rejected,
        "remediate" => QuarantineStatus::Remediated,
        _ => {
            return Err(ApiError::BadRequest(
                "Review action must be one of: approve, reject, remediate".to_string(),
            ));
        }
    };

    item.status = new_status;
    item.updated_at = now;
    item.approvals.push(ApprovalDecision {
        reviewer: user.username.clone(),
        action: action.clone(),
        justification: justification.to_string(),
        urgent_override: req.urgent_override,
        decided_at: now,
    });

    // Council H4: Atomic conditional status transition prevents concurrent review/expiry clobbering.
    let transitioned =
        state
            .db()
            .transition_quarantine_item(&item.id, QuarantineStatus::PendingReview, &item)?;
    if !transitioned {
        return Err(ApiError::Conflict(format!(
            "Transfer '{}' was already reviewed or expired concurrently",
            item.id
        )));
    }
    let _ = state.db().append_audit_log(
        &user.username,
        "transfer.review",
        &item.id,
        item.status.as_str(),
        json!({
            "action": action,
            "submitter": item.submitter,
            "justification": justification,
            "urgent_override": req.urgent_override,
            "status": item.status,
        }),
    );

    if item.callback_url.is_some() {
        let released = item.status == QuarantineStatus::ApprovedReleased;
        let cb_payload = build_transfer_callback_payload("transfer.reviewed", &item, released);
        spawn_callback_delivery(
            item.callback_url.clone(),
            state.callback_signing_secret.clone(),
            cb_payload,
        );
    }

    ok(item)
}

/// `GET /api/v4/transfer/quarantine/{id}/download` — Download an approved & released transfer blob.
pub async fn download_quarantine(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let trimmed = id.trim();
    let item = state
        .db()
        .get_quarantine_item(trimmed)?
        .ok_or_else(|| ApiError::NotFound(format!("Transfer '{trimmed}' not found")))?;

    if item.status != QuarantineStatus::ApprovedReleased {
        // Unreleased items stay gated at source classification.
        state.ensure_accessible(&user, &item.classification)?;
        return Err(ApiError::Forbidden(format!(
            "Transfer '{}' cannot be downloaded while status is '{}' (must be approved_released)",
            item.id, item.status
        )));
    }
    if item.expires_at.is_some_and(|exp| exp <= Utc::now()) {
        return Err(ApiError::Forbidden(format!(
            "Transfer '{}' has expired and is no longer available for download",
            item.id
        )));
    }
    // Council M5: Approved releases are gated on target_classification so authorized low-side
    // recipients can retrieve approved high-to-low releases.
    state.ensure_accessible(&user, &item.target_classification)?;
    if !can_view_quarantine_item(&user, &item) {
        return Err(ApiError::Forbidden(
            "Insufficient permissions to download this transfer".to_string(),
        ));
    }

    // Council H1: Never silently fall back to raw unsanitized bytes on hazardous items when CDR
    // is required unless an administrator recorded an explicit urgent_override.
    let dir_policy = resolve_directional_policy(&state, &item.policy_name)
        .unwrap_or_else(|_| DirectionalPolicy::preset_one_way_low_to_high());
    let has_active_hazard = item.reasons.iter().any(|r| {
        matches!(
            r,
            QuarantineReason::ThreatScoreExceeded
                | QuarantineReason::CdrDisallowed
                | QuarantineReason::DlpViolation
                | QuarantineReason::TypeMismatch
        )
    });
    let has_override = item.approvals.iter().any(|a| a.urgent_override);
    let blob_sha = match item.clean_sha256.as_deref() {
        Some(clean) => clean,
        None if dir_policy.require_cdr_before_release
            && (has_active_hazard || item.approvals.is_empty())
            && !has_override =>
        {
            return Err(ApiError::Forbidden(
                "Transfer policy requires a CDR-cleaned artifact; raw original download is blocked"
                    .to_string(),
            ));
        }
        None => &item.sha256,
    };
    let Some(bytes) = state.filestore().get(blob_sha).await? else {
        return Err(ApiError::NotFound(format!(
            "Transfer blob '{blob_sha}' not found in filestore"
        )));
    };

    let _ = state.db().append_audit_log(
        &user.username,
        "transfer.download",
        &item.id,
        "success",
        json!({
            "filename": item.filename,
            "blob_sha256": blob_sha,
            "size": bytes.len(),
            "classification": item.target_classification,
        }),
    );

    Ok(build_download_response(bytes, &item.filename))
}

// ============================================================================
// 4. External Share Links & Entity Dropboxes (Qld CSU RFI-04142)
// ============================================================================

/// Request payload for `POST /api/v4/transfer/share`.
#[derive(Debug, Clone, Deserialize)]
pub struct CreateShareRequest {
    pub entity_name: String,
    #[serde(default)]
    pub folder_label: Option<String>,
    #[serde(default)]
    pub mode: ShareMode,
    #[serde(default)]
    pub classification: Option<String>,
    #[serde(default)]
    pub profile_name: Option<String>,
    #[serde(default)]
    pub file_sha256: Option<String>,
    #[serde(default)]
    pub filename: Option<String>,
    #[serde(default)]
    pub max_uses: Option<u32>,
    #[serde(default)]
    pub expires_in_hours: Option<u32>,
    #[serde(default)]
    pub retention_days: Option<u32>,
    #[serde(default)]
    pub retention_purpose: Option<String>,
    #[serde(default)]
    pub passphrase: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct PublicShareUploadJsonBody {
    #[serde(default)]
    filename: Option<String>,
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    content_base64: Option<String>,
}

/// `GET /api/v4/transfer/share` — List external share links visible to the authenticated user.
pub async fn list_shares(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
) -> ApiResult<ApiJson<Value>> {
    let items: Vec<ExternalShare> = state
        .db()
        .list_external_shares()?
        .into_iter()
        .filter(|share| {
            state
                .ensure_accessible(&user, &share.classification)
                .is_ok()
                && (user.is_admin
                    || share.created_by.eq_ignore_ascii_case(&user.username)
                    || user_can_audit(&user))
        })
        .collect();
    let total = items.len();
    ok(json!({
        "items": items,
        "total": total,
    }))
}

/// `POST /api/v4/transfer/share` — Create a tokenized time-limited external share or entity dropbox.
pub async fn create_share(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Json(req): Json<CreateShareRequest>,
) -> ApiResult<Response> {
    let entity_name = req.entity_name.trim().to_string();
    if entity_name.is_empty() || entity_name.len() > 128 {
        return Err(ApiError::BadRequest(
            "entity_name must be between 1 and 128 characters".to_string(),
        ));
    }

    if matches!(req.mode, ShareMode::ReadOnly | ShareMode::ReadWrite) && !user_can_approve(&user) {
        return Err(ApiError::Forbidden(
            "Approver or administrator role required to create read-capable external shares"
                .to_string(),
        ));
    }

    let classification =
        state.normalize_and_check_classification(&user, req.classification.as_deref())?;
    let profile_name = non_empty(req.profile_name).unwrap_or_else(|| "default".to_string());
    let _profile = resolve_gatekeeper_profile(&state, &profile_name)?;

    let mut file_sha256: Option<String> = None;
    let mut filename = non_empty(req.filename);

    if let Some(raw_sha) = non_empty(req.file_sha256) {
        let sha_lower = validate_sha256_hex(&raw_sha)?;
        if matches!(req.mode, ShareMode::ReadOnly | ShareMode::ReadWrite) {
            let file_info = state
                .db()
                .get_file(&sha_lower)?
                .ok_or_else(|| ApiError::NotFound(format!("File '{sha_lower}' not found")))?;
            state.ensure_accessible(&user, &file_info.classification)?;

            // Council H5: Never allow classification downgrade on external read shares.
            let cls_ok = state
                .markings()
                .is_accessible(&classification, &file_info.classification)
                .map_err(|e| {
                    ApiError::BadRequest(format!("Classification comparison failed: {e}"))
                })?;
            if !cls_ok {
                return Err(ApiError::Forbidden(format!(
                    "Share classification '{}' cannot be lower than file classification '{}'",
                    classification, file_info.classification
                )));
            }

            // Council H5: Classified files above unrestricted must pass an approved release
            // workflow (and serve their CDR-cleaned copy when available) before external sharing.
            let is_unrestricted = file_info
                .classification
                .eq_ignore_ascii_case(state.markings().unrestricted());
            let mut bound_sha = sha_lower.clone();
            if !is_unrestricted {
                let approved_items = state.db().list_quarantine_items(
                    Some(QuarantineStatus::ApprovedReleased.as_str()),
                    500,
                )?;
                let released_match = approved_items.into_iter().find(|it| {
                    it.sha256 == sha_lower || it.clean_sha256.as_deref() == Some(sha_lower.as_str())
                });
                let Some(rel) = released_match else {
                    return Err(ApiError::Forbidden(
                        "Classified files must complete an approved cross-domain/external transfer release before being shared externally"
                            .to_string(),
                    ));
                };
                if let Some(clean) = rel.clean_sha256 {
                    bound_sha = clean;
                }
            }
            if filename.is_none() {
                filename = Some(format!("{bound_sha}.bin"));
            }
            file_sha256 = Some(bound_sha);
        } else {
            if filename.is_none() {
                filename = Some(format!("{sha_lower}.bin"));
            }
            file_sha256 = Some(sha_lower);
        }
    } else if req.mode == ShareMode::ReadOnly {
        return Err(ApiError::BadRequest(
            "Read-only external share requires file_sha256".to_string(),
        ));
    }

    let mut token_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut token_bytes);
    let token = URL_SAFE_NO_PAD.encode(token_bytes);
    let token_hash = sha256_hex(token.as_bytes());

    let (passphrase_hash, has_passphrase) = match non_empty(req.passphrase) {
        Some(pass) => (Some(hash_password(&pass)?), true),
        None => (None, false),
    };

    let now = Utc::now();
    let hours = req
        .expires_in_hours
        .unwrap_or(DEFAULT_SHARE_EXPIRY_HOURS)
        .clamp(1, MAX_SHARE_EXPIRY_HOURS);
    let expires_at = now + Duration::hours(i64::from(hours));

    let share = ExternalShare {
        id: format!("shr-{}", &Uuid::new_v4().simple().to_string()[..16]),
        token_hash,
        entity_name,
        folder_label: non_empty(req.folder_label).unwrap_or_default(),
        mode: req.mode,
        created_by: user.username.clone(),
        classification,
        profile_name,
        file_sha256,
        filename,
        max_uses: req.max_uses.filter(|&m| m > 0),
        use_count: 0,
        expires_at,
        retention_days: req.retention_days.map(|d| d.clamp(1, 3650)),
        retention_purpose: non_empty(req.retention_purpose),
        passphrase_hash,
        has_passphrase,
        failed_passphrase_attempts: 0,
        revoked: false,
        created_at: now,
        last_accessed_at: None,
        uploaded_files: Vec::new(),
    };

    state.db().put_external_share(&share)?;
    let _ = state.db().append_audit_log(
        &user.username,
        "share.create",
        &share.id,
        "success",
        json!({
            "entity_name": share.entity_name,
            "folder_label": share.folder_label,
            "mode": share.mode,
            "classification": share.classification,
            "has_passphrase": share.has_passphrase,
            "expires_at": share.expires_at,
            "max_uses": share.max_uses,
        }),
    );

    let public_url = format!("/share/{token}");
    let api_url = format!("/api/v4/public/share/{token}");
    ok_no_store(json!({
        "share": share,
        "token": token,
        "public_url": public_url,
        "api_url": api_url,
    }))
}

/// `DELETE /api/v4/transfer/share/{id}` — Revoke an external share link (owner or admin only).
pub async fn revoke_share(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let trimmed = id.trim();
    let share = state
        .db()
        .get_external_share_by_id(trimmed)?
        .ok_or_else(|| ApiError::NotFound(format!("External share '{trimmed}' not found")))?;

    if !user.is_admin && !share.created_by.eq_ignore_ascii_case(&user.username) {
        return Err(ApiError::Forbidden(
            "Only the share creator or an administrator may revoke this share".to_string(),
        ));
    }

    let revoked = state.db().revoke_external_share(&share.id)?;
    let _ = state.db().append_audit_log(
        &user.username,
        "share.revoke",
        &share.id,
        "success",
        json!({
            "entity_name": share.entity_name,
            "revoked": revoked,
        }),
    );

    ok(json!({
        "id": share.id,
        "revoked": revoked,
    }))
}

/// `GET /api/v4/public/share/{token}` — Public token metadata lookup (no session required).
pub async fn public_share_info(
    State(state): State<AppState>,
    Path(token): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let token_hash = sha256_hex(token.trim().as_bytes());
    let share = state
        .db()
        .get_external_share_by_token_hash(&token_hash)?
        .ok_or_else(|| ApiError::NotFound("Share link not found or invalid".to_string()))?;

    validate_share_access(&share)?;

    let remaining_uses = share
        .max_uses
        .map(|limit| limit.saturating_sub(share.use_count));

    ok(json!({
        "entity_name": share.entity_name,
        "folder_label": share.folder_label,
        "mode": share.mode,
        "filename": share.filename,
        "expires_at": share.expires_at,
        "has_passphrase": share.has_passphrase,
        "remaining_uses": remaining_uses,
    }))
}

/// `POST /api/v4/public/share/{token}/upload` — Public tokenized dropbox upload with Gatekeeper
/// screening and automatic quarantine hold on blocked/quarantined artifacts.
pub async fn public_share_upload(
    State(state): State<AppState>,
    Path(token): Path<String>,
    headers: HeaderMap,
    req: Request,
) -> ApiResult<ApiJson<Value>> {
    let token_hash = sha256_hex(token.trim().as_bytes());
    let share = state
        .db()
        .get_external_share_by_token_hash(&token_hash)?
        .ok_or_else(|| ApiError::NotFound("Share link not found or invalid".to_string()))?;

    validate_share_access(&share)?;
    if !matches!(share.mode, ShareMode::WriteOnly | ShareMode::ReadWrite) {
        return Err(ApiError::Forbidden(
            "This share link does not permit uploads".to_string(),
        ));
    }
    verify_share_passphrase(&state, &share, &headers).await?;

    let content_type = request_content_type(&req);
    let mut filename = header_filename(&req);

    let bytes: Vec<u8> = if content_type.starts_with("multipart/form-data") {
        let mut multipart = Multipart::from_request(req, &state)
            .await
            .map_err(|e| ApiError::BadRequest(format!("Invalid multipart upload payload: {e}")))?;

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
            } else if matches!(field_name.as_str(), "filename" | "name") && filename.is_none() {
                let text = field.text().await.unwrap_or_default();
                filename = non_empty(Some(text));
            }
        }

        let Some((part_name, data)) = uploaded else {
            return Err(ApiError::BadRequest(
                "Multipart share upload requires a `bin` or `file` part".to_string(),
            ));
        };
        if filename.is_none() {
            filename = non_empty(part_name);
        }
        data
    } else if content_type.starts_with("application/json") {
        let raw = Bytes::from_request(req, &state)
            .await
            .map_err(|e| ApiError::BadRequest(format!("Failed reading JSON upload body: {e}")))?;
        let body: PublicShareUploadJsonBody = serde_json::from_slice(&raw)?;
        if filename.is_none() {
            filename = non_empty(body.filename);
        }
        decode_json_bytes(body.content, body.content_base64, "share upload")?
    } else {
        let raw = Bytes::from_request(req, &state)
            .await
            .map_err(|e| ApiError::BadRequest(format!("Failed reading upload body: {e}")))?;
        raw.to_vec()
    };

    ensure_payload_bounds(&state, &bytes, "Share upload")?;

    // Council H4: Atomically reserve one share use in an IMMEDIATE SQLite transaction BEFORE
    // running slow AV/Gatekeeper/CDR work, and never overwrite `revoked` or concurrent uploads.
    let share = state
        .db()
        .reserve_external_share_use(&token_hash, &[ShareMode::WriteOnly, ShareMode::ReadWrite])?
        .ok_or_else(|| {
            ApiError::Forbidden(
                "Share link is revoked, expired, or usage limit has been reached".to_string(),
            )
        })?;

    let final_filename = filename.unwrap_or_else(|| "external_upload.bin".to_string());
    let orig_sha = sha256_hex(&bytes);
    state.filestore().put(&orig_sha, &bytes).await?;

    let profile = resolve_gatekeeper_profile(&state, &share.profile_name)?;
    let cdr_policy = resolve_cdr_policy(&state, &profile.cdr_policy_name)?;
    let dlp_policy = resolve_dlp_policy(&state, &profile.dlp_policy_name)?;
    let external_actor = format!("external:{}", share.entity_name);

    let (threat_score, scan_skipped_reason) = if bytes.len() <= DEFAULT_INLINE_SCAN_LIMIT_BYTES {
        let opts = IngressOptions {
            filename: final_filename.clone(),
            source: Some(format!("share:{}", share.id)),
            classification: Some(share.classification.clone()),
            persist: PersistMode::Never,
            timeout_secs: 30,
            metadata: BTreeMap::new(),
        };
        let scan_event = state
            .engine
            .scan_ingress(bytes.clone(), opts, &external_actor)
            .await?;
        (scan_event.scan.score, None)
    } else {
        (
            0,
            Some(format!(
                "External upload ({} bytes) exceeded inline malware scan limit ({} bytes); held fail-closed for manual review",
                bytes.len(),
                DEFAULT_INLINE_SCAN_LIMIT_BYTES
            )),
        )
    };

    let eval_bytes = bytes.clone();
    let eval_filename = final_filename.clone();
    let eval_cls = share.classification.clone();
    let eval_profile = profile.clone();
    let eval_cdr = cdr_policy.clone();
    let eval_dlp = dlp_policy.clone();
    let gk_eval = tokio::task::spawn_blocking(move || {
        evaluate_gatekeeper(
            &eval_bytes,
            &eval_filename,
            threat_score,
            &eval_cls,
            &eval_profile,
            &eval_cdr,
            &eval_dlp,
        )
    })
    .await
    .map_err(|e| ApiError::Internal(format!("Gatekeeper evaluation task failed: {e}")))?;

    let clean_sha256 = if let Some(ref clean_bytes) = gk_eval.output_bytes {
        let sha = sha256_hex(clean_bytes);
        state.filestore().put(&sha, clean_bytes).await?;
        Some(sha)
    } else {
        None
    };

    let now = Utc::now();
    let mut quarantine_id = None;
    if !gk_eval.decision.allowed || scan_skipped_reason.is_some() {
        let (mut reasons, mut reason_details) =
            collect_quarantine_reasons(&gk_eval, None, false, None);
        if let Some(skip_msg) = scan_skipped_reason {
            push_unique_reason(&mut reasons, QuarantineReason::ManualHold);
            reason_details.push(skip_msg);
        }
        let expires_at = share
            .retention_days
            .map(|d| now + Duration::days(i64::from(d.clamp(1, 3650))));
        let q_item = TransferQuarantineItem {
            id: format!("tx-{}", &Uuid::new_v4().simple().to_string()[..16]),
            filename: final_filename.clone(),
            sha256: orig_sha.clone(),
            clean_sha256: clean_sha256.clone(),
            size: bytes.len() as u64,
            file_type: gk_eval.decision.true_type.detected_type.clone(),
            source_domain: format!("EXTERNAL:{}", share.entity_name),
            target_domain: "INTERNAL".to_string(),
            classification: share.classification.clone(),
            target_classification: share.classification.clone(),
            direction: TransferDirection::ExternalIngress,
            policy_name: "external-exchange".to_string(),
            profile_name: profile.name.clone(),
            submitter: external_actor.clone(),
            sponsor: Some(share.created_by.clone()),
            status: QuarantineStatus::PendingReview,
            reasons,
            reason_details,
            urgent: false,
            urgent_justification: None,
            callback_url: None,
            retention_purpose: share.retention_purpose.clone(),
            expires_at,
            created_at: now,
            updated_at: now,
            approvals: Vec::new(),
            gatekeeper_summary: serde_json::to_value(&gk_eval.decision)
                .unwrap_or_else(|_| json!({})),
        };
        state.db().put_quarantine_item(&q_item)?;
        quarantine_id = Some(q_item.id);
    }

    let uploaded_record = ShareUploadedFile {
        filename: final_filename.clone(),
        sha256: orig_sha.clone(),
        size: bytes.len() as u64,
        uploaded_at: now,
        gatekeeper_action: if quarantine_id.is_some() && gk_eval.decision.allowed {
            "quarantine".to_string()
        } else {
            gk_eval.decision.final_action.as_str().to_string()
        },
        quarantine_id: quarantine_id.clone(),
    };
    state
        .db()
        .append_external_share_upload(&share.id, uploaded_record)?;

    let _ = state.db().append_audit_log(
        &external_actor,
        "share.external_upload",
        &share.id,
        if quarantine_id.is_some() {
            "quarantined"
        } else {
            "accepted"
        },
        json!({
            "entity_name": share.entity_name,
            "filename": final_filename,
            "sha256": orig_sha,
            "clean_sha256": clean_sha256,
            "size": bytes.len(),
            "gatekeeper_action": gk_eval.decision.final_action,
            "quarantine_id": quarantine_id,
        }),
    );

    let remaining_uses = share
        .max_uses
        .map(|limit| limit.saturating_sub(share.use_count));

    ok(json!({
        "share_id": share.id,
        "entity_name": share.entity_name,
        "filename": final_filename,
        "sha256": orig_sha,
        "clean_sha256": clean_sha256,
        "size": bytes.len(),
        "gatekeeper": gk_eval.decision,
        "quarantine_id": quarantine_id,
        "remaining_uses": remaining_uses,
    }))
}

/// `GET /api/v4/public/share/{token}/download` — Public tokenized download with hardened headers.
pub async fn public_share_download(
    State(state): State<AppState>,
    Path(token): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let token_hash = sha256_hex(token.trim().as_bytes());
    let share = state
        .db()
        .get_external_share_by_token_hash(&token_hash)?
        .ok_or_else(|| ApiError::NotFound("Share link not found or invalid".to_string()))?;

    validate_share_access(&share)?;
    if !matches!(share.mode, ShareMode::ReadOnly | ShareMode::ReadWrite) {
        return Err(ApiError::Forbidden(
            "This share link does not permit downloads".to_string(),
        ));
    }
    verify_share_passphrase(&state, &share, &headers).await?;

    let sha = share.file_sha256.clone().ok_or_else(|| {
        ApiError::NotFound("Share link has no file attached for download".to_string())
    })?;
    let Some(bytes) = state.filestore().get(&sha).await? else {
        return Err(ApiError::NotFound(format!(
            "Shared file blob '{sha}' not found"
        )));
    };

    // Council H4: Atomically reserve one use without overwriting `revoked` or `uploaded_files`.
    let share = state
        .db()
        .reserve_external_share_use(&token_hash, &[ShareMode::ReadOnly, ShareMode::ReadWrite])?
        .ok_or_else(|| {
            ApiError::Forbidden(
                "Share link is revoked, expired, or usage limit has been reached".to_string(),
            )
        })?;

    let download_name = share
        .filename
        .clone()
        .unwrap_or_else(|| format!("{sha}.bin"));

    let external_actor = format!("external:{}", share.entity_name);
    let _ = state.db().append_audit_log(
        &external_actor,
        "share.external_download",
        &share.id,
        "success",
        json!({
            "entity_name": share.entity_name,
            "sha256": sha,
            "filename": download_name,
            "size": bytes.len(),
            "use_count": share.use_count,
        }),
    );

    Ok(build_download_response(bytes, &download_name))
}

// ============================================================================
// 5. Watched Folder / Scheduled Transfer Connectors
// ============================================================================

/// `GET /api/v4/transfer/connector` — List configured watched-folder / scheduled connectors.
pub async fn list_connectors(
    State(state): State<AppState>,
    AuthUser(_u): AuthUser,
) -> ApiResult<ApiJson<Value>> {
    let items = state.db().list_transfer_connectors()?;
    let total = items.len();
    ok(json!({
        "items": items,
        "total": total,
    }))
}

/// `PUT /api/v4/transfer/connector/{id}` — Create or update a confined transfer connector (Admin only).
pub async fn put_connector(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(id): Path<String>,
    Json(mut conn): Json<TransferConnector>,
) -> ApiResult<ApiJson<TransferConnector>> {
    let normalized_id = validate_identifier_name(&id, "Transfer connector")?;
    conn.id = normalized_id;
    conn.name = conn.name.trim().to_string();
    if conn.name.is_empty() {
        conn.name = conn.id.clone();
    }
    conn.watch_subdir = conn.watch_subdir.trim().to_string();
    conn.output_subdir = conn.output_subdir.trim().to_string();
    conn.quarantine_subdir = conn.quarantine_subdir.trim().to_string();
    conn.poll_interval_secs = conn.poll_interval_secs.clamp(5, 86_400);

    let data_dir = resolve_data_dir(&state);
    let watch_dir = resolve_confined_transfer_dir(&data_dir, &conn.watch_subdir)
        .map_err(|e| ApiError::BadRequest(format!("Invalid watch_subdir: {e}")))?;
    let output_dir = resolve_confined_transfer_dir(&data_dir, &conn.output_subdir)
        .map_err(|e| ApiError::BadRequest(format!("Invalid output_subdir: {e}")))?;
    let quarantine_dir = resolve_confined_transfer_dir(&data_dir, &conn.quarantine_subdir)
        .map_err(|e| ApiError::BadRequest(format!("Invalid quarantine_subdir: {e}")))?;

    ensure_disjoint_non_nested_dirs(&watch_dir, &output_dir, &quarantine_dir)?;

    conn.updated_at = Utc::now();
    state.db().put_transfer_connector(&conn)?;
    let _ = state.db().append_audit_log(
        &admin.username,
        "connector.save",
        &conn.id,
        "success",
        json!({
            "name": conn.name,
            "kind": conn.kind,
            "enabled": conn.enabled,
            "watch_subdir": conn.watch_subdir,
            "output_subdir": conn.output_subdir,
            "quarantine_subdir": conn.quarantine_subdir,
            "profile_name": conn.profile_name,
            "directional_policy_name": conn.directional_policy_name,
        }),
    );

    ok(conn)
}

/// `DELETE /api/v4/transfer/connector/{id}` — Delete a transfer connector (Admin only).
pub async fn delete_connector(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let trimmed = id.trim();
    let deleted = state.db().delete_transfer_connector(trimmed)?;
    let _ = state.db().append_audit_log(
        &admin.username,
        "connector.delete",
        trimmed,
        "success",
        json!({ "deleted": deleted }),
    );
    ok(json!({
        "deleted": deleted,
        "id": trimmed,
    }))
}

/// `POST /api/v4/transfer/connector/{id}/run` — Execute a confined watched-folder sweep now (Admin only).
pub async fn run_connector_now(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let trimmed = id.trim();
    let mut conn = state
        .db()
        .get_transfer_connector(trimmed)?
        .ok_or_else(|| ApiError::NotFound(format!("Transfer connector '{trimmed}' not found")))?;
    if !conn.enabled {
        return Err(ApiError::Conflict(format!(
            "Transfer connector '{}' is currently disabled",
            conn.id
        )));
    }

    let data_dir = resolve_data_dir(&state);
    let watch_dir = resolve_confined_transfer_dir(&data_dir, &conn.watch_subdir)
        .map_err(|e| ApiError::BadRequest(format!("Invalid watch_subdir: {e}")))?;
    let output_dir = resolve_confined_transfer_dir(&data_dir, &conn.output_subdir)
        .map_err(|e| ApiError::BadRequest(format!("Invalid output_subdir: {e}")))?;
    let quarantine_dir = resolve_confined_transfer_dir(&data_dir, &conn.quarantine_subdir)
        .map_err(|e| ApiError::BadRequest(format!("Invalid quarantine_subdir: {e}")))?;
    ensure_disjoint_non_nested_dirs(&watch_dir, &output_dir, &quarantine_dir)?;

    tokio::fs::create_dir_all(&watch_dir)
        .await
        .map_err(|e| ApiError::Internal(format!("Failed creating watch directory: {e}")))?;
    tokio::fs::create_dir_all(&output_dir)
        .await
        .map_err(|e| ApiError::Internal(format!("Failed creating output directory: {e}")))?;
    tokio::fs::create_dir_all(&quarantine_dir)
        .await
        .map_err(|e| ApiError::Internal(format!("Failed creating quarantine directory: {e}")))?;

    let profile = resolve_gatekeeper_profile(&state, &conn.profile_name)?;
    let cdr_policy = resolve_cdr_policy(&state, &profile.cdr_policy_name)?;
    let dlp_policy = resolve_dlp_policy(&state, &profile.dlp_policy_name)?;
    let dir_policy = resolve_directional_policy(&state, &conn.directional_policy_name)?;

    let src_cls_raw = conn.classification.trim();
    let classification = if src_cls_raw.is_empty() {
        state.markings().unrestricted().to_string()
    } else {
        state
            .markings()
            .normalize_classification(src_cls_raw, true)
            .map_err(|e| ApiError::BadRequest(format!("Invalid connector classification: {e}")))?
    };
    let dst_cls_raw = conn.target_classification.trim();
    let target_classification = if dst_cls_raw.is_empty() {
        classification.clone()
    } else {
        state
            .markings()
            .normalize_classification(dst_cls_raw, true)
            .map_err(|e| {
                ApiError::BadRequest(format!("Invalid connector target_classification: {e}"))
            })?
    };

    let mut candidate_paths = Vec::new();
    let mut read_dir = tokio::fs::read_dir(&watch_dir)
        .await
        .map_err(|e| ApiError::Internal(format!("Failed reading watch directory: {e}")))?;
    while let Some(entry) = read_dir
        .next_entry()
        .await
        .map_err(|e| ApiError::Internal(format!("Failed iterating watch directory: {e}")))?
    {
        let path = entry.path();
        let Ok(meta) = tokio::fs::symlink_metadata(&path).await else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        candidate_paths.push(path);
    }
    candidate_paths.sort();
    candidate_paths.truncate(MAX_CONNECTOR_SWEEP_FILES);

    let max_size = state.engine.config().max_file_size;
    let connector_actor = format!("connector:{}", conn.id);
    let mut processed_now = 0u64;
    let mut released_now = 0u64;
    let mut quarantined_now = 0u64;
    let mut file_results = Vec::new();

    for path in candidate_paths {
        let orig_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file.bin")
            .to_string();
        let safe_name = sanitize_download_name(&orig_name);

        // Council H5: Open with O_NOFOLLOW + fstat + bounded read inside spawn_blocking so a
        // concurrent symlink swap cannot trick Gantry into reading arbitrary server files.
        let read_path = path.clone();
        let bytes = match tokio::task::spawn_blocking(move || {
            read_connector_file_nofollow(&read_path, max_size)
        })
        .await
        {
            Ok(Ok(b)) => b,
            Ok(Err(reason)) => {
                file_results.push(json!({
                    "filename": orig_name,
                    "status": "skipped",
                    "reason": reason,
                }));
                continue;
            }
            Err(err) => {
                file_results.push(json!({
                    "filename": orig_name,
                    "status": "error",
                    "reason": format!("File read task failed: {err}"),
                }));
                continue;
            }
        };

        let orig_sha = sha256_hex(&bytes);
        if let Err(err) = state.filestore().put(&orig_sha, &bytes).await {
            file_results.push(json!({
                "filename": orig_name,
                "status": "error",
                "reason": format!("Filestore write failed: {err}"),
            }));
            continue;
        }

        let (threat_score, scan_skipped_reason) = if bytes.len() <= DEFAULT_INLINE_SCAN_LIMIT_BYTES
        {
            let opts = IngressOptions {
                filename: orig_name.clone(),
                source: Some(connector_actor.clone()),
                classification: Some(classification.clone()),
                persist: PersistMode::Never,
                timeout_secs: 30,
                metadata: BTreeMap::new(),
            };
            match state
                .engine
                .scan_ingress(bytes.clone(), opts, &connector_actor)
                .await
            {
                Ok(ev) => (ev.scan.score, None),
                Err(err) => (
                    0,
                    Some(format!(
                        "Inline malware scan failed ({err}); held fail-closed for manual review"
                    )),
                ),
            }
        } else {
            (
                0,
                Some(format!(
                    "Connector file ({} bytes) exceeded inline malware scan limit ({} bytes); held fail-closed for manual review",
                    bytes.len(),
                    DEFAULT_INLINE_SCAN_LIMIT_BYTES
                )),
            )
        };

        let eval_bytes = bytes.clone();
        let eval_name = orig_name.clone();
        let eval_cls = classification.clone();
        let eval_profile = profile.clone();
        let eval_cdr = cdr_policy.clone();
        let eval_dlp = dlp_policy.clone();
        let gk_eval = tokio::task::spawn_blocking(move || {
            evaluate_gatekeeper(
                &eval_bytes,
                &eval_name,
                threat_score,
                &eval_cls,
                &eval_profile,
                &eval_cdr,
                &eval_dlp,
            )
        })
        .await
        .map_err(|e| ApiError::Internal(format!("Gatekeeper evaluation task failed: {e}")))?;

        let cdr_ok = is_cdr_clean_or_sanitized(&gk_eval);
        let dlp_blocked = is_dlp_blocked(&gk_eval);
        let dir_eval = evaluate_directional_transfer(
            state.markings(),
            &dir_policy,
            &classification,
            &target_classification,
            cdr_ok,
            dlp_blocked,
        );

        let clean_sha256 = if let Some(ref clean_bytes) = gk_eval.output_bytes {
            let sha = sha256_hex(clean_bytes);
            state.filestore().put(&sha, clean_bytes).await?;
            Some(sha)
        } else {
            None
        };

        let released = dir_eval.allowed
            && !dir_eval.requires_human_approval
            && gk_eval.decision.allowed
            && scan_skipped_reason.is_none();

        if released {
            let out_bytes = gk_eval.output_bytes.as_deref().unwrap_or(&bytes);
            let out_name = format!("{}_{safe_name}", &orig_sha[..8]);
            match write_file_atomic_in_dir(&output_dir, &out_name, out_bytes).await {
                Ok(_) => {
                    released_now += 1;
                    file_results.push(json!({
                        "filename": orig_name,
                        "sha256": orig_sha,
                        "clean_sha256": clean_sha256,
                        "status": "released",
                        "output_file": out_name,
                    }));
                }
                Err(reason) => {
                    file_results.push(json!({
                        "filename": orig_name,
                        "status": "error",
                        "reason": reason,
                    }));
                    continue;
                }
            }
        } else {
            let now = Utc::now();
            let (mut reasons, mut reason_details) =
                collect_quarantine_reasons(&gk_eval, Some(&dir_eval), false, None);
            if let Some(skip_msg) = scan_skipped_reason {
                push_unique_reason(&mut reasons, QuarantineReason::ManualHold);
                reason_details.push(skip_msg);
            }
            let expires_at = conn
                .retention_days
                .map(|d| now + Duration::days(i64::from(d.clamp(1, 3650))));
            let q_item = TransferQuarantineItem {
                id: format!("tx-{}", &Uuid::new_v4().simple().to_string()[..16]),
                filename: orig_name.clone(),
                sha256: orig_sha.clone(),
                clean_sha256,
                size: bytes.len() as u64,
                file_type: gk_eval.decision.true_type.detected_type.clone(),
                source_domain: dir_policy.source_domain.clone(),
                target_domain: dir_policy.target_domain.clone(),
                classification: classification.clone(),
                target_classification: target_classification.clone(),
                direction: dir_eval.direction,
                policy_name: dir_policy.name.clone(),
                profile_name: profile.name.clone(),
                submitter: connector_actor.clone(),
                sponsor: Some(admin.username.clone()),
                status: QuarantineStatus::PendingReview,
                reasons,
                reason_details,
                urgent: false,
                urgent_justification: None,
                callback_url: None,
                retention_purpose: conn.retention_purpose.clone(),
                expires_at,
                created_at: now,
                updated_at: now,
                approvals: Vec::new(),
                gatekeeper_summary: serde_json::to_value(&gk_eval.decision)
                    .unwrap_or_else(|_| json!({})),
            };
            if let Err(err) = state.db().put_quarantine_item(&q_item) {
                file_results.push(json!({
                    "filename": orig_name,
                    "status": "error",
                    "reason": format!("Failed persisting quarantine item: {err}"),
                }));
                continue;
            }

            let q_filename = format!("{}_{safe_name}", q_item.id);
            if let Err(reason) =
                write_file_atomic_in_dir(&quarantine_dir, &q_filename, &bytes).await
            {
                file_results.push(json!({
                    "filename": orig_name,
                    "status": "error",
                    "reason": reason,
                }));
                continue;
            }

            quarantined_now += 1;
            file_results.push(json!({
                "filename": orig_name,
                "sha256": orig_sha,
                "status": "quarantined",
                "quarantine_id": q_item.id,
                "quarantine_file": q_filename,
            }));
        }

        if conn.delete_source_after_ingest {
            if let Err(err) = tokio::fs::remove_file(&path).await {
                tracing::warn!(
                    connector_id = %conn.id,
                    path = %path.display(),
                    error = %err,
                    "failed removing processed connector source file"
                );
            }
        }
        processed_now += 1;
    }

    let now = Utc::now();
    conn.last_run = Some(now);
    conn.updated_at = now;
    conn.files_processed = conn.files_processed.saturating_add(processed_now);
    conn.files_quarantined = conn.files_quarantined.saturating_add(quarantined_now);
    state.db().put_transfer_connector(&conn)?;

    let _ = state.db().append_audit_log(
        &admin.username,
        "connector.run",
        &conn.id,
        "success",
        json!({
            "processed": processed_now,
            "released": released_now,
            "quarantined": quarantined_now,
        }),
    );

    ok(json!({
        "connector": conn,
        "processed": processed_now,
        "released": released_now,
        "quarantined": quarantined_now,
        "results": file_results,
    }))
}

// ============================================================================
// 6. Enterprise Identity (TOTP MFA, OIDC/SSO Providers, AD/LDAP Directory)
// ============================================================================

/// Request body for TOTP MFA verification and disablement.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct MfaCodeRequest {
    #[serde(default)]
    pub totp_code: Option<String>,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub recovery_code: Option<String>,
    #[serde(default)]
    pub current_password: Option<String>,
}

/// `GET /api/v4/auth/mfa/status` — Return TOTP MFA enrollment status for the current user.
pub async fn mfa_status(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
) -> ApiResult<ApiJson<MfaStatusResponse>> {
    let status = match state.db().get_user_mfa(&user.username)? {
        Some(rec) => MfaStatusResponse {
            enabled: rec.enabled,
            enrolled_at: rec.enrolled_at,
            recovery_codes_remaining: rec.recovery_hashes.len(),
        },
        None => MfaStatusResponse::default(),
    };
    ok(status)
}

/// `POST /api/v4/auth/mfa/enroll` — Start TOTP MFA enrollment, returning secret, `otpauth://` URI,
/// and 8 single-use recovery codes ONCE (MFA remains disabled until verified).
pub async fn mfa_enroll(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
) -> ApiResult<Response> {
    // Council H1: Never silently overwrite an active MFA enrollment without proof.
    if state
        .db()
        .get_user_mfa(&user.username)?
        .is_some_and(|existing| existing.enabled)
    {
        return Err(ApiError::Conflict(
            "MFA is already enabled for this account; disable existing MFA with a valid code before re-enrolling"
                .to_string(),
        ));
    }

    let secret_b32 = enterprise_auth::generate_totp_secret();
    let otpauth_uri = enterprise_auth::build_otpauth_uri(TOTP_ISSUER, &user.username, &secret_b32);
    let (recovery_codes, recovery_hashes) = enterprise_auth::generate_recovery_codes(8);

    let rec = UserMfaRecord {
        username: user.username.clone(),
        secret_b32: secret_b32.clone(),
        enabled: false,
        enrolled_at: None,
        last_used_step: None,
        recovery_hashes,
    };
    state.db().put_user_mfa(&rec)?;

    let _ = state.db().append_audit_log(
        &user.username,
        "auth.mfa_enroll_started",
        &user.username,
        "success",
        json!({ "recovery_codes_issued": recovery_codes.len() }),
    );

    ok_no_store(json!({
        "secret_b32": secret_b32,
        "otpauth_uri": otpauth_uri,
        "recovery_codes": recovery_codes,
    }))
}

/// `POST /api/v4/auth/mfa/verify` — Verify a 6-digit TOTP code and activate MFA for the user.
pub async fn mfa_verify(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    headers: HeaderMap,
    Json(req): Json<MfaCodeRequest>,
) -> ApiResult<Response> {
    let mut rec = state.db().get_user_mfa(&user.username)?.ok_or_else(|| {
        ApiError::BadRequest("MFA enrollment has not been started for this user".to_string())
    })?;

    let code = non_empty(req.totp_code)
        .or_else(|| non_empty(req.code))
        .ok_or_else(|| ApiError::BadRequest("totp_code is required".to_string()))?;

    let now_secs = Utc::now().timestamp().max(0) as u64;
    let Some(step) = enterprise_auth::verify_totp(&rec.secret_b32, &code, now_secs, 1) else {
        return Err(ApiError::Unauthorized(
            "Invalid TOTP verification code".to_string(),
        ));
    };

    if rec.last_used_step.is_some_and(|prev| step <= prev) {
        return Err(ApiError::Unauthorized(
            "TOTP code has already been used; wait for the next 30-second window".to_string(),
        ));
    }

    let was_enabled = rec.enabled;
    let now = Utc::now();
    rec.enabled = true;
    if rec.enrolled_at.is_none() {
        rec.enrolled_at = Some(now);
    }
    rec.last_used_step = Some(step);
    state.db().put_user_mfa(&rec)?;

    // Council L2: When transitioning MFA from disabled -> enabled, revoke any other pre-existing
    // sessions so stolen sessions cannot survive MFA activation.
    if !was_enabled {
        let current_cookie = headers
            .get(COOKIE)
            .and_then(|v| v.to_str().ok())
            .and_then(extract_session_cookie);
        let _ = state
            .db()
            .delete_user_sessions_except(&user.username, current_cookie.as_deref());
    }

    let _ = state.db().append_audit_log(
        &user.username,
        "auth.mfa_enabled",
        &user.username,
        "success",
        json!({ "enrolled_at": rec.enrolled_at }),
    );

    ok_no_store(MfaStatusResponse {
        enabled: rec.enabled,
        enrolled_at: rec.enrolled_at,
        recovery_codes_remaining: rec.recovery_hashes.len(),
    })
}

/// `POST /api/v4/auth/mfa/disable` — Disable TOTP MFA after verifying a TOTP or recovery code.
pub async fn mfa_disable(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Json(req): Json<MfaCodeRequest>,
) -> ApiResult<Response> {
    let rate_key = format!("mfa_disable:{}", user.username);
    if !state.try_consume_login_attempt(&rate_key, MAX_MFA_DISABLE_ATTEMPTS) {
        return Err(ApiError::TooManyRequests(
            "Too many MFA disable attempts; please wait before retrying".to_string(),
        ));
    }

    if let Some(rec) = state.db().get_user_mfa(&user.username)? {
        if rec.enabled {
            // Council M3: If current_password is supplied, verify it off-thread.
            if let Some(pw) = non_empty(req.current_password) {
                let hash = user.password_hash.clone();
                let pw_ok = tokio::task::spawn_blocking(move || verify_password(&pw, &hash))
                    .await
                    .map_err(|e| {
                        ApiError::Internal(format!("Password verification task failed: {e}"))
                    })?;
                if !pw_ok {
                    return Err(ApiError::Unauthorized(
                        "Invalid current password".to_string(),
                    ));
                }
            }

            let now_secs = Utc::now().timestamp().max(0) as u64;
            let raw_code = non_empty(req.totp_code).or_else(|| non_empty(req.code));
            let mut verified = false;

            // Council M3: Atomically advance last_used_step to prevent 90-second TOTP replay.
            if let Some(ref c) = raw_code {
                if let Some(step) = enterprise_auth::verify_totp(&rec.secret_b32, c, now_secs, 1) {
                    if state.db().try_advance_mfa_step(&user.username, step)? {
                        verified = true;
                    } else {
                        return Err(ApiError::Unauthorized(
                            "TOTP code has already been used; wait for the next 30-second window"
                                .to_string(),
                        ));
                    }
                }
            }

            if !verified {
                let recovery_candidate = non_empty(req.recovery_code).or(raw_code);
                if let Some(rc) = recovery_candidate {
                    let rc_hash = enterprise_auth::hash_recovery_code(&rc);
                    if state
                        .db()
                        .try_consume_mfa_recovery_hash(&user.username, &rc_hash)?
                    {
                        verified = true;
                    }
                }
            }

            if !verified {
                return Err(ApiError::Unauthorized(
                    "Valid totp_code or recovery_code is required to disable MFA".to_string(),
                ));
            }
        }

        state.db().delete_user_mfa(&user.username)?;
        state.clear_login_failures(&rate_key);
        let _ = state.db().append_audit_log(
            &user.username,
            "auth.mfa_disabled",
            &user.username,
            "success",
            json!({ "was_enabled": rec.enabled }),
        );
    }

    ok_no_store(MfaStatusResponse::default())
}

/// `GET /api/v4/auth/sso/providers` — List configured SSO providers.
///
/// Council M7 & M4: Unauthenticated or non-admin callers only receive `{id, name, kind}` for
/// enabled providers so disabled providers and internal IdP group-to-role / group-to-clearance
/// mappings are never leaked publicly. Authenticated administrators receive the full provider
/// configuration (with `client_secret_env` stripped).
pub async fn list_sso_providers(
    State(state): State<AppState>,
    req: Request,
) -> ApiResult<ApiJson<Value>> {
    let (mut parts, _body) = req.into_parts();
    let is_admin = AdminUser::from_request_parts(&mut parts, &state)
        .await
        .is_ok();
    let providers = state.db().list_sso_providers()?;
    let items: Vec<Value> = providers
        .into_iter()
        .filter(|p| is_admin || p.enabled)
        .map(|mut p| {
            if is_admin {
                p.client_secret_env = None;
                let mut val = serde_json::to_value(p).unwrap_or_else(|_| json!({}));
                if let Value::Object(ref mut map) = val {
                    map.remove("client_secret_env");
                }
                val
            } else {
                json!({
                    "id": p.id,
                    "name": p.name,
                    "kind": p.kind,
                })
            }
        })
        .collect();
    let total = items.len();
    ok(json!({
        "items": items,
        "total": total,
    }))
}

/// `PUT /api/v4/auth/sso/providers/{id}` — Create or update an OIDC/SSO provider (Admin only).
pub async fn put_sso_provider(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(id): Path<String>,
    Json(mut p): Json<SsoProviderConfig>,
) -> ApiResult<ApiJson<SsoProviderConfig>> {
    let normalized_id = validate_identifier_name(&id, "SSO provider")?;
    p.id = normalized_id;
    p.name = p.name.trim().to_string();
    if p.name.is_empty() {
        p.name = p.id.clone();
    }
    p.kind = p.kind.trim().to_ascii_lowercase();
    if p.kind.is_empty() {
        p.kind = "oidc".to_string();
    }
    if !matches!(p.kind.as_str(), "oidc" | "oauth2" | "saml") {
        return Err(ApiError::BadRequest(
            "SSO provider kind must be one of: oidc, oauth2, saml".to_string(),
        ));
    }
    p.issuer_url = p.issuer_url.trim().to_string();
    p.client_id = p.client_id.trim().to_string();
    p.redirect_uri = p.redirect_uri.trim().to_string();
    p.authorization_endpoint = non_empty(p.authorization_endpoint);
    p.token_endpoint = non_empty(p.token_endpoint);
    p.client_secret_env = non_empty(p.client_secret_env);

    let test_redirect = if p.redirect_uri.is_empty() {
        "https://localhost/api/v4/auth/sso/callback"
    } else {
        p.redirect_uri.as_str()
    };
    enterprise_auth::build_oidc_authorize_url(
        &p.issuer_url,
        p.authorization_endpoint.as_deref(),
        &p.client_id,
        test_redirect,
        &p.scopes,
        "validation-state",
        "validation-challenge",
    )
    .map_err(|e| ApiError::BadRequest(e.to_string()))?;

    // Council L4 & L2: Validate token_endpoint and absolute redirect_uri URLs when configured.
    if let Some(ref token_ep) = p.token_endpoint {
        enterprise_auth::validate_oidc_endpoint_url(token_ep, "token_endpoint")
            .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    }
    if !p.redirect_uri.is_empty() {
        enterprise_auth::validate_oidc_endpoint_url(&p.redirect_uri, "redirect_uri")
            .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    }

    p.updated_at = Utc::now();
    state.db().put_sso_provider(&p)?;
    let _ = state.db().append_audit_log(
        &admin.username,
        "sso.save",
        &p.id,
        "success",
        json!({
            "name": p.name,
            "kind": p.kind,
            "enabled": p.enabled,
            "issuer_url": p.issuer_url,
        }),
    );

    ok(p)
}

/// `DELETE /api/v4/auth/sso/providers/{id}` — Delete an OIDC/SSO provider (Admin only).
pub async fn delete_sso_provider(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let trimmed = id.trim();
    let deleted = state.db().delete_sso_provider(trimmed)?;
    let _ = state.db().append_audit_log(
        &admin.username,
        "sso.delete",
        trimmed,
        "success",
        json!({ "deleted": deleted }),
    );
    ok(json!({
        "deleted": deleted,
        "id": trimmed,
    }))
}

/// `GET /api/v4/auth/sso/{id}/authorize` — Initiate an OIDC Authorization Code + PKCE (`S256`) flow.
pub async fn oidc_authorize(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let trimmed = id.trim();
    let provider = state
        .db()
        .get_sso_provider(trimmed)?
        .ok_or_else(|| ApiError::NotFound(format!("SSO provider '{trimmed}' not found")))?;

    if !provider.enabled {
        return Err(ApiError::Forbidden(format!(
            "SSO provider '{}' is currently disabled",
            provider.id
        )));
    }

    let (code_verifier, code_challenge) = enterprise_auth::generate_pkce_pair();
    let state_token = enterprise_auth::generate_state_token();
    let redirect_uri = if provider.redirect_uri.trim().is_empty() {
        "http://localhost/api/v4/auth/sso/callback"
    } else {
        provider.redirect_uri.trim()
    };

    let authorize_url = enterprise_auth::build_oidc_authorize_url(
        &provider.issuer_url,
        provider.authorization_endpoint.as_deref(),
        &provider.client_id,
        redirect_uri,
        &provider.scopes,
        &state_token,
        &code_challenge,
    )
    .map_err(|e| ApiError::BadRequest(e.to_string()))?;

    let state_rec = OidcStateRecord {
        state_token: state_token.clone(),
        provider_id: provider.id.clone(),
        code_verifier,
        expires_at: Utc::now() + Duration::minutes(OIDC_STATE_TTL_MINS),
    };
    state.db().put_oidc_state(&state_rec)?;

    ok_no_store(json!({
        "authorize_url": authorize_url,
        "state": state_token,
        "provider_id": provider.id,
    }))
}

/// `GET /api/v4/auth/directory` — Fetch AD/LDAP directory synchronization configuration (Admin only).
pub async fn get_directory_config(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
) -> ApiResult<ApiJson<DirectoryConfig>> {
    let cfg = state.db().get_directory_config()?;
    ok(cfg)
}

/// `PUT /api/v4/auth/directory` — Save AD/LDAP directory configuration enforcing TLS (`ldaps` / `ldap_starttls`) (Admin only).
pub async fn put_directory_config(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Json(mut cfg): Json<DirectoryConfig>,
) -> ApiResult<ApiJson<DirectoryConfig>> {
    let protocol = cfg.protocol.trim().to_ascii_lowercase();
    if !matches!(protocol.as_str(), "ldaps" | "ldap_starttls") {
        return Err(ApiError::BadRequest(
            "Directory protocol must be 'ldaps' or 'ldap_starttls' (plaintext LDAP is not permitted)"
                .to_string(),
        ));
    }
    cfg.protocol = protocol;
    cfg.host = cfg.host.trim().to_string();
    cfg.bind_dn = cfg.bind_dn.trim().to_string();
    cfg.base_dn = cfg.base_dn.trim().to_string();
    cfg.user_filter = cfg.user_filter.trim().to_string();
    cfg.group_filter = cfg.group_filter.trim().to_string();
    cfg.bind_password_env = non_empty(cfg.bind_password_env);
    cfg.sync_interval_mins = cfg.sync_interval_mins.clamp(1, 1440);

    if cfg.enabled && cfg.host.is_empty() {
        return Err(ApiError::BadRequest(
            "Directory host is required when directory synchronization is enabled".to_string(),
        ));
    }

    cfg.updated_at = Utc::now();
    state.db().put_directory_config(&cfg)?;
    let _ = state.db().append_audit_log(
        &admin.username,
        "directory.save",
        "default",
        "success",
        json!({
            "enabled": cfg.enabled,
            "protocol": cfg.protocol,
            "host": cfg.host,
            "port": cfg.port,
            "base_dn": cfg.base_dn,
            "sync_interval_mins": cfg.sync_interval_mins,
        }),
    );

    ok(cfg)
}
