use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Component, Path as StdPath, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};

use axum::body::{Body, Bytes};
use axum::extract::{FromRequest, FromRequestParts, Multipart, Path, Query, Request, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, PRAGMA,
    SET_COOKIE, VARY, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::Response;
use axum::Json;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use chrono::{Duration, Utc};
use gantry_core::{
    attempt_controlled_decryption, deliver_status_callback, evaluate_directional_transfer,
    evaluate_gatekeeper, evaluate_gatekeeper_with_cdr, inspect_file_markings_and_keywords,
    inspect_rebuilt_file, pack_diode_bundle, remediation_steps_for_reasons,
    resolve_confined_transfer_dir, sign_release_receipt, spawn_transfer_notification,
    validate_callback_url, verify_and_unpack_diode_bundle, verify_signed_release_receipt,
    ContentInspectionReport, DecryptOutcome, GatekeeperEvalOutput, ReleaseReceiptManifest,
    ReleaseScan, ReleaseScanRequest, ScanScope, SignedReleaseReceipt, TransferNotificationEvent,
    TransferNotificationPayload, MAX_DIODE_PAYLOAD_BYTES,
};
use gantry_models::{
    check_separation_of_duties, ApiEnvelope, ApprovalDecision, CdrOutcome, CdrPolicy,
    DirectionalEvalResult, DirectionalPolicy, DirectoryConfig, ExternalShare, GatekeeperProfile,
    MfaStatusResponse, ProcessingResultCode, QuarantineReason, QuarantineStatus, ShareMode,
    ShareUploadedFile, SsoProviderConfig, TransferConnector, TransferDirection,
    TransferQuarantineItem, User,
};
use gantry_services::dlp::DlpPolicy;
use gantry_store::{
    hash_password, verify_password, BlobStore, Datastore, IdempotencyRecord, OidcStateFull,
    SsoAccount, StoreError, UserMfaRecord,
};
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::audit_detail::with_changes;
use crate::auth::{extract_session_cookie, AdminUser, AuthUser, CallerAuth, SESSION_COOKIE_NAME};
use crate::cdr_sandbox::protect_bytes_with_isolation;
use crate::client_ip::ClientIp;
use crate::connector_pull::{pull_remote_files, TEMP_PREFIX};
use crate::enterprise_auth;
use crate::error::{ApiError, ApiResult};
use crate::policies;
use crate::response::{ok, ApiJson};
use crate::routes::auth::MaybeClientIp;
use crate::routes::system::{csv_escape_field, AuditReader};
use crate::routes::user::{access_was_reduced, revoke_what_they_set_up};
use crate::state::AppState;

const DEFAULT_INLINE_SCAN_LIMIT_BYTES: usize = 10 * 1024 * 1024;
const IDEMPOTENCY_TTL_SECS: i64 = 86_400;
const IDEMPOTENCY_IN_PROGRESS_TTL_SECS: i64 = 120;
const MAX_IDEMPOTENCY_KEY_LEN: usize = 128;
pub(crate) const MAX_CONNECTOR_SWEEP_FILES: usize = 32;
const INLINE_SCAN_TIMEOUT_SECS: u64 = 30;
/// A watched file must be this old before a scheduled sweep takes it, so a copy still in progress
/// is left alone.
const WATCHED_FILE_SETTLE_SECS: u64 = 5;
const DEFAULT_SHARE_EXPIRY_HOURS: u32 = 72;
const MAX_SHARE_EXPIRY_HOURS: u32 = 24 * 365;
const MAX_ACTIVE_SHARES_PER_USER: u64 = 50;
const MAX_METADATA_FILENAME_BYTES: usize = 255;
const OIDC_STATE_TTL_MINS: i64 = 10;
const MAX_PENDING_OIDC_STATES: usize = 10_000;
const OIDC_BINDING_COOKIE_NAME: &str = "gantry_oidc_binding";
const TOTP_ISSUER: &str = "Gantry";
const MAX_SHARE_PASSPHRASE_FAILURES: u32 = 10;
const MAX_MFA_ATTEMPTS: u32 = 5;

static ACTIVE_CONNECTOR_SWEEPS: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();

// ============================================================================
// Shared Helpers
// ============================================================================

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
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

fn sanitize_metadata_filename(raw: &str, default_name: &str) -> String {
    let base = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(raw)
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>();
    let trimmed = base.trim();
    if trimmed.is_empty() {
        return default_name.to_string();
    }
    if trimmed.len() <= MAX_METADATA_FILENAME_BYTES {
        return trimmed.to_string();
    }
    let mut end = MAX_METADATA_FILENAME_BYTES;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    let capped = trimmed[..end].trim();
    if capped.is_empty() {
        default_name.to_string()
    } else {
        capped.to_string()
    }
}

fn request_is_https(headers: &HeaderMap, state: &AppState) -> bool {
    if state.cookie_secure {
        return true;
    }
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|p| {
            p.split(',')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("https")
        })
}

#[allow(clippy::too_many_arguments)]
async fn evaluate_gatekeeper_isolated(
    state: &AppState,
    bytes: Vec<u8>,
    filename: String,
    threat_score: i32,
    classification: String,
    profile: GatekeeperProfile,
    cdr_policy: CdrPolicy,
    dlp_policy: DlpPolicy,
) -> ApiResult<GatekeeperEvalOutput> {
    if !state.cdr_sandbox {
        return tokio::task::spawn_blocking(move || {
            evaluate_gatekeeper(
                &bytes,
                &filename,
                threat_score,
                &classification,
                &profile,
                &cdr_policy,
                &dlp_policy,
            )
        })
        .await
        .map_err(|e| ApiError::Internal(format!("Gatekeeper evaluation task failed: {e}")));
    }

    Ok(evaluate_gatekeeper_with_cdr(
        &bytes,
        &filename,
        threat_score,
        &classification,
        &profile,
        &cdr_policy,
        &dlp_policy,
        move |cdr_bytes, file_type, fname, policy| async move {
            protect_bytes_with_isolation(cdr_bytes, file_type, fname, policy, true).await
        },
    )
    .await)
}

struct IdempotencyClaimGuard {
    db: Arc<Datastore>,
    key: String,
    request_hash: String,
    armed: bool,
}

impl IdempotencyClaimGuard {
    fn new(db: Arc<Datastore>, key: String, request_hash: String) -> Self {
        Self {
            db,
            key,
            request_hash,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for IdempotencyClaimGuard {
    fn drop(&mut self) {
        if self.armed {
            if let Err(err) = self
                .db
                .delete_idempotency_if_in_progress(&self.key, &self.request_hash)
            {
                tracing::warn!(
                    key = %self.key,
                    error = %err,
                    "failed releasing in-progress idempotency claim on drop"
                );
            }
        }
    }
}

/// Files each connector tried to take and could not, and in what order. They go to the back of the
/// queue, or enough of them would block everything that sorts after them for good.
static NOT_TAKEN: LazyLock<Mutex<HashMap<String, HashMap<PathBuf, u64>>>> =
    LazyLock::new(Mutex::default);

/// Pick the files for one sweep: new ones by name, then those that failed before, longest ago first.
fn take_turns(connector_id: &str, mut waiting: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut not_taken = NOT_TAKEN.lock().unwrap_or_else(|e| e.into_inner());
    let failed = not_taken.entry(connector_id.to_string()).or_default();
    let present: HashSet<&PathBuf> = waiting.iter().collect();
    failed.retain(|path, _| present.contains(path));
    waiting.sort_by_cached_key(|path| (failed.get(path).copied().unwrap_or(0), path.clone()));
    waiting.truncate(MAX_CONNECTOR_SWEEP_FILES);
    // Assume the worst of each. `taken` corrects this for the ones that work out.
    let last = failed.values().copied().max().unwrap_or(0);
    for (n, path) in waiting.iter().enumerate() {
        failed.insert(path.clone(), last + 1 + n as u64);
    }
    waiting
}

fn taken(connector_id: &str, path: &StdPath) {
    let mut not_taken = NOT_TAKEN.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(failed) = not_taken.get_mut(connector_id) {
        failed.remove(path);
    }
}

struct ConnectorSweepGuard {
    connector_id: String,
}

impl ConnectorSweepGuard {
    fn try_acquire(connector_id: &str) -> Result<Self, ApiError> {
        let set = ACTIVE_CONNECTOR_SWEEPS.get_or_init(|| Mutex::new(HashSet::new()));
        let mut guard = set.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.insert(connector_id.to_string()) {
            return Err(ApiError::Conflict(format!(
                "Transfer connector '{connector_id}' sweep is already in progress"
            )));
        }
        Ok(Self {
            connector_id: connector_id.to_string(),
        })
    }
}

impl Drop for ConnectorSweepGuard {
    fn drop(&mut self) {
        if let Some(set) = ACTIVE_CONNECTOR_SWEEPS.get() {
            let mut guard = set.lock().unwrap_or_else(|e| e.into_inner());
            guard.remove(&self.connector_id);
        }
    }
}

async fn remove_confined_quarantine_artifact(data_dir: &StdPath, rel: &str) {
    let trimmed = rel.trim();
    if trimmed.is_empty() {
        return;
    }
    let mut parts: Vec<&str> = Vec::new();
    for comp in StdPath::new(trimmed).components() {
        match comp {
            Component::Normal(os) => {
                let Some(s) = os.to_str() else {
                    return;
                };
                if s.is_empty() || s == "." || s == ".." {
                    return;
                }
                parts.push(s);
            }
            _ => return,
        }
    }
    let Some((file_name, parent_parts)) = parts.split_last() else {
        return;
    };
    let target_path = if parent_parts.is_empty() {
        let transfers_root = data_dir.join("transfers");
        if tokio::fs::symlink_metadata(&transfers_root)
            .await
            .is_ok_and(|m| m.file_type().is_symlink())
        {
            return;
        }
        transfers_root.join(file_name)
    } else {
        let parent_rel = parent_parts.join("/");
        let Ok(confined_dir) = resolve_confined_transfer_dir(data_dir, &parent_rel) else {
            return;
        };
        confined_dir.join(file_name)
    };
    if let Ok(meta) = tokio::fs::symlink_metadata(&target_path).await {
        if meta.file_type().is_file() {
            if let Err(err) = tokio::fs::remove_file(&target_path).await {
                tracing::warn!(
                    path = %target_path.display(),
                    error = %err,
                    "failed removing confined quarantine artifact"
                );
            }
        }
    }
}

fn is_external_egress_prohibited(state: &AppState, classification: &str) -> bool {
    if state.is_restricted_classification(classification) {
        return true;
    }
    if !state
        .markings()
        .restricted()
        .eq_ignore_ascii_case(state.markings().unrestricted())
        && state
            .markings()
            .document_dominates(classification, state.markings().restricted())
            .unwrap_or(false)
    {
        return true;
    }
    false
}

/// Key in `gatekeeper_summary` recording that `clean_sha256` is the decrypted original rather than
/// CDR output. The hash stays in `clean_sha256` so retention still tracks the blob.
const RAW_PLAINTEXT_MARKER: &str = "clean_sha256_is_raw_plaintext";

fn gatekeeper_summary_json(
    gk_eval: &GatekeeperEvalOutput,
    scan: &ReleaseScan,
    was_decrypted: bool,
) -> Value {
    let mut summary = scan.attach_to(&gk_eval.decision);
    if was_decrypted && gk_eval.output_bytes.is_none() {
        if let Some(obj) = summary.as_object_mut() {
            obj.insert(RAW_PLAINTEXT_MARKER.to_string(), Value::Bool(true));
        }
    }
    summary
}

/// Hash of the sanitised artifact, or `None` when only original bytes exist.
fn sanitized_artifact_sha(item: &TransferQuarantineItem) -> Option<&str> {
    let is_raw = item
        .gatekeeper_summary
        .get(RAW_PLAINTEXT_MARKER)
        .and_then(Value::as_bool)
        .unwrap_or(false);
    item.clean_sha256.as_deref().filter(|_| !is_raw)
}

/// Whether CDR really ran on the released artifact, for the signed receipt.
fn receipt_cdr_applied(item: &TransferQuarantineItem) -> bool {
    sanitized_artifact_sha(item).is_some() && gatekeeper_stage_passed(item, "deep_cdr")
}

fn gatekeeper_stage_passed(item: &TransferQuarantineItem, stage: &str) -> bool {
    item.gatekeeper_summary
        .get("stages")
        .and_then(Value::as_array)
        .and_then(|stages| {
            stages
                .iter()
                .find(|s| s.get("stage").and_then(Value::as_str) == Some(stage))
        })
        .and_then(|s| s.get("status").and_then(Value::as_str))
        .is_some_and(|status| matches!(status, "pass" | "sanitized"))
}

fn quarantine_item_cdr_ok(item: &TransferQuarantineItem) -> bool {
    if sanitized_artifact_sha(item).is_none() {
        return false;
    }
    if item.reasons.iter().any(|r| {
        matches!(
            r,
            QuarantineReason::CdrDisallowed
                | QuarantineReason::UnsupportedFileType
                | QuarantineReason::EncryptedArchive
        )
    }) {
        return false;
    }
    if let Some(stages) = item
        .gatekeeper_summary
        .get("stages")
        .and_then(Value::as_array)
    {
        if let Some(cdr_stage) = stages
            .iter()
            .find(|s| s.get("stage").and_then(Value::as_str) == Some("deep_cdr"))
        {
            return matches!(
                cdr_stage.get("status").and_then(Value::as_str),
                Some("pass" | "sanitized")
            );
        }
    }
    false
}

fn quarantine_item_dlp_blocked(item: &TransferQuarantineItem) -> bool {
    if item.reasons.contains(&QuarantineReason::DlpViolation) {
        return true;
    }
    if item
        .gatekeeper_summary
        .get("dlp_matches")
        .and_then(Value::as_u64)
        .unwrap_or(0)
        > 0
    {
        return true;
    }
    if let Some(stages) = item
        .gatekeeper_summary
        .get("stages")
        .and_then(Value::as_array)
    {
        if let Some(dlp_stage) = stages
            .iter()
            .find(|s| s.get("stage").and_then(Value::as_str) == Some("proactive_dlp"))
        {
            return dlp_stage.get("status").and_then(Value::as_str) != Some("pass");
        }
    }
    true
}

fn quarantine_item_has_active_hazard(item: &TransferQuarantineItem) -> bool {
    item.reasons.iter().any(|r| {
        matches!(
            r,
            QuarantineReason::ThreatScoreExceeded
                | QuarantineReason::CdrDisallowed
                | QuarantineReason::DlpViolation
                | QuarantineReason::TypeMismatch
                | QuarantineReason::CveGateBlocked
                | QuarantineReason::EncryptedArchive
                | QuarantineReason::MarkingMismatch
                | QuarantineReason::MipLabelMismatch
                | QuarantineReason::RmsProtected
                | QuarantineReason::DirtyWordMatch
                | QuarantineReason::CaveatBlocked
                | QuarantineReason::StructuredDataInvalid
        )
    })
}

/// Content-policy hazards that CDR alone does NOT remediate (embedded protective markings,
/// MIP labels, RMS encryption, dirty words, caveats, or invalid structured schemas).
fn quarantine_item_has_content_policy_hazard(item: &TransferQuarantineItem) -> bool {
    item.reasons.iter().any(|r| {
        matches!(
            r,
            QuarantineReason::MarkingMismatch
                | QuarantineReason::MipLabelMismatch
                | QuarantineReason::RmsProtected
                | QuarantineReason::DirtyWordMatch
                | QuarantineReason::CaveatBlocked
                | QuarantineReason::StructuredDataInvalid
        )
    })
}

/// Lift an item's effective source classification against any higher marking detected inside the
/// file so clearance and directional checks evaluate against `max(declared, detected)`.
fn effective_source_classification(
    state: &AppState,
    declared: &str,
    highest_detected: Option<&str>,
) -> String {
    let Some(det) = highest_detected.map(str::trim).filter(|s| !s.is_empty()) else {
        return declared.to_string();
    };
    state
        .markings()
        .max_classification(declared, det)
        .unwrap_or_else(|_| det.to_string())
}

/// Run untrusted archive/PDF decryption and protective-marking/MIP/keyword inspection on a
/// blocking thread pool so CPU/IO work never stalls Tokio async workers.
async fn inspect_and_decrypt_off_thread(
    state: &AppState,
    bytes: Vec<u8>,
    filename: String,
    file_password: Option<String>,
    declared_classification: String,
    target_classification: String,
    dir_policy: DirectionalPolicy,
) -> ApiResult<(
    DecryptOutcome,
    Vec<u8>,
    Option<String>,
    ContentInspectionReport,
)> {
    let markings = state.markings().clone();
    tokio::task::spawn_blocking(move || {
        let decrypt_outcome = attempt_controlled_decryption(
            &bytes,
            &filename,
            file_password.as_deref(),
            &dir_policy.decryption_passwords,
        );
        let (effective_bytes, decrypt_failed_reason) = match &decrypt_outcome {
            DecryptOutcome::NotEncrypted => (bytes, None),
            DecryptOutcome::Decrypted {
                plaintext_bytes, ..
            } => (plaintext_bytes.clone(), None),
            DecryptOutcome::FailedClosed { reason, .. } => (bytes, Some(reason.clone())),
        };
        let content_report = inspect_file_markings_and_keywords(
            &effective_bytes,
            &filename,
            &declared_classification,
            &target_classification,
            &dir_policy,
            &markings,
        );
        (
            decrypt_outcome,
            effective_bytes,
            decrypt_failed_reason,
            content_report,
        )
    })
    .await
    .map_err(|e| ApiError::Internal(format!("Content inspection worker failed: {e}")))
}

/// Inspect what the rebuild step produced, if it changed anything, and return the report about both
/// files. What is released is the rebuilt one.
#[allow(clippy::too_many_arguments)]
async fn inspect_rebuilt(
    state: &AppState,
    mut report: ContentInspectionReport,
    evaluated: &GatekeeperEvalOutput,
    original: &[u8],
    filename: &str,
    declared_classification: &str,
    target_classification: &str,
    dir_policy: &DirectionalPolicy,
) -> ApiResult<ContentInspectionReport> {
    let Some(rebuilt) = evaluated.output_bytes.clone() else {
        return Ok(report);
    };
    if rebuilt == original {
        return Ok(report);
    }
    let (filename, policy) = (filename.to_string(), dir_policy.clone());
    let declared = declared_classification.to_string();
    let target = target_classification.to_string();
    let markings = state.markings().clone();
    tokio::task::spawn_blocking(move || {
        inspect_rebuilt_file(
            &mut report,
            &rebuilt,
            &filename,
            &declared,
            &target,
            &policy,
            &markings,
        );
        report
    })
    .await
    .map_err(|e| ApiError::Internal(format!("Content inspection worker failed: {e}")))
}

pub(crate) fn apply_content_reasons(
    reasons: &mut Vec<QuarantineReason>,
    reason_details: &mut Vec<String>,
    decrypt_failed_reason: Option<String>,
    content_report: &ContentInspectionReport,
) {
    if let Some(dec_msg) = decrypt_failed_reason {
        push_unique_reason(reasons, QuarantineReason::EncryptedArchive);
        reason_details.push(dec_msg);
    }
    if content_report.rms_protected {
        push_unique_reason(reasons, QuarantineReason::RmsProtected);
    }
    if content_report.exceeds_declared_classification
        || content_report.exceeds_target_classification
    {
        push_unique_reason(reasons, QuarantineReason::MarkingMismatch);
    }
    if content_report.mip_exceeds_target_classification {
        push_unique_reason(reasons, QuarantineReason::MipLabelMismatch);
    }
    if !content_report.dirty_word_hits.is_empty() {
        push_unique_reason(reasons, QuarantineReason::DirtyWordMatch);
    }
    if !content_report.blocked_caveat_hits.is_empty() {
        push_unique_reason(reasons, QuarantineReason::CaveatBlocked);
    }
    for msg in &content_report.hold_reasons {
        reason_details.push(msg.clone());
    }
}

/// Redact exact agency dirty-word patterns from non-admin responses so submitters cannot probe the
/// secret keyword list.
fn redact_content_report_for_non_admin(
    report: &ContentInspectionReport,
) -> ContentInspectionReport {
    let mut r = report.clone();
    if !r.dirty_word_hits.is_empty() {
        for hit in &mut r.dirty_word_hits {
            hit.term = "[redacted]".to_string();
        }
    }
    r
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
    resp.headers_mut().insert(
        CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, must-revalidate"),
    );
    resp.headers_mut()
        .insert(PRAGMA, HeaderValue::from_static("no-cache"));
    resp.headers_mut().insert(
        VARY,
        HeaderValue::from_static("Cookie, Authorization, X-Share-Passphrase"),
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

fn caller_has_explicit_role(user: &User, role: &str) -> bool {
    user.roles.iter().any(|r| r.eq_ignore_ascii_case(role))
}

pub(crate) fn caller_can_approve(caller: &CallerAuth) -> bool {
    caller.is_effective_admin() || caller_has_explicit_role(&caller.user, "approver")
}

pub(crate) fn caller_can_audit(caller: &CallerAuth) -> bool {
    caller.is_effective_admin() || caller_has_explicit_role(&caller.user, "auditor")
}

fn caller_can_view_quarantine_item(caller: &CallerAuth, item: &TransferQuarantineItem) -> bool {
    caller_can_approve(caller)
        || caller_can_audit(caller)
        || item.submitter.eq_ignore_ascii_case(&caller.user.username)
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
            ("proactive_dlp", "blocked" | "quarantined") => {
                push_unique_reason(&mut reasons, QuarantineReason::DlpViolation);
            }
            ("vuln_sbom", "blocked" | "quarantined") => {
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

/// Council H6: DLP gate fails closed when DLP did not run (`None`), did not finish, or detected any matches
/// (even in detect-only mode) or blocked the payload.
fn is_dlp_blocked(gk_eval: &GatekeeperEvalOutput) -> bool {
    match gk_eval.dlp_report.as_ref() {
        Some(rep) => {
            rep.blocked || rep.truncated || rep.total_matches > 0 || !rep.findings.is_empty()
        }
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
    let write_synced = async {
        use tokio::io::AsyncWriteExt;
        let mut f = tokio::fs::File::create(&tmp_path).await?;
        f.write_all(bytes).await?;
        // Callers may delete the only other copy next, so the data must be on disk first.
        f.sync_all().await
    };
    if let Err(e) = write_synced.await {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(format!("Failed writing temp output file: {e}"));
    }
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
            // The address is left out, because the rest of it can be a secret.
            tracing::warn!(error = %err, "transfer status callback delivery failed");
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

fn validate_share_access(state: &AppState, share: &ExternalShare) -> ApiResult<()> {
    if share.revoked {
        return Err(ApiError::Forbidden(
            "Share link has been revoked".to_string(),
        ));
    }
    let now = Utc::now();
    if now >= share.expires_at {
        return Err(ApiError::Forbidden("Share link has expired".to_string()));
    }
    if share.max_uses.is_some_and(|limit| share.use_count >= limit) {
        return Err(ApiError::Forbidden(
            "Share link usage limit has been reached".to_string(),
        ));
    }
    if !state.no_auth {
        match state.db().get_user(&share.created_by)? {
            Some(creator) if creator.is_active => {}
            _ => {
                return Err(ApiError::Forbidden(
                    "Share link is no longer active".to_string(),
                ));
            }
        }
    }
    if let Some(ref qid) = share.quarantine_id {
        let Some(q_item) = state.db().get_quarantine_item(qid)? else {
            return Err(ApiError::Forbidden(
                "Underlying transfer release is no longer valid".to_string(),
            ));
        };
        if q_item.status != QuarantineStatus::ApprovedReleased
            || q_item.expires_at.is_some_and(|exp| exp <= now)
        {
            return Err(ApiError::Forbidden(
                "Underlying transfer release has expired or been revoked".to_string(),
            ));
        }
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

    // Atomically pre-reserve an attempt slot BEFORE Argon2id verification so concurrent
    // bursts cannot bypass the 10-attempt lockout or exhaust blocking workers (F-8dd5f0651f).
    let rate_key = format!("share_pass:{}", share.id);
    if !state.try_consume_login_attempt(&rate_key, MAX_SHARE_PASSPHRASE_FAILURES) {
        return Err(ApiError::TooManyRequests(
            "Too many passphrase attempts; please wait before retrying".to_string(),
        ));
    }

    let _permit =
        state.argon2_semaphore.acquire().await.map_err(|_| {
            ApiError::Internal("Passphrase verification semaphore closed".to_string())
        })?;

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
    state.clear_login_failures(&rate_key);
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
    for builtin in policies::BUILTIN_DIRECTIONAL_POLICY_NAMES {
        if let Some(p) = by_name.remove(builtin) {
            items.push(p);
        }
    }
    items.extend(by_name.into_values());
    Ok(items)
}

/// `GET /api/v4/transfer/policy` — List built-in and custom directional cross-domain policies.
/// Sensitive policy secrets (`decryption_passwords`, `dirty_words`, `blocked_caveats`) are
/// redacted for non-admin callers.
pub async fn list_directional_policies(
    State(state): State<AppState>,
    caller: CallerAuth,
) -> ApiResult<ApiJson<Value>> {
    let mut items = merged_directional_policies(&state)?;
    if !caller.is_effective_admin() {
        for p in &mut items {
            p.decryption_passwords.clear();
            p.dirty_words.clear();
            p.blocked_caveats.clear();
        }
    }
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
    let is_builtin = policies::is_builtin(
        &policies::BUILTIN_DIRECTIONAL_POLICY_NAMES,
        &normalized_name,
    );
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
    // No schema registry exists, so a named schema could never be checked. Refuse the setting
    // rather than accept a control that does nothing.
    if policy
        .structured_schema_name
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        return Err(ApiError::BadRequest(
            "structured_schema_name is not supported on transfer policies; validate payloads with /api/v4/gatekeeper/structured/validate"
                .to_string(),
        ));
    }
    policy.required_approvals = policy
        .required_approvals
        .clamp(1, gantry_models::MAX_REQUIRED_APPROVALS);
    policy.updated_at = Utc::now();

    let before = state.db().get_directional_policy(&policy.name)?;
    state.db().put_directional_policy(&policy)?;
    let _ = state.db().append_audit_log(
        &admin.username,
        "directional_policy.save",
        &policy.name,
        "success",
        with_changes(
            json!({
                "is_builtin": policy.is_builtin,
                "source_domain": policy.source_domain,
                "target_domain": policy.target_domain,
                "allow_low_to_high": policy.allow_low_to_high,
                "allow_high_to_low": policy.allow_high_to_low,
                "require_human_approval_high_to_low": policy.require_human_approval_high_to_low,
                "required_approvals": policy.required_approvals,
                "require_cdr_before_release": policy.require_cdr_before_release,
                "require_dlp_clean": policy.require_dlp_clean,
            }),
            before.as_ref(),
            &policy,
        ),
    );

    ok(policy)
}

/// `DELETE /api/v4/transfer/policy/{name}` — Delete a custom directional policy (Admin only).
pub async fn delete_directional_policy(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(name): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let normalized = name.trim().to_ascii_lowercase();
    refuse_if_connectors_use("directional policy", &normalized, &state, |conn| {
        &conn.directional_policy_name
    })?;
    let deleted = state.db().delete_directional_policy(&normalized)?;
    let _ = state.db().append_audit_log(
        &admin.username,
        "directional_policy.delete",
        &normalized,
        "success",
        json!({ "deleted": deleted }),
    );
    ok(json!({
        "deleted": deleted,
        "name": normalized,
    }))
}

/// Refuse to delete a profile or policy that connectors still name, because they would stop.
pub(crate) fn refuse_if_connectors_use(
    what: &str,
    name: &str,
    state: &AppState,
    named: impl Fn(&TransferConnector) -> &str,
) -> ApiResult<()> {
    let users: Vec<String> = state
        .db()
        .list_transfer_connectors()?
        .into_iter()
        .filter(|conn| named(conn).trim().eq_ignore_ascii_case(name))
        .map(|conn| conn.name)
        .collect();
    if users.is_empty() {
        return Ok(());
    }
    Err(ApiError::Conflict(format!(
        "Cannot delete {what} '{name}': still used by connector(s): {}",
        users.join(", ")
    )))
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
    #[serde(default)]
    password: Option<String>,
}

/// `POST /api/v4/transfer/submit` — Submit a controlled cross-domain transfer with optional
/// `Idempotency-Key`, directional policy enforcement, Gatekeeper evaluation, quarantine hold,
/// and HMAC-signed webhook callback delivery.
pub async fn submit_transfer(
    State(state): State<AppState>,
    caller: CallerAuth,
    Query(query): Query<SubmitTransferQuery>,
    req: Request,
) -> ApiResult<Response> {
    let user = caller.user.clone();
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
    let mut file_password = super::file_password_header(req.headers())?;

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
                    "password" | "file_password" if file_password.is_none() => {
                        file_password = super::file_password(trimmed)?;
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
        if file_password.is_none() {
            file_password = super::file_password(body.password.as_deref().unwrap_or_default())?;
        }
        decode_json_bytes(body.content, body.content_base64, "transfer")?
    } else {
        let raw = Bytes::from_request(req, &state)
            .await
            .map_err(|e| ApiError::BadRequest(format!("Failed reading transfer body: {e}")))?;
        raw.to_vec()
    };

    ensure_payload_bounds(&state, &bytes, "Transfer")?;

    let final_filename = sanitize_metadata_filename(
        filename.as_deref().unwrap_or("transfer.bin"),
        "transfer.bin",
    );
    let effective_policy_name = policy_name
        .unwrap_or_else(|| "one-way-low-to-high".to_string())
        .trim()
        .to_ascii_lowercase();
    let effective_profile_name = profile_name
        .unwrap_or_else(|| "default".to_string())
        .trim()
        .to_ascii_lowercase();

    let mut classification =
        state.normalize_and_check_classification(&user, classification_raw.as_deref())?;
    let orig_sha = sha256_hex(&bytes);
    // Council H2 + X-e792af1393 + F-6f72d4650f: If this exact artifact already exists in
    // Gantry's file registry, lift the effective source classification fail-closed (never
    // ignoring DisjointGroups) and never disclose the stored classification marking to
    // uncleared callers.
    if let Some(existing_file) = state.db().get_file(&orig_sha)? {
        let existing_accessible = !state.markings().enforce()
            || state
                .markings()
                .is_accessible(&user.classification, &existing_file.classification)
                .unwrap_or(false);
        if !existing_accessible {
            return Err(ApiError::Forbidden(
                "Transfer rejected: insufficient classification clearance for artifact".to_string(),
            ));
        }
        match state
            .markings()
            .max_classification(&classification, &existing_file.classification)
        {
            Ok(lifted) => {
                classification = lifted;
            }
            Err(_) => {
                return Err(ApiError::Forbidden(
                    "Transfer rejected: artifact classification is incompatible with requested source classification"
                        .to_string(),
                ));
            }
        }
        let lifted_accessible = !state.markings().enforce()
            || state
                .markings()
                .is_accessible(&user.classification, &classification)
                .unwrap_or(false);
        if !lifted_accessible {
            return Err(ApiError::Forbidden(
                "Transfer rejected: insufficient classification clearance for artifact".to_string(),
            ));
        }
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
    let password_hash = file_password
        .as_deref()
        .map(|p| sha256_hex(p.as_bytes()))
        .unwrap_or_default();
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
        &password_hash,
    ]);

    let scoped_idem_key = idempotency_key
        .as_ref()
        .map(|k| format!("transfer:{}:{k}", user.username));
    let mut idem_guard: Option<IdempotencyClaimGuard> = None;
    if let Some(ref scoped_key) = scoped_idem_key {
        if let Some(existing) = state.db().claim_or_get_idempotency(
            scoped_key,
            &request_hash,
            Utc::now(),
            IDEMPOTENCY_IN_PROGRESS_TTL_SECS,
        )? {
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
                    if let Some(obj) = val.get_mut("api_response").and_then(Value::as_object_mut) {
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
        idem_guard = Some(IdempotencyClaimGuard::new(
            Arc::clone(state.db()),
            scoped_key.clone(),
            request_hash.clone(),
        ));
    }

    if let Some(ref url) = callback_url {
        if let Err(err) = validate_callback_url(url) {
            return Err(ApiError::Forbidden(format!(
                "Transfer callback_url rejected: {err}"
            )));
        }
    }

    let profile = policies::gatekeeper_profile(state.db(), &effective_profile_name)?;
    let cdr_policy = policies::cdr_policy(state.db(), &profile.cdr_policy_name)?;
    let dlp_policy = policies::dlp_policy(state.db(), &profile.dlp_policy_name)?;
    let dir_policy = policies::directional_policy(state.db(), &effective_policy_name)?;

    state.filestore().put(&orig_sha, &bytes).await?;

    let cdr_passwords: Vec<String> = file_password
        .iter()
        .chain(dir_policy.decryption_passwords.iter())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && s.len() <= 256)
        .take(8)
        .map(str::to_string)
        .collect();

    // Priority 1 Items 1, 2, 3, 5: Off-thread decryption + protective markings, MIP labels,
    // RMS detection, caveats (AUSTEO/AGAO/REL TO), and per-policy dirty-word lists.
    let (decrypt_outcome, effective_bytes, decrypt_failed_reason, content_report) =
        inspect_and_decrypt_off_thread(
            &state,
            bytes.clone(),
            final_filename.clone(),
            file_password,
            classification.clone(),
            target_classification.clone(),
            dir_policy.clone(),
        )
        .await?;
    let was_decrypted = matches!(decrypt_outcome, DecryptOutcome::Decrypted { .. });
    let effective_sha = if was_decrypted {
        let sha = sha256_hex(&effective_bytes);
        state.filestore().put(&sha, &effective_bytes).await?;
        Some(sha)
    } else {
        None
    };

    let should_scan = run_scan.unwrap_or(effective_bytes.len() <= DEFAULT_INLINE_SCAN_LIMIT_BYTES);
    let scan = if should_scan {
        state
            .engine
            .scan_for_release(ReleaseScanRequest {
                bytes: effective_bytes.clone(),
                filename: final_filename.clone(),
                source: format!("transfer:{}", dir_policy.name),
                classification: classification.clone(),
                actor: user.username.clone(),
                clearance: Some(user.classification.clone()),
                scope: ScanScope::Full,
                timeout_secs: INLINE_SCAN_TIMEOUT_SECS,
            })
            .await
    } else if effective_bytes.len() > DEFAULT_INLINE_SCAN_LIMIT_BYTES {
        ReleaseScan::not_run(format!(
            "Payload ({} bytes) exceeded inline malware scan limit ({} bytes); held fail-closed for manual review",
            effective_bytes.len(),
            DEFAULT_INLINE_SCAN_LIMIT_BYTES
        ))
    } else {
        ReleaseScan::not_run(
            "Inline malware scan disabled by caller; held fail-closed for manual review",
        )
    };

    let mut effective_cdr_policy = cdr_policy.clone();
    effective_cdr_policy.decryption_passwords = cdr_passwords;

    let mut gk_eval = evaluate_gatekeeper_isolated(
        &state,
        effective_bytes.clone(),
        final_filename.clone(),
        scan.score,
        classification.clone(),
        profile.clone(),
        effective_cdr_policy,
        dlp_policy.clone(),
    )
    .await?;
    scan.annotate(&mut gk_eval.decision);
    let content_report = inspect_rebuilt(
        &state,
        content_report,
        &gk_eval,
        &effective_bytes,
        &final_filename,
        &classification,
        &target_classification,
        &dir_policy,
    )
    .await?;
    let effective_src_cls = effective_source_classification(
        &state,
        &classification,
        content_report.highest_detected_marking.as_deref(),
    );

    let cdr_ok = is_cdr_clean_or_sanitized(&gk_eval) && decrypt_failed_reason.is_none();
    let dlp_blocked = is_dlp_blocked(&gk_eval);
    let dir_eval = evaluate_directional_transfer(
        state.markings(),
        &dir_policy,
        &effective_src_cls,
        &target_classification,
        cdr_ok,
        dlp_blocked,
    );

    let clean_sha256 = if let Some(ref clean_bytes) = gk_eval.output_bytes {
        let sha = sha256_hex(clean_bytes);
        state.filestore().put(&sha, clean_bytes).await?;
        Some(sha)
    } else if was_decrypted {
        // Ensure inspected plaintext bytes (never the encrypted wrapper) are stored for release.
        effective_sha.clone()
    } else {
        None
    };

    let content_hold_required =
        !content_report.hold_reasons.is_empty() || content_report.block_recommended;
    let urgent_flag = urgent.unwrap_or(false);
    // Council H6 + ISM controls: Fail closed whenever inline scan skipped, decryption failed,
    // or embedded protective markings / MIP labels / RMS / dirty words / caveats triggered.
    let hold_in_quarantine = !dir_eval.allowed
        || dir_eval.requires_human_approval
        || !gk_eval.decision.allowed
        || urgent_flag
        || scan.hold_reason.is_some()
        || decrypt_failed_reason.is_some()
        || content_hold_required;
    let released = !hold_in_quarantine;

    let (mut reasons, mut reason_details) = collect_quarantine_reasons(
        &gk_eval,
        Some(&dir_eval),
        urgent_flag,
        urgent_justification.as_deref(),
    );
    if let Some(ref hold) = scan.hold_reason {
        push_unique_reason(&mut reasons, QuarantineReason::ManualHold);
        reason_details.push(hold.clone());
    }
    apply_content_reasons(
        &mut reasons,
        &mut reason_details,
        decrypt_failed_reason,
        &content_report,
    );
    let remediation_steps = remediation_steps_for_reasons(&reasons);

    let now = Utc::now();
    let expires_at = retention_days.map(|d| now + Duration::days(i64::from(d.clamp(1, 3650))));
    let item_status = if content_report.block_recommended {
        QuarantineStatus::Rejected
    } else if released {
        QuarantineStatus::ApprovedReleased
    } else {
        QuarantineStatus::PendingReview
    };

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
        highest_detected_marking: content_report.highest_detected_marking.clone(),
        direction: dir_eval.direction,
        policy_name: dir_policy.name.clone(),
        profile_name: profile.name.clone(),
        submitter: user.username.clone(),
        sponsor: None,
        status: item_status,
        reasons,
        reason_details,
        urgent: urgent_flag,
        urgent_justification,
        callback_url,
        retention_purpose,
        expires_at,
        created_at: now,
        updated_at: now,
        required_approvals: dir_policy
            .required_approvals
            .clamp(1, gantry_models::MAX_REQUIRED_APPROVALS),
        approvals: Vec::new(),
        gatekeeper_summary: gatekeeper_summary_json(&gk_eval, &scan, was_decrypted),
        quarantine_file_rel: None,
    };

    state.db().put_quarantine_item(&item)?;
    let tx_sink_ev = gantry_core::SinkEvent::from_transfer(
        "transfer_submit",
        &item,
        &user.username,
        std::collections::BTreeMap::new(),
    );
    state.engine.sinks().enqueue_event(&tx_sink_ev);
    if let Some(ref cdr_rep) = gk_eval.cdr_report {
        let cdr_ev = gantry_core::SinkEvent::from_cdr_report(
            cdr_rep,
            &user.username,
            "transfer",
            &item.classification,
        );
        state.engine.sinks().enqueue_event(&cdr_ev);
    }
    let _ = state.db().append_audit_log(
        &user.username,
        "transfer.submit",
        &item.id,
        item.status.as_str(),
        json!({
            "filename": item.filename,
            "sha256": item.sha256,
            "clean_sha256": item.clean_sha256,
            "direction": item.direction,
            "classification": item.classification,
            "target_classification": item.target_classification,
            "highest_detected_marking": item.highest_detected_marking,
            "policy_name": item.policy_name,
            "profile_name": item.profile_name,
            "urgent": item.urgent,
            "reasons": item.reasons,
            "malware_scan": scan.audit_summary(),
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
        gk_eval
            .output_bytes
            .as_ref()
            .map(|b| STANDARD.encode(b))
            .or_else(|| {
                if was_decrypted {
                    Some(STANDARD.encode(&effective_bytes))
                } else {
                    None
                }
            })
    } else {
        None
    };

    let notif_event = match item.status {
        QuarantineStatus::ApprovedReleased => TransferNotificationEvent::Released,
        QuarantineStatus::Rejected => TransferNotificationEvent::Rejected,
        _ => TransferNotificationEvent::Held,
    };
    spawn_transfer_notification(
        TransferNotificationPayload {
            event: notif_event.as_str().to_string(),
            transfer_id: item.id.clone(),
            filename: item.filename.clone(),
            status: item.status.as_str().to_string(),
            submitter: item.submitter.clone(),
            source_domain: item.source_domain.clone(),
            target_domain: item.target_domain.clone(),
            classification: item.classification.clone(),
            target_classification: item.target_classification.clone(),
            summary: match item.status {
                QuarantineStatus::ApprovedReleased => {
                    "Transfer passed all security checks and was released.".to_string()
                }
                QuarantineStatus::Rejected => {
                    format!(
                        "Transfer blocked by policy ({} reason(s)).",
                        item.reasons.len()
                    )
                }
                _ => format!(
                    "Transfer held for review ({} reason(s)).",
                    item.reasons.len()
                ),
            },
            reasons: item
                .reasons
                .iter()
                .map(|r| r.as_str().to_string())
                .collect(),
            remediation_steps: remediation_steps.clone(),
            timestamp: now,
        },
        user.email.clone(),
        state.callback_signing_secret.clone(),
    );

    let visible_report = if caller.is_effective_admin() {
        content_report.clone()
    } else {
        redact_content_report_for_non_admin(&content_report)
    };
    let cached_response_data = json!({
        "transfer": item,
        "directional": dir_eval,
        "gatekeeper": gk_eval.decision,
        "content_inspection": visible_report,
        "decryption": decrypt_outcome,
        "remediation_steps": remediation_steps,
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

    // Council M1 + X-2675d7d041 + X-6e7ad2c7bb: Never persist raw file bytes (`clean_base64`)
    // inside `idempotency_keys`, finalize atomically matching key + request_hash + status=102,
    // and disarm the RAII Drop guard only once finalized.
    if let Some(mut guard) = idem_guard {
        let cached_envelope =
            ApiEnvelope::with_status(StatusCode::OK.as_u16(), cached_response_data, "");
        match serde_json::to_string(&cached_envelope) {
            Ok(cached_json) => {
                let finalized_at = Utc::now();
                let rec = IdempotencyRecord {
                    key: guard.key.clone(),
                    request_hash: request_hash.clone(),
                    status_code: StatusCode::OK.as_u16(),
                    response_json: cached_json,
                    created_at: finalized_at,
                    expires_at: finalized_at + Duration::seconds(IDEMPOTENCY_TTL_SECS),
                };
                match state.db().finalize_idempotency_record(&rec) {
                    Ok(true) => {
                        guard.disarm();
                    }
                    Ok(false) => {
                        tracing::warn!(
                            key = %guard.key,
                            "idempotency claim was not finalized (lease expired or superseded)"
                        );
                    }
                    Err(err) => {
                        tracing::error!(
                            key = %guard.key,
                            error = %err,
                            "failed finalizing idempotency record"
                        );
                    }
                }
            }
            Err(err) => {
                tracing::error!(
                    key = %guard.key,
                    error = %err,
                    "failed serializing cached idempotency response"
                );
            }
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
    /// How many of the items the caller may see to skip.
    #[serde(default)]
    pub offset: Option<usize>,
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
    caller: CallerAuth,
    Query(q): Query<QuarantineListQuery>,
) -> ApiResult<ApiJson<Value>> {
    let offset = q.offset.unwrap_or(0);
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let (items, has_more) =
        visible_quarantine_items(&state, &caller, q.status.as_deref(), offset, limit)?;
    let total = items.len();
    ok(json!({
        "items": items,
        "total": total,
        "offset": offset,
        "limit": limit,
        "has_more": has_more,
    }))
}

/// Transfers that `caller` may see, newest first, and whether there are more after them.
///
/// Items the caller may not see are passed over rather than counted. Otherwise a busy system would
/// hide people's own transfers from them, and older ones still waiting from reviewers.
pub(crate) fn visible_quarantine_items(
    state: &AppState,
    caller: &CallerAuth,
    status: Option<&str>,
    offset: usize,
    limit: usize,
) -> ApiResult<(Vec<TransferQuarantineItem>, bool)> {
    let user = &caller.user;
    let sees_all = caller_can_approve(caller) || caller_can_audit(caller);
    let submitter = (!sees_all).then_some(user.username.as_str());
    let is_visible = |item: &TransferQuarantineItem| {
        [
            Some(item.classification.as_str()),
            Some(item.target_classification.as_str()).filter(|c| !c.trim().is_empty()),
            item.highest_detected_marking.as_deref(),
        ]
        .into_iter()
        .flatten()
        .all(|marking| state.ensure_accessible(user, marking).is_ok())
            && caller_can_view_quarantine_item(caller, item)
    };

    let mut visible = Vec::new();
    let mut to_skip = offset;
    let mut position = None;
    loop {
        let (page, next) = state
            .db()
            .quarantine_page(status, submitter, position.as_ref(), 500)?;
        for item in page.into_iter().filter(is_visible) {
            if to_skip > 0 {
                to_skip -= 1;
            } else if visible.len() == limit {
                return Ok((visible, true));
            } else {
                visible.push(item);
            }
        }
        if next.is_none() {
            return Ok((visible, false));
        }
        position = next;
    }
}

/// `GET /api/v4/transfer/quarantine/{id}` — Fetch a single quarantined transfer item.
pub async fn get_quarantine(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<TransferQuarantineItem>> {
    let user = &caller.user;
    let trimmed = id.trim();
    let item = state
        .db()
        .get_quarantine_item(trimmed)?
        .ok_or_else(|| ApiError::NotFound(format!("Transfer '{trimmed}' not found")))?;
    state.ensure_accessible(user, &item.classification)?;
    state.ensure_accessible(user, &item.target_classification)?;
    if let Some(ref detected_cls) = item.highest_detected_marking {
        state.ensure_accessible(user, detected_cls)?;
    }
    if !caller_can_view_quarantine_item(&caller, &item) {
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
    caller: CallerAuth,
    Path(id): Path<String>,
    Json(req): Json<ReviewQuarantineRequest>,
) -> ApiResult<ApiJson<TransferQuarantineItem>> {
    let user = &caller.user;
    if !caller_can_approve(&caller) {
        return Err(ApiError::Forbidden(
            "Approver or administrator role required to review quarantined transfers".to_string(),
        ));
    }
    if state.require_mfa && !state.no_auth {
        // Single sign-on does not ask for the Gantry code, so having one is not enough in a browser.
        let used_mfa = if caller.is_session_cookie {
            caller.session_second_factor
        } else {
            state
                .db()
                .get_user_mfa(&user.username)?
                .is_some_and(|m| m.enabled)
        };
        if !used_mfa {
            let _ = state.db().append_audit_log(
                &user.username,
                "transfer.mfa_required_blocked",
                id.trim(),
                "denied",
                json!({ "reason": "GANTRY_REQUIRE_MFA active but reviewer did not sign in with a second factor" }),
            );
            return Err(ApiError::Forbidden(
                if state.db().has_oidc_identity(&user.username)? {
                    "Reviewing transfers needs multi-factor authentication (GANTRY_REQUIRE_MFA), and your identity provider did not say that it asked you for a second factor. Ask an administrator to check the provider's second-factor setting, then sign out and sign in again."
                } else {
                    "Reviewing transfers needs multi-factor authentication (GANTRY_REQUIRE_MFA). Turn on two-factor authentication under Transfers → Folders & identity."
                }
                .to_string(),
            ));
        }
    }
    if req.urgent_override && !caller.is_effective_admin() {
        return Err(ApiError::Forbidden(
            "Only an administrator with extended (E) privileges may use urgent_override"
                .to_string(),
        ));
    }

    let trimmed = id.trim();
    let mut item = state
        .db()
        .get_quarantine_item(trimmed)?
        .ok_or_else(|| ApiError::NotFound(format!("Transfer '{trimmed}' not found")))?;

    state.ensure_accessible(user, &item.classification)?;
    state.ensure_accessible(user, &item.target_classification)?;
    if let Some(ref detected_cls) = item.highest_detected_marking {
        state.ensure_accessible(user, detected_cls)?;
    }

    if let Err(sod_err) = check_separation_of_duties(&item.submitter, &user.username) {
        let sod_details = json!({
            "submitter": item.submitter,
            "sponsor": item.sponsor,
            "reviewer": user.username,
            "action": req.action,
            "reason": sod_err,
        });
        let _ = state.db().append_audit_log(
            &user.username,
            "transfer.sod_blocked",
            &item.id,
            "denied",
            sod_details.clone(),
        );
        let sod_ev = gantry_core::SinkEvent::from_audit(
            &user.username,
            "transfer.sod_blocked",
            &item.id,
            "denied",
            &sod_details,
        );
        state.engine.sinks().enqueue_event(&sod_ev);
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

    let action = req.action.trim().to_ascii_lowercase();
    let new_status = match action.as_str() {
        "approve" => {
            // X-de4cc246b4 & X-67cd454859: Fail closed if the governing directional policy was
            // deleted, and ALWAYS re-evaluate against the live DirectionalPolicy.
            let dir_policy =
                policies::directional_policy(state.db(), &item.policy_name).map_err(|_| {
                    ApiError::Forbidden(format!(
                        "Directional policy '{}' no longer exists; transfer cannot be approved",
                        item.policy_name
                    ))
                })?;
            let cdr_ok = quarantine_item_cdr_ok(&item);
            let dlp_blocked = quarantine_item_dlp_blocked(&item);
            let effective_src_cls = effective_source_classification(
                &state,
                &item.classification,
                item.highest_detected_marking.as_deref(),
            );
            let live_dir_eval = evaluate_directional_transfer(
                state.markings(),
                &dir_policy,
                &effective_src_cls,
                &item.target_classification,
                cdr_ok,
                dlp_blocked,
            );

            // Never allow approving RMS-encrypted artifacts whose contents could not be inspected.
            if item.reasons.contains(&QuarantineReason::RmsProtected) {
                return Err(ApiError::Forbidden(
                    "RMS-encrypted files cannot be inspected by the gateway and cannot be approved for release; remove RMS protection and resubmit"
                        .to_string(),
                ));
            }

            // Council H3: Never allow breaking a unidirectional diode (`allow_high_to_low == false`)
            // or using urgent_override when forbidden by policy.
            if (item.direction == TransferDirection::HighToLow
                || live_dir_eval.direction == TransferDirection::HighToLow)
                && !dir_policy.allow_high_to_low
            {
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
            let effective_override = caller.is_effective_admin()
                && req.urgent_override
                && dir_policy.allow_urgent_override;

            if (!live_dir_eval.allowed
                || item.reasons.contains(&QuarantineReason::DirectionalBlocked))
                && !effective_override
            {
                return Err(ApiError::Forbidden(
                    "Transfer violates current directional policy and cannot be approved without an administrator urgent_override permitted by policy"
                        .to_string(),
                ));
            }
            // Council H1 + C2: Refuse approving raw unsanitized artifacts OR content-policy
            // hazards (marking mismatch, MIP mismatch, dirty words, blocked caveats, invalid
            // structured data) that CDR does not remove, unless explicitly overridden by an
            // effective administrator where permitted by policy.
            let has_active_hazard = quarantine_item_has_active_hazard(&item);
            let has_content_hazard = quarantine_item_has_content_policy_hazard(&item);
            if ((sanitized_artifact_sha(&item).is_none()
                && (has_active_hazard || dir_policy.require_cdr_before_release))
                || has_content_hazard)
                && !effective_override
            {
                return Err(ApiError::Forbidden(
                    "Cannot approve transfer with unresolved security or content-policy hazards without a permitted administrator urgent_override"
                        .to_string(),
                ));
            }
            // Enforce multi-approver quorum (N-of-M distinct human reviewers):
            // 1. A reviewer cannot approve the same transfer twice.
            if item.has_reviewer_approved(&user.username) {
                let _ = state.db().append_audit_log(
                    &user.username,
                    "transfer.duplicate_approval_blocked",
                    &item.id,
                    "denied",
                    json!({
                        "reviewer": user.username,
                        "approvals_collected": item.approvals_collected(),
                        "required_approvals": item.effective_required_approvals(),
                    }),
                );
                return Err(ApiError::Conflict(format!(
                    "Reviewer '{}' has already approved transfer '{}'; a distinct approver is required to satisfy quorum",
                    user.username, item.id
                )));
            }
            // 2. Honor the stricter of the item's required_approvals or live policy's required_approvals.
            let effective_required = item.effective_required_approvals().max(
                dir_policy
                    .required_approvals
                    .clamp(1, gantry_models::MAX_REQUIRED_APPROVALS),
            );
            item.required_approvals = effective_required;
            let approvals_after_this = item.approvals_collected().saturating_add(1);
            if approvals_after_this >= effective_required {
                QuarantineStatus::ApprovedReleased
            } else {
                QuarantineStatus::PendingReview
            }
        }
        "reject" => QuarantineStatus::Rejected,
        "remediate" => QuarantineStatus::Remediated,
        _ => {
            return Err(ApiError::BadRequest(
                "Review action must be one of: approve, reject, remediate".to_string(),
            ));
        }
    };

    let expected_updated_at = item.updated_at;
    let next_updated_at = if now <= expected_updated_at {
        expected_updated_at + chrono::Duration::microseconds(1)
    } else {
        now
    };
    item.status = new_status;
    item.updated_at = next_updated_at;
    item.approvals.push(ApprovalDecision {
        reviewer: user.username.clone(),
        action: action.clone(),
        justification: justification.to_string(),
        urgent_override: req.urgent_override,
        decided_at: now,
    });

    // Council H4 + Multi-Approver Quorum CAS: Atomic conditional update checking both status and
    // updated_at prevents concurrent approve/reject races and simultaneous quorum clobbering.
    let transitioned = state.db().transition_quarantine_item_cas(
        &item.id,
        QuarantineStatus::PendingReview,
        expected_updated_at,
        &item,
    )?;
    if !transitioned {
        return Err(ApiError::Conflict(format!(
            "Transfer '{}' was already reviewed, updated, or expired concurrently",
            item.id
        )));
    }

    let is_partial_quorum = item.status == QuarantineStatus::PendingReview;

    // X-8f560d5d50: Remove any confined raw copy in quarantine_subdir once a final review decision is reached.
    if !is_partial_quorum {
        if let Some(ref rel) = item.quarantine_file_rel {
            let data_dir = resolve_data_dir(&state);
            remove_confined_quarantine_artifact(&data_dir, rel).await;
        }
    }
    if matches!(
        item.status,
        QuarantineStatus::Rejected | QuarantineStatus::Remediated
    ) {
        let _ = state.db().revoke_shares_for_quarantine(&item.id);
    }
    if item.status == QuarantineStatus::ApprovedReleased {
        deliver_approved_connector_item(&state, &item).await;
    }

    let collected = item.approvals_collected();
    let required = item.effective_required_approvals();
    let audit_event = if is_partial_quorum {
        "transfer.approval_recorded"
    } else {
        "transfer.review"
    };
    let _ = state.db().append_audit_log(
        &user.username,
        audit_event,
        &item.id,
        item.status.as_str(),
        json!({
            "action": action,
            "submitter": item.submitter,
            "justification": justification,
            "urgent_override": req.urgent_override,
            "status": item.status,
            "approvals_collected": collected,
            "required_approvals": required,
            "remaining_approvals": required.saturating_sub(collected),
        }),
    );

    let mut review_extra = std::collections::BTreeMap::new();
    review_extra.insert("review_action".to_string(), action.clone());
    review_extra.insert(
        "remaining_approvals".to_string(),
        required.saturating_sub(collected).to_string(),
    );
    let review_sink_ev = gantry_core::SinkEvent::from_transfer(
        "transfer_review",
        &item,
        &user.username,
        review_extra,
    );
    state.engine.sinks().enqueue_event(&review_sink_ev);

    if !is_partial_quorum && item.callback_url.is_some() {
        let released = item.status == QuarantineStatus::ApprovedReleased;
        let cb_payload = build_transfer_callback_payload("transfer.reviewed", &item, released);
        spawn_callback_delivery(
            item.callback_url.clone(),
            state.callback_signing_secret.clone(),
            cb_payload,
        );
    }

    let submitter_email = state
        .db()
        .get_user(&item.submitter)
        .ok()
        .flatten()
        .and_then(|u| u.email);
    let review_event = match item.status {
        QuarantineStatus::ApprovedReleased => TransferNotificationEvent::Released,
        QuarantineStatus::Rejected => TransferNotificationEvent::Rejected,
        _ => TransferNotificationEvent::Held,
    };
    spawn_transfer_notification(
        TransferNotificationPayload {
            event: review_event.as_str().to_string(),
            transfer_id: item.id.clone(),
            filename: item.filename.clone(),
            status: item.status.as_str().to_string(),
            submitter: item.submitter.clone(),
            source_domain: item.source_domain.clone(),
            target_domain: item.target_domain.clone(),
            classification: item.classification.clone(),
            target_classification: item.target_classification.clone(),
            summary: format!(
                "Transfer {} by {}: {}",
                item.status.as_str(),
                user.username,
                justification
            ),
            reasons: item
                .reasons
                .iter()
                .map(|r| r.as_str().to_string())
                .collect(),
            remediation_steps: remediation_steps_for_reasons(&item.reasons),
            timestamp: now,
        },
        submitter_email,
        state.callback_signing_secret.clone(),
    );

    ok(item)
}

/// `GET /api/v4/transfer/quarantine/{id}/download` — Download an approved & released transfer blob.
pub async fn download_quarantine(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let user = &caller.user;
    let trimmed = id.trim();
    let item = state
        .db()
        .get_quarantine_item(trimmed)?
        .ok_or_else(|| ApiError::NotFound(format!("Transfer '{trimmed}' not found")))?;

    // X-2f9762d686: Enforce RBAC and clearance BEFORE inspecting or disclosing status or expiry.
    if !caller_can_view_quarantine_item(&caller, &item) {
        return Err(ApiError::Forbidden(
            "Insufficient permissions to download this transfer".to_string(),
        ));
    }
    if item.status == QuarantineStatus::ApprovedReleased {
        // Council M5 + CDS marking guard: Approved releases are gated on target_classification
        // AND any unresolved detected marking inside the artifact.
        state.ensure_accessible(user, &item.target_classification)?;
        if let Some(ref detected_cls) = item.highest_detected_marking {
            state.ensure_accessible(user, detected_cls)?;
        }
    } else {
        state.ensure_accessible(user, &item.classification)?;
        state.ensure_accessible(user, &item.target_classification)?;
        if let Some(ref detected_cls) = item.highest_detected_marking {
            state.ensure_accessible(user, detected_cls)?;
        }
        return Err(ApiError::Forbidden(format!(
            "Transfer '{}' cannot be downloaded while status is '{}' (must be approved_released)",
            item.id, item.status
        )));
    }
    let blob_sha = authorise_release_blob(&state, &item)?;
    let Some(bytes) = state.filestore().get(&blob_sha).await? else {
        return Err(ApiError::NotFound(format!(
            "Transfer blob '{blob_sha}' not found in filestore"
        )));
    };

    state.audit_before_handing_over(
        &user.username,
        "transfer.download",
        &item.id,
        json!({
            "filename": item.filename,
            "blob_sha256": blob_sha,
            "size": bytes.len(),
            "classification": item.target_classification,
        }),
    )?;

    Ok(build_download_response(bytes, &item.filename))
}

/// Decide which stored blob may leave for an approved transfer, re-checking expiry and the live
/// directional policy. Download, receipt bundles and diode packages all release bytes, so all
/// three go through here.
fn authorise_release_blob(state: &AppState, item: &TransferQuarantineItem) -> ApiResult<String> {
    if item.expires_at.is_some_and(|exp| exp <= Utc::now()) {
        return Err(ApiError::Forbidden(format!(
            "Transfer '{}' has expired and is no longer available for download",
            item.id
        )));
    }

    // X-de4cc246b4 & X-67cd454859: Fail closed if the directional policy was deleted and
    // re-enforce current directional prohibitions (direction & max_target_classification).
    let dir_policy = policies::directional_policy(state.db(), &item.policy_name).map_err(|_| {
        ApiError::Forbidden(format!(
            "Directional policy '{}' no longer exists; transfer download is blocked",
            item.policy_name
        ))
    })?;
    let cdr_ok = quarantine_item_cdr_ok(item);
    let dlp_blocked = quarantine_item_dlp_blocked(item);
    let effective_src_cls = effective_source_classification(
        state,
        &item.classification,
        item.highest_detected_marking.as_deref(),
    );
    let live_dir_eval = evaluate_directional_transfer(
        state.markings(),
        &dir_policy,
        &effective_src_cls,
        &item.target_classification,
        cdr_ok,
        dlp_blocked,
    );
    let has_override = item.approvals.iter().any(|a| a.urgent_override);
    if (item.direction == TransferDirection::HighToLow
        || live_dir_eval.direction == TransferDirection::HighToLow)
        && !dir_policy.allow_high_to_low
    {
        return Err(ApiError::Forbidden(format!(
            "Policy '{}' prohibits high-to-low release; download is blocked",
            dir_policy.name
        )));
    }
    let direction_prohibited = matches!(
        live_dir_eval.direction,
        TransferDirection::LowToHigh if !dir_policy.allow_low_to_high
    ) || matches!(
        live_dir_eval.direction,
        TransferDirection::Lateral if !dir_policy.allow_lateral
    );
    let max_cls = dir_policy.max_target_classification.trim();
    let exceeds_max_target = !max_cls.is_empty()
        && !state
            .markings()
            .document_dominates(max_cls, &item.target_classification)
            .unwrap_or(false);
    if (direction_prohibited || exceeds_max_target)
        && !(has_override && dir_policy.allow_urgent_override)
    {
        return Err(ApiError::Forbidden(format!(
            "Current directional policy '{}' prohibits releasing this transfer",
            dir_policy.name
        )));
    }

    // Council H1 + X-c109f04e74: Never silently fall back to raw unsanitized bytes when CDR
    // is required or active hazards (including CveGateBlocked/EncryptedArchive) are present,
    // unless an administrator recorded an explicit urgent_override permitted by policy.
    let has_active_hazard = quarantine_item_has_active_hazard(item);
    if let Some(clean) = sanitized_artifact_sha(item) {
        return Ok(clean.to_string());
    }
    if (dir_policy.require_cdr_before_release || has_active_hazard)
        && !(has_override && dir_policy.allow_urgent_override)
    {
        return Err(ApiError::Forbidden(
            "Transfer policy requires a CDR-cleaned artifact; raw original download is blocked"
                .to_string(),
        ));
    }
    // For a decrypted file this is the inspected plaintext, never the encrypted wrapper.
    Ok(item.clean_sha256.as_ref().unwrap_or(&item.sha256).clone())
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

/// Query parameters for `GET /api/v4/shares`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ShareListQuery {
    #[serde(default)]
    pub offset: Option<u64>,
    #[serde(default)]
    pub limit: Option<u64>,
    #[serde(default)]
    pub active_only: Option<bool>,
}

/// `GET /api/v4/transfer/share` — List external share links visible to the authenticated user.
pub async fn list_shares(
    State(state): State<AppState>,
    caller: CallerAuth,
    Query(q): Query<ShareListQuery>,
) -> ApiResult<ApiJson<Value>> {
    let user = &caller.user;
    let can_see_all = caller.is_effective_admin() || caller_can_audit(&caller);
    let owner_filter = if can_see_all {
        None
    } else {
        Some(user.username.as_str())
    };
    let active_only = q.active_only.unwrap_or(false);
    let offset = q.offset.unwrap_or(0);
    let limit = q.limit.unwrap_or(100).clamp(1, 500);

    let (items, total_matching) = state.db().list_external_shares_page(
        owner_filter,
        active_only,
        |marking| state.ensure_accessible(user, marking).is_ok(),
        offset,
        limit,
    )?;
    let total = items.len();
    ok(json!({
        "items": items,
        "total": total,
        "offset": offset,
        "limit": limit,
        "total_matching": total_matching,
    }))
}

/// `POST /api/v4/transfer/share` — Create a tokenized time-limited external share or entity dropbox.
pub async fn create_share(
    State(state): State<AppState>,
    caller: CallerAuth,
    Json(req): Json<CreateShareRequest>,
) -> ApiResult<Response> {
    let user = &caller.user;
    let entity_name = req.entity_name.trim().to_string();
    if entity_name.is_empty() || entity_name.len() > 128 {
        return Err(ApiError::BadRequest(
            "entity_name must be between 1 and 128 characters".to_string(),
        ));
    }

    // X-0d0f5c3662: Creating read-capable external shares requires R ACL (blocking W-only keys)
    // and either an explicit approver role or effective admin (requiring E ACL on API keys).
    if matches!(req.mode, ShareMode::ReadOnly | ShareMode::ReadWrite) {
        if !caller.allows_acl("R") {
            return Err(ApiError::Forbidden(
                "API key lacks required 'R' ACL to create read-capable external shares".to_string(),
            ));
        }
        if !caller_can_approve(&caller) {
            return Err(ApiError::Forbidden(
                "Approver or administrator role required to create read-capable external shares"
                    .to_string(),
            ));
        }
    }

    if !caller.is_effective_admin() {
        let active_shares = state
            .db()
            .count_active_external_shares_by_user(&user.username)?;
        if active_shares >= MAX_ACTIVE_SHARES_PER_USER {
            return Err(ApiError::TooManyRequests(format!(
                "Active external share limit ({MAX_ACTIVE_SHARES_PER_USER}) reached; revoke unused shares first"
            )));
        }
    }

    let classification =
        state.normalize_and_check_classification(user, req.classification.as_deref())?;
    let requested_profile_name = non_empty(req.profile_name)
        .unwrap_or_else(|| "default".to_string())
        .to_ascii_lowercase();
    let profile = policies::gatekeeper_profile(state.db(), &requested_profile_name)?;
    let profile_name = profile.name.clone();

    let now = Utc::now();
    let mut file_sha256: Option<String> = None;
    let mut filename = non_empty(req.filename).map(|f| sanitize_metadata_filename(&f, "file.bin"));
    let mut backing_quarantine_id: Option<String> = None;
    let mut backing_expires_at = None;

    if let Some(raw_sha) = non_empty(req.file_sha256) {
        let sha_lower = validate_sha256_hex(&raw_sha)?;
        if matches!(req.mode, ShareMode::ReadOnly | ShareMode::ReadWrite) {
            let file_info = state
                .db()
                .get_file(&sha_lower)?
                .ok_or_else(|| ApiError::NotFound(format!("File '{sha_lower}' not found")))?;
            state.ensure_accessible(user, &file_info.classification)?;

            // Council H5 + X-b51f4470e0: Enforce strict document-to-document lattice dominance
            // so disjunctive group expansion cannot downgrade a share's classification.
            let cls_ok = state
                .markings()
                .document_dominates(&classification, &file_info.classification)
                .map_err(|e| {
                    ApiError::BadRequest(format!("Classification comparison failed: {e}"))
                })?;
            if !cls_ok {
                return Err(ApiError::Forbidden(format!(
                    "Share classification '{}' cannot be lower than file classification '{}'",
                    classification, file_info.classification
                )));
            }

            // Council H5 + F-f4aa25d555 + X-7d5bdfbd7a + X-90a23e324a: Classified files above
            // unrestricted must complete an unexpired, human-approved external-release / high-to-low
            // workflow satisfying Separation of Duties, targeting an externally permitted
            // classification (blocking TLP:RED / TLP:AMBER+STRICT / SECRET), and using the
            // CDR-cleaned artifact when required by policy.
            let is_unrestricted = file_info
                .classification
                .eq_ignore_ascii_case(state.markings().unrestricted());
            let mut bound_sha = sha_lower.clone();
            if is_unrestricted {
                // Unrestricted files need no release approval, but a reviewer's rejection or an
                // open hold still stands.
                let transfers = state.db().quarantine_items_for_file(&sha_lower)?;
                let released = transfers
                    .iter()
                    .any(|it| it.status == QuarantineStatus::ApprovedReleased);
                if !released && !transfers.is_empty() {
                    return Err(ApiError::Forbidden(
                        "This file is held or was rejected in transfer review and cannot be shared"
                            .to_string(),
                    ));
                }
            }
            if !is_unrestricted {
                let transfers = state.db().quarantine_items_for_file(&sha_lower)?;
                let released_match = transfers.into_iter().find(|it| {
                    if it.status != QuarantineStatus::ApprovedReleased {
                        return false;
                    }
                    if it.expires_at.is_some_and(|exp| exp <= now) {
                        return false;
                    }
                    if !matches!(
                        it.direction,
                        TransferDirection::HighToLow | TransferDirection::ExternalEgress
                    ) {
                        return false;
                    }
                    if is_external_egress_prohibited(&state, &it.target_classification) {
                        return false;
                    }
                    if it.submitter.eq_ignore_ascii_case(&user.username) {
                        return false;
                    }
                    if it
                        .sponsor
                        .as_deref()
                        .is_some_and(|s| s.eq_ignore_ascii_case(&user.username))
                    {
                        return false;
                    }
                    let has_valid_human_approval = it.approvals.iter().any(|a| {
                        a.action.eq_ignore_ascii_case("approve")
                            && check_separation_of_duties(&it.submitter, &a.reviewer).is_ok()
                            && it
                                .sponsor
                                .as_deref()
                                .is_none_or(|s| check_separation_of_duties(s, &a.reviewer).is_ok())
                    });
                    if !has_valid_human_approval {
                        return false;
                    }
                    let Ok(dir_policy) = policies::directional_policy(state.db(), &it.policy_name)
                    else {
                        return false;
                    };
                    let has_override = it.approvals.iter().any(|a| a.urgent_override);
                    !(dir_policy.require_cdr_before_release
                        && sanitized_artifact_sha(it).is_none()
                        && !(has_override && dir_policy.allow_urgent_override))
                });
                let Some(rel) = released_match else {
                    return Err(ApiError::Forbidden(
                        "Classified files must complete an unexpired, human-approved cross-domain/external transfer release satisfying Separation of Duties before being shared externally"
                            .to_string(),
                    ));
                };
                backing_quarantine_id = Some(rel.id.clone());
                backing_expires_at = rel.expires_at;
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
    UnwrapErr(SysRng).fill_bytes(&mut token_bytes);
    let token = URL_SAFE_NO_PAD.encode(token_bytes);
    let token_hash = sha256_hex(token.as_bytes());

    // F-70805b079e: Offload Argon2id passphrase hashing off the Tokio async worker pool
    // and bound concurrency with state.argon2_semaphore.
    let (passphrase_hash, has_passphrase) = match non_empty(req.passphrase) {
        Some(pass) => {
            let _permit =
                state.argon2_semaphore.acquire().await.map_err(|_| {
                    ApiError::Internal("Password hashing semaphore closed".to_string())
                })?;
            let hashed = tokio::task::spawn_blocking(move || hash_password(&pass))
                .await
                .map_err(|e| {
                    ApiError::Internal(format!("Passphrase hashing task failed: {e}"))
                })??;
            (Some(hashed), true)
        }
        None => (None, false),
    };

    let hours = req
        .expires_in_hours
        .unwrap_or(DEFAULT_SHARE_EXPIRY_HOURS)
        .clamp(1, MAX_SHARE_EXPIRY_HOURS);
    let mut expires_at = now + Duration::hours(i64::from(hours));
    if let Some(rel_exp) = backing_expires_at {
        if rel_exp < expires_at {
            expires_at = rel_exp;
        }
    }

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
        quarantine_id: backing_quarantine_id,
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
            "quarantine_id": share.quarantine_id,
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
    caller: CallerAuth,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let user = &caller.user;
    let trimmed = id.trim();
    let share = state
        .db()
        .get_external_share_by_id(trimmed)?
        .ok_or_else(|| ApiError::NotFound(format!("External share '{trimmed}' not found")))?;

    state.ensure_accessible(user, &share.classification)?;
    if !caller.is_effective_admin() && !share.created_by.eq_ignore_ascii_case(&user.username) {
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
    headers: HeaderMap,
) -> ApiResult<Response> {
    let token_hash = sha256_hex(token.trim().as_bytes());
    let share = state
        .db()
        .get_external_share_by_token_hash(&token_hash)?
        .ok_or_else(|| ApiError::NotFound("Share link not found or invalid".to_string()))?;

    validate_share_access(&state, &share)?;

    let remaining_uses = share
        .max_uses
        .map(|limit| limit.saturating_sub(share.use_count));

    // X-ff8335377a: On passphrase-protected shares, redact sensitive metadata (filename,
    // folder_label, entity_name) unless a valid X-Share-Passphrase header is verified.
    let passphrase_verified = if share.has_passphrase {
        let has_hdr = headers
            .get("x-share-passphrase")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        if has_hdr {
            verify_share_passphrase(&state, &share, &headers).await?;
            true
        } else {
            false
        }
    } else {
        true
    };

    if passphrase_verified {
        ok_no_store(json!({
            "entity_name": share.entity_name,
            "folder_label": share.folder_label,
            "mode": share.mode,
            "filename": share.filename,
            "expires_at": share.expires_at,
            "has_passphrase": share.has_passphrase,
            "remaining_uses": remaining_uses,
        }))
    } else {
        ok_no_store(json!({
            "entity_name": "",
            "folder_label": "",
            "mode": share.mode,
            "filename": Value::Null,
            "expires_at": share.expires_at,
            "has_passphrase": share.has_passphrase,
            "remaining_uses": remaining_uses,
        }))
    }
}

/// `POST /api/v4/public/share/{token}/upload` — Public tokenized dropbox upload with Gatekeeper
/// screening and automatic quarantine hold on blocked/quarantined artifacts.
pub async fn public_share_upload(
    State(state): State<AppState>,
    Path(token): Path<String>,
    headers: HeaderMap,
    req: Request,
) -> ApiResult<Response> {
    let token_hash = sha256_hex(token.trim().as_bytes());
    let share = state
        .db()
        .get_external_share_by_token_hash(&token_hash)?
        .ok_or_else(|| ApiError::NotFound("Share link not found or invalid".to_string()))?;

    validate_share_access(&state, &share)?;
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
    let share_use = ShareUse {
        db: Arc::clone(state.db()),
        share_id: Some(share.id.clone()),
    };

    // In a task of its own, so that a sender who stops waiting for a slow scan still gets the file
    // across.
    tokio::spawn(async move {
        let reply = receive_share_upload(state, share, filename, bytes).await?;
        share_use.spend();
        Ok(reply)
    })
    .await
    .map_err(|e| ApiError::Internal(format!("Share upload task failed: {e}")))?
}

/// One use of a share link, given back if the upload it was for fails. A link often has only one,
/// and the sender could not try again.
struct ShareUse {
    db: Arc<gantry_store::Datastore>,
    share_id: Option<String>,
}

impl ShareUse {
    fn spend(mut self) {
        self.share_id = None;
    }
}

impl Drop for ShareUse {
    fn drop(&mut self) {
        if let Some(share_id) = self.share_id.take() {
            if let Err(err) = self.db.return_external_share_use(&share_id) {
                tracing::warn!(%share_id, error = %err, "failed giving back the use of a share link");
            }
        }
    }
}

async fn receive_share_upload(
    state: AppState,
    share: ExternalShare,
    filename: Option<String>,
    bytes: Vec<u8>,
) -> ApiResult<Response> {
    // X-70289359b9: Bound and sanitize external filename before persistence in share, quarantine,
    // and audit_log records.
    let final_filename = sanitize_metadata_filename(
        filename.as_deref().unwrap_or("external_upload.bin"),
        "external_upload.bin",
    );
    let orig_sha = sha256_hex(&bytes);
    state.filestore().put(&orig_sha, &bytes).await?;

    let profile = policies::gatekeeper_profile(state.db(), &share.profile_name)?;
    let cdr_policy = policies::cdr_policy(state.db(), &profile.cdr_policy_name)?;
    let dlp_policy = policies::dlp_policy(state.db(), &profile.dlp_policy_name)?;
    let dir_policy = policies::directional_policy(state.db(), "external-exchange")?;
    let external_actor = format!("external:{}", share.entity_name);

    let (decrypt_outcome, effective_bytes, decrypt_failed_reason, content_report) =
        inspect_and_decrypt_off_thread(
            &state,
            bytes.clone(),
            final_filename.clone(),
            None,
            state.markings().unrestricted().to_string(),
            share.classification.clone(),
            dir_policy.clone(),
        )
        .await?;
    let was_decrypted = matches!(decrypt_outcome, DecryptOutcome::Decrypted { .. });
    let effective_sha = if was_decrypted {
        let sha = sha256_hex(&effective_bytes);
        state.filestore().put(&sha, &effective_bytes).await?;
        Some(sha)
    } else {
        None
    };
    let scan = if effective_bytes.len() <= DEFAULT_INLINE_SCAN_LIMIT_BYTES {
        state
            .engine
            .scan_for_release(ReleaseScanRequest {
                bytes: effective_bytes.clone(),
                filename: final_filename.clone(),
                source: format!("share:{}", share.id),
                classification: share.classification.clone(),
                actor: external_actor.clone(),
                clearance: Some(state.markings().unrestricted().to_string()),
                scope: ScanScope::Full,
                timeout_secs: INLINE_SCAN_TIMEOUT_SECS,
            })
            .await
    } else {
        ReleaseScan::not_run(format!(
            "External upload ({} bytes) exceeded inline malware scan limit ({} bytes); held fail-closed for manual review",
            effective_bytes.len(),
            DEFAULT_INLINE_SCAN_LIMIT_BYTES
        ))
    };

    let mut gk_eval = evaluate_gatekeeper_isolated(
        &state,
        effective_bytes.clone(),
        final_filename.clone(),
        scan.score,
        share.classification.clone(),
        profile.clone(),
        cdr_policy.clone(),
        dlp_policy.clone(),
    )
    .await?;
    scan.annotate(&mut gk_eval.decision);
    let content_report = inspect_rebuilt(
        &state,
        content_report,
        &gk_eval,
        &effective_bytes,
        &final_filename,
        state.markings().unrestricted(),
        &share.classification,
        &dir_policy,
    )
    .await?;
    let effective_src_cls = effective_source_classification(
        &state,
        state.markings().unrestricted(),
        content_report.highest_detected_marking.as_deref(),
    );

    // F-d9a166bb3d: Enforce external-exchange directional policy, CDR cleanliness, DLP, and
    // embedded marking/MIP/RMS/dirty-word checks consistently with submit_transfer.
    let cdr_ok = is_cdr_clean_or_sanitized(&gk_eval) && decrypt_failed_reason.is_none();
    let dlp_blocked = is_dlp_blocked(&gk_eval);
    let dir_eval = evaluate_directional_transfer(
        state.markings(),
        &dir_policy,
        &effective_src_cls,
        &share.classification,
        cdr_ok,
        dlp_blocked,
    );

    let clean_sha256 = if let Some(ref clean_bytes) = gk_eval.output_bytes {
        let sha = sha256_hex(clean_bytes);
        state.filestore().put(&sha, clean_bytes).await?;
        Some(sha)
    } else if was_decrypted {
        effective_sha
    } else {
        None
    };

    let now = Utc::now();
    let mut quarantine_id = None;
    let content_hold_required =
        !content_report.hold_reasons.is_empty() || content_report.block_recommended;
    let hold_in_quarantine = !dir_eval.allowed
        || dir_eval.requires_human_approval
        || !gk_eval.decision.allowed
        || scan.hold_reason.is_some()
        || decrypt_failed_reason.is_some()
        || content_hold_required;
    if hold_in_quarantine {
        let (mut reasons, mut reason_details) =
            collect_quarantine_reasons(&gk_eval, Some(&dir_eval), false, None);
        if let Some(ref hold) = scan.hold_reason {
            push_unique_reason(&mut reasons, QuarantineReason::ManualHold);
            reason_details.push(hold.clone());
        }
        apply_content_reasons(
            &mut reasons,
            &mut reason_details,
            decrypt_failed_reason,
            &content_report,
        );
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
            highest_detected_marking: content_report.highest_detected_marking.clone(),
            direction: TransferDirection::ExternalIngress,
            policy_name: dir_policy.name.clone(),
            profile_name: profile.name.clone(),
            submitter: external_actor.clone(),
            sponsor: Some(share.created_by.clone()),
            status: if content_report.block_recommended {
                QuarantineStatus::Rejected
            } else {
                QuarantineStatus::PendingReview
            },
            reasons,
            reason_details,
            urgent: false,
            urgent_justification: None,
            callback_url: None,
            retention_purpose: share.retention_purpose.clone(),
            expires_at,
            created_at: now,
            updated_at: now,
            required_approvals: dir_policy
                .required_approvals
                .clamp(1, gantry_models::MAX_REQUIRED_APPROVALS),
            approvals: Vec::new(),
            gatekeeper_summary: gatekeeper_summary_json(&gk_eval, &scan, was_decrypted),
            quarantine_file_rel: None,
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
            "malware_scan": scan.audit_summary(),
        }),
    );

    let remaining_uses = share
        .max_uses
        .map(|limit| limit.saturating_sub(share.use_count));

    // X-b91d7ff339: Redact detailed internal GatekeeperDecision (threat scores, thresholds,
    // DLP counts, internal policy names) from unauthenticated external dropbox responses.
    let status_label = if quarantine_id.is_some() {
        "quarantined"
    } else {
        "accepted"
    };
    let verdict_label = if quarantine_id.is_some() {
        if gk_eval.decision.allowed {
            "quarantine"
        } else {
            gk_eval.decision.final_action.as_str()
        }
    } else {
        "allow"
    };
    ok_no_store(json!({
        "share_id": share.id,
        "filename": final_filename,
        "sha256": orig_sha,
        "size": bytes.len(),
        "status": status_label,
        "verdict": verdict_label,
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

    validate_share_access(&state, &share)?;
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
    state.audit_before_handing_over(
        &external_actor,
        "share.external_download",
        &share.id,
        json!({
            "entity_name": share.entity_name,
            "sha256": sha,
            "filename": download_name,
            "size": bytes.len(),
            "use_count": share.use_count,
        }),
    )?;

    Ok(build_download_response(bytes, &download_name))
}

// ============================================================================
// 5. Watched Folder / Scheduled Transfer Connectors
// ============================================================================

/// `GET /api/v4/transfer/connector` — List configured watched-folder / scheduled connectors (Admin only).
pub async fn list_connectors(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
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
    conn.profile_name = {
        let p = conn.profile_name.trim().to_ascii_lowercase();
        if p.is_empty() {
            "default".to_string()
        } else {
            p
        }
    };
    conn.directional_policy_name = {
        let d = conn.directional_policy_name.trim().to_ascii_lowercase();
        if d.is_empty() {
            "one-way-low-to-high".to_string()
        } else {
            d
        }
    };
    let exists = policies::gatekeeper_profile(state.db(), &conn.profile_name)
        .map(drop)
        .and_then(|()| {
            policies::directional_policy(state.db(), &conn.directional_policy_name).map(drop)
        });
    if let Err(ApiError::NotFound(why)) = exists {
        return Err(ApiError::BadRequest(why));
    }
    conn.poll_interval_secs = conn.poll_interval_secs.clamp(5, 86_400);

    if matches!(
        conn.kind,
        gantry_models::ConnectorKind::Sftp
            | gantry_models::ConnectorKind::Smb
            | gantry_models::ConnectorKind::S3
            | gantry_models::ConnectorKind::AzureBlob
            | gantry_models::ConnectorKind::Sharepoint
    ) {
        let Some(ref mft) = conn.mft_config else {
            return Err(ApiError::BadRequest(format!(
                "Connector kind '{}' requires 'mft_config'",
                conn.kind
            )));
        };
        gantry_core::validate_mft_config(conn.kind, mft)
            .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    }

    let data_dir = resolve_data_dir(&state);
    let watch_dir = resolve_confined_transfer_dir(&data_dir, &conn.watch_subdir)
        .map_err(|e| ApiError::BadRequest(format!("Invalid watch_subdir: {e}")))?;
    let output_dir = resolve_confined_transfer_dir(&data_dir, &conn.output_subdir)
        .map_err(|e| ApiError::BadRequest(format!("Invalid output_subdir: {e}")))?;
    let quarantine_dir = resolve_confined_transfer_dir(&data_dir, &conn.quarantine_subdir)
        .map_err(|e| ApiError::BadRequest(format!("Invalid quarantine_subdir: {e}")))?;

    ensure_disjoint_non_nested_dirs(&watch_dir, &output_dir, &quarantine_dir)?;

    // Run history and ownership belong to the server, whatever the client sent.
    let previous = state.db().get_transfer_connector(&conn.id)?;
    conn.last_run = previous.as_ref().and_then(|p| p.last_run);
    conn.files_processed = previous.as_ref().map_or(0, |p| p.files_processed);
    conn.files_quarantined = previous.as_ref().map_or(0, |p| p.files_quarantined);
    conn.configured_by = Some(admin.username.clone());
    conn.last_error = None;
    conn.updated_at = Utc::now();
    state.db().put_transfer_connector(&conn)?;
    let _ = state.db().append_audit_log(
        &admin.username,
        "connector.save",
        &conn.id,
        "success",
        with_changes(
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
            previous.as_ref(),
            &conn,
        ),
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

/// Size and modification time of a file nobody is still writing, or `None` if it is changing.
async fn settled_file_stamp(path: &StdPath) -> Option<(u64, std::time::SystemTime)> {
    async fn stamp(path: &StdPath) -> Option<(u64, std::time::SystemTime)> {
        let meta = tokio::fs::symlink_metadata(path).await.ok()?;
        Some((meta.len(), meta.modified().ok()?))
    }
    let first = stamp(path).await?;
    let is_fresh = first
        .1
        .elapsed()
        .map_or(true, |age| age < std::time::Duration::from_secs(1));
    if is_fresh {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        return (stamp(path).await? == first).then_some(first);
    }
    Some(first)
}

/// Write a released file to the connector's output folder and push it to the remote target.
/// On a failed push the local copy is removed again, so a retry starts clean.
async fn deliver_connector_release(
    state: &AppState,
    conn: &TransferConnector,
    output_dir: &StdPath,
    out_name: &str,
    out_bytes: &[u8],
) -> Result<Option<String>, String> {
    let local_path = write_file_atomic_in_dir(output_dir, out_name, out_bytes).await?;
    let target = conn.mft_config.as_ref().and_then(|mft| {
        mft.remote_outbound_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|prefix| (mft, prefix))
    });
    let Some((mft, prefix)) = target else {
        return Ok(None);
    };
    match push_connector_release(
        state,
        conn.kind,
        mft,
        prefix,
        &local_path,
        out_name,
        out_bytes,
    )
    .await
    {
        Ok(()) => Ok(Some("pushed".to_string())),
        Err(err) => {
            let _ = tokio::fs::remove_file(&local_path).await;
            Err(format!("Remote push failed: {err}"))
        }
    }
}

async fn push_connector_release(
    state: &AppState,
    kind: gantry_models::ConnectorKind,
    mft: &gantry_models::MftEndpointConfig,
    prefix: &str,
    local_path: &StdPath,
    out_name: &str,
    out_bytes: &[u8],
) -> anyhow::Result<()> {
    use gantry_models::ConnectorKind;
    let http = &state.oidc_http;
    let secret = gantry_core::resolve_mft_secret(mft)?;
    match kind {
        ConnectorKind::S3 => {
            let key = format!("{}/{out_name}", prefix.trim_matches('/'));
            gantry_core::s3_put_object(http, mft, &secret.unwrap_or_default(), &key, out_bytes)
                .await
        }
        ConnectorKind::AzureBlob => {
            let auth = gantry_core::azure_blob_resolve_auth(http, mft, secret.as_deref()).await?;
            gantry_core::azure_blob_put_object(http, mft, &auth, prefix, out_name, out_bytes).await
        }
        ConnectorKind::Sharepoint => {
            let tok = gantry_core::sharepoint_acquire_token(http, mft, &secret.unwrap_or_default())
                .await?;
            gantry_core::sharepoint_upload_item(http, mft, &tok, out_name, out_bytes).await
        }
        ConnectorKind::Sftp => {
            let dest = format!("{}/{out_name}", prefix.trim_end_matches('/'));
            gantry_core::sftp_push_file(mft, local_path, &dest).await
        }
        ConnectorKind::Smb => {
            gantry_core::smb_push_file(mft, secret.as_deref(), local_path, out_name).await
        }
        _ => Ok(()),
    }
}

const AUDIT_LOG_BROKEN: &str = "Nothing is delivered while the audit log cannot be written to";

/// Deliver a connector transfer that a reviewer has just approved. Automatic releases are
/// delivered during the sweep; held ones have to be delivered here or they never leave.
async fn deliver_approved_connector_item(state: &AppState, item: &TransferQuarantineItem) {
    let Some(conn_id) = item.submitter.strip_prefix("connector:") else {
        return;
    };
    let outcome: Result<Option<String>, String> = async {
        let conn = state
            .db()
            .get_transfer_connector(conn_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("connector '{conn_id}' no longer exists"))?;
        let blob_sha = authorise_release_blob(state, item).map_err(|e| e.to_string())?;
        state
            .db()
            .ensure_audit_log_works()
            .map_err(|e| format!("{AUDIT_LOG_BROKEN}: {e}"))?;
        let bytes = state
            .filestore()
            .get(&blob_sha)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "released blob is missing from the filestore".to_string())?;
        let output_dir =
            resolve_confined_transfer_dir(&resolve_data_dir(state), &conn.output_subdir)
                .map_err(|e| e.to_string())?;
        tokio::fs::create_dir_all(&output_dir)
            .await
            .map_err(|e| e.to_string())?;
        let out_name = format!(
            "{}_{}",
            &item.sha256[..8],
            sanitize_download_name(&item.filename)
        );
        deliver_connector_release(state, &conn, &output_dir, &out_name, &bytes).await
    }
    .await;
    let (status, detail) = match outcome {
        Ok(push) => (
            "success",
            json!({ "connector": conn_id, "remote_push": push }),
        ),
        Err(reason) => {
            tracing::warn!(transfer_id = %item.id, %reason, "delivering approved connector item failed");
            ("failed", json!({ "connector": conn_id, "reason": reason }))
        }
    };
    let _ = state.db().append_audit_log(
        &item.submitter,
        "connector.delivery",
        &item.id,
        status,
        detail,
    );
}

/// `POST /api/v4/transfer/connector/{id}/run` — Run a connector now (Admin only).
pub async fn run_connector_now(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let run = SweepRun {
        actor: admin.username.clone(),
        clearance: admin.classification.clone(),
        sponsor: Some(admin.username.clone()),
        scheduled: false,
    };
    ok(sweep_connector(&state, id.trim(), &run).await?)
}

/// Who a connector sweep runs for.
pub(crate) struct SweepRun {
    /// Recorded in the audit log as having run the connector.
    pub actor: String,
    /// Clearance used to filter scan findings.
    pub clearance: String,
    /// Person barred from approving anything this sweep quarantines. `None` means whoever is
    /// responsible for the connector's configuration.
    pub sponsor: Option<String>,
    /// Scheduled sweeps leave alone files that are still being written or were already ingested.
    /// A manual run takes everything.
    pub scheduled: bool,
}

/// Pull, scan, and release or quarantine everything waiting for one connector.
pub(crate) async fn sweep_connector(
    state: &AppState,
    id: &str,
    run: &SweepRun,
) -> ApiResult<Value> {
    // X-97e078cfb2: Serialize per-connector sweeps so concurrent runs cannot double-process
    // watch_subdir files or race counter updates.
    let _sweep_guard = ConnectorSweepGuard::try_acquire(id)?;
    // Everything below uses this one copy, so the person barred from approving is always the one
    // responsible for the configuration that ran.
    let conn = state
        .db()
        .get_transfer_connector(id)?
        .ok_or_else(|| ApiError::NotFound(format!("Transfer connector '{id}' not found")))?;
    let had_problem = conn.last_error.is_some();
    let sponsor = match run.sponsor.clone() {
        Some(sponsor) => sponsor,
        None => connector_owner(state, &conn)?,
    };

    let result = sweep_connector_locked(state, &conn, run, &sponsor).await;

    let problem = match &result {
        Ok(report) => report["results"].as_array().and_then(|results| {
            results.iter().find_map(|r| {
                let reason = match r["status"].as_str() {
                    Some("error" | "skipped" | "source_not_deleted" | "delivery_failed") => {
                        r["reason"].as_str()
                    }
                    _ => r["remote_push"]
                        .as_str()
                        .filter(|push| push.starts_with("push_failed")),
                }?;
                Some(format!(
                    "{}: {reason}",
                    r["filename"].as_str().unwrap_or("file")
                ))
            })
        }),
        Err(err) => Some(err.to_string()),
    };
    state
        .db()
        .set_transfer_connector_error(id, problem.as_deref())?;

    // Scheduled sweeps that find nothing would bury the audit log, so record those only when
    // files moved or the connector broke or recovered.
    let processed = result
        .as_ref()
        .ok()
        .and_then(|r| r["processed"].as_u64())
        .unwrap_or(0);
    if !run.scheduled || processed > 0 || had_problem != problem.is_some() {
        let files = result
            .as_ref()
            .map_or(Value::Null, |r| r["results"].clone());
        let _ = state.db().append_audit_log(
            &run.actor,
            "connector.run",
            id,
            if result.is_ok() { "success" } else { "error" },
            json!({
                "scheduled": run.scheduled,
                "sponsor": sponsor,
                "processed": processed,
                "files": files,
                "problem": problem,
            }),
        );
    }
    result
}

/// Who is responsible for a connector's configuration.
fn connector_owner(state: &AppState, conn: &TransferConnector) -> ApiResult<String> {
    if let Some(ref owner) = conn.configured_by {
        return Ok(owner.clone());
    }
    // Connectors saved before Gantry recorded an owner still have one in the audit log.
    let owner = state.db().last_audit_actor("connector.save", &conn.id)?;
    let saved_since = state
        .db()
        .get_transfer_connector(&conn.id)?
        .is_none_or(|now| now.updated_at != conn.updated_at);
    if saved_since {
        return Err(ApiError::Conflict(
            "The connector was changed as the sweep started".to_string(),
        ));
    }
    owner.ok_or_else(|| {
        let problem = "Save this connector again to run it on a schedule. Gantry needs to know who is responsible for it, so they cannot approve its transfers.";
        if let Err(err) = state
            .db()
            .set_transfer_connector_error(&conn.id, Some(problem))
        {
            tracing::warn!(connector_id = %conn.id, error = %err, "could not record connector problem");
        }
        ApiError::Forbidden(problem.to_string())
    })
}

async fn sweep_connector_locked(
    state: &AppState,
    conn: &TransferConnector,
    run: &SweepRun,
    sponsor: &str,
) -> ApiResult<Value> {
    if !conn.enabled {
        return Err(ApiError::Conflict(format!(
            "Transfer connector '{}' is currently disabled",
            conn.id
        )));
    }

    if matches!(
        conn.kind,
        gantry_models::ConnectorKind::Sftp
            | gantry_models::ConnectorKind::Smb
            | gantry_models::ConnectorKind::S3
            | gantry_models::ConnectorKind::AzureBlob
            | gantry_models::ConnectorKind::Sharepoint
    ) {
        let Some(ref mft) = conn.mft_config else {
            return Err(ApiError::BadRequest(format!(
                "Connector kind '{}' requires 'mft_config'",
                conn.kind
            )));
        };
        gantry_core::validate_mft_config(conn.kind, mft)
            .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    }

    let data_dir = resolve_data_dir(state);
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

    // Resolve policies before pulling, so a misconfigured connector never empties its source.
    let profile = policies::gatekeeper_profile(state.db(), &conn.profile_name)?;
    let cdr_policy = policies::cdr_policy(state.db(), &profile.cdr_policy_name)?;
    let dlp_policy = policies::dlp_policy(state.db(), &profile.dlp_policy_name)?;
    let dir_policy = policies::directional_policy(state.db(), &conn.directional_policy_name)?;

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

    // Files pulled from a remote server go through the same decryption, marking, malware scan,
    // CDR, DLP, quarantine, and audit controls as files dropped in a local folder.
    let mut file_results = pull_remote_files(state, conn, &watch_dir, run.scheduled)
        .await
        .map_err(|e| ApiError::ServiceUnavailable(format!("Remote pull failed: {e:#}")))?;

    // The remote pull only leaves complete files behind, so `watch_dir` is then just staging.
    let is_staging = conn.kind.is_remote();
    let remove_source = conn.delete_source_after_ingest || is_staging;
    let max_size = state.engine.config().max_file_size;
    let mut oversized = 0usize;
    let mut candidates = Vec::new();
    let mut read_dir = tokio::fs::read_dir(&watch_dir)
        .await
        .map_err(|e| ApiError::Internal(format!("Failed reading watch directory: {e}")))?;
    while let Some(entry) = read_dir
        .next_entry()
        .await
        .map_err(|e| ApiError::Internal(format!("Failed iterating watch directory: {e}")))?
    {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with(TEMP_PREFIX) {
            continue;
        }
        let Ok(meta) = tokio::fs::symlink_metadata(&path).await else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with(".tmp-") {
            continue;
        }
        // Oversized files stay in the folder, so they must not use up the per-sweep allowance and
        // block everything sorted after them.
        if meta.len() > max_size {
            if oversized < MAX_CONNECTOR_SWEEP_FILES {
                file_results.push(json!({
                    "filename": name,
                    "status": "skipped",
                    "reason": format!("File size ({} bytes) exceeds the {max_size}-byte limit", meta.len()),
                }));
            }
            oversized += 1;
            continue;
        }
        let version = file_version(&meta);
        if run.scheduled && !is_staging {
            let settled = meta
                .modified()
                .ok()
                .and_then(|m| m.elapsed().ok())
                .is_some_and(|age| age.as_secs() >= WATCHED_FILE_SETTLE_SECS);
            if !settled
                || (!remove_source
                    && state
                        .db()
                        .connector_object_seen(&conn.id, &name, &version)?)
            {
                continue;
            }
        }
        candidates.push(path);
    }
    let candidates = take_turns(&conn.id, candidates);

    let connector_actor = format!("connector:{}", conn.id);
    let mut processed_now = 0u64;
    let mut released_now = 0u64;
    let mut quarantined_now = 0u64;
    let mut delivery_failed_now = 0u64;

    for path in candidates {
        // X-97e078cfb2: Re-check live connector existence, enabled status, and policy bindings
        // before processing each file so concurrent deletion/disablement/hardening stops the sweep.
        let Some(live_conn) = state.db().get_transfer_connector(&conn.id)? else {
            break;
        };
        if !live_conn.enabled
            || live_conn.profile_name != conn.profile_name
            || live_conn.directional_policy_name != conn.directional_policy_name
            || live_conn.classification != conn.classification
            || live_conn.target_classification != conn.target_classification
        {
            break;
        }

        let orig_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file.bin")
            .to_string();
        let safe_name = sanitize_download_name(&orig_name);
        if !is_staging && settled_file_stamp(&path).await.is_none() {
            file_results.push(json!({
                "filename": orig_name,
                "status": "skipped",
                "reason": "File is still being written; it will be picked up by the next sweep",
            }));
            continue;
        };

        // Council H5: Open with O_NOFOLLOW + fstat + bounded read inside spawn_blocking so a
        // concurrent symlink swap cannot trick Gantry into reading arbitrary server files.
        let version_on_disk = || async {
            let meta = tokio::fs::symlink_metadata(&path).await.ok()?;
            Some(file_version(&meta))
        };
        let version = version_on_disk().await;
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

        // The version must belong to the bytes that were read, or cleanup below would keep a file
        // that was ingested or forget one that was not.
        let version = match (version, version_on_disk().await) {
            (Some(before), Some(after)) if before == after => before,
            _ => {
                file_results.push(json!({
                    "filename": orig_name,
                    "status": "skipped",
                    "reason": "File is still being written; it will be picked up by the next sweep",
                }));
                continue;
            }
        };

        let orig_sha = sha256_hex(&bytes);
        // X-7b191d89b4: Lift effective source classification against existing file registry
        // records (failing closed on DisjointGroups) so known higher-classified files dropped
        // into a low-side connector cannot auto-release across domains.
        let mut effective_classification = classification.clone();
        let mut lift_error_reason: Option<String> = None;
        if let Some(existing_file) = state.db().get_file(&orig_sha)? {
            match state
                .markings()
                .max_classification(&effective_classification, &existing_file.classification)
            {
                Ok(lifted) => {
                    effective_classification = lifted;
                }
                Err(err) => {
                    effective_classification = existing_file.classification.clone();
                    lift_error_reason = Some(format!(
                        "Source classification lift failed closed (incomparable markings): {err}"
                    ));
                }
            }
        }

        if let Err(err) = state.filestore().put(&orig_sha, &bytes).await {
            file_results.push(json!({
                "filename": orig_name,
                "status": "error",
                "reason": format!("Filestore write failed: {err}"),
            }));
            continue;
        }

        // From here on, one bad file must not stop the rest: under a schedule it would block the
        // connector on every sweep.
        let inspected = inspect_and_decrypt_off_thread(
            state,
            bytes.clone(),
            orig_name.clone(),
            None,
            effective_classification.clone(),
            target_classification.clone(),
            dir_policy.clone(),
        )
        .await;
        let (decrypt_outcome, effective_bytes, decrypt_failed_reason, content_report) =
            match inspected {
                Ok(parts) => parts,
                Err(err) => {
                    file_results.push(json!({
                        "filename": orig_name,
                        "status": "error",
                        "reason": format!("Content inspection failed: {err}"),
                    }));
                    continue;
                }
            };
        let was_decrypted = matches!(decrypt_outcome, DecryptOutcome::Decrypted { .. });
        let effective_sha = if was_decrypted {
            let sha = sha256_hex(&effective_bytes);
            let _ = state.filestore().put(&sha, &effective_bytes).await;
            Some(sha)
        } else {
            None
        };
        let effective_src_cls = effective_source_classification(
            state,
            &effective_classification,
            content_report.highest_detected_marking.as_deref(),
        );

        let scan = if effective_bytes.len() <= DEFAULT_INLINE_SCAN_LIMIT_BYTES {
            state
                .engine
                .scan_for_release(ReleaseScanRequest {
                    bytes: effective_bytes.clone(),
                    filename: orig_name.clone(),
                    source: connector_actor.clone(),
                    classification: effective_src_cls.clone(),
                    actor: connector_actor.clone(),
                    clearance: Some(run.clearance.clone()),
                    scope: ScanScope::Full,
                    timeout_secs: INLINE_SCAN_TIMEOUT_SECS,
                })
                .await
        } else {
            ReleaseScan::not_run(format!(
                "Connector file ({} bytes) exceeded inline malware scan limit ({} bytes); held fail-closed for manual review",
                effective_bytes.len(),
                DEFAULT_INLINE_SCAN_LIMIT_BYTES
            ))
        };

        let evaluated = evaluate_gatekeeper_isolated(
            state,
            effective_bytes.clone(),
            orig_name.clone(),
            scan.score,
            effective_src_cls.clone(),
            profile.clone(),
            cdr_policy.clone(),
            dlp_policy.clone(),
        )
        .await;
        let mut gk_eval = match evaluated {
            Ok(eval) => eval,
            Err(err) => {
                file_results.push(json!({
                    "filename": orig_name,
                    "status": "error",
                    "reason": format!("Gatekeeper evaluation failed: {err}"),
                }));
                continue;
            }
        };
        scan.annotate(&mut gk_eval.decision);
        let inspected = inspect_rebuilt(
            state,
            content_report,
            &gk_eval,
            &effective_bytes,
            &orig_name,
            &effective_classification,
            &target_classification,
            &dir_policy,
        )
        .await;
        let content_report = match inspected {
            Ok(report) => report,
            Err(err) => {
                file_results.push(json!({
                    "filename": orig_name,
                    "status": "error",
                    "reason": format!("Content inspection failed: {err}"),
                }));
                continue;
            }
        };
        let effective_src_cls = effective_source_classification(
            state,
            &effective_classification,
            content_report.highest_detected_marking.as_deref(),
        );

        let cdr_ok = is_cdr_clean_or_sanitized(&gk_eval) && decrypt_failed_reason.is_none();
        let dlp_blocked = is_dlp_blocked(&gk_eval);
        let dir_eval = evaluate_directional_transfer(
            state.markings(),
            &dir_policy,
            &effective_src_cls,
            &target_classification,
            cdr_ok,
            dlp_blocked,
        );

        let clean_sha256 = if let Some(ref clean_bytes) = gk_eval.output_bytes {
            let sha = sha256_hex(clean_bytes);
            state.filestore().put(&sha, clean_bytes).await?;
            Some(sha)
        } else if was_decrypted {
            effective_sha
        } else {
            None
        };

        // X-97e078cfb2: Re-check connector existence & enabled state right before releasing or
        // committing file output in case it was deleted/disabled during scan/Gatekeeper work.
        let Some(live_before_release) = state.db().get_transfer_connector(&conn.id)? else {
            break;
        };
        if !live_before_release.enabled
            || live_before_release.profile_name != conn.profile_name
            || live_before_release.directional_policy_name != conn.directional_policy_name
            || live_before_release.classification != conn.classification
            || live_before_release.target_classification != conn.target_classification
        {
            break;
        }

        let content_hold_required =
            !content_report.hold_reasons.is_empty() || content_report.block_recommended;
        let released = dir_eval.allowed
            && !dir_eval.requires_human_approval
            && gk_eval.decision.allowed
            && scan.hold_reason.is_none()
            && lift_error_reason.is_none()
            && decrypt_failed_reason.is_none()
            && !content_hold_required;

        if released {
            if let Err(err) = state.db().ensure_audit_log_works() {
                delivery_failed_now += 1;
                file_results.push(json!({
                    "filename": orig_name,
                    "sha256": orig_sha,
                    "status": "delivery_failed",
                    "reason": format!("{AUDIT_LOG_BROKEN}: {err}"),
                }));
                continue;
            }
            let out_bytes = gk_eval.output_bytes.as_deref().unwrap_or(&effective_bytes);
            let out_name = format!("{}_{safe_name}", &orig_sha[..8]);
            let remote_push_status =
                match deliver_connector_release(state, conn, &output_dir, &out_name, out_bytes)
                    .await
                {
                    Ok(pushed) => pushed,
                    Err(reason) => {
                        // The source stays in the watch folder, so the next sweep retries.
                        delivery_failed_now += 1;
                        file_results.push(json!({
                            "filename": orig_name,
                            "sha256": orig_sha,
                            "status": "delivery_failed",
                            "reason": reason,
                        }));
                        continue;
                    }
                };
            // Record each automatic release, so receipts, reports and the audit trail cover it.
            let now = Utc::now();
            let rel_item = TransferQuarantineItem {
                id: format!("tx-{}", &Uuid::new_v4().simple().to_string()[..16]),
                filename: orig_name.clone(),
                sha256: orig_sha.clone(),
                clean_sha256: clean_sha256.clone(),
                size: bytes.len() as u64,
                file_type: gk_eval.decision.true_type.detected_type.clone(),
                source_domain: dir_policy.source_domain.clone(),
                target_domain: dir_policy.target_domain.clone(),
                classification: effective_classification.clone(),
                target_classification: target_classification.clone(),
                highest_detected_marking: content_report.highest_detected_marking.clone(),
                direction: dir_eval.direction,
                policy_name: dir_policy.name.clone(),
                profile_name: profile.name.clone(),
                submitter: connector_actor.clone(),
                sponsor: Some(sponsor.to_string()),
                status: QuarantineStatus::ApprovedReleased,
                reasons: Vec::new(),
                reason_details: Vec::new(),
                urgent: false,
                urgent_justification: None,
                callback_url: None,
                retention_purpose: conn.retention_purpose.clone(),
                expires_at: conn
                    .retention_days
                    .map(|d| now + Duration::days(i64::from(d.clamp(1, 3650)))),
                created_at: now,
                updated_at: now,
                required_approvals: dir_policy
                    .required_approvals
                    .clamp(1, gantry_models::MAX_REQUIRED_APPROVALS),
                approvals: Vec::new(),
                gatekeeper_summary: gatekeeper_summary_json(&gk_eval, &scan, was_decrypted),
                quarantine_file_rel: None,
            };
            state.db().put_quarantine_item(&rel_item)?;
            let _ = state.db().append_audit_log(
                &connector_actor,
                "transfer.submit",
                &rel_item.id,
                rel_item.status.as_str(),
                json!({
                    "connector": conn.id,
                    "filename": rel_item.filename,
                    "sha256": rel_item.sha256,
                    "clean_sha256": rel_item.clean_sha256,
                    "direction": rel_item.direction,
                    "output_file": out_name,
                }),
            );
            released_now += 1;
            file_results.push(json!({
                "filename": orig_name,
                "sha256": orig_sha,
                "clean_sha256": clean_sha256,
                "status": "released",
                "transfer_id": rel_item.id,
                "output_file": out_name,
                "remote_push": remote_push_status,
                "malware_scan": scan.audit_summary(),
            }));
        } else {
            let now = Utc::now();
            let (mut reasons, mut reason_details) =
                collect_quarantine_reasons(&gk_eval, Some(&dir_eval), false, None);
            if let Some(ref hold) = scan.hold_reason {
                push_unique_reason(&mut reasons, QuarantineReason::ManualHold);
                reason_details.push(hold.clone());
            }
            if let Some(lift_msg) = lift_error_reason {
                push_unique_reason(&mut reasons, QuarantineReason::DirectionalBlocked);
                reason_details.push(lift_msg);
            }
            apply_content_reasons(
                &mut reasons,
                &mut reason_details,
                decrypt_failed_reason,
                &content_report,
            );
            let expires_at = conn
                .retention_days
                .map(|d| now + Duration::days(i64::from(d.clamp(1, 3650))));
            let q_id = format!("tx-{}", &Uuid::new_v4().simple().to_string()[..16]);
            let q_filename = format!("{q_id}_{safe_name}");
            let q_subdir_clean = conn.quarantine_subdir.trim().trim_matches('/');
            let q_rel = if q_subdir_clean.is_empty() {
                q_filename.clone()
            } else {
                format!("{q_subdir_clean}/{q_filename}")
            };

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

            let q_item = TransferQuarantineItem {
                id: q_id.clone(),
                filename: orig_name.clone(),
                sha256: orig_sha.clone(),
                clean_sha256,
                size: bytes.len() as u64,
                file_type: gk_eval.decision.true_type.detected_type.clone(),
                source_domain: dir_policy.source_domain.clone(),
                target_domain: dir_policy.target_domain.clone(),
                classification: effective_classification.clone(),
                target_classification: target_classification.clone(),
                highest_detected_marking: content_report.highest_detected_marking.clone(),
                direction: dir_eval.direction,
                policy_name: dir_policy.name.clone(),
                profile_name: profile.name.clone(),
                submitter: connector_actor.clone(),
                sponsor: Some(sponsor.to_string()),
                status: if content_report.block_recommended {
                    QuarantineStatus::Rejected
                } else {
                    QuarantineStatus::PendingReview
                },
                reasons,
                reason_details,
                urgent: false,
                urgent_justification: None,
                callback_url: None,
                retention_purpose: conn.retention_purpose.clone(),
                expires_at,
                created_at: now,
                updated_at: now,
                required_approvals: dir_policy
                    .required_approvals
                    .clamp(1, gantry_models::MAX_REQUIRED_APPROVALS),
                approvals: Vec::new(),
                gatekeeper_summary: gatekeeper_summary_json(&gk_eval, &scan, was_decrypted),
                quarantine_file_rel: Some(q_rel),
            };
            if let Err(err) = state.db().put_quarantine_item(&q_item) {
                let _ = tokio::fs::remove_file(quarantine_dir.join(&q_filename)).await;
                file_results.push(json!({
                    "filename": orig_name,
                    "status": "error",
                    "reason": format!("Failed persisting quarantine item: {err}"),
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
                "malware_scan": scan.audit_summary(),
            }));
        }

        // Leave a file that was rewritten while it was being processed; the new content has not
        // been ingested, and the next sweep will take it.
        let unchanged = version_on_disk().await.as_ref() == Some(&version);
        if remove_source && unchanged {
            if let Err(err) = tokio::fs::remove_file(&path).await {
                tracing::warn!(
                    connector_id = %conn.id,
                    path = %path.display(),
                    error = %err,
                    "failed removing processed connector source file"
                );
            }
        } else if !remove_source {
            state
                .db()
                .record_connector_object(&conn.id, &orig_name, &version)?;
        }
        taken(&conn.id, &path);
        processed_now += 1;
    }

    // X-97e078cfb2: Atomically update only runtime counters if the connector row still exists;
    // never upsert a stale snapshot that would resurrect a deleted connector or revert edits.
    let now = Utc::now();
    let updated = state.db().update_transfer_connector_stats(
        &conn.id,
        now,
        processed_now,
        quarantined_now,
    )?;
    let latest_conn = if updated {
        state
            .db()
            .get_transfer_connector(&conn.id)?
            .unwrap_or(conn.clone())
    } else {
        conn.clone()
    };

    Ok(json!({
        "connector": latest_conn,
        "processed": processed_now,
        "released": released_now,
        "quarantined": quarantined_now,
        "delivery_failed": delivery_failed_now,
        "results": file_results,
    }))
}

/// Marker that changes when a local file's content is rewritten.
fn file_version(meta: &std::fs::Metadata) -> String {
    let modified = meta
        .modified()
        .ok()
        .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos());
    format!("{};{modified}", meta.len())
}

// ============================================================================
// 6. Enterprise Identity (TOTP MFA, OIDC/SSO Providers, AD/LDAP Directory)
// ============================================================================

/// Request body for TOTP MFA enrollment (requires `current_password` when auth is enabled).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct MfaEnrollRequest {
    #[serde(default)]
    pub current_password: Option<String>,
}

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
    caller: CallerAuth,
) -> ApiResult<ApiJson<MfaStatusResponse>> {
    let user = &caller.user;
    let mut status = match state.db().get_user_mfa(&user.username)? {
        Some(rec) => MfaStatusResponse {
            enabled: rec.enabled,
            enrolled_at: rec.enrolled_at,
            recovery_codes_remaining: rec.recovery_hashes.len(),
            pending: !rec.enabled,
            ..MfaStatusResponse::default()
        },
        None => MfaStatusResponse::default(),
    };
    status.signed_in_with_mfa = caller.session_second_factor;
    status.single_sign_on = state.db().has_oidc_identity(&user.username)?;
    ok(status)
}

/// `POST /api/v4/auth/mfa/enroll` — Start TOTP MFA enrollment, returning secret, `otpauth://` URI,
/// and 8 single-use recovery codes ONCE (MFA remains disabled until verified).
pub async fn mfa_enroll(
    State(state): State<AppState>,
    caller: CallerAuth,
    body: Bytes,
) -> ApiResult<Response> {
    let user = &caller.user;
    // X-ab4173b4d1, X-4a66dd8d6f, X-2c90d28920: Reject API keys on interactive MFA lifecycle
    // mutations so compromised automation keys cannot enroll attacker-controlled TOTP devices.
    if caller.is_api_key() && !state.no_auth {
        return Err(ApiError::Forbidden(
            "MFA enrollment requires an interactive browser session (API keys are not permitted)"
                .to_string(),
        ));
    }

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

    let req: MfaEnrollRequest = if body.iter().all(|b| b.is_ascii_whitespace()) {
        MfaEnrollRequest::default()
    } else {
        serde_json::from_slice(&body)?
    };

    if !state.no_auth {
        let rate_key = format!("mfa_enroll:{}", user.username.to_ascii_lowercase());
        if !state.try_consume_login_attempt(&rate_key, MAX_MFA_ATTEMPTS) {
            return Err(ApiError::TooManyRequests(
                "Too many MFA enrollment attempts; please wait before retrying".to_string(),
            ));
        }
        let pw = non_empty(req.current_password).ok_or_else(|| {
            ApiError::Unauthorized(
                "current_password is required to start MFA enrollment".to_string(),
            )
        })?;
        let hash = user.password_hash.clone();
        let _permit = state.argon2_semaphore.acquire().await.map_err(|_| {
            ApiError::Internal("Password verification semaphore closed".to_string())
        })?;
        let pw_ok = tokio::task::spawn_blocking(move || verify_password(&pw, &hash))
            .await
            .map_err(|e| ApiError::Internal(format!("Password verification task failed: {e}")))?;
        if !pw_ok {
            return Err(ApiError::Unauthorized(
                "Invalid current password".to_string(),
            ));
        }
        state.clear_login_failures(&rate_key);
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
    // X-b96c7a7584 & X-01627fbad8: Atomically store pending enrollment guarded by enabled = 0.
    if !state.db().put_user_mfa_pending(&rec)? {
        return Err(ApiError::Conflict(
            "MFA is already enabled for this account; disable existing MFA with a valid code before re-enrolling"
                .to_string(),
        ));
    }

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
    caller: CallerAuth,
    headers: HeaderMap,
    Json(req): Json<MfaCodeRequest>,
) -> ApiResult<Response> {
    let user = &caller.user;
    if caller.is_api_key() && !state.no_auth {
        return Err(ApiError::Forbidden(
            "MFA activation requires an interactive browser session (API keys are not permitted)"
                .to_string(),
        ));
    }

    // X-a4e86ec30a: Rate-limit TOTP verification probes in an isolated bucket.
    let rate_key = format!("mfa_verify:{}", user.username.to_ascii_lowercase());
    if !state.try_consume_login_attempt(&rate_key, MAX_MFA_ATTEMPTS) {
        return Err(ApiError::TooManyRequests(
            "Too many MFA verification attempts; please wait before retrying".to_string(),
        ));
    }

    let rec = state.db().get_user_mfa(&user.username)?.ok_or_else(|| {
        ApiError::BadRequest("MFA enrollment has not been started for this user".to_string())
    })?;
    if rec.enabled {
        return Err(ApiError::Conflict(
            "MFA is already enabled for this account".to_string(),
        ));
    }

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

    // X-a4e86ec30a, X-b96c7a7584, X-01627fbad8: Atomically transition enabled 0 -> 1 without
    // overwriting recovery_hashes_json.
    let Some(activated) = state
        .db()
        .enable_user_mfa_atomic(&user.username, step as i64)?
    else {
        return Err(ApiError::Conflict(
            "MFA is already enabled or pending enrollment no longer exists".to_string(),
        ));
    };
    state.clear_login_failures(&rate_key);

    // X-e20c444521: Upon MFA activation, revoke ALL user API keys, delete ALL pre-MFA sessions,
    // and issue a brand-new rotated session token via Set-Cookie so stolen cookies cannot survive.
    let revoked_keys = state
        .db()
        .revoke_all_user_api_keys(&user.username)
        .unwrap_or(0);
    let _ = state.db().delete_user_sessions(&user.username);
    let rotated_session = if !state.no_auth {
        Some(
            state
                .db()
                .create_session_with(&user.username, state.session_duration_secs, true)?,
        )
    } else {
        None
    };

    let _ = state.db().append_audit_log(
        &user.username,
        "auth.mfa_enabled",
        &user.username,
        "success",
        json!({
            "enrolled_at": activated.enrolled_at,
            "api_keys_revoked": revoked_keys,
            "session_rotated": rotated_session.is_some(),
        }),
    );

    let mut resp = ok_no_store(MfaStatusResponse {
        enabled: activated.enabled,
        enrolled_at: activated.enrolled_at,
        recovery_codes_remaining: activated.recovery_hashes.len(),
        pending: false,
        signed_in_with_mfa: true,
        single_sign_on: state.db().has_oidc_identity(&user.username)?,
    })?;
    if let Some(session) = rotated_session {
        let secure_attr = if request_is_https(&headers, &state) {
            "; Secure"
        } else {
            ""
        };
        let cookie = format!(
            "{SESSION_COOKIE_NAME}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{secure_attr}",
            session.token, state.session_duration_secs
        );
        if let Ok(val) = HeaderValue::from_str(&cookie) {
            resp.headers_mut().append(SET_COOKIE, val);
        }
    }
    Ok(resp)
}

/// `POST /api/v4/auth/mfa/disable` — Disable TOTP MFA after verifying password and TOTP/recovery code.
pub async fn mfa_disable(
    State(state): State<AppState>,
    caller: CallerAuth,
    headers: HeaderMap,
    Json(req): Json<MfaCodeRequest>,
) -> ApiResult<Response> {
    let user = &caller.user;
    if caller.is_api_key() && !state.no_auth {
        return Err(ApiError::Forbidden(
            "MFA disablement requires an interactive browser session (API keys are not permitted)"
                .to_string(),
        ));
    }

    let rate_key = format!("mfa_disable:{}", user.username.to_ascii_lowercase());
    if !state.try_consume_login_attempt(&rate_key, MAX_MFA_ATTEMPTS) {
        return Err(ApiError::TooManyRequests(
            "Too many MFA disable attempts; please wait before retrying".to_string(),
        ));
    }

    if let Some(rec) = state.db().get_user_mfa(&user.username)? {
        if rec.enabled {
            // X-4a66dd8d6f & X-2c90d28920: Require verified current_password when auth is enabled.
            if !state.no_auth {
                let pw = non_empty(req.current_password).ok_or_else(|| {
                    ApiError::Unauthorized(
                        "current_password is required to disable MFA".to_string(),
                    )
                })?;
                let hash = user.password_hash.clone();
                let _permit = state.argon2_semaphore.acquire().await.map_err(|_| {
                    ApiError::Internal("Password verification semaphore closed".to_string())
                })?;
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

            state.db().delete_user_mfa(&user.username)?;
            // X-4a66dd8d6f: Revoke all other active sessions when MFA is disabled.
            let current_cookie = headers
                .get(COOKIE)
                .and_then(|v| v.to_str().ok())
                .and_then(extract_session_cookie);
            let _ = state
                .db()
                .delete_user_sessions_except(&user.username, current_cookie.as_deref());
        } else {
            // X-b96c7a7584 & X-01627fbad8: Atomically delete only if still disabled (enabled = 0),
            // preventing a TOCTOU race against concurrent mfa_verify activation.
            if !state.db().delete_user_mfa_if_disabled(&user.username)? {
                return Err(ApiError::Conflict(
                    "MFA was concurrently enabled; provide current_password and a TOTP or recovery code to disable it"
                        .to_string(),
                ));
            }
        }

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

/// Earlier versions let an administrator save a SAML provider, which was never able to sign anyone in.
fn can_sign_in_with(provider: &SsoProviderConfig) -> bool {
    provider.enabled && provider.kind != "saml"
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
        .filter(|p| is_admin || can_sign_in_with(p))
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
    if p.kind == "saml" {
        return Err(ApiError::BadRequest(
            "SAML sign-in is not available. Connect the identity provider with OpenID Connect (kind 'oidc')"
                .to_string(),
        ));
    }
    if !matches!(p.kind.as_str(), "oidc" | "oauth2") {
        return Err(ApiError::BadRequest(
            "SSO provider kind must be one of: oidc, oauth2".to_string(),
        ));
    }
    p.issuer_url = p.issuer_url.trim().to_string();
    p.client_id = p.client_id.trim().to_string();
    p.redirect_uri = p.redirect_uri.trim().to_string();
    p.authorization_endpoint = non_empty(p.authorization_endpoint);
    p.token_endpoint = non_empty(p.token_endpoint);
    p.jwks_uri = non_empty(p.jwks_uri);
    p.userinfo_endpoint = non_empty(p.userinfo_endpoint);
    // The list of providers leaves this out, so a caller that edits one may not know it.
    if p.client_secret_env.is_none() {
        p.client_secret_env = state
            .db()
            .get_sso_provider(&p.id)?
            .and_then(|saved| saved.client_secret_env);
    }
    p.client_secret_env = non_empty(p.client_secret_env);
    if let Some(ref secret_env) = p.client_secret_env {
        if !enterprise_auth::is_allowed_oidc_secret_env(secret_env) {
            return Err(ApiError::BadRequest(
                "client_secret_env must start with 'GANTRY_OIDC_' and contain only uppercase ASCII letters, digits, and underscores"
                    .to_string(),
            ));
        }
    }

    let test_redirect = if p.redirect_uri.is_empty() {
        "https://gantry.invalid/api/v4/auth/oidc/callback"
    } else {
        p.redirect_uri.as_str()
    };
    enterprise_auth::build_oidc_authorize_url_with_mode(
        &p.issuer_url,
        p.authorization_endpoint.as_deref(),
        &p.client_id,
        test_redirect,
        &p.scopes,
        "validation-state",
        "validation-challenge",
        state.oidc_allow_loopback,
    )
    .map_err(|e| ApiError::BadRequest(e.to_string()))?;

    // Council L4 & L2: Validate token_endpoint, jwks_uri, userinfo_endpoint, and redirect_uri URLs.
    if let Some(ref token_ep) = p.token_endpoint {
        enterprise_auth::validate_oidc_url_with_mode(
            token_ep,
            "token_endpoint",
            state.oidc_allow_loopback,
        )
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    }
    if let Some(ref jwks) = p.jwks_uri {
        enterprise_auth::validate_oidc_url_with_mode(jwks, "jwks_uri", state.oidc_allow_loopback)
            .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    }
    if let Some(ref ui) = p.userinfo_endpoint {
        enterprise_auth::validate_oidc_url_with_mode(
            ui,
            "userinfo_endpoint",
            state.oidc_allow_loopback,
        )
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    }
    if !p.redirect_uri.is_empty() {
        enterprise_auth::validate_oidc_url_with_mode(
            &p.redirect_uri,
            "redirect_uri",
            state.oidc_allow_loopback,
        )
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    }

    for (group, clearance) in &p.clearance_mappings {
        if let Err(err) = state.markings().parts(clearance) {
            return Err(ApiError::BadRequest(format!(
                "clearance_mappings: '{group}' has a marking that does not exist: {err}"
            )));
        }
    }

    p.updated_at = Utc::now();
    let before = state.db().get_sso_provider(&p.id)?;
    state.db().put_sso_provider(&p)?;
    let _ = state.db().append_audit_log(
        &admin.username,
        "sso.save",
        &p.id,
        "success",
        with_changes(
            json!({
                "name": p.name,
                "kind": p.kind,
                "enabled": p.enabled,
                "issuer_url": p.issuer_url,
                "role_mappings": p.role_mappings,
                "clearance_mappings": p.clearance_mappings,
                "allow_jit_provisioning": p.allow_jit_provisioning,
                "enforces_mfa": p.enforces_mfa,
            }),
            before.as_ref(),
            &p,
        ),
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
    headers: HeaderMap,
) -> ApiResult<Response> {
    let trimmed = id.trim();
    // F-b8cf32ac17: Unify missing and disabled provider responses to identical 404 Not Found
    // so unauthenticated callers cannot enumerate disabled SSO providers.
    let Some(provider) = state
        .db()
        .get_sso_provider(trimmed)?
        .filter(can_sign_in_with)
    else {
        return Err(ApiError::NotFound(format!(
            "SSO provider '{trimmed}' not found"
        )));
    };

    // F-b8cf32ac17: Opportunistically purge expired OIDC states and enforce a strict table cap.
    let _ = state.db().purge_expired_oidc_states();
    if state.db().count_oidc_states()? >= MAX_PENDING_OIDC_STATES {
        return Err(ApiError::TooManyRequests(
            "Too many pending OIDC authorization requests; please retry shortly".to_string(),
        ));
    }

    // Every provider has its own path for this: Entra ID, Okta, and Keycloak all differ.
    let authorization_endpoint = match provider.authorization_endpoint.clone() {
        Some(endpoint) => endpoint,
        None => state
            .oidc_discovery
            .get(
                &state.oidc_http,
                &provider.issuer_url,
                state.oidc_allow_loopback,
            )
            .await
            .and_then(|doc| {
                doc.authorization_endpoint
                    .ok_or_else(|| anyhow::anyhow!("no authorization_endpoint in discovery document"))
            })
            .map_err(|e| {
                let _ = state.db().append_audit_log(
                    "anonymous",
                    "auth.oidc.authorize",
                    &provider.id,
                    "failure",
                    json!({ "reason": "discovery_failed", "detail": e.to_string() }),
                );
                ApiError::ServiceUnavailable(
                    "The identity provider could not be reached. Try again, or ask an administrator to check its issuer URL"
                        .to_string(),
                )
            })?,
    };

    let (code_verifier, code_challenge) = enterprise_auth::generate_pkce_pair();
    let state_token = enterprise_auth::generate_state_token();
    // X-f68f5a2074: Generate OIDC nonce and per-browser binding secret to prevent ID token replay
    // and Login CSRF.
    let nonce = enterprise_auth::generate_state_token();
    let browser_binding = enterprise_auth::generate_state_token();
    let browser_binding_hash = sha256_hex(browser_binding.as_bytes());
    let redirect_uri = if provider.redirect_uri.trim().is_empty() {
        "https://gantry.invalid/api/v4/auth/oidc/callback"
    } else {
        provider.redirect_uri.trim()
    };

    let base_authorize_url = enterprise_auth::build_oidc_authorize_url_with_mode(
        &provider.issuer_url,
        Some(&authorization_endpoint),
        &provider.client_id,
        redirect_uri,
        &provider.scopes,
        &state_token,
        &code_challenge,
        state.oidc_allow_loopback,
    )
    .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let authorize_url = format!("{base_authorize_url}&nonce={nonce}");

    let state_rec = OidcStateFull {
        state_token: state_token.clone(),
        provider_id: provider.id.clone(),
        code_verifier,
        expires_at: Utc::now() + Duration::minutes(OIDC_STATE_TTL_MINS),
        provider_updated_at: Some(provider.updated_at),
        browser_binding_hash: Some(browser_binding_hash),
        nonce: Some(nonce),
        redirect_uri: Some(redirect_uri.to_string()),
    };
    state.db().put_oidc_state_full(&state_rec)?;

    let mut resp = ok_no_store(json!({
        "authorize_url": authorize_url,
        "state": state_token,
        "provider_id": provider.id,
    }))?;
    let secure_attr = if request_is_https(&headers, &state) {
        "; Secure"
    } else {
        ""
    };
    let binding_cookie = format!(
        "{OIDC_BINDING_COOKIE_NAME}={browser_binding}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{secure_attr}",
        OIDC_STATE_TTL_MINS * 60
    );
    if let Ok(val) = HeaderValue::from_str(&binding_cookie) {
        resp.headers_mut().append(SET_COOKIE, val);
    }
    Ok(resp)
}

/// Query parameters delivered by an OIDC Identity Provider (Entra ID, Okta, Keycloak, etc.)
/// to `GET /api/v4/auth/oidc/callback`.
#[derive(Debug, Default, Deserialize)]
pub struct OidcCallbackQuery {
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub error_description: Option<String>,
}

fn extract_cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    for raw in headers.get_all(axum::http::header::COOKIE) {
        if let Ok(s) = raw.to_str() {
            for part in s.split(';') {
                let trimmed = part.trim();
                if let Some((k, v)) = trimmed.split_once('=') {
                    if k.trim() == name {
                        let val = v.trim();
                        if !val.is_empty() {
                            return Some(val.to_string());
                        }
                    }
                }
            }
        }
    }
    None
}

fn constant_time_str_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn accepts(headers: &HeaderMap, media_type: &str) -> bool {
    headers
        .get(axum::http::header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|a| a.contains(media_type))
}

fn sanitize_oidc_audit_fragment(raw: &str) -> String {
    raw.chars().filter(|c| !c.is_control()).take(128).collect()
}

/// `GET /api/v4/auth/oidc/callback` (alias `/api/v4/auth/sso/callback`) —
/// Complete OIDC Authorization Code + PKCE (`S256`) login:
/// 1. Atomically consume single-use state token and verify per-browser binding cookie (anti-CSRF).
/// 2. Exchange authorization code + PKCE `code_verifier` at provider `token_endpoint`.
/// 3. Fetch provider JWKS (`jwks_uri` or OIDC discovery) and cryptographically verify `id_token`
///    (asymmetric signature, `exp`/`nbf`, `iss`, `aud`/`azp`, and `nonce`).
/// 4. Map external IdP groups/roles to Gantry roles and security clearance (Entra ID & Okta).
/// 5. Provision or update the user, create a hashed session, set `gantry_session`, and log audit event.
///
/// The identity provider sends the person's browser here, so a failure returns them to the sign-in
/// page with a reason they can act on. The details are in the audit log.
pub async fn oidc_callback(
    State(state): State<AppState>,
    Query(query): Query<OidcCallbackQuery>,
    MaybeClientIp(client): MaybeClientIp,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let in_browser = accepts(&headers, "text/html");
    let result = complete_oidc_login(state, query, client, headers).await;
    let location = match &result {
        Err(ApiError::Forbidden(_)) if in_browser => "/?sso_error=no_account",
        Err(_) if in_browser => "/?sso_error=failed",
        _ => return result,
    };
    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = StatusCode::FOUND;
    resp.headers_mut().insert(
        axum::http::header::LOCATION,
        HeaderValue::from_static(location),
    );
    resp.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    Ok(resp)
}

async fn complete_oidc_login(
    state: AppState,
    query: OidcCallbackQuery,
    client: Option<ClientIp>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let audit = |who: &str, action: &str, provider: &str, outcome: &str, mut detail: Value| {
        detail["client_ip"] = json!(client.map(|c| c.0));
        let _ = state
            .db()
            .append_audit_log(who, action, provider, outcome, detail);
    };
    // The person is told only that it failed. An administrator can find out why.
    let refuse = |provider: &str, detail: Value| {
        audit(
            "anonymous",
            "auth.oidc.callback",
            provider,
            "failure",
            detail,
        );
        ApiError::Unauthorized("OIDC authentication failed".to_string())
    };
    if let Some(ref err_code) = query.error {
        let code_clean = sanitize_oidc_audit_fragment(err_code);
        let desc_clean =
            sanitize_oidc_audit_fragment(query.error_description.as_deref().unwrap_or(""));
        return Err(refuse(
            "oidc",
            json!({ "error": code_clean, "error_description": desc_clean }),
        ));
    }

    let state_token = query
        .state
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::Unauthorized("OIDC authentication failed".to_string()))?;
    let auth_code = query
        .code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::Unauthorized("OIDC authentication failed".to_string()))?;

    // 1. Atomically consume single-use state token (also verifies provider enabled & unchanged).
    let Some(state_rec) = state.db().consume_oidc_state_full(state_token)? else {
        return Err(refuse(
            "oidc",
            json!({ "reason": "invalid_or_expired_state" }),
        ));
    };

    // 2. Mandatory per-browser binding cookie check (anti-Login-CSRF). Fail closed if absent.
    let Some(expected_hash) = state_rec
        .browser_binding_hash
        .as_deref()
        .filter(|s| !s.is_empty())
    else {
        return Err(refuse(
            &state_rec.provider_id,
            json!({ "reason": "state_missing_browser_binding_hash" }),
        ));
    };
    let Some(cookie_val) = extract_cookie_value(&headers, OIDC_BINDING_COOKIE_NAME) else {
        return Err(refuse(
            &state_rec.provider_id,
            json!({ "reason": "missing_browser_binding_cookie" }),
        ));
    };
    let actual_hash = sha256_hex(cookie_val.as_bytes());
    if !constant_time_str_eq(&actual_hash, expected_hash) {
        return Err(refuse(
            &state_rec.provider_id,
            json!({ "reason": "mismatched_browser_binding_cookie" }),
        ));
    }

    let expected_nonce = state_rec
        .nonce
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::Unauthorized("OIDC authentication failed".to_string()))?;

    let Some(provider) = state
        .db()
        .get_sso_provider(&state_rec.provider_id)?
        .filter(can_sign_in_with)
    else {
        return Err(ApiError::Unauthorized(
            "OIDC authentication failed".to_string(),
        ));
    };

    let http = &state.oidc_http;

    // 3. Resolve token_endpoint and jwks_uri via explicit config or OIDC discovery.
    let mut token_endpoint = provider.token_endpoint.clone();
    let mut jwks_uri = provider.jwks_uri.clone();
    if token_endpoint.is_none() || jwks_uri.is_none() {
        let doc = state
            .oidc_discovery
            .get(http, &provider.issuer_url, state.oidc_allow_loopback)
            .await
            .map_err(|e| {
                refuse(
                    &provider.id,
                    json!({ "reason": "discovery_failed", "detail": e.to_string() }),
                )
            })?;
        if token_endpoint.is_none() {
            token_endpoint = doc.token_endpoint;
        }
        if jwks_uri.is_none() {
            jwks_uri = doc.jwks_uri;
        }
    }

    let token_ep = token_endpoint
        .ok_or_else(|| ApiError::Unauthorized("OIDC authentication failed".to_string()))?;
    let jwks_url =
        jwks_uri.ok_or_else(|| ApiError::Unauthorized("OIDC authentication failed".to_string()))?;
    enterprise_auth::validate_oidc_url_with_mode(
        &token_ep,
        "token_endpoint",
        state.oidc_allow_loopback,
    )
    .map_err(|e| {
        refuse(
            &provider.id,
            json!({ "reason": "invalid_token_endpoint", "detail": e.to_string() }),
        )
    })?;
    enterprise_auth::validate_oidc_url_with_mode(&jwks_url, "jwks_uri", state.oidc_allow_loopback)
        .map_err(|e| {
            refuse(
                &provider.id,
                json!({ "reason": "invalid_jwks_uri", "detail": e.to_string() }),
            )
        })?;

    let redirect_uri = state_rec
        .redirect_uri
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(provider.redirect_uri.trim());

    // 4. Exchange authorization code + PKCE verifier at provider token_endpoint.
    let mut form_params: Vec<(&str, String)> = vec![
        ("grant_type", "authorization_code".to_string()),
        ("code", auth_code.to_string()),
        ("redirect_uri", redirect_uri.to_string()),
        ("client_id", provider.client_id.clone()),
        ("code_verifier", state_rec.code_verifier.clone()),
    ];
    if let Some(ref secret_env) = provider.client_secret_env {
        if enterprise_auth::is_allowed_oidc_secret_env(secret_env) {
            if let Ok(secret_val) = std::env::var(secret_env.trim()) {
                if !secret_val.is_empty() {
                    form_params.push(("client_secret", secret_val));
                }
            }
        }
    }

    let token_http = http
        .post(&token_ep)
        .form(&form_params)
        .send()
        .await
        .map_err(|e| {
            refuse(
                &provider.id,
                json!({ "reason": "token_exchange_network_error", "detail": e.to_string() }),
            )
        })?;
    let token_status = token_http.status();
    let token_bytes =
        enterprise_auth::read_capped_bytes(token_http, 512 * 1024, "OIDC token response")
            .await
            .map_err(|e| {
                refuse(
                    &provider.id,
                    json!({ "reason": "token_response_read_error", "detail": e.to_string() }),
                )
            })?;
    let token_resp: enterprise_auth::OidcTokenResponse = serde_json::from_slice(&token_bytes)
        .map_err(|e| {
            refuse(
                &provider.id,
                json!({ "reason": "token_response_json_error", "detail": e.to_string() }),
            )
        })?;
    if !token_status.is_success() || token_resp.error.is_some() {
        let err_msg = sanitize_oidc_audit_fragment(
            token_resp
                .error
                .as_deref()
                .unwrap_or(&format!("HTTP {token_status}")),
        );
        return Err(refuse(
            &provider.id,
            json!({ "reason": "token_exchange_rejected", "error": err_msg }),
        ));
    }
    let id_token = token_resp
        .id_token
        .as_deref()
        .ok_or_else(|| refuse(&provider.id, json!({ "reason": "missing_id_token" })))?;

    // 5. Fetch JWKS and verify ID token signature, expiry, issuer, audience, and nonce.
    let jwks = enterprise_auth::fetch_oidc_jwks(http, &jwks_url, state.oidc_allow_loopback)
        .await
        .map_err(|e| {
            refuse(
                &provider.id,
                json!({ "reason": "jwks_fetch_failed", "detail": e.to_string() }),
            )
        })?;

    let verified = enterprise_auth::verify_oidc_id_token(
        id_token,
        &jwks,
        &provider.issuer_url,
        &provider.client_id,
        expected_nonce,
        &provider.group_claim,
        &provider.allowed_tenant_ids,
    )
    .map_err(|e| {
        refuse(
            &provider.id,
            json!({ "reason": "id_token_validation_failed", "detail": e.to_string() }),
        )
    })?;

    // 6. Map external IdP groups/roles to Gantry roles and security clearance.
    let (mut mapped_roles, mapped_clearance) = enterprise_auth::map_external_groups(
        &verified.groups,
        &provider.role_mappings,
        &provider.clearance_mappings,
        state.markings(),
    );
    if mapped_roles.is_empty() {
        mapped_roles.push("user".to_string());
    }
    let is_admin = mapped_roles
        .iter()
        .any(|r| r.eq_ignore_ascii_case("admin") || r.eq_ignore_ascii_case("administrator"));
    let normalized_clearance = state
        .markings()
        .normalize_classification(&mapped_clearance, true)
        .unwrap_or_else(|_| state.markings().unrestricted().to_string());

    // 7. Resolve user strictly via durable `(provider_id, issuer, subject)` identity binding
    //    (Council C1: NEVER auto-link to an existing unlinked local account by username/email!).
    let deny = |who: &str, detail: Value, message: &str| {
        audit(who, "auth.oidc.login", &provider.id, "failure", detail);
        ApiError::Forbidden(message.to_string())
    };
    let linked_username =
        state
            .db()
            .get_oidc_identity(&provider.id, &verified.issuer, &verified.subject)?;
    let (linked_username, new_user) = match linked_username {
        Some(username) => (Some(username), None),
        None => {
            if !provider.allow_jit_provisioning {
                return Err(deny(
                    &verified.username,
                    json!({ "reason": "jit_provisioning_disabled", "sub": verified.subject }),
                    "User account is not linked to this SSO identity and just-in-time provisioning is disabled",
                ));
            }
            // An unguessable password, so that nobody can sign in to the account with a local one.
            let password = format!(
                "{}{}",
                enterprise_auth::generate_state_token(),
                enterprise_auth::generate_state_token()
            );
            let password_hash = tokio::task::spawn_blocking(move || hash_password(&password))
                .await
                .map_err(|e| ApiError::Internal(format!("Password hash task failed: {e}")))?
                .map_err(|e| ApiError::Internal(format!("Password hash error: {e}")))?;
            let now = Utc::now();
            let user = gantry_models::User {
                username: verified.username.clone(),
                name: verified.display_name.clone(),
                email: Some(verified.email.clone()).filter(|email| !email.is_empty()),
                classification: normalized_clearance.clone(),
                roles: mapped_roles.clone(),
                is_admin,
                is_active: true,
                password_hash,
                api_keys: BTreeMap::new(),
                settings: gantry_models::UserSettings::default(),
                groups: verified.groups.clone(),
                created: now,
                last_login: Some(now),
            };
            // Refuse to collide with or hijack any existing local/other-IdP account, including one
            // called `admin` that does not exist at the moment.
            let account = if verified.username.eq_ignore_ascii_case("admin") {
                SsoAccount::NameTaken
            } else {
                state.db().create_sso_user(
                    &user,
                    &provider.id,
                    &verified.issuer,
                    &verified.subject,
                )?
            };
            match account {
                SsoAccount::Created => (None, Some(user)),
                SsoAccount::AlreadyLinked(username) => (Some(username), None),
                SsoAccount::NameTaken => {
                    return Err(deny(
                        &verified.username,
                        json!({
                            "reason": "local_account_collision_blocked",
                            "issuer": verified.issuer,
                            "sub": verified.subject,
                        }),
                        "SSO username collides with an existing local account; automatic linking is prohibited",
                    ));
                }
            }
        }
    };
    let mut access_reduced = false;
    let user_record = match (linked_username, new_user) {
        (None, Some(user)) => user,
        (username, _) => {
            let username = username.unwrap_or_default();
            // One step, so that this cannot undo an administrator disabling the account meanwhile.
            let mut is_disabled = false;
            let updated = state.db().update_existing_user_atomic(&username, |u| {
                if !u.is_active {
                    is_disabled = true;
                    return Err(StoreError::InvalidKey("account_inactive".to_string()));
                }
                let before = u.clone();
                if !verified.email.is_empty() {
                    u.email = Some(verified.email.clone());
                }
                u.name = verified.display_name.clone();
                u.groups = verified.groups.clone();
                if !provider.role_mappings.is_empty() {
                    u.roles = mapped_roles.clone();
                    u.is_admin = is_admin;
                }
                if !provider.clearance_mappings.is_empty() {
                    u.classification = normalized_clearance.clone();
                }
                u.last_login = Some(Utc::now());
                access_reduced = access_was_reduced(&before, u, state.markings());
                if access_reduced {
                    u.api_keys.clear();
                }
                Ok(())
            });
            if is_disabled {
                return Err(deny(
                    &username,
                    json!({ "reason": "account_disabled" }),
                    "Account is disabled",
                ));
            }
            updated?.ok_or_else(|| {
                deny(
                    &username,
                    json!({ "reason": "linked_user_missing", "sub": verified.subject }),
                    "Linked user account no longer exists",
                )
            })?
        }
    };
    // Losing a group at the identity provider has the same effect as an administrator taking the
    // access away here.
    if access_reduced {
        revoke_what_they_set_up(&state, &user_record.username, None);
    }

    // 8. Issue hashed Gantry session cookie & clear single-use binding cookie.
    let second_factor = verified.second_factor || provider.enforces_mfa;
    let session = state.db().create_session_with(
        &user_record.username,
        state.session_duration_secs,
        second_factor,
    )?;
    audit(
        &user_record.username,
        "auth.oidc.login",
        &provider.id,
        "success",
        json!({ "access_reduced": access_reduced,
            "second_factor": second_factor,
            "issuer": verified.issuer,
            "subject": verified.subject,
            "is_admin": user_record.is_admin,
            "roles": user_record.roles,
            "classification": user_record.classification,
        }),
    );

    let secure_attr = if request_is_https(&headers, &state) {
        "; Secure"
    } else {
        ""
    };
    let session_cookie = format!(
        "gantry_session={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{secure_attr}",
        session.token, state.session_duration_secs
    );
    let clear_binding_cookie = format!(
        "{OIDC_BINDING_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{secure_attr}"
    );

    let mut resp = if accepts(&headers, "application/json") {
        ok_no_store(json!({
            "authenticated": true,
            "provider_id": provider.id,
            "username": user_record.username,
            "name": user_record.name,
            "email": user_record.email,
            "is_admin": user_record.is_admin,
            "roles": user_record.roles,
            "classification": user_record.classification,
        }))?
    } else {
        let mut r = Response::new(Body::empty());
        *r.status_mut() = StatusCode::FOUND;
        r.headers_mut()
            .insert(axum::http::header::LOCATION, HeaderValue::from_static("/"));
        r.headers_mut().insert(
            axum::http::header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
        r
    };

    if let Ok(val) = HeaderValue::from_str(&session_cookie) {
        resp.headers_mut().append(SET_COOKIE, val);
    }
    if let Ok(val) = HeaderValue::from_str(&clear_binding_cookie) {
        resp.headers_mut().append(SET_COOKIE, val);
    }
    Ok(resp)
}

/// `GET /api/v4/auth/directory` — Fetch AD/LDAP directory synchronization configuration (Admin only).
pub async fn get_directory_config(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
) -> ApiResult<ApiJson<DirectoryConfig>> {
    let mut cfg = state.db().get_directory_config()?;
    // Nothing reads these settings yet, whatever an earlier version saved.
    cfg.enabled = false;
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

    if cfg.enabled {
        return Err(ApiError::BadRequest(
            "Directory synchronization is not available. Use an OpenID Connect provider, which can map directory groups to roles and clearances"
                .to_string(),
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

// ============================================================================
// 7. Signed Release Receipts & Transfer Bundles (ISM-0664, ISM-0675)
//    Transfer Status & Remediation Visibility, and Monthly ISM Report (ISM-1586)
// ============================================================================

#[derive(Debug, Default, Deserialize)]
pub struct ReceiptQuery {
    /// When `true`, returns a ZIP bundle (`manifest.signed.json` + released file + detached `.sig`).
    #[serde(default)]
    pub bundle: Option<bool>,
    /// Include detached Ed25519 signature over the released file bytes (default `true`).
    #[serde(default)]
    pub detached_sig: Option<bool>,
}

/// `GET /api/v4/transfer/quarantine/{id}/receipt` — Generate an Ed25519-signed release receipt
/// manifest (JSON) or a downloadable signed transfer bundle (ZIP when `?bundle=true`).
pub async fn get_transfer_receipt(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(id): Path<String>,
    Query(query): Query<ReceiptQuery>,
) -> ApiResult<Response> {
    let trimmed = id.trim();
    let Some(item) = state.db().get_quarantine_item(trimmed)? else {
        return Err(ApiError::NotFound(format!(
            "Transfer '{trimmed}' not found"
        )));
    };
    // Check ownership/role BEFORE classification so unauthorised callers cannot probe clearances.
    if !caller.is_effective_admin() && item.submitter != caller.user.username {
        return Err(ApiError::NotFound(format!(
            "Transfer '{trimmed}' not found"
        )));
    }
    state.ensure_accessible(&caller.user, &item.classification)?;
    if let Some(ref detected_cls) = item.highest_detected_marking {
        state.ensure_accessible(&caller.user, detected_cls)?;
    }
    if item.status != QuarantineStatus::ApprovedReleased {
        return Err(ApiError::Forbidden(format!(
            "Signed release receipt is only available for approved/released transfers (current status: '{}')",
            item.status
        )));
    }

    let output_sha = authorise_release_blob(&state, &item)?;
    let file_bytes = state.filestore().get(&output_sha).await?.ok_or_else(|| {
        ApiError::NotFound("Released file blob is no longer available in filestore".to_string())
    })?;

    let approvers = item.distinct_approvers();
    let cdr_applied = receipt_cdr_applied(&item);
    let urgent_override = item.approvals.iter().any(|a| a.urgent_override);

    let manifest = ReleaseReceiptManifest {
        schema_version: "1.0".to_string(),
        transfer_id: item.id.clone(),
        sequence_number: None,
        channel_id: None,
        filename: item.filename.clone(),
        input_sha256: item.sha256.clone(),
        output_sha256: output_sha,
        output_size_bytes: file_bytes.len() as u64,
        source_domain: item.source_domain.clone(),
        target_domain: item.target_domain.clone(),
        source_classification: item.classification.clone(),
        target_classification: item.target_classification.clone(),
        policy_name: item.policy_name.clone(),
        profile_name: item.profile_name.clone(),
        submitter: item.submitter.clone(),
        approvers,
        cdr_applied,
        urgent_override,
        verdicts: item.gatekeeper_summary.clone(),
        issued_at: Utc::now(),
        detached_file_signature_b64: None,
    };

    let include_detached = query.detached_sig.unwrap_or(true);
    let receipt = sign_release_receipt(
        &state.signing_key,
        manifest,
        if include_detached {
            Some(&file_bytes)
        } else {
            None
        },
    )
    .map_err(|e| ApiError::Internal(format!("Failed signing release receipt: {e}")))?;

    state.audit_before_handing_over(
        &caller.user.username,
        "transfer.receipt.issue",
        &item.id,
        json!({
            "key_id": receipt.key_id,
            "bundle": query.bundle.unwrap_or(false),
            "output_sha256": receipt.manifest.output_sha256,
            "cdr_applied": cdr_applied,
            "urgent_override": urgent_override,
        }),
    )?;

    if query.bundle.unwrap_or(false) {
        let receipt_json = serde_json::to_vec_pretty(&receipt)
            .map_err(|e| ApiError::Internal(format!("Receipt JSON serialization error: {e}")))?;
        let safe_name = sanitize_metadata_filename(&item.filename, "released.bin");
        let detached_sig = receipt.manifest.detached_file_signature_b64.clone();
        let zip_bytes = tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<u8>> {
            use std::io::Write;
            let mut cursor = std::io::Cursor::new(Vec::new());
            {
                let mut zw = zip::ZipWriter::new(&mut cursor);
                let opts = zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Stored);
                zw.start_file("manifest.signed.json", opts)?;
                zw.write_all(&receipt_json)?;
                zw.start_file(&safe_name, opts)?;
                zw.write_all(&file_bytes)?;
                if let Some(ref detached) = detached_sig {
                    zw.start_file(format!("{safe_name}.sig"), opts)?;
                    zw.write_all(detached.as_bytes())?;
                }
                zw.finish()?;
            }
            Ok(cursor.into_inner())
        })
        .await
        .map_err(|e| ApiError::Internal(format!("ZIP bundle task failed: {e}")))?
        .map_err(|e| ApiError::Internal(format!("ZIP bundle error: {e}")))?;

        let mut resp = Response::new(Body::from(zip_bytes));
        *resp.status_mut() = StatusCode::OK;
        resp.headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/zip"));
        let disp = format!("attachment; filename=\"{}-signed-bundle.zip\"", item.id);
        if let Ok(v) = HeaderValue::from_str(&disp) {
            resp.headers_mut().insert(CONTENT_DISPOSITION, v);
        }
        resp.headers_mut()
            .insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
        resp.headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return Ok(resp);
    }

    ok_no_store(serde_json::to_value(&receipt).unwrap_or_else(|_| json!({})))
}

#[derive(Debug, Deserialize)]
pub struct VerifyReceiptRequest {
    pub receipt: SignedReleaseReceipt,
    #[serde(default)]
    pub trusted_public_key_pem: Option<String>,
    #[serde(default)]
    pub file_base64: Option<String>,
}

/// `POST /api/v4/transfer/receipt/verify` — Receiving-side verification of an Ed25519 signed
/// release receipt (and optional released file bytes + detached signature).
/// ALWAYS verifies against either the caller-supplied `trusted_public_key_pem` or this agency's
/// local signing key — NEVER trusts the untrusted key embedded inside the receipt itself.
pub async fn verify_transfer_receipt(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Json(req): Json<VerifyReceiptRequest>,
) -> ApiResult<ApiJson<Value>> {
    let file_bytes = match req
        .file_base64
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(b64) => Some(
            STANDARD
                .decode(b64)
                .map_err(|e| ApiError::BadRequest(format!("Invalid file_base64: {e}")))?,
        ),
        None => None,
    };

    let (trusted_pem, key_source) = match req
        .trusted_public_key_pem
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(explicit) => (explicit.to_string(), "explicit"),
        None => (
            state.signing_key.public_key_pem().to_string(),
            "local_agency",
        ),
    };

    match verify_signed_release_receipt(&req.receipt, &trusted_pem, file_bytes.as_deref()) {
        Ok(manifest) => {
            let _ = state.db().append_audit_log(
                &user.username,
                "transfer.receipt.verify",
                &manifest.transfer_id,
                "success",
                json!({
                    "key_id": req.receipt.key_id,
                    "trusted_key_source": key_source,
                    "output_sha256": manifest.output_sha256,
                    "file_verified": file_bytes.is_some(),
                }),
            );
            ok(json!({
                "valid": true,
                "trusted": true,
                "trusted_key_source": key_source,
                "key_id": req.receipt.key_id,
                "file_verified": file_bytes.is_some(),
                "manifest": manifest,
            }))
        }
        Err(err) => {
            let _ = state.db().append_audit_log(
                &user.username,
                "transfer.receipt.verify",
                &req.receipt.manifest.transfer_id,
                "failure",
                json!({
                    "trusted_key_source": key_source,
                    "error": err.to_string(),
                }),
            );
            ok(json!({
                "valid": false,
                "trusted": false,
                "trusted_key_source": key_source,
                "error": err.to_string(),
            }))
        }
    }
}

/// `GET /api/v4/transfer/status/{id}` — Submitter and reviewer transfer status visibility
/// including structured reasons and clear, non-jargon remediation steps.
pub async fn get_transfer_status(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let trimmed = id.trim();
    let Some(item) = state.db().get_quarantine_item(trimmed)? else {
        return Err(ApiError::NotFound(format!(
            "Transfer '{trimmed}' not found"
        )));
    };
    if !caller.is_effective_admin() && item.submitter != caller.user.username {
        return Err(ApiError::NotFound(format!(
            "Transfer '{trimmed}' not found"
        )));
    }
    state.ensure_accessible(&caller.user, &item.classification)?;
    if let Some(ref detected_cls) = item.highest_detected_marking {
        state.ensure_accessible(&caller.user, detected_cls)?;
    }

    let remediation_steps = remediation_steps_for_reasons(&item.reasons);
    ok(json!({
        "transfer_id": item.id,
        "filename": item.filename,
        "status": item.status,
        "submitter": item.submitter,
        "source_domain": item.source_domain,
        "target_domain": item.target_domain,
        "classification": item.classification,
        "target_classification": item.target_classification,
        "highest_detected_marking": item.highest_detected_marking,
        "direction": item.direction,
        "policy_name": item.policy_name,
        "profile_name": item.profile_name,
        "reasons": item.reasons,
        "reason_details": item.reason_details,
        "remediation_steps": remediation_steps,
        "required_approvals": item.effective_required_approvals(),
        "approvals_collected": item.approvals_collected(),
        "approvals": item.approvals,
        "created_at": item.created_at,
        "updated_at": item.updated_at,
    }))
}

#[derive(Debug, Default, Deserialize)]
pub struct MonthlyReportQuery {
    /// Optional calendar month filter (`YYYY-MM`, e.g. `2026-12`).
    #[serde(default)]
    pub month: Option<String>,
    /// Optional inclusive start RFC 3339 timestamp.
    #[serde(default)]
    pub from: Option<String>,
    /// Optional inclusive end RFC 3339 timestamp.
    #[serde(default)]
    pub to: Option<String>,
    /// Output format: `"json"` (default) or `"csv"`.
    #[serde(default)]
    pub format: Option<String>,
    /// Sign exported monthly verification report with agency Ed25519 key (`true`/`false`).
    #[serde(default)]
    pub sign: Option<bool>,
}

/// `GET /api/v4/transfer/report/monthly` — ISM-1586 / ISM-1294 / ISM-0660 monthly transfer log
/// verification export showing who authorised what, from where to where, when, why, and how
/// (administrators and auditors, supports `json` / `csv` and optional Ed25519 signature).
pub async fn monthly_transfer_report(
    State(state): State<AppState>,
    AuditReader(reader): AuditReader,
    Query(query): Query<MonthlyReportQuery>,
) -> ApiResult<ApiJson<Value>> {
    let format = query
        .format
        .as_deref()
        .unwrap_or("json")
        .trim()
        .to_ascii_lowercase();
    if format != "json" && format != "csv" {
        return Err(ApiError::BadRequest(
            "Invalid 'format' parameter; expected 'json' or 'csv'".to_string(),
        ));
    }
    let sign = query.sign.unwrap_or(false);

    let (from_dt, to_dt) = if let Some(ref month) = query.month {
        let trimmed = month.trim();
        let parts: Vec<&str> = trimmed.split('-').collect();
        if parts.len() != 2 {
            return Err(ApiError::BadRequest(
                "Invalid 'month' parameter; expected YYYY-MM".to_string(),
            ));
        }
        let year: i32 = parts[0]
            .parse()
            .map_err(|_| ApiError::BadRequest("Invalid year in 'month'".to_string()))?;
        let mon: u32 = parts[1]
            .parse()
            .map_err(|_| ApiError::BadRequest("Invalid month in 'month'".to_string()))?;
        let start = chrono::NaiveDate::from_ymd_opt(year, mon, 1)
            .and_then(|d| d.and_hms_opt(0, 0, 0))
            .map(|dt| chrono::DateTime::<Utc>::from_naive_utc_and_offset(dt, Utc))
            .ok_or_else(|| ApiError::BadRequest("Invalid YYYY-MM date".to_string()))?;
        let (next_y, next_m) = if mon == 12 {
            (year + 1, 1)
        } else {
            (year, mon + 1)
        };
        let end = chrono::NaiveDate::from_ymd_opt(next_y, next_m, 1)
            .and_then(|d| d.and_hms_opt(0, 0, 0))
            .map(|dt| {
                chrono::DateTime::<Utc>::from_naive_utc_and_offset(dt, Utc)
                    - Duration::nanoseconds(1)
            })
            .ok_or_else(|| ApiError::BadRequest("Invalid YYYY-MM range".to_string()))?;
        (Some(start), Some(end))
    } else {
        let f = match query
            .from
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(s) => Some(
                chrono::DateTime::parse_from_rfc3339(s)
                    .map_err(|_| {
                        ApiError::BadRequest(
                            "Invalid 'from' timestamp; expected RFC 3339 format".to_string(),
                        )
                    })?
                    .with_timezone(&Utc),
            ),
            None => None,
        };
        let t = match query.to.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => Some(
                chrono::DateTime::parse_from_rfc3339(s)
                    .map_err(|_| {
                        ApiError::BadRequest(
                            "Invalid 'to' timestamp; expected RFC 3339 format".to_string(),
                        )
                    })?
                    .with_timezone(&Utc),
            ),
            None => None,
        };
        // `23:59:59` means all of that second, or transfers in it would be in no day's report.
        let t = t.map(|t| match t.timestamp_subsec_nanos() {
            0 => t + Duration::nanoseconds(999_999_999),
            _ => t,
        });
        (f, t)
    };

    let db = state.db().clone();
    let all_items =
        tokio::task::spawn_blocking(move || db.quarantine_items_in_period(from_dt, to_dt))
            .await
            .map_err(|e| ApiError::Internal(format!("Monthly report query task failed: {e}")))??;

    let mut rows = Vec::with_capacity(all_items.len());
    for item in all_items {
        let who_approved: Vec<String> = item
            .approvals
            .iter()
            .filter(|a| a.action.eq_ignore_ascii_case("approve"))
            .map(|a| a.reviewer.clone())
            .collect();
        let who_rejected: Vec<String> = item
            .approvals
            .iter()
            .filter(|a| a.action.eq_ignore_ascii_case("reject"))
            .map(|a| a.reviewer.clone())
            .collect();
        let approvers: Vec<String> = item
            .approvals
            .iter()
            .map(|a| format!("{}({})", a.reviewer, a.action))
            .collect();
        let authorized_at = item
            .approvals
            .last()
            .map(|a| a.decided_at.to_rfc3339())
            .unwrap_or_default();
        let why = item
            .approvals
            .last()
            .map(|a| a.justification.clone())
            .filter(|s| !s.trim().is_empty())
            .or_else(|| item.retention_purpose.clone())
            .or_else(|| item.urgent_justification.clone())
            .unwrap_or_else(|| {
                if item.reason_details.is_empty() {
                    "Automated policy release".to_string()
                } else {
                    item.reason_details.join("; ")
                }
            });

        rows.push(json!({
            "transfer_id": item.id,
            "who_submitted": item.submitter,
            "who_authorised": approvers,
            "who_approved": who_approved,
            "who_rejected": who_rejected,
            "what_filename": item.filename,
            "what_file_type": item.file_type,
            "what_size_bytes": item.size,
            "what_input_sha256": item.sha256,
            "what_output_sha256": item.clean_sha256,
            "from_domain": item.source_domain,
            "from_classification": item.classification,
            "highest_detected_marking": item.highest_detected_marking,
            "to_domain": item.target_domain,
            "to_classification": item.target_classification,
            "when_submitted": item.created_at.to_rfc3339(),
            "when_authorised": authorized_at,
            "why": why,
            "how_policy": item.policy_name,
            "how_profile": item.profile_name,
            "how_direction": item.direction.as_str(),
            "status": item.status.as_str(),
        }));
    }

    let (content_type, payload_text) = if format == "csv" {
        let mut csv = String::from(
            "transfer_id,who_submitted,who_authorised,what_filename,what_file_type,what_size_bytes,what_input_sha256,what_output_sha256,from_domain,from_classification,to_domain,to_classification,when_submitted,when_authorised,why,how_policy,how_profile,how_direction,status,who_approved,who_rejected,highest_detected_marking\n",
        );
        for r in &rows {
            let joined = |field: &str| {
                let people = r[field].as_array().into_iter().flatten();
                let people: Vec<_> = people.filter_map(Value::as_str).collect();
                people.join(";")
            };
            let fields = [
                r["transfer_id"].as_str().unwrap_or(""),
                r["who_submitted"].as_str().unwrap_or(""),
                &joined("who_authorised"),
                r["what_filename"].as_str().unwrap_or(""),
                r["what_file_type"].as_str().unwrap_or(""),
                &r["what_size_bytes"].to_string(),
                r["what_input_sha256"].as_str().unwrap_or(""),
                r["what_output_sha256"].as_str().unwrap_or(""),
                r["from_domain"].as_str().unwrap_or(""),
                r["from_classification"].as_str().unwrap_or(""),
                r["to_domain"].as_str().unwrap_or(""),
                r["to_classification"].as_str().unwrap_or(""),
                r["when_submitted"].as_str().unwrap_or(""),
                r["when_authorised"].as_str().unwrap_or(""),
                r["why"].as_str().unwrap_or(""),
                r["how_policy"].as_str().unwrap_or(""),
                r["how_profile"].as_str().unwrap_or(""),
                r["how_direction"].as_str().unwrap_or(""),
                r["status"].as_str().unwrap_or(""),
                &joined("who_approved"),
                &joined("who_rejected"),
                r["highest_detected_marking"].as_str().unwrap_or(""),
            ];
            let line = fields
                .iter()
                .map(|f| csv_escape_field(f))
                .collect::<Vec<_>>()
                .join(",");
            csv.push_str(&line);
            csv.push('\n');
        }
        ("text/csv", csv)
    } else {
        let doc = json!({
            "report_type": "ism_monthly_transfer_verification",
            "ism_controls": ["ISM-1586", "ISM-1294", "ISM-0660"],
            "generated_at": Utc::now().to_rfc3339(),
            "generated_by": reader.username,
            "period_month": query.month,
            "from": from_dt.map(|d| d.to_rfc3339()),
            "to": to_dt.map(|d| d.to_rfc3339()),
            "total_transfers": rows.len(),
            "transfers": rows,
        });
        (
            "application/json",
            serde_json::to_string(&doc)
                .map_err(|e| ApiError::Internal(format!("Report JSON error: {e}")))?,
        )
    };

    let signature_obj = if sign {
        json!({
            "algorithm": "Ed25519",
            "key_id": state.signing_key.key_id(),
            "public_key_pem": state.signing_key.public_key_pem(),
            "signature_b64": state.signing_key.sign_bytes(payload_text.as_bytes()),
        })
    } else {
        Value::Null
    };

    let _ = state.db().append_audit_log(
        &reader.username,
        "transfer.report.monthly",
        query.month.as_deref().unwrap_or("custom"),
        "success",
        json!({
            "format": format,
            "signed": sign,
            "total_transfers": rows.len(),
        }),
    );

    ok(json!({
        "format": format,
        "content_type": content_type,
        "total_transfers": rows.len(),
        "payload": payload_text,
        "signature": signature_obj,
    }))
}

// ============================================================================
// Priority 2 Item 8: Diode-Friendly One-Way Transport
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct DiodePackageRequest {
    pub channel_id: String,
    pub transfer_id: String,
    /// Optional Forward Error Correction (FEC) group size for unidirectional UDP diode framing (1..=64).
    #[serde(default)]
    pub fec_group_size: Option<u32>,
    /// Optional redundant UDP pass count (1..=4).
    #[serde(default)]
    pub repeat_count: Option<u8>,
}

/// `POST /api/v4/diode/package` — Package an approved/released transfer into a sequenced,
/// Ed25519-signed one-way diode ZIP bundle (Admin only).
pub async fn package_diode_transfer(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Json(req): Json<DiodePackageRequest>,
) -> ApiResult<ApiJson<Value>> {
    let channel_id = validate_identifier_name(&req.channel_id, "Diode channel")?;
    let tx_id = req.transfer_id.trim();
    let Some(item) = state.db().get_quarantine_item(tx_id)? else {
        return Err(ApiError::NotFound(format!("Transfer '{tx_id}' not found")));
    };
    state.ensure_accessible(&admin, &item.classification)?;
    if let Some(ref detected) = item.highest_detected_marking {
        state.ensure_accessible(&admin, detected)?;
    }
    if item.status != QuarantineStatus::ApprovedReleased {
        return Err(ApiError::Forbidden(format!(
            "Only approved/released transfers can be packaged for diode transport (status: '{}')",
            item.status
        )));
    }
    let output_sha = authorise_release_blob(&state, &item)?;
    let file_bytes = state.filestore().get(&output_sha).await?.ok_or_else(|| {
        ApiError::NotFound("Released file blob not found in filestore".to_string())
    })?;

    // Checked before a number is used, or the receiver would report a bundle missing.
    if file_bytes.len() > MAX_DIODE_PAYLOAD_BYTES {
        return Err(ApiError::BadRequest(format!(
            "The file is larger than {} MB, the most that one diode bundle can carry",
            MAX_DIODE_PAYLOAD_BYTES / (1024 * 1024)
        )));
    }

    let seq = state.db().next_diode_send_sequence(&channel_id)?;
    let approvers = item.distinct_approvers();
    let manifest = ReleaseReceiptManifest {
        schema_version: "1.0".to_string(),
        transfer_id: item.id.clone(),
        sequence_number: Some(seq),
        channel_id: None,
        filename: item.filename.clone(),
        input_sha256: item.sha256.clone(),
        output_sha256: output_sha,
        output_size_bytes: file_bytes.len() as u64,
        source_domain: item.source_domain.clone(),
        target_domain: item.target_domain.clone(),
        source_classification: item.classification.clone(),
        target_classification: item.target_classification.clone(),
        policy_name: item.policy_name.clone(),
        profile_name: item.profile_name.clone(),
        submitter: item.submitter.clone(),
        approvers,
        cdr_applied: receipt_cdr_applied(&item),
        urgent_override: item.approvals.iter().any(|a| a.urgent_override),
        verdicts: item.gatekeeper_summary.clone(),
        issued_at: Utc::now(),
        detached_file_signature_b64: None,
    };

    let signing_key = Arc::clone(&state.signing_key);
    let ch_clone = channel_id.clone();
    let packed = tokio::task::spawn_blocking(move || {
        pack_diode_bundle(&signing_key, &ch_clone, seq, manifest, &file_bytes)
    })
    .await
    .map_err(|e| ApiError::Internal(format!("Diode bundle pack task failed: {e}")))?
    .map_err(|e| ApiError::Internal(format!("Diode bundle pack error: {e}")))?;

    state.audit_before_handing_over(
        &admin.username,
        "diode.package",
        &channel_id,
        json!({
            "transfer_id": item.id,
            "sequence_number": packed.sequence_number,
            "bundle_filename": packed.bundle_filename,
            "bundle_size": packed.bundle_bytes.len(),
            "key_id": packed.receipt.key_id,
        }),
    )?;

    let fec_group_size = req
        .fec_group_size
        .unwrap_or(gantry_core::DEFAULT_DIODE_FEC_GROUP_SIZE)
        .clamp(1, gantry_core::MAX_DIODE_FEC_GROUP_SIZE);
    let repeat_count = req.repeat_count.unwrap_or(1).clamp(1, 4);
    let data_chunks = packed
        .bundle_bytes
        .len()
        .div_ceil(gantry_core::DIODE_UDP_CHUNK_BYTES) as u32;
    let parity_chunks = data_chunks.div_ceil(fec_group_size);
    let total_datagrams = (data_chunks + parity_chunks).saturating_mul(repeat_count as u32);

    ok(json!({
        "channel_id": channel_id,
        "sequence_number": packed.sequence_number,
        "bundle_filename": packed.bundle_filename,
        "bundle_size_bytes": packed.bundle_bytes.len(),
        "bundle_base64": STANDARD.encode(&packed.bundle_bytes),
        "fec_plan": {
            "protocol": "GNTF-XOR-FEC",
            "fec_group_size": fec_group_size,
            "data_chunks": data_chunks,
            "parity_chunks": parity_chunks,
            "repeat_count": repeat_count,
            "total_datagrams": total_datagrams,
            "max_recoverable_drops_per_group": 1,
        },
        "receipt": packed.receipt,
    }))
}

#[derive(Debug, Deserialize)]
pub struct DiodeIngestRequest {
    pub channel_id: String,
    pub trusted_public_key_pem: String,
    pub bundle_base64: String,
    /// Sender-side channel name the bundle must have been signed for.
    #[serde(default)]
    pub expected_sender_channel: Option<String>,
    #[serde(default)]
    pub policy: Option<String>,
    #[serde(default)]
    pub profile: Option<String>,
}

/// `POST /api/v4/diode/ingest` — High-side diode receiver: verifies Ed25519 signature, SHA-256,
/// detached file signature, monotonic sequence (detecting gaps & rejecting duplicates), and
/// executes Pass-2 content/Gatekeeper verification (Admin only).
pub async fn ingest_diode_bundle(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Json(req): Json<DiodeIngestRequest>,
) -> ApiResult<ApiJson<Value>> {
    let channel_id = validate_identifier_name(&req.channel_id, "Diode channel")?;
    let trusted_pem = req.trusted_public_key_pem.trim().to_string();
    if trusted_pem.is_empty() {
        return Err(ApiError::BadRequest(
            "trusted_public_key_pem is required for high-side diode verification".to_string(),
        ));
    }
    let cleaned_b64: String = req
        .bundle_base64
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let bundle_bytes = STANDARD
        .decode(cleaned_b64)
        .map_err(|e| ApiError::BadRequest(format!("Invalid bundle_base64: {e}")))?;

    let verified = tokio::task::spawn_blocking(move || {
        verify_and_unpack_diode_bundle(&bundle_bytes, &trusted_pem)
    })
    .await
    .map_err(|e| ApiError::Internal(format!("Diode verify task failed: {e}")))?
    .map_err(|e| {
        let _ = state.db().append_audit_log(
            &admin.username,
            "diode.ingest",
            &channel_id,
            "rejected_signature",
            json!({ "error": e.to_string() }),
        );
        ApiError::Forbidden(format!(
            "Diode bundle cryptographic verification failed: {e}"
        ))
    })?;

    // Each side may name its channel locally, so the sender's signed name is only enforced when the
    // receiver pins it.
    if let Some(expected) = non_empty(req.expected_sender_channel) {
        if verified.manifest.channel_id.as_deref() != Some(expected.as_str()) {
            return Err(ApiError::Forbidden(format!(
                "Diode bundle was not sealed for sender channel '{expected}'"
            )));
        }
    }

    // Nobody is cleared for a marking that this side does not know, so nobody could see the file.
    let marking = |raw: &str| {
        state.markings().normalize_classification(raw, true).map_err(|_| {
            ApiError::BadRequest(format!(
                "The bundle is marked '{raw}', which this side does not know. Its sequence number was not used"
            ))
        })
    };
    let source_classification = marking(&verified.manifest.source_classification)?;
    let target_classification = marking(&verified.manifest.target_classification)?;

    // Resolve configuration before the sequence number is spent: a diode has no return channel, so
    // a mistyped policy name must stay retryable.
    let policy_name = req
        .policy
        .as_deref()
        .unwrap_or("one-way-low-to-high")
        .trim()
        .to_ascii_lowercase();
    let profile_name = req
        .profile
        .as_deref()
        .unwrap_or("default")
        .trim()
        .to_ascii_lowercase();
    let dir_policy = policies::directional_policy(state.db(), &policy_name)?;
    let profile = policies::gatekeeper_profile(state.db(), &profile_name)?;
    let cdr_policy = policies::cdr_policy(state.db(), &profile.cdr_policy_name)?;
    let dlp_policy = policies::dlp_policy(state.db(), &profile.dlp_policy_name)?;

    // Keep the payload even if Pass-2 holds it. The sender cannot be asked for another copy.
    let received_sha = sha256_hex(&verified.payload_bytes);
    state
        .filestore()
        .put(&received_sha, &verified.payload_bytes)
        .await?;

    let (dec_outcome, effective_bytes, decrypt_err, content_report) =
        inspect_and_decrypt_off_thread(
            &state,
            verified.payload_bytes.clone(),
            verified.payload_filename.clone(),
            None,
            source_classification.clone(),
            target_classification.clone(),
            dir_policy.clone(),
        )
        .await?;
    let scan = state
        .engine
        .scan_for_release(ReleaseScanRequest {
            bytes: effective_bytes.clone(),
            filename: verified.payload_filename.clone(),
            source: format!("diode:{channel_id}"),
            classification: target_classification.clone(),
            actor: admin.username.clone(),
            clearance: None,
            scope: ScanScope::LocalOnly,
            timeout_secs: INLINE_SCAN_TIMEOUT_SECS,
        })
        .await;
    // Scan before recording the sequence number. A recorded bundle is rejected as a replay, and a
    // one-way link has no way to ask for another copy, so an engine outage must not use it up.
    if scan.retryable {
        state
            .db()
            .defer_diode_receive_sequence(&channel_id, verified.sequence_number)?;
        let _ = state.db().append_audit_log(
            &admin.username,
            "diode.ingest",
            &channel_id,
            "deferred_scan_unavailable",
            json!({
                "sequence_number": verified.sequence_number,
                "transfer_id": verified.manifest.transfer_id,
                "malware_scan": scan.audit_summary(),
            }),
        );
        return Err(ApiError::ServiceUnavailable(format!(
            "{}. The bundle was not accepted and its sequence number was not used; ingest it again once scanning is available",
            scan.hold_reason.unwrap_or_default()
        )));
    }
    let was_decrypted = matches!(dec_outcome, DecryptOutcome::Decrypted { .. });

    // Pass-2 content inspection & Gatekeeper verification on the receiving high side.

    let profile_name = profile.name.clone();
    let mut gk_eval = evaluate_gatekeeper_isolated(
        &state,
        effective_bytes.clone(),
        verified.payload_filename.clone(),
        scan.score,
        target_classification.clone(),
        profile,
        cdr_policy,
        dlp_policy,
    )
    .await?;
    scan.enforce(&mut gk_eval.decision);
    let content_report = inspect_rebuilt(
        &state,
        content_report,
        &gk_eval,
        &effective_bytes,
        &verified.payload_filename,
        &source_classification,
        &target_classification,
        &dir_policy,
    )
    .await?;

    // The receiving side enforces its own transfer policy; the sender's may differ or be wrong.
    let dir_eval = evaluate_directional_transfer(
        state.markings(),
        &dir_policy,
        &effective_source_classification(
            &state,
            &source_classification,
            content_report.highest_detected_marking.as_deref(),
        ),
        &target_classification,
        is_cdr_clean_or_sanitized(&gk_eval) && decrypt_err.is_none(),
        is_dlp_blocked(&gk_eval),
    );
    let pass2_clean = gk_eval.decision.allowed
        && dir_eval.allowed
        && !dir_eval.requires_human_approval
        && decrypt_err.is_none()
        && content_report.hold_reasons.is_empty()
        && !content_report.block_recommended;

    let clean_sha = match gk_eval.output_bytes.as_deref() {
        Some(out) => Some(sha256_hex(out)),
        None if was_decrypted => Some(sha256_hex(&effective_bytes)),
        None => None,
    };
    if let Some(ref sha) = clean_sha {
        let out = gk_eval.output_bytes.as_deref().unwrap_or(&effective_bytes);
        state.filestore().put(sha, out).await?;
    }
    let stored_sha = clean_sha.clone().unwrap_or_else(|| received_sha.clone());

    // Every received bundle becomes a transfer record: accepted ones can be downloaded, held ones
    // reviewed.
    let (mut reasons, mut reason_details) = if pass2_clean {
        (Vec::new(), Vec::new())
    } else {
        collect_quarantine_reasons(&gk_eval, Some(&dir_eval), false, None)
    };
    if let Some(ref hold) = scan.hold_reason {
        push_unique_reason(&mut reasons, QuarantineReason::ManualHold);
        reason_details.push(hold.clone());
    }
    apply_content_reasons(
        &mut reasons,
        &mut reason_details,
        decrypt_err,
        &content_report,
    );
    let now = Utc::now();
    let item = TransferQuarantineItem {
        id: format!("tx-{}", &Uuid::new_v4().simple().to_string()[..16]),
        filename: verified.payload_filename.clone(),
        sha256: received_sha.clone(),
        clean_sha256: clean_sha.clone(),
        size: verified.payload_bytes.len() as u64,
        file_type: gk_eval.decision.true_type.detected_type.clone(),
        source_domain: verified.manifest.source_domain.clone(),
        target_domain: verified.manifest.target_domain.clone(),
        classification: source_classification.clone(),
        target_classification: target_classification.clone(),
        highest_detected_marking: content_report.highest_detected_marking.clone(),
        direction: TransferDirection::LowToHigh,
        policy_name: dir_policy.name.clone(),
        profile_name,
        submitter: format!("diode:{channel_id}"),
        sponsor: Some(admin.username.clone()),
        status: if content_report.block_recommended {
            QuarantineStatus::Rejected
        } else if pass2_clean {
            QuarantineStatus::ApprovedReleased
        } else {
            QuarantineStatus::PendingReview
        },
        reasons,
        reason_details,
        urgent: false,
        urgent_justification: None,
        callback_url: None,
        retention_purpose: None,
        expires_at: None,
        created_at: now,
        updated_at: now,
        required_approvals: dir_policy
            .required_approvals
            .clamp(1, gantry_models::MAX_REQUIRED_APPROVALS),
        approvals: Vec::new(),
        gatekeeper_summary: gatekeeper_summary_json(&gk_eval, &scan, was_decrypted),
        quarantine_file_rel: None,
    };

    // Track monotonic sequence (reject duplicate replays; flag gaps). This comes last, so that a
    // failure on the way leaves the bundle to be ingested again.
    let seq_check = state.db().record_diode_receive_sequence(
        &channel_id,
        verified.sequence_number,
        Some(&item),
    )?;
    if seq_check.duplicate {
        let _ = state.db().append_audit_log(
            &admin.username,
            "diode.ingest",
            &channel_id,
            "rejected_duplicate",
            json!({
                "sequence_number": verified.sequence_number,
                "transfer_id": verified.manifest.transfer_id,
            }),
        );
        return Err(ApiError::Conflict(format!(
            "Duplicate/replayed diode sequence number {} rejected on channel '{}'",
            verified.sequence_number, channel_id
        )));
    }

    let _ = state.db().append_audit_log(
        &admin.username,
        "diode.ingest",
        &channel_id,
        if pass2_clean {
            "accepted"
        } else {
            "held_pass2"
        },
        json!({
            "sequence_number": verified.sequence_number,
            "missing_sequences": seq_check.new_missing_sequences,
            "transfer_id": verified.manifest.transfer_id,
            "filename": verified.payload_filename,
            "payload_sha256": stored_sha,
            "clean_sha256": clean_sha,
            "pass2_clean": pass2_clean,
            "policy_reasons": dir_eval.reasons,
            "malware_scan": scan.audit_summary(),
        }),
    );

    ok(json!({
        "channel_id": channel_id,
        "accepted": pass2_clean,
        "sequence": seq_check,
        "manifest": verified.manifest,
        "filename": verified.payload_filename,
        "payload_sha256": stored_sha,
        "clean_sha256": clean_sha,
        "received_sha256": received_sha,
        "local_transfer_id": item.id,
        "pass2_clean": pass2_clean,
        "pass2_policy": dir_eval,
        "pass2_content_inspection": content_report,
        "pass2_gatekeeper": gk_eval.decision,
        "pass2_malware_scan": scan,
    }))
}

/// `GET /api/v4/diode/channels` — List diode channel monotonic sequence & gap telemetry (Admin only).
pub async fn list_diode_channels(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
) -> ApiResult<ApiJson<Value>> {
    let channels = state.db().list_diode_channels()?;
    ok(json!({
        "total": channels.len(),
        "items": channels,
    }))
}

// ============================================================================
// Priority 2 Item 12: Structured Data Guard (XML / JSON Schema / Fixed CSV)
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct StructuredValidateRequest {
    pub rule: gantry_core::StructuredSchemaRule,
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub content_base64: Option<String>,
    /// When true, canonically reconstructs valid XML/JSON/CSV to destroy covert channels.
    #[serde(default)]
    pub canonicalize: bool,
}

/// `POST /api/v4/gatekeeper/structured/validate` — Validate (and optionally canonically sanitize)
/// an XML, JSON, or fixed-layout CSV payload against a strict schema allow-list rule.
pub async fn validate_structured_payload(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Json(req): Json<StructuredValidateRequest>,
) -> ApiResult<ApiJson<Value>> {
    let bytes = decode_json_bytes(req.content, req.content_base64, "structured validation")?;
    ensure_payload_bounds(&state, &bytes, "Structured payload")?;
    let rule = req.rule;
    let canonicalize = req.canonicalize;
    if canonicalize {
        let san = tokio::task::spawn_blocking(move || {
            gantry_core::sanitize_structured_data(&bytes, &rule)
        })
        .await
        .map_err(|e| ApiError::Internal(format!("Structured sanitize worker failed: {e}")))?;
        let _ = state.db().append_audit_log(
            &user.username,
            "gatekeeper.structured.sanitize",
            &san.validation.schema_name,
            if san.validation.valid {
                "valid"
            } else {
                "invalid"
            },
            json!({
                "kind": san.validation.kind,
                "elements_checked": san.validation.elements_checked,
                "rows_checked": san.validation.rows_checked,
                "violation_count": san.validation.violations.len(),
                "modified": san.modified,
                "covert_channels_stripped": san.covert_channels_stripped,
            }),
        );
        let canonical_b64 = san.canonical_bytes.as_deref().map(|b| STANDARD.encode(b));
        return ok(json!({
            "valid": san.validation.valid,
            "schema_name": san.validation.schema_name,
            "kind": san.validation.kind,
            "elements_checked": san.validation.elements_checked,
            "rows_checked": san.validation.rows_checked,
            "violations": san.validation.violations,
            "modified": san.modified,
            "canonical_sha256": san.canonical_sha256,
            "canonical_output_base64": canonical_b64,
            "covert_channels_stripped": san.covert_channels_stripped,
        }));
    }

    let result =
        tokio::task::spawn_blocking(move || gantry_core::validate_structured_data(&bytes, &rule))
            .await
            .map_err(|e| ApiError::Internal(format!("Structured validation worker failed: {e}")))?;
    let _ = state.db().append_audit_log(
        &user.username,
        "gatekeeper.structured.validate",
        &result.schema_name,
        if result.valid { "valid" } else { "invalid" },
        json!({
            "kind": result.kind,
            "elements_checked": result.elements_checked,
            "rows_checked": result.rows_checked,
            "violation_count": result.violations.len(),
        }),
    );
    ok(serde_json::to_value(result).unwrap_or_else(|_| json!({})))
}

/// `POST /api/v4/gatekeeper/structured/sanitize` — Validate and canonically reconstruct an XML,
/// JSON, or fixed-layout CSV payload to eliminate covert channels (comments, CDATA, key/attribute
/// ordering, whitespace steganography). Fails closed if validation fails.
pub async fn sanitize_structured_payload(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Json(mut req): Json<StructuredValidateRequest>,
) -> ApiResult<ApiJson<Value>> {
    req.canonicalize = true;
    validate_structured_payload(State(state), AuthUser(user), Json(req)).await
}
