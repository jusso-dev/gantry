use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use axum::extract::{FromRequestParts, Path, Request, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use gantry_core::{
    CoreError, MdeIndicatorAction, SinkConfig, SinkKind, SinkStatus, SyslogProtocol,
};
use gantry_models::{ServiceStage, User, API_SERVER_VERSION};
use gantry_services::{check_mde_local_health, mde_cloud_status};
use gantry_store::BlobStore;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::{AdminUser, AuthUser, CallerAuth};
use crate::error::{ApiError, ApiResult};
use crate::icap::IcapStatus;
use crate::request::{Json, Query};
use crate::response::{ok, ApiJson};
use crate::routes::transfers::caller_can_audit;
use crate::smtp_gateway::SmtpGatewayStatus;
use crate::state::AppState;

const STORAGE_BYTES_CACHE_TTL: Duration = Duration::from_secs(30);

async fn cached_filestore_total_bytes(state: &AppState) -> u64 {
    static CACHE: OnceLock<tokio::sync::Mutex<HashMap<PathBuf, (u64, Instant)>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| tokio::sync::Mutex::new(HashMap::new()));
    let root = state.filestore().root().to_path_buf();
    let now = Instant::now();

    {
        let guard = cache.lock().await;
        if let Some(&(bytes, ts)) = guard.get(&root) {
            if now.duration_since(ts) < STORAGE_BYTES_CACHE_TTL {
                return bytes;
            }
        }
    }

    let bytes = state.filestore().total_bytes().await.unwrap_or(0);
    let mut guard = cache.lock().await;
    // Prune stale entries to keep the cache bounded.
    guard.retain(|_, (_, ts)| Instant::now().duration_since(*ts) < STORAGE_BYTES_CACHE_TTL * 4);
    guard.insert(root, (bytes, Instant::now()));
    bytes
}

fn validate_cef_syslog_host(host: &str, port: u16) -> ApiResult<()> {
    let trimmed = host.trim();
    if trimmed.is_empty() || port == 0 {
        return Err(ApiError::BadRequest(
            "cef_syslog sink requires non-empty host and port between 1 and 65535".to_string(),
        ));
    }
    if trimmed
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b.is_ascii_whitespace())
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('@')
        || trimmed.contains('?')
        || trimmed.contains('#')
    {
        return Err(ApiError::BadRequest(
            "cef_syslog host contains forbidden characters".to_string(),
        ));
    }
    let synthetic_url = if trimmed.contains(':') && !trimmed.starts_with('[') {
        format!("http://[{trimmed}]:{port}")
    } else {
        format!("http://{trimmed}:{port}")
    };
    gantry_core::validate_sink_url(&synthetic_url)?;
    Ok(())
}

fn validate_mde_client_secret_env(env_name: &str) -> ApiResult<()> {
    let trimmed = env_name.trim();
    if !trimmed.starts_with("GANTRY_MDE_")
        || trimmed.len() <= "GANTRY_MDE_".len()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(ApiError::BadRequest(
            "mde_indicators client_secret_env must be an allowlisted GANTRY_MDE_* variable name"
                .to_string(),
        ));
    }
    Ok(())
}

fn validate_mde_token_url_for_env_secret(token_url: &str) -> ApiResult<()> {
    let trimmed = token_url.trim();
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("HTTPS://"))
        .ok_or_else(|| {
            ApiError::BadRequest(
                "mde_indicators token_url must use https:// when reading secrets from the environment"
                    .to_string(),
            )
        })?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') || authority.contains('\\') {
        return Err(ApiError::BadRequest(
            "mde_indicators token_url authority must not contain userinfo or backslashes"
                .to_string(),
        ));
    }
    let host = authority
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let allowed = matches!(
        host.as_str(),
        "login.microsoftonline.com"
            | "login.microsoftonline.us"
            | "login.chinacloudapi.cn"
            | "login.microsoftonline.de"
    );
    if !allowed {
        return Err(ApiError::BadRequest(format!(
            "mde_indicators token_url host '{host}' is not an approved Microsoft Entra ID endpoint"
        )));
    }
    Ok(())
}

/// `GET /healthz` (unauthenticated liveness probe)
pub async fn healthz() -> axum::Json<Value> {
    axum::Json(json!({
        "status": "ok",
        "version": API_SERVER_VERSION,
    }))
}

/// `GET /readyz` (unauthenticated readiness probe verifying SQLite datastore & filestore health)
pub async fn readyz(State(state): State<AppState>) -> Response {
    let db = state.db().clone();
    let db_ok = tokio::task::spawn_blocking(move || db.ping().is_ok())
        .await
        .unwrap_or(false);
    let fs_ok = tokio::fs::try_exists(state.filestore().root())
        .await
        .unwrap_or(false);
    if db_ok && fs_ok {
        (
            StatusCode::OK,
            axum::Json(json!({
                "status": "ready",
                "version": API_SERVER_VERSION,
                "datastore": "ok",
                "filestore": "ok",
            })),
        )
            .into_response()
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(json!({
                "status": "not_ready",
                "version": API_SERVER_VERSION,
                "datastore": if db_ok { "ok" } else { "error" },
                "filestore": if fs_ok { "ok" } else { "error" },
            })),
        )
            .into_response()
    }
}

/// `GET /metrics` (Prometheus text exposition format; admin-only unless `GANTRY_METRICS_PUBLIC=true`)
pub async fn prometheus_metrics(
    State(state): State<AppState>,
    req: Request,
) -> ApiResult<Response> {
    if !state.metrics_public && !state.no_auth {
        let (mut parts, _body) = req.into_parts();
        let _ = AdminUser::from_request_parts(&mut parts, &state).await?;
    }

    let db = state.db().clone();
    let counts = tokio::task::spawn_blocking(move || db.system_counts())
        .await
        .map_err(|e| ApiError::Internal(format!("Metrics task panicked: {e}")))??;
    let storage_bytes = cached_filestore_total_bytes(&state).await;
    let uptime = state.engine.uptime_secs();
    let queue_depth = state.engine.queue_depth();
    let active_subs = state.engine.active_submissions();
    let ext_queue_depth = state.engine.external_queue().queue_depth();
    let live_subs = state.events().live_subscriber_count();
    let icap = state.icap_status();
    let sinks = state.engine.sinks().status();
    let mde_local = check_mde_local_health().await;
    let mde_cloud = mde_cloud_status();
    let mde_indicator_sinks = sinks
        .iter()
        .filter(|s| s.kind == "mde_indicators" && s.enabled)
        .count();

    let mut out = String::with_capacity(2048);
    out.push_str("# HELP gantry_uptime_seconds Gantry server uptime in seconds.\n");
    out.push_str("# TYPE gantry_uptime_seconds gauge\n");
    out.push_str(&format!("gantry_uptime_seconds {uptime}\n"));

    out.push_str(
        "# HELP gantry_storage_bytes Total bytes stored in content-addressed filestore.\n",
    );
    out.push_str("# TYPE gantry_storage_bytes gauge\n");
    out.push_str(&format!("gantry_storage_bytes {storage_bytes}\n"));

    out.push_str("# HELP gantry_queue_depth Current analysis pipeline queue depth.\n");
    out.push_str("# TYPE gantry_queue_depth gauge\n");
    out.push_str(&format!("gantry_queue_depth {queue_depth}\n"));

    out.push_str("# HELP gantry_active_submissions Currently executing submissions.\n");
    out.push_str("# TYPE gantry_active_submissions gauge\n");
    out.push_str(&format!("gantry_active_submissions {active_subs}\n"));

    out.push_str(
        "# HELP gantry_external_queue_depth Pending tasks for external service workers.\n",
    );
    out.push_str("# TYPE gantry_external_queue_depth gauge\n");
    out.push_str(&format!("gantry_external_queue_depth {ext_queue_depth}\n"));

    out.push_str("# HELP gantry_live_ws_subscribers Active live WebSocket event subscribers.\n");
    out.push_str("# TYPE gantry_live_ws_subscribers gauge\n");
    out.push_str(&format!("gantry_live_ws_subscribers {live_subs}\n"));

    out.push_str(
        "# HELP gantry_audit_write_failures_total Audit log entries that could not be written since start-up.\n",
    );
    out.push_str("# TYPE gantry_audit_write_failures_total counter\n");
    out.push_str(&format!(
        "gantry_audit_write_failures_total {}\n",
        state.db().audit_write_failures()
    ));

    out.push_str("# HELP gantry_records_total Total stored records per datastore collection.\n");
    out.push_str("# TYPE gantry_records_total gauge\n");
    for (collection, val) in [
        ("submissions", counts.submissions),
        ("files", counts.files),
        ("results", counts.results),
        ("errors", counts.errors),
        ("alerts", counts.alerts),
        ("workflows", counts.workflows),
        ("services", counts.services),
        ("heuristics", counts.heuristics),
        ("signatures", counts.signatures),
        ("badlist", counts.badlist),
        ("safelist", counts.safelist),
        ("users", counts.users),
        ("sessions", counts.sessions),
        ("ontologies", counts.ontologies),
    ] {
        out.push_str(&format!(
            "gantry_records_total{{collection=\"{collection}\"}} {val}\n"
        ));
    }

    out.push_str("# HELP gantry_icap_requests_total RFC 3507 ICAP requests handled.\n");
    out.push_str("# TYPE gantry_icap_requests_total counter\n");
    out.push_str(&format!(
        "gantry_icap_requests_total {}\n",
        icap.requests_total
    ));
    out.push_str("# HELP gantry_icap_outcomes_total RFC 3507 ICAP outcomes by disposition.\n");
    out.push_str("# TYPE gantry_icap_outcomes_total counter\n");
    out.push_str(&format!(
        "gantry_icap_outcomes_total{{outcome=\"clean\"}} {}\n",
        icap.clean_count
    ));
    out.push_str(&format!(
        "gantry_icap_outcomes_total{{outcome=\"sanitised\"}} {}\n",
        icap.sanitised_count
    ));
    out.push_str(&format!(
        "gantry_icap_outcomes_total{{outcome=\"disallowed\"}} {}\n",
        icap.disallowed_count
    ));
    out.push_str(&format!(
        "gantry_icap_outcomes_total{{outcome=\"error\"}} {}\n",
        icap.errors_count
    ));
    out.push_str("# HELP gantry_icap_scan_blocks_total Files ICAP blocked because of the malware scan, by cause. Also counted as disallowed.\n");
    out.push_str("# TYPE gantry_icap_scan_blocks_total counter\n");
    out.push_str(&format!(
        "gantry_icap_scan_blocks_total{{cause=\"malware\"}} {}\n",
        icap.malware_blocked_count
    ));
    out.push_str(&format!(
        "gantry_icap_scan_blocks_total{{cause=\"scan_incomplete\"}} {}\n",
        icap.scan_incomplete_count
    ));
    out.push_str("# HELP gantry_icap_upload_policy_blocks_total Outbound files ICAP refused under the upload policy. Also counted as disallowed.\n");
    out.push_str("# TYPE gantry_icap_upload_policy_blocks_total counter\n");
    out.push_str(&format!(
        "gantry_icap_upload_policy_blocks_total {}\n",
        icap.upload_blocked_count
    ));

    let smtp = state.smtp_status();
    if smtp.enabled {
        out.push_str("# HELP gantry_smtp_messages_total Messages that the mail gateway received, by what became of them.\n");
        out.push_str("# TYPE gantry_smtp_messages_total counter\n");
        for (result, count) in [
            (
                "unchanged",
                smtp.messages_forwarded
                    .saturating_sub(smtp.messages_sanitised),
            ),
            ("sanitised", smtp.messages_sanitised),
            ("quarantined", smtp.messages_quarantined),
            ("error", smtp.errors_total),
        ] {
            out.push_str(&format!(
                "gantry_smtp_messages_total{{result=\"{result}\"}} {count}\n"
            ));
        }
    }

    out.push_str("# HELP gantry_siem_sink_events_total SIEM sink delivery counters.\n");
    out.push_str("# TYPE gantry_siem_sink_events_total counter\n");
    for s in &sinks {
        let id_esc = s.id.replace('\\', "\\\\").replace('"', "\\\"");
        let kind_esc = s.kind.replace('\\', "\\\\").replace('"', "\\\"");
        out.push_str(&format!(
            "gantry_siem_sink_events_total{{sink_id=\"{id_esc}\",kind=\"{kind_esc}\",status=\"sent\"}} {}\n",
            s.sent_count
        ));
        out.push_str(&format!(
            "gantry_siem_sink_events_total{{sink_id=\"{id_esc}\",kind=\"{kind_esc}\",status=\"error\"}} {}\n",
            s.error_count
        ));
        out.push_str(&format!(
            "gantry_siem_sink_events_total{{sink_id=\"{id_esc}\",kind=\"{kind_esc}\",status=\"dropped\"}} {}\n",
            s.dropped_count
        ));
        out.push_str(&format!(
            "gantry_siem_sink_events_total{{sink_id=\"{id_esc}\",kind=\"{kind_esc}\",status=\"withheld\"}} {}\n",
            s.withheld_count
        ));
    }
    out.push_str(
        "# HELP gantry_siem_sink_events_waiting SIEM events that wait to be delivered again.\n",
    );
    out.push_str("# TYPE gantry_siem_sink_events_waiting gauge\n");
    for s in &sinks {
        let id_esc = s.id.replace('\\', "\\\\").replace('"', "\\\"");
        out.push_str(&format!(
            "gantry_siem_sink_events_waiting{{sink_id=\"{id_esc}\"}} {}\n",
            s.waiting_count
        ));
    }

    out.push_str(
        "# HELP gantry_mde_local_configured Whether local Microsoft Defender (mdatp/MpCmdRun) is configured.\n",
    );
    out.push_str("# TYPE gantry_mde_local_configured gauge\n");
    out.push_str(&format!(
        "gantry_mde_local_configured {}\n",
        if mde_local.configured { 1 } else { 0 }
    ));
    out.push_str(
        "# HELP gantry_mde_local_healthy Whether local Microsoft Defender health probe passed.\n",
    );
    out.push_str("# TYPE gantry_mde_local_healthy gauge\n");
    out.push_str(&format!(
        "gantry_mde_local_healthy {}\n",
        if mde_local.healthy { 1 } else { 0 }
    ));
    out.push_str(
        "# HELP gantry_mde_cloud_configured Whether MDE Cloud reputation API credentials are configured.\n",
    );
    out.push_str("# TYPE gantry_mde_cloud_configured gauge\n");
    out.push_str(&format!(
        "gantry_mde_cloud_configured {}\n",
        if mde_cloud.configured { 1 } else { 0 }
    ));
    out.push_str(
        "# HELP gantry_mde_indicator_sinks_total Enabled MDE Threat Indicator push sinks.\n",
    );
    out.push_str("# TYPE gantry_mde_indicator_sinks_total gauge\n");
    out.push_str(&format!(
        "gantry_mde_indicator_sinks_total {mde_indicator_sinks}\n"
    ));

    let mut resp = Response::new(axum::body::Body::from(out));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    Ok(resp)
}

#[derive(Debug, Deserialize, Default)]
pub struct AuditLogQuery {
    #[serde(default)]
    pub limit: Option<u64>,
    #[serde(default)]
    pub offset: Option<u64>,
    #[serde(default)]
    pub action: Option<String>,
}

/// Somebody who may read the audit log: an administrator, or an auditor with the highest clearance.
/// The log can name files of any classification, and what an auditor sees is not filtered.
pub struct AuditReader(pub User);

impl FromRequestParts<AppState> for AuditReader {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let caller = CallerAuth::from_request_parts(parts, state).await?;
        if !caller.is_effective_admin() {
            if !caller_can_audit(&caller) {
                return Err(ApiError::Forbidden(
                    "Administrator or auditor role required".to_string(),
                ));
            }
            let highest = state.markings().restricted();
            if state.ensure_accessible(&caller.user, highest).is_err() {
                return Err(ApiError::Forbidden(format!(
                    "The audit log can name files of any classification, so reading it needs {highest} clearance"
                )));
            }
        }
        Ok(Self(caller.user))
    }
}

/// `GET /api/v4/system/audit` (administrators and auditors — immutable security audit log)
pub async fn list_audit_logs(
    State(state): State<AppState>,
    AuditReader(_reader): AuditReader,
    Query(query): Query<AuditLogQuery>,
) -> ApiResult<ApiJson<Value>> {
    let limit = query.limit.unwrap_or(100).clamp(1, 500);
    let offset = query.offset.unwrap_or(0);
    let (items, total) = state
        .db()
        .list_audit_logs(limit, offset, query.action.as_deref())?;
    ok(json!({
        "items": items,
        "total": total,
        "limit": limit,
        "offset": offset,
    }))
}

/// `GET /api/v4/system/audit/verify` — Walk the entire SHA-256 `audit_log` hash chain and report
/// integrity status and the first broken entry (if any) (administrators and auditors).
pub async fn verify_audit_logs(
    State(state): State<AppState>,
    AuditReader(_reader): AuditReader,
) -> ApiResult<ApiJson<Value>> {
    let db = state.db().clone();
    let report = tokio::task::spawn_blocking(move || db.verify_audit_chain())
        .await
        .map_err(|e| ApiError::Internal(format!("Audit verification task failed: {e}")))??;
    ok(json!({
        "valid": report.valid,
        "total_entries": report.total_entries,
        "verified_entries": report.verified_entries,
        "head_hash": report.head_hash,
        "first_broken_id": report.first_broken_id,
        "error": report.error,
        "public_key_pem": state.signing_key.public_key_pem(),
        "key_id": state.signing_key.key_id(),
    }))
}

#[derive(Debug, Default, Deserialize)]
pub struct AuditExportQuery {
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub sign: Option<bool>,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub to: Option<String>,
    #[serde(default)]
    pub limit: Option<u64>,
    /// Continue after this entry, from `next_after_id` of an export that was cut short.
    #[serde(default)]
    pub after_id: Option<i64>,
}

/// Neutralise spreadsheet formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`) and quote CSV fields.
pub(crate) fn csv_escape_field(s: &str) -> String {
    let safe: std::borrow::Cow<'_, str> = match s.chars().next() {
        Some('=' | '+' | '-' | '@' | '\t' | '\r') => std::borrow::Cow::Owned(format!("'{s}")),
        _ => std::borrow::Cow::Borrowed(s),
    };
    if safe.contains([',', '"', '\n', '\r']) || safe.starts_with('\'') {
        format!("\"{}\"", safe.replace('"', "\"\""))
    } else {
        safe.into_owned()
    }
}

/// `GET /api/v4/system/audit/export` — Export ordered tamper-evident audit log records (`json` or `csv`)
/// with chain verification status and optional Ed25519 digital signature (`sign=true`) (administrators and auditors).
pub async fn export_audit_logs(
    State(state): State<AppState>,
    AuditReader(reader): AuditReader,
    Query(query): Query<AuditExportQuery>,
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
    if let Some(ref f) = query.from {
        if !f.trim().is_empty() && chrono::DateTime::parse_from_rfc3339(f.trim()).is_err() {
            return Err(ApiError::BadRequest(
                "Invalid 'from' timestamp; expected RFC 3339 format".to_string(),
            ));
        }
    }
    if let Some(ref t) = query.to {
        if !t.trim().is_empty() && chrono::DateTime::parse_from_rfc3339(t.trim()).is_err() {
            return Err(ApiError::BadRequest(
                "Invalid 'to' timestamp; expected RFC 3339 format".to_string(),
            ));
        }
    }
    let sign = query.sign.unwrap_or(false);
    let limit = query.limit.unwrap_or(10_000).clamp(1, 50_000);
    let from_opt = query.from.clone();
    let to_opt = query.to.clone();
    let action_opt = query.action.clone();
    let db = state.db().clone();

    let after_id = query.after_id.unwrap_or(0);
    let (verification, (entries, truncated)) = tokio::task::spawn_blocking(move || {
        let verification = db.verify_audit_chain()?;
        let exported = db.export_audit_logs_ordered(
            after_id,
            from_opt.as_deref(),
            to_opt.as_deref(),
            action_opt.as_deref(),
            limit,
        )?;
        Ok::<_, gantry_store::StoreError>((verification, exported))
    })
    .await
    .map_err(|e| ApiError::Internal(format!("Audit export task failed: {e}")))??;

    let next_after_id = entries.last().filter(|_| truncated).map(|e| e.id);

    let (content_type, payload_text) = if format == "csv" {
        let mut csv =
            String::from("id,ts,actor,action,target,outcome,prev_hash,entry_hash,detail_json\n");
        for e in &entries {
            let ts_str = if e.ts_raw.is_empty() {
                e.ts.to_rfc3339()
            } else {
                e.ts_raw.clone()
            };
            let detail_s = if e.detail_json_raw.is_empty() {
                serde_json::to_string(&e.detail).unwrap_or_default()
            } else {
                e.detail_json_raw.clone()
            };
            csv.push_str(&format!(
                "{},{},{},{},{},{},{},{},{}\n",
                e.id,
                csv_escape_field(&ts_str),
                csv_escape_field(&e.actor),
                csv_escape_field(&e.action),
                csv_escape_field(&e.target),
                csv_escape_field(&e.outcome),
                csv_escape_field(&e.prev_hash),
                csv_escape_field(&e.entry_hash),
                csv_escape_field(&detail_s),
            ));
        }
        ("text/csv", csv)
    } else {
        let body = json!({
            "exported_at": chrono::Utc::now().to_rfc3339(),
            "chain_valid": verification.valid,
            "head_hash": verification.head_hash,
            "total_exported": entries.len(),
            "truncated": truncated,
            "next_after_id": next_after_id,
            "entries": entries,
        });
        (
            "application/json",
            serde_json::to_string(&body)
                .map_err(|e| ApiError::Internal(format!("Audit export JSON error: {e}")))?,
        )
    };

    let signature_obj = if sign {
        let sig_b64 = state.signing_key.sign_bytes(payload_text.as_bytes());
        json!({
            "algorithm": "Ed25519",
            "key_id": state.signing_key.key_id(),
            "public_key_pem": state.signing_key.public_key_pem(),
            "signature_b64": sig_b64,
        })
    } else {
        Value::Null
    };

    let _ = state.db().append_audit_log(
        &reader.username,
        "system.audit.export",
        &format,
        "success",
        json!({
            "count": entries.len(),
            "truncated": truncated,
            "signed": sign,
            "chain_valid": verification.valid,
        }),
    );

    ok(json!({
        "format": format,
        "content_type": content_type,
        "chain_verification": verification,
        "count": entries.len(),
        "truncated": truncated,
        "next_after_id": next_after_id,
        "payload": payload_text,
        "signature": signature_obj,
    }))
}

/// Build the classification definition JSON enriched with `levels_map` for the React console.
pub fn build_classification_payload(state: &AppState) -> Value {
    let def = state.markings().definition();
    let mut levels_map: BTreeMap<String, i32> = BTreeMap::new();
    let levels: Vec<Value> = def
        .levels
        .iter()
        .map(|lvl| {
            levels_map.insert(lvl.name.clone(), lvl.lvl);
            levels_map.insert(lvl.short_name.clone(), lvl.lvl);
            for alias in &lvl.aliases {
                levels_map.insert(alias.clone(), lvl.lvl);
            }
            json!({
                "lvl": lvl.lvl,
                "name": lvl.name,
                "short_name": lvl.short_name,
                "aliases": lvl.aliases,
                "description": lvl.description,
                "is_hidden": lvl.is_hidden,
                "outbound_blocked": state.is_restricted_classification(&lvl.name),
                "css": lvl.css,
                "styles": {
                    "color": lvl.css.color.hex_color(),
                    "banner": lvl.css.banner,
                    "text": lvl.css.text,
                },
            })
        })
        .collect();

    json!({
        "enforce": def.enforce,
        "unrestricted": def.unrestricted,
        "restricted": def.restricted,
        "dynamic_groups": def.dynamic_groups,
        "levels": levels,
        "levels_map": levels_map,
        "required": def.required,
        "groups": def.groups,
        "subgroups": def.subgroups,
    })
}

/// Build system configuration & UI constants shared by `/api/v4/help/configuration` and `whoami`.
pub fn build_system_config(state: &AppState) -> Value {
    let cfg = state.engine.config();
    let stages: Vec<&str> = ServiceStage::ALL.iter().map(ServiceStage::as_str).collect();
    json!({
        "version": API_SERVER_VERSION,
        "no_auth": state.no_auth,
        "alert_threshold": state.alert_threshold,
        "max_file_size": cfg.max_file_size,
        "default_ttl": cfg.default_submission_ttl_days,
        "default_max_depth": cfg.default_max_extraction_depth,
        "default_max_extracted": cfg.default_max_extracted,
        "stages": stages,
        "verdict_thresholds": {
            "safe": -1,
            "info": 0,
            "suspicious": 100,
            "malicious": 500,
            "highly_malicious": 1000,
        },
    })
}

/// `GET /api/v4/system/status`
pub async fn system_status(
    State(state): State<AppState>,
    caller: CallerAuth,
) -> ApiResult<ApiJson<Value>> {
    let is_admin = caller.is_effective_admin();
    let services = state.engine.registry().list_specs()?;
    let services_summary: Vec<Value> = services
        .iter()
        .map(|s| {
            if is_admin {
                json!({
                    "name": s.name,
                    "stage": s.stage.as_str(),
                    "category": s.category,
                    "enabled": s.enabled,
                    "version": s.version,
                    "is_external": s.is_external,
                    "runs": s.stats.runs,
                    "errors": s.stats.errors,
                    "avg_ms": s.stats.avg_ms,
                })
            } else {
                json!({
                    "name": s.name,
                    "stage": s.stage.as_str(),
                    "category": s.category,
                    "enabled": s.enabled,
                    "version": s.version,
                    "is_external": s.is_external,
                })
            }
        })
        .collect();

    if is_admin {
        let db = state.db().clone();
        let counts = tokio::task::spawn_blocking(move || db.system_counts())
            .await
            .map_err(|e| ApiError::Internal(format!("Status task panicked: {e}")))??;
        let storage_bytes = cached_filestore_total_bytes(&state).await;
        let queue_depth = state.engine.queue_depth();
        let active_submissions = state.engine.active_submissions();
        let external_queue_depth = state.engine.external_queue().queue_depth();
        let live_subscribers = state.events().live_subscriber_count();

        ok(json!({
            "status": "online",
            "version": API_SERVER_VERSION,
            "uptime_secs": state.engine.uptime_secs(),
            "sandbox_mode": crate::seccomp::seccomp_mode_label(state.cdr_sandbox),
            "seccomp_supported": crate::seccomp::is_seccomp_supported(),
            "fips_mode": gantry_store::is_fips_mode(),
            "master_key_custody": gantry_store::master_key_custody_source(),
            "audit_write_failures": state.db().audit_write_failures(),
            "audit_log_works": state.db().audit_log_works(),
            "metrics": {
                "active_submissions": active_submissions,
                "external_queue_depth": external_queue_depth,
                "live_subscribers": live_subscribers,
                "active_submission_channels": state.events().active_submission_channels(),
            },
            "services_summary": services_summary,
            "queue_depth": queue_depth,
            "storage_bytes": storage_bytes,
            "counts": counts,
        }))
    } else {
        let db = state.db().clone();
        let markings = state.markings().clone();
        let user_c12n = caller.user.classification.clone();
        let mut counts = tokio::task::spawn_blocking(move || {
            db.system_counts_for_clearance(&user_c12n, &markings)
        })
        .await
        .map_err(|e| ApiError::Internal(format!("Status task panicked: {e}")))??;
        counts.users = 0;
        counts.sessions = 0;

        ok(json!({
            "status": "online",
            "version": API_SERVER_VERSION,
            "uptime_secs": state.engine.uptime_secs(),
            "services_summary": services_summary,
            "counts": counts,
        }))
    }
}

/// `GET /api/v4/system/icap`
pub async fn system_icap(
    State(state): State<AppState>,
    AuthUser(_user): AuthUser,
) -> ApiResult<ApiJson<IcapStatus>> {
    ok(state.icap_status())
}

/// `GET /api/v4/system/smtp`
pub async fn system_smtp(
    State(state): State<AppState>,
    AuthUser(_user): AuthUser,
) -> ApiResult<ApiJson<SmtpGatewayStatus>> {
    ok(state.smtp_status())
}

/// `GET /api/v4/system/classification`
pub async fn system_classification(
    State(state): State<AppState>,
    AuthUser(_user): AuthUser,
) -> ApiResult<ApiJson<Value>> {
    ok(build_classification_payload(&state))
}

/// `GET /api/v4/help/configuration`
pub async fn help_configuration(
    State(state): State<AppState>,
    AuthUser(_user): AuthUser,
) -> ApiResult<ApiJson<Value>> {
    let mut cfg = build_system_config(&state);
    if let Value::Object(ref mut map) = cfg {
        map.insert(
            "classification".to_string(),
            build_classification_payload(&state),
        );
    }
    ok(cfg)
}

// =============================================================================
// SIEM / Telemetry Output Sinks Management (`/api/v4/system/sinks`)
// =============================================================================

fn default_true() -> bool {
    true
}

fn non_empty_trimmed(opt: Option<String>) -> Option<String> {
    opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn parse_syslog_target(raw: &str) -> Option<(SyslogProtocol, String, u16)> {
    let trimmed = raw.trim();
    let (proto, rest) = if let Some(r) = trimmed.strip_prefix("udp://") {
        (SyslogProtocol::Udp, r)
    } else if let Some(r) = trimmed.strip_prefix("tcp://") {
        (SyslogProtocol::Tcp, r)
    } else if let Some(r) = trimmed.strip_prefix("tls://") {
        (SyslogProtocol::Tls, r)
    } else if trimmed.contains("://") {
        return None;
    } else {
        (SyslogProtocol::Udp, trimmed)
    };

    let (host, port) = if let Some((h, p)) = rest.rsplit_once(':') {
        let port: u16 = p.trim().parse().ok()?;
        (h.trim().trim_matches(|c| c == '[' || c == ']'), port)
    } else {
        (rest.trim().trim_matches(|c| c == '[' || c == ']'), 514)
    };

    if host.is_empty() || port == 0 {
        return None;
    }
    Some((proto, host.to_string(), port))
}

/// Request body matching the React UI's `AddSinkPayload` interface.
#[derive(Debug, Deserialize)]
pub struct AddSinkRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub name: String,
    pub kind: String,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub min_score: Option<i32>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Also send audit log entries, whatever `min_score` is.
    #[serde(default)]
    pub audit_events: bool,
    // CEF Syslog fields
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub protocol: Option<SyslogProtocol>,
    #[serde(default)]
    pub ca_cert_pem: Option<String>,
    #[serde(default)]
    pub tls_server_name: Option<String>,
    // Splunk HEC fields
    #[serde(default)]
    pub hec_token: Option<String>,
    #[serde(default)]
    pub sourcetype: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    // Webhook / Elastic fields
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub bearer_token: Option<String>,
    #[serde(default)]
    pub secret_header: Option<String>,
    #[serde(default)]
    pub index: Option<String>,
    #[serde(default)]
    pub ndjson_path: Option<String>,
    #[serde(default)]
    pub api_key: Option<String>,
    // Microsoft Defender for Endpoint (MDE) Indicators fields
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub client_secret_env: Option<String>,
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub api_url: Option<String>,
    #[serde(default)]
    pub token_url: Option<String>,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub expiration_days: Option<u32>,
}

/// `GET /api/v4/system/mde` — Live status of all 3 Microsoft Defender for Endpoint layers
/// (local `mdatp`/`MpCmdRun` engine health, cloud reputation config, and indicator push sinks).
/// Admin-only (`X-237f907a80`).
pub async fn system_mde(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
) -> ApiResult<ApiJson<Value>> {
    let local = check_mde_local_health().await;
    let cloud = mde_cloud_status();
    let indicator_sinks: Vec<SinkStatus> = state
        .engine
        .sinks()
        .status()
        .into_iter()
        .filter(|s| s.kind == "mde_indicators")
        .collect();

    ok(json!({
        "local": local,
        "cloud": cloud,
        "indicator_sinks_count": indicator_sinks.len(),
        "indicator_sinks_enabled": indicator_sinks.iter().filter(|s| s.enabled).count(),
    }))
}

/// Validate and confine an API-supplied `ndjson_path` strictly inside Gantry's `data_dir`
/// to prevent arbitrary file writes, symlink escapes, or corruption of `gantry.db`.
fn validate_and_confine_ndjson_path(state: &AppState, raw: &str) -> ApiResult<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(ApiError::BadRequest(
            "elastic_ecs ndjson_path cannot be empty or contain NUL bytes".to_string(),
        ));
    }
    let data_dir =
        state.filestore().root().parent().ok_or_else(|| {
            ApiError::Internal("Unable to resolve Gantry data directory".to_string())
        })?;
    let canon_data_dir = std::fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());

    let candidate_raw = PathBuf::from(trimmed);
    // Reject any `..` traversal components outright.
    if candidate_raw
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(ApiError::BadRequest(
            "elastic_ecs ndjson_path must not contain '..' path traversal components".to_string(),
        ));
    }

    // Bare filenames resolve inside `{data_dir}/sinks/{name}`; relative/absolute paths must
    // stay strictly inside `data_dir`.
    let resolved = if candidate_raw.is_absolute() {
        candidate_raw
    } else if candidate_raw.components().count() == 1 {
        canon_data_dir.join("sinks").join(&candidate_raw)
    } else {
        canon_data_dir.join(&candidate_raw)
    };

    let file_name = resolved
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| ApiError::BadRequest("Invalid ndjson_path filename".to_string()))?;
    let lower_name = file_name.to_ascii_lowercase();
    if !(lower_name.ends_with(".ndjson")
        || lower_name.ends_with(".jsonl")
        || lower_name.ends_with(".log"))
    {
        return Err(ApiError::BadRequest(
            "elastic_ecs ndjson_path must end with '.ndjson', '.jsonl', or '.log'".to_string(),
        ));
    }
    if lower_name.starts_with("gantry.db") {
        return Err(ApiError::BadRequest(
            "elastic_ecs ndjson_path cannot target the SQLite database".to_string(),
        ));
    }

    // Verify canonicalized nearest existing ancestor stays within `canon_data_dir`.
    let parent = resolved
        .parent()
        .ok_or_else(|| ApiError::BadRequest("Invalid ndjson_path parent directory".to_string()))?;
    let mut probe = parent.to_path_buf();
    while !probe.exists() {
        if !probe.pop() {
            break;
        }
    }
    let canon_probe = std::fs::canonicalize(&probe)
        .map_err(|_| ApiError::BadRequest("Invalid ndjson_path directory".to_string()))?;
    if !canon_probe.starts_with(&canon_data_dir) {
        return Err(ApiError::BadRequest(format!(
            "elastic_ecs ndjson_path must reside inside Gantry's data directory ({})",
            canon_data_dir.display()
        )));
    }
    // Reject if the target path itself already exists as a symlink.
    if let Ok(meta) = std::fs::symlink_metadata(&resolved) {
        if meta.file_type().is_symlink() {
            return Err(ApiError::BadRequest(
                "elastic_ecs ndjson_path must not target a symlink".to_string(),
            ));
        }
    }
    Ok(resolved)
}

/// `GET /api/v4/system/sinks` (Admin only — avoids leaking internal webhook targets/paths)
pub async fn list_sinks(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
) -> ApiResult<ApiJson<Vec<SinkStatus>>> {
    ok(state.engine.sinks().status())
}

/// `POST /api/v4/system/sinks` (Admin only)
pub async fn add_sink(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Json(req): Json<AddSinkRequest>,
) -> ApiResult<ApiJson<SinkStatus>> {
    let name = req.name.trim().to_string();
    if name.is_empty() {
        return Err(ApiError::BadRequest("Sink 'name' is required".to_string()));
    }

    let target = non_empty_trimmed(req.target);
    let kind_str = req.kind.trim().to_ascii_lowercase();

    let kind = match kind_str.as_str() {
        "cef_syslog" => {
            let (protocol, host, port) = if let Some(host) = non_empty_trimmed(req.host) {
                let port = req.port.unwrap_or(514);
                let proto = req.protocol.unwrap_or(SyslogProtocol::Udp);
                (proto, host, port)
            } else if let Some(ref t) = target {
                let (parsed_proto, parsed_host, parsed_port) =
                    parse_syslog_target(t).ok_or_else(|| {
                        ApiError::BadRequest(format!(
                            "Invalid cef_syslog target '{t}'; expected [udp|tcp|tls]://host:port"
                        ))
                    })?;
                (
                    req.protocol.unwrap_or(parsed_proto),
                    parsed_host,
                    req.port.unwrap_or(parsed_port),
                )
            } else {
                return Err(ApiError::BadRequest(
                    "cef_syslog sink requires 'host' (or 'target')".to_string(),
                ));
            };
            validate_cef_syslog_host(&host, port)?;
            let ca_cert_pem = non_empty_trimmed(req.ca_cert_pem);
            if protocol == SyslogProtocol::Tls && ca_cert_pem.is_none() {
                return Err(ApiError::BadRequest(
                    "cef_syslog with protocol 'tls' requires 'ca_cert_pem'".to_string(),
                ));
            }
            SinkKind::CefSyslog {
                host,
                port,
                protocol,
                min_score: req.min_score.unwrap_or(0),
                ca_cert_pem,
                tls_server_name: non_empty_trimmed(req.tls_server_name),
            }
        }
        "splunk_hec" => {
            let url = non_empty_trimmed(req.url).or(target).ok_or_else(|| {
                ApiError::BadRequest("splunk_hec sink requires 'url' or 'target'".to_string())
            })?;
            gantry_core::validate_sink_url(&url)?;
            SinkKind::SplunkHec {
                url,
                hec_token: non_empty_trimmed(req.hec_token)
                    .or_else(|| non_empty_trimmed(req.bearer_token)),
                index: non_empty_trimmed(req.index),
                sourcetype: non_empty_trimmed(req.sourcetype),
                source: non_empty_trimmed(req.source),
                min_score: req.min_score.unwrap_or(0),
            }
        }
        "sentinel_webhook" => {
            let url = non_empty_trimmed(req.url).or(target).ok_or_else(|| {
                ApiError::BadRequest("sentinel_webhook sink requires 'url' or 'target'".to_string())
            })?;
            gantry_core::validate_sink_url(&url)?;
            SinkKind::SentinelWebhook {
                url,
                bearer_token: non_empty_trimmed(req.bearer_token),
                min_score: req.min_score.unwrap_or(0),
            }
        }
        "elastic_ecs" => {
            let mut url = non_empty_trimmed(req.url);
            let mut raw_ndjson = non_empty_trimmed(req.ndjson_path);
            if url.is_none() && raw_ndjson.is_none() {
                if let Some(t) = target {
                    let lower = t.to_ascii_lowercase();
                    if lower.starts_with("http://") || lower.starts_with("https://") {
                        url = Some(t);
                    } else {
                        raw_ndjson = Some(t);
                    }
                }
            }
            if url.is_none() && raw_ndjson.is_none() {
                return Err(ApiError::BadRequest(
                    "elastic_ecs sink requires 'url', 'ndjson_path', or 'target'".to_string(),
                ));
            }
            if let Some(ref u) = url {
                gantry_core::validate_sink_url(u)?;
            }
            let ndjson_path = match raw_ndjson {
                Some(p) => Some(validate_and_confine_ndjson_path(&state, &p)?),
                None => None,
            };
            let index = non_empty_trimmed(req.index)
                .unwrap_or_else(|| "logs-gantry.triage-default".to_string());
            SinkKind::ElasticEcs {
                url,
                index,
                ndjson_path,
                api_key: non_empty_trimmed(req.api_key),
                min_score: req.min_score.unwrap_or(0),
            }
        }
        "generic_webhook" => {
            let url = non_empty_trimmed(req.url).or(target).ok_or_else(|| {
                ApiError::BadRequest("generic_webhook sink requires 'url' or 'target'".to_string())
            })?;
            gantry_core::validate_sink_url(&url)?;
            SinkKind::GenericWebhook {
                url,
                secret_header: non_empty_trimmed(req.secret_header),
                min_score: req.min_score.unwrap_or(0),
            }
        }
        "mde_indicators" => {
            let tenant_id = non_empty_trimmed(req.tenant_id).ok_or_else(|| {
                ApiError::BadRequest("mde_indicators sink requires 'tenant_id'".to_string())
            })?;
            let client_id = non_empty_trimmed(req.client_id).ok_or_else(|| {
                ApiError::BadRequest("mde_indicators sink requires 'client_id'".to_string())
            })?;
            let api_url = non_empty_trimmed(req.api_url)
                .or(non_empty_trimmed(req.url))
                .or(target)
                .unwrap_or_else(|| "https://au.api.security.microsoft.com".to_string());
            gantry_core::validate_sink_url(&api_url)?;
            let token_url = non_empty_trimmed(req.token_url);
            if let Some(ref tu) = token_url {
                gantry_core::validate_sink_url(tu)?;
            }
            let action = match non_empty_trimmed(req.action) {
                Some(raw) => raw.parse::<MdeIndicatorAction>().map_err(|_| {
                    ApiError::BadRequest(format!(
                        "Invalid MDE indicator action '{raw}'; expected Audit, Warn, Block, or BlockAndRemediate"
                    ))
                })?,
                None => MdeIndicatorAction::Block,
            };
            let expiration_days = req.expiration_days.unwrap_or(90).clamp(1, 3650);
            let client_secret = non_empty_trimmed(req.client_secret);
            let client_secret_env = non_empty_trimmed(req.client_secret_env)
                .or_else(|| Some("GANTRY_MDE_CLIENT_SECRET".to_string()));
            if let Some(ref env_name) = client_secret_env {
                validate_mde_client_secret_env(env_name)?;
            }
            if client_secret.is_none() {
                if let Some(ref tu) = token_url {
                    validate_mde_token_url_for_env_secret(tu)?;
                }
            }
            SinkKind::MdeIndicators {
                tenant_id,
                client_id,
                client_secret_env,
                client_secret,
                api_url,
                token_url,
                action,
                expiration_days,
                min_score: req.min_score.unwrap_or(gantry_core::DEFAULT_MDE_MIN_SCORE),
            }
        }
        other => {
            return Err(ApiError::BadRequest(format!(
                "Unsupported sink kind '{other}'; expected cef_syslog, splunk_hec, sentinel_webhook, elastic_ecs, generic_webhook, or mde_indicators"
            )));
        }
    };

    if req.audit_events && matches!(kind, SinkKind::MdeIndicators { .. }) {
        return Err(ApiError::BadRequest(
            "An mde_indicators sink takes file hashes only, not audit_events".to_string(),
        ));
    }

    let cfg = SinkConfig {
        id: non_empty_trimmed(req.id).unwrap_or_default(),
        name,
        enabled: req.enabled,
        audit_events: req.audit_events,
        kind,
    };

    let status = state.engine.sinks().add_sink(cfg);
    let _ = state.db().append_audit_log(
        &admin.username,
        "siem.sink.add",
        &status.id,
        "success",
        json!({
            "name": status.name,
            "kind": status.kind,
            "target": status.target,
            "audit_events": status.audit_events,
        }),
    );
    ok(status)
}

/// `DELETE /api/v4/system/sinks/{id}` (Admin only)
pub async fn delete_sink(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    if state.engine.sinks().remove_sink(&id) {
        let _ = state.db().append_audit_log(
            &admin.username,
            "siem.sink.delete",
            &id,
            "success",
            json!({}),
        );
        ok(json!({ "success": true }))
    } else {
        Err(ApiError::NotFound(format!("Sink '{id}' not found")))
    }
}

/// `POST /api/v4/system/sinks/{id}/test` (Admin only)
pub async fn test_sink(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    match state.engine.sinks().test_sink_by_id(&id).await {
        Ok(msg) => ok(json!({
            "success": true,
            "message": msg,
        })),
        Err(CoreError::NotFound(msg)) => Err(ApiError::NotFound(msg)),
        Err(err) => ok(json!({
            "success": false,
            "message": err.to_string(),
        })),
    }
}

/// `GET /api/v4/system/sinks/{id}/dlq` — Inspect dead-lettered SIEM events persisted in SQLite
/// for `id` (Admin only).
pub async fn list_sink_dlq(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    if state.engine.sinks().get_status(&id).is_none() {
        return Err(ApiError::NotFound(format!("Sink '{id}' not found")));
    }
    let entries = state.db().list_siem_dlq(&id, 200)?;
    let total = state.db().count_siem_dlq(&id)?;
    ok(json!({
        "sink_id": id,
        "total": total,
        "entries": entries,
    }))
}

/// `POST /api/v4/system/sinks/{id}/dlq/replay` — Replay dead-lettered SIEM events persisted in
/// SQLite for `id` once the collector has recovered (Admin only).
pub async fn replay_sink_dlq(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<gantry_core::SiemDlqReplaySummary>> {
    let summary = state
        .engine
        .sinks()
        .replay_dlq(&id, 200)
        .await
        .map_err(|e| match e {
            gantry_core::CoreError::NotFound(msg) => ApiError::NotFound(msg),
            other => ApiError::BadRequest(format!("DLQ replay failed: {other}")),
        })?;
    let _ = state.db().append_audit_log(
        &admin.username,
        "siem.dlq.replay",
        &id,
        match (summary.succeeded, summary.failed) {
            (_, 0) => "success",
            (0, _) => "failure",
            _ => "partial",
        },
        json!({
            "attempted": summary.attempted,
            "succeeded": summary.succeeded,
            "failed": summary.failed,
            "remaining": summary.remaining,
        }),
    );
    ok(summary)
}
