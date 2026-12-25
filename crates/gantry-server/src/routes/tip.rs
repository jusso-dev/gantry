//! REST API routes for bi-directional Threat Intelligence Platform (TIP) integrations:
//! - `GET    /api/v4/intel/tip`                  — list TIP connectors (secrets redacted)
//! - `POST   /api/v4/intel/tip`                  — create/update TIP connector (Admin, AES-256-GCM at rest)
//! - `DELETE /api/v4/intel/tip/{id}`             — remove TIP connector (Admin)
//! - `POST   /api/v4/intel/tip/{id}/test`        — test connectivity (OpenCTI / MISP / TAXII 2.1)
//! - `POST   /api/v4/intel/tip/{id}/sync`        — pull IOCs into local Gantry badlist (Admin)
//! - `POST   /api/v4/intel/tip/{id}/push/{sid}`  — push submission STIX 2.1 / MISP intel outbound (Admin, TLP:RED fail-closed)
//! - `GET    /api/v4/intel/stix/submission/{sid}`— export submission as STIX 2.1 Bundle JSON
//! - `GET    /api/v4/intel/stix/alert/{id}`      — export alert as STIX 2.1 Bundle JSON

use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use gantry_core::SinkEvent;
use gantry_services::{
    build_stix_bundle_for_alert, build_stix_bundle_for_submission, push_submission_to_tip,
    test_tip_connector, TipConnectorConfig, TipConnectorPublic, TipKind, TipPushResult,
    TipSyncSummary, TipTestResult,
};
use gantry_store::TipConnectorRow;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::{AdminUser, AuthUser, CallerAuth};
use crate::error::{ApiError, ApiResult};
use crate::request::{Json, Query};
use crate::response::{ok, ApiJson};
use crate::state::AppState;
use crate::tip_sync;

const DEFAULT_TIP_SYNC_MAX: usize = 10_000;
const HARD_TIP_SYNC_MAX: usize = 50_000;
/// A request ends after two minutes. What is left is fetched by the next sync.
const SYNC_TIME: Duration = Duration::from_secs(60);
const MAX_SYNC_INTERVAL_MINUTES: u32 = 7 * 24 * 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignIn {
    Token,
    Password,
    None,
}

#[derive(Debug, Deserialize)]
pub struct UpsertTipConnectorRequest {
    pub id: String,
    pub name: String,
    pub kind: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub url: String,
    #[serde(default)]
    pub api_token: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub collection_id: Option<String>,
    #[serde(default)]
    pub opencti_connector_id: Option<String>,
    #[serde(default)]
    pub filter_tags: Vec<String>,
    #[serde(default)]
    pub default_classification: Option<String>,
    #[serde(default = "default_true")]
    pub enable_live_lookup: bool,
    #[serde(default = "default_true")]
    pub enable_outbound_push: bool,
    /// How to sign in: `token`, `password`, or `none`. What does not belong to it is forgotten.
    /// Omitted, everything that is stored is kept.
    #[serde(default)]
    pub sign_in: Option<SignIn>,
    /// Omitted, it stays as it is. New connectors do not sync by themselves.
    #[serde(default)]
    pub sync_interval_minutes: Option<u32>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize, Default)]
pub struct TipSyncQuery {
    #[serde(default)]
    pub max_entries: Option<usize>,
    /// Fetch everything again, not only what is new.
    #[serde(default)]
    pub full: bool,
}

fn validate_connector_id(id: &str) -> ApiResult<String> {
    let trimmed = id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(ApiError::BadRequest(
            "TIP connector id must be 1-64 ASCII alphanumeric/dash/underscore/dot characters"
                .to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

pub(crate) fn load_tip_config(
    state: &AppState,
    id: &str,
) -> ApiResult<(TipConnectorConfig, TipConnectorRow)> {
    let row = state
        .db()
        .get_tip_connector(id)?
        .ok_or_else(|| ApiError::NotFound(format!("TIP connector '{id}' not found")))?;
    let cfg: TipConnectorConfig = serde_json::from_str(&row.config_json).map_err(|e| {
        ApiError::Internal(format!(
            "Stored TIP connector '{id}' config is corrupt: {e}"
        ))
    })?;
    Ok((cfg, row))
}

/// `GET /api/v4/intel/tip` — List all configured TIP connectors with secrets redacted, and without
/// their addresses unless the caller is an administrator.
pub async fn list_tip_connectors(
    State(state): State<AppState>,
    caller: CallerAuth,
) -> ApiResult<ApiJson<Vec<TipConnectorPublic>>> {
    let rows = state.db().list_tip_connectors()?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        if let Ok(cfg) = serde_json::from_str::<TipConnectorConfig>(&row.config_json) {
            let mut connector = cfg.to_public(row.updated_at);
            if !caller.is_effective_admin() {
                connector.url.clear();
            }
            out.push(connector);
        }
    }
    ok(out)
}

/// `POST /api/v4/intel/tip` — Create or update an OpenCTI, MISP, or TAXII 2.1 connector (Admin).
pub async fn upsert_tip_connector(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Json(req): Json<UpsertTipConnectorRequest>,
) -> ApiResult<ApiJson<TipConnectorPublic>> {
    let id = validate_connector_id(&req.id)?;
    let kind = TipKind::parse_str(&req.kind).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let url = req.url.trim().to_string();
    if url.is_empty() || !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err(ApiError::BadRequest(
            "TIP connector 'url' must start with http:// or https://".to_string(),
        ));
    }
    if kind == TipKind::Taxii2
        && req
            .collection_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_none()
    {
        return Err(ApiError::BadRequest(
            "TAXII 2.1 connector requires a non-empty 'collection_id'".to_string(),
        ));
    }

    // Preserve existing secret credentials if omitted on an update.
    let existing_cfg = state
        .db()
        .get_tip_connector(&id)?
        .and_then(|r| serde_json::from_str::<TipConnectorConfig>(&r.config_json).ok());
    let is_given = |text: &Option<String>| text.as_ref().is_some_and(|t| !t.trim().is_empty());
    let origin = |url: &str| reqwest::Url::parse(url).map(|u| u.origin()).ok();
    if let Some(existing) = &existing_cfg {
        // Else the stored key would go to whatever server is named now.
        let has_secret = is_given(&existing.api_token) || is_given(&existing.password);
        let has_new_secret = is_given(&req.api_token) || is_given(&req.password);
        if has_secret && !has_new_secret && origin(&existing.url) != origin(&url) {
            return Err(ApiError::BadRequest(
                "Enter the key again, because the address leads to another server".to_string(),
            ));
        }
    }

    let default_cls = match req.default_classification.as_deref().map(str::trim) {
        Some(c) if !c.is_empty() => state.markings().normalize_classification(c, true)?,
        _ => state.markings().unrestricted().to_string(),
    };

    let filter_tags: Vec<String> = req
        .filter_tags
        .into_iter()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect();
    let collection_id = req.collection_id.filter(|s| !s.trim().is_empty());
    // Another collection has to be fetched from its start.
    let same_place = existing_cfg.as_ref().filter(|e| {
        let is_same = e.kind == kind && e.url == url && e.collection_id == collection_id;
        is_same && e.filter_tags == filter_tags
    });
    let mut cfg = TipConnectorConfig {
        id: id.clone(),
        name: if req.name.trim().is_empty() {
            id.clone()
        } else {
            req.name.trim().to_string()
        },
        kind,
        enabled: req.enabled,
        url,
        api_token: req
            .api_token
            .filter(|s| !s.trim().is_empty())
            .or_else(|| existing_cfg.as_ref().and_then(|e| e.api_token.clone())),
        username: req
            .username
            .filter(|s| !s.trim().is_empty())
            .or_else(|| existing_cfg.as_ref().and_then(|e| e.username.clone())),
        password: req
            .password
            .filter(|s| !s.trim().is_empty())
            .or_else(|| existing_cfg.as_ref().and_then(|e| e.password.clone())),
        collection_id,
        opencti_connector_id: req.opencti_connector_id.filter(|s| !s.trim().is_empty()),
        filter_tags,
        default_classification: default_cls,
        enable_live_lookup: req.enable_live_lookup,
        enable_outbound_push: req.enable_outbound_push,
        last_sync_at: same_place.and_then(|e| e.last_sync_at),
        sync_interval_minutes: req
            .sync_interval_minutes
            .or_else(|| existing_cfg.as_ref().map(|e| e.sync_interval_minutes))
            .unwrap_or(0)
            .min(MAX_SYNC_INTERVAL_MINUTES),
        resume: same_place.and_then(|e| e.resume.clone()),
        last_sync_error: None,
    };

    if matches!(req.sign_in, Some(SignIn::Password | SignIn::None)) {
        cfg.api_token = None;
    }
    if matches!(req.sign_in, Some(SignIn::Token | SignIn::None)) {
        cfg.username = None;
        cfg.password = None;
    }

    let now = Utc::now();
    let row = TipConnectorRow {
        id: cfg.id.clone(),
        name: cfg.name.clone(),
        kind: cfg.kind.as_str().to_string(),
        enabled: cfg.enabled,
        config_json: serde_json::to_string(&cfg)
            .map_err(|e| ApiError::Internal(format!("Failed serializing TIP config: {e}")))?,
        updated_at: now,
    };
    state.db().put_tip_connector(&row)?;

    let detail = json!({
        "kind": cfg.kind.as_str(),
        "url": cfg.url,
        "enabled": cfg.enabled,
        "encrypted_at_rest": state.db().is_encrypted(),
    });
    let _ = state.db().append_audit_log(
        &admin.username,
        "intel.tip.upsert",
        &cfg.id,
        "success",
        detail.clone(),
    );
    let ev = SinkEvent::from_audit(
        &admin.username,
        "intel.tip.upsert",
        &cfg.id,
        "success",
        &detail,
    );
    state.engine.sinks().enqueue_event(&ev);

    ok(cfg.to_public(now))
}

/// `DELETE /api/v4/intel/tip/{id}` — Remove a TIP connector (Admin).
pub async fn delete_tip_connector(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let deleted = state.db().delete_tip_connector(id.trim())?;
    if !deleted {
        return Err(ApiError::NotFound(format!(
            "TIP connector '{id}' not found"
        )));
    }
    let detail = json!({ "deleted": true });
    let _ = state.db().append_audit_log(
        &admin.username,
        "intel.tip.delete",
        id.trim(),
        "success",
        detail.clone(),
    );
    let ev = SinkEvent::from_audit(
        &admin.username,
        "intel.tip.delete",
        id.trim(),
        "success",
        &detail,
    );
    state.engine.sinks().enqueue_event(&ev);
    ok(json!({ "deleted": true, "id": id.trim() }))
}

/// `POST /api/v4/intel/tip/{id}/test` — Test connectivity against a TIP connector (Admin).
pub async fn test_tip_connector_route(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<TipTestResult>> {
    let (cfg, _) = load_tip_config(&state, id.trim())?;
    ok(test_tip_connector(&cfg).await)
}

/// `POST /api/v4/intel/tip/{id}/sync` — Pull IOCs from OpenCTI, MISP, or TAXII 2.1 into Gantry's
/// local `badlist` store (Admin).
pub async fn sync_tip_connector_route(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(id): Path<String>,
    Query(q): Query<TipSyncQuery>,
) -> ApiResult<ApiJson<TipSyncSummary>> {
    let max = q.max_entries.unwrap_or(DEFAULT_TIP_SYNC_MAX);
    let max = max.clamp(1, HARD_TIP_SYNC_MAX);
    ok(tip_sync::sync(&state, id.trim(), &admin, max, SYNC_TIME, q.full).await?)
}

/// `POST /api/v4/intel/tip/{id}/push/{sid}` — Push a Gantry submission's threat intelligence
/// outbound to OpenCTI (STIX 2.1 bundle) or MISP (Event + attributes), enforcing TLP:RED /
/// AU PSPF `PROTECTED+` fail-closed egress blocks (Admin).
pub async fn push_submission_to_tip_route(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path((id, sid)): Path<(String, String)>,
) -> ApiResult<ApiJson<TipPushResult>> {
    let (cfg, _) = load_tip_config(&state, id.trim())?;
    let submission = state
        .db()
        .get_submission(sid.trim())?
        .ok_or_else(|| ApiError::NotFound(format!("Submission '{sid}' not found")))?;
    state.ensure_accessible(&admin, &submission.classification)?;

    if state.is_restricted_classification(&submission.classification)
        || gantry_services::is_tlp_red(&submission.classification)
    {
        let detail = json!({
            "submission_id": submission.sid,
            "classification": submission.classification,
            "reason": "restricted_classification_egress_blocked",
        });
        let _ = state.db().append_audit_log(
            &admin.username,
            "intel.tip.push_blocked",
            &cfg.id,
            "denied",
            detail.clone(),
        );
        let ev = SinkEvent::from_audit(
            &admin.username,
            "intel.tip.push_blocked",
            &cfg.id,
            "denied",
            &detail,
        );
        state.engine.sinks().enqueue_event(&ev);
        return Err(ApiError::Forbidden(format!(
            "Outbound TIP push blocked: submission '{}' classification '{}' is restricted for external transmission",
            submission.sid, submission.classification
        )));
    }

    let results = state.db().get_results_batch(&submission.results)?;
    let pushed = push_submission_to_tip(&cfg, &submission, &results)
        .await
        .map_err(|e| ApiError::BadRequest(format!("TIP push failed: {e}")))?;

    let detail = json!({
        "kind": cfg.kind.as_str(),
        "submission_id": submission.sid,
        "remote_id": pushed.remote_id,
        "indicators_exported": pushed.indicators_exported,
    });
    let _ = state.db().append_audit_log(
        &admin.username,
        "intel.tip.push",
        &cfg.id,
        "success",
        detail.clone(),
    );
    let ev = SinkEvent::from_audit(
        &admin.username,
        "intel.tip.push",
        &cfg.id,
        "success",
        &detail,
    );
    state.engine.sinks().enqueue_event(&ev);

    ok(pushed)
}

/// `GET /api/v4/intel/stix/submission/{sid}` — Export any accessible submission as a
/// standards-compliant STIX 2.1 Bundle (`application/stix+json;version=2.1`).
pub async fn export_submission_stix(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(sid): Path<String>,
) -> ApiResult<Response> {
    let submission = state
        .db()
        .get_submission(sid.trim())?
        .ok_or_else(|| ApiError::NotFound(format!("Submission '{sid}' not found")))?;
    state.ensure_accessible_or_not_found(
        &user,
        &submission.classification,
        &format!("Submission '{sid}'"),
    )?;

    let results = state.db().get_results_batch(&submission.results)?;
    let (bundle, _) = build_stix_bundle_for_submission(&submission, &results);
    let mut resp = (StatusCode::OK, axum::Json(bundle)).into_response();
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/stix+json;version=2.1"),
    );
    Ok(resp)
}

/// `GET /api/v4/intel/stix/alert/{id}` — Export any accessible alert as a
/// standards-compliant STIX 2.1 Bundle (`application/stix+json;version=2.1`).
pub async fn export_alert_stix(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let alert = state
        .db()
        .get_alert(id.trim())?
        .ok_or_else(|| ApiError::NotFound(format!("Alert '{id}' not found")))?;
    state.ensure_accessible_or_not_found(&user, &alert.classification, &format!("Alert '{id}'"))?;

    let (bundle, _) = build_stix_bundle_for_alert(&alert);
    let mut resp = (StatusCode::OK, axum::Json(bundle)).into_response();
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/stix+json;version=2.1"),
    );
    Ok(resp)
}
