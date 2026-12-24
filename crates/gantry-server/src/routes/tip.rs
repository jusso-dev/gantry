//! REST API routes for bi-directional Threat Intelligence Platform (TIP) integrations:
//! - `GET    /api/v4/intel/tip`                  — list TIP connectors (secrets redacted)
//! - `POST   /api/v4/intel/tip`                  — create/update TIP connector (Admin, AES-256-GCM at rest)
//! - `DELETE /api/v4/intel/tip/{id}`             — remove TIP connector (Admin)
//! - `POST   /api/v4/intel/tip/{id}/test`        — test connectivity (OpenCTI / MISP / TAXII 2.1)
//! - `POST   /api/v4/intel/tip/{id}/sync`        — pull IOCs into local Gantry badlist (Admin)
//! - `POST   /api/v4/intel/tip/{id}/push/{sid}`  — push submission STIX 2.1 / MISP intel outbound (Admin, TLP:RED fail-closed)
//! - `GET    /api/v4/intel/stix/submission/{sid}`— export submission as STIX 2.1 Bundle JSON
//! - `GET    /api/v4/intel/stix/alert/{id}`      — export alert as STIX 2.1 Bundle JSON

use axum::extract::{Path, Query, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::Utc;
use gantry_core::SinkEvent;
use gantry_services::{
    build_stix_bundle_for_alert, build_stix_bundle_for_submission, push_submission_to_tip,
    sync_tip_connector, test_tip_connector, TipConnectorConfig, TipConnectorPublic, TipKind,
    TipPushResult, TipSyncSummary, TipTestResult,
};
use gantry_store::TipConnectorRow;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::{AdminUser, AuthUser, CallerAuth};
use crate::error::{ApiError, ApiResult};
use crate::response::{ok, ApiJson};
use crate::state::AppState;

const DEFAULT_TIP_SYNC_MAX: usize = 2_000;
const HARD_TIP_SYNC_MAX: usize = 50_000;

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
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize, Default)]
pub struct TipSyncQuery {
    #[serde(default)]
    pub max_entries: Option<usize>,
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

fn load_tip_config(state: &AppState, id: &str) -> ApiResult<(TipConnectorConfig, TipConnectorRow)> {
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

    let default_cls = match req.default_classification.as_deref().map(str::trim) {
        Some(c) if !c.is_empty() => state.markings().normalize_classification(c, true)?,
        _ => state.markings().unrestricted().to_string(),
    };

    let cfg = TipConnectorConfig {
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
        collection_id: req.collection_id.filter(|s| !s.trim().is_empty()),
        opencti_connector_id: req.opencti_connector_id.filter(|s| !s.trim().is_empty()),
        filter_tags: req
            .filter_tags
            .into_iter()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect(),
        default_classification: default_cls,
        enable_live_lookup: req.enable_live_lookup,
        enable_outbound_push: req.enable_outbound_push,
        last_sync_at: existing_cfg.and_then(|e| e.last_sync_at),
    };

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
    let (mut cfg, mut row) = load_tip_config(&state, id.trim())?;
    if !cfg.enabled {
        return Err(ApiError::BadRequest(format!(
            "TIP connector '{}' is disabled",
            cfg.id
        )));
    }
    let max_entries = q
        .max_entries
        .unwrap_or(DEFAULT_TIP_SYNC_MAX)
        .clamp(1, HARD_TIP_SYNC_MAX);

    let batch = sync_tip_connector(&cfg, max_entries)
        .await
        .map_err(|e| ApiError::BadRequest(format!("TIP sync failed: {e}")))?;

    let mut imported = 0usize;
    let mut skipped = batch.skipped;
    let mut errors = batch.errors;

    for mut entry in batch.entries {
        super::gatekeeper::settle_imported_classification(&state, &mut entry);
        if state
            .ensure_accessible(&admin, &entry.classification)
            .is_err()
        {
            skipped += 1;
            continue;
        }
        // Merge rather than overwrite: an analyst may have raised the classification, disabled the
        // entry as a false positive, or added sources.
        let stored = super::gatekeeper::merge_imported_badlist_entry(&state, &admin, &entry)
            .and_then(|merged| Ok(state.db().put_badlist(&merged)?));
        match stored {
            Ok(()) => imported += 1,
            Err(e) => {
                skipped += 1;
                if errors.len() < 50 {
                    errors.push(format!("failed storing badlist entry '{}': {e}", entry.id));
                }
            }
        }
    }

    let now = Utc::now();
    cfg.last_sync_at = Some(now);
    row.updated_at = now;
    if let Ok(serialized) = serde_json::to_string(&cfg) {
        row.config_json = serialized;
        let _ = state.db().put_tip_connector(&row);
    }

    let summary = TipSyncSummary {
        connector_id: cfg.id.clone(),
        kind: cfg.kind,
        raw_objects_seen: batch.raw_objects_seen,
        imported,
        skipped,
        errors,
        synced_at: now,
    };

    let detail = json!({
        "kind": cfg.kind.as_str(),
        "raw_objects_seen": summary.raw_objects_seen,
        "imported": summary.imported,
        "skipped": summary.skipped,
    });
    let _ = state.db().append_audit_log(
        &admin.username,
        "intel.tip.sync",
        &cfg.id,
        "success",
        detail.clone(),
    );
    let ev = SinkEvent::from_audit(
        &admin.username,
        "intel.tip.sync",
        &cfg.id,
        "success",
        &detail,
    );
    state.engine.sinks().enqueue_event(&ev);

    ok(summary)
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
    let mut resp = (StatusCode::OK, Json(bundle)).into_response();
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
    let mut resp = (StatusCode::OK, Json(bundle)).into_response();
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/stix+json;version=2.1"),
    );
    Ok(resp)
}
