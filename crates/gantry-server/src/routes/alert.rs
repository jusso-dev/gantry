use axum::extract::{Path, Query, State};
use axum::Json;
use chrono::Utc;
use gantry_models::{Alert, AlertEvent, AlertPriority, AlertStatus, LiveEvent, SearchResult};
use gantry_store::AlertStatistics;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::AuthUser;
use crate::error::{ApiError, ApiResult};
use crate::response::{ok, ApiJson};
use crate::state::AppState;

#[derive(Debug, Deserialize, Default)]
pub struct ListAlertsQuery {
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub offset: Option<u64>,
    #[serde(default)]
    pub rows: Option<u64>,
    #[serde(default)]
    pub sort: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub priority: Option<String>,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub verdict: Option<String>,
}

fn escape_term(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// `GET /api/v4/alert`
pub async fn list_alerts(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Query(params): Query<ListAlertsQuery>,
) -> ApiResult<ApiJson<SearchResult<Alert>>> {
    let mut clauses: Vec<String> = Vec::new();
    if let Some(raw_q) = params
        .q
        .as_deref()
        .or(params.query.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "*" && *s != "*:*")
    {
        clauses.push(format!("({raw_q})"));
    }
    if let Some(st) = params
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        clauses.push(format!("status:\"{}\"", escape_term(st)));
    }
    if let Some(pr) = params
        .priority
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        clauses.push(format!("priority:\"{}\"", escape_term(pr)));
    }
    if let Some(lbl) = params
        .label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        clauses.push(format!("labels:\"{}\"", escape_term(lbl)));
    }
    if let Some(vd) = params
        .verdict
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        clauses.push(format!("verdict:\"{}\"", escape_term(vd)));
    }

    let combined = if clauses.is_empty() {
        "*".to_string()
    } else {
        clauses.join(" AND ")
    };

    let offset = params.offset.unwrap_or(0);
    let rows = params.rows.unwrap_or(25).min(500);

    let res = state.db().search_alerts(
        &combined,
        offset,
        rows,
        params.sort.as_deref(),
        Some(&user.classification),
        Some(state.markings()),
    )?;
    ok(res)
}

/// `GET /api/v4/alert/statistics`
pub async fn alert_statistics(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
) -> ApiResult<ApiJson<AlertStatistics>> {
    let stats = state
        .db()
        .alert_statistics(Some(&user.classification), Some(state.markings()))?;
    ok(stats)
}

/// `GET /api/v4/alert/{alert_id}`
pub async fn get_alert(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(alert_id): Path<String>,
) -> ApiResult<ApiJson<Alert>> {
    let alert = state
        .db()
        .get_alert(&alert_id)?
        .ok_or_else(|| ApiError::NotFound(format!("Alert '{alert_id}' not found")))?;
    state.ensure_accessible(&user, &alert.classification)?;
    ok(alert)
}

#[derive(Debug, Deserialize)]
pub struct AddLabelsRequest {
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub label: Option<String>,
}

/// `POST /api/v4/alert/label/{alert_id}`
pub async fn add_labels(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(alert_id): Path<String>,
    Json(req): Json<AddLabelsRequest>,
) -> ApiResult<ApiJson<Value>> {
    let mut alert = state
        .db()
        .get_alert(&alert_id)?
        .ok_or_else(|| ApiError::NotFound(format!("Alert '{alert_id}' not found")))?;
    state.ensure_accessible(&user, &alert.classification)?;

    let mut incoming = req.labels;
    if let Some(single) = req.label {
        incoming.push(single);
    }

    let mut added = Vec::new();
    for raw in incoming {
        let lbl = raw.trim();
        if lbl.is_empty() {
            continue;
        }
        if !alert.labels.iter().any(|existing| existing == lbl) {
            alert.labels.push(lbl.to_string());
            added.push(lbl.to_string());
        }
    }

    if !added.is_empty() {
        alert.events.push(AlertEvent {
            entity_type: "user".to_string(),
            entity_id: user.username.clone(),
            entity_name: user.name.clone(),
            ts: Utc::now(),
            labels: added,
            labels_removed: Vec::new(),
            status: None,
            priority: None,
        });
        state.db().put_alert(&alert)?;
        state
            .events()
            .publish_live(LiveEvent::AlertUpdated(Box::new(alert)));
    }

    ok(json!({ "success": true }))
}

/// `DELETE /api/v4/alert/label/{alert_id}/{label}`
pub async fn remove_label(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path((alert_id, label)): Path<(String, String)>,
) -> ApiResult<ApiJson<Value>> {
    let mut alert = state
        .db()
        .get_alert(&alert_id)?
        .ok_or_else(|| ApiError::NotFound(format!("Alert '{alert_id}' not found")))?;
    state.ensure_accessible(&user, &alert.classification)?;

    let before = alert.labels.len();
    alert.labels.retain(|existing| existing != &label);
    if alert.labels.len() != before {
        alert.events.push(AlertEvent {
            entity_type: "user".to_string(),
            entity_id: user.username.clone(),
            entity_name: user.name.clone(),
            ts: Utc::now(),
            labels: Vec::new(),
            labels_removed: vec![label],
            status: None,
            priority: None,
        });
        state.db().put_alert(&alert)?;
        state
            .events()
            .publish_live(LiveEvent::AlertUpdated(Box::new(alert)));
    }

    ok(json!({ "success": true }))
}

#[derive(Debug, Deserialize)]
pub struct SetPriorityRequest {
    pub priority: AlertPriority,
}

/// `POST /api/v4/alert/priority/{alert_id}`
pub async fn set_priority(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(alert_id): Path<String>,
    Json(req): Json<SetPriorityRequest>,
) -> ApiResult<ApiJson<Value>> {
    let mut alert = state
        .db()
        .get_alert(&alert_id)?
        .ok_or_else(|| ApiError::NotFound(format!("Alert '{alert_id}' not found")))?;
    state.ensure_accessible(&user, &alert.classification)?;

    alert.priority = Some(req.priority);
    alert.events.push(AlertEvent {
        entity_type: "user".to_string(),
        entity_id: user.username.clone(),
        entity_name: user.name.clone(),
        ts: Utc::now(),
        labels: Vec::new(),
        labels_removed: Vec::new(),
        status: None,
        priority: Some(req.priority),
    });

    state.db().put_alert(&alert)?;
    state
        .events()
        .publish_live(LiveEvent::AlertUpdated(Box::new(alert)));
    ok(json!({ "success": true }))
}

#[derive(Debug, Deserialize)]
pub struct SetStatusRequest {
    pub status: AlertStatus,
}

/// `POST /api/v4/alert/status/{alert_id}`
pub async fn set_status(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(alert_id): Path<String>,
    Json(req): Json<SetStatusRequest>,
) -> ApiResult<ApiJson<Value>> {
    let mut alert = state
        .db()
        .get_alert(&alert_id)?
        .ok_or_else(|| ApiError::NotFound(format!("Alert '{alert_id}' not found")))?;
    state.ensure_accessible(&user, &alert.classification)?;

    alert.status = Some(req.status);
    alert.events.push(AlertEvent {
        entity_type: "user".to_string(),
        entity_id: user.username.clone(),
        entity_name: user.name.clone(),
        ts: Utc::now(),
        labels: Vec::new(),
        labels_removed: Vec::new(),
        status: Some(req.status),
        priority: None,
    });

    state.db().put_alert(&alert)?;
    state
        .events()
        .publish_live(LiveEvent::AlertUpdated(Box::new(alert)));
    ok(json!({ "success": true }))
}

/// `PUT /api/v4/alert/verdict/{alert_id}/{verdict}` and `POST`
pub async fn set_verdict(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path((alert_id, verdict)): Path<(String, String)>,
) -> ApiResult<ApiJson<Value>> {
    let mut alert = state
        .db()
        .get_alert(&alert_id)?
        .ok_or_else(|| ApiError::NotFound(format!("Alert '{alert_id}' not found")))?;
    state.ensure_accessible(&user, &alert.classification)?;

    apply_verdict_vote(&state, &mut alert, &user.username, &verdict)?;
    state.db().put_alert(&alert)?;
    state
        .events()
        .publish_live(LiveEvent::AlertUpdated(Box::new(alert)));
    ok(json!({ "success": true }))
}

fn apply_verdict_vote(
    state: &AppState,
    alert: &mut Alert,
    username: &str,
    verdict: &str,
) -> ApiResult<()> {
    match verdict.trim().to_ascii_lowercase().as_str() {
        "malicious" => {
            alert.verdict_non_malicious.retain(|u| u != username);
            if !alert.verdict_malicious.iter().any(|u| u == username) {
                alert.verdict_malicious.push(username.to_string());
            }
            if let Ok(Some(mut sub)) = state.db().get_submission(&alert.sid) {
                sub.verdict_votes.non_malicious.retain(|u| u != username);
                if !sub.verdict_votes.malicious.iter().any(|u| u == username) {
                    sub.verdict_votes.malicious.push(username.to_string());
                }
                let _ = state.db().put_submission(&sub);
            }
            Ok(())
        }
        "non_malicious" | "non-malicious" => {
            alert.verdict_malicious.retain(|u| u != username);
            if !alert.verdict_non_malicious.iter().any(|u| u == username) {
                alert.verdict_non_malicious.push(username.to_string());
            }
            if let Ok(Some(mut sub)) = state.db().get_submission(&alert.sid) {
                sub.verdict_votes.malicious.retain(|u| u != username);
                if !sub
                    .verdict_votes
                    .non_malicious
                    .iter()
                    .any(|u| u == username)
                {
                    sub.verdict_votes.non_malicious.push(username.to_string());
                }
                let _ = state.db().put_submission(&sub);
            }
            Ok(())
        }
        other => Err(ApiError::BadRequest(format!(
            "Invalid verdict '{other}'; expected 'malicious' or 'non_malicious'"
        ))),
    }
}

/// `POST /api/v4/alert/ownership/{alert_id}`
pub async fn claim_ownership(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(alert_id): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let mut alert = state
        .db()
        .get_alert(&alert_id)?
        .ok_or_else(|| ApiError::NotFound(format!("Alert '{alert_id}' not found")))?;
    state.ensure_accessible(&user, &alert.classification)?;

    alert.owner = Some(user.username.clone());
    alert.events.push(AlertEvent {
        entity_type: "user".to_string(),
        entity_id: user.username.clone(),
        entity_name: user.name.clone(),
        ts: Utc::now(),
        labels: Vec::new(),
        labels_removed: Vec::new(),
        status: None,
        priority: None,
    });

    state.db().put_alert(&alert)?;
    state
        .events()
        .publish_live(LiveEvent::AlertUpdated(Box::new(alert)));

    ok(json!({
        "success": true,
        "owner": user.username,
    }))
}

#[derive(Debug, Deserialize)]
pub struct AlertBatchRequest {
    pub alert_ids: Vec<String>,
    pub action: String,
    #[serde(default)]
    pub value: Option<Value>,
}

/// `POST /api/v4/alert/batch`
pub async fn batch_alerts(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Json(req): Json<AlertBatchRequest>,
) -> ApiResult<ApiJson<Value>> {
    let action = req.action.trim().to_ascii_lowercase();
    let mut updated = 0u64;

    for alert_id in &req.alert_ids {
        let Some(mut alert) = state.db().get_alert(alert_id)? else {
            continue;
        };
        if state
            .ensure_accessible(&user, &alert.classification)
            .is_err()
        {
            continue;
        }

        let mut changed = false;
        let mut event = AlertEvent {
            entity_type: "user".to_string(),
            entity_id: user.username.clone(),
            entity_name: user.name.clone(),
            ts: Utc::now(),
            labels: Vec::new(),
            labels_removed: Vec::new(),
            status: None,
            priority: None,
        };

        match action.as_str() {
            "status" => {
                let status: AlertStatus =
                    serde_json::from_value(req.value.clone().ok_or_else(|| {
                        ApiError::BadRequest("Batch 'status' action requires a value".to_string())
                    })?)?;
                alert.status = Some(status);
                event.status = Some(status);
                changed = true;
            }
            "priority" => {
                let priority: AlertPriority =
                    serde_json::from_value(req.value.clone().ok_or_else(|| {
                        ApiError::BadRequest("Batch 'priority' action requires a value".to_string())
                    })?)?;
                alert.priority = Some(priority);
                event.priority = Some(priority);
                changed = true;
            }
            "label" | "add_label" | "labels" => {
                let labels: Vec<String> = match req.value.as_ref() {
                    Some(Value::String(s)) => vec![s.clone()],
                    Some(Value::Array(arr)) => arr
                        .iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect(),
                    _ => {
                        return Err(ApiError::BadRequest(
                            "Batch 'label' action requires a string or string array value"
                                .to_string(),
                        ))
                    }
                };
                for raw in labels {
                    let lbl = raw.trim();
                    if !lbl.is_empty() && !alert.labels.iter().any(|e| e == lbl) {
                        alert.labels.push(lbl.to_string());
                        event.labels.push(lbl.to_string());
                        changed = true;
                    }
                }
            }
            "remove_label" => {
                let lbl = req.value.as_ref().and_then(|v| v.as_str()).ok_or_else(|| {
                    ApiError::BadRequest(
                        "Batch 'remove_label' action requires a string value".to_string(),
                    )
                })?;
                let before = alert.labels.len();
                alert.labels.retain(|e| e != lbl);
                if alert.labels.len() != before {
                    event.labels_removed.push(lbl.to_string());
                    changed = true;
                }
            }
            "ownership" => {
                alert.owner = Some(user.username.clone());
                changed = true;
            }
            "verdict" => {
                let vd = req.value.as_ref().and_then(|v| v.as_str()).ok_or_else(|| {
                    ApiError::BadRequest(
                        "Batch 'verdict' action requires a string value".to_string(),
                    )
                })?;
                apply_verdict_vote(&state, &mut alert, &user.username, vd)?;
                changed = true;
            }
            other => {
                return Err(ApiError::BadRequest(format!(
                    "Unsupported batch action: '{other}'"
                )));
            }
        }

        if changed {
            alert.events.push(event);
            state.db().put_alert(&alert)?;
            state
                .events()
                .publish_live(LiveEvent::AlertUpdated(Box::new(alert)));
            updated += 1;
        }
    }

    ok(json!({ "updated": updated }))
}
