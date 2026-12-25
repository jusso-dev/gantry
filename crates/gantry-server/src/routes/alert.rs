use std::collections::HashSet;

use axum::extract::{Path, State};
use chrono::Utc;
use gantry_models::{Alert, AlertEvent, AlertPriority, AlertStatus, LiveEvent, SearchResult};
use gantry_store::AlertStatistics;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::AuthUser;
use crate::error::{ApiError, ApiResult};
use crate::request::{Json, Query};
use crate::response::{ok, ApiJson};
use crate::state::AppState;

const MAX_BATCH_ALERT_IDS: usize = 200;
pub(super) const MAX_LABELS_PER_REQUEST: usize = 50;
pub(super) const MAX_LABEL_LEN: usize = 128;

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
    state
        .ensure_accessible(&user, &alert.classification)
        .map_err(|_| ApiError::NotFound(format!("Alert '{alert_id}' not found")))?;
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
    edit_alert(&state, &user, &alert_id, |alert| {
        let mut incoming = req.labels;
        if let Some(single) = req.label {
            incoming.push(single);
        }
        if incoming.len() > MAX_LABELS_PER_REQUEST {
            return Err(ApiError::BadRequest(format!(
                "Too many labels in a single request (maximum {MAX_LABELS_PER_REQUEST})"
            )));
        }

        let mut added = Vec::new();
        for raw in incoming {
            let lbl = raw.trim();
            if lbl.is_empty() {
                continue;
            }
            if lbl.len() > MAX_LABEL_LEN {
                return Err(ApiError::BadRequest(format!(
                    "Alert label exceeds maximum length of {MAX_LABEL_LEN} bytes"
                )));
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
            return Ok(true);
        }
        Ok(false)
    })?;

    ok(json!({ "success": true }))
}

/// `DELETE /api/v4/alert/label/{alert_id}/{label}`
pub async fn remove_label(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path((alert_id, label)): Path<(String, String)>,
) -> ApiResult<ApiJson<Value>> {
    edit_alert(&state, &user, &alert_id, |alert| {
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
            return Ok(true);
        }
        Ok(false)
    })?;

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
    edit_alert(&state, &user, &alert_id, |alert| {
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

        Ok(true)
    })?;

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
    edit_alert(&state, &user, &alert_id, |alert| {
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

        Ok(true)
    })?;

    ok(json!({ "success": true }))
}

/// `PUT /api/v4/alert/verdict/{alert_id}/{verdict}` and `POST`
pub async fn set_verdict(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path((alert_id, verdict)): Path<(String, String)>,
) -> ApiResult<ApiJson<Value>> {
    edit_alert(&state, &user, &alert_id, |alert| {
        apply_verdict_vote(&user.username, alert, &verdict)?;
        Ok(true)
    })
    .and_then(|alert| record_submission_vote(&state, &user, &alert.sid, &verdict))?;

    ok(json!({ "success": true }))
}

/// Apply `edit` to an alert inside one write transaction, so concurrent edits by other analysts are
/// kept. `edit` returns whether anything changed.
pub(crate) fn edit_alert(
    state: &AppState,
    user: &gantry_models::User,
    alert_id: &str,
    edit: impl FnOnce(&mut Alert) -> ApiResult<bool>,
) -> ApiResult<Alert> {
    let not_found = || ApiError::NotFound(format!("Alert '{alert_id}' not found"));
    let mut refused = None;
    let mut changed = false;
    let result = state.db().update_alert_atomic(alert_id, |alert| {
        let outcome = state
            .ensure_accessible(user, &alert.classification)
            .map_err(|_| not_found())
            .and_then(|()| edit(alert));
        match outcome {
            Ok(c) => {
                changed = c;
                Ok(c)
            }
            Err(err) => {
                refused = Some(err);
                Err(gantry_store::StoreError::InvalidKey("refused".to_string()))
            }
        }
    });
    if let Some(err) = refused {
        return Err(err);
    }
    let alert = result?.ok_or_else(not_found)?;
    if changed {
        state
            .events()
            .publish_live(LiveEvent::AlertUpdated(Box::new(alert.clone())));
        let _ = state.db().append_audit_log(
            &user.username,
            "alert.update",
            alert_id,
            "success",
            serde_json::json!({
                "status": alert.status,
                "priority": alert.priority,
                "owner": alert.owner,
                "labels": alert.labels,
                "says_malicious": alert.verdict_malicious.contains(&user.username),
                "says_not_malicious": alert.verdict_non_malicious.contains(&user.username),
            }),
        );
    }
    Ok(alert)
}

fn is_malicious_verdict(verdict: &str) -> ApiResult<bool> {
    match verdict.trim().to_ascii_lowercase().as_str() {
        "malicious" => Ok(true),
        "non_malicious" | "non-malicious" => Ok(false),
        other => Err(ApiError::BadRequest(format!(
            "Invalid verdict '{other}'; expected 'malicious' or 'non_malicious'"
        ))),
    }
}

fn cast_vote(username: &str, votes_for: &mut Vec<String>, votes_against: &mut Vec<String>) {
    votes_against.retain(|u| u != username);
    if !votes_for.iter().any(|u| u == username) {
        votes_for.push(username.to_string());
    }
}

fn apply_verdict_vote(username: &str, alert: &mut Alert, verdict: &str) -> ApiResult<()> {
    let (mal, non) = (
        &mut alert.verdict_malicious,
        &mut alert.verdict_non_malicious,
    );
    if is_malicious_verdict(verdict)? {
        cast_vote(username, mal, non);
    } else {
        cast_vote(username, non, mal);
    }
    Ok(())
}

/// Mirror an alert vote onto its submission, if that still exists and the user may see it.
fn record_submission_vote(
    state: &AppState,
    user: &gantry_models::User,
    sid: &str,
    verdict: &str,
) -> ApiResult<()> {
    let malicious = is_malicious_verdict(verdict)?;
    let Some(mut sub) = state.db().get_submission(sid)? else {
        return Ok(());
    };
    if state.ensure_accessible(user, &sub.classification).is_err() {
        return Ok(());
    }
    let votes = &mut sub.verdict_votes;
    if malicious {
        cast_vote(
            &user.username,
            &mut votes.malicious,
            &mut votes.non_malicious,
        );
    } else {
        cast_vote(
            &user.username,
            &mut votes.non_malicious,
            &mut votes.malicious,
        );
    }
    state.db().update_submission_if_exists(&sub)?;
    Ok(())
}

/// `POST /api/v4/alert/ownership/{alert_id}`
pub async fn claim_ownership(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(alert_id): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    edit_alert(&state, &user, &alert_id, |alert| {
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

        Ok(true)
    })?;

    ok(json!({
        "success": true,
        "owner": user.username,
    }))
}

/// Typed untagged value for `AlertBatchRequest` rejecting arbitrary nested JSON objects (`X-9a52ef6afc`).
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum AlertBatchValue {
    Single(String),
    List(Vec<String>),
}

#[derive(Debug, Deserialize)]
pub struct AlertBatchRequest {
    pub alert_ids: Vec<String>,
    pub action: String,
    #[serde(default)]
    pub value: Option<AlertBatchValue>,
}

enum ParsedBatchAction {
    Status(AlertStatus),
    Priority(AlertPriority),
    AddLabels(Vec<String>),
    RemoveLabel(String),
    Ownership,
    Verdict(String),
}

fn parse_batch_action(
    action: &str,
    value: Option<&AlertBatchValue>,
) -> ApiResult<ParsedBatchAction> {
    match action {
        "status" => {
            let Some(AlertBatchValue::Single(s)) = value else {
                return Err(ApiError::BadRequest(
                    "Batch 'status' action requires a string value".to_string(),
                ));
            };
            let status: AlertStatus = serde_json::from_value(Value::String(s.clone()))?;
            Ok(ParsedBatchAction::Status(status))
        }
        "priority" => {
            let Some(AlertBatchValue::Single(s)) = value else {
                return Err(ApiError::BadRequest(
                    "Batch 'priority' action requires a string value".to_string(),
                ));
            };
            let priority: AlertPriority = serde_json::from_value(Value::String(s.clone()))?;
            Ok(ParsedBatchAction::Priority(priority))
        }
        "label" | "add_label" | "labels" => {
            let raw_labels: Vec<String> = match value {
                Some(AlertBatchValue::Single(s)) => vec![s.clone()],
                Some(AlertBatchValue::List(arr)) => arr.clone(),
                None => {
                    return Err(ApiError::BadRequest(
                        "Batch 'label' action requires a string or string array value".to_string(),
                    ));
                }
            };
            if raw_labels.len() > MAX_LABELS_PER_REQUEST {
                return Err(ApiError::BadRequest(format!(
                    "Too many labels in batch request (maximum {MAX_LABELS_PER_REQUEST})"
                )));
            }
            let mut cleaned = Vec::with_capacity(raw_labels.len());
            for raw in raw_labels {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if trimmed.len() > MAX_LABEL_LEN {
                    return Err(ApiError::BadRequest(format!(
                        "Alert label exceeds maximum length of {MAX_LABEL_LEN} bytes"
                    )));
                }
                cleaned.push(trimmed.to_string());
            }
            Ok(ParsedBatchAction::AddLabels(cleaned))
        }
        "remove_label" => {
            let Some(AlertBatchValue::Single(lbl)) = value else {
                return Err(ApiError::BadRequest(
                    "Batch 'remove_label' action requires a string value".to_string(),
                ));
            };
            Ok(ParsedBatchAction::RemoveLabel(lbl.clone()))
        }
        "ownership" => Ok(ParsedBatchAction::Ownership),
        "verdict" => {
            let Some(AlertBatchValue::Single(vd)) = value else {
                return Err(ApiError::BadRequest(
                    "Batch 'verdict' action requires a string value".to_string(),
                ));
            };
            let norm = vd.trim().to_ascii_lowercase();
            if !matches!(
                norm.as_str(),
                "malicious" | "non_malicious" | "non-malicious"
            ) {
                return Err(ApiError::BadRequest(format!(
                    "Invalid verdict '{vd}'; expected 'malicious' or 'non_malicious'"
                )));
            }
            Ok(ParsedBatchAction::Verdict(norm))
        }
        other => Err(ApiError::BadRequest(format!(
            "Unsupported batch action: '{other}'"
        ))),
    }
}

/// `POST /api/v4/alert/batch`
pub async fn batch_alerts(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Json(req): Json<AlertBatchRequest>,
) -> ApiResult<ApiJson<Value>> {
    if req.alert_ids.len() > MAX_BATCH_ALERT_IDS {
        return Err(ApiError::BadRequest(format!(
            "Batch request exceeds maximum of {MAX_BATCH_ALERT_IDS} alert_ids"
        )));
    }
    let action_name = req.action.trim().to_ascii_lowercase();
    let parsed_action = parse_batch_action(&action_name, req.value.as_ref())?;

    let mut seen_ids: HashSet<&str> = HashSet::with_capacity(req.alert_ids.len());
    let mut updated = 0u64;

    for alert_id in &req.alert_ids {
        let trimmed_id = alert_id.trim();
        if trimmed_id.is_empty() || !seen_ids.insert(trimmed_id) {
            continue;
        }
        let mut changed = false;
        let edited = edit_alert(&state, &user, trimmed_id, |alert| {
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

            match &parsed_action {
                ParsedBatchAction::Status(status) => {
                    alert.status = Some(*status);
                    event.status = Some(*status);
                    changed = true;
                }
                ParsedBatchAction::Priority(priority) => {
                    alert.priority = Some(*priority);
                    event.priority = Some(*priority);
                    changed = true;
                }
                ParsedBatchAction::AddLabels(labels) => {
                    for lbl in labels {
                        if !alert.labels.iter().any(|e| e == lbl) {
                            alert.labels.push(lbl.clone());
                            event.labels.push(lbl.clone());
                            changed = true;
                        }
                    }
                }
                ParsedBatchAction::RemoveLabel(lbl) => {
                    let before = alert.labels.len();
                    alert.labels.retain(|e| e != lbl);
                    if alert.labels.len() != before {
                        event.labels_removed.push(lbl.clone());
                        changed = true;
                    }
                }
                ParsedBatchAction::Ownership => {
                    alert.owner = Some(user.username.clone());
                    changed = true;
                }
                ParsedBatchAction::Verdict(vd) => {
                    apply_verdict_vote(&user.username, alert, vd)?;
                    changed = true;
                }
            }

            if changed {
                alert.events.push(event);
            }
            Ok(changed)
        });
        let alert = match edited {
            Ok(alert) => alert,
            // Missing and inaccessible alerts are skipped, as a batch may contain stale IDs.
            Err(ApiError::NotFound(_)) => continue,
            Err(err) => return Err(err),
        };
        if changed {
            if let ParsedBatchAction::Verdict(vd) = &parsed_action {
                record_submission_vote(&state, &user, &alert.sid, vd)?;
            }
            updated += 1;
        }
    }

    ok(json!({ "updated": updated }))
}
