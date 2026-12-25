use axum::extract::{Path, State};
use chrono::Utc;
use gantry_models::{AlertPriority, AlertStatus, SearchResult, Workflow};
use gantry_store::{compile_query, ALERTS_SCHEMA};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::audit_detail::with_changes;
use crate::auth::{AdminUser, AuthUser};
use crate::error::{ApiError, ApiResult};
use crate::request::{Json, Query};
use crate::response::{ok, ApiJson};
use crate::routes::alert::{MAX_LABELS_PER_REQUEST, MAX_LABEL_LEN};
use crate::state::AppState;

/// The labels that a workflow puts on alerts have the limits of those that people put on them.
fn checked_labels(labels: Vec<String>) -> ApiResult<Vec<String>> {
    if labels.len() > MAX_LABELS_PER_REQUEST {
        return Err(ApiError::BadRequest(format!(
            "Too many labels (maximum {MAX_LABELS_PER_REQUEST})"
        )));
    }
    let mut checked: Vec<String> = Vec::new();
    for label in labels.iter().map(|l| l.trim()).filter(|l| !l.is_empty()) {
        if label.len() > MAX_LABEL_LEN {
            return Err(ApiError::BadRequest(format!(
                "Label exceeds maximum length of {MAX_LABEL_LEN} bytes"
            )));
        }
        if !checked.iter().any(|l| l == label) {
            checked.push(label.to_string());
        }
    }
    Ok(checked)
}

#[derive(Debug, Deserialize, Default)]
pub struct ListWorkflowsQuery {
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub offset: Option<u64>,
    #[serde(default)]
    pub rows: Option<u64>,
    #[serde(default)]
    pub sort: Option<String>,
}

/// `GET /api/v4/workflow`
pub async fn list_workflows(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Query(params): Query<ListWorkflowsQuery>,
) -> ApiResult<ApiJson<SearchResult<Workflow>>> {
    let q = params.query.as_deref().unwrap_or("*");
    let offset = params.offset.unwrap_or(0);
    let rows = params.rows.unwrap_or(100).min(500);
    let res = state.db().search_workflows(
        q,
        offset,
        rows,
        params.sort.as_deref(),
        Some(&user.classification),
        Some(state.markings()),
    )?;
    ok(res)
}

/// `GET /api/v4/workflow/{id}`
pub async fn get_workflow(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Workflow>> {
    let wf = state
        .db()
        .get_workflow(&id)?
        .ok_or_else(|| ApiError::NotFound(format!("Workflow '{id}' not found")))?;
    state
        .ensure_accessible(&user, &wf.classification)
        .map_err(|_| ApiError::NotFound(format!("Workflow '{id}' not found")))?;
    ok(wf)
}

#[derive(Debug, Deserialize)]
pub struct WorkflowInput {
    #[serde(default)]
    pub workflow_id: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub classification: Option<String>,
    #[serde(default)]
    pub labels: Option<Vec<String>>,
    /// Scalar string (never unbounded `serde_json::Value`) to prevent JSON DOM OOM (`X-f3ba6a5088`).
    #[serde(default)]
    pub priority: Option<String>,
    /// Scalar string (never unbounded `serde_json::Value`) to prevent JSON DOM OOM (`X-f3ba6a5088`).
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub origin: Option<String>,
}

/// For the audit log. A workflow can mark alerts as harmless without anybody looking at them.
fn what_it_does(wf: &Workflow) -> Value {
    json!({
        "name": wf.name,
        "classification": wf.classification,
        "enabled": wf.enabled,
        "query": wf.query,
        "status": wf.status,
        "priority": wf.priority,
        "labels": wf.labels,
    })
}

fn parse_optional_priority(val: Option<&str>) -> ApiResult<Option<AlertPriority>> {
    match val.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(s) => Ok(Some(serde_json::from_value(Value::String(s.to_string()))?)),
    }
}

fn parse_optional_status(val: Option<&str>) -> ApiResult<Option<AlertStatus>> {
    match val.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(s) => Ok(Some(serde_json::from_value(Value::String(s.to_string()))?)),
    }
}

/// `POST /api/v4/workflow` (Admin only — `X-f9ddc6a156`, `X-01d5afcf17`)
pub async fn create_workflow(
    State(state): State<AppState>,
    AdminUser(user): AdminUser,
    Json(input): Json<WorkflowInput>,
) -> ApiResult<ApiJson<Value>> {
    let name = input
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::BadRequest("Workflow 'name' is required".to_string()))?
        .to_string();

    let query = input
        .query
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::BadRequest("Workflow 'query' is required".to_string()))?
        .to_string();

    // Validate Lucene query syntax against the alert schema before persisting.
    compile_query(&query, &ALERTS_SCHEMA)?;

    let classification =
        state.normalize_and_check_classification(&user, input.classification.as_deref())?;
    let priority = parse_optional_priority(input.priority.as_deref())?;
    let status = parse_optional_status(input.status.as_deref())?;

    let workflow_id = input
        .workflow_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("wf-{}", Uuid::new_v4().simple()));

    // Reject overwriting an existing workflow ID (prevents tampering & classification oracle).
    if state.db().get_workflow(&workflow_id)?.is_some() {
        return Err(ApiError::Conflict(format!(
            "Workflow '{workflow_id}' already exists"
        )));
    }

    let now = Utc::now();
    let wf = Workflow {
        workflow_id: workflow_id.clone(),
        name,
        query,
        classification,
        creator: user.username.clone(),
        creation_date: now,
        last_edit: now,
        edited_by: user.username.clone(),
        labels: checked_labels(input.labels.unwrap_or_default())?,
        priority,
        status,
        enabled: input.enabled.unwrap_or(true),
        hit_count: 0,
        first_seen: None,
        last_seen: None,
        origin: input.origin,
    };

    state.db().put_workflow(&wf)?;
    let _ = state.db().append_audit_log(
        &user.username,
        "workflow.create",
        &workflow_id,
        "success",
        what_it_does(&wf),
    );
    ok(json!({ "workflow_id": workflow_id }))
}

/// `PUT /api/v4/workflow/{id}` (Admin only — `X-f9ddc6a156`, `X-01d5afcf17`, `F-3bf5da2b7a`)
pub async fn update_workflow(
    State(state): State<AppState>,
    AdminUser(user): AdminUser,
    Path(id): Path<String>,
    Json(input): Json<WorkflowInput>,
) -> ApiResult<ApiJson<Value>> {
    let mut wf = state
        .db()
        .get_workflow(&id)?
        .ok_or_else(|| ApiError::NotFound(format!("Workflow '{id}' not found")))?;
    state
        .ensure_accessible(&user, &wf.classification)
        .map_err(|_| ApiError::NotFound(format!("Workflow '{id}' not found")))?;
    let before = wf.clone();

    // Prevent cross-clearance escalation when editing a workflow authored by a higher-clearance
    // creator (`F-3bf5da2b7a`): if the editor's clearance does not dominate the original creator,
    // re-bind `wf.creator` to the editor so evaluation cannot exceed the editor's clearance.
    if wf.creator != user.username {
        let editor_dominates_creator =
            state
                .db()
                .get_user(&wf.creator)?
                .is_some_and(|creator_user| {
                    state
                        .ensure_accessible(&user, &creator_user.classification)
                        .is_ok()
                });
        if !editor_dominates_creator {
            wf.creator = user.username.clone();
        }
    }

    if let Some(name) = input
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        wf.name = name.to_string();
    }
    if let Some(query) = input
        .query
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        compile_query(query, &ALERTS_SCHEMA)?;
        wf.query = query.to_string();
    }
    if input.classification.is_some() {
        wf.classification =
            state.normalize_and_check_classification(&user, input.classification.as_deref())?;
    }
    if let Some(labels) = input.labels {
        wf.labels = checked_labels(labels)?;
    }
    if input.priority.is_some() {
        wf.priority = parse_optional_priority(input.priority.as_deref())?;
    }
    if input.status.is_some() {
        wf.status = parse_optional_status(input.status.as_deref())?;
    }
    if let Some(enabled) = input.enabled {
        wf.enabled = enabled;
    }
    if input.origin.is_some() {
        wf.origin = input.origin;
    }
    wf.last_edit = Utc::now();
    wf.edited_by = user.username.clone();

    state.db().put_workflow(&wf)?;
    let _ = state.db().append_audit_log(
        &user.username,
        "workflow.update",
        &id,
        "success",
        with_changes(what_it_does(&wf), Some(&before), &wf),
    );
    ok(json!({ "success": true }))
}

/// `DELETE /api/v4/workflow/{id}` (Admin only — `X-f9ddc6a156`, `X-01d5afcf17`)
pub async fn delete_workflow(
    State(state): State<AppState>,
    AdminUser(user): AdminUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let wf = state
        .db()
        .get_workflow(&id)?
        .ok_or_else(|| ApiError::NotFound(format!("Workflow '{id}' not found")))?;
    state
        .ensure_accessible(&user, &wf.classification)
        .map_err(|_| ApiError::NotFound(format!("Workflow '{id}' not found")))?;

    state.db().delete_workflow(&id)?;
    let _ = state.db().append_audit_log(
        &user.username,
        "workflow.delete",
        &id,
        "success",
        what_it_does(&wf),
    );
    ok(json!({ "success": true }))
}

/// `POST /api/v4/workflow/{id}/run` (Admin only — `X-01d5afcf17`, offloaded via `spawn_blocking` `X-34513b58e3`)
pub async fn run_workflow(
    State(state): State<AppState>,
    AdminUser(user): AdminUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let wf = state
        .db()
        .get_workflow(&id)?
        .ok_or_else(|| ApiError::NotFound(format!("Workflow '{id}' not found")))?;
    state
        .ensure_accessible(&user, &wf.classification)
        .map_err(|_| ApiError::NotFound(format!("Workflow '{id}' not found")))?;

    let engine = state.engine.clone();
    let wf_id = id.clone();
    let user_c12n = user.classification.clone();
    let (matched, updated) = tokio::task::spawn_blocking(move || {
        engine.run_workflow_retroactive_as(&wf_id, Some(&user_c12n))
    })
    .await
    .map_err(|e| ApiError::Internal(format!("Workflow retroactive run task panicked: {e}")))??;

    let _ = state.db().append_audit_log(
        &user.username,
        "workflow.run",
        &id,
        "success",
        json!({ "matched": matched, "updated": updated }),
    );
    ok(json!({
        "matched": matched,
        "updated": updated,
    }))
}
