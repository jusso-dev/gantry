use axum::extract::{Path, Query, State};
use axum::Json;
use chrono::Utc;
use gantry_models::{AlertPriority, AlertStatus, SearchResult, Workflow};
use gantry_store::{compile_query, ALERTS_SCHEMA};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::error::{ApiError, ApiResult};
use crate::response::{ok, ApiJson};
use crate::state::AppState;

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
    state.ensure_accessible(&user, &wf.classification)?;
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
    #[serde(default)]
    pub priority: Option<Value>,
    #[serde(default)]
    pub status: Option<Value>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub origin: Option<String>,
}

fn parse_optional_priority(val: Option<&Value>) -> ApiResult<Option<AlertPriority>> {
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.trim().is_empty() => Ok(None),
        Some(v) => Ok(Some(serde_json::from_value(v.clone())?)),
    }
}

fn parse_optional_status(val: Option<&Value>) -> ApiResult<Option<AlertStatus>> {
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.trim().is_empty() => Ok(None),
        Some(v) => Ok(Some(serde_json::from_value(v.clone())?)),
    }
}

/// `POST /api/v4/workflow`
pub async fn create_workflow(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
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
    let priority = parse_optional_priority(input.priority.as_ref())?;
    let status = parse_optional_status(input.status.as_ref())?;

    let workflow_id = input
        .workflow_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("wf-{}", Uuid::new_v4().simple()));

    if let Some(existing) = state.db().get_workflow(&workflow_id)? {
        state.ensure_accessible(&user, &existing.classification)?;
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
        edited_by: user.username,
        labels: input.labels.unwrap_or_default(),
        priority,
        status,
        enabled: input.enabled.unwrap_or(true),
        hit_count: 0,
        first_seen: None,
        last_seen: None,
        origin: input.origin,
    };

    state.db().put_workflow(&wf)?;
    ok(json!({ "workflow_id": workflow_id }))
}

/// `PUT /api/v4/workflow/{id}`
pub async fn update_workflow(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
    Json(input): Json<WorkflowInput>,
) -> ApiResult<ApiJson<Value>> {
    let mut wf = state
        .db()
        .get_workflow(&id)?
        .ok_or_else(|| ApiError::NotFound(format!("Workflow '{id}' not found")))?;
    state.ensure_accessible(&user, &wf.classification)?;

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
        wf.labels = labels;
    }
    if input.priority.is_some() {
        wf.priority = parse_optional_priority(input.priority.as_ref())?;
    }
    if input.status.is_some() {
        wf.status = parse_optional_status(input.status.as_ref())?;
    }
    if let Some(enabled) = input.enabled {
        wf.enabled = enabled;
    }
    if input.origin.is_some() {
        wf.origin = input.origin;
    }
    wf.last_edit = Utc::now();
    wf.edited_by = user.username;

    state.db().put_workflow(&wf)?;
    ok(json!({ "success": true }))
}

/// `DELETE /api/v4/workflow/{id}`
pub async fn delete_workflow(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let wf = state
        .db()
        .get_workflow(&id)?
        .ok_or_else(|| ApiError::NotFound(format!("Workflow '{id}' not found")))?;
    state.ensure_accessible(&user, &wf.classification)?;

    state.db().delete_workflow(&id)?;
    ok(json!({ "success": true }))
}

/// `POST /api/v4/workflow/{id}/run`
pub async fn run_workflow(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let wf = state
        .db()
        .get_workflow(&id)?
        .ok_or_else(|| ApiError::NotFound(format!("Workflow '{id}' not found")))?;
    state.ensure_accessible(&user, &wf.classification)?;

    let (matched, updated) = state
        .engine
        .run_workflow_retroactive_as(&id, Some(&user.classification))?;
    ok(json!({
        "matched": matched,
        "updated": updated,
    }))
}
