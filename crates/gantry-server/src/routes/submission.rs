use axum::extract::{Path, Query, State};
use gantry_models::{SearchResult, Submission, SubmissionFull, SubmissionSummary};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::AuthUser;
use crate::error::{ApiError, ApiResult};
use crate::response::{ok, ApiJson};
use crate::state::AppState;

#[derive(Debug, Deserialize, Default)]
pub struct ListSubmissionsQuery {
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub offset: Option<u64>,
    #[serde(default)]
    pub rows: Option<u64>,
    #[serde(default)]
    pub sort: Option<String>,
}

/// `GET /api/v4/submission`
pub async fn list_submissions(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Query(params): Query<ListSubmissionsQuery>,
) -> ApiResult<ApiJson<SearchResult<Submission>>> {
    let q = params
        .query
        .as_deref()
        .or(params.q.as_deref())
        .unwrap_or("*");
    let offset = params.offset.unwrap_or(0);
    let rows = params.rows.unwrap_or(25).min(500);

    let res = state.db().search_submissions(
        q,
        offset,
        rows,
        params.sort.as_deref(),
        Some(&user.classification),
        Some(state.markings()),
    )?;
    ok(res)
}

/// `GET /api/v4/submission/{sid}`
pub async fn get_submission(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(sid): Path<String>,
) -> ApiResult<ApiJson<Submission>> {
    let sub = state
        .db()
        .get_submission(&sid)?
        .ok_or_else(|| ApiError::NotFound(format!("Submission '{sid}' not found")))?;
    state.ensure_accessible(&user, &sub.classification)?;
    ok(sub)
}

/// `GET /api/v4/submission/full/{sid}`
pub async fn get_submission_full(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(sid): Path<String>,
) -> ApiResult<ApiJson<SubmissionFull>> {
    let sub = state
        .db()
        .get_submission(&sid)?
        .ok_or_else(|| ApiError::NotFound(format!("Submission '{sid}' not found")))?;
    state.ensure_accessible(&user, &sub.classification)?;

    let full = state
        .engine
        .build_submission_full(&sid, Some(&user.classification))?
        .ok_or_else(|| ApiError::NotFound(format!("Submission '{sid}' not found")))?;
    ok(full)
}

/// `GET /api/v4/submission/tree/{sid}`
pub async fn get_submission_tree(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(sid): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let sub = state
        .db()
        .get_submission(&sid)?
        .ok_or_else(|| ApiError::NotFound(format!("Submission '{sid}' not found")))?;
    state.ensure_accessible(&user, &sub.classification)?;

    let tree = state
        .engine
        .build_file_tree(&sid, Some(&user.classification))?;
    let edges = state.db().get_submission_tree_edges(&sid)?;
    let supplementary: Vec<String> = edges
        .iter()
        .filter(|e| e.is_supplementary)
        .filter(|e| {
            state
                .db()
                .get_file(&e.sha256)
                .ok()
                .flatten()
                .is_none_or(|f| state.ensure_accessible(&user, &f.classification).is_ok())
        })
        .map(|e| e.sha256.clone())
        .collect();

    ok(json!({
        "tree": tree,
        "classification": sub.classification,
        "filtered": false,
        "partial": false,
        "supplementary": supplementary,
    }))
}

/// `GET /api/v4/submission/summary/{sid}`
pub async fn get_submission_summary(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(sid): Path<String>,
) -> ApiResult<ApiJson<SubmissionSummary>> {
    let sub = state
        .db()
        .get_submission(&sid)?
        .ok_or_else(|| ApiError::NotFound(format!("Submission '{sid}' not found")))?;
    state.ensure_accessible(&user, &sub.classification)?;

    let summary = state
        .engine
        .build_submission_summary(&sid, Some(&user.classification))?;
    ok(summary)
}

/// `POST /api/v4/submission/{sid}/resubmit`
pub async fn resubmit_submission(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(sid): Path<String>,
) -> ApiResult<ApiJson<Submission>> {
    let sub = state
        .db()
        .get_submission(&sid)?
        .ok_or_else(|| ApiError::NotFound(format!("Submission '{sid}' not found")))?;
    state.ensure_accessible(&user, &sub.classification)?;

    let next = state.engine.resubmit(&sid, &user.username).await?;
    ok(next)
}

/// `DELETE /api/v4/submission/{sid}`
pub async fn delete_submission(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(sid): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let sub = state
        .db()
        .get_submission(&sid)?
        .ok_or_else(|| ApiError::NotFound(format!("Submission '{sid}' not found")))?;
    state.ensure_accessible(&user, &sub.classification)?;

    if !user.is_admin && sub.params.submitter != user.username {
        return Err(ApiError::Forbidden(
            "Only administrators or the submission owner may delete a submission".to_string(),
        ));
    }

    state.db().delete_submission(&sid)?;
    ok(json!({ "success": true }))
}
