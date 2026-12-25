use std::collections::BTreeSet;

use axum::extract::{Path, State};
use gantry_models::{SearchResult, Submission, SubmissionFull, SubmissionSummary};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::{AuthUser, CallerAuth};
use crate::error::{ApiError, ApiResult};
use crate::request::Query;
use crate::response::{ok, ApiJson};
use crate::state::{AppState, SecondFactorFor};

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
    let resource = format!("Submission '{sid}'");
    let sub = state
        .db()
        .get_submission(&sid)?
        .ok_or_else(|| ApiError::NotFound(format!("{resource} not found")))?;
    state.ensure_accessible_or_not_found(&user, &sub.classification, &resource)?;
    ok(sub)
}

/// `GET /api/v4/submission/full/{sid}`
pub async fn get_submission_full(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(sid): Path<String>,
) -> ApiResult<ApiJson<SubmissionFull>> {
    let resource = format!("Submission '{sid}'");
    let sub = state
        .db()
        .get_submission(&sid)?
        .ok_or_else(|| ApiError::NotFound(format!("{resource} not found")))?;
    state.ensure_accessible_or_not_found(&user, &sub.classification, &resource)?;

    let full = state
        .engine
        .build_submission_full(&sid, Some(&user.classification))?
        .ok_or_else(|| ApiError::NotFound(format!("{resource} not found")))?;
    ok(full)
}

/// `GET /api/v4/submission/tree/{sid}`
pub async fn get_submission_tree(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(sid): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let resource = format!("Submission '{sid}'");
    let sub = state
        .db()
        .get_submission(&sid)?
        .ok_or_else(|| ApiError::NotFound(format!("{resource} not found")))?;
    state.ensure_accessible_or_not_found(&user, &sub.classification, &resource)?;

    let tree = state
        .engine
        .build_file_tree(&sid, Some(&user.classification))?;
    let edges = state.db().get_submission_tree_edges(&sid)?;
    // Fail closed on supplementary file classification checks: propagate datastore errors and
    // include a supplementary hash only when the file row exists and is verified accessible (F-5725b79b4a).
    let mut supplementary = BTreeSet::new();
    for edge in edges.iter().filter(|e| e.is_supplementary) {
        if let Some(f) = state.db().get_file(&edge.sha256)? {
            if state.ensure_accessible(&user, &f.classification).is_ok() {
                supplementary.insert(edge.sha256.clone());
            }
        }
    }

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
    let resource = format!("Submission '{sid}'");
    let sub = state
        .db()
        .get_submission(&sid)?
        .ok_or_else(|| ApiError::NotFound(format!("{resource} not found")))?;
    state.ensure_accessible_or_not_found(&user, &sub.classification, &resource)?;

    let summary = state
        .engine
        .build_submission_summary(&sid, Some(&user.classification))?;
    ok(summary)
}

/// `POST /api/v4/submission/{sid}/resubmit`
pub async fn resubmit_submission(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(sid): Path<String>,
) -> ApiResult<ApiJson<Submission>> {
    let resource = format!("Submission '{sid}'");
    let sub = state
        .db()
        .get_submission(&sid)?
        .ok_or_else(|| ApiError::NotFound(format!("{resource} not found")))?;
    state.ensure_accessible_or_not_found(&caller.user, &sub.classification, &resource)?;

    let next = state
        .engine
        .resubmit_as(
            &sid,
            &caller.user.username,
            caller.is_effective_admin(),
            caller.user.groups.clone(),
        )
        .await?;
    ok(next)
}

/// `DELETE /api/v4/submission/{sid}`
pub async fn delete_submission(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(sid): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let resource = format!("Submission '{sid}'");
    let sub = state
        .db()
        .get_submission(&sid)?
        .ok_or_else(|| ApiError::NotFound(format!("{resource} not found")))?;
    state.ensure_accessible_or_not_found(&caller.user, &sub.classification, &resource)?;

    let is_owner = sub.params.submitter == caller.user.username;
    if !is_owner && !caller.is_effective_admin() {
        return Err(ApiError::Forbidden(
            "Only administrators or the submission owner may delete a submission".to_string(),
        ));
    }
    if !is_owner {
        state.ensure_second_factor(&caller, SecondFactorFor::Administration, &sid)?;
    }

    // Cancel any in-flight dispatcher task and remove the submission/alert atomically (X-8b85d60174).
    // Somebody who sent malware must not be able to remove it before it was looked into.
    let keep_evidence = !caller.is_effective_admin() || !state.has_second_factor(&caller)?;
    let deleted = state.engine.delete_submission(&sid, keep_evidence).await?;
    // Its alerts went with it, so this is all that is left to say what was there.
    let files: Vec<&str> = sub.files.iter().map(|f| f.sha256.as_str()).collect();
    let _ = state.db().append_audit_log(
        &caller.user.username,
        "submission.delete",
        &sid,
        "success",
        json!({
            "classification": sub.classification,
            "submitter": sub.params.submitter,
            "max_score": sub.max_score,
            "verdict": sub.verdict,
            "file_count": files.len(),
            "sha256": files.iter().take(50).collect::<Vec<_>>(),
            "files_deleted": deleted.deleted_files.len(),
            "files_kept": deleted.kept_files.len(),
        }),
    );
    ok(json!({
        "success": true,
        "files_deleted": deleted.deleted_files.len(),
        "files_kept": deleted.kept_files.len(),
    }))
}
