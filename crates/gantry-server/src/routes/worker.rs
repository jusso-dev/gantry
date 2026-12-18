use std::time::Duration;

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderValue, StatusCode};
use axum::response::Response;
use axum::Json;
use bytes::Bytes;
use gantry_core::{ExternalTask, ExternalTaskResult};
use gantry_models::ServiceSpec;
use gantry_store::BlobStore;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::auth::WorkerAuth;
use crate::error::{ApiError, ApiResult};
use crate::response::{ok, ApiJson};
use crate::state::AppState;

/// `PUT /api/v1/service/register` (WorkerAuth: `GANTRY_SERVICE_API_KEY` or Administrator)
pub async fn register_service(
    State(state): State<AppState>,
    _worker: WorkerAuth,
    Json(spec): Json<ServiceSpec>,
) -> ApiResult<ApiJson<ServiceSpec>> {
    if spec.name.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "External service manifest must include a non-empty 'name'".to_string(),
        ));
    }
    let registered = state.engine.registry().register_external(spec)?;
    ok(registered)
}

#[derive(Debug, Deserialize)]
pub struct PollTaskQuery {
    pub service: String,
    #[serde(default)]
    pub timeout: Option<u64>,
}

/// `GET /api/v1/service/task?service={name}&timeout={secs}` (WorkerAuth)
pub async fn poll_task(
    State(state): State<AppState>,
    _worker: WorkerAuth,
    Query(query): Query<PollTaskQuery>,
) -> ApiResult<ApiJson<Option<ExternalTask>>> {
    let svc = query.service.trim();
    if svc.is_empty() {
        return Err(ApiError::BadRequest(
            "Query parameter 'service' is required".to_string(),
        ));
    }
    let secs = query.timeout.unwrap_or(5).min(30);
    let task = state
        .engine
        .external_queue()
        .poll_task(svc, Duration::from_secs(secs))
        .await;
    ok(task)
}

/// `POST /api/v1/service/task` (WorkerAuth)
pub async fn complete_task(
    State(state): State<AppState>,
    _worker: WorkerAuth,
    Json(result): Json<ExternalTaskResult>,
) -> ApiResult<ApiJson<Value>> {
    if result.task_id.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "External task result must include 'task_id'".to_string(),
        ));
    }
    let accepted = state.engine.external_queue().complete_task(result)?;
    ok(json!({ "accepted": accepted }))
}

/// `GET /api/v1/service/file/{sha256}` (WorkerAuth)
pub async fn get_worker_file(
    State(state): State<AppState>,
    _worker: WorkerAuth,
    Path(sha256): Path<String>,
) -> ApiResult<Response> {
    let sha_lower = sha256.trim().to_ascii_lowercase();
    if sha_lower.len() != 64 || !sha_lower.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ApiError::BadRequest(format!(
            "Invalid SHA-256 digest: '{sha256}'"
        )));
    }
    let Some(bytes) = state.filestore().get(&sha_lower).await? else {
        return Err(ApiError::NotFound(format!(
            "File blob '{sha_lower}' not found"
        )));
    };
    let mut resp = Response::new(Body::from(bytes));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    Ok(resp)
}

/// `PUT /api/v1/service/file/{sha256}` (WorkerAuth)
pub async fn put_worker_file(
    State(state): State<AppState>,
    _worker: WorkerAuth,
    Path(sha256): Path<String>,
    body: Bytes,
) -> ApiResult<ApiJson<Value>> {
    let sha_lower = sha256.trim().to_ascii_lowercase();
    if sha_lower.len() != 64 || !sha_lower.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ApiError::BadRequest(format!(
            "Invalid SHA-256 digest: '{sha256}'"
        )));
    }
    let actual = hex::encode(Sha256::digest(&body));
    if actual != sha_lower {
        return Err(ApiError::BadRequest(format!(
            "Uploaded content SHA-256 ({actual}) does not match path ({sha_lower})"
        )));
    }

    state.filestore().put(&sha_lower, &body).await?;
    ok(json!({
        "sha256": sha_lower,
        "size": body.len(),
        "success": true,
    }))
}
