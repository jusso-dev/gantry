use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use axum::Json;
use bytes::Bytes;
use chrono::{Duration as ChronoDuration, Utc};
use gantry_core::{ExternalTask, ExternalTaskResult};
use gantry_models::{FileInfo, ServiceSpec};
use gantry_store::BlobStore;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::auth::WorkerAuth;
use crate::error::{ApiError, ApiResult};
use crate::response::{ok, ApiJson};
use crate::state::AppState;

const WORKER_LEASE_TTL: Duration = Duration::from_secs(900);
const MAX_WORKER_UPLOADS_PER_TASK: usize = 64;
const MAX_WORKER_UPLOAD_BYTES_PER_TASK: u64 = 128 * 1024 * 1024;
const MAX_NO_AUTH_UPLOADS_TRACKED: usize = 512;

#[derive(Debug, Clone)]
struct ActiveWorkerLease {
    sha256: String,
    #[allow(dead_code)]
    service_name: String,
    granted_at: Instant,
    uploaded_shas: HashSet<String>,
    uploaded_bytes: u64,
}

#[derive(Default)]
struct WorkerLeaseRegistry {
    leases: HashMap<String, ActiveWorkerLease>,
    no_auth_uploads: HashMap<String, Instant>,
}

impl WorkerLeaseRegistry {
    fn prune(&mut self, now: Instant) {
        self.leases
            .retain(|_, lease| now.duration_since(lease.granted_at) < WORKER_LEASE_TTL);
        self.no_auth_uploads
            .retain(|_, ts| now.duration_since(*ts) < WORKER_LEASE_TTL);
    }
}

fn worker_leases() -> &'static Mutex<WorkerLeaseRegistry> {
    static REGISTRY: OnceLock<Mutex<WorkerLeaseRegistry>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(WorkerLeaseRegistry::default()))
}

fn is_valid_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn extract_task_id_header(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-task-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn record_worker_lease(task: &ExternalTask) {
    let mut reg = worker_leases().lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    reg.prune(now);
    reg.leases.insert(
        task.task_id.clone(),
        ActiveWorkerLease {
            sha256: task.sha256.trim().to_ascii_lowercase(),
            service_name: task.service_name.clone(),
            granted_at: now,
            uploaded_shas: HashSet::new(),
            uploaded_bytes: 0,
        },
    );
}

fn remove_worker_lease(task_id: &str) {
    let mut reg = worker_leases().lock().unwrap_or_else(|e| e.into_inner());
    reg.leases.remove(task_id);
}

fn is_sha_authorized_for_download(task_id: Option<&str>, sha_lower: &str, no_auth: bool) -> bool {
    let mut reg = worker_leases().lock().unwrap_or_else(|e| e.into_inner());
    reg.prune(Instant::now());
    if let Some(tid) = task_id {
        if let Some(lease) = reg.leases.get(tid) {
            return lease.sha256 == sha_lower || lease.uploaded_shas.contains(sha_lower);
        }
        return false;
    }
    if reg
        .leases
        .values()
        .any(|l| l.sha256 == sha_lower || l.uploaded_shas.contains(sha_lower))
    {
        return true;
    }
    no_auth && reg.no_auth_uploads.contains_key(sha_lower)
}

fn authorize_and_record_upload(
    task_id: Option<&str>,
    sha_lower: &str,
    size: u64,
    no_auth: bool,
) -> ApiResult<()> {
    let mut reg = worker_leases().lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    reg.prune(now);

    if let Some(tid) = task_id {
        let Some(lease) = reg.leases.get_mut(tid) else {
            return Err(ApiError::Forbidden(format!(
                "Task '{tid}' is not an active external worker task"
            )));
        };
        if !lease.uploaded_shas.contains(sha_lower) {
            if lease.uploaded_shas.len() >= MAX_WORKER_UPLOADS_PER_TASK {
                return Err(ApiError::TooManyRequests(format!(
                    "External task exceeded maximum uploaded file count ({MAX_WORKER_UPLOADS_PER_TASK})"
                )));
            }
            if lease.uploaded_bytes.saturating_add(size) > MAX_WORKER_UPLOAD_BYTES_PER_TASK {
                return Err(ApiError::PayloadTooLarge(
                    "External task exceeded maximum uploaded artifact byte budget".to_string(),
                ));
            }
            lease.uploaded_bytes = lease.uploaded_bytes.saturating_add(size);
            lease.uploaded_shas.insert(sha_lower.to_string());
        }
        return Ok(());
    }

    if let Some(lease) = reg.leases.values_mut().next() {
        if !lease.uploaded_shas.contains(sha_lower) {
            if lease.uploaded_shas.len() >= MAX_WORKER_UPLOADS_PER_TASK {
                return Err(ApiError::TooManyRequests(format!(
                    "External task exceeded maximum uploaded file count ({MAX_WORKER_UPLOADS_PER_TASK})"
                )));
            }
            if lease.uploaded_bytes.saturating_add(size) > MAX_WORKER_UPLOAD_BYTES_PER_TASK {
                return Err(ApiError::PayloadTooLarge(
                    "External task exceeded maximum uploaded artifact byte budget".to_string(),
                ));
            }
            lease.uploaded_bytes = lease.uploaded_bytes.saturating_add(size);
            lease.uploaded_shas.insert(sha_lower.to_string());
        }
        return Ok(());
    }

    if no_auth {
        if reg.no_auth_uploads.len() >= MAX_NO_AUTH_UPLOADS_TRACKED {
            if let Some(oldest_key) = reg
                .no_auth_uploads
                .iter()
                .min_by_key(|(_, ts)| **ts)
                .map(|(k, _)| k.clone())
            {
                reg.no_auth_uploads.remove(&oldest_key);
            }
        }
        reg.no_auth_uploads.insert(sha_lower.to_string(), now);
        return Ok(());
    }

    Err(ApiError::Forbidden(
        "Uploading worker artifacts requires an active in-flight external task".to_string(),
    ))
}

fn task_lease_uploaded_or_input(task_id: &str, sha_lower: &str) -> bool {
    let mut reg = worker_leases().lock().unwrap_or_else(|e| e.into_inner());
    reg.prune(Instant::now());
    reg.leases
        .get(task_id)
        .is_some_and(|l| l.sha256 == sha_lower || l.uploaded_shas.contains(sha_lower))
}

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
    let before = state.engine.registry().get_spec(spec.name.trim())?;
    let registered = state.engine.registry().register_external(spec)?;
    // Workers register each time they start. Only something new is worth recording.
    if before.is_none_or(|before| before.version != registered.version) {
        let _ = state.db().append_audit_log(
            "external_worker",
            "service.register",
            &registered.name,
            "success",
            json!({
                "version": registered.version,
                "stage": registered.stage,
                "enabled": registered.enabled,
            }),
        );
    }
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
    // Reject unregistered, non-external, or disabled service names before touching
    // ExternalTaskQueue DashMaps (`X-514df4a74a`, `X-b7a66d0d15`).
    let Some(spec) = state.engine.registry().get_spec(svc)? else {
        return Err(ApiError::BadRequest(format!(
            "External service '{svc}' is not registered"
        )));
    };
    if !spec.is_external || !spec.enabled {
        return Err(ApiError::Forbidden(format!(
            "Service '{svc}' is not an enabled external service"
        )));
    }

    let secs = query.timeout.unwrap_or(5).min(30);
    let task = state
        .engine
        .external_queue()
        .poll_task(svc, Duration::from_secs(secs))
        .await;
    if let Some(ref dispatched) = task {
        record_worker_lease(dispatched);
    }
    ok(task)
}

/// `POST /api/v1/service/task` (WorkerAuth)
pub async fn complete_task(
    State(state): State<AppState>,
    _worker: WorkerAuth,
    Json(mut result): Json<ExternalTaskResult>,
) -> ApiResult<ApiJson<Value>> {
    let task_id = result.task_id.trim().to_string();
    if task_id.is_empty() {
        return Err(ApiError::BadRequest(
            "External task result must include 'task_id'".to_string(),
        ));
    }
    result.task_id = task_id.clone();

    // Validate all extracted and supplementary file SHA-256 digests and prevent
    // cross-classification reference disclosure (`X-ebc03fc231`).
    for ext in result
        .extracted
        .iter_mut()
        .chain(result.supplementary.iter_mut())
    {
        let sha_lower = ext.sha256.trim().to_ascii_lowercase();
        if !is_valid_sha256(&sha_lower) {
            return Err(ApiError::BadRequest(format!(
                "Invalid extracted/supplementary SHA-256 digest: '{}'",
                ext.sha256
            )));
        }
        if ext.name.trim().is_empty() || ext.name.len() > 512 || ext.name.contains('\0') {
            return Err(ApiError::BadRequest(
                "Extracted/supplementary file name must be non-empty, <= 512 bytes, and contain no NUL bytes".to_string(),
            ));
        }
        ext.sha256 = sha_lower.clone();

        if !state.filestore().exists(&sha_lower).await? {
            return Err(ApiError::BadRequest(format!(
                "Referenced extracted/supplementary blob '{sha_lower}' does not exist in filestore"
            )));
        }

        let uploaded_for_task = task_lease_uploaded_or_input(&task_id, &sha_lower);
        if let Some(fi) = state.db().get_file(&sha_lower)? {
            if state.is_restricted_classification(&fi.classification) {
                return Err(ApiError::Forbidden(
                    "External worker results cannot reference restricted classification files"
                        .to_string(),
                ));
            }
            if !uploaded_for_task && state.markings().enforce() {
                let is_unrestricted = state
                    .markings()
                    .is_accessible(state.markings().unrestricted(), &fi.classification)
                    .unwrap_or(false);
                if !is_unrestricted {
                    return Err(ApiError::Forbidden(
                        "External worker results cannot reference classified files not uploaded for this task"
                            .to_string(),
                    ));
                }
            }
        }
    }

    let accepted = state.engine.external_queue().complete_task(result)?;
    if accepted {
        remove_worker_lease(&task_id);
    }
    ok(json!({ "accepted": accepted }))
}

/// `GET /api/v1/service/file/{sha256}` (WorkerAuth)
pub async fn get_worker_file(
    State(state): State<AppState>,
    _worker: WorkerAuth,
    headers: HeaderMap,
    Path(sha256): Path<String>,
) -> ApiResult<Response> {
    let sha_lower = sha256.trim().to_ascii_lowercase();
    if !is_valid_sha256(&sha_lower) {
        return Err(ApiError::BadRequest(format!(
            "Invalid SHA-256 digest: '{sha256}'"
        )));
    }

    // Never allow external workers to download restricted (TLP:RED / TLP:AMBER+STRICT) files (`F-f5c7b4e31e`).
    if let Some(fi) = state.db().get_file(&sha_lower)? {
        if state.is_restricted_classification(&fi.classification) {
            let _ = state.db().append_audit_log(
                "external_worker",
                "worker.file.download.denied",
                &sha_lower,
                "denied",
                json!({ "reason": "restricted_classification", "classification": fi.classification }),
            );
            return Err(ApiError::Forbidden(
                "Restricted classification files cannot be exported to external workers"
                    .to_string(),
            ));
        }
    }

    // Require an active in-flight external task grant authorizing this digest (`F-f5c7b4e31e`).
    let task_id = extract_task_id_header(&headers);
    if !is_sha_authorized_for_download(task_id.as_deref(), &sha_lower, state.no_auth) {
        let _ = state.db().append_audit_log(
            "external_worker",
            "worker.file.download.denied",
            &sha_lower,
            "denied",
            json!({ "reason": "no_active_task_grant", "task_id": task_id }),
        );
        return Err(ApiError::Forbidden(
            "File is not authorized for any active external worker task".to_string(),
        ));
    }

    let Some(bytes) = state.filestore().get(&sha_lower).await? else {
        return Err(ApiError::NotFound(format!(
            "File blob '{sha_lower}' not found"
        )));
    };
    let _ = state.db().append_audit_log(
        "external_worker",
        "worker.file.download",
        &sha_lower,
        "success",
        json!({ "task_id": task_id, "bytes": bytes.len() }),
    );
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
    headers: HeaderMap,
    Path(sha256): Path<String>,
    body: Bytes,
) -> ApiResult<ApiJson<Value>> {
    let sha_lower = sha256.trim().to_ascii_lowercase();
    if !is_valid_sha256(&sha_lower) {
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

    // Scope uploads to an active in-flight task with per-task count & byte caps (`X-d9ff9cb38c`).
    let task_id = extract_task_id_header(&headers);
    authorize_and_record_upload(
        task_id.as_deref(),
        &sha_lower,
        body.len() as u64,
        state.no_auth,
    )?;

    state.filestore().put(&sha_lower, &body).await?;

    // Record a bounded-expiry FileInfo row so housekeeping reclaims uploaded worker blobs (`X-d9ff9cb38c`).
    let body_vec = body.to_vec();
    let ident = tokio::task::spawn_blocking(move || gantry_identify::identify_bytes(&body_vec))
        .await
        .map_err(|e| ApiError::Internal(format!("File identification task failed: {e}")))?;
    let now = Utc::now();
    let ttl_days = i64::from(
        state
            .engine
            .config()
            .default_submission_ttl_days
            .clamp(1, 30),
    );
    let file_info = FileInfo {
        sha256: sha_lower.clone(),
        sha1: ident.sha1,
        md5: ident.md5,
        ssdeep: ident.ssdeep,
        tlsh: None,
        size: ident.size,
        file_type: ident.file_type,
        mime: Some(ident.mime),
        magic: ident.magic,
        entropy: ident.entropy,
        ascii: ident.ascii,
        hex: ident.hex,
        seen_first: now,
        seen_last: now,
        seen_count: 1,
        classification: state.markings().unrestricted().to_string(),
        expiry_ts: Some(now + ChronoDuration::days(ttl_days)),
        is_section_image: false,
        is_supplementary: false,
        labels: Vec::new(),
        uri_info: None,
    };
    state
        .db()
        .save_or_freshen_file(&file_info, Some(state.markings()))?;

    ok(json!({
        "sha256": sha_lower,
        "size": body.len(),
        "success": true,
    }))
}
