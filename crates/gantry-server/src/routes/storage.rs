//! Stores in the cloud whose files are scanned where they are.

use std::collections::BTreeMap;

use axum::extract::{Path, State};
use chrono::Utc;
use gantry_core::validate_mft_config;
use gantry_models::{ConnectorKind, StorageObject, StorageScan, StoreAction, User};
use gantry_store::{StorageObjectFilter, PUT_AWAY};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::audit_detail::with_changes;
use crate::auth::{AdminUser, AuthUser};
use crate::error::{ApiError, ApiResult};
use crate::request::{Json, Query};
use crate::response::{ok, ApiJson};
use crate::state::AppState;
use crate::storage_scan::{start, try_out};
use crate::turns::Turn;

const MAX_INTERVAL_MINUTES: u32 = 90 * 24 * 60;
const MAX_RESCAN_DAYS: u32 = 3650;
const MAX_ROWS: u64 = 500;
const WORDS: [&str; 6] = [
    "malicious",
    "spill",
    "suspicious",
    "not-scanned",
    "clean",
    PUT_AWAY,
];

/// A store, and how its files are.
#[derive(Debug, Serialize)]
pub struct StorageOverview {
    #[serde(flatten)]
    scan: StorageScan,
    is_running: bool,
    /// The files that the caller may see.
    files: u64,
    /// These by verdict. One with malware that is also a spill counts as both. Those that were moved,
    /// deleted, or removed by somebody else are only in `put-away`.
    counts: BTreeMap<String, u64>,
    /// Files with markings above the caller's clearance.
    withheld: u64,
}

fn bad(why: &str) -> ApiError {
    ApiError::BadRequest(why.to_string())
}

fn find(state: &AppState, user: &User, id: &str) -> ApiResult<StorageScan> {
    let missing = || ApiError::NotFound(format!("Storage scan '{id}' not found"));
    let scan = state.db().get_storage_scan(id)?.ok_or_else(missing)?;
    let may_see = state.ensure_accessible(user, &scan.classification);
    may_see.map_err(|_| missing())?;
    Ok(scan)
}

fn overview(state: &AppState, user: &User, mut scan: StorageScan) -> ApiResult<StorageOverview> {
    let mut counts: BTreeMap<String, u64> =
        WORDS.iter().map(|word| (word.to_string(), 0)).collect();
    let (mut files, mut withheld) = (0, 0);
    for of_marking in state.db().storage_object_counts(&scan.id)? {
        if state
            .ensure_accessible(user, &of_marking.classification)
            .is_err()
        {
            withheld += of_marking.files;
            continue;
        }
        files += of_marking.files;
        for (word, n) in of_marking.by_word {
            *counts.entry(word).or_default() += n;
        }
    }
    if !user.is_admin {
        scan.access_id = None;
        scan.secret_env = None;
    }
    if let Some(run) = &mut scan.run {
        run.resume = None;
    }
    Ok(StorageOverview {
        is_running: state.storage_scans.has(&scan.id),
        scan,
        files,
        counts,
        withheld,
    })
}

/// `GET /api/v4/storage` — The stores that the caller may see, and what was found in each.
pub async fn list_storage_scans(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
) -> ApiResult<ApiJson<Value>> {
    let mut items = Vec::new();
    for scan in state.db().list_storage_scans()? {
        if state.ensure_accessible(&user, &scan.classification).is_ok() {
            items.push(overview(&state, &user, scan)?);
        }
    }
    ok(json!({ "total": items.len(), "items": items }))
}

/// `GET /api/v4/storage/{id}` — One store.
pub async fn get_storage_scan(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<StorageOverview>> {
    let scan = find(&state, &user, &id)?;
    ok(overview(&state, &user, scan)?)
}

/// Bring settings into the form in which they are kept, or say what is wrong with them.
fn settled(state: &AppState, admin: &User, mut scan: StorageScan) -> ApiResult<StorageScan> {
    if !matches!(scan.kind, ConnectorKind::S3 | ConnectorKind::AzureBlob) {
        return Err(bad("kind must be 's3' or 'azure_blob'"));
    }
    for text in [
        &mut scan.name,
        &mut scan.endpoint,
        &mut scan.bucket,
        &mut scan.path,
        &mut scan.quarantine_path,
    ] {
        *text = text.trim().to_string();
        if text.len() > 512 || text.chars().any(char::is_control) {
            return Err(bad("A setting is too long, or has control characters"));
        }
    }
    for text in [&mut scan.region, &mut scan.access_id, &mut scan.secret_env] {
        let given = text.take().map(|t| t.trim().to_string());
        *text = given.filter(|t| !t.is_empty());
    }
    if scan.name.is_empty() {
        return Err(bad("name must not be empty"));
    }
    let is_plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '$');
    if scan.bucket.is_empty() || !scan.bucket.chars().all(is_plain) {
        return Err(bad("bucket must be the name of a bucket or container"));
    }
    if matches!(scan.bucket.as_str(), "." | "..") {
        return Err(bad("bucket must be the name of a bucket or container"));
    }
    scan.path = scan.path.trim_start_matches('/').to_string();
    scan.quarantine_path = scan.quarantine_path.trim_matches('/').to_string();
    if scan.quarantine_path.is_empty() || scan.quarantine_path.split('/').any(|p| p == "..") {
        return Err(bad("quarantine_path must be a folder in the store"));
    }
    if scan.is_put_away(&format!("{}/", scan.path.trim_end_matches('/'))) {
        return Err(bad(
            "Nothing would be scanned, because path is in quarantine_path",
        ));
    }
    if scan.on_spill == StoreAction::Delete {
        return Err(bad(
            "on_spill must be 'report' or 'quarantine', because nothing would be left to look into",
        ));
    }
    validate_mft_config(scan.kind, &scan.store()).map_err(|err| bad(&err.to_string()))?;
    scan.classification = state
        .markings()
        .normalize_classification(&scan.classification, true)?;
    state.ensure_accessible(admin, &scan.classification)?;
    scan.interval_minutes = scan.interval_minutes.min(MAX_INTERVAL_MINUTES);
    scan.rescan_days = scan.rescan_days.min(MAX_RESCAN_DAYS);
    scan.configured_by = Some(admin.username.clone());
    scan.updated_at = Utc::now();
    Ok(scan)
}

fn record(state: &AppState, who: &User, action: &str, id: &str, detail: Value) {
    let _ = state
        .db()
        .append_audit_log(&who.username, action, id, "success", detail);
}

/// `POST /api/v4/storage` — Add a store.
pub async fn add_storage_scan(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Json(scan): Json<StorageScan>,
) -> ApiResult<ApiJson<StorageOverview>> {
    let mut scan = settled(&state, &admin, scan)?;
    scan.id = format!("st-{}", &Uuid::new_v4().simple().to_string()[..12]);
    scan.run = None;
    state.db().put_storage_scan(&scan)?;
    let detail = json!({ "name": scan.name, "bucket": scan.bucket });
    let detail = with_changes(detail, None, &scan);
    record(&state, &admin, "storage.save", &scan.id, detail);
    ok(overview(&state, &admin, scan)?)
}

/// `PUT /api/v4/storage/{id}` — Change the settings of a store. What is not named gets its default.
pub async fn change_storage_scan(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(id): Path<String>,
    Json(scan): Json<StorageScan>,
) -> ApiResult<ApiJson<StorageOverview>> {
    let before = find(&state, &admin, &id)?;
    let mut scan = settled(&state, &admin, scan)?;
    let turn = Turn::take(&state.storage_scans, &id).ok_or_else(|| {
        let why = "This store is being scanned. Stop that first, then change the settings.";
        ApiError::Conflict(why.to_string())
    })?;
    scan.run = before.run.clone();
    scan.id = id.clone();
    if !scan.is_same_place(&before) {
        scan.run = None;
        state.db().clear_storage_objects(&scan.id)?;
    } else if scan.classification != before.classification {
        state.db().look_again_at_storage_objects(&scan.id, false)?;
    } else if (scan.on_malware, scan.on_spill) != (before.on_malware, before.on_spill) {
        state.db().look_again_at_storage_objects(&scan.id, true)?;
    }
    state.db().put_storage_scan(&scan)?;
    let without_run = |scan: &StorageScan| StorageScan {
        run: None,
        ..scan.clone()
    };
    let detail = json!({ "name": scan.name, "bucket": scan.bucket });
    let detail = with_changes(detail, Some(&without_run(&before)), &without_run(&scan));
    record(&state, &admin, "storage.save", &scan.id, detail);
    drop(turn);
    ok(overview(&state, &admin, scan)?)
}

/// `DELETE /api/v4/storage/{id}` — Forget a store and what was found in it. The files stay.
pub async fn delete_storage_scan(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let scan = find(&state, &admin, &id)?;
    state.storage_scans.stop(&id);
    state.db().delete_storage_scan(&id)?;
    let detail = json!({ "name": scan.name, "bucket": scan.bucket });
    record(&state, &admin, "storage.delete", &id, detail);
    ok(json!({ "deleted": true, "id": id }))
}

/// `POST /api/v4/storage/test` — Whether a store with these settings can be used, without saving them.
pub async fn test_storage_scan(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Json(scan): Json<StorageScan>,
) -> ApiResult<ApiJson<Value>> {
    let scan = settled(&state, &admin, scan)?;
    match try_out(&state, &scan).await {
        Ok(said) => ok(json!({ "ok": true, "files": said["files"] })),
        Err(err) => ok(json!({ "ok": false, "error": format!("{err:#}") })),
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct RunQuery {
    /// Scan files again that did not change.
    #[serde(default)]
    pub full: bool,
}

/// `POST /api/v4/storage/{id}/run` — Scan a store now.
pub async fn run_storage_scan(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(id): Path<String>,
    Query(query): Query<RunQuery>,
) -> ApiResult<ApiJson<StorageOverview>> {
    find(&state, &admin, &id)?;
    start(&state, &id, query.full)?;
    record(
        &state,
        &admin,
        "storage.run",
        &id,
        json!({ "full": query.full }),
    );
    let scan = find(&state, &admin, &id)?;
    ok(overview(&state, &admin, scan)?)
}

/// `POST /api/v4/storage/{id}/stop` — Stop scanning a store. The next run goes on from there.
pub async fn stop_storage_scan(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    find(&state, &admin, &id)?;
    if !state.storage_scans.stop(&id) {
        return Err(ApiError::Conflict(
            "This store is not being scanned".to_string(),
        ));
    }
    record(&state, &admin, "storage.stop", &id, json!({}));
    ok(json!({ "stopping": true, "id": id }))
}

#[derive(Debug, Default, Deserialize)]
pub struct ObjectsQuery {
    #[serde(default)]
    pub verdict: Option<String>,
    /// Part of a name.
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub offset: u64,
    #[serde(default)]
    pub rows: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct ObjectList {
    items: Vec<StorageObject>,
    total: u64,
    offset: u64,
    rows: u64,
    withheld: u64,
}

/// `GET /api/v4/storage/{id}/objects` — The files of a store and what was found, worst first.
pub async fn list_storage_objects(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
    Query(query): Query<ObjectsQuery>,
) -> ApiResult<ApiJson<ObjectList>> {
    find(&state, &user, &id)?;
    let verdict = query.verdict.as_deref().map(str::trim);
    let verdict = verdict.filter(|v| !v.is_empty());
    if verdict.is_some_and(|word| !WORDS.contains(&word)) {
        return Err(bad(&format!("verdict must be one of {}", WORDS.join(", "))));
    }
    let mut markings: Vec<String> = Vec::new();
    let mut withheld = 0;
    for of_marking in state.db().storage_object_counts(&id)? {
        match state.ensure_accessible(&user, &of_marking.classification) {
            Ok(()) => markings.push(of_marking.classification),
            Err(_) => withheld += of_marking.files,
        }
    }
    let text = query.q.as_deref().map(str::trim);
    let rows = query.rows.unwrap_or(50).clamp(1, MAX_ROWS);
    let filter = StorageObjectFilter {
        word: verdict,
        text: text.filter(|t| !t.is_empty()),
        offset: query.offset,
        rows,
    };
    let (items, total) = state.db().list_storage_objects(&id, &markings, &filter)?;
    ok(ObjectList {
        items,
        total,
        offset: query.offset,
        rows,
        withheld,
    })
}
