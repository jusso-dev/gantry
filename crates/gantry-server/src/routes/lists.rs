use axum::extract::{Path, State};
use chrono::{DateTime, Utc};
use gantry_models::{
    list_entry_id, BadlistEntry, ListEntryType, ListFileInfo, ListHashes, ListSource,
    SafelistEntry, SearchResult, SignatureEntry, TagEntry,
};
use gantry_store::{redact_list_sources, StoreError};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::{AdminUser, AuthUser};
use crate::error::{ApiError, ApiResult};
use crate::request::{Json, Query};
use crate::response::{ok, ApiJson};
use crate::state::AppState;

const MAX_INCOMING_SOURCES: usize = 32;
const MAX_TOTAL_SOURCES: usize = 64;
const MAX_REASONS_PER_SOURCE: usize = 32;
const MAX_REASON_LEN: usize = 512;
const MAX_SOURCE_NAME_LEN: usize = 128;

#[derive(Debug, Deserialize, Default)]
pub struct ListQuery {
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

/// Flexible badlist/safelist input DTO tolerating both `type` and `entry_type`
/// simultaneously (as sent by the React console).
#[derive(Debug, Deserialize)]
pub struct ListEntryInput {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub entry_type: Option<ListEntryType>,
    #[serde(rename = "type", default)]
    pub r#type: Option<ListEntryType>,
    #[serde(default)]
    pub hashes: Option<ListHashes>,
    #[serde(default)]
    pub tag: Option<TagEntry>,
    #[serde(default)]
    pub signature: Option<SignatureEntry>,
    #[serde(default)]
    pub file: Option<ListFileInfo>,
    #[serde(default)]
    pub classification: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub expiry_ts: Option<DateTime<Utc>>,
    #[serde(default)]
    pub sources: Vec<ListSource>,
}

#[derive(Debug, Deserialize)]
pub struct EnableToggleRequest {
    pub enabled: bool,
}

struct ResolvedListEntry {
    id: String,
    entry_type: ListEntryType,
    hashes: ListHashes,
    tag: Option<TagEntry>,
    signature: Option<SignatureEntry>,
    file: Option<ListFileInfo>,
    classification: String,
    enabled: bool,
    expiry_ts: Option<DateTime<Utc>>,
    sources: Vec<ListSource>,
}

fn resolve_entry_fields(
    state: &AppState,
    user: &gantry_models::User,
    input: ListEntryInput,
) -> ApiResult<ResolvedListEntry> {
    let entry_type = input.entry_type.or(input.r#type).unwrap_or_else(|| {
        if input.tag.is_some() {
            ListEntryType::Tag
        } else if input.signature.is_some() {
            ListEntryType::Signature
        } else {
            ListEntryType::File
        }
    });

    let hashes = checked_hashes(input.hashes.unwrap_or_default())?;
    let tag = input.tag;
    let signature = input.signature;

    match entry_type {
        ListEntryType::File => {
            let has_hash = hashes
                .sha256
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
                || hashes.sha1.as_deref().is_some_and(|s| !s.trim().is_empty())
                || hashes.md5.as_deref().is_some_and(|s| !s.trim().is_empty())
                || hashes
                    .ssdeep
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
                || hashes.tlsh.as_deref().is_some_and(|s| !s.trim().is_empty());
            if !has_hash {
                return Err(ApiError::BadRequest(
                    "File list entry must include at least one hash (sha256, sha1, md5, ssdeep, or tlsh)".to_string(),
                ));
            }
        }
        ListEntryType::Tag => {
            if tag
                .as_ref()
                .is_none_or(|t| t.tag_type.trim().is_empty() || t.value.trim().is_empty())
            {
                return Err(ApiError::BadRequest(
                    "Tag list entry must include non-empty tag.type and tag.value".to_string(),
                ));
            }
        }
        ListEntryType::Signature => {
            if signature.as_ref().is_none_or(|s| s.name.trim().is_empty()) {
                return Err(ApiError::BadRequest(
                    "Signature list entry must include non-empty signature.name".to_string(),
                ));
            }
        }
    }

    let type_str = match entry_type {
        ListEntryType::File => "file",
        ListEntryType::Tag => "tag",
        ListEntryType::Signature => "signature",
    };

    let id = input
        .id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            list_entry_id(
                type_str,
                Some(&hashes),
                tag.as_ref(),
                signature.as_ref().map(|s| s.name.as_str()),
            )
        });

    let mut classification =
        state.normalize_and_check_classification(user, input.classification.as_deref())?;

    if input.sources.len() > MAX_INCOMING_SOURCES {
        return Err(ApiError::BadRequest(format!(
            "Too many sources in request (maximum {MAX_INCOMING_SOURCES})"
        )));
    }

    let mut sources = input.sources;
    if sources.is_empty() {
        sources.push(ListSource {
            name: user.username.clone(),
            source_type: "user".to_string(),
            reason: vec!["Added via API".to_string()],
            classification: classification.clone(),
        });
    } else {
        for src in &mut sources {
            let trimmed_name = src.name.trim();
            if !user.is_admin || trimmed_name.is_empty() || trimmed_name == "analyst" {
                src.name = user.username.clone();
            } else if trimmed_name.len() > MAX_SOURCE_NAME_LEN {
                return Err(ApiError::BadRequest(format!(
                    "Source name exceeds maximum length of {MAX_SOURCE_NAME_LEN} bytes"
                )));
            } else {
                src.name = trimmed_name.to_string();
            }

            let trimmed_type = src.source_type.trim();
            if !user.is_admin || trimmed_type.is_empty() {
                src.source_type = "user".to_string();
            } else if matches!(trimmed_type, "user" | "external") {
                src.source_type = trimmed_type.to_string();
            } else {
                return Err(ApiError::BadRequest(format!(
                    "Invalid source_type '{trimmed_type}'; expected 'user' or 'external'"
                )));
            }

            if src.reason.len() > MAX_REASONS_PER_SOURCE {
                return Err(ApiError::BadRequest(format!(
                    "Source exceeds maximum of {MAX_REASONS_PER_SOURCE} reasons"
                )));
            }
            for reason in &mut src.reason {
                let r = reason.trim();
                if r.len() > MAX_REASON_LEN {
                    return Err(ApiError::BadRequest(format!(
                        "Source reason exceeds maximum length of {MAX_REASON_LEN} bytes"
                    )));
                }
                *reason = r.to_string();
            }
            src.reason.retain(|r| !r.is_empty());

            // Validate and normalize every source classification against caller clearance (`F-97ffeed9af`).
            let raw_src_c12n = src.classification.trim();
            let norm_src_c12n = if raw_src_c12n.is_empty() {
                classification.clone()
            } else {
                state.normalize_and_check_classification(user, Some(raw_src_c12n))?
            };
            src.classification = norm_src_c12n.clone();

            // Elevate outer entry classification to dominate every source classification (`X-fed00efb27`).
            classification = state
                .markings()
                .max_classification(&classification, &norm_src_c12n)?;
            state.ensure_accessible(user, &classification)?;
        }
    }

    Ok(ResolvedListEntry {
        id,
        entry_type,
        hashes,
        tag,
        signature,
        file: input.file,
        classification,
        enabled: input.enabled.unwrap_or(true),
        expiry_ts: input.expiry_ts,
        sources,
    })
}

/// Hashes without spaces around them, in lower case. One that cannot be right is refused, because
/// it would never match anything, and nobody would notice.
fn checked_hashes(mut hashes: ListHashes) -> ApiResult<ListHashes> {
    for (name, hash, digits) in [
        ("sha256", &mut hashes.sha256, 64),
        ("sha1", &mut hashes.sha1, 40),
        ("md5", &mut hashes.md5, 32),
    ] {
        let Some(value) = hash.take().map(|h| h.trim().to_ascii_lowercase()) else {
            continue;
        };
        if value.is_empty() {
            continue;
        }
        if value.len() != digits || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ApiError::BadRequest(format!(
                "This is not a {name} hash: it must have {digits} hexadecimal digits"
            )));
        }
        *hash = Some(value);
    }
    Ok(hashes)
}

fn elevate_merged_classification(
    state: &AppState,
    user: &gantry_models::User,
    existing_c12n: &str,
    incoming_c12n: &str,
    sources: &[ListSource],
) -> Result<String, StoreError> {
    let mut combined = state
        .markings()
        .max_classification(existing_c12n, incoming_c12n)
        .map_err(|e| StoreError::InvalidQuery(format!("Incompatible classifications: {e}")))?;
    for src in sources {
        if !src.classification.trim().is_empty() {
            combined = state
                .markings()
                .max_classification(&combined, &src.classification)
                .map_err(|e| {
                    StoreError::InvalidQuery(format!("Incompatible source classification: {e}"))
                })?;
        }
    }
    if state.ensure_accessible(user, &combined).is_err() {
        return Err(StoreError::NotFound(
            "List entry not accessible".to_string(),
        ));
    }
    Ok(combined)
}

// ============================================================================
// Badlist Endpoints
// ============================================================================

/// `GET /api/v4/badlist`
pub async fn list_badlist(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Query(params): Query<ListQuery>,
) -> ApiResult<ApiJson<SearchResult<BadlistEntry>>> {
    let q = params
        .query
        .as_deref()
        .or(params.q.as_deref())
        .unwrap_or("*");
    let offset = params.offset.unwrap_or(0);
    let rows = params.rows.unwrap_or(50).min(500);

    let mut res = state.db().search_badlist(
        q,
        offset,
        rows,
        params.sort.as_deref(),
        Some(&user.classification),
        Some(state.markings()),
    )?;
    for item in &mut res.items {
        redact_list_sources(&mut item.sources, &user.classification, state.markings());
    }
    ok(res)
}

/// `GET /api/v4/badlist/{id}`
pub async fn get_badlist(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<BadlistEntry>> {
    let mut entry = state
        .db()
        .get_badlist(&id)?
        .ok_or_else(|| ApiError::NotFound(format!("Badlist entry '{id}' not found")))?;
    state
        .ensure_accessible(&user, &entry.classification)
        .map_err(|_| ApiError::NotFound(format!("Badlist entry '{id}' not found")))?;
    redact_list_sources(&mut entry.sources, &user.classification, state.markings());
    ok(entry)
}

/// `POST /api/v4/badlist` (Admin only — `F-6cd41002f3`, atomic elevation `X-fed00efb27`)
pub async fn add_badlist(
    State(state): State<AppState>,
    AdminUser(user): AdminUser,
    Json(input): Json<ListEntryInput>,
) -> ApiResult<ApiJson<Value>> {
    let resolved = resolve_entry_fields(&state, &user, input)?;
    let id = resolved.id.clone();
    let now = Utc::now();

    let saved = state.db().upsert_badlist_atomic(&id, |existing_opt| {
        if let Some(mut existing) = existing_opt {
            if state
                .ensure_accessible(&user, &existing.classification)
                .is_err()
            {
                return Err(StoreError::NotFound(format!(
                    "Badlist entry '{id}' not found"
                )));
            }
            if existing.entry_type != resolved.entry_type {
                return Err(StoreError::InvalidQuery(
                    "Cannot merge badlist entry with mismatched entry_type".to_string(),
                ));
            }
            for s in resolved.sources {
                if !existing.sources.contains(&s) && existing.sources.len() < MAX_TOTAL_SOURCES {
                    existing.sources.push(s);
                }
            }
            existing.classification = elevate_merged_classification(
                &state,
                &user,
                &existing.classification,
                &resolved.classification,
                &existing.sources,
            )?;
            existing.enabled = resolved.enabled;
            existing.updated = now;
            if resolved.expiry_ts.is_some() {
                existing.expiry_ts = resolved.expiry_ts;
            }
            Ok(existing)
        } else {
            Ok(BadlistEntry {
                id: id.clone(),
                entry_type: resolved.entry_type,
                hashes: resolved.hashes,
                tag: resolved.tag,
                signature: resolved.signature,
                file: resolved.file,
                classification: resolved.classification,
                enabled: resolved.enabled,
                added: now,
                updated: now,
                expiry_ts: resolved.expiry_ts,
                sources: resolved.sources,
            })
        }
    })?;

    let _ = state.db().append_audit_log(
        &user.username,
        "badlist.upsert",
        &id,
        "success",
        json!({
            "classification": saved.classification,
            "enabled": saved.enabled,
            "entry_type": saved.entry_type,
            "tag": saved.tag,
            "signature": saved.signature,
        }),
    );
    ok(json!({
        "hash": id,
        "id": id,
        "success": true,
    }))
}

/// `PUT /api/v4/badlist/enable/{id}` (Admin only — `F-6cd41002f3`, atomic toggle `X-5488f151a1`)
pub async fn enable_badlist(
    State(state): State<AppState>,
    AdminUser(user): AdminUser,
    Path(id): Path<String>,
    Json(req): Json<EnableToggleRequest>,
) -> ApiResult<ApiJson<Value>> {
    match state.db().set_badlist_enabled_with_clearance(
        &id,
        req.enabled,
        &user.classification,
        state.markings(),
    )? {
        Some(true) => {
            let _ = state.db().append_audit_log(
                &user.username,
                "badlist.enable",
                &id,
                "success",
                json!({ "enabled": req.enabled }),
            );
            ok(json!({ "success": true }))
        }
        None | Some(false) => Err(ApiError::NotFound(format!(
            "Badlist entry '{id}' not found"
        ))),
    }
}

/// `DELETE /api/v4/badlist/{id}` (Admin only — `F-6cd41002f3`)
pub async fn delete_badlist(
    State(state): State<AppState>,
    AdminUser(user): AdminUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let entry = state
        .db()
        .get_badlist(&id)?
        .ok_or_else(|| ApiError::NotFound(format!("Badlist entry '{id}' not found")))?;
    state
        .ensure_accessible(&user, &entry.classification)
        .map_err(|_| ApiError::NotFound(format!("Badlist entry '{id}' not found")))?;

    state.db().delete_badlist(&id)?;
    let _ =
        state
            .db()
            .append_audit_log(&user.username, "badlist.delete", &id, "success", json!({}));
    ok(json!({ "success": true }))
}

// ============================================================================
// Safelist Endpoints
// ============================================================================

/// `GET /api/v4/safelist`
pub async fn list_safelist(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Query(params): Query<ListQuery>,
) -> ApiResult<ApiJson<SearchResult<SafelistEntry>>> {
    let q = params
        .query
        .as_deref()
        .or(params.q.as_deref())
        .unwrap_or("*");
    let offset = params.offset.unwrap_or(0);
    let rows = params.rows.unwrap_or(50).min(500);

    let mut res = state.db().search_safelist(
        q,
        offset,
        rows,
        params.sort.as_deref(),
        Some(&user.classification),
        Some(state.markings()),
    )?;
    for item in &mut res.items {
        redact_list_sources(&mut item.sources, &user.classification, state.markings());
    }
    ok(res)
}

/// `GET /api/v4/safelist/{id}`
pub async fn get_safelist(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<SafelistEntry>> {
    let mut entry = state
        .db()
        .get_safelist(&id)?
        .ok_or_else(|| ApiError::NotFound(format!("Safelist entry '{id}' not found")))?;
    state
        .ensure_accessible(&user, &entry.classification)
        .map_err(|_| ApiError::NotFound(format!("Safelist entry '{id}' not found")))?;
    redact_list_sources(&mut entry.sources, &user.classification, state.markings());
    ok(entry)
}

/// `POST /api/v4/safelist` (Admin only — `F-6cd41002f3`, atomic elevation `X-fed00efb27`)
pub async fn add_safelist(
    State(state): State<AppState>,
    AdminUser(user): AdminUser,
    Json(input): Json<ListEntryInput>,
) -> ApiResult<ApiJson<Value>> {
    let resolved = resolve_entry_fields(&state, &user, input)?;
    let id = resolved.id.clone();
    let now = Utc::now();

    let saved = state.db().upsert_safelist_atomic(&id, |existing_opt| {
        if let Some(mut existing) = existing_opt {
            if state
                .ensure_accessible(&user, &existing.classification)
                .is_err()
            {
                return Err(StoreError::NotFound(format!(
                    "Safelist entry '{id}' not found"
                )));
            }
            if existing.entry_type != resolved.entry_type {
                return Err(StoreError::InvalidQuery(
                    "Cannot merge safelist entry with mismatched entry_type".to_string(),
                ));
            }
            for s in resolved.sources {
                if !existing.sources.contains(&s) && existing.sources.len() < MAX_TOTAL_SOURCES {
                    existing.sources.push(s);
                }
            }
            existing.classification = elevate_merged_classification(
                &state,
                &user,
                &existing.classification,
                &resolved.classification,
                &existing.sources,
            )?;
            existing.enabled = resolved.enabled;
            existing.updated = now;
            if resolved.expiry_ts.is_some() {
                existing.expiry_ts = resolved.expiry_ts;
            }
            Ok(existing)
        } else {
            Ok(SafelistEntry {
                id: id.clone(),
                entry_type: resolved.entry_type,
                hashes: resolved.hashes,
                tag: resolved.tag,
                signature: resolved.signature,
                file: resolved.file,
                classification: resolved.classification,
                enabled: resolved.enabled,
                added: now,
                updated: now,
                expiry_ts: resolved.expiry_ts,
                sources: resolved.sources,
            })
        }
    })?;

    let _ = state.db().append_audit_log(
        &user.username,
        "safelist.upsert",
        &id,
        "success",
        json!({
            "classification": saved.classification,
            "enabled": saved.enabled,
            "entry_type": saved.entry_type,
            "tag": saved.tag,
            "signature": saved.signature,
        }),
    );
    ok(json!({
        "hash": id,
        "id": id,
        "success": true,
    }))
}

/// `PUT /api/v4/safelist/enable/{id}` (Admin only — `F-6cd41002f3`, atomic toggle `X-5488f151a1`)
pub async fn enable_safelist(
    State(state): State<AppState>,
    AdminUser(user): AdminUser,
    Path(id): Path<String>,
    Json(req): Json<EnableToggleRequest>,
) -> ApiResult<ApiJson<Value>> {
    match state.db().set_safelist_enabled_with_clearance(
        &id,
        req.enabled,
        &user.classification,
        state.markings(),
    )? {
        Some(true) => {
            let _ = state.db().append_audit_log(
                &user.username,
                "safelist.enable",
                &id,
                "success",
                json!({ "enabled": req.enabled }),
            );
            ok(json!({ "success": true }))
        }
        None | Some(false) => Err(ApiError::NotFound(format!(
            "Safelist entry '{id}' not found"
        ))),
    }
}

/// `DELETE /api/v4/safelist/{id}` (Admin only — `F-6cd41002f3`)
pub async fn delete_safelist(
    State(state): State<AppState>,
    AdminUser(user): AdminUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let entry = state
        .db()
        .get_safelist(&id)?
        .ok_or_else(|| ApiError::NotFound(format!("Safelist entry '{id}' not found")))?;
    state
        .ensure_accessible(&user, &entry.classification)
        .map_err(|_| ApiError::NotFound(format!("Safelist entry '{id}' not found")))?;

    state.db().delete_safelist(&id)?;
    let _ =
        state
            .db()
            .append_audit_log(&user.username, "safelist.delete", &id, "success", json!({}));
    ok(json!({ "success": true }))
}
