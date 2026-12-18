use axum::extract::{Path, Query, State};
use axum::Json;
use chrono::{DateTime, Utc};
use gantry_models::{
    list_entry_id, BadlistEntry, ListEntryType, ListFileInfo, ListHashes, ListSource,
    SafelistEntry, SearchResult, SignatureEntry, TagEntry,
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::AuthUser;
use crate::error::{ApiError, ApiResult};
use crate::response::{ok, ApiJson};
use crate::state::AppState;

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

    let hashes = input.hashes.unwrap_or_default();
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

    let classification =
        state.normalize_and_check_classification(user, input.classification.as_deref())?;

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
            if src.name.trim().is_empty() || src.name == "analyst" {
                src.name = user.username.clone();
            }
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

    let res = state.db().search_badlist(
        q,
        offset,
        rows,
        params.sort.as_deref(),
        Some(&user.classification),
        Some(state.markings()),
    )?;
    ok(res)
}

/// `GET /api/v4/badlist/{id}`
pub async fn get_badlist(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<BadlistEntry>> {
    let entry = state
        .db()
        .get_badlist(&id)?
        .ok_or_else(|| ApiError::NotFound(format!("Badlist entry '{id}' not found")))?;
    state.ensure_accessible(&user, &entry.classification)?;
    ok(entry)
}

/// `POST /api/v4/badlist`
pub async fn add_badlist(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Json(input): Json<ListEntryInput>,
) -> ApiResult<ApiJson<Value>> {
    let resolved = resolve_entry_fields(&state, &user, input)?;
    let id = resolved.id;

    let now = Utc::now();
    let entry = if let Some(mut existing) = state.db().get_badlist(&id)? {
        state.ensure_accessible(&user, &existing.classification)?;
        existing.enabled = resolved.enabled;
        existing.updated = now;
        if resolved.expiry_ts.is_some() {
            existing.expiry_ts = resolved.expiry_ts;
        }
        for s in resolved.sources {
            if !existing.sources.contains(&s) {
                existing.sources.push(s);
            }
        }
        existing
    } else {
        BadlistEntry {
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
        }
    };

    state.db().put_badlist(&entry)?;
    ok(json!({
        "hash": id,
        "id": id,
        "success": true,
    }))
}

/// `PUT /api/v4/badlist/enable/{id}`
pub async fn enable_badlist(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
    Json(req): Json<EnableToggleRequest>,
) -> ApiResult<ApiJson<Value>> {
    let entry = state
        .db()
        .get_badlist(&id)?
        .ok_or_else(|| ApiError::NotFound(format!("Badlist entry '{id}' not found")))?;
    state.ensure_accessible(&user, &entry.classification)?;

    state.db().set_badlist_enabled(&id, req.enabled)?;
    ok(json!({ "success": true }))
}

/// `DELETE /api/v4/badlist/{id}`
pub async fn delete_badlist(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let entry = state
        .db()
        .get_badlist(&id)?
        .ok_or_else(|| ApiError::NotFound(format!("Badlist entry '{id}' not found")))?;
    state.ensure_accessible(&user, &entry.classification)?;

    state.db().delete_badlist(&id)?;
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

    let res = state.db().search_safelist(
        q,
        offset,
        rows,
        params.sort.as_deref(),
        Some(&user.classification),
        Some(state.markings()),
    )?;
    ok(res)
}

/// `GET /api/v4/safelist/{id}`
pub async fn get_safelist(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<SafelistEntry>> {
    let entry = state
        .db()
        .get_safelist(&id)?
        .ok_or_else(|| ApiError::NotFound(format!("Safelist entry '{id}' not found")))?;
    state.ensure_accessible(&user, &entry.classification)?;
    ok(entry)
}

/// `POST /api/v4/safelist`
pub async fn add_safelist(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Json(input): Json<ListEntryInput>,
) -> ApiResult<ApiJson<Value>> {
    let resolved = resolve_entry_fields(&state, &user, input)?;
    let id = resolved.id;

    let now = Utc::now();
    let entry = if let Some(mut existing) = state.db().get_safelist(&id)? {
        state.ensure_accessible(&user, &existing.classification)?;
        existing.enabled = resolved.enabled;
        existing.updated = now;
        if resolved.expiry_ts.is_some() {
            existing.expiry_ts = resolved.expiry_ts;
        }
        for s in resolved.sources {
            if !existing.sources.contains(&s) {
                existing.sources.push(s);
            }
        }
        existing
    } else {
        SafelistEntry {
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
        }
    };

    state.db().put_safelist(&entry)?;
    ok(json!({
        "hash": id,
        "id": id,
        "success": true,
    }))
}

/// `PUT /api/v4/safelist/enable/{id}`
pub async fn enable_safelist(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
    Json(req): Json<EnableToggleRequest>,
) -> ApiResult<ApiJson<Value>> {
    let entry = state
        .db()
        .get_safelist(&id)?
        .ok_or_else(|| ApiError::NotFound(format!("Safelist entry '{id}' not found")))?;
    state.ensure_accessible(&user, &entry.classification)?;

    state.db().set_safelist_enabled(&id, req.enabled)?;
    ok(json!({ "success": true }))
}

/// `DELETE /api/v4/safelist/{id}`
pub async fn delete_safelist(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let entry = state
        .db()
        .get_safelist(&id)?
        .ok_or_else(|| ApiError::NotFound(format!("Safelist entry '{id}' not found")))?;
    state.ensure_accessible(&user, &entry.classification)?;

    state.db().delete_safelist(&id)?;
    ok(json!({ "success": true }))
}
