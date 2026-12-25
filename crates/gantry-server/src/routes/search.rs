use std::collections::BTreeMap;

use axum::extract::{Path, State};
use gantry_models::SearchResult;
use gantry_store::search_fields_metadata;
use serde::Deserialize;
use serde_json::Value;

use crate::auth::AuthUser;
use crate::error::ApiResult;
use crate::request::Query;
use crate::response::{ok, ApiJson};
use crate::state::AppState;

#[derive(Debug, Deserialize, Default)]
pub struct SearchQuery {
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

/// `GET /api/v4/search/fields`
pub async fn search_fields(
    AuthUser(_user): AuthUser,
) -> ApiResult<ApiJson<BTreeMap<String, Vec<Value>>>> {
    ok(search_fields_metadata())
}

/// `GET /api/v4/search/{index}`
pub async fn search_index(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(index): Path<String>,
    Query(params): Query<SearchQuery>,
) -> ApiResult<ApiJson<SearchResult<Value>>> {
    let q = params
        .query
        .as_deref()
        .or(params.q.as_deref())
        .unwrap_or("*");
    let offset = params.offset.unwrap_or(0);
    let rows = params.rows.unwrap_or(25).min(500);

    let res = state.db().search_index(
        &index,
        q,
        offset,
        rows,
        params.sort.as_deref(),
        Some(&user.classification),
        Some(state.markings()),
    )?;
    ok(res)
}
