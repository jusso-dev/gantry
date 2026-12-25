use axum::extract::{Path, State};
use gantry_models::{Heuristic, SearchResult};
use serde::Deserialize;

use crate::auth::AuthUser;
use crate::error::{ApiError, ApiResult};
use crate::request::Query;
use crate::response::{ok, ApiJson};
use crate::state::AppState;

#[derive(Debug, Deserialize, Default)]
pub struct ListHeuristicsQuery {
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

/// `GET /api/v4/heuristic`
pub async fn list_heuristics(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Query(params): Query<ListHeuristicsQuery>,
) -> ApiResult<ApiJson<SearchResult<Heuristic>>> {
    let q = params
        .query
        .as_deref()
        .or(params.q.as_deref())
        .unwrap_or("*");
    let offset = params.offset.unwrap_or(0);
    let rows = params.rows.unwrap_or(100).min(500);

    let res = state.db().search_heuristics(
        q,
        offset,
        rows,
        params.sort.as_deref(),
        Some(&user.classification),
        Some(state.markings()),
    )?;
    ok(res)
}

/// `GET /api/v4/heuristic/{id}`
pub async fn get_heuristic(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Heuristic>> {
    let heur = state
        .db()
        .get_heuristic(&id)?
        .ok_or_else(|| ApiError::NotFound(format!("Heuristic '{id}' not found")))?;
    state.ensure_accessible_or_not_found(
        &user,
        &heur.classification,
        &format!("Heuristic '{id}'"),
    )?;
    ok(heur)
}
