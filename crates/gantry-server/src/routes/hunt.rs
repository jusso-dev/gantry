//! Searches with YARA rules through the files that Gantry still has.

use axum::extract::{Path, State};
use gantry_models::{user_can_approve, user_can_audit, Hunt, HuntMatch, User};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::auth::AuthUser;
use crate::error::{ApiError, ApiResult};
use crate::request::Json;
use crate::response::{ok, ApiJson};
use crate::routes::signature::checked_yara;
use crate::state::AppState;

const MOST_DAYS: u32 = 3650;
const MOST_LISTED: usize = 50;

#[derive(Debug, Deserialize)]
pub struct HuntRequest {
    /// The source of one or more YARA rules.
    rule: String,
    /// Only files that came in the last days.
    #[serde(default = "default_days")]
    days: u32,
}

fn default_days() -> u32 {
    30
}

#[derive(Debug, Serialize)]
pub struct HuntOverview {
    #[serde(flatten)]
    hunt: Hunt,
    is_running: bool,
}

#[derive(Debug, Serialize)]
pub struct Found {
    #[serde(flatten)]
    file: HuntMatch,
    /// How often the file went out, on its own or in others. Only for those who may look back.
    #[serde(skip_serializing_if = "Option::is_none")]
    went_out: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct HuntAndMatches {
    #[serde(flatten)]
    overview: HuntOverview,
    items: Vec<Found>,
    /// Matches that are marked higher than the caller's clearance.
    withheld: usize,
}

fn overview(state: &AppState, hunt: Hunt) -> HuntOverview {
    HuntOverview {
        is_running: state.hunts.has(&hunt.id),
        hunt,
    }
}

/// The rules and what they found are for whoever asked, and for administrators.
fn find(state: &AppState, user: &User, id: &str) -> ApiResult<Hunt> {
    let hunt = state.db().get_hunt(id)?;
    let hunt = hunt.filter(|hunt| user.is_admin || hunt.by == user.username);
    hunt.ok_or_else(|| ApiError::NotFound(format!("Hunt '{id}' not found")))
}

/// `POST /api/v4/hunt` — Look for files that match YARA rules, among those that the caller may see.
pub async fn start_hunt(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Json(request): Json<HuntRequest>,
) -> ApiResult<ApiJson<HuntOverview>> {
    let rules = checked_yara(&request.rule).await?;
    let days = request.days.clamp(1, MOST_DAYS);
    let hunt = crate::hunt::start(&state, &user, rules, request.rule, days)?;
    let detail = json!({ "rules": hunt.name, "days": days });
    let _ = state
        .db()
        .append_audit_log(&user.username, "hunt.start", &hunt.id, "success", detail);
    ok(overview(&state, hunt))
}

/// `GET /api/v4/hunt` — The latest hunts of the caller, or of everybody for administrators.
pub async fn list_hunts(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
) -> ApiResult<ApiJson<Value>> {
    let by = (!user.is_admin).then_some(user.username.as_str());
    let hunts = state.db().list_hunts(by, MOST_LISTED)?;
    let items: Vec<HuntOverview> = hunts.into_iter().map(|h| overview(&state, h)).collect();
    ok(json!({ "total": items.len(), "items": items }))
}

/// `GET /api/v4/hunt/{id}` — A hunt, and what it has found so far.
pub async fn get_hunt(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<HuntAndMatches>> {
    let mut hunt = find(&state, &user, &id)?;
    let may_look_back = user_can_approve(&user) || user_can_audit(&user);
    let mut items = Vec::new();
    let mut withheld = 0;
    for file in std::mem::take(&mut hunt.matches) {
        if state
            .ensure_accessible(&user, &file.classification)
            .is_err()
        {
            withheld += 1;
            continue;
        }
        let went_out = match may_look_back {
            true => Some(state.db().times_it_went_out(&file.sha256)?),
            false => None,
        };
        items.push(Found { file, went_out });
    }
    ok(HuntAndMatches {
        overview: overview(&state, hunt),
        items,
        withheld,
    })
}

/// `POST /api/v4/hunt/{id}/stop` — Stop a hunt. What it has found stays.
pub async fn stop_hunt(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    find(&state, &user, &id)?;
    if !state.hunts.stop(&id) {
        return Err(ApiError::Conflict("This hunt is over".to_string()));
    }
    ok(json!({ "stopping": true, "id": id }))
}

/// `DELETE /api/v4/hunt/{id}` — Forget a hunt and what it found.
pub async fn delete_hunt(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let hunt = find(&state, &user, &id)?;
    state.hunts.stop(&id);
    state.db().delete_hunt(&id)?;
    let detail = json!({ "rules": hunt.name });
    let _ = state
        .db()
        .append_audit_log(&user.username, "hunt.delete", &id, "success", detail);
    ok(json!({ "deleted": true, "id": id }))
}
