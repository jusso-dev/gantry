//! Searches with YARA rules through the files that Gantry still has.

use axum::extract::{Path, State};
use gantry_models::{Hunt, HuntMatch, QuarantineStatus};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::auth::CallerAuth;
use crate::error::{ApiError, ApiResult};
use crate::look_back::{went_out, WentOut};
use crate::request::{Json, Query};
use crate::response::{ok, ApiJson};
use crate::routes::signature::checked_yara;
use crate::routes::transfers::{caller_can_approve, caller_can_audit, can_see_transfer};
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
    /// How often what matched went out, on its own or in others. Only for those who may look back, and
    /// once the hunt is over.
    #[serde(skip_serializing_if = "Option::is_none")]
    went_out: Option<WentOut>,
    /// How the transfer stands that the file came with.
    #[serde(skip_serializing_if = "Option::is_none")]
    transfer_status: Option<QuarantineStatus>,
}

#[derive(Debug, Serialize)]
pub struct HuntAndMatches {
    #[serde(flatten)]
    overview: HuntOverview,
    items: Vec<Found>,
    /// Matches that the caller may not see.
    withheld: usize,
}

fn overview(state: &AppState, hunt: Hunt) -> HuntOverview {
    HuntOverview {
        is_running: state.hunts.has(&hunt.id),
        hunt,
    }
}

/// The rules and what they found are for whoever asked, and for administrators.
fn find(state: &AppState, caller: &CallerAuth, id: &str) -> ApiResult<Hunt> {
    let hunt = state.db().get_hunt(id)?;
    let sees_all = caller.is_effective_admin();
    let hunt = hunt.filter(|hunt| sees_all || hunt.by == caller.user.username);
    hunt.ok_or_else(|| ApiError::NotFound(format!("Hunt '{id}' not found")))
}

/// `POST /api/v4/hunt` — Look for files that match YARA rules, among those that the caller may see.
pub async fn start_hunt(
    State(state): State<AppState>,
    caller: CallerAuth,
    Json(request): Json<HuntRequest>,
) -> ApiResult<ApiJson<HuntOverview>> {
    let rules = checked_yara(&request.rule).await?;
    let days = request.days.clamp(1, MOST_DAYS);
    let hunt = crate::hunt::start(&state, &caller, rules, request.rule, days)?;
    let detail = json!({ "rules": hunt.name, "days": days });
    let _ = state.db().append_audit_log(
        &caller.user.username,
        "hunt.start",
        &hunt.id,
        "success",
        detail,
    );
    ok(overview(&state, hunt))
}

#[derive(Debug, Deserialize)]
pub struct HuntsQuery {
    /// Only the caller's own hunts, also for administrators.
    #[serde(default)]
    mine: bool,
}

/// `GET /api/v4/hunt` — The latest hunts of the caller, or of everybody for administrators.
pub async fn list_hunts(
    State(state): State<AppState>,
    caller: CallerAuth,
    Query(query): Query<HuntsQuery>,
) -> ApiResult<ApiJson<Value>> {
    let sees_all = caller.is_effective_admin() && !query.mine;
    let by = (!sees_all).then_some(caller.user.username.as_str());
    let hunts = state.db().list_hunts(by, MOST_LISTED)?;
    let items: Vec<HuntOverview> = hunts.into_iter().map(|h| overview(&state, h)).collect();
    ok(json!({ "total": items.len(), "items": items }))
}

/// `GET /api/v4/hunt/{id}` — A hunt, and what it has found so far.
pub async fn get_hunt(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<HuntAndMatches>> {
    let mut hunt = find(&state, &caller, &id)?;
    let is_reviewer = caller_can_approve(&caller) || caller_can_audit(&caller);
    let is_running = state.hunts.has(&hunt.id);
    let mut items = Vec::new();
    let mut withheld = 0;
    for file in std::mem::take(&mut hunt.matches) {
        // Rights may have changed since, and administrators open the hunts of others.
        let mut markings = vec![file.classification.clone()];
        if file.sid.is_some() {
            // Somebody may have submitted it with a higher one.
            let now = state.db().get_file(&file.sha256)?;
            markings.extend(now.map(|file| file.classification));
        }
        let mut markings = markings.iter();
        let is_cleared = markings.all(|m| state.ensure_accessible(&caller.user, m).is_ok());
        let transfer = match &file.transfer_id {
            Some(id) => state.db().get_quarantine_item(id)?,
            None => None,
        };
        let is_hidden = match &transfer {
            Some(item) => !can_see_transfer(&state, &caller, item),
            // Without the transfer, nobody can say who may see it.
            None => file.transfer_id.is_some(),
        };
        if !is_cleared || is_hidden {
            withheld += 1;
            continue;
        }
        let went_out = match is_reviewer && !is_running {
            true => Some(how_it_went_out(&state, &file)?),
            false => None,
        };
        items.push(Found {
            file,
            went_out,
            transfer_status: transfer.map(|item| item.status),
        });
    }
    ok(HuntAndMatches {
        overview: overview(&state, hunt),
        items,
        withheld,
    })
}

/// How the file went out, or the one in it that matched, if that is worse. An archive that was packed
/// again is another file, but may still have what matched in it.
fn how_it_went_out(state: &AppState, file: &HuntMatch) -> ApiResult<WentOut> {
    let mut hashes: Vec<&str> = file
        .rules
        .iter()
        .map(|rule| rule.inside_sha256.as_deref().unwrap_or(&file.sha256))
        .collect();
    hashes.sort_unstable();
    hashes.dedup();
    let mut worst = WentOut::default();
    for sha256 in hashes {
        let found = went_out(state.db(), sha256)?;
        let badness = |w: &WentOut| (w.with_it, w.unknown, w.without_it);
        if worst.sha256.is_empty() || badness(&found) > badness(&worst) {
            worst = found;
        }
    }
    Ok(worst)
}

/// `POST /api/v4/hunt/{id}/stop` — Stop a hunt. What it has found stays.
pub async fn stop_hunt(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    find(&state, &caller, &id)?;
    if !state.hunts.stop(&id) {
        return Err(ApiError::Conflict("This hunt is over".to_string()));
    }
    ok(json!({ "stopping": true, "id": id }))
}

/// `DELETE /api/v4/hunt/{id}` — Forget a hunt and what it found.
pub async fn delete_hunt(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let hunt = find(&state, &caller, &id)?;
    state.hunts.stop(&id);
    state.db().delete_hunt(&id)?;
    let detail = json!({ "rules": hunt.name });
    let _ =
        state
            .db()
            .append_audit_log(&caller.user.username, "hunt.delete", &id, "success", detail);
    ok(json!({ "deleted": true, "id": id }))
}
