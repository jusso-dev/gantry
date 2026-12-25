//! Bringing indicators from threat intelligence platforms (OpenCTI, MISP, TAXII 2.1) into the
//! badlist, when an administrator asks for it and by itself.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use chrono::Utc;
use gantry_core::SinkEvent;
use gantry_models::User;
use gantry_services::{fetch_tip_page, tip_source_name};
use gantry_services::{TipConnectorConfig, TipPage, TipResume, TipSyncSummary};
use serde_json::json;
use tokio::sync::{watch, Mutex};
use tokio::task::JoinHandle;
use tracing::{info, warn};

use crate::error::{ApiError, ApiResult};
use crate::routes::gatekeeper::{merge_imported_badlist_entry, settle_imported_classification};
use crate::routes::tip::load_tip_config;
use crate::state::AppState;

/// How often to look whether a platform is due.
const TICK: Duration = Duration::from_secs(60);
/// Indicators that one automatic sync takes before others get their turn.
const AUTOMATIC_MAX: usize = 20_000;
/// A platform that failed is not asked again before that, however short its interval is.
const RETRY_MINUTES: i64 = 5;
const MAX_LISTED_ERRORS: usize = 50;
const MAX_ERROR_CHARS: usize = 300;

/// Syncs one at a time, so that two cannot store different places to go on from.
static TURN: Mutex<()> = Mutex::const_new(());

/// Fetch what is new on the platform `id`, page by page, until there is nothing more, `max` objects
/// have been seen, or `time` is up. The next sync goes on from there. With `from_start`,
/// everything is fetched again.
pub(crate) async fn sync(
    state: &AppState,
    id: &str,
    user: &User,
    max: usize,
    time: Duration,
    from_start: bool,
) -> ApiResult<TipSyncSummary> {
    let _turn = TURN.lock().await;
    let (mut cfg, _) = load_tip_config(state, id)?;
    if !cfg.enabled {
        let why = format!("TIP connector '{}' is disabled", cfg.id);
        return Err(ApiError::BadRequest(why));
    }
    if from_start {
        cfg.last_sync_at = None;
        cfg.resume = None;
    }
    let mut summary = TipSyncSummary {
        connector_id: cfg.id.clone(),
        kind: cfg.kind,
        raw_objects_seen: 0,
        imported: 0,
        withdrawn: 0,
        skipped: 0,
        errors: Vec::new(),
        is_complete: false,
        synced_at: Utc::now(),
    };
    let started = Instant::now();
    let started_at = cfg.resume.as_ref().map_or(Utc::now(), |r| r.started_at);
    let outcome = loop {
        let cursor = cfg.resume.as_ref().map(|r| r.cursor.clone());
        let page = match fetch_tip_page(&cfg, cursor.as_deref()).await {
            Ok(page) => page,
            Err(err) => break Err(format!("{err:#}").chars().take(MAX_ERROR_CHARS).collect()),
        };
        let next = page.next.clone();
        store_page(state, user, &tip_source_name(&cfg), page, &mut summary);
        if next.is_some() && next == cursor {
            break Err("the platform sends the same page again and again".to_string());
        }
        summary.is_complete = next.is_none();
        cfg.resume = next.map(|cursor| TipResume { started_at, cursor });
        if summary.is_complete {
            cfg.last_sync_at = Some(started_at);
        }
        save_progress(state, &cfg, None)?;
        if summary.is_complete || summary.raw_objects_seen >= max || started.elapsed() >= time {
            break Ok(());
        }
    };
    let outcome: Result<(), String> = outcome;
    if let Err(why) = &outcome {
        save_progress(state, &cfg, Some(why))?;
    }

    let result = if outcome.is_ok() {
        "success"
    } else {
        "failure"
    };
    let detail = json!({
        "kind": cfg.kind.as_str(),
        "raw_objects_seen": summary.raw_objects_seen,
        "imported": summary.imported,
        "withdrawn": summary.withdrawn,
        "skipped": summary.skipped,
        "is_complete": summary.is_complete,
        "error": outcome.as_ref().err(),
    });
    let (who, action) = (&user.username, "intel.tip.sync");
    let _ = state
        .db()
        .append_audit_log(who, action, &cfg.id, result, detail.clone());
    let event = SinkEvent::from_audit(who, action, &cfg.id, result, &detail);
    state.engine.sinks().enqueue_event(&event);
    match outcome {
        Ok(()) => Ok(summary),
        Err(why) => Err(ApiError::BadRequest(format!("TIP sync failed: {why}"))),
    }
}

/// Keep where the sync got to. The rest of the settings may have been changed in the meantime.
fn save_progress(state: &AppState, cfg: &TipConnectorConfig, error: Option<&str>) -> ApiResult<()> {
    let (mut now, mut row) = load_tip_config(state, &cfg.id)?;
    if (&now.url, &now.collection_id, now.kind) != (&cfg.url, &cfg.collection_id, cfg.kind) {
        let why = "the connector was changed while it was syncing";
        return Err(ApiError::Conflict(why.to_string()));
    }
    now.last_sync_at = cfg.last_sync_at;
    now.resume = cfg.resume.clone();
    now.last_sync_error = error.map(str::to_string);
    row.config_json = serde_json::to_string(&now)?;
    state.db().put_tip_connector(&row)?;
    Ok(())
}

fn store_page(
    state: &AppState,
    user: &User,
    source: &str,
    page: TipPage,
    summary: &mut TipSyncSummary,
) {
    summary.raw_objects_seen += page.raw_objects_seen;
    summary.skipped += page.skipped;
    let mut errors = page.errors;
    for mut entry in page.entries {
        settle_imported_classification(state, &mut entry);
        let is_accessible = state.ensure_accessible(user, &entry.classification);
        if is_accessible.is_err() {
            summary.skipped += 1;
            continue;
        }
        // Merge rather than overwrite: an analyst may have raised the classification, disabled the
        // entry as a false positive, or added sources.
        let stored = merge_imported_badlist_entry(state, user, &entry)
            .and_then(|merged| Ok(state.db().put_badlist(&merged)?));
        match stored {
            Ok(()) => summary.imported += 1,
            Err(err) => {
                summary.skipped += 1;
                errors.push(format!("'{}' could not be stored: {err}", entry.id));
            }
        }
    }
    for id in page.withdrawn {
        match withdraw(state, source, &id) {
            Ok(true) => summary.withdrawn += 1,
            Ok(false) => {}
            Err(err) => errors.push(format!("'{id}' could not be taken off the badlist: {err}")),
        }
    }
    let room = MAX_LISTED_ERRORS.saturating_sub(summary.errors.len());
    summary.errors.extend(errors.into_iter().take(room));
}

/// Remove `source` from the badlist entry `id`, and the entry if nobody else vouches for it.
fn withdraw(state: &AppState, source: &str, id: &str) -> ApiResult<bool> {
    let Some(mut entry) = state.db().get_badlist(id)? else {
        return Ok(false);
    };
    let before = entry.sources.len();
    entry.sources.retain(|s| s.name != source);
    if entry.sources.len() == before {
        return Ok(false);
    }
    if entry.sources.is_empty() {
        state.db().delete_badlist(id)?;
    } else {
        entry.updated = Utc::now();
        state.db().put_badlist(&entry)?;
    }
    Ok(true)
}

/// Who an automatic sync acts for. They may see everything, because nobody reads what they fetch
/// without having the clearance for it.
fn automatic_user(state: &AppState) -> ApiResult<User> {
    Ok(serde_json::from_value(json!({
        "username": "system",
        "name": "Automatic sync",
        "classification": state.markings().restricted(),
        "created": Utc::now(),
    }))?)
}

/// Sync the platforms that have an interval until `shutdown`.
pub fn spawn_tip_sync(state: AppState, mut shutdown: watch::Receiver<bool>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut tried = HashMap::new();
        let mut ticker = tokio::time::interval(TICK);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return;
                    }
                }
                _ = async {
                    ticker.tick().await;
                    sync_due(&state, &mut tried).await;
                } => {}
            }
        }
    })
}

/// Sync every platform whose time has come. `tried` has when each was last asked.
pub async fn sync_due(state: &AppState, tried: &mut HashMap<String, chrono::DateTime<Utc>>) {
    let rows = match state.db().list_tip_connectors() {
        Ok(rows) => rows,
        Err(err) => return warn!("could not read the threat intelligence platforms: {err}"),
    };
    for row in rows {
        let Ok(cfg) = serde_json::from_str::<TipConnectorConfig>(&row.config_json) else {
            continue;
        };
        let interval = i64::from(cfg.sync_interval_minutes);
        let wait = match (&cfg.last_sync_error, &cfg.resume) {
            (Some(_), _) => interval.max(RETRY_MINUTES),
            // There is more to fetch.
            (None, Some(_)) => 0,
            (None, None) => interval,
        };
        let last = tried.get(&cfg.id).copied().max(cfg.last_sync_at);
        let due = last.map(|at| at + chrono::Duration::minutes(wait));
        if !cfg.enabled || interval == 0 || due.is_some_and(|due| due > Utc::now()) {
            continue;
        }
        tried.insert(cfg.id.clone(), Utc::now());
        let user = match automatic_user(state) {
            Ok(user) => user,
            Err(err) => return warn!("cannot sync by itself: {err}"),
        };
        let time = Duration::from_secs(10 * 60);
        match sync(state, &cfg.id, &user, AUTOMATIC_MAX, time, false).await {
            Ok(summary) => info!(
                platform = %cfg.id,
                imported = summary.imported,
                withdrawn = summary.withdrawn,
                is_complete = summary.is_complete,
                "synced threat intelligence"
            ),
            Err(err) => warn!(platform = %cfg.id, "threat intelligence was not synced: {err}"),
        }
    }
}
