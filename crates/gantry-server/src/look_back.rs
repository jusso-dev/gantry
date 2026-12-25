//! Tells people if a file that went out through Gantry turns out to be malicious later.

use std::time::Duration;

use chrono::Utc;
use gantry_core::{ReleaseScan, SinkEvent};
use gantry_models::{
    AnalysisResult, ContainedFile, LookBackFinding, LookBackReason, Passage, ResultSection,
};
use gantry_store::{Datastore, LookBackMatch, StoreResult};
use serde_json::json;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::warn;
use uuid::Uuid;

use crate::state::AppState;

const TICK: Duration = Duration::from_secs(15);
/// How much of what has become known as malicious is looked for in one go.
const AT_ONCE: usize = 5000;
pub const DEFAULT_LOOK_BACK_DAYS: u32 = 365;
const ACTOR: &str = "look-back";

/// Remember what is in a file that may go out. Whether it does is up to others.
pub(crate) fn note_contents(state: &AppState, sha256: &str, scan: &ReleaseScan) {
    keep_contents(state.db(), sha256, &scan.contents);
}

fn keep_contents(db: &Datastore, sha256: &str, contents: &[ContainedFile]) {
    if contents.is_empty() {
        return;
    }
    if let Err(err) = db.note_contents(sha256, contents) {
        warn!("cannot remember what is in a file, so it may not be found later: {err}");
    }
}

/// Remember that a file went out, and what is in it.
pub(crate) fn note_passage(db: &Datastore, passage: Passage, contents: &[ContainedFile]) {
    keep_contents(db, &passage.sha256, contents);
    if let Err(err) = db.add_passage(&passage) {
        warn!("cannot remember a file that went out, so it may not be found later: {err}");
    }
}

/// See whether anything that went out has become known as malicious, until `shutdown`.
pub fn spawn_look_back(state: AppState, mut shutdown: watch::Receiver<bool>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(TICK);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return;
                    }
                }
                _ = ticker.tick() => {
                    let state = state.clone();
                    // A large feed takes a while.
                    let looked = tokio::task::spawn_blocking(move || look_back(&state)).await;
                    if let Ok(Err(err)) = looked {
                        warn!("could not look back at what went out: {err}");
                    }
                }
            }
        }
    })
}

/// Look for everything that has become known as malicious since the last time. Returns how many files
/// were found.
pub fn look_back(state: &AppState) -> StoreResult<usize> {
    let mut found = 0;
    loop {
        let (matches, more) = state.db().look_back(AT_ONCE)?;
        for found_file in matches {
            found += usize::from(report(state, found_file)?);
        }
        if !more {
            break;
        }
    }
    let kept = chrono::Duration::days(i64::from(state.look_back_days));
    state.db().forget_passages(Utc::now() - kept)?;
    Ok(found)
}

/// Keep a finding, and say so in the audit log and to the SIEM. `false` if it was known before.
fn report(state: &AppState, found: LookBackMatch) -> StoreResult<bool> {
    let (passages, times) = state.db().passages_of(&found.outer_sha256, 1000)?;
    let (why, marking) = explain(state, &found.reason)?;
    let markings = state.markings();
    let mut classification = marking;
    for passage in &passages {
        let highest = markings.max_classification(&classification, &passage.classification);
        classification = highest.unwrap_or_else(|_| markings.restricted().to_string());
    }
    let is_cleaned = passages
        .iter()
        .all(|passage| passage.clean_sha256.is_some())
        && passages
            .iter()
            .all(|p| p.clean_sha256.as_ref() != Some(&found.sha256));
    let finding = LookBackFinding {
        id: format!("lb-{}", &Uuid::new_v4().simple().to_string()[..12]),
        outer_name: passages
            .first()
            .map_or_else(|| found.name.clone(), |p| p.name.clone()),
        outer_sha256: found.outer_sha256,
        sha256: found.sha256,
        name: found.name,
        reason: found.reason,
        why,
        found_at: Utc::now(),
        classification,
        closed_at: None,
        closed_by: None,
        note: None,
    };
    if !state.db().add_look_back_finding(&finding)? {
        return Ok(false);
    }
    // The names can say more than everybody with access to the SIEM may know.
    let detail = json!({
        "sha256": finding.sha256,
        "outer_sha256": finding.outer_sha256,
        "times": times,
        "only_cleaned_copies": is_cleaned,
        "reason": finding.reason,
    });
    let mut event =
        SinkEvent::from_audit(ACTOR, "lookback.finding", &finding.id, "malicious", &detail);
    event.score = if is_cleaned { 500 } else { 1000 };
    event.sha256.clone_from(&finding.sha256);
    state.engine.sinks().enqueue_event(&event);
    let _ =
        state
            .db()
            .append_audit_log(ACTOR, "lookback.finding", &finding.id, "malicious", detail);
    Ok(true)
}

/// Why a file counts as malicious, in words, and the marking of whoever says so.
fn explain(state: &AppState, reason: &LookBackReason) -> StoreResult<(String, String)> {
    let nobody = || state.markings().unrestricted().to_string();
    if reason.kind == "badlist" {
        let Some(entry) = state.db().get_badlist(&reason.reference)? else {
            return Ok(("It is on the badlist".to_string(), nobody()));
        };
        let mut said: Vec<String> = Vec::new();
        for source in &entry.sources {
            let why = source.reason.join(", ");
            said.push(match why.is_empty() {
                true => source.name.clone(),
                false => format!("{} says {why}", source.name),
            });
        }
        let said = said.join("; ");
        let why = match said.is_empty() {
            true => "It is on the badlist".to_string(),
            false => format!("On the badlist: {said}"),
        };
        return Ok((shortened(&why), entry.classification));
    }
    let Some(result) = state.db().get_result(&reason.reference)? else {
        return Ok((
            "A later scan found it to be malicious".to_string(),
            nobody(),
        ));
    };
    let what = worst(&result).unwrap_or_else(|| "malicious".to_string());
    let why = format!("A later scan with {} found: {what}", result.service_name);
    Ok((shortened(&why), result.classification))
}

/// The name of the heuristic that gave the most points.
fn worst(result: &AnalysisResult) -> Option<String> {
    let mut all: Vec<&ResultSection> = result.sections.iter().collect();
    let mut best: Option<(i32, &str)> = None;
    while let Some(section) = all.pop() {
        if let Some(h) = &section.heuristic {
            if best.is_none_or(|(score, _)| h.score > score) {
                best = Some((h.score, &h.name));
            }
        }
        all.extend(section.subsections.iter());
    }
    best.map(|(_, name)| name.to_string())
}

fn shortened(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(300).collect()
}
