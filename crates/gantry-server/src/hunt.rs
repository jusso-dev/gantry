//! Searches with YARA rules through the files that Gantry still has.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use chrono::Utc;
use futures::{stream, StreamExt};
use gantry_models::{Hunt, HuntMatch, HuntRule, HuntString, User};
use gantry_services::{CompiledYaraRuleset, RuleMatch, YaraRule};
use gantry_store::{BlobStore, StoredFile};
use serde_json::json;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::turns::Turn;

/// Files that one hunt looks at.
const MOST_FILES: usize = 200_000;
/// Files that are read at the same time. Files that come in are more urgent, so this is not much.
const AT_ONCE: usize = 2;
/// Larger files are left out, so that one hunt cannot take all of the memory.
const MOST_BYTES: u64 = 64 * 1024 * 1024;
/// Matches that are kept with all details.
const MOST_MATCHES: usize = 500;
const MOST_STRINGS: usize = 5;
const SAVE_EVERY: Duration = Duration::from_secs(1);

/// Search the files that `user` may see. Only one hunt goes on at a time, because each reads everything.
pub(crate) fn start(
    state: &AppState,
    user: &User,
    rules: Vec<YaraRule>,
    rule: String,
    days: u32,
) -> ApiResult<Hunt> {
    let id = format!("hunt-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let turn = Turn::take_alone(&state.hunts, &id).ok_or_else(|| {
        let problem =
            "Another hunt is still going on. Try again when it is over. Whoever started it, \
            or an administrator, can stop it.";
        ApiError::Conflict(problem.to_string())
    })?;
    let shown = rules.iter().filter(|r| !r.is_private);
    let names: Vec<&str> = shown.map(|r| r.name.as_str()).collect();
    let hunt = Hunt {
        id,
        name: names.join(", ").chars().take(200).collect(),
        rule,
        days,
        by: user.username.clone(),
        started_at: Utc::now(),
        finished_at: None,
        is_stopped: false,
        error: None,
        files: 0,
        seen: 0,
        is_capped: false,
        gone: 0,
        unsure: 0,
        bytes: 0,
        found: 0,
        matches: Vec::new(),
    };
    state.db().put_hunt(&hunt)?;
    let (state, user, going) = (state.clone(), user.clone(), hunt.clone());
    tokio::spawn(async move { keep_record(&state, &user, rules, going, &turn).await });
    Ok(hunt)
}

async fn keep_record(
    state: &AppState,
    user: &User,
    rules: Vec<YaraRule>,
    mut hunt: Hunt,
    turn: &Turn,
) {
    let outcome = go_through(state, user, rules, &mut hunt, turn).await;
    hunt.finished_at = Some(Utc::now());
    hunt.is_stopped = turn.is_stopped();
    hunt.error = outcome.err().map(|err| format!("{err:#}"));
    if let Err(err) = state.db().update_hunt(&hunt) {
        tracing::warn!(hunt = %hunt.id, "could not keep what a hunt found: {err}");
    }
    let result = match (&hunt.error, hunt.is_stopped) {
        (Some(_), _) => "failure",
        (None, true) => "stopped",
        (None, false) => "success",
    };
    let detail = json!({ "seen": hunt.seen, "found": hunt.found, "error": hunt.error });
    let _ = state
        .db()
        .append_audit_log(&hunt.by, "hunt.end", &hunt.id, result, detail);
}

async fn go_through(
    state: &AppState,
    user: &User,
    rules: Vec<YaraRule>,
    hunt: &mut Hunt,
    turn: &Turn,
) -> Result<()> {
    let ruleset = tokio::task::spawn_blocking(move || CompiledYaraRuleset::compile(rules)).await?;
    let ruleset = Arc::new(ruleset);
    let since = Utc::now() - chrono::Duration::days(i64::from(hunt.days));
    let mut files = state.db().files_to_hunt(since, MOST_FILES)?;
    hunt.is_capped = files.len() == MOST_FILES;
    files.retain(|file| state.ensure_accessible(user, &file.classification).is_ok());
    let mut known = HashSet::new();
    files.retain(|file| known.insert(file.sha256.clone()));
    hunt.files = files.len() as u64;
    let work = files.into_iter().map(|file| {
        let ruleset = Arc::clone(&ruleset);
        async move {
            if turn.is_stopped() {
                return Ok(None);
            }
            look_at(state, &ruleset, file).await.map(Some)
        }
    });
    let mut results = stream::iter(work).buffered(AT_ONCE);
    let mut saved = Instant::now();
    while let Some(looked) = results.next().await {
        let looked: Option<Looked> = looked?;
        let Some(looked) = looked else {
            break;
        };
        hunt.seen += 1;
        match looked {
            Looked::Gone => hunt.gone += 1,
            Looked::NotRead => hunt.unsure += 1,
            Looked::Nothing { size, is_sure } => {
                hunt.bytes += size;
                hunt.unsure += u64::from(!is_sure);
            }
            Looked::Found(found) => {
                hunt.bytes += found.size;
                hunt.found += 1;
                if hunt.matches.len() < MOST_MATCHES {
                    hunt.matches.push(found);
                }
            }
        }
        if saved.elapsed() >= SAVE_EVERY {
            saved = Instant::now();
            // Without a record, nobody wants to know any more.
            if !state.db().update_hunt(hunt)? {
                break;
            }
        }
    }
    Ok(())
}

enum Looked {
    Gone,
    NotRead,
    Nothing { size: u64, is_sure: bool },
    Found(HuntMatch),
}

async fn look_at(
    state: &AppState,
    ruleset: &Arc<CompiledYaraRuleset>,
    file: StoredFile,
) -> Result<Looked> {
    // The clean-up can remove it any time.
    let Some(size) = state.filestore().size(&file.sha256).await? else {
        return Ok(Looked::Gone);
    };
    if size > MOST_BYTES {
        return Ok(Looked::NotRead);
    }
    let bytes = match state.filestore().get(&file.sha256).await {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Ok(Looked::Gone),
        // One damaged file must not end the hunt.
        Err(err) => {
            tracing::warn!(sha256 = %file.sha256, "a hunt could not read a file: {err}");
            return Ok(Looked::NotRead);
        }
    };
    let ruleset = Arc::clone(ruleset);
    let scan = tokio::task::spawn_blocking(move || ruleset.scan_and_doubts(&bytes));
    let (matches, doubts) = scan.await.context("a rule could not be applied")?;
    if matches.is_empty() {
        let is_sure = doubts.is_empty();
        return Ok(Looked::Nothing { size, is_sure });
    }
    Ok(Looked::Found(HuntMatch {
        name: file.name.unwrap_or_else(|| file.sha256.clone()),
        sha256: file.sha256,
        size,
        classification: file.classification,
        at: file.at,
        rules: matches.iter().map(in_short).collect(),
        sid: file.sid,
        transfer_id: file.transfer_id,
    }))
}

fn in_short(found: &RuleMatch) -> HuntRule {
    let strings = found.matches.iter().take(MOST_STRINGS);
    HuntRule {
        name: found.rule.name.clone(),
        strings: strings
            .map(|s| HuntString {
                id: s.id.clone(),
                offset: s.offset as u64,
                snippet: s.snippet.chars().take(120).collect(),
            })
            .collect(),
    }
}
