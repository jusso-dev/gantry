//! Searches with YARA rules through the files that Gantry still has.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use chrono::Utc;
use futures::{stream, StreamExt};
use gantry_models::{Hunt, HuntMatch, HuntRule, HuntString};
use gantry_services::{files_inside, CompiledYaraRuleset, RuleMatch, StringMatch, YaraRule};
use gantry_store::{BlobStore, StoreResult, StoredFile};
use serde_json::json;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::auth::CallerAuth;
use crate::error::{ApiError, ApiResult};
use crate::routes::transfers::can_see_transfer;
use crate::state::AppState;
use crate::turns::Turn;

/// Files that one hunt looks at.
const MOST_FILES: usize = 200_000;
/// Files that are read at the same time. Files that come in are more urgent, so this is not much.
const AT_ONCE: usize = 2;
/// Larger files are left out, so that one hunt cannot take all of the memory.
const MOST_BYTES: u64 = 128 * 1024 * 1024;
/// How far to look into a file: how deep, at how many files, and for how long.
const DEEPEST: usize = 5;
const MOST_INSIDE: usize = 2000;
const LONGEST: Duration = Duration::from_secs(60);
/// Matches that are kept with all details.
const MOST_MATCHES: usize = 500;
const MOST_STRINGS: usize = 5;
const MOST_RULES: usize = 20;
/// Bytes of a match that are quoted, and before and after it.
const MOST_SHOWN: usize = 120;
const AROUND: usize = 40;
const SAVE_EVERY: Duration = Duration::from_secs(1);

/// Search the files that `caller` may see. Only one hunt goes on at a time, because each reads everything.
pub(crate) fn start(
    state: &AppState,
    caller: &CallerAuth,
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
        by: caller.user.username.clone(),
        started_at: Utc::now(),
        finished_at: None,
        is_stopped: false,
        error: None,
        files: 0,
        seen: 0,
        is_capped: false,
        gone: 0,
        unread: 0,
        unsure: 0,
        bytes: 0,
        found: 0,
        matches: Vec::new(),
    };
    state.db().put_hunt(&hunt)?;
    let (state, caller, going) = (state.clone(), caller.clone(), hunt.clone());
    tokio::spawn(async move { keep_record(&state, &caller, rules, going, &turn).await });
    Ok(hunt)
}

async fn keep_record(
    state: &AppState,
    caller: &CallerAuth,
    rules: Vec<YaraRule>,
    mut hunt: Hunt,
    turn: &Turn,
) {
    let outcome = go_through(state, caller, rules, &mut hunt, turn).await;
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
    caller: &CallerAuth,
    rules: Vec<YaraRule>,
    hunt: &mut Hunt,
    turn: &Turn,
) -> Result<()> {
    let ruleset = tokio::task::spawn_blocking(move || CompiledYaraRuleset::compile(rules)).await?;
    let ruleset = Arc::new(ruleset);
    let (files, is_capped) = {
        let (state, caller, days) = (state.clone(), caller.clone(), hunt.days);
        tokio::task::spawn_blocking(move || files_for(&state, &caller, days)).await??
    };
    hunt.is_capped = is_capped;
    let searched: HashSet<String> = files.iter().map(|file| file.sha256.clone()).collect();
    let searched = Arc::new(searched);
    hunt.files = files.len() as u64;
    let work = files.into_iter().map(|file| {
        let (ruleset, searched) = (Arc::clone(&ruleset), Arc::clone(&searched));
        async move {
            if turn.is_stopped() {
                return Ok(None);
            }
            look_at(state, &ruleset, &searched, file).await.map(Some)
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
            Looked::NotRead => hunt.unread += 1,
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

/// The latest files that `caller` may see, each once, and whether there are more.
fn files_for(
    state: &AppState,
    caller: &CallerAuth,
    days: u32,
) -> StoreResult<(Vec<StoredFile>, bool)> {
    let since = Utc::now() - chrono::Duration::days(i64::from(days));
    let is_accessible = |marking: &str| state.ensure_accessible(&caller.user, marking).is_ok();
    let mut files = state
        .db()
        .submitted_files(since, MOST_FILES, is_accessible)?;
    let is_visible = |item: &_| can_see_transfer(state, caller, item);
    let transferred = state
        .db()
        .transferred_files(since, MOST_FILES, is_visible)?;
    let mut is_capped = files.len() == MOST_FILES || transferred.len() == MOST_FILES;
    files.extend(transferred);
    files.sort_by_key(|file| std::cmp::Reverse(file.at));
    let mut known = HashSet::new();
    files.retain(|file| known.insert(file.sha256.clone()));
    is_capped |= files.len() > MOST_FILES;
    files.truncate(MOST_FILES);
    Ok((files, is_capped))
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
    searched: &Arc<HashSet<String>>,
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
    let name = file.name.clone().unwrap_or_else(|| file.sha256.clone());
    let searched = Arc::clone(searched);
    let scan = tokio::task::spawn_blocking(move || search(&ruleset, &searched, &name, bytes));
    let (rules, is_sure) = scan.await.context("a rule could not be applied")?;
    if rules.is_empty() {
        return Ok(Looked::Nothing { size, is_sure });
    }
    Ok(Looked::Found(HuntMatch {
        name: file.name.unwrap_or_else(|| file.sha256.clone()),
        sha256: file.sha256,
        size,
        classification: file.classification,
        at: file.at,
        rules,
        sid: file.sid,
        transfer_id: file.transfer_id,
    }))
}

/// The rules that match a file, or one in it, and whether everything was looked at. Files in it that are
/// `searched` as files of their own are passed over: most of those that a submission had in it are.
fn search(
    ruleset: &CompiledYaraRuleset,
    searched: &HashSet<String>,
    name: &str,
    file: Vec<u8>,
) -> (Vec<HuntRule>, bool) {
    let started = Instant::now();
    let mut rules = Vec::new();
    let mut is_sure = true;
    let mut seen = 0;
    let mut waiting = vec![(name.to_string(), None, file, 0)];
    while let Some((name, inside, file, depth)) = waiting.pop() {
        if seen == MOST_INSIDE || started.elapsed() > LONGEST || rules.len() >= MOST_RULES {
            is_sure = false;
            break;
        }
        seen += 1;
        let (matches, doubts) = ruleset.scan_and_doubts(&file);
        is_sure &= doubts.is_empty();
        let sha256 = inside.as_ref().filter(|_| !matches.is_empty());
        let sha256 = sha256.map(|_| hex::encode(Sha256::digest(&file)));
        rules.extend(matches.iter().map(|m| HuntRule {
            inside: inside.clone(),
            inside_sha256: sha256.clone(),
            ..in_short(m, &file)
        }));
        if depth == DEEPEST {
            is_sure = false;
            continue;
        }
        let (files, is_complete) = files_inside(&name, &file);
        is_sure &= is_complete;
        // The first one is looked at first.
        let files = files.into_iter().rev();
        let files =
            files.filter(|(_, file)| !searched.contains(&hex::encode(Sha256::digest(file))));
        waiting.extend(files.map(|(name, file)| {
            let path = match &inside {
                Some(outer) => format!("{outer} › {name}"),
                None => name.clone(),
            };
            (name, Some(path), file, depth + 1)
        }));
    }
    rules.truncate(MOST_RULES);
    (rules, is_sure)
}

fn in_short(found: &RuleMatch, file: &[u8]) -> HuntRule {
    let strings = found.matches.iter().take(MOST_STRINGS);
    HuntRule {
        name: found.rule.name.clone(),
        inside: None,
        inside_sha256: None,
        strings: strings.map(|s| quote(s, file)).collect(),
    }
}

/// What matched, with the text around it if there is some.
fn quote(found: &StringMatch, file: &[u8]) -> HuntString {
    let end = found.offset.saturating_add(found.length).min(file.len());
    let matched = &file[found.offset.min(end)..end];
    let is_wide = is_wide(matched);
    let around = if is_wide { 2 * AROUND } else { AROUND };
    let text = |from: usize, to: usize| as_text(&file[from..to], is_wide);
    let shown = matched.len().min(MOST_SHOWN);
    let snippet = as_text(&matched[..shown], is_wide).map(|mut text| {
        if shown < matched.len() {
            text.push('…');
        }
        text
    });
    let is_text = snippet.is_some();
    HuntString {
        id: found.id.clone(),
        offset: found.offset as u64,
        snippet: snippet.unwrap_or_else(|| found.snippet.clone()),
        before: text(found.offset.saturating_sub(around), found.offset)
            .filter(|_| is_text)
            .unwrap_or_default(),
        after: text(end, end.saturating_add(around).min(file.len()))
            .filter(|_| is_text)
            .unwrap_or_default(),
    }
}

/// Whether each second byte is empty, as in the text of Windows programs.
fn is_wide(bytes: &[u8]) -> bool {
    bytes.len() >= 4
        && bytes.len().is_multiple_of(2)
        && bytes.iter().skip(1).step_by(2).all(|b| *b == 0)
}

/// `None` if these bytes are no text.
fn as_text(bytes: &[u8], is_wide: bool) -> Option<String> {
    let text = if is_wide {
        // A match can begin at any byte, but then the ones around it are in step with it.
        let units = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|b| u16::from_le_bytes([b[0], b[1]]));
        char::decode_utf16(units)
            .map(|c| c.unwrap_or('\u{FFFD}'))
            .collect()
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    };
    // Letters that were cut in half are at the ends.
    let text = text.trim_matches('\u{FFFD}');
    let is_odd = |c: char| c == '\u{FFFD}' || (c.is_control() && !c.is_whitespace());
    let odd = text.chars().filter(|c| is_odd(*c)).count();
    if odd * 10 > text.chars().count() {
        return None;
    }
    let shown = text.chars().map(|c| {
        if is_odd(c) {
            '.'
        } else if c.is_whitespace() {
            ' '
        } else {
            c
        }
    });
    Some(shown.collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quoted(file: &[u8], matched: &[u8]) -> [String; 3] {
        let offset = file
            .windows(matched.len())
            .position(|w| w == matched)
            .unwrap();
        let found = StringMatch {
            id: "$a".to_string(),
            offset,
            length: matched.len(),
            snippet: "in hex".to_string(),
        };
        let quote = quote(&found, file);
        [quote.before, quote.snippet, quote.after]
    }

    #[test]
    fn a_match_is_quoted_with_the_text_around_it() {
        let file = "Größe: siehe\nhttps://bad.example/x für mehr".as_bytes();
        assert_eq!(
            quoted(file, b"bad.example"),
            ["Größe: siehe https://", "bad.example", "/x für mehr"]
        );
        // The umlaut is cut in half 40 bytes before the match.
        let long = format!("{}ü{}bad.example", "x".repeat(50), "y".repeat(39));
        assert_eq!(quoted(long.as_bytes(), b"bad.example")[0], "y".repeat(39));
        let wide: Vec<u8> = "open bad.example now"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let host: Vec<u8> = "bad.example"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(quoted(&wide, &host), ["open ", "bad.example", " now"]);
        let mut odd = vec![0x7F];
        odd.extend(&wide);
        assert_eq!(quoted(&odd, &host)[1..], ["bad.example", " now"]);
        let binary = [&[1, 2, 3, 4, 5, 6][..], b"bad.example", &[0, 1, 2, 0xFF]].concat();
        assert_eq!(quoted(&binary, b"bad.example"), ["", "bad.example", ""]);
        assert_eq!(quoted(&binary, &[2, 3, 4]), ["", "in hex", ""]);
        assert_eq!(
            quoted(&[b'a'; 500], &[b'a'; 300])[1].chars().count(),
            MOST_SHOWN + 1
        );
    }
}
