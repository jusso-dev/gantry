//! Files that went out through Gantry, and what became known about them later.

use std::collections::BTreeMap;

use axum::extract::{Path, State};
use chrono::{DateTime, Utc};
use gantry_models::{LookBackFinding, LookBackReview, Passage, Received, Receiver, User};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::auth::CallerAuth;
use crate::error::{ApiError, ApiResult};
use crate::look_back::{deliveries, receivers};
use crate::request::Json;
use crate::response::{ok, ApiJson};
use crate::routes::transfers::{caller_can_approve, caller_can_audit};
use crate::state::AppState;

const MOST_FINDINGS: usize = 500;
const MOST_PASSAGES: usize = 25;
const MOST_HASHES: usize = 1000;
const MAX_NOTE_CHARS: usize = 2000;

/// The record names senders, receivers, and files of everybody, as the quarantine does.
fn ensure_reviewer(caller: &CallerAuth) -> ApiResult<()> {
    if caller_can_approve(caller) || caller_can_audit(caller) {
        return Ok(());
    }
    let why = "Only approvers, auditors, and administrators can look back at what went out";
    Err(ApiError::Forbidden(why.to_string()))
}

/// One time that a file went out, and what the receiver has of the malicious file.
#[derive(Debug, Serialize)]
pub struct Delivery {
    #[serde(flatten)]
    passage: Passage,
    received: Received,
}

/// Who got a file, as far as the caller may see that.
#[derive(Debug, Serialize)]
pub struct WhoGotIt {
    receivers: Vec<Receiver>,
    /// The latest times that it went out.
    passages: Vec<Delivery>,
    /// How often it went out.
    times: u64,
    /// How often it went out with a marking above the caller's clearance.
    withheld: u64,
}

fn who_got_it(state: &AppState, user: &User, outer: &str, bad: &str) -> ApiResult<WhoGotIt> {
    let (mut all, times) = deliveries(state.db(), outer, bad)?;
    let before = all.len();
    all.retain(|(p, _)| state.ensure_accessible(user, &p.classification).is_ok());
    let withheld = (before - all.len()) as u64;
    let receivers = receivers(&all);
    all.truncate(MOST_PASSAGES);
    let passages = all.into_iter();
    let passages = passages.map(|(passage, received)| Delivery { passage, received });
    Ok(WhoGotIt {
        receivers,
        passages: passages.collect(),
        times,
        withheld,
    })
}

#[derive(Debug, Serialize)]
pub struct FindingAndReceivers {
    #[serde(flatten)]
    finding: LookBackFinding,
    #[serde(flatten)]
    who: WhoGotIt,
}

#[derive(Debug, Serialize)]
pub struct Record {
    /// How many times files went out, and since when that is on record.
    passages: u64,
    since: Option<DateTime<Utc>>,
    /// How long it is kept. 0: nothing is.
    days: u32,
}

fn record(state: &AppState) -> ApiResult<Record> {
    let (passages, since) = state.db().passages_on_record()?;
    Ok(Record {
        passages,
        since,
        days: state.look_back_days,
    })
}

#[derive(Debug, Serialize)]
pub struct LookBackOverview {
    items: Vec<FindingAndReceivers>,
    #[serde(flatten)]
    open: OpenFindings,
    record: Record,
}

#[derive(Debug, Default, Serialize)]
pub struct OpenFindings {
    /// Findings that somebody has to deal with.
    open: u64,
    /// Those of them that are marked higher than the caller's clearance.
    withheld_open: u64,
}

fn open_findings(state: &AppState, user: &User) -> ApiResult<OpenFindings> {
    let mut found = OpenFindings::default();
    for (marking, n) in state.db().open_look_back_findings()? {
        if state.ensure_accessible(user, &marking).is_ok() {
            found.open += n;
        } else {
            found.withheld_open += n;
        }
    }
    Ok(found)
}

/// `GET /api/v4/look-back/open` — How many findings wait for somebody.
pub async fn count_open(
    State(state): State<AppState>,
    caller: CallerAuth,
) -> ApiResult<ApiJson<OpenFindings>> {
    ensure_reviewer(&caller)?;
    let user = &caller.user;
    ok(open_findings(&state, user)?)
}

/// `GET /api/v4/look-back` — Files that went out and are known as malicious now, open ones first.
pub async fn list_findings(
    State(state): State<AppState>,
    caller: CallerAuth,
) -> ApiResult<ApiJson<LookBackOverview>> {
    ensure_reviewer(&caller)?;
    let user = &caller.user;
    let mut items = Vec::new();
    for finding in state.db().list_look_back_findings(MOST_FINDINGS)? {
        if state
            .ensure_accessible(user, &finding.classification)
            .is_ok()
        {
            let who = who_got_it(&state, user, &finding.outer_sha256, &finding.sha256)?;
            items.push(FindingAndReceivers { finding, who });
        }
    }
    ok(LookBackOverview {
        items,
        open: open_findings(&state, user)?,
        record: record(&state)?,
    })
}

#[derive(Debug, Deserialize)]
pub struct CloseRequest {
    /// `false` opens it again.
    is_closed: bool,
    /// What was done about it.
    #[serde(default)]
    note: Option<String>,
}

/// `POST /api/v4/look-back/{id}` — Say that a finding was dealt with, or open it again.
pub async fn close_finding(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(id): Path<String>,
    Json(request): Json<CloseRequest>,
) -> ApiResult<ApiJson<LookBackFinding>> {
    ensure_reviewer(&caller)?;
    let user = &caller.user;
    let missing = || ApiError::NotFound(format!("Finding '{id}' not found"));
    let mut finding = state.db().get_look_back_finding(&id)?.ok_or_else(missing)?;
    let may_see = state.ensure_accessible(user, &finding.classification);
    may_see.map_err(|_| missing())?;
    let note = request.note.map(|n| n.trim().to_string());
    let note = note.filter(|n| !n.is_empty());
    if note
        .as_ref()
        .is_some_and(|n| n.chars().count() > MAX_NOTE_CHARS)
    {
        let why = format!("note must have at most {MAX_NOTE_CHARS} characters");
        return Err(ApiError::BadRequest(why));
    }
    finding.is_closed = request.is_closed;
    finding.reviews.push(LookBackReview {
        at: Utc::now(),
        by: user.username.clone(),
        is_closed: request.is_closed,
        note: note.clone(),
    });
    state.db().update_look_back_finding(&finding)?;
    let outcome = if request.is_closed {
        "closed"
    } else {
        "opened"
    };
    let detail = json!({ "note": note });
    let _ = state
        .db()
        .append_audit_log(&user.username, "lookback.review", &id, outcome, detail);
    ok(finding)
}

#[derive(Debug, Deserialize)]
pub struct AskRequest {
    /// SHA-256, SHA-1, or MD5 hashes.
    hashes: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct FileThatWentOut {
    sha256: String,
    /// The file that went out, and the one with the hash that was asked for: it, or one in it.
    outer_name: String,
    name: String,
    #[serde(flatten)]
    who: WhoGotIt,
}

#[derive(Debug, Serialize)]
pub struct Answer {
    /// Hashes that went out, with the files. Those that did not are left out.
    items: BTreeMap<String, Vec<FileThatWentOut>>,
    asked: usize,
    /// What was asked for that is no hash.
    not_hashes: Vec<String>,
    /// How far the answer goes.
    record: Record,
}

/// `POST /api/v4/look-back/ask` — Whether files with these hashes went out, on their own or in others.
pub async fn ask(
    State(state): State<AppState>,
    caller: CallerAuth,
    Json(request): Json<AskRequest>,
) -> ApiResult<ApiJson<Answer>> {
    ensure_reviewer(&caller)?;
    let user = &caller.user;
    let mut hashes = Vec::new();
    let mut not_hashes = Vec::new();
    for text in request
        .hashes
        .iter()
        .map(|h| h.trim())
        .filter(|h| !h.is_empty())
    {
        let is_hash =
            matches!(text.len(), 32 | 40 | 64) && text.bytes().all(|b| b.is_ascii_hexdigit());
        if is_hash {
            hashes.push(text.to_ascii_lowercase());
        } else {
            not_hashes.push(text.chars().take(80).collect());
        }
    }
    hashes.sort();
    hashes.dedup();
    if hashes.len() > MOST_HASHES {
        let why = format!("Ask for at most {MOST_HASHES} hashes at a time");
        return Err(ApiError::BadRequest(why));
    }
    let mut items = BTreeMap::new();
    for hash in &hashes {
        let mut files = Vec::new();
        for (sha256, bad, name) in state.db().files_that_went_out_with(hash)? {
            let who = who_got_it(&state, user, &sha256, &bad)?;
            if let Some(latest) = who.passages.first() {
                files.push(FileThatWentOut {
                    outer_name: latest.passage.name.clone(),
                    sha256,
                    name,
                    who,
                });
            }
        }
        if !files.is_empty() {
            items.insert(hash.clone(), files);
        }
    }
    let detail = json!({ "asked": hashes.len(), "went_out": items.len() });
    let _ = state
        .db()
        .append_audit_log(&user.username, "lookback.ask", "", "success", detail);
    ok(Answer {
        items,
        asked: hashes.len(),
        not_hashes,
        record: record(&state)?,
    })
}
