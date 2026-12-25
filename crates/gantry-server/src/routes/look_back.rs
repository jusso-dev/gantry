//! Files that went out through Gantry, and what became known about them later.

use std::collections::BTreeMap;

use axum::extract::{Path, State};
use chrono::{DateTime, Utc};
use gantry_models::{user_can_approve, user_can_audit, LookBackFinding, Passage, User};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::auth::AuthUser;
use crate::error::{ApiError, ApiResult};
use crate::request::Json;
use crate::response::{ok, ApiJson};
use crate::state::AppState;

const MOST_FINDINGS: usize = 500;
const MOST_PASSAGES: usize = 25;
const MOST_HASHES: usize = 1000;
const MAX_NOTE_CHARS: usize = 2000;

/// The record names senders, receivers, and files of everybody, as the quarantine does.
fn ensure_reviewer(user: &User) -> ApiResult<()> {
    if user_can_approve(user) || user_can_audit(user) {
        return Ok(());
    }
    let why = "Only approvers, auditors, and administrators can look back at what went out";
    Err(ApiError::Forbidden(why.to_string()))
}

/// The times that a file went out, as far as the caller may see them.
fn passages_for(state: &AppState, user: &User, sha256: &str) -> ApiResult<(Vec<Passage>, u64)> {
    let (mut passages, times) = state.db().passages_of(sha256, MOST_PASSAGES)?;
    passages.retain(|p| state.ensure_accessible(user, &p.classification).is_ok());
    Ok((passages, times))
}

#[derive(Debug, Serialize)]
pub struct FindingWithPassages {
    #[serde(flatten)]
    finding: LookBackFinding,
    /// The latest times that the file went out, and how often that was.
    passages: Vec<Passage>,
    times: u64,
}

#[derive(Debug, Serialize)]
pub struct Record {
    /// How many times files went out, and since when that is on record.
    passages: u64,
    since: Option<DateTime<Utc>>,
    /// How long it is kept.
    days: u32,
}

#[derive(Debug, Serialize)]
pub struct LookBackOverview {
    items: Vec<FindingWithPassages>,
    open: usize,
    /// Findings that are marked higher than the caller's clearance.
    withheld: usize,
    record: Record,
}

/// `GET /api/v4/look-back` — Files that went out and are known as malicious now, open ones first.
pub async fn list_findings(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
) -> ApiResult<ApiJson<LookBackOverview>> {
    ensure_reviewer(&user)?;
    let mut items = Vec::new();
    let mut withheld = 0;
    for finding in state.db().list_look_back_findings(MOST_FINDINGS)? {
        if state
            .ensure_accessible(&user, &finding.classification)
            .is_err()
        {
            withheld += 1;
            continue;
        }
        let (passages, times) = passages_for(&state, &user, &finding.outer_sha256)?;
        items.push(FindingWithPassages {
            finding,
            passages,
            times,
        });
    }
    let (passages, since) = state.db().passages_on_record()?;
    ok(LookBackOverview {
        open: items
            .iter()
            .filter(|i| i.finding.closed_at.is_none())
            .count(),
        items,
        withheld,
        record: Record {
            passages,
            since,
            days: state.look_back_days,
        },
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
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
    Json(request): Json<CloseRequest>,
) -> ApiResult<ApiJson<LookBackFinding>> {
    ensure_reviewer(&user)?;
    let missing = || ApiError::NotFound(format!("Finding '{id}' not found"));
    let mut finding = state.db().get_look_back_finding(&id)?.ok_or_else(missing)?;
    let may_see = state.ensure_accessible(&user, &finding.classification);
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
    finding.closed_at = request.is_closed.then(Utc::now);
    finding.closed_by = request.is_closed.then(|| user.username.clone());
    finding.note = note.or(finding.note);
    state.db().update_look_back_finding(&finding)?;
    let outcome = if request.is_closed {
        "closed"
    } else {
        "opened"
    };
    let detail = json!({ "note": finding.note });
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
    /// The file with the hash that was asked for: this one, or one in it.
    name: String,
    passages: Vec<Passage>,
    times: u64,
}

#[derive(Debug, Serialize)]
pub struct Answer {
    /// Hashes that went out, with the files. Those that did not are left out.
    items: BTreeMap<String, Vec<FileThatWentOut>>,
    asked: usize,
    /// What was asked for that is no hash.
    not_hashes: Vec<String>,
}

/// `POST /api/v4/look-back/ask` — Whether files with these hashes went out, on their own or in others.
pub async fn ask(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Json(request): Json<AskRequest>,
) -> ApiResult<ApiJson<Answer>> {
    ensure_reviewer(&user)?;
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
        for (sha256, name) in state.db().files_that_went_out_with(hash)? {
            let (passages, times) = passages_for(&state, &user, &sha256)?;
            if !passages.is_empty() {
                files.push(FileThatWentOut {
                    sha256,
                    name,
                    passages,
                    times,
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
    })
}
