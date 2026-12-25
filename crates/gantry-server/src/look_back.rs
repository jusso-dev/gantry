//! Tells people if a file that went out through Gantry turns out to be malicious later.

use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use gantry_core::{spawn_notices, Notice, ReleaseScan, SinkEvent};
use gantry_identify::open_zip_validated;
use gantry_models::{
    user_can_approve, user_can_audit, AnalysisResult, ContainedFile, LookBackFinding,
    LookBackReason, Passage, Received, Receiver, ResultSection,
};
use gantry_services::cdr::extract_mime_parts;
use gantry_store::{Datastore, LookBackMatch, StoreResult};
use md5::Md5;
use serde::Serialize;
use serde_json::json;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::warn;
use uuid::Uuid;

use crate::state::AppState;

const TICK: Duration = Duration::from_secs(15);
/// The latest times that a file went out. More are counted, but not looked at one by one.
const MOST_DELIVERIES: usize = 1000;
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

/// Remember what is in the copy that goes out instead of a file, so that it is known what the receiver
/// got. Without that, a copy counts as one that may have anything in it.
pub(crate) async fn note_copy(
    db: &Arc<Datastore>,
    copy: Option<&str>,
    original: &str,
    name: &str,
    bytes: &[u8],
) {
    let Some(copy) = copy.filter(|copy| !copy.eq_ignore_ascii_case(original)) else {
        return;
    };
    let (db, copy) = (Arc::clone(db), copy.to_string());
    let (name, bytes) = (name.to_string(), bytes.to_vec());
    let noted = tokio::task::spawn_blocking(move || {
        let mut found = Vec::new();
        unpack(&name, &bytes, 0, &mut found);
        keep_contents(&db, &copy, &found);
    });
    if let Err(err) = noted.await {
        warn!("cannot remember what is in a cleaned copy: {err}");
    }
}

/// Add a file and all that is in it to `found`: ZIP files, which archives are rebuilt as, and mail.
fn unpack(name: &str, bytes: &[u8], depth: usize, found: &mut Vec<ContainedFile>) {
    const DEEPEST: usize = 5;
    const MOST: usize = 2000;
    const MOST_BYTES: u64 = 256 * 1024 * 1024;
    if found.len() >= MOST {
        return;
    }
    found.push(ContainedFile {
        sha256: hex::encode(Sha256::digest(bytes)),
        sha1: hex::encode(Sha1::digest(bytes)),
        md5: hex::encode(Md5::digest(bytes)),
        name: name.to_string(),
    });
    if depth >= DEEPEST {
        return;
    }
    if bytes.starts_with(b"PK\x03\x04") {
        let Ok(mut archive) = open_zip_validated(bytes) else {
            return;
        };
        for index in 0..archive.len().min(MOST) {
            let Ok(entry) = archive.by_index(index) else {
                continue;
            };
            let name = entry.name().map(|name| name.into_owned());
            let mut content = Vec::new();
            if entry.take(MOST_BYTES).read_to_end(&mut content).is_ok() {
                unpack(&name.unwrap_or_default(), &content, depth + 1, found);
            }
        }
    } else if name.to_ascii_lowercase().ends_with(".eml") {
        for part in extract_mime_parts(bytes).unwrap_or_default() {
            unpack(&part.name, &part.bytes, depth + 1, found);
        }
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

/// Look for everything that has become known as malicious since the last time, and tell people what was
/// found. Returns how many files that were.
pub fn look_back(state: &AppState) -> StoreResult<usize> {
    let mut found = Vec::new();
    loop {
        let (matches, more) = state.db().look_back(AT_ONCE)?;
        for found_file in matches {
            found.extend(report(state, found_file)?);
        }
        if !more {
            break;
        }
    }
    let kept = chrono::Duration::days(i64::from(state.look_back_days));
    state.db().forget_passages(Utc::now() - kept)?;
    if !found.is_empty() {
        tell(state, &found)?;
    }
    Ok(found.len())
}

/// Every time that the file `outer` went out, and what the receiver got if `bad` is the malicious file.
/// The latest come first.
pub(crate) fn deliveries(
    db: &Datastore,
    outer: &str,
    bad: &str,
) -> StoreResult<(Vec<(Passage, Received)>, u64)> {
    let (passages, times) = db.passages_of(outer, MOST_DELIVERIES)?;
    let mut known: HashMap<Option<String>, Received> = HashMap::new();
    let mut all = Vec::with_capacity(passages.len());
    for passage in passages {
        let received = match known.get(&passage.clean_sha256) {
            Some(received) => *received,
            None => {
                let received = db.received(&passage, bad)?;
                known.insert(passage.clean_sha256.clone(), received);
                received
            }
        };
        all.push((passage, received));
    }
    Ok((all, times))
}

/// How often a file went out, on its own or in others, by what the receivers got of it.
#[derive(Debug, Default, Clone, Serialize)]
pub(crate) struct WentOut {
    pub sha256: String,
    /// They got the file.
    pub with_it: u64,
    /// They got a changed copy, and it is not known what is in it.
    pub unknown: u64,
    /// They got a changed copy without the file.
    pub without_it: u64,
}

pub(crate) fn went_out(db: &Datastore, sha256: &str) -> StoreResult<WentOut> {
    let mut found = WentOut {
        sha256: sha256.to_string(),
        ..WentOut::default()
    };
    for (outer, file, _) in db.files_that_went_out_with(sha256)? {
        for (_, received) in deliveries(db, &outer, &file)?.0 {
            match received {
                Received::AsItWas | Received::StillInside => found.with_it += 1,
                Received::Unknown => found.unknown += 1,
                Received::Cleaned => found.without_it += 1,
            }
        }
    }
    Ok(found)
}

/// Who got a file, those with the worst of it first.
pub(crate) fn receivers<'a>(
    deliveries: impl IntoIterator<Item = &'a (Passage, Received)>,
) -> Vec<Receiver> {
    let mut all: Vec<Receiver> = Vec::new();
    for (passage, received) in deliveries {
        let name = match passage.receiver.trim() {
            "" => "a receiver who is not on record",
            name => name,
        };
        match all.iter_mut().find(|r| r.name == name) {
            Some(known) => {
                known.times += 1;
                known.received = known.received.min(*received);
            }
            None => all.push(Receiver {
                name: name.to_string(),
                times: 1,
                received: *received,
            }),
        }
    }
    all.sort_by(|a, b| (a.received, &a.name).cmp(&(b.received, &b.name)));
    all
}

/// Keep a finding, and say so in the audit log and to the SIEM. `None` if it was known before.
fn report(state: &AppState, found: LookBackMatch) -> StoreResult<Option<LookBackFinding>> {
    let (all, times) = deliveries(state.db(), &found.outer_sha256, &found.sha256)?;
    let (why, marking) = explain(state, &found.reason)?;
    let markings = state.markings();
    let mut classification = marking;
    for (passage, _) in &all {
        let highest = markings.max_classification(&classification, &passage.classification);
        classification = highest.unwrap_or_else(|_| markings.restricted().to_string());
    }
    let is_harmless = !all.is_empty() && all.iter().all(|(_, r)| *r == Received::Cleaned);
    let outer_name = all.first().map(|(passage, _)| passage.name.clone());
    let finding = LookBackFinding {
        id: format!("lb-{}", &Uuid::new_v4().simple().to_string()[..12]),
        outer_name: outer_name.unwrap_or_else(|| found.name.clone()),
        outer_sha256: found.outer_sha256,
        sha256: found.sha256,
        name: found.name,
        reason: found.reason,
        why,
        found_at: Utc::now(),
        classification,
        is_closed: false,
        reviews: Vec::new(),
    };
    if !state.db().add_look_back_finding(&finding)? {
        return Ok(None);
    }
    // The names can say more than everybody with access to the SIEM may know.
    let detail = json!({
        "sha256": finding.sha256,
        "outer_sha256": finding.outer_sha256,
        "times": times,
        "only_cleaned_copies": is_harmless,
        "reason": finding.reason,
    });
    let (action, outcome) = ("lookback.finding", "malicious");
    let mut event = SinkEvent::from_audit(ACTOR, action, &finding.id, outcome, &detail);
    event.score = if is_harmless { 500 } else { 1000 };
    event.sha256.clone_from(&finding.sha256);
    state.engine.sinks().enqueue_event(&event);
    let _ = state
        .db()
        .append_audit_log(ACTOR, action, &finding.id, outcome, detail);
    Ok(Some(finding))
}

/// Who got what, in a line.
fn in_words(receivers: &[Receiver]) -> String {
    const MOST: usize = 10;
    let of = |receiver: &Receiver| {
        let got = match receiver.received {
            Received::AsItWas => "got the malicious file",
            Received::StillInside => "got a copy that still has it",
            Received::Unknown => "got a copy, and it is not known what is in it",
            Received::Cleaned => "got a cleaned copy without it",
        };
        format!("{} {got}", receiver.name)
    };
    let mut said: Vec<String> = receivers.iter().take(MOST).map(of).collect();
    if receivers.len() > MOST {
        said.push(format!("and {} more", receivers.len() - MOST));
    }
    if said.is_empty() {
        return "It is not on record who got it.".to_string();
    }
    said.join("; ") + "."
}

/// Mail everybody who can deal with it, about as much as they may see, and tell the operator's webhook.
fn tell(state: &AppState, found: &[LookBackFinding]) -> StoreResult<()> {
    const MOST_IN_A_MAIL: usize = 20;
    let mut about = Vec::with_capacity(found.len());
    for finding in found {
        let (all, _) = deliveries(state.db(), &finding.outer_sha256, &finding.sha256)?;
        about.push((finding, receivers(&all)));
    }
    about.sort_by_key(|(_, receivers)| receivers.first().map(|r| r.received));
    let event = json!({
        "event": "lookback.finding",
        "timestamp": Utc::now(),
        "findings": about.iter().take(100).map(|(finding, receivers)| json!({
            "id": finding.id, "name": finding.name, "sha256": finding.sha256,
            "outer_name": finding.outer_name, "outer_sha256": finding.outer_sha256,
            "why": finding.why, "classification": finding.classification,
            "receivers": receivers,
        })).collect::<Vec<_>>(),
        "total": found.len(),
    });
    // One mail for all who may see the same.
    let mut readers: BTreeMap<Vec<usize>, Vec<String>> = BTreeMap::new();
    for user in state.db().list_users()? {
        let email = user.email.as_deref().map(str::trim).unwrap_or_default();
        let can_review = user_can_approve(&user) || user_can_audit(&user);
        if email.is_empty() || !user.is_active || !can_review {
            continue;
        }
        let visible = (0..about.len()).filter(|&at| {
            let marking = &about[at].0.classification;
            state.ensure_accessible(&user, marking).is_ok()
        });
        let visible: Vec<usize> = visible.collect();
        if !visible.is_empty() {
            readers.entry(visible).or_default().push(email.to_string());
        }
    }
    let notices = readers.into_iter().map(|(visible, recipients)| {
        let mut classification = state.markings().unrestricted().to_string();
        let mut text = String::new();
        for &at in visible.iter().take(MOST_IN_A_MAIL) {
            let (finding, receivers) = &about[at];
            let highest = state
                .markings()
                .max_classification(&classification, &finding.classification);
            classification = highest.unwrap_or_else(|_| state.markings().restricted().to_string());
            let name = shown_name(finding);
            let (why, who) = (&finding.why, in_words(receivers));
            text += &format!(
                "{name}\n  {why}.\n  {who}\n  SHA-256: {}\n\n",
                finding.sha256
            );
        }
        if visible.len() > MOST_IN_A_MAIL {
            text += &format!("And {} more.\n\n", visible.len() - MOST_IN_A_MAIL);
        }
        text += "Open Look back in Gantry to see when each went out, and to say what was done.";
        let subject = match visible.as_slice() {
            [only] => format!("Malicious file went out: {}", shown_name(about[*only].0)),
            _ => format!("{} malicious files went out", visible.len()),
        };
        Notice {
            subject,
            text,
            classification,
            recipients,
        }
    });
    let secret = state.callback_signing_secret.clone();
    spawn_notices(notices.collect(), event, secret);
    Ok(())
}

fn shown_name(finding: &LookBackFinding) -> String {
    let plain = |name: &str| name.chars().filter(|c| !c.is_control()).take(200).collect();
    let (name, outer): (String, String) = (plain(&finding.name), plain(&finding.outer_name));
    match finding.sha256 == finding.outer_sha256 {
        true => name,
        false => format!("{name} in {outer}"),
    }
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
