//! The text of a file for an assistant or another program: what a person sees of it, without sensitive
//! data, and only up to the marking that the reader may have.

use gantry_core::marking_detector::inspect_file_markings_and_keywords;
use gantry_services::ai_instructions;
use gantry_services::dlp::{redact_bytes_dlp, DlpAction, DlpCategory, DlpPolicy};
use gantry_services::{safe_text, LeftOut};
use gantry_store::BlobStore;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::error::{ApiError, ApiResult};
use crate::policies::dlp_policy;
use crate::state::AppState;
use crate::storage_scan::label_policy;

/// Blacks out what it finds, and is there on every server.
const DEFAULT_POLICY: &str = "redact";
/// Characters in one answer.
const DEFAULT_LIMIT: usize = 100_000;
const MOST_ORDERS: usize = 20;

#[derive(Debug, Default, Deserialize)]
pub(crate) struct Wanted {
    /// The DLP policy that says what is blacked out. `none` leaves everything in.
    #[serde(default)]
    pub policy: Option<String>,
    /// The highest marking that the reader of the text may have.
    #[serde(default)]
    pub highest: Option<String>,
    /// Whether the policy must leave no kind of sensitive data in the text.
    #[serde(skip)]
    pub must_black_out: bool,
    /// Characters to pass over, for the next part of a long text.
    #[serde(default)]
    pub offset: usize,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct TextOfFile {
    pub name: String,
    pub sha256: String,
    /// The highest marking of the file: what it says itself, or what whoever sent it said.
    pub marking: Option<String>,
    pub text: String,
    /// Characters of the whole text, and where the next part starts.
    pub characters: usize,
    pub offset: usize,
    pub next_offset: Option<usize>,
    /// Passages in the text that tell an AI what to do. They are seen by everybody, so they stay.
    pub orders: Vec<String>,
    /// Sensitive data that was blacked out.
    pub redacted: Vec<Redacted>,
    /// What the file holds and nobody sees.
    pub left_out: Vec<LeftOut>,
    /// What a person may see and the text does not have.
    pub not_read: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct Redacted {
    pub what: String,
    pub count: usize,
}

/// A file that somebody sent, or one that Gantry has.
pub(crate) struct Source {
    pub name: String,
    pub bytes: Vec<u8>,
    /// The marking that it has in Gantry.
    pub marking: Option<String>,
}

/// A stored file by its hash, if `clearance` is enough for it.
pub(crate) async fn stored_file(
    state: &AppState,
    clearance: &str,
    sha256: &str,
    name: Option<String>,
) -> ApiResult<Source> {
    let sha256 = sha256.trim().to_ascii_lowercase();
    let missing = || ApiError::NotFound(format!("File '{sha256}' not found"));
    let info = state.db().get_file(&sha256)?.ok_or_else(missing)?;
    let is_enforced = state.markings().enforce();
    let is_cleared = state
        .markings()
        .is_accessible(clearance, &info.classification);
    if is_enforced && !is_cleared.unwrap_or(false) {
        return Err(missing());
    }
    let bytes = state.filestore().get(&sha256).await?.ok_or_else(missing)?;
    let name = match name {
        Some(name) => name,
        None => state.db().name_of_file(&sha256)?.unwrap_or(sha256),
    };
    Ok(Source {
        name,
        bytes,
        marking: Some(info.classification),
    })
}

pub(crate) async fn text_of(
    state: &AppState,
    source: Source,
    wanted: Wanted,
) -> ApiResult<TextOfFile> {
    let Source {
        name,
        bytes,
        marking,
    } = source;
    let policy = match wanted.policy.as_deref().map(str::trim) {
        Some(none) if none.eq_ignore_ascii_case("none") => None,
        Some(name) if !name.is_empty() => Some(dlp_policy(state.db(), name)?),
        _ => Some(dlp_policy(state.db(), DEFAULT_POLICY)?),
    };
    if wanted.must_black_out && !policy.as_ref().is_some_and(blacks_out_everything) {
        let why =
            "Sensitive data is always blacked out here, and this DLP policy leaves some of it in";
        return Err(ApiError::Forbidden(why.to_string()));
    }
    let highest = wanted
        .highest
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty());
    let highest = highest.map(|marking| {
        let known = state.markings().normalize_classification(marking, true);
        known.map_err(|_| {
            ApiError::BadRequest(format!("'{marking}' is not a marking that Gantry knows"))
        })
    });
    let highest = highest.transpose()?;
    let labels = label_policy(state).map_err(|err| ApiError::Internal(format!("{err:#}")))?;
    let engine = state.engine.clone();
    let work = move || {
        let markings = engine.markings();
        let lowest = markings.unrestricted().to_string();
        let declared = marking.clone().unwrap_or_else(|| lowest.clone());
        let found = inspect_file_markings_and_keywords(
            &bytes, &name, &declared, &declared, &labels, markings,
        );
        let marking = match (marking, found.highest_detected_marking) {
            (Some(known), Some(found)) => {
                Some(markings.max_classification(&known, &found).unwrap_or(known))
            }
            (known, found) => known.or(found),
        };
        if let (Some(highest), Some(marking)) = (&highest, &marking) {
            if !markings.is_accessible(highest, marking).unwrap_or(false) {
                return Err(ApiError::Forbidden(format!(
                    "The file is marked {marking}, and only text up to {highest} was asked for"
                )));
            }
        }
        let shown = safe_text(&bytes, &name).map_err(ApiError::BadRequest)?;
        let mut not_read = shown.not_read;
        let (text, redacted) = without_sensitive_data(shown.text, policy.as_ref(), &mut not_read)?;
        let orders = ai_instructions::passages(&text, MOST_ORDERS);
        let characters = text.chars().count();
        let limit = wanted.limit.unwrap_or(DEFAULT_LIMIT).max(1);
        let part: String = text.chars().skip(wanted.offset).take(limit).collect();
        let end = wanted.offset.saturating_add(limit);
        Ok(TextOfFile {
            sha256: hex::encode(Sha256::digest(&bytes)),
            name,
            marking,
            text: part,
            characters,
            offset: wanted.offset,
            next_offset: (end < characters).then_some(end),
            orders,
            redacted,
            left_out: shown.left_out,
            not_read,
        })
    };
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|err| ApiError::Internal(format!("The text could not be read: {err}")))?
}

fn blacks_out_everything(policy: &DlpPolicy) -> bool {
    let kinds = [
        DlpCategory::Secret,
        DlpCategory::Financial,
        DlpCategory::GovernmentId,
        DlpCategory::Pii,
    ];
    let mut actions = kinds.iter().map(|kind| policy.action_for_category(*kind));
    policy.enabled && actions.all(|action| matches!(action, DlpAction::Redact | DlpAction::Block))
}

/// Note that somebody gets the text of a file. If the file is marked so that this has to be noted, and it
/// cannot be, they do not get it.
pub(crate) fn note_reading(
    state: &AppState,
    who: &str,
    action: &str,
    text: &TextOfFile,
) -> ApiResult<()> {
    let blacked_out: usize = text.redacted.iter().map(|r| r.count).sum();
    let detail =
        json!({ "marking": text.marking, "orders": text.orders.len(), "redacted": blacked_out });
    let is_restricted = text
        .marking
        .as_deref()
        .is_some_and(|marking| state.is_restricted_classification(marking));
    let noted = state.audit_before_handing_over(who, action, &text.sha256, detail);
    if is_restricted {
        noted?;
    }
    Ok(())
}

/// The text with sensitive data blacked out. If that does not work, there is no text.
fn without_sensitive_data(
    text: String,
    policy: Option<&DlpPolicy>,
    not_read: &mut Vec<String>,
) -> ApiResult<(String, Vec<Redacted>)> {
    let Some(policy) = policy else {
        return Ok((text, Vec::new()));
    };
    let (report, cleaned) = redact_bytes_dlp(text.as_bytes(), "text/plain", "text.txt", policy);
    let refused = |why: &str| {
        let name = &policy.name;
        ApiError::Forbidden(format!(
            "The DLP policy '{name}' {why}, so there is no text to give"
        ))
    };
    if report.blocked {
        let first = report.findings.first().map_or("", |f| f.rule_name.as_str());
        return Err(refused(&format!("blocks what is in the file ({first})")));
    }
    let cleaned = cleaned.and_then(|text| String::from_utf8(text).ok());
    let cleaned = cleaned.ok_or_else(|| refused("could not black out what it found"))?;
    if report.truncated {
        not_read.push(
            "Whether all sensitive data was found, because there is so much of it".to_string(),
        );
    }
    let mut redacted: Vec<Redacted> = Vec::new();
    // Those that are only reported are still in the text.
    let findings = report.findings.into_iter();
    for finding in findings.filter(|finding| finding.action_taken == DlpAction::Redact) {
        match redacted
            .iter_mut()
            .find(|known| known.what == finding.rule_name)
        {
            Some(known) => known.count += finding.count,
            None => redacted.push(Redacted {
                what: finding.rule_name,
                count: finding.count,
            }),
        }
    }
    Ok((cleaned, redacted))
}
