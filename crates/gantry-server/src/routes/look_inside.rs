//! `GET /api/v4/transfer/quarantine/{id}/content`: what is in the file of a transfer, for whoever decides
//! about it. It shows the file that would leave, so a reviewer does not approve a name and a number.

use std::ops::Range;

use axum::extract::{Path, Query, State};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use gantry_core::marking_detector::{inspect_file_markings_and_keywords, places_of_markings};
use gantry_services::dlp::places_in_text;
use gantry_services::{ai_instructions, safe_text, HiddenTextAnalyzerService};
use gantry_store::BlobStore;
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::auth::CallerAuth;
use crate::error::{ApiError, ApiResult};
use crate::policies::{directional_policy, dlp_policy};
use crate::response::{ok, ApiJson};
use crate::routes::transfers::{caller_can_approve, can_see_transfer, sanitized_artifact_sha};
use crate::state::AppState;

/// Characters in one answer. The console asks for the next ones when somebody has read this far, so that
/// a look at the content is more than a click.
const PAGE: usize = 10_000;
const MOST_ORDERS: usize = 20;
/// What finds sensitive data here. It is there on every server, and what it does with it does not matter.
const DLP_POLICY: &str = "strict";
/// Pictures up to this size are shown.
const MOST_OF_A_PICTURE: usize = 8 * 1024 * 1024;

#[derive(Debug, Default, Deserialize)]
pub struct Part {
    /// Characters to pass over, for the next part of a long text.
    #[serde(default)]
    pub offset: usize,
}

/// Some of the text, and why it needs a second look, if it does.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Piece {
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<Kind>,
    /// Which marking it is, or what kind of data.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub what: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Marking,
    /// A word that the policy names.
    Word,
    Sensitive,
}

#[derive(Debug, Serialize)]
pub struct Content {
    pub sha256: String,
    pub size: usize,
    /// Whether this is the cleaned file, or the one that was sent.
    pub is_cleaned: bool,
    pub pieces: Vec<Piece>,
    /// Characters of the whole text, and where the next part starts.
    pub characters: usize,
    pub offset: usize,
    pub next_offset: Option<usize>,
    /// How many places need a second look, in the whole text.
    pub found: Vec<Found>,
    /// Security labels in the file.
    pub labels: Vec<String>,
    /// Passages that tell an AI what to do.
    pub orders: Vec<String>,
    /// What this file still holds and nobody sees.
    pub hidden: Vec<String>,
    /// What the file that was sent held and nobody saw. Empty if that file is the one that leaves.
    pub hidden_before: Vec<String>,
    /// What a person may see and the text does not have.
    pub not_read: Vec<String>,
    /// Whether the policy names words, and the caller may not know which.
    pub words_withheld: bool,
    /// The file itself, if it is a picture, as an address that a browser shows.
    pub picture: Option<String>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Found {
    pub kind: Kind,
    pub what: String,
    pub count: usize,
}

pub async fn look_inside(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(id): Path<String>,
    Query(part): Query<Part>,
) -> ApiResult<ApiJson<Content>> {
    let missing = || ApiError::NotFound(format!("Transfer '{}' not found", id.trim()));
    let item = state.db().get_quarantine_item(id.trim())?;
    let item = item.filter(|item| can_see_transfer(&state, &caller, item));
    let item = item.ok_or_else(missing)?;
    if !caller_can_approve(&caller) {
        let why = "Only reviewers may look at the content of a transfer".to_string();
        return Err(ApiError::Forbidden(why));
    }
    // The other copy of a file with a password may only be unlocked.
    let is_cleaned = sanitized_artifact_sha(&item).is_some();
    let sha256 = item
        .clean_sha256
        .clone()
        .unwrap_or_else(|| item.sha256.clone());
    let gone = || ApiError::NotFound("The file of this transfer has been deleted".to_string());
    let bytes = state.filestore().get(&sha256).await?.ok_or_else(gone)?;
    let before = match is_cleaned && item.sha256 != sha256 {
        true => state.filestore().get(&item.sha256).await?,
        false => None,
    };

    let policy = directional_policy(state.db(), &item.policy_name).ok();
    // Only administrators may know which words are looked for.
    let words = match &policy {
        Some(policy) if caller.is_effective_admin() => policy.dirty_words.clone(),
        _ => Vec::new(),
    };
    let policy = policy.unwrap_or_default();
    let words_withheld = words.is_empty() && !policy.dirty_words.is_empty();
    let dlp = dlp_policy(state.db(), DLP_POLICY)?;
    let engine = state.engine.clone();
    let (name, declared, target) = (
        item.filename.clone(),
        item.classification.clone(),
        item.target_classification.clone(),
    );
    let hash = sha256.clone();
    let work = move || {
        let markings = engine.markings();
        let (text, mut not_read) = match safe_text(&bytes, &name) {
            Ok(shown) => (shown.text, shown.not_read),
            Err(why) => (String::new(), vec![why]),
        };
        let hidden = hidden_in(&bytes, &name);
        let hidden_before = before.map(|before| hidden_in(&before, &name));
        let report = inspect_file_markings_and_keywords(
            &bytes, &name, &declared, &target, &policy, markings,
        );
        let purview = report.mip_labels.iter().filter(|label| label.enabled);
        let purview = purview.map(|label| match &label.name {
            Some(name) => format!("Microsoft Purview: {name}"),
            None => format!("Microsoft Purview, without a name: {}", label.guid),
        });
        let labels = purview.chain(report.security_labels.iter().map(|l| l.title.clone()));

        let mut places: Vec<(Range<usize>, Kind, String)> = Vec::new();
        places.extend(
            places_of_markings(&text, markings)
                .into_iter()
                .map(|(place, what)| (place, Kind::Marking, what)),
        );
        for word in words
            .iter()
            .map(|word| word.trim())
            .filter(|word| !word.is_empty())
        {
            let word_pattern = RegexBuilder::new(&regex::escape(word))
                .case_insensitive(true)
                .build();
            for found in word_pattern
                .iter()
                .flat_map(|pattern| pattern.find_iter(&text))
                .take(200)
            {
                places.push((found.range(), Kind::Word, word.to_string()));
            }
        }
        places.extend(
            places_in_text(&text, &dlp)
                .into_iter()
                .map(|(place, what)| (place, Kind::Sensitive, what)),
        );
        let picture = picture_address(&bytes, is_cleaned, &mut not_read);
        let (pieces, found, characters) = in_pieces(&text, places, part.offset, PAGE);
        let end = part.offset.saturating_add(PAGE);
        let all_text = [text.as_str()]
            .into_iter()
            .chain(hidden.iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join("\n");
        let mut orders = ai_instructions::passages(&all_text, MOST_ORDERS + 1);
        if orders.len() > MOST_ORDERS {
            orders[MOST_ORDERS] = "… and more".to_string();
        }
        Content {
            sha256: hash,
            size: bytes.len(),
            is_cleaned,
            pieces,
            characters,
            offset: part.offset,
            next_offset: (end < characters).then_some(end),
            found,
            labels: labels.collect(),
            orders,
            hidden,
            hidden_before: hidden_before.unwrap_or_default(),
            not_read,
            words_withheld,
            picture,
        }
    };
    let content = tokio::task::spawn_blocking(work)
        .await
        .map_err(|err| ApiError::Internal(format!("The file could not be read: {err}")))?;

    // Nobody sees the content without a trace of it.
    state.audit_before_handing_over(
        &caller.user.username,
        "transfer.look",
        &item.id,
        json!({ "sha256": sha256, "offset": part.offset, "characters": content.characters }),
    )?;
    if content.next_offset.is_none() {
        state
            .db()
            .note_look(&item.id, &caller.user.username, &sha256)?;
    }
    ok(content)
}

/// The text in a file that nobody sees. There can be a lot of it, and some is enough to decide.
fn hidden_in(bytes: &[u8], name: &str) -> Vec<String> {
    const MOST: usize = 50;
    const LONGEST: usize = 1_000;
    let mut out: Vec<String> = Vec::new();
    let mut more = 0;
    for text in HiddenTextAnalyzerService::hidden(bytes, name) {
        let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
        let mut shown: String = text.chars().take(LONGEST).collect();
        if shown.len() < text.len() {
            shown.push('…');
        }
        if shown.is_empty() || out.contains(&shown) {
            continue;
        }
        match out.len() < MOST {
            true => out.push(shown),
            false => more += 1,
        }
    }
    if more > 0 {
        out.push(format!("… and {more} more"));
    }
    out
}

/// A cleaned picture as an address that a browser shows. One that was not cleaned is not shown.
fn picture_address(bytes: &[u8], is_cleaned: bool, not_read: &mut Vec<String>) -> Option<String> {
    let kind = gantry_identify::identify_bytes(bytes).file_type;
    let is_shown = [
        "image/png",
        "image/jpeg",
        "image/gif",
        "image/webp",
        "image/bmp",
    ];
    if !is_shown.contains(&&*kind) {
        return None;
    }
    if !is_cleaned || bytes.len() > MOST_OF_A_PICTURE {
        not_read
            .push("The picture itself: it was not cleaned, or is too large to show".to_string());
        return None;
    }
    Some(format!("data:{kind};base64,{}", STANDARD.encode(bytes)))
}

/// Cut `text` where something needs a second look, and take the part from `offset` characters on. Also
/// counts what was found in all of it, and its characters. If two places overlap, the first kind counts.
fn in_pieces(
    text: &str,
    mut places: Vec<(Range<usize>, Kind, String)>,
    offset: usize,
    most: usize,
) -> (Vec<Piece>, Vec<Found>, usize) {
    places.sort_by(|a, b| (a.0.start, a.1, b.0.end).cmp(&(b.0.start, b.1, a.0.end)));
    let mut kept: Vec<(Range<usize>, Kind, String)> = Vec::new();
    for place in places {
        let is_free = kept
            .last()
            .is_none_or(|(last, ..)| last.end <= place.0.start);
        if is_free && !place.0.is_empty() && text.get(place.0.clone()).is_some() {
            kept.push(place);
        }
    }
    let mut found: Vec<Found> = Vec::new();
    for (_, kind, what) in &kept {
        match found
            .iter_mut()
            .find(|f| f.kind == *kind && f.what == *what)
        {
            Some(known) => known.count += 1,
            None => found.push(Found {
                kind: *kind,
                what: what.clone(),
                count: 1,
            }),
        }
    }
    found.sort_by(|a, b| (a.kind, &a.what).cmp(&(b.kind, &b.what)));

    let at = |characters: usize| {
        let mut all = text.char_indices();
        all.nth(characters).map_or(text.len(), |(at, _)| at)
    };
    let (from, to) = (at(offset), at(offset.saturating_add(most)));
    let mut pieces = Vec::new();
    let mut add = |range: Range<usize>, about: Option<(Kind, &String)>| {
        let (start, end) = (range.start.max(from), range.end.min(to));
        if start < end {
            pieces.push(Piece {
                text: text[start..end].to_string(),
                kind: about.map(|(kind, _)| kind),
                what: about.map(|(_, what)| what.clone()),
            });
        }
    };
    let mut done = 0;
    for (place, kind, what) in &kept {
        add(done..place.start, None);
        add(place.clone(), Some((*kind, what)));
        done = place.end;
    }
    add(done..text.len(), None);
    (pieces, found, text.chars().count())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_text_is_cut_where_something_was_found() {
        let text = "Café PROTECTED plan, TFN 123 456 782.";
        let place = |what: &str| {
            let start = text.find(what).unwrap();
            start..start + what.len()
        };
        let places = vec![
            (place("123 456 782"), Kind::Sensitive, "TFN".to_string()),
            (place("PROTECTED"), Kind::Marking, "PROTECTED".to_string()),
            // Something else in the same place, and nothing at all.
            (place("PROTECTED plan"), Kind::Word, "plan".to_string()),
            (3..3, Kind::Word, "nothing".to_string()),
        ];
        let (pieces, found, characters) = in_pieces(text, places.clone(), 0, 1_000);
        let shown: String = pieces.iter().map(|p| p.text.as_str()).collect();
        assert_eq!((shown.as_str(), characters), (text, 37));
        let about: Vec<(&str, Option<Kind>)> =
            pieces.iter().map(|p| (p.text.as_str(), p.kind)).collect();
        assert_eq!(
            about,
            [
                ("Café ", None),
                ("PROTECTED", Some(Kind::Marking)),
                (" plan, TFN ", None),
                ("123 456 782", Some(Kind::Sensitive)),
                (".", None)
            ]
        );
        assert_eq!(found.len(), 2);

        // A part of it, which starts within something that was found.
        let (pieces, found, _) = in_pieces(text, places, 9, 8);
        let shown: Vec<&str> = pieces.iter().map(|p| p.text.as_str()).collect();
        assert_eq!(shown, ["ECTED", " pl"]);
        assert_eq!(found.len(), 2);
    }
}
