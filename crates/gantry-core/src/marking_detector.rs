//! Content-level protective marking detection, Microsoft Purview (MIP) sensitivity label
//! parsing, RMS/IRM encryption detection, and per-policy dirty-word / caveat scanning.
//!
//! Supports ISM-1965, ISM-1187, ISM-0669, and ISM-1535 controls across:
//! - PDF (Info dictionary, XMP metadata, literal & hex strings, TJ arrays, trailer encryption check)
//! - OOXML (`.docx`, `.xlsx`, `.pptx`, `.dotx`, `.xltx`, `.ppsx`: `docProps/core.xml`,
//!   `docProps/custom.xml`, modern M365 `docMetadata/LabelInfo.xml`, headers, footers,
//!   footnotes, endnotes, comments, slideMasters, slideLayouts, notesSlides, body/sheets)
//! - ODF (`.odt`, `.ods`, `.odp`, `.odg`: `meta.xml`, `styles.xml`, `content.xml`)
//! - Generic ZIP archives (recursive bounded inspection of inner files)
//! - Email (`.eml`: headers including `X-Protective-Marking`, `Classification`, and `Subject`; message
//!   text; and attachments and forwarded messages, all after undoing transfer and header encodings)
//! - Plain text, CSV, HTML, JSON, XML (UTF-8 and UTF-16 BOM aware)

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read};
use std::ops::Range;
use std::sync::OnceLock;

use gantry_markings::ClassificationEngine;
use gantry_models::DirectionalPolicy;
use gantry_services::cdr::recording_notes;
use gantry_services::data_uri::data_uris;
use gantry_services::drawings::read_drawing;
use gantry_services::office_text::{
    excel_page_headers, is_shown_attribute, letter_by_number, whole_card_lines,
};
use gantry_services::pdf_extras::{pdf_attachments, pdf_notes};
use gantry_services::security_labels::{self, Category, SecurityLabel};
use gantry_services::xml_text::decode_xml_part;
use gantry_services::{
    decode_encoded_words, displayed_text, extract_mime_parts, holds_encrypted_text,
    message_in_invisible_characters, pdf_shown_text, picture_text, preceded_document, qr_codes,
    read_ole2, rtf_objects, unpack_compressed, wide_runs, wide_runs_in_noise, with_plain_letters,
    without_invisible_characters, MimePartKind, Packed, Preceded,
};
use quick_xml::events::Event;
use quick_xml::Reader;
use regex::Regex;
use serde::{Deserialize, Serialize};
use zip::ZipArchive;

/// The most text read from one document.
const MAX_EXTRACTED_TEXT_BYTES: usize = 32 * 1024 * 1024;
/// The most of a file that is read as it stands.
const MAX_PLAIN_TEXT_BYTES: usize = 32 * 1024 * 1024;
/// Page drawing instructions, which are mostly not text.
const MAX_PDF_CONTENT_BYTES: usize = 256 * 1024 * 1024;
/// Most bytes unpacked from one file, however its archives are nested.
const MAX_UNPACKED_BYTES: usize = 128 * 1024 * 1024;
const MAX_CONTAINER_ENTRIES: usize = 512;
const MAX_ZIP_RECURSION_DEPTH: usize = 3;

/// A single Microsoft Purview (MIP) sensitivity label extracted from OOXML or PDF metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MipSensitivityLabel {
    pub guid: String,
    pub name: Option<String>,
    pub enabled: bool,
    pub site_id: Option<String>,
    pub method: Option<String>,
    pub mapped_classification: Option<String>,
    pub source: String,
}

/// A label of STANAG 4774, which NATO and its partners use, and what it stands for here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FoundSecurityLabel {
    #[serde(flatten)]
    pub label: SecurityLabel,
    /// The policy, the level, and what limits who may have the file, in one line.
    pub title: String,
    pub mapped_classification: Option<String>,
    pub source: String,
}

/// A protective marking hit detected inside a file's text, banner, header/footer, or metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedMarkingHit {
    pub raw_text: String,
    pub normalized_level: String,
    pub rank: i32,
    pub source: String,
}

/// A dirty-word or caveat hit matched against the transfer policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeywordHit {
    pub term: String,
    pub kind: String, // "dirty_word" | "caveat"
    pub source: String,
}

/// Complete content inspection report produced for protective markings, MIP labels,
/// RMS encryption, caveats, and per-policy dirty words.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ContentInspectionReport {
    pub format_inspected: String,
    pub detected_markings: Vec<DetectedMarkingHit>,
    pub highest_detected_marking: Option<String>,
    pub highest_detected_rank: Option<i32>,
    pub mip_labels: Vec<MipSensitivityLabel>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub security_labels: Vec<FoundSecurityLabel>,
    pub rms_protected: bool,
    pub rms_reason: Option<String>,
    pub detected_caveats: Vec<String>,
    pub dirty_word_hits: Vec<KeywordHit>,
    pub blocked_caveat_hits: Vec<KeywordHit>,
    pub exceeds_declared_classification: bool,
    pub exceeds_target_classification: bool,
    pub mip_exceeds_target_classification: bool,
    pub hold_reasons: Vec<String>,
    pub block_recommended: bool,
}

impl ContentInspectionReport {
    /// Add what was found in another reading of the same file.
    fn add(&mut self, other: Self) {
        fn join<T: PartialEq>(all: &mut Vec<T>, more: Vec<T>) {
            for item in more {
                if all.len() < MAX_LISTED && !all.contains(&item) {
                    all.push(item);
                }
            }
        }
        if other.highest_detected_rank > self.highest_detected_rank {
            self.highest_detected_rank = other.highest_detected_rank;
            self.highest_detected_marking = other.highest_detected_marking;
        }
        join(&mut self.detected_markings, other.detected_markings);
        join(&mut self.mip_labels, other.mip_labels);
        join(&mut self.security_labels, other.security_labels);
        join(&mut self.detected_caveats, other.detected_caveats);
        join(&mut self.dirty_word_hits, other.dirty_word_hits);
        join(&mut self.blocked_caveat_hits, other.blocked_caveat_hits);
        join(&mut self.hold_reasons, other.hold_reasons);
        self.rms_protected |= other.rms_protected;
        self.rms_reason = self.rms_reason.take().or(other.rms_reason);
        self.exceeds_declared_classification |= other.exceeds_declared_classification;
        self.exceeds_target_classification |= other.exceeds_target_classification;
        self.mip_exceeds_target_classification |= other.mip_exceeds_target_classification;
        self.block_recommended |= other.block_recommended;
    }
}

#[derive(Debug, Clone)]
struct ExtractedSegment {
    source: String,
    text: String,
}

/// Inspect file bytes for embedded protective markings, Microsoft Purview (MIP) sensitivity
/// labels, RMS/IRM encryption, caveats (`AUSTEO`, `AGAO`, `REL TO`, etc.), and policy dirty words.
pub fn inspect_file_markings_and_keywords(
    bytes: &[u8],
    filename: &str,
    declared_classification: &str,
    target_classification: &str,
    policy: &DirectionalPolicy,
    markings: &ClassificationEngine,
) -> ContentInspectionReport {
    inspect(
        bytes,
        filename,
        declared_classification,
        target_classification,
        policy,
        markings,
        true,
    )
}

/// Inspect the file that rebuilding `original` produced, and add what is found to the report about
/// `original`. The rebuilt file is the one that leaves, and the two steps could read the original
/// in different ways.
#[allow(clippy::too_many_arguments)]
pub fn inspect_rebuilt_file(
    report: &mut ContentInspectionReport,
    rebuilt: &[u8],
    filename: &str,
    declared_classification: &str,
    target_classification: &str,
    policy: &DirectionalPolicy,
    markings: &ClassificationEngine,
) {
    let inspect = || {
        inspect_file_markings_and_keywords(
            rebuilt,
            filename,
            declared_classification,
            target_classification,
            policy,
            markings,
        )
    };
    // Reading pictures takes long, and they were read in the original if that was the same format.
    let mut found = picture_text::passing_over_pictures(inspect);
    if found.format_inspected != report.format_inspected {
        found = inspect();
    }
    report.add(found);
}

/// Inspect only the headers and text of an email, for a caller that inspects each attachment and
/// forwarded message itself (after decrypting it, for example).
pub fn inspect_email_text_markings(
    message: &[u8],
    declared_classification: &str,
    target_classification: &str,
    policy: &DirectionalPolicy,
    markings: &ClassificationEngine,
) -> ContentInspectionReport {
    inspect(
        message,
        "message.eml",
        declared_classification,
        target_classification,
        policy,
        markings,
        false,
    )
}

fn inspect(
    bytes: &[u8],
    filename: &str,
    declared_classification: &str,
    target_classification: &str,
    policy: &DirectionalPolicy,
    markings: &ClassificationEngine,
    include_email_attachments: bool,
) -> ContentInspectionReport {
    let mut report = ContentInspectionReport::default();
    let _timer = picture_text::FileTimer::start();

    // 1. Detect Microsoft Purview RMS / IRM rights-protected encrypted containers FIRST
    if let Some(reason) = detect_rms_or_irm_encryption(bytes, filename) {
        report.rms_protected = true;
        report.rms_reason = Some(reason.clone());
        report.format_inspected = "rms_encrypted".to_string();
        if policy.rms_encrypted_policy.eq_ignore_ascii_case("block") {
            report.block_recommended = true;
            report.hold_reasons.push(format!(
                "RMS/Purview rights-protected file blocked by policy: {reason}"
            ));
        } else {
            report.hold_reasons.push(format!(
                "RMS/Purview rights-protected file held for manual review: {reason}"
            ));
        }
        return report;
    }

    // 2. Extract text segments + MIP metadata by magic bytes (not trusting extension alone)
    let mut segments: Vec<ExtractedSegment> = Vec::new();
    let mut mip_raw_props: Vec<(String, String, String)> = Vec::new();
    let mut inspection_warnings: Vec<String> = Vec::new();
    let mut unpack_budget = MAX_UNPACKED_BYTES;

    push_name("filename", filename, &mut segments);

    if include_email_attachments {
        extract_any_file(
            bytes,
            filename,
            0,
            &mut report.format_inspected,
            &mut segments,
            &mut mip_raw_props,
            &mut inspection_warnings,
            &mut unpack_budget,
        );
    } else {
        report.format_inspected = "eml".to_string();
        extract_eml_segments(
            bytes,
            filename,
            None,
            &mut segments,
            &mut mip_raw_props,
            &mut inspection_warnings,
            &mut unpack_budget,
        );
    }

    // An email has its label in a header, in Base64.
    let headers = segments.iter().filter(|s| s.source == "eml:headers");
    let in_headers: Vec<String> = headers
        .filter_map(|s| security_labels::in_mail_header(&s.text))
        .collect();
    segments.extend(in_headers.into_iter().map(|text| ExtractedSegment {
        source: "eml:label".to_string(),
        text,
    }));

    // Read web pages, HTML email, and RTF as they look on screen, as well as in their raw form.
    for i in 0..segments.len() {
        // The characters that turn text around are among those taken out next.
        if is_turned_around(&segments[i].text) {
            let shown = without_invisible_characters(&segments[i].text);
            let shown = shown.as_deref().unwrap_or(&segments[i].text);
            segments.push(ExtractedSegment {
                source: segments[i].source.clone(),
                text: shown.chars().rev().collect(),
            });
        }
        if let Some(text) = message_in_invisible_characters(&segments[i].text) {
            segments.push(ExtractedSegment {
                source: segments[i].source.clone(),
                text,
            });
        }
        if let Some(text) = without_invisible_characters(&segments[i].text) {
            segments[i].text = text;
        }
        if let Some(text) = qr_codes::said_in(&segments[i].text) {
            segments.push(ExtractedSegment {
                source: segments[i].source.clone(),
                text,
            });
        }
        if let Some(text) = displayed_text(&segments[i].text) {
            segments.push(ExtractedSegment {
                source: segments[i].source.clone(),
                text,
            });
        }
    }
    // Then as words written with letters from other alphabets, or with digits, are meant to look.
    for i in 0..segments.len() {
        let plain = with_plain_letters(&segments[i].text);
        let shown = plain.as_deref().unwrap_or(&segments[i].text);
        let spelled = digits_read_as_letters(shown);
        let closed_up = letters_set_apart(shown);
        let others = [spelled, closed_up].into_iter().flatten();
        for text in plain.clone().into_iter().chain(others) {
            segments.push(ExtractedSegment {
                source: segments[i].source.clone(),
                text,
            });
        }
    }

    if policy.enforce_content_marking_match {
        for warn in inspection_warnings {
            report.hold_reasons.push(warn);
        }
    }

    for seg in &segments {
        for (field, value) in mip_fields_in_text(&seg.text) {
            mip_raw_props.push((seg.source.clone(), field, value));
        }
    }

    // 3. Parse Microsoft Purview (MIP) sensitivity labels from extracted properties
    //    (Council M1: ONLY treat `enabled == true` labels as active; hold unmapped enabled labels!)
    report.mip_labels = parse_mip_labels(&mip_raw_props, &policy.mip_label_map, markings);
    for lbl in &report.mip_labels {
        if !lbl.enabled {
            continue;
        }
        if let Some(ref mapped) = lbl.mapped_classification {
            if let Some(rank) = level_rank_for_engine(mapped, markings) {
                report.detected_markings.push(DetectedMarkingHit {
                    raw_text: format!(
                        "MIP:{} ({})",
                        lbl.name.as_deref().unwrap_or(&lbl.guid),
                        lbl.guid
                    ),
                    normalized_level: mapped.clone(),
                    rank,
                    source: lbl.source.clone(),
                });
            }
        } else if policy.enforce_content_marking_match {
            report.mip_exceeds_target_classification = true;
            report.hold_reasons.push(format!(
                "Active Microsoft Purview label '{}' ({}) has no classification mapping configured",
                lbl.name.as_deref().unwrap_or("unnamed"),
                lbl.guid
            ));
        }
    }

    // Labels that say whose rules they follow. What they stand for here is up to the policy.
    for seg in &segments {
        for label in security_labels::find(&seg.text) {
            let is_known = |known: &FoundSecurityLabel| known.label == label;
            if report.security_labels.iter().any(is_known)
                || report.security_labels.len() >= MAX_LISTED
            {
                continue;
            }
            let mapped = level_of_label(&label, &policy.mip_label_map, markings);
            if let Some((mapped, rank)) = mapped
                .as_ref()
                .and_then(|m| Some((m, level_rank_for_engine(m, markings)?)))
            {
                report.detected_markings.push(DetectedMarkingHit {
                    raw_text: label.level(),
                    normalized_level: mapped.clone(),
                    rank,
                    source: seg.source.clone(),
                });
            } else if policy.enforce_content_marking_match {
                report.exceeds_declared_classification = true;
                report.hold_reasons.push(format!(
                    "The security label '{}' follows the rules of '{}', and the policy does not say which marking it stands for",
                    label.level(),
                    label.policy
                ));
            }
            report.security_labels.push(FoundSecurityLabel {
                title: label.title(),
                mapped_classification: mapped,
                source: seg.source.clone(),
                label,
            });
        }
    }

    // 4. Scan all extracted segments for protective markings (PSPF + TLP + AGSVA SEC= headers)
    for seg in &segments {
        scan_segment_for_markings(
            &seg.source,
            &seg.text,
            markings,
            &mut report.detected_markings,
        );
    }

    // Deduplicate hits and compute highest detected marking
    let mut seen_hits = BTreeSet::new();
    report.detected_markings.retain(|h| {
        seen_hits.insert((
            h.normalized_level.clone(),
            h.source.clone(),
            h.raw_text.clone(),
        ))
    });

    for hit in &report.detected_markings {
        if report
            .highest_detected_rank
            .is_none_or(|cur| hit.rank > cur)
        {
            report.highest_detected_rank = Some(hit.rank);
            report.highest_detected_marking = Some(hit.normalized_level.clone());
        }
    }

    // 5. Compare detected marking & MIP label against declared and target classification
    let declared_rank = level_rank_for_engine(declared_classification, markings).unwrap_or(0);
    let target_rank = level_rank_for_engine(target_classification, markings).unwrap_or(0);

    if policy.enforce_content_marking_match {
        if let (Some(det_rank), Some(ref det_lvl)) = (
            report.highest_detected_rank,
            &report.highest_detected_marking,
        ) {
            if det_rank > declared_rank {
                report.exceeds_declared_classification = true;
                report.hold_reasons.push(format!(
                    "Embedded protective marking '{det_lvl}' exceeds declared classification '{declared_classification}'"
                ));
            }
            if det_rank > target_rank {
                report.exceeds_target_classification = true;
                report.hold_reasons.push(format!(
                    "Embedded protective marking '{det_lvl}' exceeds target domain classification '{target_classification}'"
                ));
            }
        }
        for lbl in &report.mip_labels {
            if !lbl.enabled {
                continue;
            }
            if let Some(ref mapped) = lbl.mapped_classification {
                if let Some(r) = level_rank_for_engine(mapped, markings) {
                    if r > target_rank {
                        report.mip_exceeds_target_classification = true;
                        report.hold_reasons.push(format!(
                            "Microsoft Purview label '{}' mapped to '{mapped}' exceeds target classification '{target_classification}'",
                            lbl.name.as_deref().unwrap_or(&lbl.guid)
                        ));
                    }
                }
            }
        }
    }

    // 6. Detect caveats (case-sensitive uppercase tokens to avoid HTML `rel=` prose false positives)
    //    and match per-policy dirty words (whitespace-collapsed, case-insensitive).
    //    The email standard writes them as fields, in any case and with hyphens.
    let known_caveats = [
        "AUSTEO",
        "AGAO",
        "REL TO",
        "NATIONAL CABINET",
        "CABINET",
        "LEGAL PRIVILEGE",
        "PERSONAL PRIVACY",
        "EYES ONLY",
    ];
    let mut found_caveats = BTreeSet::new();
    for seg in &segments {
        let normalized_ws = collapse_whitespace(&seg.text);
        let upper_ws = normalized_ws.to_ascii_uppercase();
        let without_hyphens = hyphens_as_spaces(&normalized_ws);
        let fields = caveat_fields(&normalized_ws);
        let has_caveat = |name: &str| {
            // Case-sensitive uppercase match for known caveats to avoid prose false positives
            contains_word_token(&normalized_ws, name)
                || contains_word_token(&without_hyphens, name)
                || fields.iter().any(|field| field == name)
        };

        for cav in known_caveats {
            if has_caveat(cav) {
                found_caveats.insert(cav.to_string());
            }
        }
        if releasable_to_regex().is_match(&seg.text) {
            found_caveats.insert("REL TO".to_string());
        }
        // The file decides how many there are, so do not list them all.
        for field in &fields {
            if found_caveats.len() < MAX_LISTED_CAVEATS {
                found_caveats.insert(field.clone());
            }
        }

        // Check policy blocked_caveats (case-sensitive uppercase; normalize bare "REL" to "REL TO"
        // unless appearing inside explicit caveat delimiters like "//REL" or "REL TO")
        for blocked in &policy.blocked_caveats {
            let trimmed = collapse_whitespace(blocked);
            if trimmed.is_empty() {
                continue;
            }
            let target_tok = trimmed.to_ascii_uppercase();
            let matched = if target_tok == "REL" {
                has_caveat("REL TO")
                    || releasable_to_regex().is_match(&seg.text)
                    || normalized_ws.contains("//REL")
                    || normalized_ws.contains("REL/")
            } else {
                has_caveat(&target_tok)
            };
            if matched {
                report.blocked_caveat_hits.push(KeywordHit {
                    term: trimmed,
                    kind: "caveat".to_string(),
                    source: seg.source.clone(),
                });
            }
        }

        // Check policy dirty_words (case-insensitive, whitespace-collapsed)
        for word in &policy.dirty_words {
            let trimmed = collapse_whitespace(word);
            if trimmed.is_empty() {
                continue;
            }
            if contains_word_token(&upper_ws, &trimmed.to_ascii_uppercase()) {
                report.dirty_word_hits.push(KeywordHit {
                    term: trimmed,
                    kind: "dirty_word".to_string(),
                    source: seg.source.clone(),
                });
            }
        }
    }
    let limits = report.security_labels.iter().flat_map(|l| l.label.limits());
    let limits: BTreeSet<&Category> = limits.collect();
    if limits.iter().any(|limit| limit.is_releasability()) {
        found_caveats.insert("REL TO".to_string());
    }
    // Nobody can declare the others, so a person has to look.
    let others = limits.iter().filter(|limit| !limit.is_releasability());
    let others: Vec<String> = others.map(|limit| limit.title()).collect();
    if policy.enforce_content_marking_match {
        for limit in others {
            report.exceeds_declared_classification = true;
            report.hold_reasons.push(format!(
                "The security label says '{limit}', which limits who may have the file"
            ));
        }
    }
    report.detected_caveats = found_caveats.into_iter().collect();

    // A releasability caveat narrows who may receive the file even when the level is unchanged,
    // so one that the submitter did not declare is an under-declared marking.
    if policy.enforce_content_marking_match {
        let declared_upper = declared_classification.to_ascii_uppercase();
        for cav in ["AUSTEO", "AGAO", "REL TO", "EYES ONLY"] {
            let declared = declared_upper.contains(cav)
                || (cav == "REL TO" && declared_upper.contains("//REL"));
            if !declared && report.detected_caveats.iter().any(|c| c == cav) {
                report.exceeds_declared_classification = true;
                report.hold_reasons.push(format!(
                    "Embedded releasability caveat '{cav}' is missing from declared classification '{declared_classification}'"
                ));
            }
        }
        // Nobody can declare these, so a person has to look.
        for cav in &report.detected_caveats {
            if ["CODEWORD ", "FOREIGN GOVERNMENT ", "EXCLUSIVE FOR "]
                .iter()
                .any(|kind| cav.starts_with(kind))
            {
                report.exceeds_declared_classification = true;
                report.hold_reasons.push(format!(
                    "Embedded caveat '{cav}' limits who may have the file"
                ));
            }
        }
    }

    let mut seen_kw = BTreeSet::new();
    report
        .dirty_word_hits
        .retain(|h| seen_kw.insert((h.term.to_ascii_lowercase(), h.source.clone())));
    let mut seen_cav = BTreeSet::new();
    report
        .blocked_caveat_hits
        .retain(|h| seen_cav.insert((h.term.to_ascii_lowercase(), h.source.clone())));

    if !report.blocked_caveat_hits.is_empty() {
        report
            .hold_reasons
            .push("Restricted handling caveat detected in document content".to_string());
    }
    if !report.dirty_word_hits.is_empty() {
        report
            .hold_reasons
            .push("Policy-restricted keyword detected in document content".to_string());
    }

    // The file decides how many of these there are. A few are enough to act on.
    let left_out = report.hold_reasons.len().saturating_sub(MAX_LISTED);
    report.hold_reasons.truncate(MAX_LISTED);
    if left_out > 0 {
        report
            .hold_reasons
            .push(format!("{left_out} more reasons are not listed"));
    }
    report.mip_labels.truncate(MAX_LISTED);
    report.detected_markings.truncate(MAX_LISTED);
    report.dirty_word_hits.truncate(MAX_LISTED);
    report.blocked_caveat_hits.truncate(MAX_LISTED);
    report
}

/// The words in `text` whose letters stand apart, as in `S E C R E T` or one below the other, put
/// back together. More space than that is between words. Returns `None` if there are none.
fn letters_set_apart(text: &str) -> Option<String> {
    static WORDS: OnceLock<Regex> = OnceLock::new();
    let words = WORDS.get_or_init(|| {
        Regex::new(r"(?-u:\b)[A-Z](?:\s{1,6}[A-Z:]){4,40}(?-u:\b)").expect("spaced word regex")
    });
    let mut out = String::new();
    for found in words.find_iter(text).take(1000) {
        let mut spaces = 0;
        for c in found.as_str().chars() {
            if c.is_whitespace() {
                spaces += 1;
                continue;
            }
            if spaces > 1 {
                out.push(' ');
            }
            spaces = 0;
            out.push(c);
        }
        out.push('\n');
    }
    (!out.is_empty()).then_some(out)
}

/// Whether some of `text` is shown from right to left although its letters go the other way.
fn is_turned_around(text: &str) -> bool {
    static MARKUP: OnceLock<Regex> = OnceLock::new();
    text.contains(['\u{202E}', '\u{202D}'])
        || MARKUP
            .get_or_init(|| Regex::new(r"(?i)<bdo(?-u:\b)|bidi-override").expect("direction regex"))
            .is_match(text)
}

/// `text` with the letters put back in words in capitals where one or two digits stand in for them,
/// such as `PR0TECTED` and `TOP 5ECRET`. Returns `None` if there are none.
fn digits_read_as_letters(text: &str) -> Option<String> {
    static WORD: OnceLock<Regex> = OnceLock::new();
    let word = WORD.get_or_init(|| {
        Regex::new(r"(?-u:\b)(?:[A-Z]+[013578]|[013578][A-Z])[A-Z013578]*(?-u:\b)")
            .expect("word regex")
    });
    let mut changed = false;
    let spelled = word.replace_all(text, |found: &regex::Captures<'_>| {
        let word = &found[0];
        if word.len() < 5 || word.bytes().filter(u8::is_ascii_digit).count() > 2 {
            return word.to_string();
        }
        changed = true;
        let letter = |c| match c {
            '0' => 'O',
            '1' => 'I',
            '3' => 'E',
            '5' => 'S',
            '7' => 'T',
            '8' => 'B',
            other => other,
        };
        word.chars().map(letter).collect()
    });
    changed.then(|| spelled.into_owned())
}

/// Inspect a file or folder name. Underscores usually stand in for spaces in names, but the
/// matching rules treat them as letters, so `SECRET_briefing.pdf` is also read with spaces.
fn push_name(source: &str, name: &str, segments: &mut Vec<ExtractedSegment>) {
    let mut push = |text: String| {
        segments.push(ExtractedSegment {
            source: source.to_string(),
            text,
        });
    };
    push(name.to_string());
    if name.contains('_') {
        push(name.replace('_', " "));
    }
}

fn holds_a_file(bytes: &[u8]) -> bool {
    bytes.starts_with(b"%PDF-")
        || bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"{\\rtf")
        || read_ole2(bytes, 0).is_some()
        || unpack_compressed(bytes, "", 0).is_some()
        || looks_like_eml(bytes)
        || preceded_document(bytes) != Preceded::default()
}

/// Read a file found inside another one, which is `depth` levels down itself.
fn extract_inner_file(
    bytes: &[u8],
    name: &str,
    depth: usize,
    segments: &mut Vec<ExtractedSegment>,
    mip_raw_props: &mut Vec<(String, String, String)>,
    warnings: &mut Vec<String>,
    unpack_budget: &mut usize,
) {
    push_name("embedded:name", name, segments);
    if depth >= MAX_ZIP_RECURSION_DEPTH {
        warnings.push(format!(
            "Embedded file '{name}' exceeded maximum inspection recursion depth ({MAX_ZIP_RECURSION_DEPTH})"
        ));
        return;
    }
    extract_any_file(
        bytes,
        name,
        depth + 1,
        &mut String::new(),
        segments,
        mip_raw_props,
        warnings,
        unpack_budget,
    );
}

#[allow(clippy::too_many_arguments)]
fn extract_any_file(
    bytes: &[u8],
    filename: &str,
    depth: usize,
    format_out: &mut String,
    segments: &mut Vec<ExtractedSegment>,
    mip_raw_props: &mut Vec<(String, String, String)>,
    warnings: &mut Vec<String>,
    unpack_budget: &mut usize,
) {
    let lower_name = filename.to_ascii_lowercase();
    // This goes by the content first, because a picture can be given any name.
    let picture = picture_text::read_picture(bytes, filename);
    let is_picture = picture.is_some();
    if let Some(picture) = picture {
        push_picture_text(&format!("picture:{filename}"), picture, segments, warnings);
    }
    if let Some(drawing) = read_drawing(bytes) {
        for text in [drawing.text, drawing.joined] {
            segments.push(ExtractedSegment {
                source: format!("drawing:{filename}"),
                text,
            });
        }
        for picture in &drawing.pictures {
            if let Some(picture) = picture_text::read_picture(picture, "") {
                push_picture_text(&format!("drawing:{filename}"), picture, segments, warnings);
            }
        }
    }
    // The rest of an RTF document is read as text below.
    match rtf_objects(bytes) {
        Some(Ok(files)) => {
            for file in files {
                if file.bytes.len() > MAX_PLAIN_TEXT_BYTES.min(*unpack_budget) {
                    warnings.push(format!(
                        "Files embedded in '{filename}' exceeded total extraction budget; held for review"
                    ));
                    break;
                }
                *unpack_budget -= file.bytes.len();
                extract_inner_file(
                    &file.bytes,
                    &file.name,
                    depth,
                    segments,
                    mip_raw_props,
                    warnings,
                    unpack_budget,
                );
            }
        }
        Some(Err(reason)) => warnings.push(format!(
            "'{filename}' could not be read for marking inspection: {reason}"
        )),
        None => {}
    }
    let preceded = preceded_document(bytes);
    let is_alone = preceded.pdf.is_none() && !preceded.is_zip;
    if let Some(notes) = is_alone.then(|| recording_notes(bytes)).flatten() {
        if depth == 0 {
            *format_out = "recording".to_string();
        }
        // The pictures and the sound have no letters, and there is a lot of them.
        push_raw_text(&notes, filename, depth, false, segments, warnings);
        return;
    }
    if let Some(pdf) = preceded.pdf {
        extract_pdf_segments(
            pdf,
            filename,
            depth,
            segments,
            mip_raw_props,
            warnings,
            unpack_budget,
        );
    }
    if preceded.is_zip {
        extract_zip_or_office_container(
            bytes,
            filename,
            depth,
            &mut String::new(),
            segments,
            mip_raw_props,
            warnings,
            unpack_budget,
        );
    }
    if bytes.starts_with(b"%PDF-") {
        if depth == 0 {
            *format_out = "pdf".to_string();
        }
        extract_pdf_segments(
            bytes,
            filename,
            depth,
            segments,
            mip_raw_props,
            warnings,
            unpack_budget,
        );
    } else if bytes.starts_with(b"PK\x03\x04") {
        extract_zip_or_office_container(
            bytes,
            filename,
            depth,
            format_out,
            segments,
            mip_raw_props,
            warnings,
            unpack_budget,
        );
    } else if let Some(streams) = read_ole2(bytes, MAX_PLAIN_TEXT_BYTES.min(*unpack_budget)) {
        if depth == 0 {
            *format_out = "legacy-office".to_string();
        }
        let streams = match streams {
            Ok(streams) => streams,
            Err(reason) => {
                // It may have been unpacked up to the limit before it failed.
                *unpack_budget = unpack_budget.saturating_sub(MAX_PLAIN_TEXT_BYTES);
                warnings.push(format!(
                    "'{filename}' could not be read for marking inspection: {reason}"
                ));
                return;
            }
        };
        for stream in streams {
            *unpack_budget = unpack_budget.saturating_sub(stream.bytes.len());
            if let Some(reason) = &stream.unread {
                warnings.push(format!(
                    "'{filename}' could not be read for marking inspection: {reason}"
                ));
            }
            // Attachments and embedded documents are whole files in a stream of their own.
            if stream.embedded.is_some() || holds_a_file(&stream.bytes) {
                extract_inner_file(
                    &stream.bytes,
                    stream.embedded.as_ref().unwrap_or(&stream.path),
                    depth,
                    segments,
                    mip_raw_props,
                    warnings,
                    unpack_budget,
                );
            }
            if !stream.text.is_empty() {
                let source = format!("ole2:{}", stream.path);
                if stream.path.ends_with("Workbook") || stream.path.ends_with("Book") {
                    segments.push(ExtractedSegment {
                        source: source.clone(),
                        text: excel_page_headers(&stream.text),
                    });
                }
                segments.push(ExtractedSegment {
                    source,
                    text: stream.text,
                });
            }
        }
    } else if let Some(unpacked) =
        unpack_compressed(bytes, filename, MAX_PLAIN_TEXT_BYTES.min(*unpack_budget))
    {
        if depth == 0 {
            *format_out = "archive".to_string();
        }
        if depth >= MAX_ZIP_RECURSION_DEPTH {
            warnings.push(format!(
                "Nested archive '{filename}' exceeded maximum inspection recursion depth ({MAX_ZIP_RECURSION_DEPTH})"
            ));
            return;
        }
        let files = match unpacked {
            Ok(files) => files,
            Err(reason) => {
                // It may have been unpacked up to the limit before it failed.
                *unpack_budget = unpack_budget.saturating_sub(MAX_PLAIN_TEXT_BYTES);
                warnings.push(format!(
                    "'{filename}' could not be opened for marking inspection: {reason}"
                ));
                // What it does not compress can be seen all the same.
                let shown = &bytes[..bytes.len().min(MAX_PLAIN_TEXT_BYTES)];
                segments.push(ExtractedSegment {
                    source: format!("raw:{filename}"),
                    text: without_noise(String::from_utf8_lossy(shown).into_owned()).0,
                });
                return;
            }
        };
        for (_, content) in &files {
            *unpack_budget = unpack_budget.saturating_sub(content.len());
        }
        for (name, content) in files {
            push_name("zip:entry-name", &name, segments);
            extract_any_file(
                &content,
                &name,
                depth + 1,
                &mut String::new(),
                segments,
                mip_raw_props,
                warnings,
                unpack_budget,
            );
        }
    } else if !is_picture && (is_message_name(&lower_name) || looks_like_eml(bytes)) {
        if depth == 0 {
            *format_out = "eml".to_string();
        }
        extract_eml_segments(
            bytes,
            filename,
            Some(depth),
            segments,
            mip_raw_props,
            warnings,
            unpack_budget,
        );
    } else {
        if depth == 0 {
            *format_out = if is_picture { "picture" } else { "text" }.to_string();
        }
        let text = push_raw_text(bytes, filename, depth, is_picture, segments, warnings);
        extract_data_uris(
            &text,
            filename,
            depth,
            segments,
            mip_raw_props,
            warnings,
            unpack_budget,
        );
    }
}

/// Add the letters in `bytes` as they are, and return them.
fn push_raw_text(
    bytes: &[u8],
    filename: &str,
    depth: usize,
    is_picture: bool,
    segments: &mut Vec<ExtractedSegment>,
    warnings: &mut Vec<String>,
) -> String {
    let text = decode_text_utf8_or_utf16(bytes);
    let (mut text, is_noise) = without_noise(text);
    if is_noise && text.len() > MAX_PLAIN_TEXT_BYTES {
        text.truncate(text.floor_char_boundary(MAX_PLAIN_TEXT_BYTES));
        warnings.push(format!(
            "'{filename}' has more text than can be inspected ({MAX_PLAIN_TEXT_BYTES} bytes); held for review"
        ));
    }
    if holds_encrypted_text(&text) {
        warnings.push(format!(
            "'{filename}' could not be read for marking inspection: it holds an encrypted message"
        ));
    }
    if !text.trim().is_empty() {
        let source = if depth == 0 {
            "body".to_string()
        } else {
            format!("zip:{filename}")
        };
        segments.extend(whole_card_lines(&text).map(|text| ExtractedSegment {
            source: source.clone(),
            text,
        }));
        // Windows programs and many other files keep text with two bytes for each letter.
        if !is_picture && bytes.contains(&0) {
            let read = if is_noise {
                wide_runs_in_noise
            } else {
                wide_runs
            };
            segments.push(ExtractedSegment {
                source: source.clone(),
                text: read(bytes),
            });
        }
        segments.push(ExtractedSegment {
            source,
            text: text.clone(),
        });
    }
    text
}

/// Read the files that a web page or a drawing holds as `data:` addresses.
fn extract_data_uris(
    text: &str,
    filename: &str,
    depth: usize,
    segments: &mut Vec<ExtractedSegment>,
    mip_raw_props: &mut Vec<(String, String, String)>,
    warnings: &mut Vec<String>,
    unpack_budget: &mut usize,
) {
    match data_uris(text, MAX_PLAIN_TEXT_BYTES.min(*unpack_budget)) {
        Ok(files) => {
            for file in files {
                *unpack_budget = unpack_budget.saturating_sub(file.len());
                extract_inner_file(
                    &file,
                    "data",
                    depth,
                    segments,
                    mip_raw_props,
                    warnings,
                    unpack_budget,
                );
            }
        }
        Err(reason) => warnings.push(format!(
            "'{filename}' could not be read for marking inspection: {reason}"
        )),
    }
}

/// OOXML parts that never carry document text. Everything else under `word/`, `xl/` and `ppt/`
/// is inspected, because the main part can have any name (`word/document2.xml`).
fn is_ooxml_formatting_part(lower: &str) -> bool {
    let leaf = lower.rsplit('/').next().unwrap_or(lower);
    lower.contains("/theme/")
        || lower.contains("/_rels/")
        || matches!(
            leaf,
            "styles.xml"
                | "stylewitheffects.xml"
                | "settings.xml"
                | "websettings.xml"
                | "fonttable.xml"
                | "calcchain.xml"
                | "tablestyles.xml"
                | "presprops.xml"
                | "viewprops.xml"
        )
}

/// Parts of an Office or OpenDocument file that hold settings and never the reader's text. The
/// `customXml` folder can list every classification a site uses, as choices and not as a marking.
fn is_office_housekeeping(lower: &str) -> bool {
    let leaf = lower.rsplit('/').next().unwrap_or(lower);
    let is_xml = leaf.ends_with(".xml") || leaf.ends_with(".vml");
    leaf.is_empty()
        || leaf.ends_with(".rels")
        || matches!(
            leaf,
            "[content_types].xml" | "mimetype" | "manifest.rdf" | "layout-cache" | "settings.xml"
        )
        || ((leaf.ends_with(".odttf") || leaf.ends_with(".fntdata")) && lower.contains("/fonts/"))
        || (is_xml
            && [
                "word/",
                "xl/",
                "ppt/",
                "docprops/",
                "customxml/",
                "meta-inf/",
                "configurations2/",
            ]
            .iter()
            .any(|folder| lower.starts_with(folder)))
}

fn push_picture_text(
    source: &str,
    picture: picture_text::PictureText,
    segments: &mut Vec<ExtractedSegment>,
    warnings: &mut Vec<String>,
) {
    if !picture.text.trim().is_empty() {
        segments.push(ExtractedSegment {
            source: source.to_string(),
            text: picture.text,
        });
    }
    if let Some(reason) = picture.unread {
        warnings.push(format!(
            "Pictures could not be read for marking inspection: {reason}; held for review"
        ));
    }
}

/// Whether this is a kind of picture that has nothing but dots in it. Drawings also have text, and
/// other media can hold things that cannot be checked here.
fn is_photo(bytes: &[u8]) -> bool {
    const KINDS: &[&str] = &[
        "bmp", "gif", "icon", "jpeg", "png", "pnm", "qoi", "tiff", "webp",
    ];
    gantry_identify::identify_binary(bytes)
        .and_then(|found| found.file_type.strip_prefix("image/").map(str::to_string))
        .is_some_and(|kind| KINDS.contains(&kind.as_str()))
}

/// What could be text in data that mostly is none, such as a program, and whether it is such data.
/// Everything else stays as it is. Without this, looking at noise takes 130 times its size in memory.
fn without_noise(text: String) -> (String, bool) {
    const GAP: char = char::REPLACEMENT_CHARACTER;
    let gaps: usize = text.matches(GAP).map(str::len).sum();
    if gaps <= text.len() / 8 {
        return (text, false);
    }
    let mut kept = String::new();
    for run in text.split(GAP) {
        if run.chars().nth(3).is_some() {
            kept.push_str(run);
            kept.push(GAP);
        }
    }
    (kept, true)
}

fn decode_text_utf8_or_utf16(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFF, 0xFE]) && bytes.len() >= 4 {
        let u16s: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        return String::from_utf16_lossy(&u16s);
    }
    if bytes.starts_with(&[0xFE, 0xFF]) && bytes.len() >= 4 {
        let u16s: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes(*c))
            .collect();
        return String::from_utf16_lossy(&u16s);
    }
    String::from_utf8_lossy(bytes).into_owned()
}

/// Detect Microsoft Purview RMS / IRM rights-protected encrypted Office or PDF files.
fn detect_rms_or_irm_encryption(bytes: &[u8], filename: &str) -> Option<String> {
    let lower = filename.to_ascii_lowercase();
    if lower.ends_with(".rpmsg") || lower.ends_with(".pfile") || lower.ends_with(".ppdf") {
        return Some(format!(
            "Microsoft Purview RMS rights-protected file extension ({lower})"
        ));
    }

    // OLE2 Compound Document signature (`D0 CF 11 E0 A1 B1 1A E1`) — flag ANY EncryptedPackage
    // regardless of extension so renaming `.docx` -> `.bin` cannot bypass RMS detection!
    if bytes.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        let has_drm = contains_ascii_or_utf16le(bytes, "DRMEncryptedTransformInfo")
            || contains_ascii_or_utf16le(bytes, "Microsoft.Metadata")
            || contains_ascii_or_utf16le(bytes, "XrML");
        let has_enc_pkg = contains_ascii_or_utf16le(bytes, "EncryptedPackage")
            && contains_ascii_or_utf16le(bytes, "EncryptionInfo");
        if has_drm {
            return Some(
                "Microsoft Purview RMS / Information Rights Management (DRM) encrypted Office container"
                    .to_string(),
            );
        }
        if has_enc_pkg {
            return Some(
                "Encrypted OLE/OOXML package (Office / Purview protected container)".to_string(),
            );
        }
    }

    // PDF protected by Microsoft Purview / AIP: check via lopdf trailer AND full-buffer scan
    let bytes = preceded_document(bytes).pdf.unwrap_or(bytes);
    if bytes.starts_with(b"%PDF-") {
        let has_encrypt = lopdf::Document::load_mem(bytes)
            .map(|d| d.is_encrypted())
            .unwrap_or_else(|_| bytes.windows(8).any(|w| w == b"/Encrypt"));
        if has_encrypt
            && (contains_ascii_or_utf16le(bytes, "Microsoft.Metadata")
                || contains_ascii_or_utf16le(bytes, "MicrosoftIRMServices")
                || contains_ascii_or_utf16le(bytes, "MSIP_Label_"))
        {
            return Some("Microsoft Purview / AIP rights-protected encrypted PDF".to_string());
        }
    }
    None
}

fn contains_ascii_or_utf16le(haystack: &[u8], needle: &str) -> bool {
    if haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
    {
        return true;
    }
    let utf16: Vec<u8> = needle.bytes().flat_map(|b| [b, 0u8]).collect();
    !utf16.is_empty() && haystack.windows(utf16.len()).any(|w| w == utf16.as_slice())
}

/// Email, and web pages that a browser saved in the same format.
fn is_message_name(lower_name: &str) -> bool {
    [".eml", ".mht", ".mhtml"]
        .iter()
        .any(|ending| lower_name.ends_with(ending))
}

fn looks_like_eml(bytes: &[u8]) -> bool {
    let head = String::from_utf8_lossy(&bytes[..bytes.len().min(2048)]);
    let first = head.trim_start().get(..13);
    if first.is_some_and(|first| first.eq_ignore_ascii_case("mime-version:")) {
        return true;
    }
    let has_from = head.lines().any(|l| {
        let low = l.to_ascii_lowercase();
        low.starts_with("from:") || low.starts_with("x-protective-marking:")
    });
    let has_subj_or_to = head.lines().any(|l| {
        let low = l.to_ascii_lowercase();
        low.starts_with("subject:") || low.starts_with("to:") || low.starts_with("mime-version:")
    });
    has_from && has_subj_or_to
}

/// Extract an email's headers and text. With `attachment_depth`, also extract its attachments and
/// forwarded messages, which sit one level below that depth.
fn extract_eml_segments(
    bytes: &[u8],
    filename: &str,
    attachment_depth: Option<usize>,
    segments: &mut Vec<ExtractedSegment>,
    mip_raw_props: &mut Vec<(String, String, String)>,
    warnings: &mut Vec<String>,
    unpack_budget: &mut usize,
) {
    let cap = bytes.len().min(MAX_PLAIN_TEXT_BYTES);
    let raw = String::from_utf8_lossy(&bytes[..cap]);
    let split = raw
        .find("\r\n\r\n")
        .map(|i| (i, 4))
        .or_else(|| raw.find("\n\n").map(|i| (i, 2)));
    let (hdr_part, body_part) = match split {
        Some((idx, sep_len)) => (&raw[..idx], &raw[idx + sep_len..]),
        None => (raw.as_ref(), ""),
    };

    // Unfold RFC 5322 folded header lines before inspecting header names
    let mut unfolded_headers: Vec<String> = Vec::new();
    for line in hdr_part.lines() {
        if (line.starts_with(' ') || line.starts_with('\t')) && !unfolded_headers.is_empty() {
            if let Some(last) = unfolded_headers.last_mut() {
                last.push(' ');
                last.push_str(line.trim());
            }
        } else {
            unfolded_headers.push(line.to_string());
        }
    }

    // Mail software encodes the whole line as soon as one character is not ASCII. A code that is
    // damaged is shown as it stands, so the raw line counts too.
    let raw_headers = unfolded_headers.join("\n");
    let headers = decode_encoded_words(&raw_headers);
    let lower_headers = raw_headers.to_ascii_lowercase();
    if ["=?utf-7", "=?unicode-1-1-utf-7", "=?utf-32"]
        .iter()
        .any(|charset| lower_headers.contains(charset))
    {
        warnings.push(format!(
            "Email '{filename}' has a header that could not be read for protective marking inspection"
        ));
    }
    for text in [
        Some(&headers),
        (headers != raw_headers).then_some(&raw_headers),
    ] {
        segments.extend(text.map(|text| ExtractedSegment {
            source: "eml:headers".to_string(),
            text: text.clone(),
        }));
    }
    if !body_part.trim().is_empty() {
        segments.push(ExtractedSegment {
            source: "eml:body".to_string(),
            text: body_part.to_string(),
        });
    }

    // The raw body above misses anything in base64, quoted-printable, or UTF-16.
    let parts = match extract_mime_parts(bytes) {
        Ok(parts) => parts,
        Err(err) => {
            // Text that merely resembles an email is fully covered by the raw body.
            if is_message_name(&filename.to_ascii_lowercase()) || bytes.len() > cap {
                warnings.push(format!(
                    "Email '{filename}' could not be decoded for protective marking inspection: {err}"
                ));
            }
            return;
        }
    };
    for part in &parts {
        match (part.kind, attachment_depth) {
            (MimePartKind::Text, _) => match part.text() {
                Ok(text) if text.len() <= MAX_EXTRACTED_TEXT_BYTES => {
                    if holds_encrypted_text(&text) {
                        warnings.push(format!(
                            "Email '{filename}' could not be read for marking inspection: it holds an encrypted message"
                        ));
                    }
                    extract_data_uris(
                        &text,
                        filename,
                        attachment_depth.unwrap_or(0),
                        segments,
                        mip_raw_props,
                        warnings,
                        unpack_budget,
                    );
                    segments.push(ExtractedSegment {
                        source: "eml:text".to_string(),
                        text,
                    });
                }
                Ok(_) => warnings.push(format!(
                    "Email '{filename}' has more text than can be inspected ({MAX_EXTRACTED_TEXT_BYTES} bytes); held for review"
                )),
                Err(err) => warnings.push(format!(
                    "Email '{filename}' has text that could not be read for protective marking inspection: {err}"
                )),
            },
            (MimePartKind::Attachment | MimePartKind::Message, Some(depth)) => {
                push_name("eml:attachment-name", &part.name, segments);
                if depth >= MAX_ZIP_RECURSION_DEPTH {
                    warnings.push(format!(
                        "'{}' in email '{filename}' exceeded maximum inspection recursion depth ({MAX_ZIP_RECURSION_DEPTH})",
                        part.name
                    ));
                    continue;
                }
                extract_any_file(
                    &part.bytes,
                    &part.name,
                    depth + 1,
                    &mut String::new(),
                    segments,
                    mip_raw_props,
                    warnings,
                    unpack_budget,
                );
            }
            // Enclosed parts are reached through the forwarded message that holds them.
            _ => {}
        }
    }
}

fn extract_pdf_segments(
    bytes: &[u8],
    filename: &str,
    depth: usize,
    segments: &mut Vec<ExtractedSegment>,
    mip_props: &mut Vec<(String, String, String)>,
    warnings: &mut Vec<String>,
    unpack_budget: &mut usize,
) {
    if let Ok(doc) = lopdf::Document::load_mem(bytes) {
        segments.push(ExtractedSegment {
            source: "pdf:notes".to_string(),
            text: pdf_notes(&doc),
        });
        match pdf_attachments(&doc, MAX_PLAIN_TEXT_BYTES.min(*unpack_budget)) {
            Ok(files) => {
                for file in files {
                    *unpack_budget = unpack_budget.saturating_sub(file.bytes.len());
                    extract_inner_file(
                        &file.bytes,
                        &file.name,
                        depth,
                        segments,
                        mip_props,
                        warnings,
                        unpack_budget,
                    );
                }
            }
            Err(reason) => {
                // It may have been unpacked up to the limit before it failed.
                *unpack_budget = unpack_budget.saturating_sub(MAX_PLAIN_TEXT_BYTES);
                warnings.push(format!(
                    "'{filename}' could not be read for marking inspection: {reason}"
                ));
            }
        }
        if let Ok(info_ref) = doc.trailer.get(b"Info") {
            let dict_opt = match info_ref {
                lopdf::Object::Reference(id) => doc.get_dictionary(*id).ok(),
                lopdf::Object::Dictionary(d) => Some(d),
                _ => None,
            };
            if let Some(dict) = dict_opt {
                let mut info_text = String::new();
                for (k, v) in dict.iter() {
                    let key_str = String::from_utf8_lossy(k).into_owned();
                    let val_str = pdf_object_to_string(v);
                    if !val_str.is_empty() {
                        if key_str.contains("MSIP_Label_") {
                            mip_props.push((
                                "pdf:info".to_string(),
                                key_str.clone(),
                                val_str.clone(),
                            ));
                        }
                        info_text.push_str(&key_str);
                        info_text.push_str(": ");
                        info_text.push_str(&val_str);
                        info_text.push('\n');
                    }
                }
                if !info_text.is_empty() {
                    segments.push(ExtractedSegment {
                        source: "pdf:info".to_string(),
                        text: info_text,
                    });
                }
            }
        }

        let mut xmp_text = String::new();
        let mut page_text = String::new();
        let mut unread_pages = false;
        for (&_obj_id, obj) in &doc.objects {
            if let lopdf::Object::Stream(ref stream) = obj {
                let Ok(decoded) = stream
                    .decompressed_content()
                    .or_else(|_| Ok::<_, ()>(stream.content.clone()))
                else {
                    continue;
                };
                let text = String::from_utf8_lossy(&decoded);
                if text.contains("xmpmeta")
                    || text.contains("MSIP_Label_")
                    || text.contains("rdf:RDF")
                {
                    extract_xml_mip_and_text("pdf:xmp", &text, &mut xmp_text, mip_props);
                    if text.contains("ConfidentialityLabel") {
                        segments.push(ExtractedSegment {
                            source: "pdf:xmp".to_string(),
                            text: text.into_owned(),
                        });
                    }
                } else if page_text.len() >= MAX_EXTRACTED_TEXT_BYTES {
                    unread_pages = true;
                } else {
                    let extracted = extract_pdf_text_operators(&text);
                    if !extracted.is_empty() {
                        page_text.push_str(&extracted);
                        page_text.push('\n');
                    }
                }
            }
        }
        // Most programs store glyph numbers instead of letters, which the search above cannot read.
        let shown = pdf_shown_text(&doc, MAX_PDF_CONTENT_BYTES);
        for text in [
            shown.pages.split,
            shown.pages.joined,
            shown.forms.split,
            shown.forms.joined,
        ] {
            if !text.trim().is_empty() {
                segments.push(ExtractedSegment {
                    source: "pdf:content".to_string(),
                    text,
                });
            }
        }
        if shown.incomplete {
            warnings.push(
                "PDF has text that could not be read for protective marking inspection; held for review"
                    .to_string(),
            );
        }
        if let Some(pictures) = picture_text::read_pdf_pictures(&doc, &shown.inline_pictures) {
            push_picture_text("pdf:picture", pictures, segments, warnings);
        }
        // Anything left in a damaged object, which other readers may be able to repair.
        let raw = &bytes[..bytes.len().min(MAX_PLAIN_TEXT_BYTES)];
        segments.push(ExtractedSegment {
            source: "pdf:raw".to_string(),
            text: without_noise(String::from_utf8_lossy(raw).into_owned()).0,
        });
        if unread_pages {
            warnings.push(format!(
                "PDF text exceeds what can be inspected ({MAX_EXTRACTED_TEXT_BYTES} bytes); held for review"
            ));
        }
        if !xmp_text.trim().is_empty() {
            segments.push(ExtractedSegment {
                source: "pdf:xmp".to_string(),
                text: xmp_text,
            });
        }
        if !page_text.trim().is_empty() {
            segments.push(ExtractedSegment {
                source: "pdf:content".to_string(),
                text: page_text,
            });
        }
    } else {
        warnings.push(
            "PDF structure could not be fully parsed for protective marking inspection".to_string(),
        );
    }
}

fn pdf_object_to_string(obj: &lopdf::Object) -> String {
    match obj {
        lopdf::Object::String(bytes, _) => decode_text_utf8_or_utf16(bytes),
        lopdf::Object::Name(b) => String::from_utf8_lossy(b).into_owned(),
        _ => String::new(),
    }
}

/// Extract both PDF literal strings `(...)`, TJ kerning arrays `[(PRO)-20(TECTED)]`,
/// and PDF hex strings `<50524F544543544544>` cleanly without breaking split runs.
fn extract_pdf_text_operators(stream_text: &str) -> String {
    let mut out = String::new();
    let chars: Vec<char> = stream_text.chars().collect();
    let mut i = 0usize;
    let mut in_array = false;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '[' {
            in_array = true;
            i += 1;
        } else if ch == ']' {
            if in_array {
                out.push('\n');
            }
            in_array = false;
            i += 1;
        } else if ch == '(' {
            // Parse balanced literal string
            i += 1;
            let mut depth = 1usize;
            let mut escaped = false;
            let mut cur = String::new();
            while i < chars.len() && depth > 0 {
                let c = chars[i];
                if escaped {
                    cur.push(c);
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == '(' {
                    depth += 1;
                    cur.push(c);
                } else if c == ')' {
                    depth -= 1;
                    if depth > 0 {
                        cur.push(c);
                    }
                } else {
                    cur.push(c);
                }
                i += 1;
            }
            if !cur.is_empty() {
                out.push_str(&cur);
                if !in_array {
                    out.push('\n');
                }
            }
        } else if ch == '<' && i + 1 < chars.len() && chars[i + 1] != '<' {
            // Parse PDF hex string `<50524F...>`
            i += 1;
            let mut hex_str = String::new();
            while i < chars.len() && chars[i] != '>' {
                if chars[i].is_ascii_hexdigit() {
                    hex_str.push(chars[i]);
                }
                i += 1;
            }
            if i < chars.len() && chars[i] == '>' {
                i += 1;
            }
            if hex_str.len() >= 2 && hex_str.len().is_multiple_of(2) {
                if let Ok(raw_bytes) = hex::decode(&hex_str) {
                    let decoded = decode_text_utf8_or_utf16(&raw_bytes);
                    let printable: String = decoded
                        .chars()
                        .filter(|c| !c.is_control() || *c == ' ')
                        .collect();
                    if !printable.trim().is_empty() {
                        out.push_str(&printable);
                        if !in_array {
                            out.push('\n');
                        }
                    }
                }
            }
        } else {
            i += 1;
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn extract_zip_or_office_container(
    bytes: &[u8],
    filename: &str,
    depth: usize,
    format_out: &mut String,
    segments: &mut Vec<ExtractedSegment>,
    mip_props: &mut Vec<(String, String, String)>,
    warnings: &mut Vec<String>,
    unpack_budget: &mut usize,
) {
    let Ok(mut archive) = ZipArchive::new(Cursor::new(bytes)) else {
        warnings.push(format!(
            "Archive/container '{filename}' could not be parsed for protective marking inspection"
        ));
        return;
    };

    if archive.len() > MAX_CONTAINER_ENTRIES {
        warnings.push(format!(
            "Archive/container '{filename}' has {} entries (exceeds {MAX_CONTAINER_ENTRIES} cap); held for manual review",
            archive.len()
        ));
    }

    push_name(
        "zip:comment",
        &String::from_utf8_lossy(archive.comment()),
        segments,
    );

    // Detect OOXML vs ODF vs generic ZIP from actual container structure (not extension alone!)
    let mut has_content_types = false;
    let mut has_odf_mimetype = false;
    let scan_count = archive.len().min(MAX_CONTAINER_ENTRIES);
    let mut entry_names: Vec<(usize, String)> = Vec::with_capacity(scan_count);
    for i in 0..scan_count {
        if let Ok(entry) = archive.by_index_raw(i) {
            if let Ok(name_cow) = entry.name() {
                let name = name_cow.into_owned();
                let low = name.to_ascii_lowercase();
                if low == "[content_types].xml" {
                    has_content_types = true;
                } else if low == "mimetype" {
                    has_odf_mimetype = true;
                }
                entry_names.push((i, name));
            }
        }
    }

    let is_ooxml = has_content_types;
    let is_odf = !is_ooxml && has_odf_mimetype;
    if depth == 0 {
        *format_out = if is_ooxml {
            "ooxml".to_string()
        } else if is_odf {
            "odf".to_string()
        } else {
            "zip".to_string()
        };
    }

    if is_ooxml || is_odf {
        // Prioritize metadata, MIP labels, headers, and footers BEFORE large body sheets so
        // MAX_EXTRACTED_TEXT_BYTES can never starve headers or MIP labels!
        entry_names.sort_by_key(|(_, name)| {
            let low = name.to_ascii_lowercase();
            if low.contains("labelinfo")
                || low.contains("docprops/")
                || low.contains("meta.xml")
                || low.contains("header")
                || low.contains("footer")
                || low.contains("slidemaster")
                || low.contains("slidelayout")
            {
                0u8
            } else {
                1u8
            }
        });

        let mut total_read = 0usize;
        let mut packed = Packed::new(bytes);
        let mut custom_xml = Vec::new();
        let mut shows_custom_xml = false;
        for (idx, name) in entry_names {
            if total_read >= MAX_EXTRACTED_TEXT_BYTES {
                warnings.push(format!(
                    "Document '{filename}' exceeded text extraction cap ({MAX_EXTRACTED_TEXT_BYTES} bytes); held for review"
                ));
                break;
            }
            let lower = name.to_ascii_lowercase();
            let leaf = lower.rsplit('/').next().unwrap_or(&lower);
            let interesting = if is_odf {
                // Embedded charts and tables are documents in a folder of their own.
                matches!(leaf, "meta.xml" | "styles.xml" | "content.xml")
            } else {
                lower == "docprops/core.xml"
                    || lower == "docprops/custom.xml"
                    || lower == "docprops/app.xml"
                    || lower == "docmetadata/labelinfo.xml"
                    // It has the text that is put around numbers.
                    || lower == "xl/styles.xml"
                    || (["word/", "xl/", "ppt/"]
                        .iter()
                        .any(|d| lower.starts_with(d))
                        && lower.ends_with(".xml")
                        && !is_ooxml_formatting_part(&lower))
            };
            let is_housekeeping = !interesting && is_office_housekeeping(&lower);
            let is_xml = [".xml", ".vml", ".rels", ".rdf"]
                .iter()
                .any(|ending| lower.ends_with(ending));
            if is_housekeeping && !is_xml {
                continue;
            }

            let Ok(mut entry) = archive.by_index(idx) else {
                warnings.push(format!(
                    "Could not decompress entry '{name}' in '{filename}'"
                ));
                continue;
            };
            if !interesting && !is_housekeeping {
                // An embedded file, or one that has no place in a document at all.
                let free = packed.free(entry.compressed_size());
                let remaining = free + MAX_PLAIN_TEXT_BYTES.min(*unpack_budget);
                let mut buf = Vec::new();
                let read = (&mut entry)
                    .take(remaining as u64 + 1)
                    .read_to_end(&mut buf);
                *unpack_budget = unpack_budget.saturating_sub(buf.len().saturating_sub(free));
                if read.is_err() || buf.len() > remaining {
                    warnings.push(format!(
                        "'{name}' in '{filename}' could not be read to the end; held for review"
                    ));
                }
                if lower.ends_with(".bin") {
                    // Binary workbooks and settings keep their text as UTF-16.
                    let text = wide_runs(&buf);
                    for text in [excel_page_headers(&text), text] {
                        segments.push(ExtractedSegment {
                            source: name.clone(),
                            text,
                        });
                    }
                }
                if let Some(picture) = picture_text::read_picture(&buf, &name) {
                    push_picture_text(&format!("picture:{name}"), picture, segments, warnings);
                } else if !is_photo(&buf) {
                    extract_inner_file(
                        &buf,
                        &name,
                        depth,
                        segments,
                        mip_props,
                        warnings,
                        unpack_budget,
                    );
                }
                continue;
            }
            let remaining = MAX_EXTRACTED_TEXT_BYTES.saturating_sub(total_read);
            let mut buf = Vec::new();
            let _ = (&mut entry).take(remaining as u64).read_to_end(&mut buf);
            total_read += buf.len();
            if let Some(picture) = picture_text::read_picture(&buf, &name) {
                push_picture_text(&format!("picture:{name}"), picture, segments, warnings);
            }
            let xml = match decode_xml_part(&buf) {
                Ok(xml) => xml,
                Err(why) => {
                    warnings.push(format!("'{name}' in '{filename}' could not be read: {why}"));
                    continue;
                }
            };
            shows_custom_xml |= xml.contains(":dataBinding");
            // Nobody sees this one in the document, but it says how the document has to be handled.
            if xml.contains("ConfidentialityLabel") {
                segments.push(ExtractedSegment {
                    source: name.clone(),
                    text: xml.clone(),
                });
            }
            // The document itself can have any name, even that of a part with only settings.
            if is_housekeeping && !holds_document_text(&xml) {
                if lower.starts_with("customxml/") {
                    custom_xml.push((name, xml));
                }
                continue;
            }

            if lower == "docprops/custom.xml" {
                extract_ooxml_custom_properties(&name, &xml, mip_props);
            } else if lower == "docmetadata/labelinfo.xml" {
                extract_ooxml_label_info_xml(&name, &xml, mip_props);
            }
            let mut text_out = String::new();
            extract_xml_mip_and_text(&name, &xml, &mut text_out, mip_props);
            if lower.starts_with("xl/") {
                let headers = excel_page_headers(&text_out);
                text_out.push('\n');
                text_out.push_str(&headers);
            }
            if !text_out.trim().is_empty() {
                segments.push(ExtractedSegment {
                    source: name,
                    text: text_out,
                });
            }
        }
        // Word fills in the fields that are bound to it when it opens the file.
        for (name, xml) in custom_xml.into_iter().filter(|_| shows_custom_xml) {
            let mut text = String::new();
            extract_xml_mip_and_text(&name, &xml, &mut text, mip_props);
            segments.push(ExtractedSegment { source: name, text });
        }
    } else {
        // Generic ZIP archive (Council H5): recursively inspect every inner file!
        if depth >= MAX_ZIP_RECURSION_DEPTH {
            warnings.push(format!(
                "Nested archive '{filename}' exceeded maximum inspection recursion depth ({MAX_ZIP_RECURSION_DEPTH})"
            ));
            return;
        }
        let mut total_read = 0usize;
        let mut packed = Packed::new(bytes);
        for (idx, name) in entry_names {
            push_name("zip:entry-name", &name, segments);
            if name.ends_with('/') {
                continue;
            }
            if total_read >= MAX_PLAIN_TEXT_BYTES || *unpack_budget == 0 {
                warnings.push(format!(
                    "Archive '{filename}' exceeded total extraction budget; held for review"
                ));
                break;
            }
            let Ok(mut entry) = archive.by_index(idx) else {
                warnings.push(format!(
                    "Archive entry '{name}' in '{filename}' could not be extracted for marking inspection"
                ));
                continue;
            };
            let free = packed.free(entry.compressed_size());
            let remaining = MAX_PLAIN_TEXT_BYTES
                .saturating_sub(total_read)
                .min(*unpack_budget);
            let remaining = free + remaining;
            let mut buf = Vec::new();
            let read = (&mut entry)
                .take(remaining as u64 + 1)
                .read_to_end(&mut buf);
            let grown = buf.len().saturating_sub(free);
            total_read += grown;
            *unpack_budget = unpack_budget.saturating_sub(grown);
            if read.is_err() || buf.len() > remaining {
                warnings.push(format!(
                    "Archive entry '{name}' in '{filename}' could not be read to the end; held for review"
                ));
            }
            let mut nested_fmt = String::new();
            extract_any_file(
                &buf,
                &name,
                depth + 1,
                &mut nested_fmt,
                segments,
                mip_props,
                warnings,
                unpack_budget,
            );
        }
    }
}

/// Parse modern Microsoft 365 `docMetadata/LabelInfo.xml` (`<clbl:label id="..." enabled="1" siteId="..." method="..."/>`).
fn extract_ooxml_label_info_xml(
    source: &str,
    xml: &str,
    mip_props: &mut Vec<(String, String, String)>,
) {
    let mut reader = Reader::from_str(xml);
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) | Ok(Event::Empty(e)) => {
                if e.local_name().as_ref().eq_ignore_ascii_case("label") {
                    let mut guid: Option<String> = None;
                    let mut enabled = "false".to_string();
                    let mut site_id: Option<String> = None;
                    let mut method: Option<String> = None;
                    let mut name: Option<String> = None;
                    for attr in e.attributes().flatten() {
                        let k = attr.key.as_ref().to_ascii_lowercase();
                        let Ok(v) = attr.normalized_value(quick_xml::XmlVersion::default()) else {
                            continue;
                        };
                        let val = v.into_owned();
                        if k == "id" {
                            guid = Some(val.trim_matches(['{', '}']).to_string());
                        } else if k == "enabled" {
                            enabled = val;
                        } else if k == "siteid" {
                            site_id = Some(val);
                        } else if k == "method" {
                            method = Some(val);
                        } else if k == "name" {
                            name = Some(val);
                        }
                    }
                    if let Some(g) = guid {
                        mip_props.push((
                            source.to_string(),
                            format!("MSIP_Label_{g}_Enabled"),
                            enabled,
                        ));
                        if let Some(n) = name {
                            mip_props.push((source.to_string(), format!("MSIP_Label_{g}_Name"), n));
                        }
                        if let Some(s) = site_id {
                            mip_props.push((
                                source.to_string(),
                                format!("MSIP_Label_{g}_SiteId"),
                                s,
                            ));
                        }
                        if let Some(m) = method {
                            mip_props.push((
                                source.to_string(),
                                format!("MSIP_Label_{g}_Method"),
                                m,
                            ));
                        }
                    }
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }
}

/// Extract OOXML `docProps/custom.xml` `<property name="MSIP_Label_..."><vt:lpwstr>value</vt:lpwstr></property>`.
fn extract_ooxml_custom_properties(
    source: &str,
    xml: &str,
    mip_props: &mut Vec<(String, String, String)>,
) {
    let mut reader = Reader::from_str(xml);
    let mut cur_prop_name: Option<String> = None;
    let mut cur_value = String::new();
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                if e.local_name().as_ref().eq_ignore_ascii_case("property") {
                    cur_prop_name = None;
                    cur_value.clear();
                    for attr in e.attributes().flatten() {
                        if attr.key.as_ref().eq_ignore_ascii_case("name") {
                            if let Ok(v) = attr.normalized_value(quick_xml::XmlVersion::default()) {
                                cur_prop_name = Some(v.into_owned());
                            }
                        }
                    }
                }
            }
            Ok(Event::Text(e)) => {
                if cur_prop_name.is_some() {
                    cur_value.push_str(&e.xml_content(quick_xml::XmlVersion::default()));
                }
            }
            Ok(Event::GeneralRef(e)) => {
                if cur_prop_name.is_some() {
                    if let Some(ch) =
                        resolve_xml_entity(&e.xml_content(quick_xml::XmlVersion::default()))
                    {
                        cur_value.push_str(&ch);
                    }
                }
            }
            Ok(Event::CData(e)) => {
                if cur_prop_name.is_some() {
                    cur_value.push_str(e.as_ref());
                }
            }
            Ok(Event::End(e)) => {
                if e.local_name().as_ref().eq_ignore_ascii_case("property") {
                    if let Some(prop_name) = cur_prop_name.take() {
                        let trimmed = cur_value.trim();
                        if prop_name.contains("MSIP_Label_") && !trimmed.is_empty() {
                            mip_props.push((source.to_string(), prop_name, trimmed.to_string()));
                        }
                    }
                    cur_value.clear();
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }
}

fn resolve_xml_entity(raw: &str) -> Option<String> {
    match raw {
        "amp" => Some("&".to_string()),
        "lt" => Some("<".to_string()),
        "gt" => Some(">".to_string()),
        "quot" => Some("\"".to_string()),
        "apos" => Some("'".to_string()),
        s if s.starts_with("#x") || s.starts_with("#X") => u32::from_str_radix(&s[2..], 16)
            .ok()
            .and_then(char::from_u32)
            .map(|c| c.to_string()),
        s if s.starts_with('#') => s[1..]
            .parse::<u32>()
            .ok()
            .and_then(char::from_u32)
            .map(|c| c.to_string()),
        _ => None,
    }
}

/// Extract text joining split XML runs (`<w:t>PRO</w:t><w:t>TECTED</w:t>`) cleanly within
/// paragraphs (`<w:p>`, `<a:p>`, `<text:p>`, `<si>`, `<v>`), resolving XML entities & CDATA!
/// Whether an XML part has any of the elements that hold the text of a document.
fn holds_document_text(xml: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"<(?:[\w.-]+:)?(?:t|instrText|delText|is|si)[\s/>]")
            .expect("text element regex")
    })
    .is_match(xml)
}

fn extract_xml_mip_and_text(
    source: &str,
    xml: &str,
    text_out: &mut String,
    mip_props: &mut Vec<(String, String, String)>,
) {
    let mut reader = Reader::from_str(xml);
    let mut cur_tag = String::new();
    let mut cur_mip_buf = String::new();
    // The same text with every element on its own line. A heading or property that is not in the
    // list of line elements below would otherwise run into whatever follows it.
    let mut apart = String::new();
    // Text that is not between two tags: watermarks, descriptions of pictures, and names of sheets.
    let mut attributes = String::new();
    // Whether the text that follows is shown in capitals, however it was typed.
    let mut in_capitals = false;
    // The same text without what Word hides, if there is any. That can break up a word.
    let mut visible = String::new();
    let mut in_hidden = false;
    let mut has_hidden = false;
    let from = text_out.len();
    loop {
        let read = text_out.len();
        let event = reader.read_event();
        let ends_element = matches!(event, Ok(Event::End(_)));
        if let Ok(Event::Start(e) | Event::Empty(e)) = &event {
            let element = e.local_name();
            let element: &str = element.as_ref();
            if matches!(element, "r" | "p") {
                in_capitals = false;
                in_hidden = false;
            }
            let mut is_off = false;
            for attr in e.attributes().flatten() {
                let name = attr.key.local_name();
                let name: &str = name.as_ref();
                let Ok(value) = attr.normalized_value(quick_xml::XmlVersion::default()) else {
                    continue;
                };
                is_off |= name == "val" && matches!(value.as_ref(), "0" | "false" | "off");
                in_capitals |= element == "rPr" && name == "cap" && value != "none";
                if is_shown_attribute(element, name) {
                    attributes.push('\n');
                    attributes.push_str(&value);
                }
            }
            in_capitals |= matches!(element, "caps" | "smallCaps") && !is_off;
            in_hidden |= element == "vanish" && !is_off;
            has_hidden |= in_hidden;
            if element == "sym" {
                text_out.extend(letter_by_number(e));
            }
        }
        match event {
            Ok(Event::Start(e)) => {
                cur_tag = e.name().as_ref().to_string();
                cur_mip_buf.clear();
                for attr in e.attributes().flatten() {
                    let k = attr.key.as_ref().to_string();
                    if k.contains("MSIP_Label_") {
                        if let Ok(v) = attr.normalized_value(quick_xml::XmlVersion::default()) {
                            mip_props.push((source.to_string(), k, v.into_owned()));
                        }
                    }
                }
            }
            Ok(Event::Empty(e)) => {
                let local = e.local_name();
                // `text:s` is how OpenDocument stores a space at the edge of a run.
                if matches!(local.as_ref(), "br" | "cr" | "tab" | "line-break")
                    || e.name().as_ref() == "text:s"
                {
                    text_out.push(' ');
                } else if local.as_ref() == "noBreakHyphen" {
                    text_out.push('-');
                }
                for attr in e.attributes().flatten() {
                    let k = attr.key.as_ref().to_string();
                    if k.contains("MSIP_Label_") {
                        if let Ok(v) = attr.normalized_value(quick_xml::XmlVersion::default()) {
                            mip_props.push((source.to_string(), k, v.into_owned()));
                        }
                    }
                }
            }
            Ok(Event::Text(e)) => {
                let t = e.xml_content(quick_xml::XmlVersion::default());
                if cur_tag.contains("MSIP_Label_") {
                    cur_mip_buf.push_str(&t);
                }
                // Join text nodes within a paragraph WITHOUT injecting extra spaces so split runs
                // like `<w:t>PRO</w:t><w:t>TECTED</w:t>` reconstruct to `PROTECTED`!
                if in_capitals {
                    text_out.push_str(&t.to_uppercase());
                } else {
                    text_out.push_str(&t);
                }
            }
            Ok(Event::GeneralRef(e)) => {
                if let Some(resolved) =
                    resolve_xml_entity(&e.xml_content(quick_xml::XmlVersion::default()))
                {
                    if cur_tag.contains("MSIP_Label_") {
                        cur_mip_buf.push_str(&resolved);
                    }
                    text_out.push_str(&resolved);
                }
            }
            Ok(Event::CData(e)) => {
                let s: &str = e.as_ref();
                if cur_tag.contains("MSIP_Label_") {
                    cur_mip_buf.push_str(s);
                }
                text_out.push_str(s);
            }
            Ok(Event::End(e)) => {
                if cur_tag.contains("MSIP_Label_") && !cur_mip_buf.trim().is_empty() {
                    mip_props.push((
                        source.to_string(),
                        cur_tag.clone(),
                        cur_mip_buf.trim().to_string(),
                    ));
                    cur_mip_buf.clear();
                }
                let local = e.local_name();
                // Insert line breaks only at paragraph/block boundaries
                if matches!(
                    local.as_ref(),
                    "p" | "h"
                        | "si"
                        | "row"
                        | "tr"
                        | "tc"
                        | "title"
                        | "subject"
                        | "description"
                        | "keywords"
                ) {
                    text_out.push('\n');
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        apart.push_str(&text_out[read..]);
        if !in_hidden {
            visible.push_str(&text_out[read..]);
        }
        if ends_element && !apart.ends_with('\n') {
            apart.push('\n');
        }
    }
    if has_hidden {
        apart.push('\n');
        apart.push_str(&visible);
    }
    if apart != text_out[from..] {
        text_out.push('\n');
        text_out.push_str(&apart);
    }
    text_out.push_str(&attributes);
}

/// Microsoft Purview label fields written as text, as `(field name, value)`.
///
/// Outlook and Exchange put them in the `msip_labels` header, Outlook in `<meta>` elements, and
/// Office in the custom properties of the web pages it saves.
fn mip_fields_in_text(text: &str) -> Vec<(String, String)> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        // Long header lines are folded, so there can be white space inside a name.
        Regex::new(concat!(
            r"(?i)MSIP_Label_\s*([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\s*_\s*([a-z]{2,20})",
            r#"(?:\s*=\s*([^;\r\n]{0,200})|["']\s+content\s*=\s*["']([^"'<>]{0,200})|[^<>]{0,80}>([^<]{0,200})<)"#,
        ))
        .expect("label field regex")
    });
    re.captures_iter(text)
        .filter_map(|cap| {
            let value = cap.get(3).or_else(|| cap.get(4)).or_else(|| cap.get(5))?;
            Some((
                format!("MSIP_Label_{}_{}", &cap[1], &cap[2]),
                value.as_str().trim().to_string(),
            ))
        })
        .collect()
}

/// The labels that `props` describe. There can be several copies of one, in different files of an
/// archive for example. It is active if any copy is, and each name it goes by is listed, so that a
/// copy which says something else cannot hide it.
fn parse_mip_labels(
    props: &[(String, String, String)],
    custom_map: &BTreeMap<String, String>,
    markings: &ClassificationEngine,
) -> Vec<MipSensitivityLabel> {
    struct Copies {
        first: MipSensitivityLabel,
        names: BTreeSet<String>,
    }
    let mut by_guid: BTreeMap<String, Copies> = BTreeMap::new();
    for (source, raw_key, value) in props {
        let Some(pos) = raw_key.find("MSIP_Label_") else {
            continue;
        };
        let rest = &raw_key[pos + "MSIP_Label_".len()..];
        let Some((guid, field)) = rest.split_once('_') else {
            continue;
        };
        let label = by_guid
            .entry(guid.to_ascii_lowercase())
            .or_insert_with(|| Copies {
                first: MipSensitivityLabel {
                    guid: guid.to_string(),
                    name: None,
                    enabled: false,
                    site_id: None,
                    method: None,
                    mapped_classification: None,
                    source: source.clone(),
                },
                names: BTreeSet::new(),
            });
        let first = &mut label.first;
        match field.to_ascii_lowercase().as_str() {
            "name" if !value.trim().is_empty() => {
                label.names.insert(value.trim().to_string());
            }
            "enabled" => first.enabled |= value.eq_ignore_ascii_case("true") || value == "1",
            "siteid" if first.site_id.is_none() => first.site_id = Some(value.clone()),
            "method" if first.method.is_none() => first.method = Some(value.clone()),
            _ => {}
        }
    }

    let mapped_from = |key: &str| {
        custom_map
            .iter()
            .find(|(k, _)| k.trim().eq_ignore_ascii_case(key))
            .map(|(_, v)| v.clone())
            // A label that is mapped to something that is no marking is not mapped, so it is held.
            .filter(|v| level_rank_for_engine(v, markings).is_some())
    };
    let mut out = Vec::new();
    for Copies { mut first, names } in by_guid.into_values() {
        first.mapped_classification = mapped_from(&first.guid);
        if first.mapped_classification.is_some() || names.is_empty() {
            first.name = names.into_iter().next();
            out.push(first);
            continue;
        }
        out.extend(
            names.into_iter().map(|name| MipSensitivityLabel {
                mapped_classification: mapped_from(&name)
                    .or_else(|| infer_classification_from_label_name(&name, markings)),
                name: Some(name),
                ..first.clone()
            }),
        );
    }
    out
}

/// The marking that a security label stands for: the one that the policy names for it, or its own level if
/// it follows the rules that Gantry uses.
fn level_of_label(
    label: &SecurityLabel,
    custom_map: &BTreeMap<String, String>,
    markings: &ClassificationEngine,
) -> Option<String> {
    let level = label.level();
    let title = label.title();
    let mapped = custom_map.iter().find(|(name, _)| {
        let name = collapse_whitespace(name);
        name.eq_ignore_ascii_case(&level) || name.eq_ignore_ascii_case(&title)
    });
    if let Some((_, marking)) = mapped {
        return Some(marking.clone()).filter(|m| level_rank_for_engine(m, markings).is_some());
    }
    let policy: String = label
        .policy
        .to_ascii_uppercase()
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect();
    let own = [
        "AU",
        "AUS",
        "AUSTRALIA",
        "PSPF",
        "AUPSPF",
        "AUSPSPF",
        "GOVAU",
        "AUSGOV",
        "AUGOV",
    ];
    if own.contains(&&*policy) {
        return infer_classification_from_label_name(&label.classification, markings);
    }
    if policy.starts_with("TLP") {
        let level = label.classification.trim_start_matches("TLP:");
        return infer_classification_from_label_name(&format!("TLP:{level}"), markings);
    }
    None
}

fn infer_classification_from_label_name(
    label_name: &str,
    markings: &ClassificationEngine,
) -> Option<String> {
    let upper = with_spaces_for_hyphens(label_name).to_ascii_uppercase();
    let candidates: &[(&str, &str)] = &[
        ("TOP SECRET", "TOP SECRET"),
        ("TOPSECRET", "TOP SECRET"),
        ("SECRET", "SECRET"),
        ("PROTECTED", "PROTECTED"),
        ("OFFICIAL: SENSITIVE", "OFFICIAL: Sensitive"),
        ("OFFICIAL:SENSITIVE", "OFFICIAL: Sensitive"),
        ("OFFICIAL SENSITIVE", "OFFICIAL: Sensitive"),
        ("OFFICIAL", "OFFICIAL"),
        ("UNOFFICIAL", "UNOFFICIAL"),
        ("TLP:RED", "TLP:RED"),
        ("TLP:AMBER+STRICT", "TLP:AMBER+STRICT"),
        ("TLP:AMBER", "TLP:AMBER"),
        ("TLP:GREEN", "TLP:GREEN"),
        ("TLP:CLEAR", "TLP:CLEAR"),
    ];
    for (needle, canonical) in candidates {
        if contains_word_token(&upper, needle) {
            if let Ok(norm) = markings.normalize_classification(canonical, true) {
                return Some(norm);
            }
            return Some((*canonical).to_string());
        }
    }
    None
}

fn level_rank_for_engine(classification: &str, markings: &ClassificationEngine) -> Option<i32> {
    if let Ok(norm) = markings.normalize_classification(classification, true) {
        let base = norm.split("//").next().unwrap_or(&norm).trim();
        for lvl in &markings.definition().levels {
            if lvl.name.eq_ignore_ascii_case(base)
                || lvl.short_name.eq_ignore_ascii_case(base)
                || lvl.aliases.iter().any(|a| a.eq_ignore_ascii_case(base))
            {
                return Some(lvl.lvl);
            }
        }
    }
    None
}

fn compiled_marking_regexes() -> &'static (Regex, Vec<(Regex, &'static str)>) {
    static RE: OnceLock<(Regex, Vec<(Regex, &'static str)>)> = OnceLock::new();
    RE.get_or_init(|| {
        let sec_re = Regex::new(
            r"(?i)(?-u:\b)SEC\s*=\s*(TOP[\s_\p{Pd}]*SECRET|SECRET|PROTECTED|OFFICIAL[\s:_\p{Pd}]+SENSITIVE|OFFICIAL|UNOFFICIAL)(?-u:\b)",
        )
        .expect("sec regex");
        // Strict uppercase word-boundary matching so plain banners (`PROTECTED`, `SECRET`,
        // `OFFICIAL`) match inside headers/footers/paragraphs even with trailing whitespace,
        // without triggering on lowercase English prose like "a secret recipe".
        let patterns: &[(&str, &str)] = &[
            // The email standard has "TOP-SECRET".
            (r"(?-u:\b)TOP[\s_\p{Pd}]*SECRET(?-u:\b)", "TOP SECRET"),
            // The colon is often a space or hyphen, and cannot be used in Windows file names.
            (r"(?-u:\b)OFFICIAL[\s:_\p{Pd}]+(?:SENSITIVE|Sensitive)(?-u:\b)", "OFFICIAL: Sensitive"),
            (r"(?-u:\b)TLP[\s:_\p{Pd}]+AMBER[\s+_\p{Pd}]+STRICT(?-u:\b)", "TLP:AMBER+STRICT"),
            (r"(?-u:\b)TLP[\s:_\p{Pd}]+RED(?-u:\b)", "TLP:RED"),
            (r"(?-u:\b)TLP[\s:_\p{Pd}]+AMBER(?-u:\b)", "TLP:AMBER"),
            (r"(?-u:\b)TLP[\s:_\p{Pd}]+GREEN(?-u:\b)", "TLP:GREEN"),
            (r"(?-u:\b)TLP[\s:_\p{Pd}]+CLEAR(?-u:\b)", "TLP:CLEAR"),
            (r"(?-u:\b)SECRET(?-u:\b)", "SECRET"),
            (r"(?-u:\b)PROTECTED(?-u:\b)", "PROTECTED"),
            (r"(?-u:\b)OFFICIAL(?-u:\b)", "OFFICIAL"),
        ];
        let compiled = patterns
            .iter()
            .map(|(p, c)| (Regex::new(p).expect("marking regex"), *c))
            .collect();
        (sec_re, compiled)
    })
}

fn scan_segment_for_markings(
    source: &str,
    text: &str,
    markings: &ClassificationEngine,
    out: &mut Vec<DetectedMarkingHit>,
) {
    let (sec_re, patterns) = compiled_marking_regexes();
    let trimmed_text = text.trim();

    for cap in sec_re.captures_iter(trimmed_text) {
        if let Some(m) = cap.get(1) {
            if let Some(norm) = infer_classification_from_label_name(m.as_str(), markings) {
                if let Some(rank) = level_rank_for_engine(&norm, markings) {
                    out.push(DetectedMarkingHit {
                        raw_text: cap[0].to_string(),
                        normalized_level: norm,
                        rank,
                        source: source.to_string(),
                    });
                }
            }
        }
    }

    for (re, canonical) in patterns {
        if let Some(m) = re.find(trimmed_text) {
            if let Ok(norm) = markings.normalize_classification(canonical, true) {
                if let Some(rank) = level_rank_for_engine(&norm, markings) {
                    out.push(DetectedMarkingHit {
                        raw_text: m.as_str().trim().to_string(),
                        normalized_level: norm,
                        rank,
                        source: source.to_string(),
                    });
                }
            }
        }
    }
}

/// Where `text` has markings that Gantry knows, and which. The longest ones come first, and there is no
/// place with two.
pub fn places_of_markings(
    text: &str,
    markings: &ClassificationEngine,
) -> Vec<(Range<usize>, String)> {
    const MOST: usize = 500;
    let (_, patterns) = compiled_marking_regexes();
    let mut out: Vec<(Range<usize>, String)> = Vec::new();
    for (pattern, name) in patterns {
        let Ok(level) = markings.normalize_classification(name, true) else {
            continue;
        };
        for found in pattern.find_iter(text) {
            let place = found.range();
            let is_new = |(known, _): &(Range<usize>, String)| {
                place.end <= known.start || known.end <= place.start
            };
            if out.len() < MOST && out.iter().all(is_new) {
                out.push((place, level.clone()));
            }
        }
    }
    out
}

/// "Releasable to" without the "TO": `//REL AUS/GBR`, or followed by countries.
fn releasable_to_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(concat!(
            r"(?m)//\s*REL(?:\s+(?:TO|FVEY|[A-Z]{3})(?-u:\b)|[\s)\]]*(?:$|//))",
            r"|(?-u:\b)REL\s(?:FVEY(?-u:\b)|[A-Z]{3}(?:\s?[/,]\s?[A-Z]{3})+(?-u:\b))",
        ))
        .expect("rel regex")
    })
}

/// The most caveats that a report names.
const MAX_LISTED_CAVEATS: usize = 32;

/// The most of anything else that a report lists.
const MAX_LISTED: usize = 100;

/// The caveats and information management markers in the fields of the email standard, such as
/// `CAVEAT=SH:NATIONAL-CABINET` and `ACCESS=Personal-Privacy`, as they are written elsewhere.
fn caveat_fields(text: &str) -> Vec<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?-u:\b)(?:CAVEAT\s*=\s*(SH|RI|C|FG)\s*:|ACCESS\s*=)\s*([\p{L}\p{N}][^,\]\r\n]{0,80})",
        )
        .expect("caveat field regex")
    });
    re.captures_iter(text)
        .filter_map(|cap| {
            let kind = cap.get(1).map_or("", |m| m.as_str()).to_ascii_uppercase();
            let value = with_spaces_for_hyphens(&cap[2]).to_ascii_uppercase();
            match kind.as_str() {
                "C" => Some(format!("CODEWORD {value}")),
                "FG" => Some(format!("FOREIGN GOVERNMENT {value}")),
                "RI" if value.starts_with("REL") => Some("REL TO".to_string()),
                // `ACCESS=` is also written in program settings, so only what the standard allows.
                "" => ["LEGAL PRIVILEGE", "LEGISLATIVE SECRECY", "PERSONAL PRIVACY"]
                    .into_iter()
                    .find(|marker| value.starts_with(marker))
                    .map(str::to_string),
                _ => Some(value),
            }
        })
        .collect()
}

fn with_spaces_for_hyphens(s: &str) -> String {
    collapse_whitespace(&hyphens_as_spaces(s))
}

fn hyphens_as_spaces(s: &str) -> String {
    s.replace(|c| matches!(c, '-' | '_' | '\u{2010}'..='\u{2015}'), " ")
}

fn collapse_whitespace(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for word in s.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
    }
    out
}

fn contains_word_token(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let bytes = haystack.as_bytes();
    let n_bytes = needle.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = haystack[start..].find(needle) {
        let idx = start + rel;
        let before_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        let after_idx = idx + n_bytes.len();
        let after_ok = after_idx >= bytes.len() || !bytes[after_idx].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        // Step over one whole character: `idx + 1` can land inside a multi-byte one and panic.
        start = idx + needle.chars().next().map_or(1, char::len_utf8);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use gantry_markings::au_pspf_ism_config;
    use std::io::Write;
    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    fn au_engine() -> ClassificationEngine {
        ClassificationEngine::new(au_pspf_ism_config()).unwrap()
    }

    #[test]
    fn every_email_header_is_checked_and_so_is_text_that_resembles_an_email() {
        let markings = au_engine();
        let policy = DirectionalPolicy::preset_external_exchange();
        let detected = |text: &str, name: &str| {
            inspect_file_markings_and_keywords(
                text.as_bytes(),
                name,
                "OFFICIAL",
                "OFFICIAL",
                &policy,
                &markings,
            )
            .exceeds_target_classification
        };
        let mail = "From: a@example.com\r\nTo: b@example.com\r\nMIME-Version: 1.0\r\n";
        for name in ["a.eml", "notes.txt"] {
            assert!(!detected(&format!("{mail}\r\nHello"), name));
            for header in [
                "Comments: PROTECTED",
                "To: PROTECTED distribution <c@example.com>",
                "Subject: =?u PROTECTED tf-8?B?SGVsbG8=?=",
                "Subject: =?utf-8?B?UFJPVEVDVEVE?=",
                "Subject: =?utf-16be?B?AFAAUgBPAFQARQBDAFQARQBE?=",
            ] {
                assert!(
                    detected(&format!("{mail}{header}\r\n\r\nHello"), name),
                    "{header}"
                );
            }
        }
    }

    #[test]
    fn markings_next_to_other_elements_are_found_in_office_and_rtf_files() {
        let markings = au_engine();
        let policy = DirectionalPolicy::preset_external_exchange();
        let highest = |bytes: &[u8], name: &str| {
            inspect_file_markings_and_keywords(
                bytes, name, "OFFICIAL", "OFFICIAL", &policy, &markings,
            )
            .highest_detected_marking
        };
        let zip = |mimetype: &str, part: &str, xml: &str| {
            let mut zw = ZipWriter::new(Cursor::new(Vec::new()));
            for (name, content) in [(mimetype, "x"), (part, xml)] {
                zw.start_file(name, SimpleFileOptions::default()).unwrap();
                zw.write_all(content.as_bytes()).unwrap();
            }
            zw.finish().unwrap().into_inner()
        };
        let (odf, office) = ("mimetype", "[Content_Types].xml");
        for (kind, part, xml, expected) in [
            (odf, "content.xml", "<x><text:h>PROTECTED</text:h><text:p>Body</text:p></x>", "PROTECTED"),
            (odf, "content.xml", "<x><text:p>TOP<text:s/>SECRET</text:p></x>", "TOP SECRET"),
            (office, "word/document.xml", "<x><w:t>TOP</w:t><w:tab/><w:t>SECRET</w:t></x>", "TOP SECRET"),
            (office, "docProps/core.xml", "<x><cp:category>PROTECTED</cp:category><cp:contentStatus>Final</cp:contentStatus></x>", "PROTECTED"),
            (office, "xl/worksheets/sheet1.xml", "<row><c><is><t>PROTECTED</t></is></c><c><is><t>Next</t></is></c></row>", "PROTECTED"),
        ] {
            let bytes = zip(kind, part, xml);
            assert_eq!(highest(&bytes, "a.bin").as_deref(), Some(expected), "{xml}");
        }
        let rtf = br"{\rtf1\ansi{\header\b PROT\b0 ECTED}Body\par}";
        assert_eq!(highest(rtf, "a.rtf").as_deref(), Some("PROTECTED"));
        assert_eq!(
            highest(
                &zip("a.txt", "a.rtf", std::str::from_utf8(rtf).unwrap()),
                "a.zip"
            )
            .as_deref(),
            Some("PROTECTED")
        );
    }

    #[test]
    fn markings_in_lookalike_letters_are_found() {
        let detected = |text: &str| {
            inspect_file_markings_and_keywords(
                text.as_bytes(),
                "notes.txt",
                "OFFICIAL",
                "OFFICIAL",
                &DirectionalPolicy::default(),
                &au_engine(),
            )
            .highest_detected_marking
        };
        for text in [
            "Handling: \u{420}R\u{41E}T\u{415}CTED",
            "Handling: PR0TECTED",
            "Handling: PR0T\u{415}CTED",
            "Handling: \u{FF30}\u{FF32}\u{FF2F}\u{FF34}\u{FF25}\u{FF23}\u{FF34}\u{FF25}\u{FF24}",
        ] {
            assert_eq!(detected(text).as_deref(), Some("PROTECTED"), "{text}");
        }
        assert_eq!(detected("TOP S3CRET").as_deref(), Some("TOP SECRET"));
        // Part numbers, other languages, and ordinary words.
        for text in [
            "Order 5ECRETS1 and B0X17",
            "\u{421}\u{415}\u{41A}\u{420}\u{415}\u{422}\u{41D}\u{41E}",
            "prot\u{E9}g\u{E9} caf\u{E9}",
        ] {
            assert_eq!(detected(text), None, "{text}");
        }
    }

    #[test]
    fn long_text_is_checked_to_the_end_or_held() {
        let markings = au_engine();
        let mut policy = DirectionalPolicy::preset_external_exchange();
        policy.enforce_content_marking_match = true;
        let inspect = |bytes: &[u8]| {
            inspect_file_markings_and_keywords(
                bytes, "a.txt", "OFFICIAL", "OFFICIAL", &policy, &markings,
            )
        };
        let mut text = "word ".repeat(1_200_000);
        assert!(inspect(text.as_bytes()).hold_reasons.is_empty());
        text.push_str("PROTECTED");
        assert!(!inspect(text.as_bytes()).hold_reasons.is_empty());
        let mut long = vec![b' '; MAX_PLAIN_TEXT_BYTES + 1];
        assert!(inspect(&long).hold_reasons.is_empty());
        long.extend(b"PROTECTED");
        assert!(!inspect(&long).hold_reasons.is_empty());
    }

    #[test]
    fn text_is_found_in_data_that_is_no_text() {
        let mut number = 1u32;
        let mut noise = || {
            number = number.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (number >> 24) as u8
        };
        let mut noise: Vec<u8> = std::iter::repeat_with(|| noise()).take(100_000).collect();
        let raw = String::from_utf8_lossy(&noise).into_owned();
        let (kept, is_noise) = without_noise(raw);
        assert!(is_noise && kept.len() < 40_000, "{}", kept.len());
        assert!(wide_runs_in_noise(&noise).len() < 20_000);

        let markings = au_engine();
        let policy = DirectionalPolicy::default();
        let wide =
            |text: &str| -> Vec<u8> { text.encode_utf16().flat_map(u16::to_le_bytes).collect() };
        for text in [b"PROTECTED".to_vec(), wide("PROTECTED")] {
            noise.truncate(100_000);
            noise.extend([&[0xFF, 0xFF], text.as_slice(), &[0xFF, 0xFF]].concat());
            let report = inspect_file_markings_and_keywords(
                &noise, "a.bin", "OFFICIAL", "OFFICIAL", &policy, &markings,
            );
            let found = &report.detected_markings;
            assert!(!found.is_empty(), "{text:?}: {:?}", report.hold_reasons);
        }
    }

    #[test]
    fn detects_bare_banner_split_xml_runs_entities_labelinfo_and_ignores_disabled_mip() {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default();
            zw.start_file("[Content_Types].xml", opts).unwrap();
            zw.write_all(b"<Types/>").unwrap();
            // Split XML runs + numeric entity `&#80;` = 'P' + bare `PROTECTED` with trailing space!
            zw.start_file("word/header1.xml", opts).unwrap();
            zw.write_all(b"<w:hdr><w:p><w:r><w:t>&#80;RO</w:t></w:r><w:r><w:t>TECTED </w:t></w:r></w:p></w:hdr>")
                .unwrap();
            zw.start_file("word/document.xml", opts).unwrap();
            zw.write_all(b"<w:document><w:body><w:p><w:r><w:t>A secret recipe for Project\n  Falcon</w:t></w:r></w:p></w:body></w:document>")
                .unwrap();
            // Modern M365 `docMetadata/LabelInfo.xml` with one enabled label (mapped via GUID)
            // and one disabled label (must be ignored!)
            zw.start_file("docMetadata/LabelInfo.xml", opts).unwrap();
            zw.write_all(
                br#"<clbl:labelList xmlns:clbl="http://schemas.microsoft.com/office/2020/mipLabelMetadata">
                  <clbl:label id="{11111111-2222-3333-4444-555555555555}" enabled="1" method="Standard"/>
                  <clbl:label id="{99999999-9999-9999-9999-999999999999}" enabled="0" name="TOP SECRET"/>
                </clbl:labelList>"#,
            )
            .unwrap();
            zw.finish().unwrap();
        }
        let docx_bytes = cursor.into_inner();
        let mut policy = DirectionalPolicy::preset_external_exchange();
        policy.dirty_words = vec!["Project Falcon".to_string()];
        policy.mip_label_map.insert(
            "11111111-2222-3333-4444-555555555555".to_string(),
            "SECRET".to_string(),
        );

        // Even if renamed to `.bin`, magic + `[Content_Types].xml` detects OOXML!
        let report = inspect_file_markings_and_keywords(
            &docx_bytes,
            "renamed.bin",
            "OFFICIAL",
            "OFFICIAL",
            &policy,
            &au_engine(),
        );

        assert_eq!(report.format_inspected, "ooxml");
        // Disabled TOP SECRET label MUST be ignored; enabled GUID maps to SECRET!
        assert_eq!(report.highest_detected_marking.as_deref(), Some("SECRET"));
        assert!(report
            .detected_markings
            .iter()
            .any(|h| h.normalized_level == "PROTECTED" && h.source == "word/header1.xml"));
        assert_eq!(report.dirty_word_hits.len(), 1);
        assert_eq!(report.dirty_word_hits[0].term, "Project Falcon");
    }

    const LABEL: &str = "defa4170-0d19-0005-0004-bc88714345d2";

    fn label_fields(enabled: &str, name: &str) -> String {
        format!(
            "MSIP_Label_{LABEL}_Enabled={enabled}; MSIP_Label_{LABEL}_SiteId=x; \
             MSIP_Label_{LABEL}_Name={name}; MSIP_Label_{LABEL}_Method=Privileged"
        )
    }

    /// Nobody would notice that such a label protects nothing.
    #[test]
    fn a_label_with_a_mistyped_marking_is_held() {
        let markings = ClassificationEngine::new(au_pspf_ism_config()).unwrap();
        let text = format!(
            "MSIP_Label_{LABEL}_Enabled=true; MSIP_Label_{LABEL}_Name=Board only; \
             MSIP_Label_{LABEL}_Method=Privileged"
        );
        for (marking, target, is_held) in [
            ("PROTECTED", "PROTECTED", false),
            ("PROTECTED", "OFFICIAL", true),
            ("PROTECED", "OFFICIAL", true),
            ("", "PROTECTED", true),
        ] {
            let mut policy = DirectionalPolicy::preset_one_way_low_to_high();
            policy
                .mip_label_map
                .insert(LABEL.to_string(), marking.to_string());
            let report = inspect_file_markings_and_keywords(
                text.as_bytes(),
                "a.txt",
                "TOP SECRET",
                target,
                &policy,
                &markings,
            );
            let reasons = &report.hold_reasons;
            assert_eq!(!reasons.is_empty(), is_held, "{marking}: {reasons:?}");
        }
    }

    #[test]
    fn reads_purview_labels_in_email_and_web_pages() {
        let fields = label_fields("True", "Board only");
        let office_html = format!(
            "<html><!--[if gte mso 9]><xml><o:CustomDocumentProperties>\
             <o:MSIP_Label_{LABEL}_Enabled dt:dt=\"string\">true</o:MSIP_Label_{LABEL}_Enabled>\
             <o:MSIP_Label_{LABEL}_Name dt:dt=\"string\">Board only</o:MSIP_Label_{LABEL}_Name>\
             </o:CustomDocumentProperties></xml><![endif]--></html>"
        );
        let meta = format!(
            "<html><meta name=\"MSIP_Label_{LABEL}_Enabled\" content=\"true\">\
             <meta name='MSIP_Label_{LABEL}_Name' content='Board only'></html>"
        );
        let encoded = base64::engine::general_purpose::STANDARD.encode(&fields);
        let mut policy = DirectionalPolicy::preset_external_exchange();
        for (name, file) in [
            ("a.eml", eml_with(&format!("msip_labels: {fields}"), "Hi")),
            (
                "a.eml",
                eml_with(
                    &format!(
                        "MSIP_Labels: {}",
                        fields
                            .replace("_Enabled", "\r\n _Enabled")
                            .replace("; ", ";\r\n\t")
                    ),
                    "Hi",
                ),
            ),
            (
                "a.eml",
                eml_with(&format!("msip_labels: =?utf-8?B?{encoded}?="), "Hi"),
            ),
            ("a.html", office_html.into_bytes()),
            ("a.html", meta.into_bytes()),
        ] {
            let shown = String::from_utf8_lossy(&file).into_owned();
            let mut inspect = |mapped_to: Option<&str>| {
                policy.mip_label_map.clear();
                if let Some(marking) = mapped_to {
                    policy
                        .mip_label_map
                        .insert(LABEL.to_uppercase(), marking.to_string());
                }
                inspect_file_markings_and_keywords(
                    &file,
                    name,
                    "OFFICIAL",
                    "OFFICIAL",
                    &policy,
                    &au_engine(),
                )
            };
            let unmapped = inspect(None);
            assert_eq!(unmapped.mip_labels.len(), 1, "{shown}");
            assert!(unmapped.hold_reasons[0].contains("Board only"), "{shown}");
            let mapped = inspect(Some("SECRET"));
            assert_eq!(
                mapped.highest_detected_marking.as_deref(),
                Some("SECRET"),
                "{shown}"
            );
            assert!(inspect(Some("OFFICIAL")).hold_reasons.is_empty(), "{shown}");
        }
    }

    #[test]
    fn another_copy_of_a_label_cannot_turn_it_off() {
        let real = label_fields("True", "SECRET");
        for decoy in [
            label_fields("False", "SECRET"),
            label_fields("True", "OFFICIAL"),
        ] {
            let mut zw = ZipWriter::new(Cursor::new(Vec::new()));
            for (name, fields) in [("0.eml", &decoy), ("1.eml", &real), ("2.eml", &decoy)] {
                zw.start_file(name, SimpleFileOptions::default()).unwrap();
                zw.write_all(&eml_with(&format!("msip_labels: {fields}"), "Hi"))
                    .unwrap();
            }
            let zip = zw.finish().unwrap().into_inner();
            let office = |fields: &str| {
                let props: String = fields
                    .split("; ")
                    .filter_map(|field| field.split_once('='))
                    .map(|(name, value)| {
                        format!(
                            "<property name=\"{name}\"><vt:lpwstr>{value}</vt:lpwstr></property>"
                        )
                    })
                    .collect();
                let mut zw = ZipWriter::new(Cursor::new(Vec::new()));
                for (name, xml) in [
                    ("[Content_Types].xml", "<Types/>".to_string()),
                    (
                        "docProps/custom.xml",
                        format!("<Properties>{props}</Properties>"),
                    ),
                ] {
                    zw.start_file(name, SimpleFileOptions::default()).unwrap();
                    zw.write_all(xml.as_bytes()).unwrap();
                }
                zw.finish().unwrap().into_inner()
            };
            let mut zw = ZipWriter::new(Cursor::new(Vec::new()));
            for (name, fields) in [("0.docx", &decoy), ("1.docx", &real), ("2.docx", &decoy)] {
                zw.start_file(name, SimpleFileOptions::default()).unwrap();
                zw.write_all(&office(fields)).unwrap();
            }
            let documents = zw.finish().unwrap().into_inner();
            let twice = eml_with(
                &format!("msip_labels: {real}\r\nmsip_labels: {decoy}"),
                "Hi",
            );
            for (name, file) in [("docs.zip", documents), ("a.zip", zip), ("a.eml", twice)] {
                let report = inspect_file_markings_and_keywords(
                    &file,
                    name,
                    "OFFICIAL",
                    "OFFICIAL",
                    &DirectionalPolicy::preset_external_exchange(),
                    &au_engine(),
                );
                let active = report.mip_labels.iter().any(|label| {
                    label.enabled && label.mapped_classification.as_deref() == Some("SECRET")
                });
                assert!(active, "{name}, {decoy}: {:?}", report.mip_labels);
            }
        }
    }

    #[test]
    fn recurses_into_generic_zip_and_html_rel_attr_does_not_false_positive() {
        let mut cur = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut cur);
            let opts = SimpleFileOptions::default();
            zw.start_file("page.html", opts).unwrap();
            zw.write_all(b"<html><head><link rel=\"stylesheet\" href=\"a.css\"></head><body>Hello</body></html>")
                .unwrap();
            zw.start_file("inner.txt", opts).unwrap();
            zw.write_all(b"SECRET // AUSTEO\nTop-line brief").unwrap();
            zw.finish().unwrap();
        }
        let policy = DirectionalPolicy::preset_external_exchange();
        let report = inspect_file_markings_and_keywords(
            &cur.into_inner(),
            "bundle.zip",
            "OFFICIAL",
            "OFFICIAL",
            &policy,
            &au_engine(),
        );
        assert_eq!(report.format_inspected, "zip");
        assert_eq!(report.highest_detected_marking.as_deref(), Some("SECRET"));
        assert!(report.detected_caveats.contains(&"AUSTEO".to_string()));
        // HTML `rel="stylesheet"` must NOT trigger `REL TO` caveat!
        assert!(!report
            .blocked_caveat_hits
            .iter()
            .any(|h| h.source.contains("page.html")));
    }

    #[test]
    fn detects_eml_folded_x_protective_marking_header() {
        let eml = b"From: alice@agency.gov.au\r\nTo: ext@partner.example\r\nSubject: Draft\r\nX-Protective-Marking: VER=2018.4, NS=gov.au,\r\n  SEC=PROTECTED, CAVEAT=SH:CABINET\r\n\r\nHello world\r\n";
        let policy = DirectionalPolicy::preset_external_exchange();
        let report = inspect_file_markings_and_keywords(
            eml,
            "message.eml",
            "OFFICIAL",
            "OFFICIAL",
            &policy,
            &au_engine(),
        );
        assert_eq!(report.format_inspected, "eml");
        assert_eq!(
            report.highest_detected_marking.as_deref(),
            Some("PROTECTED")
        );
        assert!(report.exceeds_declared_classification);
    }

    fn inspect_eml(eml: &[u8]) -> ContentInspectionReport {
        inspect_file_markings_and_keywords(
            eml,
            "message.eml",
            "OFFICIAL",
            "OFFICIAL",
            &DirectionalPolicy::preset_external_exchange(),
            &au_engine(),
        )
    }

    fn eml_with(headers: &str, body: &str) -> Vec<u8> {
        format!("From: a@agency.gov.au\r\nTo: b@partner.example\r\n{headers}\r\n\r\n{body}")
            .into_bytes()
    }

    #[test]
    fn reads_every_marking_in_the_email_standard() {
        let mut missed = Vec::new();
        for (written, marking) in [
            ("OFFICIAL:Sensitive", "OFFICIAL: Sensitive"),
            ("OFFICIAL-Sensitive", "OFFICIAL: Sensitive"),
            ("PROTECTED", "PROTECTED"),
            ("SECRET", "SECRET"),
            ("TOP-SECRET", "TOP SECRET"),
        ] {
            for headers in [
                format!("Subject: Brief [SEC={written}]"),
                format!("Subject: Brief\r\nX-Protective-Marking: VER=2018.4, NS=gov.au, SEC={written}, ORIGIN=a@agency.gov.au"),
                format!("Subject: Brief [sec={}]", written.to_lowercase()),
            ] {
                let report = inspect_eml(&eml_with(&headers, "Hello"));
                let read = report.highest_detected_marking.as_deref().unwrap_or_default();
                if !read.eq_ignore_ascii_case(marking) {
                    missed.push(format!("{headers:?} read as {:?}", report.highest_detected_marking));
                }
            }
        }
        for (written, caveat) in [
            ("CAVEAT=SH:CABINET", "CABINET"),
            ("CAVEAT=SH:NATIONAL-CABINET", "NATIONAL CABINET"),
            ("CAVEAT=RI:AUSTEO", "AUSTEO"),
            ("CAVEAT=RI:AGAO", "AGAO"),
            ("CAVEAT=RI:REL AUS/CAN/GBR/NZL/USA", "REL"),
            ("ACCESS=Legal-Privilege", "LEGAL PRIVILEGE"),
            ("ACCESS=Personal-Privacy", "PERSONAL PRIVACY"),
            ("ACCESS=Legislative-Secrecy", "LEGISLATIVE SECRECY"),
        ] {
            let headers = format!("Subject: Brief [SEC=PROTECTED, {written}]");
            let report = inspect_eml(&eml_with(&headers, "Hello"));
            if !report.detected_caveats.iter().any(|c| c.contains(caveat)) {
                missed.push(format!("{written} read as {:?}", report.detected_caveats));
            }
        }
        for (written, caveat) in [
            ("CAVEAT=C:LOBSTER", "CODEWORD LOBSTER"),
            ("CAVEAT=FG:USA caveat", "FOREIGN GOVERNMENT USA CAVEAT"),
            (
                "CAVEAT=SH:EXCLUSIVE-FOR J Citizen",
                "EXCLUSIVE FOR J CITIZEN",
            ),
        ] {
            let headers = format!("Subject: Brief [SEC=OFFICIAL, {written}]");
            let report = inspect_eml(&eml_with(&headers, "Hello"));
            if !report.hold_reasons.iter().any(|r| r.contains(caveat)) {
                missed.push(format!("{written} was not held: {:?}", report.hold_reasons));
            }
        }
        assert!(missed.is_empty(), "{}", missed.join("\n"));

        let labels: String = (0..5000)
            .map(|i| format!("MSIP_Label_{i:08x}-0d19-0005-0004-bc88714345d2_Enabled=true\n"))
            .collect();
        let report = inspect_eml(&eml_with("Subject: x", &labels));
        assert_eq!(report.mip_labels.len(), MAX_LISTED);
        assert_eq!(
            report.hold_reasons.last().unwrap(),
            "4900 more reasons are not listed"
        );

        let many: String = (0..5000).map(|i| format!("CAVEAT=C:WORD{i}, ")).collect();
        let report = inspect_eml(&eml_with("Subject: x", &format!("{many} NATIONAL CABINET")));
        assert!(report.hold_reasons.len() < 50 && report.exceeds_declared_classification);
        assert!(report
            .detected_caveats
            .iter()
            .any(|c| c == "NATIONAL CABINET"));
    }

    #[test]
    fn what_is_found_in_the_rebuilt_file_counts_too() {
        let policy = DirectionalPolicy::preset_external_exchange();
        for (original, rebuilt) in [("Lunch", "SECRET\n\nPlan"), ("SECRET\n\nPlan", "Lunch")] {
            let mut report = inspect_file_markings_and_keywords(
                original.as_bytes(),
                "a.txt",
                "OFFICIAL",
                "OFFICIAL",
                &policy,
                &au_engine(),
            );
            inspect_rebuilt_file(
                &mut report,
                rebuilt.as_bytes(),
                "a.txt",
                "OFFICIAL",
                "OFFICIAL",
                &policy,
                &au_engine(),
            );
            assert_eq!(report.highest_detected_marking.as_deref(), Some("SECRET"));
            assert!(report.exceeds_declared_classification);
            assert_eq!(report.hold_reasons.len(), 2, "{:?}", report.hold_reasons);
        }
    }

    #[test]
    fn reads_markings_with_other_punctuation() {
        let inspect = |name: &str, text: &str, engine: &ClassificationEngine| {
            let lowest = engine.unrestricted().to_string();
            inspect_file_markings_and_keywords(
                text.as_bytes(),
                name,
                &lowest,
                &lowest,
                &DirectionalPolicy::preset_external_exchange(),
                engine,
            )
        };
        let tlp = ClassificationEngine::default();
        for (name, text, engine, marking) in [
            ("TOP-SECRET plan.txt", "x", &au_engine(), "TOP SECRET"),
            (
                "a.txt",
                "TOP\u{2011}SECRET\n\nPlan",
                &au_engine(),
                "TOP SECRET",
            ),
            ("a.txt", "TOPSECRET", &au_engine(), "TOP SECRET"),
            ("TLP-RED report.txt", "x", &tlp, "TLP:RED"),
            ("TLP_AMBER_STRICT.txt", "x", &tlp, "TLP:AMBER+STRICT"),
            ("a.txt", "TLP AMBER", &tlp, "TLP:AMBER"),
            ("a.txt", "S E C R E T\n\nPlan", &au_engine(), "SECRET"),
            ("a.txt", "T O P   S E C R E T", &au_engine(), "TOP SECRET"),
            ("a.txt", "S\nE\nC\nR\nE\nT\n", &au_engine(), "SECRET"),
            ("a.txt", "T L P : R E D", &tlp, "TLP:RED"),
            (
                "a.txt",
                "\u{202E}TERCES\u{202C} plan",
                &au_engine(),
                "SECRET",
            ),
            (
                "a.html",
                "<bdo dir=rtl>TERCES</bdo>",
                &au_engine(),
                "SECRET",
            ),
        ] {
            let report = inspect(name, text, engine);
            assert_eq!(
                report.highest_detected_marking.as_deref(),
                Some(marking),
                "{name}: {text}"
            );
        }
        for text in [
            "SECRET//REL FVEY",
            "SECRET//REL AUS/GBR",
            "REL AUS/CAN/USA",
            "(S//REL)\nBody",
        ] {
            let report = inspect("a.txt", text, &au_engine());
            assert_eq!(report.detected_caveats, ["REL TO"], "{text}");
        }
        for harmless in [
            "ACCESS=read-only",
            "access = Granted",
            "rel=\"stylesheet\"",
            "REL ASE",
            "//REL/notes",
        ] {
            let report = inspect("a.txt", harmless, &au_engine());
            assert!(report.detected_caveats.is_empty(), "{harmless}: {report:?}");
            assert!(report.hold_reasons.is_empty(), "{harmless}: {report:?}");
        }
    }

    #[test]
    fn detects_markings_hidden_by_email_encodings() {
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        let utf16: Vec<u8> = "PROTECTED"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let zipped = {
            let mut zw = ZipWriter::new(Cursor::new(Vec::new()));
            zw.start_file("brief.txt", SimpleFileOptions::default())
                .unwrap();
            zw.write_all(b"PROTECTED").unwrap();
            zw.finish().unwrap().into_inner()
        };
        let base64_part = "Content-Transfer-Encoding: base64";
        let forwarded = eml_with("Subject: =?utf-8?Q?=5BSEC=3DPROTECTED=5D?=", "Hello");
        let mixed = |part: String| {
            eml_with(
                "Subject: x\r\nContent-Type: multipart/mixed; boundary=B",
                &format!("--B\r\n\r\nHello\r\n--B\r\n{part}\r\n--B--\r\n"),
            )
        };
        let cases = [
            (
                "base64 body",
                eml_with(
                    &format!("Subject: x\r\n{base64_part}"),
                    &b64(b"PROTECTED\r\n\r\nBrief"),
                ),
            ),
            (
                "quoted-printable body with a wrapped word",
                eml_with(
                    "Subject: x\r\nContent-Transfer-Encoding: quoted-printable",
                    "PROTE=\r\nCTED",
                ),
            ),
            (
                "UTF-16 body",
                eml_with(
                    &format!("Content-Type: text/plain; charset=utf-16le\r\n{base64_part}"),
                    &b64(&utf16),
                ),
            ),
            (
                "encoded subject",
                eml_with(
                    "Subject: =?utf-8?B?W1NFQz1QUk9U?=\r\n =?utf-8?B?RUNURURd?= caf=?utf-8?Q?=C3=A9?=",
                    "Hello",
                ),
            ),
            (
                "attached archive",
                mixed(format!(
                    "Content-Type: application/zip\r\n{base64_part}\r\n\r\n{}",
                    b64(&zipped)
                )),
            ),
            (
                "attachment name",
                mixed(
                    "Content-Disposition: attachment; filename*=utf-8''%50ROTECTED%20brief.pdf\r\n\r\nx"
                        .to_string(),
                ),
            ),
            (
                "forwarded message",
                mixed(format!(
                    "Content-Type: message/rfc822; name=\"f.eml\"\r\n{base64_part}\r\n\r\n{}",
                    b64(&forwarded)
                )),
            ),
        ];
        let missed: Vec<_> = cases
            .iter()
            .filter(|(_, eml)| !inspect_eml(eml).exceeds_target_classification)
            .map(|(case, _)| *case)
            .collect();
        assert!(missed.is_empty(), "markings missed in: {missed:?}");
    }

    #[test]
    fn file_names_are_checked_whatever_separates_the_words() {
        let mut policy = DirectionalPolicy::preset_external_exchange();
        policy.dirty_words = vec!["Project Falcon".to_string(), "OP_KESTREL".to_string()];
        let inspect_name = |name: &str| {
            inspect_file_markings_and_keywords(
                b"Hello",
                name,
                "OFFICIAL",
                "OFFICIAL",
                &policy,
                &au_engine(),
            )
        };
        for (name, level) in [
            ("SECRET_briefing.pdf", "SECRET"),
            ("2026_TOP_SECRET_plan.docx", "TOP SECRET"),
            ("SECRET briefing.pdf", "SECRET"),
            ("SECRET-briefing.pdf", "SECRET"),
            ("OFFICIAL_Sensitive_brief.pdf", "OFFICIAL: SENSITIVE"),
            ("OFFICIAL - Sensitive brief.pdf", "OFFICIAL: SENSITIVE"),
        ] {
            let report = inspect_name(name);
            assert_eq!(
                report.highest_detected_marking.as_deref(),
                Some(level),
                "{name}"
            );
            assert_eq!(report.detected_markings[0].source, "filename");
        }
        // Dirty words match with either separator, including a word that has its own underscore.
        for name in ["project_falcon.txt", "project falcon.txt", "op_kestrel.txt"] {
            assert_eq!(inspect_name(name).dirty_word_hits.len(), 1, "{name}");
        }
        assert_eq!(
            inspect_name("brief_AUSTEO.pdf").detected_caveats,
            ["AUSTEO"]
        );
        for name in [
            "secret_santa_list.xlsx",
            "SECRETARY_notes.txt",
            "OFFICIAL_report.pdf",
        ] {
            assert_eq!(
                inspect_name(name).hold_reasons,
                Vec::<String>::new(),
                "{name}"
            );
        }

        // The names of files and folders inside an archive count as well.
        for entry in ["SECRET_briefing.txt", "SECRET_docs/briefing.txt"] {
            let mut zw = ZipWriter::new(Cursor::new(Vec::new()));
            zw.start_file(entry, SimpleFileOptions::default()).unwrap();
            zw.write_all(b"Hello").unwrap();
            let report = inspect_file_markings_and_keywords(
                &zw.finish().unwrap().into_inner(),
                "bundle.zip",
                "OFFICIAL",
                "OFFICIAL",
                &policy,
                &au_engine(),
            );
            assert_eq!(
                report.highest_detected_marking.as_deref(),
                Some("SECRET"),
                "{entry}"
            );
        }
    }

    #[test]
    fn email_text_inspection_leaves_attachments_to_the_caller() {
        let policy = DirectionalPolicy::preset_external_exchange();
        let inspect_text = |body: &str| {
            let eml = eml_with(
                "Subject: x\r\nContent-Type: multipart/mixed; boundary=B",
                &format!(
                    "--B\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n--B\r\n\
                     Content-Type: application/zip; name=\"locked.zip\"\r\n\
                     Content-Transfer-Encoding: base64\r\n\r\nUEsDBAAAAAA=\r\n--B--\r\n",
                    base64::engine::general_purpose::STANDARD.encode(body)
                ),
            );
            inspect_email_text_markings(&eml, "OFFICIAL", "OFFICIAL", &policy, &au_engine())
        };
        // The unreadable archive is not this function's concern.
        assert_eq!(inspect_text("Hello").hold_reasons, Vec::<String>::new());
        assert!(inspect_text("PROTECTED").exceeds_target_classification);
    }

    #[test]
    fn undecodable_email_text_is_held() {
        let utf7 = eml_with(
            "Content-Type: text/plain; charset=utf-7",
            "+AFAAUgBP-TECTED",
        );
        let broken = eml_with("Content-Transfer-Encoding: base64", "!!!");
        for eml in [utf7, broken] {
            assert!(!inspect_eml(&eml).hold_reasons.is_empty());
        }
        // A memo in a text file only looks like an email.
        let memo = b"From: Alice\nTo: Bob\nplease read this\n\nHello";
        let report = inspect_file_markings_and_keywords(
            memo,
            "memo.txt",
            "OFFICIAL",
            "OFFICIAL",
            &DirectionalPolicy::preset_external_exchange(),
            &au_engine(),
        );
        assert_eq!(report.hold_reasons, Vec::<String>::new());
    }

    #[test]
    fn ordinary_encoded_email_is_not_held() {
        let html = base64::engine::general_purpose::STANDARD
            .encode("<p>Your protected account, and other secret recipes</p>");
        let eml = eml_with(
            "Subject: =?utf-8?Q?Caf=C3=A9?=\r\nContent-Type: text/html; charset=utf-8\r\n\
             Content-Transfer-Encoding: base64",
            &html,
        );
        let report = inspect_eml(&eml);
        assert_eq!(report.hold_reasons, Vec::<String>::new(), "{report:?}");
        assert_eq!(report.format_inspected, "eml");
    }

    #[test]
    fn detects_rms_encrypted_ole_regardless_of_extension() {
        let mut fake_rms = vec![0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
        fake_rms.extend_from_slice(b"....EncryptedPackage....EncryptionInfo....");
        let mut policy = DirectionalPolicy::preset_external_exchange();
        policy.rms_encrypted_policy = "block".to_string();

        let report = inspect_file_markings_and_keywords(
            &fake_rms,
            "disguised.bin",
            "OFFICIAL",
            "OFFICIAL",
            &policy,
            &au_engine(),
        );
        assert!(report.rms_protected);
        assert!(report.block_recommended);
    }
}
