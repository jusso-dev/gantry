//! Content-level protective marking detection, Microsoft Purview (MIP) sensitivity label
//! parsing, RMS/IRM encryption detection, and per-policy dirty-word / caveat scanning.
//!
//! Supports ISM-1965, ISM-1187, ISM-0669, and ISM-1535 controls across:
//! - PDF (Info dictionary, XMP metadata, and decoded content stream text)
//! - OOXML (`.docx`, `.xlsx`, `.pptx`: `docProps/core.xml`, `docProps/custom.xml`,
//!   headers, footers, document/slide/sharedString XML)
//! - ODF (`.odt`, `.ods`, `.odp`: `meta.xml`, `styles.xml`, `content.xml`)
//! - Email (`.eml`: `X-Protective-Marking`, `Classification`, `Sensitivity`, `Subject`, body)
//! - Plain text, CSV, HTML, JSON, XML

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read};

use gantry_markings::ClassificationEngine;
use gantry_models::DirectionalPolicy;
use quick_xml::events::Event;
use quick_xml::Reader;
use regex::Regex;
use serde::{Deserialize, Serialize};
use zip::ZipArchive;

/// Maximum uncompressed XML/text bytes extracted from a single file for marking/keyword inspection.
const MAX_EXTRACTED_TEXT_BYTES: usize = 4 * 1024 * 1024;
/// Maximum number of ZIP/OOXML/ODF entries scanned.
const MAX_CONTAINER_ENTRIES: usize = 512;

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

#[derive(Debug, Clone)]
struct ExtractedSegment {
    source: String,
    text: String,
}

/// Inspect file bytes for embedded protective markings, Microsoft Purview (MIP) sensitivity
/// labels, RMS/IRM encryption, caveats (`AUSTEO`, `AGAO`, `REL`, etc.), and policy dirty words.
pub fn inspect_file_markings_and_keywords(
    bytes: &[u8],
    filename: &str,
    declared_classification: &str,
    target_classification: &str,
    policy: &DirectionalPolicy,
    markings: &ClassificationEngine,
) -> ContentInspectionReport {
    let mut report = ContentInspectionReport::default();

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

    // 2. Extract text segments + MIP metadata according to file format
    let mut segments: Vec<ExtractedSegment> = Vec::new();
    let mut mip_raw_props: Vec<(String, String, String)> = Vec::new(); // (source, prop_name, value)
    let lower_name = filename.to_ascii_lowercase();

    if bytes.starts_with(b"%PDF-") {
        report.format_inspected = "pdf".to_string();
        extract_pdf_segments(bytes, &mut segments, &mut mip_raw_props);
    } else if bytes.starts_with(b"PK\x03\x04")
        && (lower_name.ends_with(".docx")
            || lower_name.ends_with(".docm")
            || lower_name.ends_with(".xlsx")
            || lower_name.ends_with(".xlsm")
            || lower_name.ends_with(".pptx")
            || lower_name.ends_with(".pptm")
            || lower_name.ends_with(".odt")
            || lower_name.ends_with(".ods")
            || lower_name.ends_with(".odp"))
    {
        let is_odf = lower_name.ends_with(".odt")
            || lower_name.ends_with(".ods")
            || lower_name.ends_with(".odp");
        report.format_inspected = if is_odf {
            "odf".to_string()
        } else {
            "ooxml".to_string()
        };
        extract_office_zip_segments(bytes, is_odf, &mut segments, &mut mip_raw_props);
    } else if lower_name.ends_with(".eml") || looks_like_eml(bytes) {
        report.format_inspected = "eml".to_string();
        extract_eml_segments(bytes, &mut segments);
    } else {
        report.format_inspected = "text".to_string();
        let cap = bytes.len().min(MAX_EXTRACTED_TEXT_BYTES);
        let text = String::from_utf8_lossy(&bytes[..cap]).into_owned();
        if !text.trim().is_empty() {
            segments.push(ExtractedSegment {
                source: "body".to_string(),
                text,
            });
        }
    }

    // 3. Parse Microsoft Purview (MIP) sensitivity labels from extracted properties
    report.mip_labels = parse_mip_labels(&mip_raw_props, &policy.mip_label_map, markings);
    for lbl in &report.mip_labels {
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
        }
    }

    // 4. Scan all extracted segments for protective markings (PSPF + TLP + AGSVA SEC= headers)
    for seg in &segments {
        scan_segment_for_markings(&seg.source, &seg.text, markings, &mut report.detected_markings);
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
        if let (Some(det_rank), Some(ref det_lvl)) =
            (report.highest_detected_rank, &report.highest_detected_marking)
        {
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

    // 6. Detect caveats (AUSTEO, AGAO, REL, CABINET, etc.) + enforce policy blocked_caveats & dirty_words
    let known_caveats = [
        "AUSTEO",
        "AGAO",
        "REL TO",
        "REL",
        "CABINET",
        "NATIONAL CABINET",
        "LEGAL PRIVILEGE",
        "PERSONAL PRIVACY",
        "EYES ONLY",
    ];
    let mut found_caveats = BTreeSet::new();
    for seg in &segments {
        let upper = seg.text.to_ascii_uppercase();
        for cav in known_caveats {
            if contains_word_token(&upper, cav) {
                found_caveats.insert(cav.to_string());
            }
        }
        // Check policy blocked_caveats
        for blocked in &policy.blocked_caveats {
            let trimmed = blocked.trim();
            if trimmed.is_empty() {
                continue;
            }
            if contains_word_token(&upper, &trimmed.to_ascii_uppercase()) {
                report.blocked_caveat_hits.push(KeywordHit {
                    term: trimmed.to_string(),
                    kind: "caveat".to_string(),
                    source: seg.source.clone(),
                });
            }
        }
        // Check policy dirty_words
        for word in &policy.dirty_words {
            let trimmed = word.trim();
            if trimmed.is_empty() {
                continue;
            }
            if contains_word_token(&upper, &trimmed.to_ascii_uppercase()) {
                report.dirty_word_hits.push(KeywordHit {
                    term: trimmed.to_string(),
                    kind: "dirty_word".to_string(),
                    source: seg.source.clone(),
                });
            }
        }
    }
    report.detected_caveats = found_caveats.into_iter().collect();

    // Deduplicate keyword & caveat hits
    let mut seen_kw = BTreeSet::new();
    report
        .dirty_word_hits
        .retain(|h| seen_kw.insert((h.term.to_ascii_lowercase(), h.source.clone())));
    let mut seen_cav = BTreeSet::new();
    report
        .blocked_caveat_hits
        .retain(|h| seen_cav.insert((h.term.to_ascii_lowercase(), h.source.clone())));

    if !report.blocked_caveat_hits.is_empty() {
        let terms: Vec<&str> = report
            .blocked_caveat_hits
            .iter()
            .map(|h| h.term.as_str())
            .collect();
        report.hold_reasons.push(format!(
            "Blocked handling caveat(s) detected in document: {}",
            terms.join(", ")
        ));
    }
    if !report.dirty_word_hits.is_empty() {
        let terms: Vec<&str> = report
            .dirty_word_hits
            .iter()
            .map(|h| h.term.as_str())
            .collect();
        report.hold_reasons.push(format!(
            "Policy dirty-word match(es) detected in document: {}",
            terms.join(", ")
        ));
    }

    report
}

/// Detect Microsoft Purview RMS / IRM rights-protected encrypted Office or PDF files.
fn detect_rms_or_irm_encryption(bytes: &[u8], filename: &str) -> Option<String> {
    let lower = filename.to_ascii_lowercase();
    // OLE2 Compound Document signature (`D0 CF 11 E0 A1 B1 1A E1`) wrapping OOXML means Office encryption / RMS!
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
        if has_enc_pkg
            && (lower.ends_with(".docx")
                || lower.ends_with(".xlsx")
                || lower.ends_with(".pptx")
                || lower.ends_with(".docm")
                || lower.ends_with(".xlsm")
                || lower.ends_with(".pptm")
                || lower.ends_with(".rpmsg"))
        {
            return Some("Encrypted OOXML package (Office / Purview protected container)".to_string());
        }
    }
    // PDF protected by Microsoft Purview / AIP (`/Encrypt` with `/Microsoft.Metadata` or `/AIP`)
    if bytes.starts_with(b"%PDF-") {
        let probe = String::from_utf8_lossy(&bytes[..bytes.len().min(256 * 1024)]);
        if probe.contains("/Encrypt")
            && (probe.contains("Microsoft.Metadata")
                || probe.contains("MSIP_Label_")
                || probe.contains("/Filter /Microsoft"))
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

fn looks_like_eml(bytes: &[u8]) -> bool {
    let head = String::from_utf8_lossy(&bytes[..bytes.len().min(2048)]);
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

fn extract_eml_segments(bytes: &[u8], segments: &mut Vec<ExtractedSegment>) {
    let cap = bytes.len().min(MAX_EXTRACTED_TEXT_BYTES);
    let raw = String::from_utf8_lossy(&bytes[..cap]);
    let split = raw
        .find("\r\n\r\n")
        .map(|i| (i, 4))
        .or_else(|| raw.find("\n\n").map(|i| (i, 2)));
    let (hdr_part, body_part) = match split {
        Some((idx, sep_len)) => (&raw[..idx], &raw[idx + sep_len..]),
        None => (raw.as_ref(), ""),
    };

    let mut special_headers = String::new();
    for line in hdr_part.lines() {
        let low = line.to_ascii_lowercase();
        if low.starts_with("x-protective-marking:")
            || low.starts_with("classification:")
            || low.starts_with("sensitivity:")
            || low.starts_with("subject:")
            || low.starts_with("x-ms-exchange-organization-classification:")
        {
            special_headers.push_str(line);
            special_headers.push('\n');
        }
    }
    if !special_headers.is_empty() {
        segments.push(ExtractedSegment {
            source: "eml:headers".to_string(),
            text: special_headers,
        });
    }
    if !body_part.trim().is_empty() {
        segments.push(ExtractedSegment {
            source: "eml:body".to_string(),
            text: body_part.to_string(),
        });
    }
}

fn extract_pdf_segments(
    bytes: &[u8],
    segments: &mut Vec<ExtractedSegment>,
    mip_props: &mut Vec<(String, String, String)>,
) {
    // 1. Parse via lopdf when valid & unencrypted
    if let Ok(doc) = lopdf::Document::load_mem(bytes) {
        // Info dictionary properties (Title, Subject, Keywords, MSIP_Label_*)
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
                            mip_props.push(("pdf:info".to_string(), key_str.clone(), val_str.clone()));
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

        // XMP metadata streams + page content streams
        let mut xmp_text = String::new();
        let mut page_text = String::new();
        for (&_obj_id, obj) in &doc.objects {
            if let lopdf::Object::Stream(ref stream) = obj {
                let decoded = stream
                    .decompressed_content()
                    .unwrap_or_else(|_| stream.content.clone());
                let text = String::from_utf8_lossy(&decoded);
                if text.contains("xmpmeta") || text.contains("MSIP_Label_") || text.contains("rdf:RDF") {
                    extract_xml_mip_and_text("pdf:xmp", &text, &mut xmp_text, mip_props);
                } else if page_text.len() < MAX_EXTRACTED_TEXT_BYTES {
                    let extracted = extract_pdf_literal_strings(&text);
                    if !extracted.is_empty() {
                        page_text.push_str(&extracted);
                        page_text.push('\n');
                    }
                }
            }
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
        // Fallback printable extraction on partially malformed PDFs
        let cap = bytes.len().min(512 * 1024);
        let raw = String::from_utf8_lossy(&bytes[..cap]);
        let extracted = extract_pdf_literal_strings(&raw);
        if !extracted.is_empty() {
            segments.push(ExtractedSegment {
                source: "pdf:raw".to_string(),
                text: extracted,
            });
        }
    }
}

fn pdf_object_to_string(obj: &lopdf::Object) -> String {
    match obj {
        lopdf::Object::String(bytes, _) => {
            if bytes.starts_with(&[0xFE, 0xFF]) && bytes.len() >= 4 {
                let u16s: Vec<u16> = bytes[2..]
                    .chunks_exact(2)
                    .map(|c| u16::from_be_bytes([c[0], c[1]]))
                    .collect();
                String::from_utf16_lossy(&u16s)
            } else {
                String::from_utf8_lossy(bytes).into_owned()
            }
        }
        lopdf::Object::Name(b) => String::from_utf8_lossy(b).into_owned(),
        _ => String::new(),
    }
}

fn extract_pdf_literal_strings(stream_text: &str) -> String {
    let mut out = String::new();
    let mut depth = 0usize;
    let mut escaped = false;
    let mut cur = String::new();
    for ch in stream_text.chars() {
        if depth == 0 {
            if ch == '(' {
                depth = 1;
                cur.clear();
                escaped = false;
            }
        } else if escaped {
            cur.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '(' {
            depth += 1;
            cur.push(ch);
        } else if ch == ')' {
            depth -= 1;
            if depth == 0 {
                if !cur.trim().is_empty() {
                    out.push_str(&cur);
                    out.push(' ');
                }
            } else {
                cur.push(ch);
            }
        } else {
            cur.push(ch);
        }
    }
    out
}

fn extract_office_zip_segments(
    bytes: &[u8],
    is_odf: bool,
    segments: &mut Vec<ExtractedSegment>,
    mip_props: &mut Vec<(String, String, String)>,
) {
    let Ok(mut archive) = ZipArchive::new(Cursor::new(bytes)) else {
        return;
    };
    let mut total_read = 0usize;
    let count = archive.len().min(MAX_CONTAINER_ENTRIES);

    for i in 0..count {
        if total_read >= MAX_EXTRACTED_TEXT_BYTES {
            break;
        }
        let Ok(mut entry) = archive.by_index(i) else {
            continue;
        };
        let Ok(name_cow) = entry.name() else {
            continue;
        };
        let name = name_cow.into_owned();
        let lower = name.to_ascii_lowercase();
        let interesting = if is_odf {
            matches!(lower.as_str(), "meta.xml" | "styles.xml" | "content.xml")
        } else {
            lower == "docprops/core.xml"
                || lower == "docprops/custom.xml"
                || lower == "docprops/app.xml"
                || lower == "word/document.xml"
                || (lower.starts_with("word/header") && lower.ends_with(".xml"))
                || (lower.starts_with("word/footer") && lower.ends_with(".xml"))
                || lower == "xl/sharedstrings.xml"
                || (lower.starts_with("xl/worksheets/sheet") && lower.ends_with(".xml"))
                || (lower.starts_with("ppt/slides/slide") && lower.ends_with(".xml"))
        };
        if !interesting {
            continue;
        }

        let remaining = MAX_EXTRACTED_TEXT_BYTES.saturating_sub(total_read);
        let mut buf = Vec::new();
        let _ = (&mut entry).take(remaining as u64).read_to_end(&mut buf);
        total_read += buf.len();
        let xml = String::from_utf8_lossy(&buf);

        if lower == "docprops/custom.xml" {
            extract_ooxml_custom_properties(&name, &xml, mip_props);
        }
        let mut text_out = String::new();
        extract_xml_mip_and_text(&name, &xml, &mut text_out, mip_props);
        if !text_out.trim().is_empty() {
            segments.push(ExtractedSegment {
                source: name,
                text: text_out,
            });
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
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = e.local_name();
                if local.as_ref().eq_ignore_ascii_case("property") {
                    cur_prop_name = None;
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
                if let Some(ref prop_name) = cur_prop_name {
                    if prop_name.contains("MSIP_Label_") {
                        let val = e.xml_content(quick_xml::XmlVersion::default());
                        let trimmed = val.trim();
                        if !trimmed.is_empty() {
                            mip_props.push((
                                source.to_string(),
                                prop_name.clone(),
                                trimmed.to_string(),
                            ));
                        }
                    }
                }
            }
            Ok(Event::End(e)) => {
                if e.local_name().as_ref().eq_ignore_ascii_case("property") {
                    cur_prop_name = None;
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }
}

fn extract_xml_mip_and_text(
    source: &str,
    xml: &str,
    text_out: &mut String,
    mip_props: &mut Vec<(String, String, String)>,
) {
    let mut reader = Reader::from_str(xml);
    let mut cur_tag = String::new();
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) | Ok(Event::Empty(e)) => {
                cur_tag = e.name().as_ref().to_string();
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
                let trimmed = t.trim();
                if !trimmed.is_empty() {
                    if cur_tag.contains("MSIP_Label_") {
                        mip_props.push((
                            source.to_string(),
                            cur_tag.clone(),
                            trimmed.to_string(),
                        ));
                    }
                    text_out.push_str(trimmed);
                    text_out.push(' ');
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }
}

/// Group `MSIP_Label_<GUID>_<Field>` properties into structured `MipSensitivityLabel` entries
/// and map each label to a PSPF/TLP classification level.
fn parse_mip_labels(
    props: &[(String, String, String)],
    custom_map: &BTreeMap<String, String>,
    markings: &ClassificationEngine,
) -> Vec<MipSensitivityLabel> {
    let mut by_guid: BTreeMap<String, MipSensitivityLabel> = BTreeMap::new();
    for (source, raw_key, value) in props {
        let Some(pos) = raw_key.find("MSIP_Label_") else {
            continue;
        };
        let rest = &raw_key[pos + "MSIP_Label_".len()..];
        let Some((guid, field)) = rest.split_once('_') else {
            continue;
        };
        let entry = by_guid
            .entry(guid.to_string())
            .or_insert_with(|| MipSensitivityLabel {
                guid: guid.to_string(),
                name: None,
                enabled: false,
                site_id: None,
                method: None,
                mapped_classification: None,
                source: source.clone(),
            });
        match field.to_ascii_lowercase().as_str() {
            "name" => entry.name = Some(value.clone()),
            "enabled" => entry.enabled = value.eq_ignore_ascii_case("true") || value == "1",
            "siteid" => entry.site_id = Some(value.clone()),
            "method" => entry.method = Some(value.clone()),
            _ => {}
        }
    }

    let mut out = Vec::new();
    for (_, mut lbl) in by_guid {
        // Explicit GUID mapping takes precedence, then explicit label-name mapping, then built-in PSPF/TLP name match.
        let mut mapped = custom_map
            .iter()
            .find(|(k, _)| k.trim().eq_ignore_ascii_case(&lbl.guid))
            .map(|(_, v)| v.clone());
        if mapped.is_none() {
            if let Some(ref name) = lbl.name {
                mapped = custom_map
                    .iter()
                    .find(|(k, _)| k.trim().eq_ignore_ascii_case(name.trim()))
                    .map(|(_, v)| v.clone())
                    .or_else(|| infer_classification_from_label_name(name, markings));
            }
        }
        lbl.mapped_classification = mapped;
        out.push(lbl);
    }
    out
}

fn infer_classification_from_label_name(
    label_name: &str,
    markings: &ClassificationEngine,
) -> Option<String> {
    let upper = label_name.trim().to_ascii_uppercase();
    let candidates: &[(&str, &str)] = &[
        ("TOP SECRET", "TOP SECRET"),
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
    // Fallback universal PSPF / TLP ordinal ranking when engine preset differs
    let base = classification
        .split("//")
        .next()
        .unwrap_or(classification)
        .trim()
        .to_ascii_uppercase();
    match base.as_str() {
        "UNOFFICIAL" | "TLP:CLEAR" | "TLP:WHITE" => Some(100),
        "OFFICIAL" | "TLP:GREEN" => Some(200),
        "OFFICIAL: SENSITIVE" | "OFFICIAL:SENSITIVE" | "TLP:AMBER" => Some(300),
        "PROTECTED" | "TLP:AMBER+STRICT" => Some(400),
        "SECRET" | "TLP:RED" => Some(500),
        "TOP SECRET" => Some(600),
        _ => None,
    }
}

fn scan_segment_for_markings(
    source: &str,
    text: &str,
    markings: &ClassificationEngine,
    out: &mut Vec<DetectedMarkingHit>,
) {
    // 1. Official Australian Government email protective marking header syntax: `SEC=PROTECTED`, `SEC=OFFICIAL:Sensitive`
    if let Ok(sec_re) = Regex::new(
        r"(?i)\bSEC\s*=\s*(TOP[\s_]+SECRET|SECRET|PROTECTED|OFFICIAL\s*:\s*SENSITIVE|OFFICIAL|UNOFFICIAL)\b",
    ) {
        for cap in sec_re.captures_iter(text) {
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
    }

    // 2. Explicit protective marking banners, headers, footers, and TLP 2.0 markings
    let patterns: &[(&str, &str)] = &[
        (r"(?i)\bTOP\s+SECRET\b", "TOP SECRET"),
        (r"(?i)\bOFFICIAL\s*:\s*SENSITIVE\b", "OFFICIAL: Sensitive"),
        (r"(?i)\bTLP\s*:\s*AMBER\+STRICT\b", "TLP:AMBER+STRICT"),
        (r"(?i)\bTLP\s*:\s*RED\b", "TLP:RED"),
        (r"(?i)\bTLP\s*:\s*AMBER\b", "TLP:AMBER"),
        (r"(?i)\bTLP\s*:\s*GREEN\b", "TLP:GREEN"),
        (r"(?i)\bTLP\s*:\s*CLEAR\b", "TLP:CLEAR"),
        // Require uppercase banner/header presentation for single common English words
        // ("PROTECTED", "SECRET", "OFFICIAL") to avoid false positives on prose like "secret recipe".
        (r"(?:^|[\s:/\|\[\(\-])SECRET(?:\s*//|\s*[\r\n\]\)\-\|]|$)", "SECRET"),
        (
            r"(?:^|[\s:/\|\[\(\-])PROTECTED(?:\s*//|\s*[\r\n\]\)\-\|]|$)",
            "PROTECTED",
        ),
        (
            r"(?:^|[\s:/\|\[\(\-])OFFICIAL(?:\s*//|\s*[\r\n\]\)\-\|]|$)",
            "OFFICIAL",
        ),
    ];

    for (pat, canonical) in patterns {
        if let Ok(re) = Regex::new(pat) {
            if let Some(m) = re.find(text) {
                let norm = markings
                    .normalize_classification(canonical, true)
                    .unwrap_or_else(|_| (*canonical).to_string());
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

fn contains_word_token(haystack_upper: &str, needle_upper: &str) -> bool {
    if needle_upper.is_empty() {
        return false;
    }
    let bytes = haystack_upper.as_bytes();
    let n_bytes = needle_upper.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = haystack_upper[start..].find(needle_upper) {
        let idx = start + rel;
        let before_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        let after_idx = idx + n_bytes.len();
        let after_ok = after_idx >= bytes.len() || !bytes[after_idx].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use gantry_markings::au_pspf_ism_config;
    use std::io::Write;
    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    fn au_engine() -> ClassificationEngine {
        ClassificationEngine::new(au_pspf_ism_config()).unwrap()
    }

    #[test]
    fn detects_protected_marking_and_mip_label_inside_docx_and_flags_mismatch() {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default();
            zw.start_file("word/header1.xml", opts).unwrap();
            zw.write_all(b"<w:hdr><w:p><w:r><w:t>PROTECTED // AUSTEO</w:t></w:r></w:p></w:hdr>")
                .unwrap();
            zw.start_file("word/document.xml", opts).unwrap();
            zw.write_all(b"<w:document><w:body><w:p><w:r><w:t>Project Falcon briefing</w:t></w:r></w:p></w:body></w:document>")
                .unwrap();
            zw.start_file("docProps/custom.xml", opts).unwrap();
            zw.write_all(
                br#"<?xml version="1.0" encoding="UTF-8"?>
                <Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties"
                            xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">
                  <property fmtid="{D5CDD505-2E9C-101B-9397-08002B2CF9AE}" pid="2" name="MSIP_Label_11111111-2222-3333-4444-555555555555_Enabled"><vt:lpwstr>true</vt:lpwstr></property>
                  <property fmtid="{D5CDD505-2E9C-101B-9397-08002B2CF9AE}" pid="3" name="MSIP_Label_11111111-2222-3333-4444-555555555555_Name"><vt:lpwstr>SECRET</vt:lpwstr></property>
                </Properties>"#,
            )
            .unwrap();
            zw.finish().unwrap();
        }
        let docx_bytes = cursor.into_inner();
        let mut policy = DirectionalPolicy::preset_external_exchange();
        policy.dirty_words = vec!["Project Falcon".to_string()];
        policy.blocked_caveats = vec!["AUSTEO".to_string(), "AGAO".to_string()];

        let report = inspect_file_markings_and_keywords(
            &docx_bytes,
            "briefing.docx",
            "OFFICIAL",
            "OFFICIAL",
            &policy,
            &au_engine(),
        );

        assert_eq!(report.format_inspected, "ooxml");
        assert_eq!(report.mip_labels.len(), 1);
        assert_eq!(report.mip_labels[0].name.as_deref(), Some("SECRET"));
        assert_eq!(
            report.highest_detected_marking.as_deref(),
            Some("SECRET")
        );
        assert!(report.exceeds_declared_classification);
        assert!(report.exceeds_target_classification);
        assert!(report.mip_exceeds_target_classification);
        assert!(report.detected_caveats.contains(&"AUSTEO".to_string()));
        assert_eq!(report.blocked_caveat_hits.len(), 1);
        assert_eq!(report.dirty_word_hits.len(), 1);
        assert_eq!(report.dirty_word_hits[0].term, "Project Falcon");
    }

    #[test]
    fn detects_eml_x_protective_marking_header() {
        let eml = b"From: alice@agency.gov.au\r\nTo: ext@partner.example\r\nSubject: Draft\r\nX-Protective-Marking: VER=2018.4, NS=gov.au, SEC=PROTECTED, CAVEAT=SH:CABINET\r\n\r\nHello world\r\n";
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
        assert_eq!(report.highest_detected_marking.as_deref(), Some("PROTECTED"));
        assert!(report.exceeds_declared_classification);
        assert!(report.exceeds_target_classification);
    }

    #[test]
    fn detects_rms_encrypted_office_container_and_fails_closed() {
        let mut fake_rms = vec![0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
        fake_rms.extend_from_slice(b"....DRMEncryptedTransformInfo....EncryptedPackage....");
        let mut policy = DirectionalPolicy::preset_external_exchange();
        policy.rms_encrypted_policy = "block".to_string();

        let report = inspect_file_markings_and_keywords(
            &fake_rms,
            "protected-budget.docx",
            "OFFICIAL",
            "OFFICIAL",
            &policy,
            &au_engine(),
        );
        assert!(report.rms_protected);
        assert!(report.block_recommended);
        assert!(!report.hold_reasons.is_empty());
    }
}
