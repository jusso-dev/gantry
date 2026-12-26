use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read, Write};
use std::time::Instant;

use gantry_identify::open_zip_validated;
use gantry_models::{CdrAnalysisReport, CdrOutcome, CdrPolicy, PolicyAction, ProcessingResultCode};
use quick_xml::events::{BytesRef, BytesStart, BytesText, Event};
use quick_xml::{Reader, Writer};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::security_labels;

use super::html_svg::{looks_like_html, looks_like_svg, protect_html_svg};
use super::image::{detect_image_format, protect_image};
use super::{
    canonicalize_zip_rel_path, default_mime_for_type, formula_uses_dde, is_timed_out,
    is_vector_drawing, is_zip_slip_path, largest_part, largest_total, looks_like_zip, make_item,
    media, sha256_hex, zip_has_trailing_after_eocd, ReportCollector, DRAWING_REMOVED,
    MIN_EXPANSION_FLOOR_BYTES,
};

const MAX_OOXML_ENTRIES: usize = 10_000;
const MAX_OOXML_EMBED_DEPTH: u32 = 9;
const MAX_OOXML_NESTED_PACKAGES: usize = 32;

/// Exact docProps/core.xml metadata fields scrubbed under `ooxml.metadata = Sanitise`.
const CORE_METADATA_FIELDS: &[&str] = &[
    "title",
    "subject",
    "creator",
    "keywords",
    "description",
    "lastmodifiedby",
    "revision",
    "lastprinted",
    "created",
    "modified",
    "category",
    "contentstatus",
    "language",
    "version",
];

/// Exact docProps/app.xml metadata fields scrubbed under `ooxml.metadata = Sanitise`.
const APP_METADATA_FIELDS: &[&str] = &["manager", "company", "hyperlinkbase"];

/// Decode XML/rels bytes into UTF-8, detecting UTF-16LE/BE BOM (and BOM-less UTF-16 XML)
/// and transcoding to UTF-8. Returns `(text, was_transcoded_utf16)`.
pub(crate) fn decode_xml_bytes(data: &[u8]) -> (String, bool) {
    let (decoded, was_utf16) = if data.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = data[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        (String::from_utf16_lossy(&units), true)
    } else if data.starts_with(&[0xFE, 0xFF]) {
        let units: Vec<u16> = data[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes(*c))
            .collect();
        (String::from_utf16_lossy(&units), true)
    } else if data.len() >= 4 && data[0] == b'<' && data[1] == 0 && data[3] == 0 {
        let units: Vec<u16> = data
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        (String::from_utf16_lossy(&units), true)
    } else if data.len() >= 4 && data[0] == 0 && data[1] == b'<' && data[2] == 0 {
        let units: Vec<u16> = data
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes(*c))
            .collect();
        (String::from_utf16_lossy(&units), true)
    } else if data.starts_with(&[0xEF, 0xBB, 0xBF]) {
        (String::from_utf8_lossy(&data[3..]).into_owned(), false)
    } else {
        (String::from_utf8_lossy(data).into_owned(), false)
    };

    if was_utf16 {
        let fixed = normalize_utf16_xml_decl(&decoded);
        (fixed, true)
    } else {
        (decoded, false)
    }
}

fn normalize_utf16_xml_decl(xml: &str) -> String {
    if let Some(decl_end) = xml.find("?>") {
        let decl = &xml[..decl_end];
        let lower = decl.to_ascii_lowercase();
        if lower.starts_with("<?xml") {
            for pat in ["utf-16le", "utf-16be", "utf-16"] {
                if let Some(pos) = lower.find(pat) {
                    let mut out = String::with_capacity(xml.len());
                    out.push_str(&xml[..pos]);
                    out.push_str("UTF-8");
                    out.push_str(&xml[pos + pat.len()..]);
                    return out;
                }
            }
        }
    }
    xml.to_string()
}

fn record_malformed_xml(
    path: &str,
    detail: impl std::fmt::Display,
    collector: &mut ReportCollector,
) {
    collector.record_issue(
        2015,
        "OOXML-MALFORMED-XML",
        "ooxml.structure",
        path,
        format!("Malformed XML in OOXML part '{path}': {detail}"),
        "high",
        ProcessingResultCode::Rejected,
    );
}

fn handle_xml_doctype(path: &str, policy: &CdrPolicy, collector: &mut ReportCollector) -> bool {
    if policy.html_svg.xml_entities == PolicyAction::Disallow {
        collector.record_issue(
            2015,
            "OOXML-XXE",
            "ooxml.structure",
            path,
            format!("Disallowed XML DOCTYPE / XXE declaration in OOXML part '{path}'"),
            "high",
            ProcessingResultCode::BlockedByCdr,
        );
        false
    } else {
        collector.record_remedy(
            2015,
            "OOXML-XXE",
            "ooxml.structure",
            path,
            format!("Stripped XML DOCTYPE / XXE declaration from OOXML part '{path}'"),
            "high",
        );
        true
    }
}

fn extract_unescaped_attrs(e: &BytesStart<'_>) -> Result<Vec<(String, String, String)>, String> {
    let mut out = Vec::new();
    for attr_res in e.attributes() {
        let attr = attr_res.map_err(|err| format!("invalid XML attribute: {err}"))?;
        let raw_key = attr.key.as_ref().to_string();
        let local_key = local_name_lower(attr.key.as_ref());
        let val = attr
            .normalized_value(quick_xml::XmlVersion::default())
            .map_err(|err| format!("invalid XML attribute entity: {err}"))?
            .into_owned();
        out.push((raw_key, local_key, val));
    }
    Ok(out)
}

fn resolve_xml_general_ref(r: &BytesRef<'_>) -> Result<String, String> {
    match r.resolve_char_ref() {
        Ok(Some(ch)) => return Ok(ch.to_string()),
        Err(err) => return Err(format!("invalid XML character reference: {err}")),
        Ok(None) => {}
    }
    let name = r.xml_content(quick_xml::XmlVersion::default());
    match name.as_ref() {
        "amp" => Ok("&".to_string()),
        "lt" => Ok("<".to_string()),
        "gt" => Ok(">".to_string()),
        "quot" => Ok("\"".to_string()),
        "apos" => Ok("'".to_string()),
        other => Err(format!("unresolved XML entity reference '&{other};'")),
    }
}

fn check_xml_budget(
    path: &str,
    elem_count: usize,
    policy: &CdrPolicy,
    started: Instant,
    collector: &mut ReportCollector,
) -> bool {
    if is_timed_out(started, policy) {
        collector.record_issue(
            9005,
            "SYS-TIMEOUT",
            "sys.limits",
            path,
            format!("OOXML CDR exceeded {}s timeout", policy.sys.timeout_secs),
            "high",
            ProcessingResultCode::TimeoutExceeded,
        );
        return false;
    }
    if collector.object_count.saturating_add(elem_count) > policy.sys.max_element_count() {
        collector.record_issue(
            9004,
            "SYS-OBJLIMIT",
            "ooxml.structure",
            path,
            format!(
                "The document has more XML elements than the limit of {}",
                policy.sys.max_element_count()
            ),
            "high",
            ProcessingResultCode::StructuralLimitExceeded,
        );
        return false;
    }
    true
}

pub(crate) fn zip_contains_content_types(bytes: &[u8]) -> bool {
    let Ok(mut archive) = open_zip_validated(bytes) else {
        return false;
    };
    for i in 0..archive.len() {
        if let Ok(entry) = archive.by_index_raw(i) {
            if let Ok(raw_name) = entry.name() {
                if canonicalize_zip_rel_path(&raw_name) == "[content_types].xml" {
                    return true;
                }
            }
        }
    }
    false
}

/// Check if an OOXML package part path belongs to an ECMA-376 allow-listed directory/root.
fn is_ecma376_allowlisted_part(path_lower: &str) -> bool {
    path_lower == "[content_types].xml"
        || path_lower == "_rels/.rels"
        || path_lower.starts_with("_rels/")
        || path_lower.starts_with("word/")
        || path_lower.starts_with("xl/")
        || path_lower.starts_with("ppt/")
        || path_lower.starts_with("visio/")
        || path_lower.starts_with("docprops/")
        || path_lower.starts_with("customxml/")
        || path_lower.starts_with("_xmlsignatures/")
        || path_lower.starts_with("theme/")
        || path_lower.starts_with("media/")
        || path_lower.starts_with("embeddings/")
        || path_lower.starts_with("activex/")
        || path_lower.starts_with("charts/")
        || path_lower.starts_with("diagrams/")
}

#[derive(Debug, Clone, Copy)]
enum OoxmlRuleKind {
    Macros,
    ActiveX,
    EmbeddedFiles,
    ExternalLinks,
    InternalHyperlinks,
    DdeConnections,
    Metadata,
    ReviewComments,
    TrackedChanges,
    HiddenData,
    DigitalSignatures,
    FieldCodes,
    EmbeddedFonts,
    EmbeddedImages,
}

impl OoxmlRuleKind {
    fn action(self, policy: &CdrPolicy) -> PolicyAction {
        match self {
            Self::Macros => policy.ooxml.macros,
            Self::ActiveX => policy.ooxml.activex,
            Self::EmbeddedFiles => policy.ooxml.embedded_files,
            Self::ExternalLinks => policy.ooxml.external_links,
            Self::InternalHyperlinks => policy.ooxml.internal_hyperlinks,
            Self::DdeConnections => policy.ooxml.dde_connections,
            Self::Metadata => policy.ooxml.metadata,
            Self::ReviewComments => policy.ooxml.review_comments,
            Self::TrackedChanges => policy.ooxml.tracked_changes,
            Self::HiddenData => policy.ooxml.hidden_data,
            Self::DigitalSignatures => policy.ooxml.digital_signatures,
            Self::FieldCodes => policy.ooxml.field_codes,
            Self::EmbeddedFonts => policy.ooxml.embedded_fonts,
            Self::EmbeddedImages => policy.ooxml.embedded_images,
        }
    }

    const fn item_id(self) -> u32 {
        match self {
            Self::Macros => 2001,
            Self::ActiveX => 2002,
            Self::EmbeddedFiles => 2003,
            Self::ExternalLinks => 2004,
            Self::InternalHyperlinks => 2005,
            Self::DdeConnections => 2006,
            Self::Metadata => 2007,
            Self::ReviewComments => 2008,
            Self::TrackedChanges => 2009,
            Self::HiddenData => 2010,
            Self::DigitalSignatures => 2011,
            Self::FieldCodes => 2012,
            Self::EmbeddedFonts => 2013,
            Self::EmbeddedImages => 2014,
        }
    }

    const fn category(self) -> &'static str {
        match self {
            Self::Macros => "ooxml.macros",
            Self::ActiveX => "ooxml.activex",
            Self::EmbeddedFiles => "ooxml.embedded_files",
            Self::ExternalLinks => "ooxml.external_links",
            Self::InternalHyperlinks => "ooxml.internal_hyperlinks",
            Self::DdeConnections => "ooxml.dde_connections",
            Self::Metadata => "ooxml.metadata",
            Self::ReviewComments => "ooxml.review_comments",
            Self::TrackedChanges => "ooxml.tracked_changes",
            Self::HiddenData => "ooxml.hidden_data",
            Self::DigitalSignatures => "ooxml.digital_signatures",
            Self::FieldCodes => "ooxml.field_codes",
            Self::EmbeddedFonts => "ooxml.embedded_fonts",
            Self::EmbeddedImages => "ooxml.embedded_images",
        }
    }
}

fn local_name_lower(qname: &str) -> String {
    let local = match qname.rfind(':') {
        Some(idx) => &qname[idx + 1..],
        None => qname,
    };
    local.to_ascii_lowercase()
}

/// Whether an element of Word holds what a tracked change removed: text, or how something looked
/// before. The names of the latter are `rPrChange` for letters, `tblPrChange` for tables, and so on.
fn is_tracked_removal(local: &str) -> bool {
    matches!(
        local,
        "del" | "movefrom" | "tblgridchange" | "tblprexchange" | "numberingchange"
    ) || local.ends_with("prchange")
}

/// Whether an element of a workbook holds a formula: in a cell, in a rule for formatting or for what
/// may be entered, in a table, or in a chart.
fn is_formula_element(local: &str, is_worksheet: bool, path_lower: &str) -> bool {
    match local {
        "f" => is_worksheet || path_lower.starts_with("xl/charts/"),
        "formula" | "formula1" | "formula2" => is_worksheet,
        "calculatedcolumnformula" | "totalsrowformula" => path_lower.starts_with("xl/tables/"),
        _ => false,
    }
}

/// The number of a formula that several cells share. Only the first of them has the formula itself.
fn shared_formula(e: &BytesStart<'_>) -> Option<String> {
    let value = |name: &str| {
        let attr = e
            .attributes()
            .flatten()
            .find(|attr| attr.key.as_ref() == name)?;
        let value = attr.normalized_value(quick_xml::XmlVersion::default());
        Some(value.ok()?.into_owned())
    };
    (value("t")? == "shared").then(|| value("si")).flatten()
}

/// Whether an element of Word marks where text that was moved starts or ends.
fn is_move_marker(local: &str) -> bool {
    local.starts_with("movefromrange") || local.starts_with("movetorange")
}

fn classify_ooxml_part(
    path_lower: &str,
    data: &[u8],
) -> Option<(OoxmlRuleKind, &'static str, &'static str, &'static str)> {
    let fname = path_lower.rsplit('/').next().unwrap_or(path_lower);

    if fname == "vbaproject.bin"
        || fname == "vbadata.xml"
        || fname == "vbaprojectsignature.bin"
        || path_lower.contains("/vbaproject")
    {
        return Some((
            OoxmlRuleKind::Macros,
            "OOXML-VBA",
            "high",
            "Embedded VBA macro project part",
        ));
    }

    if path_lower.contains("/activex/") || path_lower.starts_with("activex/") {
        return Some((
            OoxmlRuleKind::ActiveX,
            "OOXML-ACTIVEX",
            "high",
            "ActiveX control part",
        ));
    }

    if path_lower.starts_with("xl/macrosheets/")
        || path_lower.contains("/macrosheets/")
        || path_lower.starts_with("xl/dialogsheets/")
        || path_lower.contains("/dialogsheets/")
    {
        return Some((
            OoxmlRuleKind::Macros,
            "OOXML-XLM",
            "high",
            "Excel 4.0 XLM macro or dialog sheet",
        ));
    }

    if path_lower == "xl/connections.xml" {
        return Some((
            OoxmlRuleKind::DdeConnections,
            "OOXML-DDE",
            "high",
            "External workbook data connections part",
        ));
    }

    if path_lower.starts_with("xl/externallinks/") || path_lower.starts_with("xl/querytables/") {
        return Some((
            OoxmlRuleKind::ExternalLinks,
            "OOXML-EXTLINK",
            "medium",
            "External data link or query table part",
        ));
    }

    if path_lower == "docprops/custom.xml" || path_lower.starts_with("docprops/thumbnail.") {
        return Some((
            OoxmlRuleKind::Metadata,
            "OOXML-META",
            "medium",
            "Custom document properties or thumbnail metadata part",
        ));
    }

    if path_lower.starts_with("word/comments")
        || path_lower.starts_with("xl/comments")
        || path_lower.starts_with("xl/threadedcomments/")
        || path_lower.starts_with("ppt/comments/")
        || path_lower.contains("/comments/")
    {
        return Some((
            OoxmlRuleKind::ReviewComments,
            "OOXML-COMMENTS",
            "medium",
            "Document review comments part",
        ));
    }

    if path_lower.starts_with("_xmlsignatures/") {
        return Some((
            OoxmlRuleKind::DigitalSignatures,
            "OOXML-SIG",
            "low",
            "OOXML XML digital signature part",
        ));
    }

    if path_lower.contains("/fonts/") || path_lower.starts_with("fonts/") {
        return Some((
            OoxmlRuleKind::EmbeddedFonts,
            "OOXML-FONT",
            "low",
            "Embedded OOXML font part",
        ));
    }

    if path_lower.starts_with("customxml/") || path_lower.contains("/customxml/") {
        let (decoded, _) = decode_xml_bytes(data);
        let lower_content = decoded.to_ascii_lowercase();
        let has_external_payload = lower_content.contains("datamashup")
            || lower_content.contains("http://")
            || lower_content.contains("https://")
            || lower_content.contains("ms-msdt:")
            || lower_content.contains("mhtml:")
            || lower_content.contains("file://")
            || lower_content.contains("\\\\")
            || lower_content.contains("targetmode=\"external\"")
            || lower_content.contains("targetmode='external'");
        if has_external_payload {
            return Some((
                OoxmlRuleKind::ExternalLinks,
                "OOXML-CUSTOMXML",
                "medium",
                "customXml part containing external payload or DataMashup",
            ));
        }
    }

    None
}

/// Streaming `quick-xml` scrubber for `docProps/core.xml` and `docProps/app.xml`.
/// Removes sensitive metadata elements when `policy.ooxml.metadata == Sanitise`, logs
/// `AllowedItem` (`2007`) on `Allow`, or rejects (`IssueItem` `2007`) on `Disallow`.
/// Strictly idempotent: once scrubbed, Pass 2 sees zero matching metadata elements.
fn scrub_ooxml_metadata_xml(
    path: &str,
    xml: &str,
    target_fields: &[&str],
    policy: &CdrPolicy,
    started: Instant,
    collector: &mut ReportCollector,
) -> (Vec<u8>, bool) {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);
    let mut writer = Writer::new(Cursor::new(Vec::new()));
    let mut skip_depth: usize = 0;
    let mut matched_fields: Vec<String> = Vec::new();
    let mut changed = false;
    let mut elem_count: usize = 0;

    loop {
        if elem_count.is_multiple_of(1024)
            && !check_xml_budget(path, elem_count, policy, started, collector)
        {
            return (Vec::new(), false);
        }
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                elem_count += 1;
                if skip_depth > 0 {
                    skip_depth += 1;
                    continue;
                }
                let local = local_name_lower(e.name().as_ref());
                if target_fields.contains(&local.as_str()) {
                    matched_fields.push(local);
                    if policy.ooxml.metadata == PolicyAction::Sanitise {
                        skip_depth = 1;
                        changed = true;
                        continue;
                    }
                }
                if writer.write_event(Event::Start(e.into_owned())).is_err() {
                    record_malformed_xml(path, "XML writer failure", collector);
                    return (Vec::new(), false);
                }
            }
            Ok(Event::Empty(e)) => {
                elem_count += 1;
                if skip_depth > 0 {
                    continue;
                }
                let local = local_name_lower(e.name().as_ref());
                if target_fields.contains(&local.as_str()) {
                    matched_fields.push(local);
                    if policy.ooxml.metadata == PolicyAction::Sanitise {
                        changed = true;
                        continue;
                    }
                }
                if writer.write_event(Event::Empty(e.into_owned())).is_err() {
                    record_malformed_xml(path, "XML writer failure", collector);
                    return (Vec::new(), false);
                }
            }
            Ok(Event::End(e)) => {
                if skip_depth > 0 {
                    skip_depth -= 1;
                    continue;
                }
                if writer.write_event(Event::End(e.into_owned())).is_err() {
                    record_malformed_xml(path, "XML writer failure", collector);
                    return (Vec::new(), false);
                }
            }
            Ok(Event::GeneralRef(r)) => {
                if let Err(err) = resolve_xml_general_ref(&r) {
                    record_malformed_xml(path, err, collector);
                    return (Vec::new(), false);
                }
                if skip_depth == 0
                    && writer
                        .write_event(Event::GeneralRef(r.into_owned()))
                        .is_err()
                {
                    record_malformed_xml(path, "XML writer failure", collector);
                    return (Vec::new(), false);
                }
            }
            Ok(Event::DocType(_)) => {
                if handle_xml_doctype(path, policy, collector) {
                    changed = true;
                }
            }
            Ok(Event::Eof) => break,
            Ok(ev) => {
                if skip_depth == 0 && writer.write_event(ev.into_owned()).is_err() {
                    record_malformed_xml(path, "XML writer failure", collector);
                    return (Vec::new(), false);
                }
            }
            Err(err) => {
                record_malformed_xml(path, err, collector);
                return (Vec::new(), false);
            }
        }
    }

    collector.object_count = collector.object_count.saturating_add(elem_count);

    if !matched_fields.is_empty() {
        let count = matched_fields.len() as u32;
        let fields_summary = matched_fields.join(", ");
        let _ = collector.apply_count(
            policy.ooxml.metadata,
            2007,
            "OOXML-META",
            OoxmlRuleKind::Metadata.category(),
            path,
            format!("OOXML document metadata fields in {path}: {fields_summary}"),
            "medium",
            count,
        );
    }

    if changed {
        (writer.into_inner().into_inner(), true)
    } else {
        (xml.as_bytes().to_vec(), false)
    }
}

type WordFieldClassification = (OoxmlRuleKind, &'static str, &'static str);
type WordFieldSpanMap = BTreeMap<usize, Option<WordFieldClassification>>;

/// Pre-scan `<w:fldChar begin..end>` spans in a Word XML part so split `<w:instrText>`
/// fragments (e.g. `<w:instrText>DD</w:instrText><w:instrText>EAUTO ...</w:instrText>`,
/// including CDATA sections and character/entity references) are accumulated across the
/// full field span and classified as a whole.
fn prescan_word_field_spans(
    xml: &str,
    policy: &CdrPolicy,
    started: Instant,
) -> Result<WordFieldSpanMap, String> {
    let mut results = BTreeMap::new();
    let lower_hint = xml.to_ascii_lowercase();
    if !lower_hint.contains("instrtext") && !lower_hint.contains("fldchar") {
        return Ok(results);
    }

    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);
    let mut next_span_id: usize = 0;
    let mut span_stack: Vec<(usize, String)> = Vec::new();
    let mut in_instr = false;
    let mut events: usize = 0;

    loop {
        events += 1;
        if events.is_multiple_of(1024) {
            if is_timed_out(started, policy) {
                return Err(format!(
                    "OOXML field prescan exceeded {}s timeout",
                    policy.sys.timeout_secs
                ));
            }
            if events > policy.sys.max_object_count.saturating_mul(8).max(65_536) {
                return Err("OOXML field prescan event limit exceeded".to_string());
            }
        }
        match reader.read_event() {
            Ok(Event::Start(ref e)) => {
                let local = local_name_lower(e.name().as_ref());
                if local == "fldchar" {
                    let attrs = extract_unescaped_attrs(e)?;
                    let ftype = attrs
                        .iter()
                        .find(|(_, lk, _)| lk == "fldchartype")
                        .map(|(_, _, v)| v.to_ascii_lowercase())
                        .unwrap_or_default();
                    if ftype == "begin" {
                        let sid = next_span_id;
                        next_span_id += 1;
                        span_stack.push((sid, String::new()));
                    } else if ftype == "end" {
                        if let Some((sid, accum)) = span_stack.pop() {
                            let cls = classify_word_field_instr(&accum.to_ascii_uppercase());
                            results.insert(sid, cls);
                        }
                    }
                } else if local == "instrtext" {
                    in_instr = true;
                }
            }
            Ok(Event::Empty(ref e)) => {
                let local = local_name_lower(e.name().as_ref());
                if local == "fldchar" {
                    let attrs = extract_unescaped_attrs(e)?;
                    let ftype = attrs
                        .iter()
                        .find(|(_, lk, _)| lk == "fldchartype")
                        .map(|(_, _, v)| v.to_ascii_lowercase())
                        .unwrap_or_default();
                    if ftype == "begin" {
                        let sid = next_span_id;
                        next_span_id += 1;
                        span_stack.push((sid, String::new()));
                    } else if ftype == "end" {
                        if let Some((sid, accum)) = span_stack.pop() {
                            let cls = classify_word_field_instr(&accum.to_ascii_uppercase());
                            results.insert(sid, cls);
                        }
                    }
                }
            }
            Ok(Event::End(ref e)) => {
                if local_name_lower(e.name().as_ref()) == "instrtext" {
                    in_instr = false;
                }
            }
            Ok(Event::Text(ref e)) => {
                if in_instr {
                    let raw_text = e.xml_content(quick_xml::XmlVersion::default());
                    let t = quick_xml::escape::unescape(&raw_text)
                        .map_err(|err| format!("XML text entity error: {err}"))?;
                    if let Some((_, accum)) = span_stack.last_mut() {
                        accum.push_str(&t);
                    }
                }
            }
            Ok(Event::CData(ref c)) => {
                if in_instr {
                    let text = c.xml_content(quick_xml::XmlVersion::default());
                    if let Some((_, accum)) = span_stack.last_mut() {
                        accum.push_str(&text);
                    }
                }
            }
            Ok(Event::GeneralRef(ref r)) => {
                let resolved = resolve_xml_general_ref(r)?;
                if in_instr {
                    if let Some((_, accum)) = span_stack.last_mut() {
                        accum.push_str(&resolved);
                    }
                }
            }
            Ok(Event::Eof) => {
                while let Some((sid, accum)) = span_stack.pop() {
                    let cls = classify_word_field_instr(&accum.to_ascii_uppercase());
                    results.insert(sid, cls);
                }
                break;
            }
            Ok(_) => {}
            Err(err) => return Err(err.to_string()),
        }
    }
    Ok(results)
}

/// Streaming `quick-xml` rewriter for Word, Excel, PowerPoint, and VML XML parts.
/// Handles tracked changes (`2009`), hidden data (`2010`), review comment markers (`2008`),
/// internal hyperlinks (`2005`), field codes (`2012`), DDE (`2006`), external links (`2004`),
/// ActiveX controls (`2002`), and OLE references (`2003`) while preserving legitimate text.
fn rewrite_ooxml_xml_part(
    path: &str,
    xml: &str,
    content_type: Option<&str>,
    removed_rel_ids: Option<&BTreeSet<String>>,
    policy: &CdrPolicy,
    started: Instant,
    collector: &mut ReportCollector,
) -> (Vec<u8>, bool) {
    let path_lower = path.to_ascii_lowercase();
    let ct_lower = content_type.unwrap_or("").to_ascii_lowercase();
    let mut is_worksheet = path_lower.contains("xl/worksheets/")
        || ct_lower.contains("worksheet+xml")
        || ct_lower.contains("macrosheet+xml")
        || ct_lower.contains("dialogsheet+xml");
    let mut is_workbook = path_lower == "xl/workbook.xml"
        || ct_lower.contains("spreadsheetml.sheet.main+xml")
        || ct_lower.contains("spreadsheetml.template.main+xml")
        || ct_lower.contains("excel.sheet.macroenabled")
        || ct_lower.contains("excel.template.macroenabled");
    let mut is_slide = (path_lower.starts_with("ppt/slides/slide") && path_lower.ends_with(".xml"))
        || ct_lower.contains("presentationml.slide+xml");
    let mut is_word_settings =
        path_lower == "word/settings.xml" || ct_lower.contains("wordprocessingml.settings+xml");

    let fld_span_classes = match prescan_word_field_spans(xml, policy, started) {
        Ok(m) => m,
        Err(err) => {
            if is_timed_out(started, policy) {
                collector.record_issue(
                    9005,
                    "SYS-TIMEOUT",
                    "sys.limits",
                    path,
                    err,
                    "high",
                    ProcessingResultCode::TimeoutExceeded,
                );
            } else {
                record_malformed_xml(path, err, collector);
            }
            return (Vec::new(), false);
        }
    };

    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);
    let mut writer = Writer::new(Cursor::new(Vec::new()));

    let mut skip_depth: usize = 0;
    let mut unwrap_stack: Vec<String> = Vec::new();
    // How many outlines of a shape are open. `<a:moveTo>` in there is where a line starts.
    let mut open_outlines = 0usize;
    let mut next_fld_span_id: usize = 0;
    let mut fld_span_stack: Vec<usize> = Vec::new();
    let mut fld_span_reported: BTreeSet<usize> = BTreeSet::new();
    let mut fld_span_strip_action: BTreeMap<usize, bool> = BTreeMap::new();
    let mut in_instr_text = false;
    let mut instr_open_tag: Option<BytesStart<'static>> = None;
    let mut instr_buf = String::new();
    let mut in_excel_formula = false;
    let mut formula_open_tag: Option<BytesStart<'static>> = None;
    let mut formula_buf = String::new();
    // Numbers of shared formulas that were removed.
    let mut gone: BTreeSet<String> = BTreeSet::new();
    let mut in_defined_name = false;
    let mut defined_name_open_tag: Option<BytesStart<'static>> = None;
    let mut defined_name_buf = String::new();
    let mut changed = false;
    let mut elem_count = 0usize;
    let mut saw_root = false;

    loop {
        if elem_count.is_multiple_of(1024)
            && !check_xml_budget(path, elem_count, policy, started, collector)
        {
            return (Vec::new(), false);
        }
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                elem_count += 1;
                if skip_depth > 0 {
                    skip_depth += 1;
                    continue;
                }
                let qname_str = e.name().as_ref().to_string();
                let local = local_name_lower(&qname_str);

                if !saw_root {
                    saw_root = true;
                    match local.as_str() {
                        "worksheet" | "macrosheet" | "dialogsheet" => is_worksheet = true,
                        "workbook" => is_workbook = true,
                        "sld" => is_slide = true,
                        "settings" => is_word_settings = true,
                        _ => {}
                    }
                }
                open_outlines += usize::from(local == "path");

                // 1. DDE / ExternalLink / AttachedTemplate / OLE / ActiveX elements
                if local == "ddelink" {
                    if collector.apply(
                        policy.ooxml.dde_connections,
                        2006,
                        "OOXML-DDE",
                        OoxmlRuleKind::DdeConnections.category(),
                        path,
                        "<ddeLink> DDE element",
                        "high",
                    ) {
                        skip_depth = 1;
                        changed = true;
                        continue;
                    }
                } else if local == "externallink" || local == "externalreferences" {
                    if collector.apply(
                        policy.ooxml.external_links,
                        2004,
                        "OOXML-EXTLINK",
                        OoxmlRuleKind::ExternalLinks.category(),
                        path,
                        "<externalLink> / <externalReferences> element",
                        "high",
                    ) {
                        skip_depth = 1;
                        changed = true;
                        continue;
                    }
                } else if local == "attachedtemplate" {
                    if collector.apply(
                        policy.ooxml.external_links,
                        2004,
                        "OOXML-EXTREL",
                        OoxmlRuleKind::ExternalLinks.category(),
                        path,
                        "<attachedTemplate> remote template reference",
                        "high",
                    ) {
                        skip_depth = 1;
                        changed = true;
                        continue;
                    }
                } else if local == "oleobject" || local == "oleobj" {
                    if collector.apply(
                        policy.ooxml.embedded_files,
                        2003,
                        "OOXML-OLE",
                        OoxmlRuleKind::EmbeddedFiles.category(),
                        path,
                        "Embedded <OLEObject> XML reference",
                        "high",
                    ) {
                        skip_depth = 1;
                        changed = true;
                        continue;
                    }
                } else if local == "control" {
                    if collector.apply(
                        policy.ooxml.activex,
                        2002,
                        "OOXML-ACTIVEX",
                        OoxmlRuleKind::ActiveX.category(),
                        path,
                        "Embedded ActiveX <control> XML reference",
                        "high",
                    ) {
                        skip_depth = 1;
                        changed = true;
                        continue;
                    }
                }
                // 2. Tracked changes (`2009`): accept <w:ins>/<w:moveTo>, drop <w:del>/<w:moveFrom>
                else if local == "ins" || (local == "moveto" && open_outlines == 0) {
                    if collector.apply(
                        policy.ooxml.tracked_changes,
                        2009,
                        "OOXML-TRACKED",
                        OoxmlRuleKind::TrackedChanges.category(),
                        path,
                        format!("Tracked insertion <{local}> accepted into final text"),
                        "medium",
                    ) {
                        unwrap_stack.push(local);
                        changed = true;
                        continue;
                    }
                } else if is_tracked_removal(&local) {
                    if collector.apply(
                        policy.ooxml.tracked_changes,
                        2009,
                        "OOXML-TRACKED",
                        OoxmlRuleKind::TrackedChanges.category(),
                        path,
                        format!("Tracked deletion/revision <{local}> accepted and stripped"),
                        "medium",
                    ) {
                        skip_depth = 1;
                        changed = true;
                        continue;
                    }
                } else if local == "databinding" && policy.ooxml.metadata == PolicyAction::Sanitise
                {
                    // Word fills the title on a cover page in from the properties of the file, which
                    // are gone. Without the link it keeps the text that is there.
                    collector.record_remedy(
                        2007,
                        "OOXML-META",
                        OoxmlRuleKind::Metadata.category(),
                        path,
                        "Unlinked a text box from the properties of the document",
                        "low",
                    );
                    skip_depth = 1;
                    changed = true;
                    continue;
                } else if is_word_settings && local == "trackrevisions" {
                    if collector.apply(
                        policy.ooxml.tracked_changes,
                        2009,
                        "OOXML-TRACKED",
                        OoxmlRuleKind::TrackedChanges.category(),
                        path,
                        "Disabled Word <w:trackRevisions> tracking setting",
                        "low",
                    ) {
                        skip_depth = 1;
                        changed = true;
                        continue;
                    }
                }
                // 3. Review comment anchors (`2008`)
                else if local == "commentrangestart"
                    || local == "commentrangeend"
                    || local == "commentreference"
                {
                    if collector.apply(
                        policy.ooxml.review_comments,
                        2008,
                        "OOXML-COMMENTS",
                        OoxmlRuleKind::ReviewComments.category(),
                        path,
                        format!("Review comment marker <{local}>"),
                        "medium",
                    ) {
                        skip_depth = 1;
                        changed = true;
                        continue;
                    }
                }
                // 4. Hidden text (`2010`)
                else if local == "vanish" {
                    let attrs = match extract_unescaped_attrs(&e) {
                        Ok(a) => a,
                        Err(err) => {
                            record_malformed_xml(path, err, collector);
                            return (Vec::new(), false);
                        }
                    };
                    let is_hidden = !attrs.iter().any(|(_, k, v)| {
                        let vl = v.to_ascii_lowercase();
                        k == "val" && (vl == "0" || vl == "false")
                    });
                    if is_hidden
                        && collector.apply(
                            policy.ooxml.hidden_data,
                            2010,
                            "OOXML-HIDDEN",
                            OoxmlRuleKind::HiddenData.category(),
                            path,
                            "Hidden text property <w:vanish> unhidden",
                            "medium",
                        )
                    {
                        skip_depth = 1;
                        changed = true;
                        continue;
                    }
                }
                // 5. Hyperlinks (`2005` / dangling stripped rels): <w:hyperlink w:anchor="..."> or <w:hyperlink r:id="...">
                else if local == "hyperlink" {
                    let attrs = match extract_unescaped_attrs(&e) {
                        Ok(a) => a,
                        Err(err) => {
                            record_malformed_xml(path, err, collector);
                            return (Vec::new(), false);
                        }
                    };
                    let has_anchor = attrs
                        .iter()
                        .any(|(_, k, _)| k == "anchor" || (is_worksheet && k == "location"));
                    let dangling_rel_id =
                        attrs
                            .iter()
                            .find(|(_, k, _)| k == "id")
                            .and_then(|(_, _, v)| {
                                let rid = v.trim();
                                removed_rel_ids
                                    .filter(|set| set.contains(rid))
                                    .map(|_| rid.to_string())
                            });
                    if let Some(rid) = dangling_rel_id {
                        collector.record_remedy(
                            2015,
                            "OOXML-REL-STRIP",
                            "ooxml.structure",
                            path,
                            format!(
                                "Unwrapped dangling <hyperlink> element referencing stripped relationship '{rid}'"
                            ),
                            "low",
                        );
                        if is_worksheet {
                            skip_depth = 1;
                        } else {
                            unwrap_stack.push(local);
                        }
                        changed = true;
                        continue;
                    }
                    if has_anchor
                        && collector.apply(
                            policy.ooxml.internal_hyperlinks,
                            2005,
                            "OOXML-INTLINK",
                            OoxmlRuleKind::InternalHyperlinks.category(),
                            path,
                            "Internal document hyperlink",
                            "medium",
                        )
                    {
                        if is_worksheet {
                            skip_depth = 1;
                        } else {
                            unwrap_stack.push(local);
                        }
                        changed = true;
                        continue;
                    }
                }
                // 6. Simple field codes (`fldSimple`)
                else if local == "fldsimple" {
                    let attrs = match extract_unescaped_attrs(&e) {
                        Ok(a) => a,
                        Err(err) => {
                            record_malformed_xml(path, err, collector);
                            return (Vec::new(), false);
                        }
                    };
                    let instr = attrs
                        .iter()
                        .find(|(_, k, _)| k == "instr")
                        .map(|(_, _, v)| v.to_ascii_uppercase())
                        .unwrap_or_default();
                    if let Some((rule, code, desc)) = classify_word_field_instr(&instr) {
                        if collector.apply(
                            rule.action(policy),
                            rule.item_id(),
                            code,
                            rule.category(),
                            path,
                            desc,
                            "high",
                        ) {
                            skip_depth = 1;
                            changed = true;
                            continue;
                        }
                    } else if collector.apply(
                        policy.ooxml.field_codes,
                        2012,
                        "OOXML-FIELD",
                        OoxmlRuleKind::FieldCodes.category(),
                        path,
                        "Flattened Word <w:fldSimple> field keeping cached display value",
                        "medium",
                    ) {
                        unwrap_stack.push(local);
                        changed = true;
                        continue;
                    }
                }
                // 7. Complex field instruction (<w:instrText>) -> buffer text until </w:instrText>
                else if local == "instrtext" {
                    in_instr_text = true;
                    instr_open_tag = Some(e.into_owned());
                    instr_buf.clear();
                    continue;
                }
                // 8. Complex field boundary (<w:fldChar>)
                else if local == "fldchar" {
                    let attrs = match extract_unescaped_attrs(&e) {
                        Ok(a) => a,
                        Err(err) => {
                            record_malformed_xml(path, err, collector);
                            return (Vec::new(), false);
                        }
                    };
                    let ftype = attrs
                        .iter()
                        .find(|(_, k, _)| k == "fldchartype")
                        .map(|(_, _, v)| v.to_ascii_lowercase())
                        .unwrap_or_default();
                    if ftype == "begin" {
                        let sid = next_fld_span_id;
                        next_fld_span_id += 1;
                        fld_span_stack.push(sid);
                    } else if ftype == "end" {
                        fld_span_stack.pop();
                    }
                    if policy.ooxml.field_codes == PolicyAction::Sanitise {
                        skip_depth = 1;
                        changed = true;
                        continue;
                    }
                }
                // 9. Excel worksheet formula (<f>)
                else if is_formula_element(&local, is_worksheet, &path_lower) {
                    in_excel_formula = true;
                    formula_open_tag = Some(e.into_owned());
                    formula_buf.clear();
                    continue;
                }
                // 9b. Excel workbook <definedName> formulas (xl/workbook.xml)
                else if is_workbook && local == "definedname" {
                    in_defined_name = true;
                    defined_name_open_tag = Some(e.into_owned());
                    defined_name_buf.clear();
                    continue;
                }
                // 10. Hidden Excel sheet / PowerPoint slide attributes (`2010`)
                else if (is_workbook && local == "sheet") || (is_slide && local == "sld") {
                    match strip_hidden_attr_if_present(&e, is_workbook, path, policy, collector) {
                        Ok(Some(updated_tag)) => {
                            changed = true;
                            if writer.write_event(Event::Start(updated_tag)).is_err() {
                                record_malformed_xml(path, "XML writer failure", collector);
                                return (Vec::new(), false);
                            }
                            continue;
                        }
                        Ok(None) => {}
                        Err(err) => {
                            record_malformed_xml(path, err, collector);
                            return (Vec::new(), false);
                        }
                    }
                }

                if writer.write_event(Event::Start(e.into_owned())).is_err() {
                    record_malformed_xml(path, "XML writer failure", collector);
                    return (Vec::new(), false);
                }
            }
            Ok(Event::Empty(e)) => {
                elem_count += 1;
                if skip_depth > 0 {
                    continue;
                }
                let qname_str = e.name().as_ref().to_string();
                let local = local_name_lower(&qname_str);

                if is_worksheet
                    && local == "f"
                    && shared_formula(&e).is_some_and(|id| gone.contains(&id))
                {
                    changed = true;
                    continue;
                }

                if local == "ddelink" {
                    if collector.apply(
                        policy.ooxml.dde_connections,
                        2006,
                        "OOXML-DDE",
                        OoxmlRuleKind::DdeConnections.category(),
                        path,
                        "<ddeLink> DDE element",
                        "high",
                    ) {
                        changed = true;
                        continue;
                    }
                } else if local == "externallink" || local == "externalreference" {
                    if collector.apply(
                        policy.ooxml.external_links,
                        2004,
                        "OOXML-EXTLINK",
                        OoxmlRuleKind::ExternalLinks.category(),
                        path,
                        "<externalLink> / <externalReference> element",
                        "high",
                    ) {
                        changed = true;
                        continue;
                    }
                } else if local == "attachedtemplate" {
                    if collector.apply(
                        policy.ooxml.external_links,
                        2004,
                        "OOXML-EXTREL",
                        OoxmlRuleKind::ExternalLinks.category(),
                        path,
                        "<attachedTemplate> remote template reference",
                        "high",
                    ) {
                        changed = true;
                        continue;
                    }
                } else if local == "oleobject" || local == "oleobj" {
                    if collector.apply(
                        policy.ooxml.embedded_files,
                        2003,
                        "OOXML-OLE",
                        OoxmlRuleKind::EmbeddedFiles.category(),
                        path,
                        "Embedded <OLEObject> XML reference",
                        "high",
                    ) {
                        changed = true;
                        continue;
                    }
                } else if local == "control" {
                    if collector.apply(
                        policy.ooxml.activex,
                        2002,
                        "OOXML-ACTIVEX",
                        OoxmlRuleKind::ActiveX.category(),
                        path,
                        "Embedded ActiveX <control> XML reference",
                        "high",
                    ) {
                        changed = true;
                        continue;
                    }
                } else if local == "commentrangestart"
                    || local == "commentrangeend"
                    || local == "commentreference"
                {
                    if collector.apply(
                        policy.ooxml.review_comments,
                        2008,
                        "OOXML-COMMENTS",
                        OoxmlRuleKind::ReviewComments.category(),
                        path,
                        format!("Review comment marker <{local}/>"),
                        "medium",
                    ) {
                        changed = true;
                        continue;
                    }
                } else if is_tracked_removal(&local)
                    || local == "ins"
                    || (local == "moveto" && open_outlines == 0)
                    || is_move_marker(&local)
                {
                    // Says who inserted or removed the end of a paragraph or a row, and when.
                    if collector.apply(
                        policy.ooxml.tracked_changes,
                        2009,
                        "OOXML-TRACKED",
                        OoxmlRuleKind::TrackedChanges.category(),
                        path,
                        format!("Tracked change marker <{local}/> stripped"),
                        "medium",
                    ) {
                        changed = true;
                        continue;
                    }
                } else if local == "databinding" && policy.ooxml.metadata == PolicyAction::Sanitise
                {
                    // Word fills the title on a cover page in from the properties of the file, which
                    // are gone. Without the link it keeps the text that is there.
                    collector.record_remedy(
                        2007,
                        "OOXML-META",
                        OoxmlRuleKind::Metadata.category(),
                        path,
                        "Unlinked a text box from the properties of the document",
                        "low",
                    );
                    changed = true;
                    continue;
                } else if is_word_settings && local == "trackrevisions" {
                    if collector.apply(
                        policy.ooxml.tracked_changes,
                        2009,
                        "OOXML-TRACKED",
                        OoxmlRuleKind::TrackedChanges.category(),
                        path,
                        "Disabled Word <w:trackRevisions/> setting",
                        "low",
                    ) {
                        changed = true;
                        continue;
                    }
                } else if local == "vanish" {
                    let attrs = match extract_unescaped_attrs(&e) {
                        Ok(a) => a,
                        Err(err) => {
                            record_malformed_xml(path, err, collector);
                            return (Vec::new(), false);
                        }
                    };
                    let is_hidden = !attrs.iter().any(|(_, k, v)| {
                        let vl = v.to_ascii_lowercase();
                        k == "val" && (vl == "0" || vl == "false")
                    });
                    if is_hidden
                        && collector.apply(
                            policy.ooxml.hidden_data,
                            2010,
                            "OOXML-HIDDEN",
                            OoxmlRuleKind::HiddenData.category(),
                            path,
                            "Hidden text property <w:vanish/> unhidden",
                            "medium",
                        )
                    {
                        changed = true;
                        continue;
                    }
                } else if local == "hyperlink" {
                    let attrs = match extract_unescaped_attrs(&e) {
                        Ok(a) => a,
                        Err(err) => {
                            record_malformed_xml(path, err, collector);
                            return (Vec::new(), false);
                        }
                    };
                    let dangling_rel_id =
                        attrs
                            .iter()
                            .find(|(_, k, _)| k == "id")
                            .and_then(|(_, _, v)| {
                                let rid = v.trim();
                                removed_rel_ids
                                    .filter(|set| set.contains(rid))
                                    .map(|_| rid.to_string())
                            });
                    if let Some(rid) = dangling_rel_id {
                        collector.record_remedy(
                            2015,
                            "OOXML-REL-STRIP",
                            "ooxml.structure",
                            path,
                            format!(
                                "Removed empty dangling <hyperlink/> referencing stripped relationship '{rid}'"
                            ),
                            "low",
                        );
                        changed = true;
                        continue;
                    }
                    let has_loc = is_worksheet && attrs.iter().any(|(_, k, _)| k == "location");
                    if has_loc
                        && collector.apply(
                            policy.ooxml.internal_hyperlinks,
                            2005,
                            "OOXML-INTLINK",
                            OoxmlRuleKind::InternalHyperlinks.category(),
                            path,
                            "Internal Excel worksheet hyperlink",
                            "medium",
                        )
                    {
                        changed = true;
                        continue;
                    }
                } else if local == "fldsimple" {
                    let attrs = match extract_unescaped_attrs(&e) {
                        Ok(a) => a,
                        Err(err) => {
                            record_malformed_xml(path, err, collector);
                            return (Vec::new(), false);
                        }
                    };
                    let instr = attrs
                        .iter()
                        .find(|(_, k, _)| k == "instr")
                        .map(|(_, _, v)| v.to_ascii_uppercase())
                        .unwrap_or_default();
                    if let Some((rule, code, desc)) = classify_word_field_instr(&instr) {
                        if collector.apply(
                            rule.action(policy),
                            rule.item_id(),
                            code,
                            rule.category(),
                            path,
                            desc,
                            "high",
                        ) {
                            changed = true;
                            continue;
                        }
                    } else if collector.apply(
                        policy.ooxml.field_codes,
                        2012,
                        "OOXML-FIELD",
                        OoxmlRuleKind::FieldCodes.category(),
                        path,
                        "Stripped self-closing <w:fldSimple/> field",
                        "medium",
                    ) {
                        changed = true;
                        continue;
                    }
                } else if local == "fldchar" {
                    let attrs = match extract_unescaped_attrs(&e) {
                        Ok(a) => a,
                        Err(err) => {
                            record_malformed_xml(path, err, collector);
                            return (Vec::new(), false);
                        }
                    };
                    let ftype = attrs
                        .iter()
                        .find(|(_, k, _)| k == "fldchartype")
                        .map(|(_, _, v)| v.to_ascii_lowercase())
                        .unwrap_or_default();
                    if ftype == "begin" {
                        let sid = next_fld_span_id;
                        next_fld_span_id += 1;
                        fld_span_stack.push(sid);
                    } else if ftype == "end" {
                        fld_span_stack.pop();
                    }
                    if policy.ooxml.field_codes == PolicyAction::Sanitise {
                        changed = true;
                        continue;
                    }
                } else if (is_workbook && local == "sheet") || (is_slide && local == "sld") {
                    match strip_hidden_attr_if_present(&e, is_workbook, path, policy, collector) {
                        Ok(Some(updated_tag)) => {
                            changed = true;
                            if writer.write_event(Event::Empty(updated_tag)).is_err() {
                                record_malformed_xml(path, "XML writer failure", collector);
                                return (Vec::new(), false);
                            }
                            continue;
                        }
                        Ok(None) => {}
                        Err(err) => {
                            record_malformed_xml(path, err, collector);
                            return (Vec::new(), false);
                        }
                    }
                }

                if writer.write_event(Event::Empty(e.into_owned())).is_err() {
                    record_malformed_xml(path, "XML writer failure", collector);
                    return (Vec::new(), false);
                }
            }
            Ok(Event::End(e)) => {
                if skip_depth > 0 {
                    skip_depth -= 1;
                    continue;
                }
                let local = local_name_lower(e.name().as_ref());
                if local == "path" {
                    open_outlines = open_outlines.saturating_sub(1);
                }

                if in_instr_text && local == "instrtext" {
                    in_instr_text = false;
                    let upper = instr_buf.to_ascii_uppercase();
                    let span_hit = fld_span_stack.last().copied().and_then(|sid| {
                        fld_span_classes
                            .get(&sid)
                            .copied()
                            .flatten()
                            .map(|c| (sid, c))
                    });

                    let strip_instr = if let Some((sid, (rule, code, desc))) = span_hit {
                        if let Some(&cached_strip) = fld_span_strip_action.get(&sid) {
                            cached_strip
                        } else {
                            fld_span_reported.insert(sid);
                            let strip = collector.apply(
                                rule.action(policy),
                                rule.item_id(),
                                code,
                                rule.category(),
                                path,
                                desc,
                                "high",
                            );
                            fld_span_strip_action.insert(sid, strip);
                            strip
                        }
                    } else if let Some((rule, code, desc)) = classify_word_field_instr(&upper) {
                        collector.apply(
                            rule.action(policy),
                            rule.item_id(),
                            code,
                            rule.category(),
                            path,
                            desc,
                            "high",
                        )
                    } else if !instr_buf.trim().is_empty() {
                        collector.apply(
                            policy.ooxml.field_codes,
                            2012,
                            "OOXML-FIELD",
                            OoxmlRuleKind::FieldCodes.category(),
                            path,
                            "Flattened Word <w:instrText> dynamic field instruction",
                            "medium",
                        )
                    } else {
                        false
                    };

                    if strip_instr {
                        changed = true;
                    } else if let Some(open) = instr_open_tag.take() {
                        if writer.write_event(Event::Start(open)).is_err()
                            || writer
                                .write_event(Event::Text(BytesText::new(&instr_buf)))
                                .is_err()
                            || writer.write_event(Event::End(e.into_owned())).is_err()
                        {
                            record_malformed_xml(path, "XML writer failure", collector);
                            return (Vec::new(), false);
                        }
                    }
                    instr_open_tag = None;
                    instr_buf.clear();
                    continue;
                }

                if in_excel_formula && is_formula_element(&local, is_worksheet, &path_lower) {
                    in_excel_formula = false;
                    let shared = formula_open_tag.as_ref().and_then(shared_formula);
                    if formula_buf.is_empty() && shared.as_ref().is_some_and(|id| gone.contains(id))
                    {
                        formula_open_tag = None;
                        changed = true;
                        continue;
                    }
                    let kind = classify_excel_formula(&formula_buf);
                    let strip_f = if let Some((rule, code)) = kind {
                        collector.apply(
                            rule.action(policy),
                            rule.item_id(),
                            code,
                            rule.category(),
                            path,
                            "Dangerous Excel DDE / external formula",
                            "high",
                        )
                    } else {
                        false
                    };
                    if strip_f && local == "f" {
                        // The cell keeps its last value. Others that share the formula refer to it.
                        changed = true;
                        gone.extend(shared);
                    } else if strip_f {
                        // A rule needs something to go by.
                        changed = true;
                        if let Some(open) = formula_open_tag.take() {
                            if writer.write_event(Event::Start(open)).is_err()
                                || writer
                                    .write_event(Event::Text(BytesText::new("0")))
                                    .is_err()
                                || writer.write_event(Event::End(e.into_owned())).is_err()
                            {
                                record_malformed_xml(path, "XML writer failure", collector);
                                return (Vec::new(), false);
                            }
                        }
                    } else if let Some(open) = formula_open_tag.take() {
                        if writer.write_event(Event::Start(open)).is_err()
                            || writer
                                .write_event(Event::Text(BytesText::new(&formula_buf)))
                                .is_err()
                            || writer.write_event(Event::End(e.into_owned())).is_err()
                        {
                            record_malformed_xml(path, "XML writer failure", collector);
                            return (Vec::new(), false);
                        }
                    }
                    formula_open_tag = None;
                    formula_buf.clear();
                    continue;
                }

                if in_defined_name && local == "definedname" {
                    in_defined_name = false;
                    let kind = classify_excel_formula(&defined_name_buf);
                    let strip_dn = if let Some((rule, code)) = kind {
                        collector.apply(
                            rule.action(policy),
                            rule.item_id(),
                            code,
                            rule.category(),
                            path,
                            "Dangerous Excel <definedName> formula",
                            "high",
                        )
                    } else {
                        false
                    };
                    if strip_dn {
                        changed = true;
                    } else if let Some(open) = defined_name_open_tag.take() {
                        if writer.write_event(Event::Start(open)).is_err()
                            || writer
                                .write_event(Event::Text(BytesText::new(&defined_name_buf)))
                                .is_err()
                            || writer.write_event(Event::End(e.into_owned())).is_err()
                        {
                            record_malformed_xml(path, "XML writer failure", collector);
                            return (Vec::new(), false);
                        }
                    }
                    defined_name_open_tag = None;
                    defined_name_buf.clear();
                    continue;
                }

                if unwrap_stack.last().map(|s| s.as_str()) == Some(local.as_str()) {
                    unwrap_stack.pop();
                    continue;
                }

                if writer.write_event(Event::End(e.into_owned())).is_err() {
                    record_malformed_xml(path, "XML writer failure", collector);
                    return (Vec::new(), false);
                }
            }
            Ok(Event::Text(e)) => {
                if skip_depth > 0 {
                    continue;
                }
                if in_instr_text {
                    let raw_text = e.xml_content(quick_xml::XmlVersion::default());
                    match quick_xml::escape::unescape(&raw_text) {
                        Ok(t) => instr_buf.push_str(&t),
                        Err(err) => {
                            record_malformed_xml(path, err, collector);
                            return (Vec::new(), false);
                        }
                    }
                    continue;
                }
                if in_excel_formula {
                    let raw_text = e.xml_content(quick_xml::XmlVersion::default());
                    match quick_xml::escape::unescape(&raw_text) {
                        Ok(t) => formula_buf.push_str(&t),
                        Err(err) => {
                            record_malformed_xml(path, err, collector);
                            return (Vec::new(), false);
                        }
                    }
                    continue;
                }
                if in_defined_name {
                    let raw_text = e.xml_content(quick_xml::XmlVersion::default());
                    match quick_xml::escape::unescape(&raw_text) {
                        Ok(t) => defined_name_buf.push_str(&t),
                        Err(err) => {
                            record_malformed_xml(path, err, collector);
                            return (Vec::new(), false);
                        }
                    }
                    continue;
                }
                if writer.write_event(Event::Text(e.into_owned())).is_err() {
                    record_malformed_xml(path, "XML writer failure", collector);
                    return (Vec::new(), false);
                }
            }
            Ok(Event::CData(c)) => {
                if skip_depth > 0 {
                    continue;
                }
                let text = c.xml_content(quick_xml::XmlVersion::default());
                if in_instr_text {
                    instr_buf.push_str(&text);
                    continue;
                }
                if in_excel_formula {
                    formula_buf.push_str(&text);
                    continue;
                }
                if in_defined_name {
                    defined_name_buf.push_str(&text);
                    continue;
                }
                if writer.write_event(Event::CData(c.into_owned())).is_err() {
                    record_malformed_xml(path, "XML writer failure", collector);
                    return (Vec::new(), false);
                }
            }
            Ok(Event::GeneralRef(r)) => {
                let resolved = match resolve_xml_general_ref(&r) {
                    Ok(s) => s,
                    Err(err) => {
                        record_malformed_xml(path, err, collector);
                        return (Vec::new(), false);
                    }
                };
                if skip_depth > 0 {
                    continue;
                }
                if in_instr_text {
                    instr_buf.push_str(&resolved);
                    continue;
                }
                if in_excel_formula {
                    formula_buf.push_str(&resolved);
                    continue;
                }
                if in_defined_name {
                    defined_name_buf.push_str(&resolved);
                    continue;
                }
                if writer
                    .write_event(Event::GeneralRef(r.into_owned()))
                    .is_err()
                {
                    record_malformed_xml(path, "XML writer failure", collector);
                    return (Vec::new(), false);
                }
            }
            Ok(Event::DocType(_)) => {
                if handle_xml_doctype(path, policy, collector) {
                    changed = true;
                }
            }
            Ok(Event::Eof) => break,
            Ok(ev) => {
                if skip_depth == 0
                    && !in_instr_text
                    && !in_excel_formula
                    && !in_defined_name
                    && writer.write_event(ev.into_owned()).is_err()
                {
                    record_malformed_xml(path, "XML writer failure", collector);
                    return (Vec::new(), false);
                }
            }
            Err(err) => {
                record_malformed_xml(path, err, collector);
                return (Vec::new(), false);
            }
        }
    }

    collector.object_count = collector.object_count.saturating_add(elem_count);

    if changed {
        (writer.into_inner().into_inner(), true)
    } else {
        (xml.as_bytes().to_vec(), false)
    }
}

fn contains_excel_func(upper: &str, func: &str) -> bool {
    let bytes = upper.as_bytes();
    let fbytes = func.as_bytes();
    if fbytes.is_empty() || bytes.len() < fbytes.len() + 1 {
        return false;
    }
    let mut start = 0;
    while let Some(rel) = upper[start..].find(func) {
        let idx = start + rel;
        let prev_ok = if idx == 0 {
            true
        } else {
            // Strip any chained OOXML `_XLFN.` / `_XLWS.` prefixes before validating boundary.
            let mut prefix = &upper[..idx];
            loop {
                if let Some(rest) = prefix.strip_suffix("_XLFN.") {
                    prefix = rest;
                } else if let Some(rest) = prefix.strip_suffix("_XLWS.") {
                    prefix = rest;
                } else {
                    break;
                }
            }
            if prefix.is_empty() {
                true
            } else {
                let prev = prefix.as_bytes()[prefix.len() - 1];
                !prev.is_ascii_alphanumeric() && prev != b'_' && prev != b'.'
            }
        };
        if prev_ok {
            let mut after = idx + fbytes.len();
            while after < bytes.len() && (bytes[after].is_ascii_whitespace() || bytes[after] < 0x20)
            {
                after += 1;
            }
            if after < bytes.len() && bytes[after] == b'(' {
                return true;
            }
        }
        start = idx + 1;
    }
    false
}

fn classify_excel_formula(formula: &str) -> Option<(OoxmlRuleKind, &'static str)> {
    let upper = formula.to_ascii_uppercase();
    if formula_uses_dde(formula)
        || upper.contains("CMD.EXE")
        || upper.contains("POWERSHELL")
        || [
            "CALL",
            "REGISTER",
            "REGISTER.ID",
            "EXEC",
            "RUN",
            "FORMULA",
            "FOPEN",
        ]
        .iter()
        .any(|f| contains_excel_func(&upper, f))
    {
        return Some((OoxmlRuleKind::DdeConnections, "OOXML-DDE"));
    }
    if ["WEBSERVICE", "HYPERLINK", "RTD", "FILTERXML"]
        .iter()
        .any(|f| contains_excel_func(&upper, f))
    {
        return Some((OoxmlRuleKind::ExternalLinks, "OOXML-EXTLINK"));
    }
    None
}

fn classify_word_field_instr(upper: &str) -> Option<(OoxmlRuleKind, &'static str, &'static str)> {
    let tokens: Vec<&str> = upper
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|s| !s.is_empty())
        .collect();

    if tokens.iter().any(|&t| matches!(t, "DDEAUTO" | "DDE")) {
        Some((
            OoxmlRuleKind::DdeConnections,
            "OOXML-DDE",
            "Dangerous Word DDE field instruction",
        ))
    } else if tokens.iter().any(|&t| matches!(t, "LINK" | "DATABASE")) {
        Some((
            OoxmlRuleKind::DdeConnections,
            "OOXML-DDE",
            "Dangerous Word LINK/DATABASE external field instruction",
        ))
    } else if tokens
        .iter()
        .any(|&t| matches!(t, "INCLUDEPICTURE" | "INCLUDETEXT" | "IMPORT" | "HYPERLINK"))
    {
        Some((
            OoxmlRuleKind::ExternalLinks,
            "OOXML-EXTLINK",
            "Word external INCLUDEPICTURE/INCLUDETEXT/IMPORT/HYPERLINK field instruction",
        ))
    } else if tokens.contains(&"MACROBUTTON") {
        Some((
            OoxmlRuleKind::Macros,
            "OOXML-VBA",
            "Word MACROBUTTON executable field instruction",
        ))
    } else {
        None
    }
}

fn strip_hidden_attr_if_present(
    e: &BytesStart<'_>,
    is_workbook: bool,
    path: &str,
    policy: &CdrPolicy,
    collector: &mut ReportCollector,
) -> Result<Option<BytesStart<'static>>, String> {
    let attrs = extract_unescaped_attrs(e)?;
    let mut found_hidden = false;
    for (_, k, v) in &attrs {
        let vl = v.to_ascii_lowercase();
        if is_workbook && k == "state" && (vl == "hidden" || vl == "veryhidden") {
            found_hidden = true;
            break;
        }
        if !is_workbook && k == "show" && (vl == "0" || vl == "false") {
            found_hidden = true;
            break;
        }
    }

    if !found_hidden {
        return Ok(None);
    }

    let desc = if is_workbook {
        "Unhid hidden/veryHidden Excel worksheet"
    } else {
        "Unhid hidden PowerPoint slide (show=\"0\")"
    };
    if !collector.apply(
        policy.ooxml.hidden_data,
        2010,
        "OOXML-HIDDEN",
        OoxmlRuleKind::HiddenData.category(),
        path,
        desc,
        "medium",
    ) {
        return Ok(None);
    }

    let name_str = e.name().as_ref().to_string();
    let mut rebuilt = BytesStart::new(name_str);
    for (raw_k, local_k, val) in &attrs {
        let drop_attr = (is_workbook && local_k == "state") || (!is_workbook && local_k == "show");
        if !drop_attr {
            rebuilt.push_attribute((raw_k.as_str(), val.as_str()));
        }
    }
    Ok(Some(rebuilt.into_owned()))
}

fn should_strip_relationship(
    path: &str,
    attrs: &[(String, String, String)],
    removed_parts_lower: &BTreeSet<String>,
    policy: &CdrPolicy,
    collector: &mut ReportCollector,
) -> bool {
    let target_mode = attrs
        .iter()
        .find(|(_, k, _)| k == "targetmode")
        .map(|(_, _, v)| v.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let target_raw = attrs
        .iter()
        .find(|(_, k, _)| k == "target")
        .map(|(_, _, v)| v.trim().to_string())
        .unwrap_or_default();
    let rel_type = attrs
        .iter()
        .find(|(_, k, _)| k == "type")
        .map(|(_, _, v)| v.trim().to_ascii_lowercase())
        .unwrap_or_default();

    let target_lower = target_raw.to_ascii_lowercase();
    let target_has_external_scheme = target_lower.starts_with("http://")
        || target_lower.starts_with("https://")
        || target_lower.starts_with("ftp://")
        || target_lower.starts_with("file://")
        || target_lower.starts_with("ms-msdt:")
        || target_lower.starts_with("mhtml:")
        || target_lower.starts_with("\\\\");

    if target_mode == "external" || target_has_external_scheme {
        let desc = if target_raw.is_empty() {
            "External relationship (TargetMode=\"External\")".to_string()
        } else {
            format!("External relationship (TargetMode=\"External\", Target={target_raw})")
        };
        return collector.apply(
            policy.ooxml.external_links,
            2004,
            "OOXML-EXTREL",
            OoxmlRuleKind::ExternalLinks.category(),
            path,
            desc,
            "high",
        );
    }

    if !target_raw.is_empty() {
        let raw_trimmed = target_raw.replace('\\', "/");
        let mut t_slice = raw_trimmed.as_str().trim_start_matches('/');
        while let Some(rest) = t_slice.strip_prefix("../") {
            t_slice = rest;
        }
        let t_norm = canonicalize_zip_rel_path(t_slice);
        let target_removed = !t_norm.is_empty()
            && removed_parts_lower
                .iter()
                .any(|r| r == &t_norm || r.ends_with(&format!("/{t_norm}")));
        if target_removed {
            collector.record_remedy(
                2015,
                "OOXML-REL-STRIP",
                "ooxml.structure",
                path,
                format!(
                    "Removed dangling OOXML relationship referencing stripped part '{target_raw}'"
                ),
                "low",
            );
            return true;
        }
    }

    let combined = format!(
        "{rel_type} {}",
        target_raw.replace('\\', "/").to_ascii_lowercase()
    );
    let rule_match: Option<(OoxmlRuleKind, &str)> = if combined.contains("vbaproject")
        || combined.contains("wordvbadata")
        || combined.contains("xlmacrosheet")
        || combined.contains("xlintlmacrosheet")
        || combined.contains("xldialogsheet")
    {
        Some((OoxmlRuleKind::Macros, "OOXML-VBA"))
    } else if combined.contains("activex")
        || rel_type.contains("/relationships/control")
        || rel_type.contains("webextension")
    {
        Some((OoxmlRuleKind::ActiveX, "OOXML-ACTIVEX"))
    } else if combined.contains("oleobject")
        || rel_type.contains("/relationships/package")
        || rel_type.contains("/relationships/afchunk")
    {
        Some((OoxmlRuleKind::EmbeddedFiles, "OOXML-OLE"))
    } else if rel_type.contains("/relationships/externallink")
        || rel_type.contains("/relationships/querytable")
        || rel_type.contains("/relationships/subdocument")
        || rel_type.contains("/relationships/frame")
    {
        Some((OoxmlRuleKind::ExternalLinks, "OOXML-EXTLINK"))
    } else if rel_type.contains("/relationships/connections") {
        Some((OoxmlRuleKind::DdeConnections, "OOXML-DDE"))
    } else if rel_type.contains("/relationships/comments") {
        Some((OoxmlRuleKind::ReviewComments, "OOXML-COMMENTS"))
    } else if rel_type.contains("/relationships/digital-signature") {
        Some((OoxmlRuleKind::DigitalSignatures, "OOXML-SIG"))
    } else if rel_type.contains("/relationships/font") {
        Some((OoxmlRuleKind::EmbeddedFonts, "OOXML-FONT"))
    } else if rel_type.contains("/relationships/hyperlink") {
        Some((OoxmlRuleKind::InternalHyperlinks, "OOXML-INTLINK"))
    } else {
        None
    };

    if let Some((rule, code)) = rule_match {
        let desc = format!(
            "OOXML relationship referencing '{}'",
            if target_raw.is_empty() {
                "active part"
            } else {
                &target_raw
            }
        );
        return collector.apply(
            rule.action(policy),
            rule.item_id(),
            code,
            rule.category(),
            path,
            desc,
            "medium",
        );
    }

    false
}

/// Map an OPC `.rels` path (lowercase, e.g. `word/_rels/document.xml.rels`) to its owning part
/// path (`word/document.xml`), or `None` for package-level `_rels/.rels`.
fn owner_part_for_rels_path(rels_path_lower: &str) -> Option<String> {
    let trimmed = rels_path_lower.strip_suffix(".rels")?;
    if let Some((dir, file)) = trimmed.rsplit_once("/_rels/") {
        if file.is_empty() {
            None
        } else {
            Some(format!("{dir}/{file}"))
        }
    } else if let Some(file) = trimmed.strip_prefix("_rels/") {
        if file.is_empty() {
            None
        } else {
            Some(file.to_string())
        }
    } else {
        None
    }
}

/// Streaming `quick-xml` rewriter for `*.rels` parts. Fails closed on malformed XML.
fn rewrite_ooxml_rels(
    path: &str,
    xml: &str,
    removed_parts_lower: &BTreeSet<String>,
    removed_rel_ids: &mut BTreeSet<String>,
    policy: &CdrPolicy,
    started: Instant,
    collector: &mut ReportCollector,
) -> (Vec<u8>, bool) {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);
    let mut writer = Writer::new(Cursor::new(Vec::new()));
    let mut skip_depth: usize = 0;
    let mut changed = false;
    let mut elem_count: usize = 0;

    loop {
        if elem_count.is_multiple_of(1024)
            && !check_xml_budget(path, elem_count, policy, started, collector)
        {
            return (Vec::new(), false);
        }
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                elem_count += 1;
                if skip_depth > 0 {
                    skip_depth += 1;
                    continue;
                }
                if local_name_lower(e.name().as_ref()) == "relationship" {
                    let attrs = match extract_unescaped_attrs(&e) {
                        Ok(a) => a,
                        Err(err) => {
                            record_malformed_xml(path, err, collector);
                            return (Vec::new(), false);
                        }
                    };
                    if should_strip_relationship(
                        path,
                        &attrs,
                        removed_parts_lower,
                        policy,
                        collector,
                    ) {
                        if let Some((_, _, rid)) = attrs.iter().find(|(_, k, _)| k == "id") {
                            let trimmed_id = rid.trim();
                            if !trimmed_id.is_empty() {
                                removed_rel_ids.insert(trimmed_id.to_string());
                            }
                        }
                        skip_depth = 1;
                        changed = true;
                        continue;
                    }
                }
                if writer.write_event(Event::Start(e.into_owned())).is_err() {
                    record_malformed_xml(path, "XML writer failure", collector);
                    return (Vec::new(), false);
                }
            }
            Ok(Event::Empty(e)) => {
                elem_count += 1;
                if skip_depth > 0 {
                    continue;
                }
                if local_name_lower(e.name().as_ref()) == "relationship" {
                    let attrs = match extract_unescaped_attrs(&e) {
                        Ok(a) => a,
                        Err(err) => {
                            record_malformed_xml(path, err, collector);
                            return (Vec::new(), false);
                        }
                    };
                    if should_strip_relationship(
                        path,
                        &attrs,
                        removed_parts_lower,
                        policy,
                        collector,
                    ) {
                        if let Some((_, _, rid)) = attrs.iter().find(|(_, k, _)| k == "id") {
                            let trimmed_id = rid.trim();
                            if !trimmed_id.is_empty() {
                                removed_rel_ids.insert(trimmed_id.to_string());
                            }
                        }
                        changed = true;
                        continue;
                    }
                }
                if writer.write_event(Event::Empty(e.into_owned())).is_err() {
                    record_malformed_xml(path, "XML writer failure", collector);
                    return (Vec::new(), false);
                }
            }
            Ok(Event::End(e)) => {
                if skip_depth > 0 {
                    skip_depth -= 1;
                    continue;
                }
                if writer.write_event(Event::End(e.into_owned())).is_err() {
                    record_malformed_xml(path, "XML writer failure", collector);
                    return (Vec::new(), false);
                }
            }
            Ok(Event::GeneralRef(r)) => {
                if let Err(err) = resolve_xml_general_ref(&r) {
                    record_malformed_xml(path, err, collector);
                    return (Vec::new(), false);
                }
                if skip_depth == 0
                    && writer
                        .write_event(Event::GeneralRef(r.into_owned()))
                        .is_err()
                {
                    record_malformed_xml(path, "XML writer failure", collector);
                    return (Vec::new(), false);
                }
            }
            Ok(Event::DocType(_)) => {
                if handle_xml_doctype(path, policy, collector) {
                    changed = true;
                }
            }
            Ok(Event::Eof) => break,
            Ok(ev) => {
                if skip_depth == 0 && writer.write_event(ev.into_owned()).is_err() {
                    record_malformed_xml(path, "XML writer failure", collector);
                    return (Vec::new(), false);
                }
            }
            Err(err) => {
                record_malformed_xml(path, err, collector);
                return (Vec::new(), false);
            }
        }
    }

    collector.object_count = collector.object_count.saturating_add(elem_count);

    if changed {
        (writer.into_inner().into_inner(), true)
    } else {
        (xml.as_bytes().to_vec(), false)
    }
}

const MACRO_CONTENT_TYPE_DOWNGRADES: &[(&str, &str)] = &[
    (
        "application/vnd.ms-word.document.macroEnabled.main+xml",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
    ),
    (
        "application/vnd.ms-word.template.macroEnabledTemplate.main+xml",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.template.main+xml",
    ),
    (
        "application/vnd.ms-excel.sheet.macroEnabled.main+xml",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
    ),
    (
        "application/vnd.ms-excel.template.macroEnabled.main+xml",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.template.main+xml",
    ),
    (
        "application/vnd.ms-powerpoint.presentation.macroEnabled.main+xml",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml",
    ),
    (
        "application/vnd.ms-powerpoint.template.macroEnabled.main+xml",
        "application/vnd.openxmlformats-officedocument.presentationml.template.main+xml",
    ),
    (
        "application/vnd.ms-powerpoint.slideshow.macroEnabled.main+xml",
        "application/vnd.openxmlformats-officedocument.presentationml.slideshow.main+xml",
    ),
    (
        "application/vnd.ms-visio.drawing.macroEnabled.main+xml",
        "application/vnd.ms-visio.drawing.main+xml",
    ),
    (
        "application/vnd.ms-visio.template.macroEnabled.main+xml",
        "application/vnd.ms-visio.template.main+xml",
    ),
    (
        "application/vnd.ms-visio.stencil.macroEnabled.main+xml",
        "application/vnd.ms-visio.stencil.main+xml",
    ),
];

fn classify_bad_content_type(
    ct_lower: &str,
) -> Option<(OoxmlRuleKind, &'static str, &'static str)> {
    if ct_lower.contains("vbaproject")
        || ct_lower.contains("vbadata")
        || ct_lower.contains("macrosheet")
        || ct_lower.contains("dialogsheet")
    {
        Some((OoxmlRuleKind::Macros, "OOXML-VBA", "high"))
    } else if ct_lower.contains("activex") || ct_lower.contains("webextension") {
        Some((OoxmlRuleKind::ActiveX, "OOXML-ACTIVEX", "high"))
    } else if ct_lower.contains("oleobject") {
        Some((OoxmlRuleKind::EmbeddedFiles, "OOXML-OLE", "high"))
    } else if ct_lower.contains("externallink") || ct_lower.contains("querytable") {
        Some((OoxmlRuleKind::ExternalLinks, "OOXML-EXTLINK", "medium"))
    } else if ct_lower.contains("connections+xml") {
        Some((OoxmlRuleKind::DdeConnections, "OOXML-DDE", "high"))
    } else if ct_lower.contains("comments+xml") || ct_lower.contains("threadedcomments+xml") {
        Some((OoxmlRuleKind::ReviewComments, "OOXML-COMMENTS", "medium"))
    } else if ct_lower.contains("digital-signature") {
        Some((OoxmlRuleKind::DigitalSignatures, "OOXML-SIG", "low"))
    } else {
        None
    }
}

/// Only XML parts can be rebuilt. Without this, what is left would be an empty workbook.
fn refuse_binary_workbook(collector: &mut ReportCollector, location: &str) {
    collector.record_issue(
        2015,
        "OOXML-BINARY",
        "ooxml.structure",
        location,
        "Binary Excel workbooks (.xlsb) cannot be rebuilt. Save the file as .xlsx and send that",
        "medium",
        ProcessingResultCode::UnsupportedFileType,
    );
}

#[derive(Debug, Default)]
struct ContentTypeMap {
    defaults: BTreeMap<String, String>,
    overrides: BTreeMap<String, String>,
}

impl ContentTypeMap {
    fn resolve(&self, path_lower: &str) -> Option<&str> {
        if let Some(ct) = self.overrides.get(path_lower) {
            return Some(ct.as_str());
        }
        let fname = path_lower.rsplit('/').next().unwrap_or(path_lower);
        let ext = fname.rsplit_once('.').map(|(_, e)| e)?;
        self.defaults.get(ext).map(|s| s.as_str())
    }
}

fn parse_content_types_map(xml: &str) -> Result<ContentTypeMap, String> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);
    let mut map = ContentTypeMap::default();
    loop {
        match reader.read_event() {
            Ok(Event::Start(ref e)) | Ok(Event::Empty(ref e)) => {
                let local = local_name_lower(e.name().as_ref());
                if local == "override" {
                    let attrs = extract_unescaped_attrs(e)?;
                    let part_name = attrs
                        .iter()
                        .find(|(_, k, _)| k == "partname")
                        .map(|(_, _, v)| canonicalize_zip_rel_path(v.trim()))
                        .unwrap_or_default();
                    let ct = attrs
                        .iter()
                        .find(|(_, k, _)| k == "contenttype")
                        .map(|(_, _, v)| v.trim().to_ascii_lowercase())
                        .unwrap_or_default();
                    if !part_name.is_empty() && !ct.is_empty() {
                        map.overrides.insert(part_name, ct);
                    }
                } else if local == "default" {
                    let attrs = extract_unescaped_attrs(e)?;
                    let ext = attrs
                        .iter()
                        .find(|(_, k, _)| k == "extension")
                        .map(|(_, _, v)| v.trim().trim_start_matches('.').to_ascii_lowercase())
                        .unwrap_or_default();
                    let ct = attrs
                        .iter()
                        .find(|(_, k, _)| k == "contenttype")
                        .map(|(_, _, v)| v.trim().to_ascii_lowercase())
                        .unwrap_or_default();
                    if !ext.is_empty() && !ct.is_empty() {
                        map.defaults.insert(ext, ct);
                    }
                }
            }
            Ok(Event::GeneralRef(ref r)) => {
                let _ = resolve_xml_general_ref(r)?;
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(err) => return Err(err.to_string()),
        }
    }
    Ok(map)
}

fn is_xml_like_ooxml_part(path_lower: &str, ct_lower: Option<&str>, data: &[u8]) -> bool {
    if path_lower.ends_with(".xml") || path_lower.ends_with(".vml") {
        return true;
    }
    if let Some(ct) = ct_lower {
        if ct.ends_with("+xml")
            || ct == "application/xml"
            || ct == "text/xml"
            || ct.contains("vmldrawing")
        {
            return true;
        }
    }
    let (decoded, _) = decode_xml_bytes(&data[..data.len().min(256)]);
    let trimmed = decoded.trim_start();
    trimmed.starts_with("<?xml")
}

fn is_altchunk_or_active_foreign_part(path_lower: &str, ct_lower: Option<&str>) -> bool {
    let fname = path_lower.rsplit('/').next().unwrap_or(path_lower);
    if fname.starts_with("afchunk")
        || path_lower.ends_with(".htm")
        || path_lower.ends_with(".html")
        || path_lower.ends_with(".mht")
        || path_lower.ends_with(".mhtml")
        || path_lower.ends_with(".rtf")
    {
        return true;
    }
    if let Some(ct) = ct_lower {
        if ct.contains("afchunk")
            || ct.contains("text/html")
            || ct.contains("application/xhtml")
            || ct.contains("message/rfc822")
            || ct.contains("multipart/related")
            || ct.contains("application/rtf")
            || ct.contains("text/rtf")
        {
            return true;
        }
    }
    false
}

fn is_macro_or_activex_path(path_lower: &str) -> bool {
    let fname = path_lower.rsplit('/').next().unwrap_or(path_lower);
    fname == "vbaproject.bin"
        || fname == "vbadata.xml"
        || fname == "vbaprojectsignature.bin"
        || path_lower.contains("/vbaproject")
        || path_lower.contains("/activex/")
        || path_lower.starts_with("activex/")
        || path_lower.starts_with("xl/macrosheets/")
        || path_lower.contains("/macrosheets/")
        || path_lower.starts_with("xl/dialogsheets/")
        || path_lower.contains("/dialogsheets/")
}

enum ContentTypeAction {
    Keep,
    Drop,
    Replace(BytesStart<'static>),
}

fn evaluate_content_type_elem(
    e: &BytesStart<'_>,
    local: &str,
    removed_parts_lower: &BTreeSet<String>,
    policy: &CdrPolicy,
    collector: &mut ReportCollector,
) -> Result<ContentTypeAction, String> {
    let attrs = extract_unescaped_attrs(e)?;
    let content_type = attrs
        .iter()
        .find(|(_, k, _)| k == "contenttype")
        .map(|(_, _, v)| v.trim().to_string())
        .unwrap_or_default();
    let ct_lower = content_type.to_ascii_lowercase();

    if local == "override" {
        let part_name = attrs
            .iter()
            .find(|(_, k, _)| k == "partname")
            .map(|(_, _, v)| v.trim().to_string())
            .unwrap_or_default();
        let part_norm = canonicalize_zip_rel_path(&part_name);
        let part_removed = !part_norm.is_empty() && removed_parts_lower.contains(&part_norm);
        if part_removed {
            collector.record_remedy(
                2015,
                "OOXML-CONTENTTYPE",
                "ooxml.structure",
                "[Content_Types].xml",
                format!(
                    "Dropped Content_Types override for removed/disallowed part {}",
                    if part_name.is_empty() {
                        "unknown"
                    } else {
                        &part_name
                    }
                ),
                "low",
            );
            return Ok(ContentTypeAction::Drop);
        }
        if let Some((rule, code, sev)) = classify_bad_content_type(&ct_lower) {
            match rule.action(policy) {
                PolicyAction::Sanitise => {
                    collector.record_remedy(
                        2015,
                        "OOXML-CONTENTTYPE",
                        "ooxml.structure",
                        "[Content_Types].xml",
                        format!(
                            "Dropped Content_Types override for active part {} ({content_type})",
                            if part_name.is_empty() {
                                "unknown"
                            } else {
                                &part_name
                            }
                        ),
                        "low",
                    );
                    return Ok(ContentTypeAction::Drop);
                }
                PolicyAction::Disallow => {
                    collector.record_issue(
                        rule.item_id(),
                        code,
                        rule.category(),
                        "[Content_Types].xml",
                        format!(
                            "Disallowed Content_Types override '{content_type}' for part {}",
                            if part_name.is_empty() {
                                "unknown"
                            } else {
                                &part_name
                            }
                        ),
                        sev,
                        ProcessingResultCode::BlockedByCdr,
                    );
                    return Ok(ContentTypeAction::Keep);
                }
                PolicyAction::Allow => {}
            }
        }
    } else if local == "default" {
        if let Some((rule, code, sev)) = classify_bad_content_type(&ct_lower) {
            let ext = attrs
                .iter()
                .find(|(_, k, _)| k == "extension")
                .map(|(_, _, v)| v.trim().to_string())
                .unwrap_or_else(|| "unknown".to_string());
            match rule.action(policy) {
                PolicyAction::Sanitise => {
                    collector.record_remedy(
                        2015,
                        "OOXML-CONTENTTYPE",
                        "ooxml.structure",
                        "[Content_Types].xml",
                        format!("Dropped Content_Types default for active extension '{ext}'"),
                        "low",
                    );
                    return Ok(ContentTypeAction::Drop);
                }
                PolicyAction::Disallow => {
                    collector.record_issue(
                        rule.item_id(),
                        code,
                        rule.category(),
                        "[Content_Types].xml",
                        format!(
                            "Disallowed Content_Types default '{content_type}' for extension '{ext}'"
                        ),
                        sev,
                        ProcessingResultCode::BlockedByCdr,
                    );
                    return Ok(ContentTypeAction::Keep);
                }
                PolicyAction::Allow => {}
            }
        }
    }

    for &(from, to) in MACRO_CONTENT_TYPE_DOWNGRADES {
        if ct_lower == from.to_ascii_lowercase() {
            match policy.ooxml.macros {
                PolicyAction::Sanitise => {
                    collector.record_remedy(
                        2001,
                        "OOXML-CONTENTTYPE",
                        OoxmlRuleKind::Macros.category(),
                        "[Content_Types].xml",
                        format!("Downgraded macro-enabled content type '{from}' to '{to}'"),
                        "medium",
                    );
                    let name_str = e.name().as_ref().to_string();
                    let mut rebuilt = BytesStart::new(name_str);
                    for (raw_k, local_k, val) in &attrs {
                        if local_k == "contenttype" {
                            rebuilt.push_attribute((raw_k.as_str(), to));
                        } else {
                            rebuilt.push_attribute((raw_k.as_str(), val.as_str()));
                        }
                    }
                    return Ok(ContentTypeAction::Replace(rebuilt.into_owned()));
                }
                PolicyAction::Disallow => {
                    collector.record_issue(
                        2001,
                        "OOXML-VBA",
                        OoxmlRuleKind::Macros.category(),
                        "[Content_Types].xml",
                        format!("Macro-enabled content type '{from}' disallowed by policy"),
                        "high",
                        ProcessingResultCode::BlockedByCdr,
                    );
                }
                PolicyAction::Allow => {
                    let item = make_item(
                        2001,
                        "OOXML-CONTENTTYPE",
                        OoxmlRuleKind::Macros.category(),
                        "[Content_Types].xml",
                        format!("Macro-enabled content type '{from}' allowed by policy"),
                        "low",
                        "allowed",
                        1,
                    );
                    collector.push_allowed_item(item.clone());
                    collector.push_content_item(item);
                }
            }
            break;
        }
    }

    Ok(ContentTypeAction::Keep)
}

/// Streaming `quick-xml` rewriter for `[Content_Types].xml` handling both `<Override>` and
/// `<Default>` elements. Fails closed on malformed XML.
fn rewrite_ooxml_content_types(
    xml: &str,
    removed_parts_lower: &BTreeSet<String>,
    // Drawings that a picture stands in for, under the name of the drawing.
    replaced_drawings: &BTreeSet<String>,
    policy: &CdrPolicy,
    started: Instant,
    collector: &mut ReportCollector,
) -> (Vec<u8>, bool) {
    const CT_PATH: &str = "[Content_Types].xml";
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);
    let mut writer = Writer::new(Cursor::new(Vec::new()));
    let mut skip_depth: usize = 0;
    let mut changed = false;
    let mut elem_count: usize = 0;

    loop {
        if elem_count.is_multiple_of(1024)
            && !check_xml_budget(CT_PATH, elem_count, policy, started, collector)
        {
            return (Vec::new(), false);
        }
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                elem_count += 1;
                if skip_depth > 0 {
                    skip_depth += 1;
                    continue;
                }
                let local = local_name_lower(e.name().as_ref());
                if local == "override" || local == "default" {
                    match evaluate_content_type_elem(
                        &e,
                        &local,
                        removed_parts_lower,
                        policy,
                        collector,
                    ) {
                        Ok(ContentTypeAction::Drop) => {
                            skip_depth = 1;
                            changed = true;
                            continue;
                        }
                        Ok(ContentTypeAction::Replace(rebuilt)) => {
                            changed = true;
                            if writer.write_event(Event::Start(rebuilt)).is_err() {
                                record_malformed_xml(CT_PATH, "XML writer failure", collector);
                                return (Vec::new(), false);
                            }
                            continue;
                        }
                        Ok(ContentTypeAction::Keep) => {}
                        Err(err) => {
                            record_malformed_xml(CT_PATH, err, collector);
                            return (Vec::new(), false);
                        }
                    }
                }
                if writer.write_event(Event::Start(e.into_owned())).is_err() {
                    record_malformed_xml(CT_PATH, "XML writer failure", collector);
                    return (Vec::new(), false);
                }
            }
            Ok(Event::Empty(e)) => {
                elem_count += 1;
                if skip_depth > 0 {
                    continue;
                }
                let local = local_name_lower(e.name().as_ref());
                if local == "override" || local == "default" {
                    match evaluate_content_type_elem(
                        &e,
                        &local,
                        removed_parts_lower,
                        policy,
                        collector,
                    ) {
                        Ok(ContentTypeAction::Drop) => {
                            changed = true;
                            continue;
                        }
                        Ok(ContentTypeAction::Replace(rebuilt)) => {
                            changed = true;
                            if writer.write_event(Event::Empty(rebuilt)).is_err() {
                                record_malformed_xml(CT_PATH, "XML writer failure", collector);
                                return (Vec::new(), false);
                            }
                            continue;
                        }
                        Ok(ContentTypeAction::Keep) => {}
                        Err(err) => {
                            record_malformed_xml(CT_PATH, err, collector);
                            return (Vec::new(), false);
                        }
                    }
                }
                if writer.write_event(Event::Empty(e.into_owned())).is_err() {
                    record_malformed_xml(CT_PATH, "XML writer failure", collector);
                    return (Vec::new(), false);
                }
            }
            Ok(Event::End(e)) => {
                if skip_depth > 0 {
                    skip_depth -= 1;
                    continue;
                }
                let name = e.name().as_ref().to_string();
                if local_name_lower(&name) == "types" {
                    let prefix = name
                        .rsplit_once(':')
                        .map(|(prefix, _)| format!("{prefix}:"));
                    for part in replaced_drawings {
                        let mut entry = BytesStart::new(format!(
                            "{}Override",
                            prefix.clone().unwrap_or_default()
                        ));
                        entry.push_attribute(("PartName", format!("/{part}").as_str()));
                        entry.push_attribute(("ContentType", "image/png"));
                        changed = true;
                        if writer.write_event(Event::Empty(entry)).is_err() {
                            record_malformed_xml(CT_PATH, "XML writer failure", collector);
                            return (Vec::new(), false);
                        }
                    }
                }
                if writer.write_event(Event::End(e.into_owned())).is_err() {
                    record_malformed_xml(CT_PATH, "XML writer failure", collector);
                    return (Vec::new(), false);
                }
            }
            Ok(Event::GeneralRef(r)) => {
                if let Err(err) = resolve_xml_general_ref(&r) {
                    record_malformed_xml(CT_PATH, err, collector);
                    return (Vec::new(), false);
                }
                if skip_depth == 0
                    && writer
                        .write_event(Event::GeneralRef(r.into_owned()))
                        .is_err()
                {
                    record_malformed_xml(CT_PATH, "XML writer failure", collector);
                    return (Vec::new(), false);
                }
            }
            Ok(Event::DocType(_)) => {
                if handle_xml_doctype(CT_PATH, policy, collector) {
                    changed = true;
                }
            }
            Ok(Event::Eof) => break,
            Ok(ev) => {
                if skip_depth == 0 && writer.write_event(ev.into_owned()).is_err() {
                    record_malformed_xml(CT_PATH, "XML writer failure", collector);
                    return (Vec::new(), false);
                }
            }
            Err(err) => {
                record_malformed_xml(CT_PATH, err, collector);
                return (Vec::new(), false);
            }
        }
    }

    collector.object_count = collector.object_count.saturating_add(elem_count);

    if changed {
        (writer.into_inner().into_inner(), true)
    } else {
        (xml.as_bytes().to_vec(), false)
    }
}

fn clean_ooxml_filename_and_mime(
    filename: &str,
    has_word: bool,
    has_xl: bool,
    has_ppt: bool,
    strip_macro_ext: bool,
) -> (String, String, bool) {
    let renames: &[(&str, &str, &str)] = &[
        (
            ".docm",
            ".docx",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        ),
        (
            ".xlsm",
            ".xlsx",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        ),
        (
            ".pptm",
            ".pptx",
            "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        ),
        (
            ".dotm",
            ".dotx",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.template",
        ),
        (
            ".xltm",
            ".xltx",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.template",
        ),
        (
            ".ppsm",
            ".ppsx",
            "application/vnd.openxmlformats-officedocument.presentationml.slideshow",
        ),
        (
            ".potm",
            ".potx",
            "application/vnd.openxmlformats-officedocument.presentationml.template",
        ),
        (
            ".vsdm",
            ".vsdx",
            "application/vnd.ms-visio.drawing.main+xml",
        ),
        (
            ".vstm",
            ".vstx",
            "application/vnd.ms-visio.template.main+xml",
        ),
        (
            ".vssm",
            ".vssx",
            "application/vnd.ms-visio.stencil.main+xml",
        ),
    ];

    let lower = filename.to_ascii_lowercase();
    if strip_macro_ext {
        for &(from_ext, to_ext, mime) in renames {
            if lower.ends_with(from_ext) {
                let stem = &filename[..filename.len() - from_ext.len()];
                return (format!("{stem}{to_ext}"), mime.to_string(), true);
            }
        }
    }

    let mime = if has_word || lower.ends_with(".docx") || lower.ends_with(".docm") {
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    } else if lower.ends_with(".dotx") || lower.ends_with(".dotm") {
        "application/vnd.openxmlformats-officedocument.wordprocessingml.template"
    } else if has_xl || lower.ends_with(".xlsx") || lower.ends_with(".xlsm") {
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    } else if lower.ends_with(".xltx") || lower.ends_with(".xltm") {
        "application/vnd.openxmlformats-officedocument.spreadsheetml.template"
    } else if has_ppt || lower.ends_with(".pptx") || lower.ends_with(".pptm") {
        "application/vnd.openxmlformats-officedocument.presentationml.presentation"
    } else if lower.ends_with(".potx") || lower.ends_with(".potm") {
        "application/vnd.openxmlformats-officedocument.presentationml.template"
    } else if lower.ends_with(".ppsx") || lower.ends_with(".ppsm") {
        "application/vnd.openxmlformats-officedocument.presentationml.slideshow"
    } else if lower.ends_with(".vsdx") || lower.ends_with(".vsdm") {
        "application/vnd.ms-visio.drawing.main+xml"
    } else if lower.ends_with(".vstx") || lower.ends_with(".vstm") {
        "application/vnd.ms-visio.template.main+xml"
    } else if lower.ends_with(".vssx") || lower.ends_with(".vssm") {
        "application/vnd.ms-visio.stencil.main+xml"
    } else {
        "application/zip"
    };
    (filename.to_string(), mime.to_string(), false)
}

#[allow(clippy::too_many_arguments)]
#[allow(dead_code)]
pub(crate) fn protect_ooxml(
    bytes: &[u8],
    file_type: &str,
    original_filename: &str,
    safe_name: &str,
    original_sha256: &str,
    policy: &CdrPolicy,
    ooxml_depth: u32,
    started: Instant,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    let mut nested_packages = 0usize;
    let mut shared_uncompressed = 0u64;
    protect_ooxml_with_budget(
        bytes,
        file_type,
        original_filename,
        safe_name,
        original_sha256,
        policy,
        ooxml_depth,
        &mut nested_packages,
        &mut shared_uncompressed,
        started,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn protect_ooxml_with_budget(
    bytes: &[u8],
    file_type: &str,
    original_filename: &str,
    safe_name: &str,
    original_sha256: &str,
    policy: &CdrPolicy,
    ooxml_depth: u32,
    nested_packages: &mut usize,
    shared_uncompressed: &mut u64,
    started: Instant,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    let mut archive = match open_zip_validated(bytes) {
        Ok(a) => a,
        Err(reason) => {
            let mut collector = ReportCollector::new();
            collector.record_issue(
                2015,
                "OOXML-CORRUPT",
                "ooxml.structure",
                safe_name,
                format!("Rejected malformed or inconsistent OOXML ZIP container: {reason}"),
                "high",
                ProcessingResultCode::Rejected,
            );
            return (
                collector.into_report(
                    CdrOutcome::Disallowed,
                    policy,
                    "ooxml-cdr",
                    file_type,
                    original_filename,
                    safe_name.to_string(),
                    default_mime_for_type(file_type, safe_name),
                    bytes.len(),
                    0,
                    original_sha256,
                    String::new(),
                    "signature match",
                    started,
                    Vec::new(),
                    None,
                ),
                None,
            );
        }
    };

    let max_entries = policy.sys.max_object_count.min(MAX_OOXML_ENTRIES);
    if archive.len() > max_entries {
        let mut collector = ReportCollector::new();
        collector.object_count = archive.len();
        collector.record_issue(
            9004,
            "OOXML-ZIPBOMB",
            "ooxml.structure",
            safe_name,
            format!(
                "Rejected OOXML archive exceeding entry count limit ({} > {max_entries})",
                archive.len()
            ),
            "high",
            ProcessingResultCode::StructuralLimitExceeded,
        );
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "ooxml-cdr",
                file_type,
                original_filename,
                safe_name.to_string(),
                default_mime_for_type(file_type, safe_name),
                bytes.len(),
                0,
                original_sha256,
                String::new(),
                "signature match",
                started,
                Vec::new(),
                None,
            ),
            None,
        );
    }

    let mut collector = ReportCollector::new();
    collector.object_count = archive.len().max(1);
    if !bytes.starts_with(b"PK\x03\x04") {
        collector.record_remedy(
            2015,
            "OOXML-POLYGLOT",
            "ooxml.structure",
            safe_name,
            "Stripped leading polyglot/SFX stub before OOXML package",
            "high",
        );
    }
    if !archive.comment().is_empty() || zip_has_trailing_after_eocd(bytes) {
        collector.record_remedy(
            2015,
            "OOXML-POLYGLOT",
            "ooxml.structure",
            safe_name,
            "Stripped ZIP archive comment or trailing polyglot bytes from OOXML package",
            "high",
        );
    }
    let keeps_labels = policy.text.security_labels == PolicyAction::Allow;
    let mut removed_parts_lower: BTreeSet<String> = BTreeSet::new();
    let mut replaced_drawings: BTreeSet<String> = BTreeSet::new();
    let mut allowed_parts_lower: BTreeSet<String> = BTreeSet::new();
    let mut seen_names_lower: BTreeSet<String> = BTreeSet::new();
    let mut kept_entries: Vec<(String, Vec<u8>)> = Vec::new();
    let mut total_this_archive: u64 = 0;
    let mut total_rebuilt_bytes: u64 = 0;
    let mut has_word = false;
    let mut has_xl = false;
    let mut has_ppt = false;

    let max_total_bytes = largest_total(policy);
    let max_ratio = policy.sys.max_expansion_ratio;

    for i in 0..archive.len() {
        if is_timed_out(started, policy) {
            collector.record_issue(
                9005,
                "SYS-TIMEOUT",
                "sys.limits",
                safe_name,
                format!("OOXML CDR exceeded {}s timeout", policy.sys.timeout_secs),
                "high",
                ProcessingResultCode::TimeoutExceeded,
            );
            return (
                collector.into_report(
                    CdrOutcome::Disallowed,
                    policy,
                    "ooxml-cdr",
                    file_type,
                    original_filename,
                    safe_name.to_string(),
                    default_mime_for_type(file_type, safe_name),
                    bytes.len(),
                    0,
                    original_sha256,
                    String::new(),
                    "signature match",
                    started,
                    Vec::new(),
                    None,
                ),
                None,
            );
        }

        // Inspect raw ZIP header metadata FIRST without decompressing
        let (raw_name, is_dir, encrypted, unix_mode, declared_size, compressed_size) = {
            match archive.by_index_raw(i) {
                Ok(raw) => {
                    let name = match raw.name() {
                        Ok(n) => n.into_owned(),
                        Err(err) => {
                            collector.record_issue(
                                2015,
                                "OOXML-CORRUPT",
                                "ooxml.structure",
                                safe_name,
                                format!("Corrupt OOXML ZIP entry filename at index {i}: {err}"),
                                "high",
                                ProcessingResultCode::Rejected,
                            );
                            return (
                                collector.into_report(
                                    CdrOutcome::Disallowed,
                                    policy,
                                    "ooxml-cdr",
                                    file_type,
                                    original_filename,
                                    safe_name.to_string(),
                                    default_mime_for_type(file_type, safe_name),
                                    bytes.len(),
                                    0,
                                    original_sha256,
                                    String::new(),
                                    "signature match",
                                    started,
                                    Vec::new(),
                                    None,
                                ),
                                None,
                            );
                        }
                    };
                    (
                        name,
                        raw.is_dir(),
                        raw.encrypted(),
                        raw.unix_mode(),
                        raw.size(),
                        raw.compressed_size(),
                    )
                }
                Err(err) => {
                    collector.record_issue(
                        2015,
                        "OOXML-CORRUPT",
                        "ooxml.structure",
                        safe_name,
                        format!("Corrupt OOXML ZIP entry header at index {i}: {err}"),
                        "high",
                        ProcessingResultCode::Rejected,
                    );
                    return (
                        collector.into_report(
                            CdrOutcome::Disallowed,
                            policy,
                            "ooxml-cdr",
                            file_type,
                            original_filename,
                            safe_name.to_string(),
                            default_mime_for_type(file_type, safe_name),
                            bytes.len(),
                            0,
                            original_sha256,
                            String::new(),
                            "signature match",
                            started,
                            Vec::new(),
                            None,
                        ),
                        None,
                    );
                }
            }
        };

        if encrypted {
            collector.record_issue(
                2015,
                "OOXML-ENCRYPTED",
                "ooxml.structure",
                &raw_name,
                format!("Encrypted / password-protected OOXML entry '{raw_name}' blocked"),
                "high",
                ProcessingResultCode::PasswordProtectedDocument,
            );
            return (
                collector.into_report(
                    CdrOutcome::Disallowed,
                    policy,
                    "ooxml-cdr",
                    file_type,
                    original_filename,
                    safe_name.to_string(),
                    default_mime_for_type(file_type, safe_name),
                    bytes.len(),
                    0,
                    original_sha256,
                    String::new(),
                    "signature match",
                    started,
                    Vec::new(),
                    None,
                ),
                None,
            );
        }

        // Reject or strip Unix symlink entries (S_IFLNK = 0o120000)
        if (unix_mode.unwrap_or(0) & 0o170000) == 0o120000 {
            if policy.archive.unsafe_entry_paths == PolicyAction::Disallow {
                collector.record_issue(
                    2015,
                    "OOXML-SYMLINK",
                    "ooxml.structure",
                    &raw_name,
                    format!("Disallowed Unix symlink entry '{raw_name}' in OOXML package"),
                    "high",
                    ProcessingResultCode::BlockedByCdr,
                );
                return (
                    collector.into_report(
                        CdrOutcome::Disallowed,
                        policy,
                        "ooxml-cdr",
                        file_type,
                        original_filename,
                        safe_name.to_string(),
                        default_mime_for_type(file_type, safe_name),
                        bytes.len(),
                        0,
                        original_sha256,
                        String::new(),
                        "signature match",
                        started,
                        Vec::new(),
                        None,
                    ),
                    None,
                );
            }
            collector.record_remedy(
                2015,
                "OOXML-SYMLINK",
                "ooxml.structure",
                &raw_name,
                format!("Stripped Unix symlink entry '{raw_name}' from OOXML package"),
                "high",
            );
            removed_parts_lower.insert(raw_name.replace('\\', "/").to_ascii_lowercase());
            continue;
        }

        // Validate Zip Slip / non-canonical paths BEFORE skipping directory entries
        if is_zip_slip_path(&raw_name) {
            if policy.archive.unsafe_entry_paths == PolicyAction::Disallow {
                collector.record_issue(
                    2015,
                    "OOXML-ZIPSLIP",
                    "ooxml.structure",
                    &raw_name,
                    format!("Disallowed unsafe OOXML ZIP entry path '{raw_name}'"),
                    "high",
                    ProcessingResultCode::BlockedByCdr,
                );
                return (
                    collector.into_report(
                        CdrOutcome::Disallowed,
                        policy,
                        "ooxml-cdr",
                        file_type,
                        original_filename,
                        safe_name.to_string(),
                        default_mime_for_type(file_type, safe_name),
                        bytes.len(),
                        0,
                        original_sha256,
                        String::new(),
                        "signature match",
                        started,
                        Vec::new(),
                        None,
                    ),
                    None,
                );
            }
            collector.record_remedy(
                2015,
                "OOXML-ZIPSLIP",
                "ooxml.structure",
                &raw_name,
                "Stripped OOXML ZIP entry with path traversal, non-canonical, or absolute path",
                "high",
            );
            removed_parts_lower.insert(canonicalize_zip_rel_path(&raw_name));
            continue;
        }

        if is_dir {
            collector.modified = true;
            continue;
        }

        // Normalize internal backslashes (`\`) to `/` BEFORE allowlist and part classification
        // so paths like `word/activeX\activeX1.xml` or `word/sub\vbaProject.bin` cannot bypass rules.
        let name = if raw_name.contains('\\') {
            let norm = raw_name.replace('\\', "/");
            collector.record_remedy(
                2015,
                "OOXML-NORM-PATH",
                "ooxml.structure",
                &raw_name,
                format!("Normalized internal backslash OOXML entry path '{raw_name}' -> '{norm}'"),
                "high",
            );
            norm
        } else {
            raw_name
        };

        let name_lower = name.to_ascii_lowercase();
        if !seen_names_lower.insert(name_lower.clone()) {
            collector.record_remedy(
                2015,
                "OOXML-DUPENTRY",
                "ooxml.structure",
                &name,
                "Dropped duplicate OOXML ZIP entry name",
                "medium",
            );
            continue;
        }

        // The usual name. One with another name is caught below by its content type.
        if name_lower == "xl/workbook.bin" {
            refuse_binary_workbook(&mut collector, &name);
            return (
                collector.into_report(
                    CdrOutcome::Disallowed,
                    policy,
                    "ooxml-cdr",
                    file_type,
                    original_filename,
                    safe_name.to_string(),
                    default_mime_for_type(file_type, safe_name),
                    bytes.len(),
                    0,
                    original_sha256,
                    String::new(),
                    "signature match",
                    started,
                    Vec::new(),
                    None,
                ),
                None,
            );
        }

        // Enforce ECMA-376 part allow-list
        let is_label = name_lower == security_labels::LABEL_INFO && keeps_labels;
        if !is_ecma376_allowlisted_part(&name_lower) && !is_label {
            collector.record_remedy(
                2015,
                "OOXML-NONSPEC",
                "ooxml.structure",
                &name,
                format!("Dropped non-ECMA-376 unrecognised OOXML part '{name}'"),
                "medium",
            );
            removed_parts_lower.insert(name_lower);
            continue;
        }

        let max_stream_bytes = largest_part(policy, compressed_size.min(bytes.len() as u64));
        if declared_size > max_stream_bytes {
            collector.record_issue(
                9003,
                "OOXML-ZIPBOMB",
                "ooxml.structure",
                &name,
                format!(
                    "Aborted OOXML reconstruction: entry exceeds stream cap ({declared_size} > {max_stream_bytes})"
                ),
                "high",
                ProcessingResultCode::StructuralLimitExceeded,
            );
            return (
                collector.into_report(
                    CdrOutcome::Disallowed,
                    policy,
                    "ooxml-cdr",
                    file_type,
                    original_filename,
                    safe_name.to_string(),
                    default_mime_for_type(file_type, safe_name),
                    bytes.len(),
                    0,
                    original_sha256,
                    String::new(),
                    "signature match",
                    started,
                    Vec::new(),
                    None,
                ),
                None,
            );
        }
        if declared_size > MIN_EXPANSION_FLOOR_BYTES
            && (declared_size as f64 / compressed_size.max(1) as f64) > max_ratio
        {
            collector.record_issue(
                9003,
                "OOXML-ZIPBOMB",
                "ooxml.structure",
                &name,
                "Aborted OOXML reconstruction: decompression expansion ratio exceeded",
                "high",
                ProcessingResultCode::ExceededArchiveExpansionFactor,
            );
            return (
                collector.into_report(
                    CdrOutcome::Disallowed,
                    policy,
                    "ooxml-cdr",
                    file_type,
                    original_filename,
                    safe_name.to_string(),
                    default_mime_for_type(file_type, safe_name),
                    bytes.len(),
                    0,
                    original_sha256,
                    String::new(),
                    "signature match",
                    started,
                    Vec::new(),
                    None,
                ),
                None,
            );
        }
        if shared_uncompressed.saturating_add(declared_size) > max_total_bytes {
            collector.record_issue(
                9003,
                "OOXML-ZIPBOMB",
                "ooxml.structure",
                &name,
                "Aborted OOXML reconstruction: cumulative uncompressed byte limit exceeded",
                "high",
                ProcessingResultCode::ExceededArchiveSize,
            );
            return (
                collector.into_report(
                    CdrOutcome::Disallowed,
                    policy,
                    "ooxml-cdr",
                    file_type,
                    original_filename,
                    safe_name.to_string(),
                    default_mime_for_type(file_type, safe_name),
                    bytes.len(),
                    0,
                    original_sha256,
                    String::new(),
                    "signature match",
                    started,
                    Vec::new(),
                    None,
                ),
                None,
            );
        }

        let mut entry = match archive.by_index(i) {
            Ok(e) => e,
            Err(err) => {
                collector.record_issue(
                    2015,
                    "OOXML-CORRUPT",
                    "ooxml.structure",
                    &name,
                    format!("Corrupt or unsupported OOXML entry '{name}': {err}"),
                    "high",
                    ProcessingResultCode::Rejected,
                );
                return (
                    collector.into_report(
                        CdrOutcome::Disallowed,
                        policy,
                        "ooxml-cdr",
                        file_type,
                        original_filename,
                        safe_name.to_string(),
                        default_mime_for_type(file_type, safe_name),
                        bytes.len(),
                        0,
                        original_sha256,
                        String::new(),
                        "signature match",
                        started,
                        Vec::new(),
                        None,
                    ),
                    None,
                );
            }
        };

        let mut buf = Vec::new();
        let remaining_total = max_total_bytes.saturating_sub(*shared_uncompressed);
        let effective_cap = max_stream_bytes.min(remaining_total);
        let read_limit = effective_cap.saturating_add(1);
        if let Err(err) = entry.by_ref().take(read_limit).read_to_end(&mut buf) {
            collector.record_issue(
                2015,
                "OOXML-CORRUPT",
                "ooxml.structure",
                &name,
                format!("Failed to decompress OOXML entry '{name}': {err}"),
                "high",
                ProcessingResultCode::Rejected,
            );
            return (
                collector.into_report(
                    CdrOutcome::Disallowed,
                    policy,
                    "ooxml-cdr",
                    file_type,
                    original_filename,
                    safe_name.to_string(),
                    default_mime_for_type(file_type, safe_name),
                    bytes.len(),
                    0,
                    original_sha256,
                    String::new(),
                    "signature match",
                    started,
                    Vec::new(),
                    None,
                ),
                None,
            );
        }
        let actual_size = buf.len() as u64;
        if actual_size > max_stream_bytes
            || shared_uncompressed.saturating_add(actual_size) > max_total_bytes
        {
            let rc = if actual_size > max_stream_bytes {
                ProcessingResultCode::StructuralLimitExceeded
            } else {
                ProcessingResultCode::ExceededArchiveSize
            };
            collector.record_issue(
                9003,
                "OOXML-ZIPBOMB",
                "ooxml.structure",
                &name,
                "Aborted OOXML reconstruction: uncompressed stream limit exceeded",
                "high",
                rc,
            );
            return (
                collector.into_report(
                    CdrOutcome::Disallowed,
                    policy,
                    "ooxml-cdr",
                    file_type,
                    original_filename,
                    safe_name.to_string(),
                    default_mime_for_type(file_type, safe_name),
                    bytes.len(),
                    0,
                    original_sha256,
                    String::new(),
                    "signature match",
                    started,
                    Vec::new(),
                    None,
                ),
                None,
            );
        }
        if actual_size > MIN_EXPANSION_FLOOR_BYTES
            && (actual_size as f64 / compressed_size.max(1) as f64) > max_ratio
        {
            collector.record_issue(
                9003,
                "OOXML-ZIPBOMB",
                "ooxml.structure",
                &name,
                "Aborted OOXML reconstruction: actual decompression expansion ratio exceeded",
                "high",
                ProcessingResultCode::ExceededArchiveExpansionFactor,
            );
            return (
                collector.into_report(
                    CdrOutcome::Disallowed,
                    policy,
                    "ooxml-cdr",
                    file_type,
                    original_filename,
                    safe_name.to_string(),
                    default_mime_for_type(file_type, safe_name),
                    bytes.len(),
                    0,
                    original_sha256,
                    String::new(),
                    "signature match",
                    started,
                    Vec::new(),
                    None,
                ),
                None,
            );
        }
        *shared_uncompressed = shared_uncompressed.saturating_add(actual_size);
        total_this_archive = total_this_archive.saturating_add(actual_size);
        if total_this_archive > MIN_EXPANSION_FLOOR_BYTES
            && (total_this_archive as f64 / bytes.len().max(1) as f64) > max_ratio
        {
            collector.record_issue(
                9003,
                "OOXML-ZIPBOMB",
                "ooxml.structure",
                &name,
                "Aborted OOXML reconstruction: aggregate archive decompression ratio exceeded",
                "high",
                ProcessingResultCode::ExceededArchiveExpansionFactor,
            );
            return (
                collector.into_report(
                    CdrOutcome::Disallowed,
                    policy,
                    "ooxml-cdr",
                    file_type,
                    original_filename,
                    safe_name.to_string(),
                    default_mime_for_type(file_type, safe_name),
                    bytes.len(),
                    0,
                    original_sha256,
                    String::new(),
                    "signature match",
                    started,
                    Vec::new(),
                    None,
                ),
                None,
            );
        }

        if name_lower.starts_with("word/") {
            has_word = true;
        } else if name_lower.starts_with("xl/") {
            has_xl = true;
        } else if name_lower.starts_with("ppt/") {
            has_ppt = true;
        }

        // How a file has to be handled is written next to properties that do not stay.
        let labels = if keeps_labels {
            security_labels::only_labels(&name_lower, &decode_xml_bytes(&buf).0)
        } else {
            None
        };
        // Classify macro / ActiveX parts BEFORE media handling so active parts cannot hide under `*/media/`
        let mut already_classified = labels.is_some();
        if let Some(labels) = labels {
            if labels.as_bytes() != buf {
                collector.apply(
                    PolicyAction::Sanitise,
                    OoxmlRuleKind::Metadata.item_id(),
                    "OOXML-META",
                    OoxmlRuleKind::Metadata.category(),
                    &name,
                    "Everything but the security label, which was written again",
                    "low",
                );
                buf = labels.into_bytes();
            }
        } else if is_label {
            collector.record_remedy(
                2015,
                "OOXML-NONSPEC",
                "ooxml.structure",
                &name,
                "Dropped a part for security labels that has none",
                "low",
            );
            removed_parts_lower.insert(name_lower);
            continue;
        }
        if is_macro_or_activex_path(&name_lower) {
            if let Some((rule, code, sev, desc)) = classify_ooxml_part(&name_lower, &buf) {
                already_classified = true;
                if collector.apply(
                    rule.action(policy),
                    rule.item_id(),
                    code,
                    rule.category(),
                    &name,
                    desc,
                    sev,
                ) {
                    removed_parts_lower.insert(name_lower);
                    continue;
                }
                if rule.action(policy) == PolicyAction::Allow {
                    allowed_parts_lower.insert(name_lower.clone());
                }
            }
        }

        // Embedded files / OLE objects (`2003`, with OOXML recursion up to depth 9 -> `2016`/`2017`)
        let fname = name_lower.rsplit('/').next().unwrap_or(&name_lower);
        if name_lower.contains("/embeddings/")
            || name_lower.starts_with("embeddings/")
            || fname.starts_with("oleobject")
        {
            let is_embedded_ooxml = looks_like_zip(&buf) && zip_contains_content_types(&buf);
            if is_embedded_ooxml {
                if policy.ooxml.embedded_files == PolicyAction::Disallow {
                    collector.apply(
                        PolicyAction::Disallow,
                        2003,
                        "OOXML-OLE",
                        OoxmlRuleKind::EmbeddedFiles.category(),
                        &name,
                        "Embedded OOXML package disallowed by policy",
                        "high",
                    );
                    continue;
                }
                *nested_packages = nested_packages.saturating_add(1);
                if ooxml_depth >= MAX_OOXML_EMBED_DEPTH
                    || *nested_packages > MAX_OOXML_NESTED_PACKAGES
                {
                    collector.record_issue(
                        2017,
                        "OOXML-MAXDEPTH",
                        "ooxml.structure",
                        &name,
                        format!(
                            "Embedded OOXML recursion depth or package count exceeded limit (depth={ooxml_depth}, count={})",
                            *nested_packages
                        ),
                        "high",
                        ProcessingResultCode::ExceededArchiveDepth,
                    );
                    continue;
                }
                let child_sha = sha256_hex(&buf);
                let (child_rep, child_bytes) = protect_ooxml_with_budget(
                    &buf,
                    "document/office/unknown",
                    &name,
                    fname,
                    &child_sha,
                    policy,
                    ooxml_depth + 1,
                    nested_packages,
                    shared_uncompressed,
                    started,
                );
                match child_rep.outcome {
                    CdrOutcome::Disallowed => {
                        collector.disallowed = true;
                        if collector.result_code_override.is_none() {
                            collector.result_code_override =
                                Some(ProcessingResultCode::BlockedByCdr);
                        }
                        for mut it in child_rep.issue_items {
                            it.location = format!("{name}::{}", it.location);
                            collector.push_issue_item(it);
                        }
                        continue;
                    }
                    CdrOutcome::Sanitised => {
                        collector.modified = true;
                        collector.push_sanitisation_item(make_item(
                            2016,
                            "OOXML-EMBED-RECURSE",
                            OoxmlRuleKind::EmbeddedFiles.category(),
                            &name,
                            format!(
                                "Recursively sanitised embedded OOXML package at depth {}",
                                ooxml_depth + 1
                            ),
                            "medium",
                            "sanitised",
                            1,
                        ));
                        for mut it in child_rep.sanitisation_items {
                            it.location = format!("{name}::{}", it.location);
                            collector.push_sanitisation_item(it);
                        }
                        for mut it in child_rep.remedy_items {
                            it.location = format!("{name}::{}", it.location);
                            collector.push_remedy_item(it);
                        }
                        let out_child = child_bytes.unwrap_or(buf);
                        total_rebuilt_bytes =
                            total_rebuilt_bytes.saturating_add(out_child.len() as u64);
                        if total_rebuilt_bytes > max_total_bytes {
                            collector.record_issue(
                                9003,
                                "OOXML-ZIPBOMB",
                                "ooxml.structure",
                                &name,
                                "Aborted OOXML reconstruction: rebuilt output byte budget exceeded",
                                "high",
                                ProcessingResultCode::ExceededArchiveSize,
                            );
                            break;
                        }
                        kept_entries.push((name, out_child));
                        continue;
                    }
                    CdrOutcome::Clean => {
                        if policy.ooxml.embedded_files == PolicyAction::Allow {
                            collector.apply(
                                PolicyAction::Allow,
                                2016,
                                "OOXML-EMBED-RECURSE",
                                OoxmlRuleKind::EmbeddedFiles.category(),
                                &name,
                                "Allowed clean embedded OOXML package",
                                "low",
                            );
                        }
                        let out_child = child_bytes.unwrap_or(buf);
                        total_rebuilt_bytes =
                            total_rebuilt_bytes.saturating_add(out_child.len() as u64);
                        if total_rebuilt_bytes > max_total_bytes {
                            collector.record_issue(
                                9003,
                                "OOXML-ZIPBOMB",
                                "ooxml.structure",
                                &name,
                                "Aborted OOXML reconstruction: rebuilt output byte budget exceeded",
                                "high",
                                ProcessingResultCode::ExceededArchiveSize,
                            );
                            break;
                        }
                        kept_entries.push((name, out_child));
                        continue;
                    }
                    CdrOutcome::Unsupported => {
                        collector.record_remedy(
                            2003,
                            "OOXML-OLE",
                            OoxmlRuleKind::EmbeddedFiles.category(),
                            &name,
                            "Stripped unsupported embedded OOXML package",
                            "high",
                        );
                        removed_parts_lower.insert(name_lower);
                        continue;
                    }
                }
            } else {
                if collector.apply(
                    policy.ooxml.embedded_files,
                    2003,
                    "OOXML-OLE",
                    OoxmlRuleKind::EmbeddedFiles.category(),
                    &name,
                    "Embedded OLE object / package",
                    "high",
                ) {
                    removed_parts_lower.insert(name_lower);
                    continue;
                }
                total_rebuilt_bytes = total_rebuilt_bytes.saturating_add(buf.len() as u64);
                if total_rebuilt_bytes > max_total_bytes {
                    collector.record_issue(
                        9003,
                        "OOXML-ZIPBOMB",
                        "ooxml.structure",
                        &name,
                        "Aborted OOXML reconstruction: rebuilt output byte budget exceeded",
                        "high",
                        ProcessingResultCode::ExceededArchiveSize,
                    );
                    break;
                }
                kept_entries.push((name, buf));
                continue;
            }
        }

        // Embedded media images (`2014`)
        if name_lower.contains("/media/") || name_lower.starts_with("media/") {
            match policy.ooxml.embedded_images {
                PolicyAction::Disallow => {
                    collector.apply(
                        PolicyAction::Disallow,
                        2014,
                        "OOXML-IMAGE",
                        OoxmlRuleKind::EmbeddedImages.category(),
                        &name,
                        "Embedded OOXML image disallowed by policy",
                        "medium",
                    );
                    continue;
                }
                PolicyAction::Sanitise => {
                    collector.apply(
                        PolicyAction::Sanitise,
                        2014,
                        "OOXML-IMAGE",
                        OoxmlRuleKind::EmbeddedImages.category(),
                        &name,
                        "Stripped embedded OOXML media image",
                        "medium",
                    );
                    removed_parts_lower.insert(name_lower);
                    continue;
                }
                PolicyAction::Allow => {
                    if let Some((img_fmt, det)) = detect_image_format(&buf, "") {
                        let img_sha = sha256_hex(&buf);
                        let (img_rep, img_out) = protect_image(
                            &buf,
                            img_fmt,
                            det,
                            img_fmt.mime(),
                            &name,
                            &name,
                            &img_sha,
                            policy,
                            started,
                        );
                        collector.note_allowed_qr_codes(&img_rep, &name);
                        match img_rep.outcome {
                            CdrOutcome::Disallowed => {
                                collector.record_issue(
                                    2014,
                                    "OOXML-IMAGE",
                                    OoxmlRuleKind::EmbeddedImages.category(),
                                    &name,
                                    format!("Embedded image '{name}' failed image CDR validation"),
                                    "high",
                                    ProcessingResultCode::BlockedByCdr,
                                );
                                for mut it in img_rep.issue_items {
                                    it.location = format!("{name}::{}", it.location);
                                    collector.push_issue_item(it);
                                }
                                continue;
                            }
                            CdrOutcome::Sanitised => {
                                collector.modified = true;
                                for mut it in img_rep.sanitisation_items {
                                    it.location = format!("{name}::{}", it.location);
                                    collector.push_sanitisation_item(it);
                                }
                                for mut it in img_rep.remedy_items {
                                    it.location = format!("{name}::{}", it.location);
                                    collector.push_remedy_item(it);
                                }
                                collector.apply(
                                    PolicyAction::Allow,
                                    2014,
                                    "OOXML-IMAGE",
                                    OoxmlRuleKind::EmbeddedImages.category(),
                                    &name,
                                    "Allowed embedded OOXML image (cleanly re-encoded via image-cdr)",
                                    "medium",
                                );
                                let out_img = img_out.unwrap_or(buf);
                                total_rebuilt_bytes =
                                    total_rebuilt_bytes.saturating_add(out_img.len() as u64);
                                if total_rebuilt_bytes > max_total_bytes {
                                    collector.record_issue(
                                        9003,
                                        "OOXML-ZIPBOMB",
                                        "ooxml.structure",
                                        &name,
                                        "Aborted OOXML reconstruction: rebuilt image output exceeded byte budget",
                                        "high",
                                        ProcessingResultCode::ExceededArchiveSize,
                                    );
                                    break;
                                }
                                kept_entries.push((name, out_img));
                                continue;
                            }
                            CdrOutcome::Clean => {
                                collector.apply(
                                    PolicyAction::Allow,
                                    2014,
                                    "OOXML-IMAGE",
                                    OoxmlRuleKind::EmbeddedImages.category(),
                                    &name,
                                    "Allowed clean embedded OOXML image",
                                    "low",
                                );
                                let out_img = img_out.unwrap_or(buf);
                                total_rebuilt_bytes =
                                    total_rebuilt_bytes.saturating_add(out_img.len() as u64);
                                if total_rebuilt_bytes > max_total_bytes {
                                    collector.record_issue(
                                        9003,
                                        "OOXML-ZIPBOMB",
                                        "ooxml.structure",
                                        &name,
                                        "Aborted OOXML reconstruction: rebuilt image output exceeded byte budget",
                                        "high",
                                        ProcessingResultCode::ExceededArchiveSize,
                                    );
                                    break;
                                }
                                kept_entries.push((name, out_img));
                                continue;
                            }
                            CdrOutcome::Unsupported => {
                                collector.record_remedy(
                                    2014,
                                    "OOXML-IMAGE",
                                    OoxmlRuleKind::EmbeddedImages.category(),
                                    &name,
                                    format!("Stripped unsupported embedded image '{name}'"),
                                    "medium",
                                );
                                removed_parts_lower.insert(name_lower);
                                continue;
                            }
                        }
                    } else if name_lower.ends_with(".svg")
                        || looks_like_svg(&buf)
                        || name_lower.ends_with(".html")
                        || name_lower.ends_with(".htm")
                        || looks_like_html(&buf)
                    {
                        let is_svg = name_lower.ends_with(".svg") || looks_like_svg(&buf);
                        let media_ft = if is_svg { "image/svg" } else { "code/html" };
                        let media_sha = sha256_hex(&buf);
                        let (svg_rep, svg_out) = protect_html_svg(
                            &buf,
                            media_ft,
                            &name,
                            &name,
                            &media_sha,
                            is_svg,
                            "content heuristic",
                            policy,
                            started,
                        );
                        match svg_rep.outcome {
                            CdrOutcome::Disallowed => {
                                collector.record_issue(
                                    2014,
                                    "OOXML-IMAGE",
                                    OoxmlRuleKind::EmbeddedImages.category(),
                                    &name,
                                    format!(
                                        "Embedded SVG/HTML media part '{name}' disallowed by policy"
                                    ),
                                    "high",
                                    ProcessingResultCode::BlockedByCdr,
                                );
                                for mut it in svg_rep.issue_items {
                                    it.location = format!("{name}::{}", it.location);
                                    collector.push_issue_item(it);
                                }
                                continue;
                            }
                            CdrOutcome::Sanitised => {
                                collector.modified = true;
                                for mut it in svg_rep.sanitisation_items {
                                    it.location = format!("{name}::{}", it.location);
                                    collector.push_sanitisation_item(it);
                                }
                                for mut it in svg_rep.remedy_items {
                                    it.location = format!("{name}::{}", it.location);
                                    collector.push_remedy_item(it);
                                }
                                let out_svg = svg_out.unwrap_or(buf);
                                total_rebuilt_bytes =
                                    total_rebuilt_bytes.saturating_add(out_svg.len() as u64);
                                if total_rebuilt_bytes > max_total_bytes {
                                    collector.record_issue(
                                        9003,
                                        "OOXML-ZIPBOMB",
                                        "ooxml.structure",
                                        &name,
                                        "Aborted OOXML reconstruction: rebuilt output byte budget exceeded",
                                        "high",
                                        ProcessingResultCode::ExceededArchiveSize,
                                    );
                                    break;
                                }
                                kept_entries.push((name, out_svg));
                                continue;
                            }
                            CdrOutcome::Clean => {
                                let out_svg = svg_out.unwrap_or(buf);
                                total_rebuilt_bytes =
                                    total_rebuilt_bytes.saturating_add(out_svg.len() as u64);
                                kept_entries.push((name, out_svg));
                                continue;
                            }
                            CdrOutcome::Unsupported => {
                                collector.record_remedy(
                                    2014,
                                    "OOXML-IMAGE",
                                    OoxmlRuleKind::EmbeddedImages.category(),
                                    &name,
                                    format!("Stripped unsupported media part '{name}'"),
                                    "medium",
                                );
                                removed_parts_lower.insert(name_lower);
                                continue;
                            }
                        }
                    } else if let Some(recording) =
                        media::protect_part(&buf, &name, policy, started, &mut collector)
                    {
                        let Some(recording) = recording else {
                            removed_parts_lower.insert(name_lower);
                            continue;
                        };
                        total_rebuilt_bytes =
                            total_rebuilt_bytes.saturating_add(recording.len() as u64);
                        kept_entries.push((name, recording));
                        continue;
                    } else {
                        // Never pass unrecognized non-raster/non-SVG binaries in `*/media/` through raw
                        if policy.ooxml.embedded_files == PolicyAction::Disallow {
                            collector.record_issue(
                                2014,
                                "OOXML-IMAGE",
                                OoxmlRuleKind::EmbeddedImages.category(),
                                &name,
                                format!(
                                    "Disallowed unrecognized non-raster OOXML media part '{name}'"
                                ),
                                "high",
                                ProcessingResultCode::BlockedByCdr,
                            );
                            continue;
                        }
                        if is_vector_drawing(&name_lower, &buf) {
                            collector.record_remedy(
                                2014,
                                "OOXML-IMAGE",
                                OoxmlRuleKind::EmbeddedImages.category(),
                                &name,
                                format!(
                                    "Replaced the drawing '{name}', which cannot be rebuilt, with a note"
                                ),
                                "medium",
                            );
                            replaced_drawings.insert(name.clone());
                            kept_entries.push((name, DRAWING_REMOVED.to_vec()));
                            continue;
                        }
                        collector.record_remedy(
                            2014,
                            "OOXML-IMAGE",
                            OoxmlRuleKind::EmbeddedImages.category(),
                            &name,
                            format!("Stripped unrecognized non-raster OOXML media part '{name}'"),
                            "high",
                        );
                        removed_parts_lower.insert(name_lower);
                        continue;
                    }
                }
            }
        }

        if !already_classified {
            if let Some((rule, code, sev, desc)) = classify_ooxml_part(&name_lower, &buf) {
                if collector.apply(
                    rule.action(policy),
                    rule.item_id(),
                    code,
                    rule.category(),
                    &name,
                    desc,
                    sev,
                ) {
                    removed_parts_lower.insert(name_lower);
                    continue;
                }
                if rule.action(policy) == PolicyAction::Allow {
                    allowed_parts_lower.insert(name_lower.clone());
                }
            }
        }

        total_rebuilt_bytes = total_rebuilt_bytes.saturating_add(buf.len() as u64);
        if total_rebuilt_bytes > max_total_bytes {
            collector.record_issue(
                9003,
                "OOXML-ZIPBOMB",
                "ooxml.structure",
                &name,
                "Aborted OOXML reconstruction: rebuilt output byte budget exceeded",
                "high",
                ProcessingResultCode::ExceededArchiveSize,
            );
            break;
        }
        kept_entries.push((name, buf));
    }

    // Parse `[Content_Types].xml` BEFORE Pass 2 so every part is classified by canonicalized OPC
    // path AND media type (defeating `.dat`/`.vml`/altChunk extension bypasses).
    let ct_map = if !collector.disallowed {
        let ct_bytes = kept_entries
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case("[Content_Types].xml"))
            .map(|(_, d)| d.as_slice());
        match ct_bytes {
            Some(raw_ct) => {
                let (ct_text, _) = decode_xml_bytes(raw_ct);
                match parse_content_types_map(&ct_text) {
                    Ok(m) => m,
                    Err(err) => {
                        record_malformed_xml("[Content_Types].xml", err, &mut collector);
                        ContentTypeMap::default()
                    }
                }
            }
            None => {
                collector.record_issue(
                    2015,
                    "OOXML-CORRUPT",
                    "ooxml.structure",
                    safe_name,
                    "Missing required [Content_Types].xml part in OOXML package",
                    "high",
                    ProcessingResultCode::Rejected,
                );
                ContentTypeMap::default()
            }
        }
    } else {
        ContentTypeMap::default()
    };

    let mut declared_types = ct_map.defaults.values().chain(ct_map.overrides.values());
    if declared_types.any(|ct| ct.to_ascii_lowercase().contains("ms-excel.sheet.binary")) {
        refuse_binary_workbook(&mut collector, safe_name);
    }

    // Pre-Pass-2 filter: enforce Content_Types classification, altChunk stripping, and drop
    // unrecognized non-XML binary parts outside media/embeddings/fonts BEFORE rewriting `.rels`
    // and `[Content_Types].xml` so all dangling references are cleanly pruned.
    let mut filtered_entries: Vec<(String, Vec<u8>)> = Vec::with_capacity(kept_entries.len());
    if !collector.disallowed {
        for (name, data) in kept_entries {
            if collector.disallowed {
                break;
            }
            if is_timed_out(started, policy) {
                collector.record_issue(
                    9005,
                    "SYS-TIMEOUT",
                    "sys.limits",
                    &name,
                    format!("OOXML CDR exceeded {}s timeout", policy.sys.timeout_secs),
                    "high",
                    ProcessingResultCode::TimeoutExceeded,
                );
                break;
            }
            let lower = name.to_ascii_lowercase();
            if lower == "[content_types].xml" || lower.ends_with(".rels") {
                filtered_entries.push((name, data));
                continue;
            }

            let resolved_ct = ct_map.resolve(&lower);
            if !allowed_parts_lower.contains(&lower) {
                if let Some(ct) = resolved_ct {
                    if let Some((rule, code, sev)) = classify_bad_content_type(ct) {
                        if collector.apply(
                            rule.action(policy),
                            rule.item_id(),
                            code,
                            rule.category(),
                            &name,
                            format!("OOXML part '{name}' classified by Content_Types ({ct})"),
                            sev,
                        ) {
                            removed_parts_lower.insert(lower);
                            continue;
                        }
                        if collector.disallowed {
                            break;
                        }
                        if rule.action(policy) == PolicyAction::Allow {
                            allowed_parts_lower.insert(lower.clone());
                        }
                    }
                }
            }

            // Strip or disallow Word altChunk / HTML / MHTML / RTF embedded document payloads
            if is_altchunk_or_active_foreign_part(&lower, resolved_ct) {
                if collector.apply(
                    policy.ooxml.embedded_files,
                    2003,
                    "OOXML-OLE",
                    OoxmlRuleKind::EmbeddedFiles.category(),
                    &name,
                    format!("Embedded altChunk/foreign active OOXML part '{name}'"),
                    "high",
                ) {
                    removed_parts_lower.insert(lower);
                    continue;
                }
                if collector.disallowed {
                    break;
                }
                // Even if `embedded_files == Allow`, sanitize HTML/SVG altChunks rather than passing raw
                if lower.ends_with(".htm")
                    || lower.ends_with(".html")
                    || looks_like_html(&data)
                    || looks_like_svg(&data)
                {
                    // Text with an `<svg>` element inside a page still has to be cleaned as HTML.
                    let is_svg = looks_like_svg(&data)
                        && !looks_like_html(&data)
                        && !lower.ends_with(".htm")
                        && !lower.ends_with(".html");
                    let f_sha = sha256_hex(&data);
                    let (h_rep, h_out) = protect_html_svg(
                        &data,
                        if is_svg { "image/svg" } else { "code/html" },
                        &name,
                        &name,
                        &f_sha,
                        is_svg,
                        "content heuristic",
                        policy,
                        started,
                    );
                    if h_rep.outcome == CdrOutcome::Disallowed {
                        collector.record_issue(
                            2003,
                            "OOXML-OLE",
                            OoxmlRuleKind::EmbeddedFiles.category(),
                            &name,
                            format!("Embedded HTML/SVG altChunk '{name}' disallowed by policy"),
                            "high",
                            ProcessingResultCode::BlockedByCdr,
                        );
                        break;
                    }
                    if h_rep.outcome == CdrOutcome::Sanitised {
                        collector.modified = true;
                        filtered_entries.push((name, h_out.unwrap_or(data)));
                        continue;
                    }
                }
                filtered_entries.push((name, data));
                continue;
            }

            let is_media = lower.contains("/media/") || lower.starts_with("media/");
            let is_embed = lower.contains("/embeddings/")
                || lower.starts_with("embeddings/")
                || lower
                    .rsplit('/')
                    .next()
                    .unwrap_or(&lower)
                    .starts_with("oleobject");
            let is_font = lower.contains("/fonts/")
                || lower.starts_with("fonts/")
                || lower.ends_with(".odttf")
                || lower.ends_with(".ttf")
                || lower.ends_with(".otf")
                || lower.ends_with(".woff");
            let is_xml = is_xml_like_ooxml_part(&lower, resolved_ct, &data);

            // Drop unrecognized non-XML binary parts (e.g. `.dat`, `.bin`, `.exe`) not handled above
            if !is_xml
                && !is_media
                && !is_embed
                && !is_font
                && !allowed_parts_lower.contains(&lower)
            {
                collector.record_remedy(
                    2015,
                    "OOXML-NONSPEC",
                    "ooxml.structure",
                    &name,
                    format!("Dropped unrecognized non-XML OOXML part '{name}'"),
                    "medium",
                );
                removed_parts_lower.insert(lower);
                continue;
            }

            filtered_entries.push((name, data));
        }
    }

    // Second pass (2a): rewrite `*.rels` parts FIRST so stripped relationship IDs (e.g. `rId2`
    // for a stripped external hyperlink) are known before rewriting owning XML parts (2b),
    // while preserving the original ZIP entry order for strict Pass-2 / Allow-policy byte stability.
    let entry_count = filtered_entries.len();
    let mut final_slots: Vec<Option<(String, Vec<u8>)>> = vec![None; entry_count];
    let mut non_rels_entries: Vec<(usize, String, Vec<u8>)> = Vec::with_capacity(entry_count);
    let mut removed_rels_by_part: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for (idx, (name, data)) in filtered_entries.into_iter().enumerate() {
        if collector.disallowed {
            break;
        }
        let lower = name.to_ascii_lowercase();
        let resolved_ct = ct_map.resolve(&lower);
        let ct_is_rels = resolved_ct.is_some_and(|c| c.contains("relationships+xml"));
        if lower.ends_with(".rels") || ct_is_rels {
            if is_timed_out(started, policy) {
                collector.record_issue(
                    9005,
                    "SYS-TIMEOUT",
                    "sys.limits",
                    &name,
                    format!("OOXML CDR exceeded {}s timeout", policy.sys.timeout_secs),
                    "high",
                    ProcessingResultCode::TimeoutExceeded,
                );
                break;
            }
            if let Err(why) = crate::xml_text::check_xml_part(&data) {
                record_malformed_xml(&name, why, &mut collector);
                break;
            }
            let (text, was_utf16) = decode_xml_bytes(&data);
            if was_utf16 {
                collector.modified = true;
            }
            let mut stripped_ids = BTreeSet::new();
            let (rewritten, changed) = rewrite_ooxml_rels(
                &name,
                &text,
                &removed_parts_lower,
                &mut stripped_ids,
                policy,
                started,
                &mut collector,
            );
            if !stripped_ids.is_empty() {
                if let Some(owner) = owner_part_for_rels_path(&lower) {
                    removed_rels_by_part
                        .entry(owner)
                        .or_default()
                        .extend(stripped_ids);
                }
            }
            if changed || was_utf16 {
                final_slots[idx] = Some((name, rewritten));
            } else {
                final_slots[idx] = Some((name, data));
            }
        } else {
            non_rels_entries.push((idx, name, data));
        }
    }

    // Second pass (2b): rewrite Office XML / VML / metadata parts and [Content_Types].xml
    for (idx, name, data) in non_rels_entries {
        if collector.disallowed {
            break;
        }
        if is_timed_out(started, policy) {
            collector.record_issue(
                9005,
                "SYS-TIMEOUT",
                "sys.limits",
                &name,
                format!("OOXML CDR exceeded {}s timeout", policy.sys.timeout_secs),
                "high",
                ProcessingResultCode::TimeoutExceeded,
            );
            break;
        }
        let lower = name.to_ascii_lowercase();
        let resolved_ct = ct_map.resolve(&lower);
        let ct_is_core = resolved_ct.is_some_and(|c| c.contains("core-properties+xml"));
        let ct_is_app = resolved_ct.is_some_and(|c| c.contains("extended-properties+xml"));
        if is_xml_like_ooxml_part(&lower, resolved_ct, &data) {
            if let Err(why) = crate::xml_text::check_xml_part(&data) {
                record_malformed_xml(&name, why, &mut collector);
                break;
            }
        }

        if lower == "[content_types].xml" {
            let (text, was_utf16) = decode_xml_bytes(&data);
            if was_utf16 {
                collector.modified = true;
            }
            let (rewritten, changed) = rewrite_ooxml_content_types(
                &text,
                &removed_parts_lower,
                &replaced_drawings,
                policy,
                started,
                &mut collector,
            );
            if changed || was_utf16 {
                final_slots[idx] = Some((name, rewritten));
            } else {
                final_slots[idx] = Some((name, data));
            }
        } else if lower == "docprops/core.xml" || ct_is_core {
            let (text, was_utf16) = decode_xml_bytes(&data);
            if was_utf16 {
                collector.modified = true;
            }
            let (rewritten, changed) = scrub_ooxml_metadata_xml(
                &name,
                &text,
                CORE_METADATA_FIELDS,
                policy,
                started,
                &mut collector,
            );
            if changed || was_utf16 {
                final_slots[idx] = Some((name, rewritten));
            } else {
                final_slots[idx] = Some((name, data));
            }
        } else if lower == "docprops/app.xml" || ct_is_app {
            let (text, was_utf16) = decode_xml_bytes(&data);
            if was_utf16 {
                collector.modified = true;
            }
            let (rewritten, changed) = scrub_ooxml_metadata_xml(
                &name,
                &text,
                APP_METADATA_FIELDS,
                policy,
                started,
                &mut collector,
            );
            if changed || was_utf16 {
                final_slots[idx] = Some((name, rewritten));
            } else {
                final_slots[idx] = Some((name, data));
            }
        } else if is_xml_like_ooxml_part(&lower, resolved_ct, &data) {
            let (text, was_utf16) = decode_xml_bytes(&data);
            if was_utf16 {
                collector.modified = true;
            }
            let part_removed_rels = removed_rels_by_part.get(&lower);
            let (rewritten, changed) = rewrite_ooxml_xml_part(
                &name,
                &text,
                resolved_ct,
                part_removed_rels,
                policy,
                started,
                &mut collector,
            );
            if changed || was_utf16 {
                final_slots[idx] = Some((name, rewritten));
            } else {
                final_slots[idx] = Some((name, data));
            }
        } else {
            final_slots[idx] = Some((name, data));
        }
    }
    let final_entries: Vec<(String, Vec<u8>)> = final_slots.into_iter().flatten().collect();

    collector.push_content_item(make_item(
        2015,
        "OOXML-PARTS",
        "ooxml.structure",
        safe_name,
        format!(
            "Inspected OOXML container ({} kept part(s), {} removed part(s))",
            final_entries.len(),
            removed_parts_lower.len()
        ),
        "low",
        "inspected",
        final_entries.len() as u32,
    ));

    let strip_macro_ext = policy.ooxml.macros == PolicyAction::Sanitise;
    let (sanitized_filename, mime, renamed) =
        clean_ooxml_filename_and_mime(safe_name, has_word, has_xl, has_ppt, strip_macro_ext);
    if renamed {
        collector.modified = true;
    }

    if collector.disallowed {
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "ooxml-cdr",
                file_type,
                original_filename,
                safe_name.to_string(),
                mime,
                bytes.len(),
                0,
                original_sha256,
                String::new(),
                "signature match",
                started,
                Vec::new(),
                None,
            ),
            None,
        );
    }

    // Always canonically rebuild the OOXML ZIP container via `ZipWriter` — never return raw input
    // bytes verbatim (eliminates hidden comments, trailing polyglots, and inter-entry gaps).
    let mut out_cursor = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut out_cursor);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for (name, data) in &final_entries {
            if zw.start_file(name, opts).is_err() || zw.write_all(data).is_err() {
                collector.record_issue(
                    2015,
                    "OOXML-CORRUPT",
                    "ooxml.structure",
                    name,
                    format!("Failed to write rebuilt OOXML entry '{name}'"),
                    "high",
                    ProcessingResultCode::Rejected,
                );
                return (
                    collector.into_report(
                        CdrOutcome::Disallowed,
                        policy,
                        "ooxml-cdr",
                        file_type,
                        original_filename,
                        safe_name.to_string(),
                        mime,
                        bytes.len(),
                        0,
                        original_sha256,
                        String::new(),
                        "signature match",
                        started,
                        Vec::new(),
                        None,
                    ),
                    None,
                );
            }
        }
        if zw.finish().is_err() {
            collector.record_issue(
                2015,
                "OOXML-CORRUPT",
                "ooxml.structure",
                safe_name,
                "Failed to finalize rebuilt OOXML ZIP container",
                "high",
                ProcessingResultCode::Rejected,
            );
            return (
                collector.into_report(
                    CdrOutcome::Disallowed,
                    policy,
                    "ooxml-cdr",
                    file_type,
                    original_filename,
                    safe_name.to_string(),
                    mime,
                    bytes.len(),
                    0,
                    original_sha256,
                    String::new(),
                    "signature match",
                    started,
                    Vec::new(),
                    None,
                ),
                None,
            );
        }
    }
    let out_bytes = out_cursor.into_inner();
    if out_bytes.len() as u64 > max_total_bytes {
        collector.record_issue(
            9003,
            "OOXML-ZIPBOMB",
            "ooxml.structure",
            safe_name,
            "Rebuilt OOXML package exceeded maximum uncompressed byte budget",
            "high",
            ProcessingResultCode::ExceededArchiveSize,
        );
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "ooxml-cdr",
                file_type,
                original_filename,
                safe_name.to_string(),
                mime,
                bytes.len(),
                0,
                original_sha256,
                String::new(),
                "signature match",
                started,
                Vec::new(),
                None,
            ),
            None,
        );
    }

    let sanitized_sha256 = sha256_hex(&out_bytes);
    let outcome = if collector.modified {
        CdrOutcome::Sanitised
    } else {
        CdrOutcome::Clean
    };

    let report = collector.into_report(
        outcome,
        policy,
        "ooxml-cdr",
        file_type,
        original_filename,
        sanitized_filename,
        mime,
        bytes.len(),
        out_bytes.len(),
        original_sha256,
        sanitized_sha256,
        "signature match",
        started,
        Vec::new(),
        None,
    );
    (report, Some(out_bytes))
}
