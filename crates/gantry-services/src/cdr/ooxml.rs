use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read, Write};
use std::time::Instant;

use gantry_models::{CdrAnalysisReport, CdrOutcome, CdrPolicy, PolicyAction, ProcessingResultCode};
use quick_xml::events::{BytesStart, BytesText, Event};
use quick_xml::{Reader, Writer};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use super::image::{detect_image_format, protect_image};
use super::{
    default_mime_for_type, is_timed_out, is_zip_slip_path, looks_like_zip, make_item, sha256_hex,
    ReportCollector,
};

const MAX_OOXML_ENTRIES: usize = 2_048;
const MAX_OOXML_EMBED_DEPTH: u32 = 9;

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

pub(crate) fn zip_contains_content_types(bytes: &[u8]) -> bool {
    let Ok(mut archive) = ZipArchive::new(Cursor::new(bytes)) else {
        return false;
    };
    let check_len = archive.len().min(MAX_OOXML_ENTRIES);
    for i in 0..check_len {
        if let Ok(entry) = archive.by_index_raw(i) {
            if let Ok(raw_name) = entry.name() {
                let norm = raw_name.replace('\\', "/");
                if norm.eq_ignore_ascii_case("[Content_Types].xml") {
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
    collector: &mut ReportCollector,
) -> (Vec<u8>, bool) {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);
    let mut writer = Writer::new(Cursor::new(Vec::new()));
    let mut skip_depth: usize = 0;
    let mut matched_fields: Vec<String> = Vec::new();
    let mut changed = false;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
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
/// fragments (e.g. `<w:instrText>DD</w:instrText><w:instrText>EAUTO ...</w:instrText>`)
/// are accumulated across the full field span and classified as a whole.
fn prescan_word_field_spans(xml: &str) -> Result<WordFieldSpanMap, String> {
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

    loop {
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

/// Streaming `quick-xml` rewriter for Word, Excel, and PowerPoint XML parts.
/// Handles tracked changes (`2009`), hidden data (`2010`), review comment markers (`2008`),
/// internal hyperlinks (`2005`), field codes (`2012`), DDE (`2006`), external links (`2004`),
/// ActiveX controls (`2002`), and OLE references (`2003`) while preserving legitimate text.
fn rewrite_ooxml_xml_part(
    path: &str,
    xml: &str,
    policy: &CdrPolicy,
    collector: &mut ReportCollector,
) -> (Vec<u8>, bool) {
    let path_lower = path.to_ascii_lowercase();
    let is_worksheet = path_lower.contains("xl/worksheets/");
    let is_workbook = path_lower == "xl/workbook.xml";
    let is_slide = path_lower.starts_with("ppt/slides/slide") && path_lower.ends_with(".xml");
    let is_word_settings = path_lower == "word/settings.xml";

    let fld_span_classes = match prescan_word_field_spans(xml) {
        Ok(m) => m,
        Err(err) => {
            record_malformed_xml(path, err, collector);
            return (Vec::new(), false);
        }
    };

    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);
    let mut writer = Writer::new(Cursor::new(Vec::new()));

    let mut skip_depth: usize = 0;
    let mut unwrap_stack: Vec<String> = Vec::new();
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
    let mut in_defined_name = false;
    let mut defined_name_open_tag: Option<BytesStart<'static>> = None;
    let mut defined_name_buf = String::new();
    let mut changed = false;
    let mut elem_count = 0usize;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                elem_count += 1;
                if skip_depth > 0 {
                    skip_depth += 1;
                    continue;
                }
                let qname_str = e.name().as_ref().to_string();
                let local = local_name_lower(&qname_str);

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
                else if local == "ins" || local == "moveto" {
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
                } else if local == "del"
                    || local == "movefrom"
                    || local == "rprchange"
                    || local == "pprchange"
                {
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
                // 5. Internal hyperlinks (`2005`): <w:hyperlink w:anchor="...">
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
                else if is_worksheet && local == "f" {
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
                } else if local == "hyperlink" && is_worksheet {
                    let attrs = match extract_unescaped_attrs(&e) {
                        Ok(a) => a,
                        Err(err) => {
                            record_malformed_xml(path, err, collector);
                            return (Vec::new(), false);
                        }
                    };
                    let has_loc = attrs.iter().any(|(_, k, _)| k == "location");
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

                if in_excel_formula && local == "f" {
                    in_excel_formula = false;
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
                    if strip_f {
                        changed = true;
                        if let Some(open) = formula_open_tag.take() {
                            if writer.write_event(Event::Start(open)).is_err()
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
        let prev_ok = idx == 0
            || (!bytes[idx - 1].is_ascii_alphanumeric()
                && bytes[idx - 1] != b'_'
                && bytes[idx - 1] != b'.');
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
    if formula.contains('|')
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
        let t_norm = target_raw
            .replace('\\', "/")
            .trim_start_matches('/')
            .trim_start_matches("../")
            .to_ascii_lowercase();
        let target_removed = removed_parts_lower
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
    } else if combined.contains("activex") || rel_type.contains("/relationships/control") {
        Some((OoxmlRuleKind::ActiveX, "OOXML-ACTIVEX"))
    } else if combined.contains("oleobject") || rel_type.contains("/relationships/package") {
        Some((OoxmlRuleKind::EmbeddedFiles, "OOXML-OLE"))
    } else if rel_type.contains("/relationships/externallink")
        || rel_type.contains("/relationships/querytable")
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

/// Streaming `quick-xml` rewriter for `*.rels` parts. Fails closed on malformed XML.
fn rewrite_ooxml_rels(
    path: &str,
    xml: &str,
    removed_parts_lower: &BTreeSet<String>,
    policy: &CdrPolicy,
    collector: &mut ReportCollector,
) -> (Vec<u8>, bool) {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);
    let mut writer = Writer::new(Cursor::new(Vec::new()));
    let mut skip_depth: usize = 0;
    let mut changed = false;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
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
];

fn is_bad_content_type_sanitise(ct_lower: &str, policy: &CdrPolicy) -> bool {
    (policy.ooxml.macros == PolicyAction::Sanitise
        && (ct_lower.contains("vbaproject")
            || ct_lower.contains("vbadata")
            || ct_lower.contains("macrosheet")
            || ct_lower.contains("dialogsheet")))
        || (policy.ooxml.activex == PolicyAction::Sanitise && ct_lower.contains("activex"))
        || (policy.ooxml.embedded_files == PolicyAction::Sanitise && ct_lower.contains("oleobject"))
        || (policy.ooxml.external_links == PolicyAction::Sanitise
            && ct_lower.contains("externallink"))
        || (policy.ooxml.dde_connections == PolicyAction::Sanitise
            && ct_lower.contains("connections+xml"))
        || (policy.ooxml.review_comments == PolicyAction::Sanitise
            && ct_lower.contains("comments+xml"))
        || (policy.ooxml.digital_signatures == PolicyAction::Sanitise
            && ct_lower.contains("digital-signature"))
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
        let part_norm = part_name
            .replace('\\', "/")
            .trim_start_matches('/')
            .to_ascii_lowercase();
        let part_removed = !part_norm.is_empty() && removed_parts_lower.contains(&part_norm);
        if part_removed || is_bad_content_type_sanitise(&ct_lower, policy) {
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
    } else if local == "default" && is_bad_content_type_sanitise(&ct_lower, policy) {
        let ext = attrs
            .iter()
            .find(|(_, k, _)| k == "extension")
            .map(|(_, _, v)| v.trim().to_string())
            .unwrap_or_else(|| "unknown".to_string());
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
                    collector.allowed_items.push(item.clone());
                    collector.content_items.push(item);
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
    policy: &CdrPolicy,
    collector: &mut ReportCollector,
) -> (Vec<u8>, bool) {
    const CT_PATH: &str = "[Content_Types].xml";
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);
    let mut writer = Writer::new(Cursor::new(Vec::new()));
    let mut skip_depth: usize = 0;
    let mut changed = false;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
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
                if writer.write_event(Event::End(e.into_owned())).is_err() {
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
    } else if has_xl || lower.ends_with(".xlsx") || lower.ends_with(".xlsm") {
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    } else if has_ppt || lower.ends_with(".pptx") || lower.ends_with(".pptm") {
        "application/vnd.openxmlformats-officedocument.presentationml.presentation"
    } else {
        "application/zip"
    };
    (filename.to_string(), mime.to_string(), false)
}

#[allow(clippy::too_many_arguments)]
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
    let Ok(mut archive) = ZipArchive::new(Cursor::new(bytes)) else {
        let collector = ReportCollector::new();
        return (
            collector.into_report(
                CdrOutcome::Unsupported,
                policy,
                "passthrough",
                file_type,
                original_filename,
                safe_name.to_string(),
                "application/octet-stream".to_string(),
                bytes.len(),
                bytes.len(),
                original_sha256,
                original_sha256.to_string(),
                "unrecognised",
                started,
                Vec::new(),
                None,
            ),
            Some(bytes.to_vec()),
        );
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
    let mut removed_parts_lower: BTreeSet<String> = BTreeSet::new();
    let mut seen_names_lower: BTreeSet<String> = BTreeSet::new();
    let mut kept_entries: Vec<(String, Vec<u8>)> = Vec::new();
    let mut total_uncompressed: u64 = 0;
    let mut has_word = false;
    let mut has_xl = false;
    let mut has_ppt = false;

    let max_stream_bytes = policy.sys.max_stream_bytes;
    let max_total_bytes = policy.archive.max_uncompressed_bytes;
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

        if is_dir {
            continue;
        }

        if is_zip_slip_path(&raw_name) {
            collector.record_remedy(
                2015,
                "OOXML-ZIPSLIP",
                "ooxml.structure",
                &raw_name,
                "Stripped OOXML ZIP entry with path traversal or absolute path",
                "high",
            );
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

        // Enforce ECMA-376 part allow-list
        if !is_ecma376_allowlisted_part(&name_lower) {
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
        if declared_size > 1_048_576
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
        let remaining_total = max_total_bytes.saturating_sub(total_uncompressed);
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
            || total_uncompressed.saturating_add(actual_size) > max_total_bytes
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
        if actual_size > 1_048_576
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
        total_uncompressed = total_uncompressed.saturating_add(actual_size);

        if name_lower.starts_with("word/") {
            has_word = true;
        } else if name_lower.starts_with("xl/") {
            has_xl = true;
        } else if name_lower.starts_with("ppt/") {
            has_ppt = true;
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
                                    collector.issue_items.push(it);
                                }
                                continue;
                            }
                            CdrOutcome::Sanitised => {
                                collector.modified = true;
                                for mut it in img_rep.sanitisation_items {
                                    it.location = format!("{name}::{}", it.location);
                                    collector.sanitisation_items.push(it);
                                }
                                for mut it in img_rep.remedy_items {
                                    it.location = format!("{name}::{}", it.location);
                                    collector.remedy_items.push(it);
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
                                kept_entries.push((name, img_out.unwrap_or(buf)));
                                continue;
                            }
                            CdrOutcome::Clean | CdrOutcome::Unsupported => {
                                collector.apply(
                                    PolicyAction::Allow,
                                    2014,
                                    "OOXML-IMAGE",
                                    OoxmlRuleKind::EmbeddedImages.category(),
                                    &name,
                                    "Allowed clean embedded OOXML image",
                                    "low",
                                );
                                kept_entries.push((name, buf));
                                continue;
                            }
                        }
                    } else {
                        collector.apply(
                            PolicyAction::Allow,
                            2014,
                            "OOXML-IMAGE",
                            OoxmlRuleKind::EmbeddedImages.category(),
                            &name,
                            "Allowed embedded OOXML media part",
                            "low",
                        );
                        kept_entries.push((name, buf));
                        continue;
                    }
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
                if ooxml_depth >= MAX_OOXML_EMBED_DEPTH {
                    collector.record_issue(
                        2017,
                        "OOXML-MAXDEPTH",
                        "ooxml.structure",
                        &name,
                        format!(
                            "Embedded OOXML recursion depth exceeded maximum ({MAX_OOXML_EMBED_DEPTH})"
                        ),
                        "high",
                        ProcessingResultCode::ExceededArchiveDepth,
                    );
                    continue;
                }
                let child_sha = sha256_hex(&buf);
                let (child_rep, child_bytes) = protect_ooxml(
                    &buf,
                    "document/office/unknown",
                    &name,
                    fname,
                    &child_sha,
                    policy,
                    ooxml_depth + 1,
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
                            collector.issue_items.push(it);
                        }
                        continue;
                    }
                    CdrOutcome::Sanitised => {
                        collector.modified = true;
                        collector.sanitisation_items.push(make_item(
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
                            collector.sanitisation_items.push(it);
                        }
                        for mut it in child_rep.remedy_items {
                            it.location = format!("{name}::{}", it.location);
                            collector.remedy_items.push(it);
                        }
                        kept_entries.push((name, child_bytes.unwrap_or(buf)));
                        continue;
                    }
                    CdrOutcome::Clean | CdrOutcome::Unsupported => {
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
                        kept_entries.push((name, buf));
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
                kept_entries.push((name, buf));
                continue;
            }
        }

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
        }

        kept_entries.push((name, buf));
    }

    // Second pass: rewrite *.rels, [Content_Types].xml, docProps/{core,app}.xml, and Office XML parts
    let mut final_entries: Vec<(String, Vec<u8>)> = Vec::with_capacity(kept_entries.len());
    for (name, data) in kept_entries {
        if collector.disallowed {
            break;
        }
        let lower = name.to_ascii_lowercase();
        if lower == "[content_types].xml" {
            let (text, was_utf16) = decode_xml_bytes(&data);
            if was_utf16 {
                collector.modified = true;
            }
            let (rewritten, changed) =
                rewrite_ooxml_content_types(&text, &removed_parts_lower, policy, &mut collector);
            if changed || was_utf16 {
                final_entries.push((name, rewritten));
            } else {
                final_entries.push((name, data));
            }
        } else if lower.ends_with(".rels") {
            let (text, was_utf16) = decode_xml_bytes(&data);
            if was_utf16 {
                collector.modified = true;
            }
            let (rewritten, changed) =
                rewrite_ooxml_rels(&name, &text, &removed_parts_lower, policy, &mut collector);
            if changed || was_utf16 {
                final_entries.push((name, rewritten));
            } else {
                final_entries.push((name, data));
            }
        } else if lower == "docprops/core.xml" {
            let (text, was_utf16) = decode_xml_bytes(&data);
            if was_utf16 {
                collector.modified = true;
            }
            let (rewritten, changed) = scrub_ooxml_metadata_xml(
                &name,
                &text,
                CORE_METADATA_FIELDS,
                policy,
                &mut collector,
            );
            if changed || was_utf16 {
                final_entries.push((name, rewritten));
            } else {
                final_entries.push((name, data));
            }
        } else if lower == "docprops/app.xml" {
            let (text, was_utf16) = decode_xml_bytes(&data);
            if was_utf16 {
                collector.modified = true;
            }
            let (rewritten, changed) =
                scrub_ooxml_metadata_xml(&name, &text, APP_METADATA_FIELDS, policy, &mut collector);
            if changed || was_utf16 {
                final_entries.push((name, rewritten));
            } else {
                final_entries.push((name, data));
            }
        } else if lower.ends_with(".xml") {
            let (text, was_utf16) = decode_xml_bytes(&data);
            if was_utf16 {
                collector.modified = true;
            }
            let (rewritten, changed) = rewrite_ooxml_xml_part(&name, &text, policy, &mut collector);
            if changed || was_utf16 {
                final_entries.push((name, rewritten));
            } else {
                final_entries.push((name, data));
            }
        } else {
            final_entries.push((name, data));
        }
    }

    collector.content_items.push(make_item(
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

    if !collector.modified {
        return (
            collector.into_report(
                CdrOutcome::Clean,
                policy,
                "ooxml-cdr",
                file_type,
                original_filename,
                sanitized_filename,
                mime,
                bytes.len(),
                bytes.len(),
                original_sha256,
                original_sha256.to_string(),
                "signature match",
                started,
                Vec::new(),
                None,
            ),
            Some(bytes.to_vec()),
        );
    }

    let mut out_cursor = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut out_cursor);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for (name, data) in &final_entries {
            if zw.start_file(name, opts).is_ok() {
                let _ = zw.write_all(data);
            }
        }
        let _ = zw.finish();
    }
    let out_bytes = out_cursor.into_inner();
    let sanitized_sha256 = sha256_hex(&out_bytes);

    let report = collector.into_report(
        CdrOutcome::Sanitised,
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
