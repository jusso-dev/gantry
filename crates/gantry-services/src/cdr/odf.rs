use std::collections::BTreeSet;
use std::io::{Cursor, Read, Write};
use std::time::Instant;

use gantry_models::{CdrAnalysisReport, CdrOutcome, CdrPolicy, PolicyAction, ProcessingResultCode};
use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, Writer};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use super::html_svg::{looks_like_svg, protect_html_svg};
use super::image::{detect_image_format, protect_image};
use super::ooxml::decode_xml_bytes;
use super::{is_timed_out, is_zip_slip_path, make_item, sha256_hex, ReportCollector};

const MAX_ODF_ENTRIES: usize = 2_048;
const MAX_MIMETYPE_BYTES: u64 = 256;
const ODF_MIMETYPE_PREFIX: &str = "application/vnd.oasis.opendocument.";

/// ODF XML elements containing scripts, event handlers, applets, plugins, or OLE objects (`6008`).
const ODF_SCRIPT_ELEMENTS: &[(&str, &str)] = &[
    ("office", "scripts"),
    ("script", "event-listener"),
    ("office", "event-listeners"),
    ("draw", "applet"),
    ("draw", "plugin"),
    ("draw", "object-ole"),
];

/// ODF XML elements containing DDE dynamic external data links (`6009`).
const ODF_DDE_ELEMENTS: &[(&str, &str)] = &[
    ("table", "dde-source"),
    ("text", "dde-connection-decls"),
    ("text", "dde-connection-decl"),
    ("text", "dde-connection"),
];

/// ODF `meta.xml` metadata element local names scrubbed under `policy.ooxml.metadata` (`6010`).
const ODF_META_FIELDS: &[&str] = &[
    "creator",
    "initial-creator",
    "title",
    "subject",
    "description",
    "date",
    "creation-date",
    "printed-by",
    "print-date",
    "editing-cycles",
    "editing-duration",
    "generator",
    "keyword",
    "user-defined",
    "template",
    "auto-reload",
    "hyperlink-behaviour",
    "document-statistic",
    "language",
];

/// Check whether a ZIP container contains an ODF `mimetype` entry beginning with
/// `application/vnd.oasis.opendocument.`.
pub(crate) fn zip_contains_odf_mimetype(bytes: &[u8]) -> bool {
    let Ok(mut archive) = ZipArchive::new(Cursor::new(bytes)) else {
        return false;
    };
    let check_len = archive.len().min(MAX_ODF_ENTRIES);
    for i in 0..check_len {
        let is_mimetype = match archive.by_index_raw(i) {
            Ok(raw) => {
                raw.size() <= MAX_MIMETYPE_BYTES
                    && !raw.encrypted()
                    && raw
                        .name()
                        .map(|n| n.as_ref() == "mimetype")
                        .unwrap_or(false)
            }
            Err(_) => false,
        };
        if is_mimetype {
            if let Ok(mut entry) = archive.by_index(i) {
                let mut buf = Vec::new();
                if entry
                    .by_ref()
                    .take(MAX_MIMETYPE_BYTES + 1)
                    .read_to_end(&mut buf)
                    .is_ok()
                {
                    return buf.starts_with(ODF_MIMETYPE_PREFIX.as_bytes());
                }
            }
            return false;
        }
    }
    false
}

fn is_stripped_odf_part_path(path_lower: &str) -> bool {
    path_lower == "basic"
        || path_lower.starts_with("basic/")
        || path_lower == "scripts"
        || path_lower.starts_with("scripts/")
        || path_lower == "configurations2"
        || path_lower.starts_with("configurations2/")
        || path_lower == "objectreplacements"
        || path_lower.starts_with("objectreplacements/")
        || path_lower.starts_with("object ")
}

fn split_qname_lower(qname: &str) -> (String, String) {
    match qname.rfind(':') {
        Some(idx) => (
            qname[..idx].to_ascii_lowercase(),
            qname[idx + 1..].to_ascii_lowercase(),
        ),
        None => (String::new(), qname.to_ascii_lowercase()),
    }
}

fn matches_qname_list(prefix_lower: &str, local_lower: &str, list: &[(&str, &str)]) -> bool {
    list.iter()
        .any(|&(p, l)| local_lower == l && (prefix_lower == p || prefix_lower.is_empty()))
}

fn extract_xml_attrs(e: &BytesStart<'_>) -> Result<Vec<(String, String, String)>, String> {
    let mut out = Vec::new();
    for attr_res in e.attributes() {
        let attr = attr_res.map_err(|err| format!("invalid XML attribute: {err}"))?;
        let raw_key = attr.key.as_ref().to_string();
        let (_, local_key) = split_qname_lower(&raw_key);
        let val = attr
            .normalized_value(quick_xml::XmlVersion::default())
            .map_err(|err| format!("invalid XML attribute value: {err}"))?
            .into_owned();
        out.push((raw_key, local_key, val));
    }
    Ok(out)
}

fn record_odf_malformed(
    location: &str,
    description: impl Into<String>,
    result_code: ProcessingResultCode,
    collector: &mut ReportCollector,
) {
    collector.record_issue(
        6012,
        "ODF-MALFORMED",
        "odf.structure",
        location,
        description,
        "high",
        result_code,
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HrefClass {
    SafeInternal,
    DangerousScript,
    ExternalLink,
}

fn classify_odf_href(raw: &str) -> HrefClass {
    let norm: String = raw
        .chars()
        .filter(|&c| (c as u32) > 0x20)
        .map(|c| c.to_ascii_lowercase())
        .collect();

    if norm.starts_with("javascript:")
        || norm.starts_with("vbscript:")
        || norm.starts_with("livescript:")
        || norm.starts_with("data:text/html")
        || norm.starts_with("data:image/svg+xml")
        || norm.starts_with("data:application/xhtml+xml")
    {
        return HrefClass::DangerousScript;
    }

    if norm.starts_with("http://")
        || norm.starts_with("https://")
        || norm.starts_with("file:")
        || norm.starts_with("smb:")
        || norm.starts_with("ftp://")
        || norm.starts_with("ms-msdt:")
        || norm.starts_with("\\\\")
        || norm.starts_with("//")
    {
        return HrefClass::ExternalLink;
    }

    HrefClass::SafeInternal
}

/// Filter `xlink:href` attributes on a Start or Empty tag in ODF content/styles XML.
fn filter_odf_tag_attrs(
    e: &BytesStart<'_>,
    path: &str,
    policy: &CdrPolicy,
    collector: &mut ReportCollector,
) -> Result<Option<BytesStart<'static>>, String> {
    let attrs = extract_xml_attrs(e)?;
    let mut drop_indices: Vec<usize> = Vec::new();

    for (idx, (raw_k, local_k, val)) in attrs.iter().enumerate() {
        let is_href = raw_k.eq_ignore_ascii_case("xlink:href") || local_k == "href";
        if !is_href {
            continue;
        }
        match classify_odf_href(val) {
            HrefClass::SafeInternal => {}
            HrefClass::DangerousScript => {
                if collector.apply(
                    policy.html_svg.external_uris,
                    6008,
                    "ODF-SCRIPT",
                    "odf.scripts",
                    path,
                    format!("Dangerous executable xlink:href URI in ODF part '{path}'"),
                    "high",
                ) {
                    drop_indices.push(idx);
                }
            }
            HrefClass::ExternalLink => {
                if policy.ooxml.external_links != PolicyAction::Allow
                    && collector.apply(
                        policy.ooxml.external_links,
                        6009,
                        "ODF-EXTLINK",
                        "odf.external_links",
                        path,
                        format!("External xlink:href link ({val}) in ODF part '{path}'"),
                        "medium",
                    )
                {
                    drop_indices.push(idx);
                }
            }
        }
    }

    if drop_indices.is_empty() {
        return Ok(None);
    }

    let name_str = e.name().as_ref().to_string();
    let mut rebuilt = BytesStart::new(name_str);
    for (idx, (raw_k, _, val)) in attrs.iter().enumerate() {
        if !drop_indices.contains(&idx) {
            rebuilt.push_attribute((raw_k.as_str(), val.as_str()));
        }
    }
    Ok(Some(rebuilt.into_owned()))
}

/// Streaming `quick-xml` rewriter for ODF `content.xml`, `styles.xml`, and auxiliary XML parts.
fn rewrite_odf_content_xml(
    path: &str,
    xml: &str,
    policy: &CdrPolicy,
    collector: &mut ReportCollector,
) -> (Vec<u8>, bool) {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);
    let mut writer = Writer::new(Cursor::new(Vec::new()));
    let mut skip_depth: usize = 0;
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
                let qname = e.name().as_ref().to_string();
                let (prefix, local) = split_qname_lower(&qname);

                if matches_qname_list(&prefix, &local, ODF_SCRIPT_ELEMENTS) {
                    if collector.apply(
                        policy.ooxml.macros,
                        6008,
                        "ODF-SCRIPT",
                        "odf.scripts",
                        path,
                        format!("OpenDocument active/script element <{qname}>"),
                        "high",
                    ) {
                        skip_depth = 1;
                        changed = true;
                        continue;
                    }
                    if collector.disallowed {
                        return (Vec::new(), false);
                    }
                } else if matches_qname_list(&prefix, &local, ODF_DDE_ELEMENTS) {
                    if collector.apply(
                        policy.ooxml.dde_connections,
                        6009,
                        "ODF-EXTLINK",
                        "odf.external_links",
                        path,
                        format!("OpenDocument DDE external link element <{qname}>"),
                        "medium",
                    ) {
                        skip_depth = 1;
                        changed = true;
                        continue;
                    }
                    if collector.disallowed {
                        return (Vec::new(), false);
                    }
                }

                match filter_odf_tag_attrs(&e, path, policy, collector) {
                    Ok(Some(updated)) => {
                        changed = true;
                        if writer.write_event(Event::Start(updated)).is_err() {
                            record_odf_malformed(
                                path,
                                format!("XML writer failure in ODF part '{path}'"),
                                ProcessingResultCode::Rejected,
                                collector,
                            );
                            return (Vec::new(), false);
                        }
                    }
                    Ok(None) => {
                        if collector.disallowed {
                            return (Vec::new(), false);
                        }
                        if writer.write_event(Event::Start(e.into_owned())).is_err() {
                            record_odf_malformed(
                                path,
                                format!("XML writer failure in ODF part '{path}'"),
                                ProcessingResultCode::Rejected,
                                collector,
                            );
                            return (Vec::new(), false);
                        }
                    }
                    Err(err) => {
                        record_odf_malformed(
                            path,
                            format!("Malformed XML attribute in ODF part '{path}': {err}"),
                            ProcessingResultCode::Rejected,
                            collector,
                        );
                        return (Vec::new(), false);
                    }
                }
            }
            Ok(Event::Empty(e)) => {
                elem_count += 1;
                if skip_depth > 0 {
                    continue;
                }
                let qname = e.name().as_ref().to_string();
                let (prefix, local) = split_qname_lower(&qname);

                if matches_qname_list(&prefix, &local, ODF_SCRIPT_ELEMENTS) {
                    if collector.apply(
                        policy.ooxml.macros,
                        6008,
                        "ODF-SCRIPT",
                        "odf.scripts",
                        path,
                        format!("OpenDocument active/script element <{qname}/>"),
                        "high",
                    ) {
                        changed = true;
                        continue;
                    }
                    if collector.disallowed {
                        return (Vec::new(), false);
                    }
                } else if matches_qname_list(&prefix, &local, ODF_DDE_ELEMENTS) {
                    if collector.apply(
                        policy.ooxml.dde_connections,
                        6009,
                        "ODF-EXTLINK",
                        "odf.external_links",
                        path,
                        format!("OpenDocument DDE external link element <{qname}/>"),
                        "medium",
                    ) {
                        changed = true;
                        continue;
                    }
                    if collector.disallowed {
                        return (Vec::new(), false);
                    }
                }

                match filter_odf_tag_attrs(&e, path, policy, collector) {
                    Ok(Some(updated)) => {
                        changed = true;
                        if writer.write_event(Event::Empty(updated)).is_err() {
                            record_odf_malformed(
                                path,
                                format!("XML writer failure in ODF part '{path}'"),
                                ProcessingResultCode::Rejected,
                                collector,
                            );
                            return (Vec::new(), false);
                        }
                    }
                    Ok(None) => {
                        if collector.disallowed {
                            return (Vec::new(), false);
                        }
                        if writer.write_event(Event::Empty(e.into_owned())).is_err() {
                            record_odf_malformed(
                                path,
                                format!("XML writer failure in ODF part '{path}'"),
                                ProcessingResultCode::Rejected,
                                collector,
                            );
                            return (Vec::new(), false);
                        }
                    }
                    Err(err) => {
                        record_odf_malformed(
                            path,
                            format!("Malformed XML attribute in ODF part '{path}': {err}"),
                            ProcessingResultCode::Rejected,
                            collector,
                        );
                        return (Vec::new(), false);
                    }
                }
            }
            Ok(Event::End(e)) => {
                if skip_depth > 0 {
                    skip_depth -= 1;
                    continue;
                }
                if writer.write_event(Event::End(e.into_owned())).is_err() {
                    record_odf_malformed(
                        path,
                        format!("XML writer failure in ODF part '{path}'"),
                        ProcessingResultCode::Rejected,
                        collector,
                    );
                    return (Vec::new(), false);
                }
            }
            Ok(Event::DocType(_)) => {
                if collector.apply(
                    policy.html_svg.xml_entities,
                    6008,
                    "ODF-SCRIPT",
                    "odf.scripts",
                    path,
                    format!("XML DOCTYPE / XXE declaration in ODF part '{path}'"),
                    "high",
                ) {
                    changed = true;
                }
                if collector.disallowed {
                    return (Vec::new(), false);
                }
            }
            Ok(Event::Eof) => break,
            Ok(ev) => {
                if skip_depth == 0 && writer.write_event(ev.into_owned()).is_err() {
                    record_odf_malformed(
                        path,
                        format!("XML writer failure in ODF part '{path}'"),
                        ProcessingResultCode::Rejected,
                        collector,
                    );
                    return (Vec::new(), false);
                }
            }
            Err(err) => {
                record_odf_malformed(
                    path,
                    format!("Malformed XML in ODF part '{path}': {err}"),
                    ProcessingResultCode::Rejected,
                    collector,
                );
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

/// Scrub author/creator/editing stats from ODF `meta.xml` (`6010` `ODF-META`).
/// Strictly idempotent: Pass 2 finds zero matching metadata elements once scrubbed.
fn scrub_odf_meta_xml(
    path: &str,
    xml: &str,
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
                let qname = e.name().as_ref().to_string();
                let (_, local) = split_qname_lower(&qname);
                if ODF_META_FIELDS.contains(&local.as_str()) {
                    if policy.ooxml.metadata != PolicyAction::Allow {
                        matched_fields.push(qname);
                    }
                    if policy.ooxml.metadata == PolicyAction::Sanitise {
                        skip_depth = 1;
                        changed = true;
                        continue;
                    }
                }
                if writer.write_event(Event::Start(e.into_owned())).is_err() {
                    record_odf_malformed(
                        path,
                        format!("XML writer failure in ODF part '{path}'"),
                        ProcessingResultCode::Rejected,
                        collector,
                    );
                    return (Vec::new(), false);
                }
            }
            Ok(Event::Empty(e)) => {
                if skip_depth > 0 {
                    continue;
                }
                let qname = e.name().as_ref().to_string();
                let (_, local) = split_qname_lower(&qname);
                if ODF_META_FIELDS.contains(&local.as_str()) {
                    if policy.ooxml.metadata != PolicyAction::Allow {
                        matched_fields.push(qname);
                    }
                    if policy.ooxml.metadata == PolicyAction::Sanitise {
                        changed = true;
                        continue;
                    }
                }
                if writer.write_event(Event::Empty(e.into_owned())).is_err() {
                    record_odf_malformed(
                        path,
                        format!("XML writer failure in ODF part '{path}'"),
                        ProcessingResultCode::Rejected,
                        collector,
                    );
                    return (Vec::new(), false);
                }
            }
            Ok(Event::End(e)) => {
                if skip_depth > 0 {
                    skip_depth -= 1;
                    continue;
                }
                if writer.write_event(Event::End(e.into_owned())).is_err() {
                    record_odf_malformed(
                        path,
                        format!("XML writer failure in ODF part '{path}'"),
                        ProcessingResultCode::Rejected,
                        collector,
                    );
                    return (Vec::new(), false);
                }
            }
            Ok(Event::DocType(_)) => {
                if collector.apply(
                    policy.html_svg.xml_entities,
                    6008,
                    "ODF-SCRIPT",
                    "odf.scripts",
                    path,
                    format!("XML DOCTYPE / XXE declaration in ODF part '{path}'"),
                    "high",
                ) {
                    changed = true;
                }
                if collector.disallowed {
                    return (Vec::new(), false);
                }
            }
            Ok(Event::Eof) => break,
            Ok(ev) => {
                if skip_depth == 0 && writer.write_event(ev.into_owned()).is_err() {
                    record_odf_malformed(
                        path,
                        format!("XML writer failure in ODF part '{path}'"),
                        ProcessingResultCode::Rejected,
                        collector,
                    );
                    return (Vec::new(), false);
                }
            }
            Err(err) => {
                record_odf_malformed(
                    path,
                    format!("Malformed XML in ODF part '{path}': {err}"),
                    ProcessingResultCode::Rejected,
                    collector,
                );
                return (Vec::new(), false);
            }
        }
    }

    if !matched_fields.is_empty() && policy.ooxml.metadata != PolicyAction::Allow {
        let count = matched_fields.len() as u32;
        let summary = matched_fields.join(", ");
        let _ = collector.apply_count(
            policy.ooxml.metadata,
            6010,
            "ODF-META",
            "odf.metadata",
            path,
            format!("Scrubbed OpenDocument metadata fields in {path}: {summary}"),
            "low",
            count,
        );
    }

    if changed {
        (writer.into_inner().into_inner(), true)
    } else {
        (xml.as_bytes().to_vec(), false)
    }
}

/// Prune stripped parts from `META-INF/manifest.xml` so LibreOffice / ODF readers open
/// the rebuilt archive cleanly without broken manifest references.
fn rewrite_odf_manifest_xml(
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

    let should_prune_entry = |e: &BytesStart<'_>| -> Result<bool, String> {
        let attrs = extract_xml_attrs(e)?;
        let full_path = attrs
            .iter()
            .find(|(rk, lk, _)| rk.eq_ignore_ascii_case("manifest:full-path") || lk == "full-path")
            .map(|(_, _, v)| {
                v.replace('\\', "/")
                    .trim_start_matches('/')
                    .to_ascii_lowercase()
            })
            .unwrap_or_default();
        if full_path.is_empty() {
            return Ok(false);
        }
        if removed_parts_lower.contains(&full_path) {
            return Ok(true);
        }
        if policy.ooxml.macros == PolicyAction::Sanitise && is_stripped_odf_part_path(&full_path) {
            return Ok(true);
        }
        Ok(false)
    };

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                if skip_depth > 0 {
                    skip_depth += 1;
                    continue;
                }
                let (_, local) = split_qname_lower(e.name().as_ref());
                if local == "file-entry" {
                    match should_prune_entry(&e) {
                        Ok(true) => {
                            skip_depth = 1;
                            changed = true;
                            continue;
                        }
                        Ok(false) => {}
                        Err(err) => {
                            record_odf_malformed(
                                path,
                                format!("Malformed attribute in {path}: {err}"),
                                ProcessingResultCode::Rejected,
                                collector,
                            );
                            return (Vec::new(), false);
                        }
                    }
                }
                if writer.write_event(Event::Start(e.into_owned())).is_err() {
                    record_odf_malformed(
                        path,
                        format!("XML writer failure in {path}"),
                        ProcessingResultCode::Rejected,
                        collector,
                    );
                    return (Vec::new(), false);
                }
            }
            Ok(Event::Empty(e)) => {
                if skip_depth > 0 {
                    continue;
                }
                let (_, local) = split_qname_lower(e.name().as_ref());
                if local == "file-entry" {
                    match should_prune_entry(&e) {
                        Ok(true) => {
                            changed = true;
                            continue;
                        }
                        Ok(false) => {}
                        Err(err) => {
                            record_odf_malformed(
                                path,
                                format!("Malformed attribute in {path}: {err}"),
                                ProcessingResultCode::Rejected,
                                collector,
                            );
                            return (Vec::new(), false);
                        }
                    }
                }
                if writer.write_event(Event::Empty(e.into_owned())).is_err() {
                    record_odf_malformed(
                        path,
                        format!("XML writer failure in {path}"),
                        ProcessingResultCode::Rejected,
                        collector,
                    );
                    return (Vec::new(), false);
                }
            }
            Ok(Event::End(e)) => {
                if skip_depth > 0 {
                    skip_depth -= 1;
                    continue;
                }
                if writer.write_event(Event::End(e.into_owned())).is_err() {
                    record_odf_malformed(
                        path,
                        format!("XML writer failure in {path}"),
                        ProcessingResultCode::Rejected,
                        collector,
                    );
                    return (Vec::new(), false);
                }
            }
            Ok(Event::DocType(_)) => {
                if collector.apply(
                    policy.html_svg.xml_entities,
                    6008,
                    "ODF-SCRIPT",
                    "odf.scripts",
                    path,
                    format!("XML DOCTYPE / XXE declaration in {path}"),
                    "high",
                ) {
                    changed = true;
                }
                if collector.disallowed {
                    return (Vec::new(), false);
                }
            }
            Ok(Event::Eof) => break,
            Ok(ev) => {
                if skip_depth == 0 && writer.write_event(ev.into_owned()).is_err() {
                    record_odf_malformed(
                        path,
                        format!("XML writer failure in {path}"),
                        ProcessingResultCode::Rejected,
                        collector,
                    );
                    return (Vec::new(), false);
                }
            }
            Err(err) => {
                record_odf_malformed(
                    path,
                    format!("Malformed XML in {path}: {err}"),
                    ProcessingResultCode::Rejected,
                    collector,
                );
                return (Vec::new(), false);
            }
        }
    }

    if changed {
        collector.modified = true;
        (writer.into_inner().into_inner(), true)
    } else {
        (xml.as_bytes().to_vec(), false)
    }
}

/// Pure-Rust OpenDocument Format (ODT / ODS / ODP) Content Disarm & Reconstruction engine.
///
/// Validates ZIP structure against Zip Slip and decompression bombs (`6012`), strips script/macro
/// and embedded OLE parts (`6008`), rewrites `content.xml`/`styles.xml` removing scripts, event
/// handlers, DDE links, and external/dangerous `xlink:href` URIs (`6008`/`6009`), scrubs `meta.xml`
/// (`6010`), pixel-re-encodes dirty embedded images under `Pictures/` (`6011`), prunes
/// `META-INF/manifest.xml`, and rebuilds the ZIP with `mimetype` stored first uncompressed.
#[allow(clippy::too_many_arguments)]
pub(crate) fn protect_odf(
    bytes: &[u8],
    file_type: &str,
    filename: &str,
    safe_name: &str,
    original_sha256: &str,
    policy: &CdrPolicy,
    started: Instant,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    let mut collector = ReportCollector::new();
    let default_mime = "application/vnd.oasis.opendocument.text".to_string();

    let Ok(mut archive) = ZipArchive::new(Cursor::new(bytes)) else {
        record_odf_malformed(
            safe_name,
            "Unable to parse OpenDocument ZIP archive",
            ProcessingResultCode::Rejected,
            &mut collector,
        );
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "odf-cdr",
                file_type,
                filename,
                safe_name.to_string(),
                default_mime,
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
    };

    let max_entries = policy.sys.max_object_count.min(MAX_ODF_ENTRIES);
    if archive.len() > max_entries {
        collector.object_count = archive.len();
        record_odf_malformed(
            safe_name,
            format!(
                "OpenDocument archive entry count ({}) exceeds safety limit ({max_entries})",
                archive.len()
            ),
            ProcessingResultCode::StructuralLimitExceeded,
            &mut collector,
        );
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "odf-cdr",
                file_type,
                filename,
                safe_name.to_string(),
                default_mime,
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

    collector.object_count = archive.len().max(1);

    let max_stream_bytes = policy.sys.max_stream_bytes;
    let max_total_bytes = policy.archive.max_uncompressed_bytes;
    let max_ratio = policy.sys.max_expansion_ratio;

    let mut total_uncompressed: u64 = 0;
    let mut seen_names_lower: BTreeSet<String> = BTreeSet::new();
    let mut removed_parts_lower: BTreeSet<String> = BTreeSet::new();
    let mut mimetype_bytes: Option<Vec<u8>> = None;
    let mut kept_entries: Vec<(String, Vec<u8>)> = Vec::new();

    for i in 0..archive.len() {
        if collector.disallowed {
            break;
        }
        if is_timed_out(started, policy) {
            collector.record_issue(
                9005,
                "SYS-TIMEOUT",
                "sys.limits",
                safe_name,
                format!("ODF CDR exceeded {}s timeout", policy.sys.timeout_secs),
                "high",
                ProcessingResultCode::TimeoutExceeded,
            );
            break;
        }

        let (raw_name, is_dir, encrypted, unix_mode, declared_size, compressed_size) = {
            match archive.by_index_raw(i) {
                Ok(raw) => match raw.name() {
                    Ok(n) => (
                        n.into_owned(),
                        raw.is_dir(),
                        raw.encrypted(),
                        raw.unix_mode(),
                        raw.size(),
                        raw.compressed_size(),
                    ),
                    Err(err) => {
                        record_odf_malformed(
                            safe_name,
                            format!("Corrupt OpenDocument ZIP filename at index {i}: {err}"),
                            ProcessingResultCode::Rejected,
                            &mut collector,
                        );
                        break;
                    }
                },
                Err(err) => {
                    record_odf_malformed(
                        safe_name,
                        format!("Corrupt OpenDocument ZIP header at index {i}: {err}"),
                        ProcessingResultCode::Rejected,
                        &mut collector,
                    );
                    break;
                }
            }
        };

        if encrypted {
            record_odf_malformed(
                &raw_name,
                format!("Encrypted / password-protected OpenDocument entry '{raw_name}' blocked"),
                ProcessingResultCode::PasswordProtectedDocument,
                &mut collector,
            );
            break;
        }

        if (unix_mode.unwrap_or(0) & 0o170000) == 0o120000 {
            record_odf_malformed(
                &raw_name,
                format!("Rejected Unix symlink entry '{raw_name}' in OpenDocument archive"),
                ProcessingResultCode::Rejected,
                &mut collector,
            );
            break;
        }

        if is_zip_slip_path(&raw_name) {
            record_odf_malformed(
                &raw_name,
                format!("Rejected Zip Slip / unsafe path '{raw_name}' in OpenDocument archive"),
                ProcessingResultCode::Rejected,
                &mut collector,
            );
            break;
        }

        if is_dir {
            continue;
        }

        if declared_size > max_stream_bytes {
            record_odf_malformed(
                &raw_name,
                format!(
                    "OpenDocument entry '{raw_name}' declared size ({declared_size}) exceeds stream limit ({max_stream_bytes})"
                ),
                ProcessingResultCode::StructuralLimitExceeded,
                &mut collector,
            );
            break;
        }
        if declared_size > 1_048_576
            && (declared_size as f64 / compressed_size.max(1) as f64) > max_ratio
        {
            record_odf_malformed(
                &raw_name,
                format!(
                    "OpenDocument entry '{raw_name}' exceeds decompression expansion ratio limit"
                ),
                ProcessingResultCode::ExceededArchiveExpansionFactor,
                &mut collector,
            );
            break;
        }
        if total_uncompressed.saturating_add(declared_size) > max_total_bytes {
            record_odf_malformed(
                &raw_name,
                "OpenDocument archive exceeds total uncompressed size limit",
                ProcessingResultCode::ExceededArchiveSize,
                &mut collector,
            );
            break;
        }

        let name = raw_name.replace('\\', "/");
        let name_lower = name.to_ascii_lowercase();
        if !seen_names_lower.insert(name_lower.clone()) {
            record_odf_malformed(
                &name,
                format!("Rejected duplicate OpenDocument archive entry '{name}'"),
                ProcessingResultCode::Rejected,
                &mut collector,
            );
            break;
        }

        let mut entry = match archive.by_index(i) {
            Ok(e) => e,
            Err(err) => {
                record_odf_malformed(
                    &name,
                    format!("Failed to open OpenDocument entry '{name}': {err}"),
                    ProcessingResultCode::Rejected,
                    &mut collector,
                );
                break;
            }
        };

        let mut buf = Vec::new();
        let remaining_total = max_total_bytes.saturating_sub(total_uncompressed);
        let read_limit = max_stream_bytes.min(remaining_total).saturating_add(1);
        if let Err(err) = entry.by_ref().take(read_limit).read_to_end(&mut buf) {
            record_odf_malformed(
                &name,
                format!("Failed to decompress OpenDocument entry '{name}': {err}"),
                ProcessingResultCode::Rejected,
                &mut collector,
            );
            break;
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
            record_odf_malformed(
                &name,
                format!("OpenDocument entry '{name}' exceeded decompression bomb size limit"),
                rc,
                &mut collector,
            );
            break;
        }
        if actual_size > 1_048_576
            && (actual_size as f64 / compressed_size.max(1) as f64) > max_ratio
        {
            record_odf_malformed(
                &name,
                format!("OpenDocument entry '{name}' actual expansion ratio exceeded limit"),
                ProcessingResultCode::ExceededArchiveExpansionFactor,
                &mut collector,
            );
            break;
        }
        total_uncompressed = total_uncompressed.saturating_add(actual_size);

        // Capture required ODF `mimetype` entry
        if name == "mimetype" {
            if buf.len() as u64 > MAX_MIMETYPE_BYTES
                || !buf.starts_with(ODF_MIMETYPE_PREFIX.as_bytes())
            {
                record_odf_malformed(
                    "mimetype",
                    "Invalid OpenDocument mimetype entry",
                    ProcessingResultCode::Rejected,
                    &mut collector,
                );
                break;
            }
            mimetype_bytes = Some(buf);
            continue;
        }

        // Drop Basic/**, Scripts/**, Configurations2/**, ObjectReplacements/**, Object */**
        if is_stripped_odf_part_path(&name_lower) {
            if collector.apply(
                policy.ooxml.macros,
                6008,
                "ODF-SCRIPT",
                "odf.scripts",
                &name,
                format!("Stripped OpenDocument script/macro or embedded object part '{name}'"),
                "high",
            ) {
                removed_parts_lower.insert(name_lower);
                continue;
            }
            if collector.disallowed {
                break;
            }
        }

        // Re-encode embedded raster images under `Pictures/` (and sanitize embedded SVG)
        if name_lower.starts_with("pictures/") {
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
                            6011,
                            "ODF-IMAGE",
                            "odf.embedded_images",
                            &name,
                            format!(
                                "Embedded OpenDocument image '{name}' failed image CDR validation"
                            ),
                            "high",
                            ProcessingResultCode::BlockedByCdr,
                        );
                        for mut it in img_rep.issue_items {
                            it.location = format!("{name}::{}", it.location);
                            collector.issue_items.push(it);
                        }
                        break;
                    }
                    CdrOutcome::Sanitised => {
                        collector.modified = true;
                        collector.sanitisation_items.push(make_item(
                            6011,
                            "ODF-IMAGE",
                            "odf.embedded_images",
                            &name,
                            format!(
                                "Pixel-re-encoded OpenDocument embedded image '{name}' via image-cdr"
                            ),
                            "medium",
                            "sanitised",
                            1,
                        ));
                        for mut it in img_rep.sanitisation_items {
                            it.location = format!("{name}::{}", it.location);
                            collector.sanitisation_items.push(it);
                        }
                        for mut it in img_rep.remedy_items {
                            it.location = format!("{name}::{}", it.location);
                            collector.remedy_items.push(it);
                        }
                        kept_entries.push((name, img_out.unwrap_or(buf)));
                        continue;
                    }
                    CdrOutcome::Clean | CdrOutcome::Unsupported => {
                        kept_entries.push((name, buf));
                        continue;
                    }
                }
            } else if name_lower.ends_with(".svg") || looks_like_svg(&buf) {
                let svg_sha = sha256_hex(&buf);
                let (svg_rep, svg_out) = protect_html_svg(
                    &buf,
                    "image/svg",
                    &name,
                    &name,
                    &svg_sha,
                    true,
                    "content heuristic",
                    policy,
                    started,
                );
                match svg_rep.outcome {
                    CdrOutcome::Disallowed => {
                        collector.record_issue(
                            6008,
                            "ODF-SCRIPT",
                            "odf.scripts",
                            &name,
                            format!(
                                "Embedded OpenDocument SVG '{name}' disallowed by HTML/SVG policy"
                            ),
                            "high",
                            ProcessingResultCode::BlockedByCdr,
                        );
                        break;
                    }
                    CdrOutcome::Sanitised => {
                        collector.modified = true;
                        collector.sanitisation_items.push(make_item(
                            6008,
                            "ODF-SCRIPT",
                            "odf.scripts",
                            &name,
                            format!("Sanitized active content in embedded ODF SVG '{name}'"),
                            "high",
                            "sanitised",
                            1,
                        ));
                        kept_entries.push((name, svg_out.unwrap_or(buf)));
                        continue;
                    }
                    CdrOutcome::Clean | CdrOutcome::Unsupported => {
                        kept_entries.push((name, buf));
                        continue;
                    }
                }
            }
        }

        kept_entries.push((name, buf));
    }

    let resolved_mime = mimetype_bytes
        .as_deref()
        .and_then(|b| std::str::from_utf8(b).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| s.starts_with(ODF_MIMETYPE_PREFIX))
        .unwrap_or(default_mime);

    if !collector.disallowed && mimetype_bytes.is_none() {
        record_odf_malformed(
            safe_name,
            "Missing required OpenDocument 'mimetype' entry",
            ProcessingResultCode::Rejected,
            &mut collector,
        );
    }

    // Second pass: rewrite content.xml, styles.xml, meta.xml, and META-INF/manifest.xml
    let mut final_entries: Vec<(String, Vec<u8>)> = Vec::with_capacity(kept_entries.len());
    if !collector.disallowed {
        for (name, data) in kept_entries {
            if collector.disallowed {
                break;
            }
            let lower = name.to_ascii_lowercase();
            if lower == "meta.xml" {
                let (text, was_utf16) = decode_xml_bytes(&data);
                if was_utf16 {
                    collector.modified = true;
                }
                let (rewritten, changed) = scrub_odf_meta_xml(&name, &text, policy, &mut collector);
                if changed || was_utf16 {
                    final_entries.push((name, rewritten));
                } else {
                    final_entries.push((name, data));
                }
            } else if lower == "meta-inf/manifest.xml" {
                let (text, was_utf16) = decode_xml_bytes(&data);
                if was_utf16 {
                    collector.modified = true;
                }
                let (rewritten, changed) = rewrite_odf_manifest_xml(
                    &name,
                    &text,
                    &removed_parts_lower,
                    policy,
                    &mut collector,
                );
                if changed || was_utf16 {
                    final_entries.push((name, rewritten));
                } else {
                    final_entries.push((name, data));
                }
            } else if lower == "content.xml" || lower == "styles.xml" || lower.ends_with(".xml") {
                let (text, was_utf16) = decode_xml_bytes(&data);
                if was_utf16 {
                    collector.modified = true;
                }
                let (rewritten, changed) =
                    rewrite_odf_content_xml(&name, &text, policy, &mut collector);
                if changed || was_utf16 {
                    final_entries.push((name, rewritten));
                } else {
                    final_entries.push((name, data));
                }
            } else {
                final_entries.push((name, data));
            }
        }
    }

    if collector.disallowed {
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "odf-cdr",
                file_type,
                filename,
                safe_name.to_string(),
                resolved_mime,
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

    collector.content_items.push(make_item(
        6012,
        "ODF-PARTS",
        "odf.structure",
        safe_name,
        format!(
            "Inspected OpenDocument container ({} kept part(s), {} removed part(s))",
            final_entries.len() + 1,
            removed_parts_lower.len()
        ),
        "low",
        "inspected",
        (final_entries.len() + 1) as u32,
    ));

    if !collector.modified {
        return (
            collector.into_report(
                CdrOutcome::Clean,
                policy,
                "odf-cdr",
                file_type,
                filename,
                safe_name.to_string(),
                resolved_mime,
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

    // Rebuild ZIP with `mimetype` written FIRST using `CompressionMethod::Stored` (ODF 1.2 spec)
    let mut out_cursor = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut out_cursor);
        let stored_opts =
            SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        let deflated_opts =
            SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

        if let Some(ref mt) = mimetype_bytes {
            if zw.start_file("mimetype", stored_opts).is_err() || zw.write_all(mt).is_err() {
                record_odf_malformed(
                    safe_name,
                    "Failed to write OpenDocument mimetype entry",
                    ProcessingResultCode::Rejected,
                    &mut collector,
                );
                return (
                    collector.into_report(
                        CdrOutcome::Disallowed,
                        policy,
                        "odf-cdr",
                        file_type,
                        filename,
                        safe_name.to_string(),
                        resolved_mime,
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

        for (name, data) in &final_entries {
            if zw.start_file(name, deflated_opts).is_err() || zw.write_all(data).is_err() {
                record_odf_malformed(
                    name,
                    format!("Failed to write OpenDocument entry '{name}'"),
                    ProcessingResultCode::Rejected,
                    &mut collector,
                );
                return (
                    collector.into_report(
                        CdrOutcome::Disallowed,
                        policy,
                        "odf-cdr",
                        file_type,
                        filename,
                        safe_name.to_string(),
                        resolved_mime,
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
            record_odf_malformed(
                safe_name,
                "Failed to finalize rebuilt OpenDocument ZIP container",
                ProcessingResultCode::Rejected,
                &mut collector,
            );
            return (
                collector.into_report(
                    CdrOutcome::Disallowed,
                    policy,
                    "odf-cdr",
                    file_type,
                    filename,
                    safe_name.to_string(),
                    resolved_mime,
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
    let sanitized_sha256 = sha256_hex(&out_bytes);
    let report = collector.into_report(
        CdrOutcome::Sanitised,
        policy,
        "odf-cdr",
        file_type,
        filename,
        safe_name.to_string(),
        resolved_mime,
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

#[cfg(test)]
mod tests {
    use super::*;

    fn build_zip(entries: &[(&str, &[u8], CompressionMethod)]) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut cursor);
            for &(name, data, method) in entries {
                let opts = SimpleFileOptions::default().compression_method(method);
                zw.start_file(name, opts).unwrap();
                zw.write_all(data).unwrap();
            }
            zw.finish().unwrap();
        }
        cursor.into_inner()
    }

    fn make_dirty_png_with_trailing() -> Vec<u8> {
        let img = image::RgbaImage::from_pixel(4, 4, image::Rgba([20, 120, 220, 255]));
        let mut buf = Cursor::new(Vec::new());
        image::DynamicImage::ImageRgba8(img)
            .write_to(&mut buf, image::ImageFormat::Png)
            .unwrap();
        let mut out = buf.into_inner();
        out.extend_from_slice(b"TRAILING_POLYGLOT_PAYLOAD");
        out
    }

    #[test]
    fn sanitizes_dirty_odt_preserves_stored_mimetype_and_is_idempotent() {
        let dirty_png = make_dirty_png_with_trailing();
        let content_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:script="urn:oasis:names:tc:opendocument:xmlns:script:1.0" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" xmlns:xlink="http://www.w3.org/1999/xlink">
  <office:scripts><office:script script:language="ooo:Basic">Shell("calc")</office:script></office:scripts>
  <office:event-listeners><script:event-listener script:event-name="dom:load" xlink:href="javascript:alert(1)"/></office:event-listeners>
  <office:body>
    <office:text>
      <table:dde-source office:dde-application="cmd" office:dde-topic="/c calc"/>
      <draw:object-ole xlink:href="Object 1"/>
      <text:p><text:a xlink:href="https://evil.example/track">Click</text:a> Hello ODF</text:p>
      <draw:image xlink:href="Pictures/logo.png"/>
    </office:text>
  </office:body>
</office:document-content>"#;

        let meta_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-meta xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:meta="urn:oasis:names:tc:opendocument:xmlns:meta:1.0">
  <office:meta>
    <dc:creator>Secret Author</dc:creator>
    <meta:editing-cycles>7</meta:editing-cycles>
  </office:meta>
</office:document-meta>"#;

        let manifest_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0">
  <manifest:file-entry manifest:full-path="/" manifest:media-type="application/vnd.oasis.opendocument.text"/>
  <manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/>
  <manifest:file-entry manifest:full-path="meta.xml" manifest:media-type="text/xml"/>
  <manifest:file-entry manifest:full-path="Pictures/logo.png" manifest:media-type="image/png"/>
  <manifest:file-entry manifest:full-path="Basic/Standard/Module1.xml" manifest:media-type="text/xml"/>
  <manifest:file-entry manifest:full-path="Object 1/content.xml" manifest:media-type="text/xml"/>
</manifest:manifest>"#;

        let odt = build_zip(&[
            (
                "mimetype",
                b"application/vnd.oasis.opendocument.text",
                CompressionMethod::Stored,
            ),
            ("content.xml", content_xml, CompressionMethod::Deflated),
            ("meta.xml", meta_xml, CompressionMethod::Deflated),
            (
                "META-INF/manifest.xml",
                manifest_xml,
                CompressionMethod::Deflated,
            ),
            (
                "Basic/Standard/Module1.xml",
                b"<script:module>Sub Main\nShell(\"calc\")\nEnd Sub</script:module>",
                CompressionMethod::Deflated,
            ),
            (
                "Object 1/content.xml",
                b"<ole/>",
                CompressionMethod::Deflated,
            ),
            ("Pictures/logo.png", &dirty_png, CompressionMethod::Deflated),
        ]);

        assert!(zip_contains_odf_mimetype(&odt));

        let policy = CdrPolicy::preset_default();
        let sha1 = sha256_hex(&odt);
        let (rep1, out1) = protect_odf(
            &odt,
            "document/office/odt",
            "report.odt",
            "report.odt",
            &sha1,
            &policy,
            Instant::now(),
        );
        assert_eq!(rep1.outcome, CdrOutcome::Sanitised);
        assert!(rep1.sanitisation_items.iter().any(|i| i.item_id == 6008));
        assert!(rep1.sanitisation_items.iter().any(|i| i.item_id == 6009));
        assert!(rep1.sanitisation_items.iter().any(|i| i.item_id == 6010));
        assert!(rep1.sanitisation_items.iter().any(|i| i.item_id == 6011));

        let clean = out1.expect("rebuilt odt bytes");
        // Verify ODF 1.2 spec: `mimetype` is FIRST entry and `CompressionMethod::Stored`
        let mut z = ZipArchive::new(Cursor::new(&clean)).expect("valid rebuilt zip");
        {
            let first = z.by_index_raw(0).unwrap();
            assert_eq!(first.name().unwrap().as_ref(), "mimetype");
            assert_eq!(first.compression(), CompressionMethod::Stored);
        }
        assert!(z.by_name("Basic/Standard/Module1.xml").is_err());
        assert!(z.by_name("Object 1/content.xml").is_err());

        let mut new_content = String::new();
        z.by_name("content.xml")
            .unwrap()
            .read_to_string(&mut new_content)
            .unwrap();
        assert!(new_content.contains("Hello ODF"));
        assert!(new_content.contains("Pictures/logo.png"));
        assert!(!new_content.contains("office:scripts"));
        assert!(!new_content.contains("dde-source"));
        assert!(!new_content.contains("https://evil.example"));

        let mut new_manifest = String::new();
        z.by_name("META-INF/manifest.xml")
            .unwrap()
            .read_to_string(&mut new_manifest)
            .unwrap();
        assert!(!new_manifest.contains("Basic/Standard/Module1.xml"));
        assert!(!new_manifest.contains("Object 1/content.xml"));
        assert!(new_manifest.contains("content.xml"));

        // Pass 2 must be Clean
        let sha2 = sha256_hex(&clean);
        let (rep2, out2) = protect_odf(
            &clean,
            "document/office/odt",
            "report.odt",
            "report.odt",
            &sha2,
            &policy,
            Instant::now(),
        );
        assert_eq!(rep2.outcome, CdrOutcome::Clean);
        assert!(rep2.sanitisation_items.is_empty());
        assert!(rep2.issue_items.is_empty());
        assert_eq!(out2.as_deref(), Some(clean.as_slice()));
    }

    #[test]
    fn fails_closed_on_zip_slip_in_odf() {
        let bad_odt = build_zip(&[
            (
                "mimetype",
                b"application/vnd.oasis.opendocument.text",
                CompressionMethod::Stored,
            ),
            ("../../evil.txt", b"traversal", CompressionMethod::Deflated),
        ]);
        let policy = CdrPolicy::preset_default();
        let sha = sha256_hex(&bad_odt);
        let (rep, out) = protect_odf(
            &bad_odt,
            "document/office/odt",
            "slip.odt",
            "slip.odt",
            &sha,
            &policy,
            Instant::now(),
        );
        assert_eq!(rep.outcome, CdrOutcome::Disallowed);
        assert!(out.is_none());
        assert!(rep.issue_items.iter().any(|i| i.item_id == 6012));
    }
}
