use std::collections::BTreeSet;
use std::io::{Cursor, Read, Write};
use std::time::Instant;

use gantry_identify::open_zip_validated;
use gantry_models::{CdrAnalysisReport, CdrOutcome, CdrPolicy, PolicyAction, ProcessingResultCode};
use quick_xml::events::{BytesRef, BytesStart, Event};
use quick_xml::{Reader, Writer};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use super::html_svg::{looks_like_svg, protect_html_svg};
use super::image::{detect_image_format, protect_image};
use super::ooxml::decode_xml_bytes;
use super::{
    canonicalize_zip_rel_path, formula_uses_dde, is_timed_out, is_vector_drawing, is_zip_slip_path,
    largest_part, largest_total, make_item, media, sha256_hex, zip_has_trailing_after_eocd,
    ReportCollector, DRAWING_REMOVED, MIN_EXPANSION_FLOOR_BYTES,
};

const MAX_ODF_ENTRIES: usize = 10_000;
const MAX_MIMETYPE_BYTES: u64 = 256;
const ODF_MIMETYPE_PREFIX: &str = "application/vnd.oasis.opendocument.";

/// ODF XML local element names containing scripts, event handlers, applets, plugins, or OLE objects (`6008`).
/// Matched namespace-agnostically so custom prefixes (e.g. `xmlns:o`, `presentation:event-listener`,
/// `text:script`, `office:script`, `draw:object`) cannot bypass stripping.
const ODF_SCRIPT_LOCAL_NAMES: &[&str] = &[
    "scripts",
    "script",
    "event-listener",
    "event-listeners",
    "applet",
    "plugin",
    "object-ole",
    "object",
];

/// ODF XML local element names containing DDE dynamic external data links (`6009`).
const ODF_DDE_LOCAL_NAMES: &[&str] = &[
    "dde-source",
    "dde-connection-decls",
    "dde-connection-decl",
    "dde-connection",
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
/// `application/vnd.oasis.opendocument.` (scanning all entries without silent truncation).
#[allow(dead_code)]
pub(crate) fn zip_contains_odf_mimetype(bytes: &[u8]) -> bool {
    let Ok(mut archive) = open_zip_validated(bytes) else {
        return false;
    };
    for i in 0..archive.len() {
        let is_mimetype = match archive.by_index_raw(i) {
            Ok(raw) => {
                raw.size() <= MAX_MIMETYPE_BYTES
                    && !raw.encrypted()
                    && raw
                        .name()
                        .map(|n| canonicalize_zip_rel_path(n.as_ref()) == "mimetype")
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
                    return buf.len() as u64 <= MAX_MIMETYPE_BYTES
                        && buf.starts_with(ODF_MIMETYPE_PREFIX.as_bytes());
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

/// Whether an element shows something from the metadata of the file, or who has it open. The text
/// that it shows is kept instead, because a program would look the value up again and find nothing.
fn shows_metadata(qname: &str) -> bool {
    let Some(name) = qname.strip_prefix("text:") else {
        return false;
    };
    name.starts_with("author-")
        || name.starts_with("sender-")
        || matches!(
            name,
            "creator"
                | "description"
                | "editing-cycles"
                | "editing-duration"
                | "initial-creator"
                | "keywords"
                | "print-date"
                | "print-time"
                | "printed-by"
                | "creation-date"
                | "creation-time"
                | "modification-date"
                | "modification-time"
                | "subject"
                | "title"
                | "user-defined"
        )
}

/// The folder of a document inside this one, if this is one of its parts: `object 1` for
/// `object 1/content.xml`. Charts, formulas, and tables from a spreadsheet are kept like that, as
/// the same kind of XML that the outer document is made of. The name can be anything.
fn inner_document(path_lower: &str) -> Option<&str> {
    let (folder, part) = path_lower.split_once('/')?;
    let is_part = matches!(
        part,
        "content.xml" | "styles.xml" | "meta.xml" | "settings.xml"
    );
    let is_other = matches!(
        folder,
        "basic"
            | "configurations2"
            | "dialogs"
            | "fonts"
            | "meta-inf"
            | "objectreplacements"
            | "pictures"
            | "scripts"
            | "thumbnails"
            | "versions"
    );
    (is_part && !is_other).then_some(folder)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InnerKind {
    /// A chart or a formula, which can hold nothing else.
    Drawn,
    /// A whole spreadsheet, text, or presentation.
    Document,
}

/// What the content of an inner document is, or `None` if it is something else.
fn inner_document_kind(content: &[u8]) -> Option<InnerKind> {
    let (text, _) = decode_xml_bytes(content);
    let mut reader = Reader::from_str(&text);
    let mut in_document = false;
    let mut in_body = false;
    loop {
        let name = match reader.read_event().ok()? {
            Event::Start(e) => e.local_name().as_ref().to_ascii_lowercase(),
            Event::Empty(e) if in_body => e.local_name().as_ref().to_ascii_lowercase(),
            Event::Eof => return None,
            _ => continue,
        };
        match name.as_str() {
            "math" if !in_document => return Some(InnerKind::Drawn),
            "document-content" => in_document = true,
            _ if !in_document => return None,
            "body" => in_body = true,
            "chart" if in_body => return Some(InnerKind::Drawn),
            _ if in_body => return Some(InnerKind::Document),
            _ => {}
        }
    }
}

/// Which parts of a package are still there.
#[derive(Debug, Default)]
struct OdfParts {
    kept: BTreeSet<String>,
    removed: BTreeSet<String>,
    /// Drawings that a picture stands in for, under the name of the drawing.
    replaced: BTreeSet<String>,
}

impl OdfParts {
    fn has(parts: &BTreeSet<String>, path: &str) -> bool {
        let inside = format!("{path}/");
        let next = parts.range(inside.clone()..).next();
        parts.contains(path) || next.is_some_and(|part| part.starts_with(&inside))
    }

    /// The part that a link in the part at `path` leads to, if that is within the package.
    fn target(path: &str, link: &str) -> Option<String> {
        let link = link.trim();
        if link.is_empty() || link.starts_with(['#', '/']) || link.contains(':') {
            return None;
        }
        let folder = path.rsplit_once('/').map_or("", |(folder, _)| folder);
        let link = link.replace("%20", " ");
        Some(canonicalize_zip_rel_path(&format!("{folder}/{link}")))
    }

    /// Whether a link leads to a part that was removed. LibreOffice does not open a document with a
    /// picture missing.
    fn is_gone(&self, path: &str, link: &str) -> bool {
        Self::target(path, link).is_some_and(|target| {
            Self::has(&self.removed, &target) && !Self::has(&self.kept, &target)
        })
    }

    /// Whether an element shows a document inside this one, which is rebuilt like the rest.
    fn shows_inner_document(&self, path: &str, element: &BytesStart<'_>) -> bool {
        element.local_name().as_ref() == "object"
            && element.attributes().flatten().any(|attr| {
                let link = attr.normalized_value(quick_xml::XmlVersion::default());
                let target = link.ok().and_then(|link| Self::target(path, &link));
                attr.key.local_name().as_ref() == "href"
                    && target
                        .is_some_and(|folder| self.kept.contains(&format!("{folder}/content.xml")))
            })
    }

    /// Whether an element plays a recording that is in this document, and was cleaned.
    fn plays_recording(&self, path: &str, element: &BytesStart<'_>) -> bool {
        let value = |name: &str| {
            let mut attributes = element.attributes().flatten();
            let attr = attributes.find(|attr| attr.key.local_name().as_ref() == name)?;
            let value = attr.normalized_value(quick_xml::XmlVersion::default());
            value.ok().map(|value| value.into_owned())
        };
        let target = || Self::target(path, &value("href")?);
        let is_recording = |kind: String| {
            kind == "application/vnd.sun.star.media"
                || kind.starts_with("video/")
                || kind.starts_with("audio/")
        };
        element.local_name().as_ref() == "plugin"
            && value("mime-type").is_some_and(is_recording)
            && target().is_some_and(|part| holds_recordings(&part) && self.kept.contains(&part))
    }
}

/// Whether LibreOffice keeps video and sound at this path. The second one is what it makes of a
/// PowerPoint file.
fn holds_recordings(path: &str) -> bool {
    let path = path.to_ascii_lowercase();
    path.starts_with("media/") || path.starts_with("ppt/media/")
}

/// ODF 1.2/1.3 package part allow-list. Parts outside this allow-list (arbitrary binaries,
/// OLE blobs not prefixed `Object `, non-Pictures SVGs, HTML payloads, executables) are dropped.
fn is_odf_allowlisted_part(path_lower: &str) -> bool {
    matches!(
        path_lower,
        "mimetype"
            | "content.xml"
            | "styles.xml"
            | "meta.xml"
            | "settings.xml"
            | "manifest.rdf"
            | "meta-inf/manifest.xml"
    ) || path_lower.starts_with("pictures/")
        || path_lower.starts_with("thumbnails/")
        || holds_recordings(path_lower)
        || path_lower.starts_with("fonts/")
        || (path_lower.ends_with(".rdf") && !path_lower.contains('/'))
        || (path_lower.starts_with("meta-inf/") && path_lower.ends_with(".rdf"))
}

fn is_odf_signature_part(path_lower: &str) -> bool {
    path_lower.starts_with("meta-inf/") && path_lower.contains("signature")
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

fn matches_local_name_list(local_lower: &str, list: &[&str]) -> bool {
    list.contains(&local_lower)
}

fn resolve_odf_general_ref(r: &BytesRef<'_>) -> Result<String, String> {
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

fn check_odf_xml_budget(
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
            format!("ODF CDR exceeded {}s timeout", policy.sys.timeout_secs),
            "high",
            ProcessingResultCode::TimeoutExceeded,
        );
        return false;
    }
    if collector.object_count.saturating_add(elem_count) > policy.sys.max_element_count() {
        record_odf_malformed(
            path,
            format!(
                "The document has more XML elements than the limit of {}",
                policy.sys.max_element_count()
            ),
            ProcessingResultCode::StructuralLimitExceeded,
            collector,
        );
        return false;
    }
    true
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

/// Classify an ODF `xlink:href` / `href` attribute using a strict RFC 3986 scheme allowlist:
/// only scheme-less relative internal package references (no `:` before `/`, `?`, or `#`) are
/// `SafeInternal`. LibreOffice script/command/macro schemes and active `data:` URIs are
/// `DangerousScript`, and all other URI schemes or UNC/protocol-relative paths are `ExternalLink`.
fn classify_odf_href(raw: &str) -> HrefClass {
    let norm: String = raw
        .chars()
        .filter(|&c| (c as u32) > 0x20)
        .map(|c| c.to_ascii_lowercase())
        .collect();

    if norm.starts_with("javascript:")
        || norm.starts_with("vbscript:")
        || norm.starts_with("livescript:")
        || norm.starts_with("vnd.sun.star.script:")
        || norm.starts_with("macro:")
        || norm.starts_with(".uno:")
        || norm.starts_with("service:")
        || norm.starts_with("starbasic:")
    {
        return HrefClass::DangerousScript;
    }

    if norm.starts_with("data:") {
        let safe_raster_data = norm.starts_with("data:image/png;")
            || norm.starts_with("data:image/jpeg;")
            || norm.starts_with("data:image/gif;")
            || norm.starts_with("data:image/webp;");
        return if safe_raster_data {
            HrefClass::ExternalLink
        } else {
            HrefClass::DangerousScript
        };
    }

    if norm.starts_with("\\\\") || norm.starts_with("//") {
        return HrefClass::ExternalLink;
    }

    // Any RFC 3986 scheme prefix (`:` before `/`, `?`, or `#`) is an external/handler URI.
    if let Some(colon_pos) = norm.find(':') {
        let before_colon = &norm[..colon_pos];
        if !before_colon.is_empty()
            && !before_colon.contains('/')
            && !before_colon.contains('?')
            && !before_colon.contains('#')
        {
            return HrefClass::ExternalLink;
        }
    }

    HrefClass::SafeInternal
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OdfFormulaThreat {
    Dde,
    ExternalLink,
}

fn contains_odf_formula_func(upper: &str, func: &str) -> bool {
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
            let mut prefix = &upper[..idx];
            loop {
                if let Some(rest) = prefix.strip_suffix("_XLFN.") {
                    prefix = rest;
                } else if let Some(rest) = prefix.strip_suffix("_XLWS.") {
                    prefix = rest;
                } else if let Some(rest) = prefix.strip_suffix("COM.MICROSOFT.") {
                    prefix = rest;
                } else {
                    break;
                }
            }
            if prefix.is_empty() {
                true
            } else {
                let prev = prefix.as_bytes()[prefix.len() - 1];
                !prev.is_ascii_alphanumeric() && prev != b'_'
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

fn classify_odf_formula(raw: &str) -> Option<OdfFormulaThreat> {
    let upper = raw.to_ascii_uppercase();
    if formula_uses_dde(raw)
        || upper.contains("CMD.EXE")
        || upper.contains("POWERSHELL")
        || [
            "DDE",
            "CALL",
            "REGISTER",
            "REGISTER.ID",
            "EXEC",
            "RUN",
            "FOPEN",
        ]
        .iter()
        .any(|f| contains_odf_formula_func(&upper, f))
    {
        return Some(OdfFormulaThreat::Dde);
    }
    if ["WEBSERVICE", "FILTERXML", "HYPERLINK", "RTD"]
        .iter()
        .any(|f| contains_odf_formula_func(&upper, f))
        || upper.contains("HTTP://")
        || upper.contains("HTTPS://")
        || upper.contains("FTP://")
        || upper.contains("FILE://")
        || upper.contains("SMB://")
        || upper.contains("\\\\")
        || upper.contains("VND.SUN.STAR.SCRIPT:")
        || upper.contains("MACRO:")
        || upper.contains(".UNO:")
    {
        return Some(OdfFormulaThreat::ExternalLink);
    }
    None
}

/// Filter `xlink:href`/`href` and ODS `table:formula`/`table:expression` attributes on a Start
/// or Empty tag in ODF XML in strictly `O(N)` time.
fn filter_odf_tag_attrs(
    e: &BytesStart<'_>,
    path: &str,
    parts: &OdfParts,
    policy: &CdrPolicy,
    collector: &mut ReportCollector,
) -> Result<Option<BytesStart<'static>>, String> {
    let attrs = extract_xml_attrs(e)?;
    let mut drop_mask = vec![false; attrs.len()];
    let mut any_dropped = false;

    for (idx, (raw_k, local_k, val)) in attrs.iter().enumerate() {
        let is_href = raw_k.eq_ignore_ascii_case("xlink:href") || local_k == "href";
        if is_href {
            match classify_odf_href(val) {
                HrefClass::SafeInternal if parts.is_gone(path, val) => {
                    for (drop, (key, ..)) in drop_mask.iter_mut().zip(&attrs) {
                        *drop |= key.to_ascii_lowercase().starts_with("xlink:");
                    }
                    drop_mask[idx] = true;
                    any_dropped = true;
                }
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
                        drop_mask[idx] = true;
                        any_dropped = true;
                    }
                    if collector.disallowed {
                        return Ok(None);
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
                        drop_mask[idx] = true;
                        any_dropped = true;
                    }
                    if collector.disallowed {
                        return Ok(None);
                    }
                }
            }
            continue;
        }

        if local_k == "formula" || local_k == "expression" {
            match classify_odf_formula(val) {
                Some(OdfFormulaThreat::Dde) => {
                    if collector.apply(
                        policy.ooxml.dde_connections,
                        6009,
                        "ODF-EXTLINK",
                        "odf.external_links",
                        path,
                        format!(
                            "Dangerous ODS DDE/command formula attribute '{raw_k}' in '{path}'"
                        ),
                        "high",
                    ) {
                        drop_mask[idx] = true;
                        any_dropped = true;
                    }
                    if collector.disallowed {
                        return Ok(None);
                    }
                }
                Some(OdfFormulaThreat::ExternalLink) => {
                    if collector.apply(
                        policy.ooxml.external_links,
                        6009,
                        "ODF-EXTLINK",
                        "odf.external_links",
                        path,
                        format!("External ODS formula attribute '{raw_k}' in '{path}'"),
                        "high",
                    ) {
                        drop_mask[idx] = true;
                        any_dropped = true;
                    }
                    if collector.disallowed {
                        return Ok(None);
                    }
                }
                None => {}
            }
        }
    }

    if !any_dropped {
        return Ok(None);
    }

    let name_str = e.name().as_ref().to_string();
    let mut rebuilt = BytesStart::new(name_str);
    for (idx, (raw_k, _, val)) in attrs.iter().enumerate() {
        if !drop_mask[idx] {
            rebuilt.push_attribute((raw_k.as_str(), val.as_str()));
        }
    }
    Ok(Some(rebuilt.into_owned()))
}

/// Streaming `quick-xml` rewriter for ODF `content.xml`, `styles.xml`, `.rdf`, and auxiliary XML parts.
fn rewrite_odf_content_xml(
    path: &str,
    xml: &str,
    parts: &OdfParts,
    policy: &CdrPolicy,
    started: Instant,
    collector: &mut ReportCollector,
) -> (Vec<u8>, bool) {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);
    let mut writer = Writer::new(Cursor::new(Vec::new()));
    let mut skip_depth: usize = 0;
    let mut changed = false;
    let mut elem_count = 0usize;
    let mut unlinked_fields = false;

    loop {
        if elem_count.is_multiple_of(1024)
            && !check_odf_xml_budget(path, elem_count, policy, started, collector)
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
                let qname = e.name().as_ref().to_string();
                let (_, local) = split_qname_lower(&qname);
                if policy.ooxml.metadata == PolicyAction::Sanitise && shows_metadata(&qname) {
                    changed = true;
                    unlinked_fields = true;
                    continue;
                }

                if matches_local_name_list(&local, ODF_SCRIPT_LOCAL_NAMES)
                    && !parts.shows_inner_document(path, &e)
                    && !parts.plays_recording(path, &e)
                {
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
                } else if matches_local_name_list(&local, ODF_DDE_LOCAL_NAMES) {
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

                match filter_odf_tag_attrs(&e, path, parts, policy, collector) {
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
                let (_, local) = split_qname_lower(&qname);

                if matches_local_name_list(&local, ODF_SCRIPT_LOCAL_NAMES)
                    && !parts.shows_inner_document(path, &e)
                    && !parts.plays_recording(path, &e)
                {
                    if collector.apply(
                        policy.ooxml.macros,
                        6008,
                        // LibreOffice writes an empty list of scripts in every file.
                        if local == "scripts" {
                            "ODF-SETTINGS"
                        } else {
                            "ODF-SCRIPT"
                        },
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
                } else if matches_local_name_list(&local, ODF_DDE_LOCAL_NAMES) {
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

                match filter_odf_tag_attrs(&e, path, parts, policy, collector) {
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
                if policy.ooxml.metadata == PolicyAction::Sanitise
                    && shows_metadata(e.name().as_ref())
                {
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
            Ok(Event::GeneralRef(r)) => {
                if let Err(err) = resolve_odf_general_ref(&r) {
                    record_odf_malformed(
                        path,
                        format!("Malformed XML entity in ODF part '{path}': {err}"),
                        ProcessingResultCode::Rejected,
                        collector,
                    );
                    return (Vec::new(), false);
                }
                if skip_depth == 0
                    && writer
                        .write_event(Event::GeneralRef(r.into_owned()))
                        .is_err()
                {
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
    if unlinked_fields {
        collector.record_remedy(
            6010,
            "ODF-META",
            "odf.metadata",
            path,
            "Kept the text of fields that show metadata, without the link to it",
            "low",
        );
    }
    if changed {
        (writer.into_inner().into_inner(), true)
    } else {
        (xml.as_bytes().to_vec(), false)
    }
}

/// Scrub author/creator/editing stats from ODF `meta.xml` (`6010` `ODF-META`), while STILL
/// applying active-element (script/DDE) and URI/formula attribute filtering to all kept tags
/// regardless of `policy.ooxml.metadata`.
fn scrub_odf_meta_xml(
    path: &str,
    xml: &str,
    parts: &OdfParts,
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
            && !check_odf_xml_budget(path, elem_count, policy, started, collector)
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
                let qname = e.name().as_ref().to_string();
                let (_, local) = split_qname_lower(&qname);

                if matches_local_name_list(&local, ODF_SCRIPT_LOCAL_NAMES) {
                    if collector.apply(
                        policy.ooxml.macros,
                        6008,
                        "ODF-SCRIPT",
                        "odf.scripts",
                        path,
                        format!("OpenDocument active/script element <{qname}> in {path}"),
                        "high",
                    ) {
                        skip_depth = 1;
                        changed = true;
                        continue;
                    }
                    if collector.disallowed {
                        return (Vec::new(), false);
                    }
                } else if matches_local_name_list(&local, ODF_DDE_LOCAL_NAMES) {
                    if collector.apply(
                        policy.ooxml.dde_connections,
                        6009,
                        "ODF-EXTLINK",
                        "odf.external_links",
                        path,
                        format!("OpenDocument DDE external link element <{qname}> in {path}"),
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

                match filter_odf_tag_attrs(&e, path, parts, policy, collector) {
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
                let (_, local) = split_qname_lower(&qname);

                if matches_local_name_list(&local, ODF_SCRIPT_LOCAL_NAMES) {
                    if collector.apply(
                        policy.ooxml.macros,
                        6008,
                        "ODF-SCRIPT",
                        "odf.scripts",
                        path,
                        format!("OpenDocument active/script element <{qname}/> in {path}"),
                        "high",
                    ) {
                        changed = true;
                        continue;
                    }
                    if collector.disallowed {
                        return (Vec::new(), false);
                    }
                } else if matches_local_name_list(&local, ODF_DDE_LOCAL_NAMES) {
                    if collector.apply(
                        policy.ooxml.dde_connections,
                        6009,
                        "ODF-EXTLINK",
                        "odf.external_links",
                        path,
                        format!("OpenDocument DDE external link element <{qname}/> in {path}"),
                        "medium",
                    ) {
                        changed = true;
                        continue;
                    }
                    if collector.disallowed {
                        return (Vec::new(), false);
                    }
                }

                if ODF_META_FIELDS.contains(&local.as_str()) {
                    if policy.ooxml.metadata != PolicyAction::Allow {
                        matched_fields.push(qname);
                    }
                    if policy.ooxml.metadata == PolicyAction::Sanitise {
                        changed = true;
                        continue;
                    }
                }

                match filter_odf_tag_attrs(&e, path, parts, policy, collector) {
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
            Ok(Event::GeneralRef(r)) => {
                if let Err(err) = resolve_odf_general_ref(&r) {
                    record_odf_malformed(
                        path,
                        format!("Malformed XML entity in ODF part '{path}': {err}"),
                        ProcessingResultCode::Rejected,
                        collector,
                    );
                    return (Vec::new(), false);
                }
                if skip_depth == 0
                    && writer
                        .write_event(Event::GeneralRef(r.into_owned()))
                        .is_err()
                {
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

/// The entry of a drawing that a picture stands in for, with the type of the picture.
fn as_picture_entry(
    e: &BytesStart<'_>,
    local: &str,
    parts: &OdfParts,
) -> Option<BytesStart<'static>> {
    if local != "file-entry" || parts.replaced.is_empty() {
        return None;
    }
    let attrs = extract_xml_attrs(e).ok()?;
    let path = attrs.iter().find(|(_, key, _)| key == "full-path")?;
    if !parts.replaced.contains(&canonicalize_zip_rel_path(&path.2)) {
        return None;
    }
    let mut entry = BytesStart::new(e.name().as_ref().to_string());
    for (key, local, value) in &attrs {
        let value = if local == "media-type" {
            "image/png"
        } else {
            value
        };
        entry.push_attribute((key.as_str(), value));
    }
    Some(entry)
}

/// Prune stripped parts from `META-INF/manifest.xml` so LibreOffice / ODF readers open
/// the rebuilt archive cleanly without broken manifest references.
fn rewrite_odf_manifest_xml(
    path: &str,
    xml: &str,
    parts: &OdfParts,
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

    let should_prune_entry = |e: &BytesStart<'_>| -> Result<bool, String> {
        let attrs = extract_xml_attrs(e)?;
        let full_path = attrs
            .iter()
            .find(|(rk, lk, _)| rk.eq_ignore_ascii_case("manifest:full-path") || lk == "full-path")
            .map(|(_, _, v)| canonicalize_zip_rel_path(v.trim()))
            .unwrap_or_default();
        if full_path.is_empty() {
            return Ok(false);
        }
        if parts.removed.contains(&full_path) {
            return Ok(true);
        }
        Ok(policy.ooxml.macros == PolicyAction::Sanitise
            && is_stripped_odf_part_path(&full_path)
            && !OdfParts::has(&parts.kept, &full_path))
    };

    loop {
        if elem_count.is_multiple_of(1024)
            && !check_odf_xml_budget(path, elem_count, policy, started, collector)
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
                let picture = as_picture_entry(&e, &local, parts);
                changed |= picture.is_some();
                let e = picture.unwrap_or_else(|| e.into_owned());
                if writer.write_event(Event::Start(e)).is_err() {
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
                elem_count += 1;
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
                let picture = as_picture_entry(&e, &local, parts);
                changed |= picture.is_some();
                let e = picture.unwrap_or_else(|| e.into_owned());
                if writer.write_event(Event::Empty(e)).is_err() {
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
            Ok(Event::GeneralRef(r)) => {
                if let Err(err) = resolve_odf_general_ref(&r) {
                    record_odf_malformed(
                        path,
                        format!("Malformed XML entity in {path}: {err}"),
                        ProcessingResultCode::Rejected,
                        collector,
                    );
                    return (Vec::new(), false);
                }
                if skip_depth == 0
                    && writer
                        .write_event(Event::GeneralRef(r.into_owned()))
                        .is_err()
                {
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

    collector.object_count = collector.object_count.saturating_add(elem_count);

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
#[allow(dead_code)]
pub(crate) fn protect_odf(
    bytes: &[u8],
    file_type: &str,
    filename: &str,
    safe_name: &str,
    original_sha256: &str,
    policy: &CdrPolicy,
    started: Instant,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    let mut shared_uncompressed = 0u64;
    protect_odf_with_budget(
        bytes,
        file_type,
        filename,
        safe_name,
        original_sha256,
        policy,
        &mut shared_uncompressed,
        started,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn protect_odf_with_budget(
    bytes: &[u8],
    file_type: &str,
    filename: &str,
    safe_name: &str,
    original_sha256: &str,
    policy: &CdrPolicy,
    shared_uncompressed: &mut u64,
    started: Instant,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    let mut collector = ReportCollector::new();
    let default_mime = "application/vnd.oasis.opendocument.text".to_string();

    let mut archive = match open_zip_validated(bytes) {
        Ok(a) => a,
        Err(reason) => {
            record_odf_malformed(
                safe_name,
                format!("Unable to parse OpenDocument ZIP archive: {reason}"),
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
        }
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
    if !bytes.starts_with(b"PK\x03\x04") {
        collector.record_remedy(
            6012,
            "ODF-POLYGLOT",
            "odf.structure",
            safe_name,
            "Stripped leading polyglot/SFX stub before OpenDocument archive",
            "high",
        );
    }
    if !archive.comment().is_empty() || zip_has_trailing_after_eocd(bytes) {
        collector.record_remedy(
            6012,
            "ODF-POLYGLOT",
            "odf.structure",
            safe_name,
            "Stripped ZIP archive comment or trailing polyglot bytes from OpenDocument archive",
            "high",
        );
    }

    let max_total_bytes = largest_total(policy);
    let max_ratio = policy.sys.max_expansion_ratio;

    let mut total_this_archive: u64 = 0;
    let mut total_rebuilt_bytes: u64 = 0;
    let mut seen_names_lower: BTreeSet<String> = BTreeSet::new();
    let mut removed_parts_lower: BTreeSet<String> = BTreeSet::new();
    let mut replaced_drawings: BTreeSet<String> = BTreeSet::new();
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

        let (raw_name, is_dir, encrypted, unix_mode, declared_size, compressed_size, compression) = {
            match archive.by_index_raw(i) {
                Ok(raw) => match raw.name() {
                    Ok(n) => (
                        n.into_owned(),
                        raw.is_dir(),
                        raw.encrypted(),
                        raw.unix_mode(),
                        raw.size(),
                        raw.compressed_size(),
                        raw.compression(),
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
            collector.modified = true;
            continue;
        }

        let max_stream_bytes = largest_part(policy, compressed_size.min(bytes.len() as u64));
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
        if declared_size > MIN_EXPANSION_FLOOR_BYTES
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
        if shared_uncompressed.saturating_add(declared_size) > max_total_bytes {
            record_odf_malformed(
                &raw_name,
                "OpenDocument archive exceeds total uncompressed size limit",
                ProcessingResultCode::ExceededArchiveSize,
                &mut collector,
            );
            break;
        }

        let name = if raw_name.contains('\\') {
            let norm = raw_name.replace('\\', "/");
            collector.record_remedy(
                6012,
                "ODF-NORM-PATH",
                "odf.structure",
                &raw_name,
                format!("Normalized internal backslash OpenDocument path '{raw_name}' -> '{norm}'"),
                "high",
            );
            norm
        } else {
            raw_name
        };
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
        let remaining_total = max_total_bytes.saturating_sub(*shared_uncompressed);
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
            || shared_uncompressed.saturating_add(actual_size) > max_total_bytes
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
        if actual_size > MIN_EXPANSION_FLOOR_BYTES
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
        *shared_uncompressed = shared_uncompressed.saturating_add(actual_size);
        total_this_archive = total_this_archive.saturating_add(actual_size);
        if total_this_archive > MIN_EXPANSION_FLOOR_BYTES
            && (total_this_archive as f64 / bytes.len().max(1) as f64) > max_ratio
        {
            record_odf_malformed(
                &name,
                "OpenDocument archive aggregate decompression ratio exceeded limit",
                ProcessingResultCode::ExceededArchiveExpansionFactor,
                &mut collector,
            );
            break;
        }

        // Capture required ODF `mimetype` entry (canonical ODF 1.2 requires index 0 + Stored)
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
            if i != 0 || compression != CompressionMethod::Stored {
                collector.record_remedy(
                    6012,
                    "ODF-MIMETYPE-NORM",
                    "odf.structure",
                    "mimetype",
                    "Normalized non-canonical OpenDocument mimetype placement/compression",
                    "low",
                );
            }
            mimetype_bytes = Some(buf);
            continue;
        }

        if inner_document(&name_lower).is_some() {
            kept_entries.push((name, buf));
            continue;
        }

        // Drop Basic/**, Scripts/**, Configurations2/**, ObjectReplacements/**, Object */**
        if is_stripped_odf_part_path(&name_lower) {
            // LibreOffice puts toolbar settings in nearly every file.
            let (code, what, risk) = if name_lower.starts_with("configurations2") {
                ("ODF-SETTINGS", "toolbar settings", "low")
            } else if name_lower.starts_with("objectreplacements") {
                // Drawn again from the object itself.
                ("ODF-IMAGE", "preview of an object", "low")
            } else if name_lower.starts_with("object") {
                ("ODF-OBJECT", "embedded object", "medium")
            } else {
                ("ODF-SCRIPT", "script or macro", "high")
            };
            if collector.apply(
                policy.ooxml.macros,
                6008,
                code,
                "odf.scripts",
                &name,
                format!("Stripped OpenDocument {what} '{name}'"),
                risk,
            ) {
                removed_parts_lower.insert(name_lower);
                continue;
            }
            if collector.disallowed {
                break;
            }
            kept_entries.push((name, buf));
            continue;
        }

        // Handle ODF digital signature parts (`META-INF/*signatures*.xml`)
        if is_odf_signature_part(&name_lower) {
            if collector.apply(
                policy.ooxml.digital_signatures,
                6012,
                "ODF-SIG",
                "odf.digital_signatures",
                &name,
                format!("OpenDocument digital signature part '{name}'"),
                "low",
            ) {
                removed_parts_lower.insert(name_lower);
                continue;
            }
            if collector.disallowed {
                break;
            }
            kept_entries.push((name, buf));
            continue;
        }

        // Enforce ODF 1.2/1.3 package part allow-list
        if !is_odf_allowlisted_part(&name_lower) {
            collector.record_remedy(
                6012,
                // Writer keeps where its pages break.
                if name_lower == "layout-cache" {
                    "ODF-SETTINGS"
                } else {
                    "ODF-NONSPEC"
                },
                "odf.structure",
                &name,
                format!("Dropped non-standard unrecognised OpenDocument part '{name}'"),
                "medium",
            );
            removed_parts_lower.insert(name_lower);
            continue;
        }

        // Handle embedded fonts (`Fonts/*`)
        if name_lower.starts_with("fonts/") {
            if collector.apply(
                policy.ooxml.embedded_fonts,
                6012,
                "ODF-FONT",
                "odf.embedded_fonts",
                &name,
                format!("OpenDocument embedded font part '{name}'"),
                "low",
            ) {
                removed_parts_lower.insert(name_lower);
                continue;
            }
            if collector.disallowed {
                break;
            }
            total_rebuilt_bytes = total_rebuilt_bytes.saturating_add(buf.len() as u64);
            if total_rebuilt_bytes > max_total_bytes {
                record_odf_malformed(
                    &name,
                    "OpenDocument rebuilt output byte budget exceeded",
                    ProcessingResultCode::ExceededArchiveSize,
                    &mut collector,
                );
                break;
            }
            kept_entries.push((name, buf));
            continue;
        }

        if holds_recordings(&name_lower) {
            let kept = media::protect_part(&buf, &name, policy, started, &mut collector);
            match kept {
                Some(Some(recording)) => {
                    total_rebuilt_bytes =
                        total_rebuilt_bytes.saturating_add(recording.len() as u64);
                    kept_entries.push((name, recording));
                }
                Some(None) => {
                    removed_parts_lower.insert(name_lower);
                }
                None => {
                    collector.record_remedy(
                        6012,
                        "ODF-NONSPEC",
                        "odf.structure",
                        &name,
                        format!("Dropped '{name}', which is neither video nor sound"),
                        "high",
                    );
                    removed_parts_lower.insert(name_lower);
                }
            }
            continue;
        }

        // Handle embedded images/SVGs under BOTH `Pictures/` and `Thumbnails/`, honoring `policy.ooxml.embedded_images`
        if name_lower.starts_with("pictures/") || name_lower.starts_with("thumbnails/") {
            match policy.ooxml.embedded_images {
                PolicyAction::Disallow => {
                    collector.apply(
                        PolicyAction::Disallow,
                        6011,
                        "ODF-IMAGE",
                        "odf.embedded_images",
                        &name,
                        format!("Embedded OpenDocument image '{name}' disallowed by policy"),
                        "medium",
                    );
                    break;
                }
                PolicyAction::Sanitise => {
                    collector.apply(
                        PolicyAction::Sanitise,
                        6011,
                        "ODF-IMAGE",
                        "odf.embedded_images",
                        &name,
                        format!("Stripped embedded OpenDocument image '{name}'"),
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
                                    collector.push_issue_item(it);
                                }
                                break;
                            }
                            CdrOutcome::Sanitised => {
                                collector.modified = true;
                                collector.push_sanitisation_item(make_item(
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
                                    collector.push_sanitisation_item(it);
                                }
                                for mut it in img_rep.remedy_items {
                                    it.location = format!("{name}::{}", it.location);
                                    collector.push_remedy_item(it);
                                }
                                let out_img = img_out.unwrap_or(buf);
                                total_rebuilt_bytes =
                                    total_rebuilt_bytes.saturating_add(out_img.len() as u64);
                                if total_rebuilt_bytes > max_total_bytes {
                                    record_odf_malformed(
                                        &name,
                                        "OpenDocument rebuilt image output exceeded byte budget",
                                        ProcessingResultCode::ExceededArchiveSize,
                                        &mut collector,
                                    );
                                    break;
                                }
                                kept_entries.push((name, out_img));
                                continue;
                            }
                            CdrOutcome::Clean => {
                                let out_img = img_out.unwrap_or(buf);
                                total_rebuilt_bytes =
                                    total_rebuilt_bytes.saturating_add(out_img.len() as u64);
                                if total_rebuilt_bytes > max_total_bytes {
                                    record_odf_malformed(
                                        &name,
                                        "OpenDocument rebuilt image output exceeded byte budget",
                                        ProcessingResultCode::ExceededArchiveSize,
                                        &mut collector,
                                    );
                                    break;
                                }
                                kept_entries.push((name, out_img));
                                continue;
                            }
                            CdrOutcome::Unsupported => {
                                collector.record_remedy(
                                    6011,
                                    "ODF-IMAGE",
                                    "odf.embedded_images",
                                    &name,
                                    format!(
                                        "Stripped unsupported embedded OpenDocument image '{name}'"
                                    ),
                                    "medium",
                                );
                                removed_parts_lower.insert(name_lower);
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
                                collector.push_sanitisation_item(make_item(
                                    6008,
                                    "ODF-SCRIPT",
                                    "odf.scripts",
                                    &name,
                                    format!(
                                        "Sanitized active content in embedded ODF SVG '{name}'"
                                    ),
                                    "high",
                                    "sanitised",
                                    1,
                                ));
                                let out_svg = svg_out.unwrap_or(buf);
                                total_rebuilt_bytes =
                                    total_rebuilt_bytes.saturating_add(out_svg.len() as u64);
                                if total_rebuilt_bytes > max_total_bytes {
                                    record_odf_malformed(
                                        &name,
                                        "OpenDocument rebuilt SVG output exceeded byte budget",
                                        ProcessingResultCode::ExceededArchiveSize,
                                        &mut collector,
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
                                    6008,
                                    "ODF-SCRIPT",
                                    "odf.scripts",
                                    &name,
                                    format!("Stripped unsupported embedded SVG '{name}'"),
                                    "medium",
                                );
                                removed_parts_lower.insert(name_lower);
                                continue;
                            }
                        }
                    } else {
                        // Drawings (WMF, EMF, and LibreOffice's own format) are common but cannot
                        // be rebuilt. Anything else was smuggled into Pictures/ or Thumbnails/.
                        if is_vector_drawing(&name_lower, &buf) {
                            collector.record_remedy(
                                6011,
                                "ODF-IMAGE",
                                "odf.embedded_images",
                                &name,
                                format!(
                                    "Replaced the drawing '{name}', which cannot be rebuilt, with a note"
                                ),
                                "medium",
                            );
                            replaced_drawings.insert(name_lower);
                            kept_entries.push((name, DRAWING_REMOVED.to_vec()));
                            continue;
                        } else {
                            collector.record_remedy(
                                6012,
                                "ODF-NONSPEC",
                                "odf.structure",
                                &name,
                                format!(
                                    "Dropped unrecognized non-image file '{name}' from OpenDocument media directory"
                                ),
                                "high",
                            );
                        }
                        removed_parts_lower.insert(name_lower);
                        continue;
                    }
                }
            }
        }

        total_rebuilt_bytes = total_rebuilt_bytes.saturating_add(buf.len() as u64);
        if total_rebuilt_bytes > max_total_bytes {
            record_odf_malformed(
                &name,
                "OpenDocument rebuilt output byte budget exceeded",
                ProcessingResultCode::ExceededArchiveSize,
                &mut collector,
            );
            break;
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

    // A document inside this one has to be what its name says.
    let inner: BTreeSet<String> = kept_entries
        .iter()
        .filter_map(|(name, _)| inner_document(&name.to_ascii_lowercase()).map(str::to_string))
        .collect();
    for folder in inner {
        let content = format!("{folder}/content.xml");
        let content = kept_entries
            .iter()
            .find(|(name, _)| name.to_ascii_lowercase() == content);
        match content.and_then(|(_, data)| inner_document_kind(data)) {
            Some(InnerKind::Drawn) => {}
            Some(InnerKind::Document) => {
                if policy.ooxml.embedded_files == PolicyAction::Disallow {
                    collector.apply(
                        PolicyAction::Disallow,
                        6008,
                        "ODF-OBJECT",
                        "odf.scripts",
                        &folder,
                        "Document embedded in an OpenDocument file",
                        "medium",
                    );
                }
            }
            None => {
                collector.record_remedy(
                    6008,
                    "ODF-OBJECT",
                    "odf.scripts",
                    &folder,
                    "Removed an embedded object that is not a document",
                    "medium",
                );
                kept_entries.retain(|(name, _)| {
                    let name = name.to_ascii_lowercase();
                    let is_part = inner_document(&name) == Some(folder.as_str());
                    if is_part {
                        removed_parts_lower.insert(name);
                    }
                    !is_part
                });
            }
        }
    }
    let parts = OdfParts {
        kept: kept_entries
            .iter()
            .map(|(name, _)| name.to_ascii_lowercase())
            .collect(),
        removed: removed_parts_lower,
        replaced: replaced_drawings,
    };

    // Second pass: rewrite content.xml, styles.xml, settings.xml, meta.xml, *.rdf, and META-INF/manifest.xml
    let mut final_entries: Vec<(String, Vec<u8>)> = Vec::with_capacity(kept_entries.len());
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
                    format!("ODF CDR exceeded {}s timeout", policy.sys.timeout_secs),
                    "high",
                    ProcessingResultCode::TimeoutExceeded,
                );
                break;
            }
            let lower = name.to_ascii_lowercase();
            if lower.ends_with(".xml") || lower.ends_with(".rdf") {
                if let Err(why) = crate::xml_text::check_xml_part(&data) {
                    record_odf_malformed(
                        &name,
                        why,
                        ProcessingResultCode::Rejected,
                        &mut collector,
                    );
                    break;
                }
            }
            if lower == "meta.xml" || lower.ends_with("/meta.xml") {
                let (text, was_utf16) = decode_xml_bytes(&data);
                if was_utf16 {
                    collector.modified = true;
                }
                let (rewritten, changed) =
                    scrub_odf_meta_xml(&name, &text, &parts, policy, started, &mut collector);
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
                let (rewritten, changed) =
                    rewrite_odf_manifest_xml(&name, &text, &parts, policy, started, &mut collector);
                if changed || was_utf16 {
                    final_entries.push((name, rewritten));
                } else {
                    final_entries.push((name, data));
                }
            } else if lower == "content.xml"
                || lower == "styles.xml"
                || lower == "settings.xml"
                || lower.ends_with(".xml")
                || lower.ends_with(".rdf")
            {
                let (text, was_utf16) = decode_xml_bytes(&data);
                if was_utf16 {
                    collector.modified = true;
                }
                let (rewritten, changed) =
                    rewrite_odf_content_xml(&name, &text, &parts, policy, started, &mut collector);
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

    collector.push_content_item(make_item(
        6012,
        "ODF-PARTS",
        "odf.structure",
        safe_name,
        format!(
            "Inspected OpenDocument container ({} kept part(s), {} removed part(s))",
            final_entries.len() + 1,
            parts.removed.len()
        ),
        "low",
        "inspected",
        (final_entries.len() + 1) as u32,
    ));

    // Always rebuild ZIP canonically with `mimetype` written FIRST using `CompressionMethod::Stored`
    // (ODF 1.2 spec) — never return raw input bytes verbatim.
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
    if out_bytes.len() as u64 > max_total_bytes {
        record_odf_malformed(
            safe_name,
            "Rebuilt OpenDocument archive exceeded maximum byte budget",
            ProcessingResultCode::ExceededArchiveSize,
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

    let sanitized_sha256 = sha256_hex(&out_bytes);
    let outcome = if collector.modified {
        CdrOutcome::Sanitised
    } else {
        CdrOutcome::Clean
    };
    let report = collector.into_report(
        outcome,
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
    use zip::ZipArchive;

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
    fn charts_are_kept_and_nothing_points_to_what_was_removed() {
        const NAMES: &str = r#"xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" xmlns:xlink="http://www.w3.org/1999/xlink""#;
        let part = |body: &str| {
            format!("<office:document-content {NAMES}><office:body>{body}</office:body></office:document-content>")
        };
        let content = part(concat!(
            r#"<office:text><draw:object xlink:href="./Object 1" xlink:type="simple"/>"#,
            r#"<draw:image xlink:href="./ObjectReplacements/Object 1" xlink:type="simple"/>"#,
            r#"<draw:object xlink:href="./Object%202"/><draw:object xlink:href="./Object 3"/>"#,
            r#"<draw:object xlink:href="./Object 4"/><draw:object xlink:href="Object 9"/>"#,
            r#"<draw:image xlink:href="Pictures/plan.wmf" xlink:show="embed" draw:name="plan"/>"#,
            r#"<draw:image xlink:href="Pictures/logo.png"/>"#,
            r#"<draw:image xlink:href="Pictures/b.bin" draw:name="b"/></office:text>"#,
        ));
        let chart = part(
            r#"<office:chart><office:script>a</office:script><draw:image xlink:href="https://a.example/b"/>Sales</office:chart>"#,
        );
        let table = part("<office:spreadsheet>Costs</office:spreadsheet>");
        let manifest = [
            "Object 1/",
            "Object 1/content.xml",
            "Object 3",
            "Object 4/",
            "ObjectReplacements/Object 1",
            "Pictures/plan.wmf",
        ]
        .map(|path| {
            format!(r#"<manifest:file-entry manifest:full-path="{path}" manifest:media-type="a"/>"#)
        })
        .concat();
        let manifest = format!(
            r#"<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0">{manifest}</manifest:manifest>"#
        );
        let mut logo = make_dirty_png_with_trailing();
        logo.truncate(logo.len() - b"TRAILING_POLYGLOT_PAYLOAD".len());
        let parts: Vec<(&str, &[u8])> = vec![
            ("mimetype", b"application/vnd.oasis.opendocument.text"),
            ("content.xml", content.as_bytes()),
            ("Object 1/content.xml", chart.as_bytes()),
            ("Object 1/Pictures/a.bin", b"MZ"),
            (
                "Object 2/content.xml",
                br#"<math xmlns="http://www.w3.org/1998/Math/MathML"><mi>x</mi></math>"#,
            ),
            ("Object 3", b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"),
            ("Object 4/content.xml", b"<html><script/></html>"),
            ("Object_5/content.xml", table.as_bytes()),
            ("ObjectReplacements/Object 1", b"VCLMTF"),
            ("Pictures/plan.wmf", b"\xD7\xCD\xC6\x9A\0\0"),
            ("Pictures/logo.png", &logo),
            ("Pictures/b.bin", b"MZ"),
            ("META-INF/manifest.xml", manifest.as_bytes()),
        ];
        let entries: Vec<_> = parts
            .iter()
            .map(|(name, data)| match *name {
                "mimetype" => (*name, *data, CompressionMethod::Stored),
                _ => (*name, *data, CompressionMethod::Deflated),
            })
            .collect();
        let protect = |bytes: &[u8], policy: &CdrPolicy| {
            let sha = sha256_hex(bytes);
            protect_odf(
                bytes,
                "document/odt/text",
                "a.odt",
                "a.odt",
                &sha,
                policy,
                Instant::now(),
            )
        };
        let odt = build_zip(&entries);
        let mut policy = CdrPolicy::preset_default();
        let (report, clean) = protect(&odt, &policy);
        let clean = clean.unwrap_or_else(|| panic!("{:?}", report.issue_items));
        assert_eq!(protect(&clean, &policy).0.outcome, CdrOutcome::Clean);

        let mut zip = ZipArchive::new(Cursor::new(&clean)).unwrap();
        let mut read = |name: &str| {
            let mut text = String::new();
            let part = zip.by_name(name).ok();
            part.map(|mut part| part.read_to_string(&mut text).unwrap());
            text
        };
        let content = read("content.xml");
        for kept in [
            r#"xlink:href="./Object 1""#,
            r#"xlink:href="./Object%202""#,
            r#"xlink:href="Pictures/logo.png""#,
            r#"xlink:href="Pictures/plan.wmf""#,
            r#"<draw:image draw:name="b"/>"#,
        ] {
            assert!(content.contains(kept), "{kept}: {content}");
        }
        for gone in ["Object 3", "Object 4", "Object 9", "Replacements", "b.bin"] {
            assert!(!content.contains(gone), "{gone}: {content}");
        }
        let chart = read("Object 1/content.xml");
        assert!(chart.contains("Sales"), "{chart}");
        assert!(
            !chart.contains("script") && !chart.contains("a.example"),
            "{chart}"
        );
        assert!(read("Object 2/content.xml").contains("<mi>x</mi>"));
        assert!(read("Object_5/content.xml").contains("Costs"));
        assert!(read("Object 4/content.xml").is_empty());
        let manifest = read("META-INF/manifest.xml");
        assert!(manifest.contains(r#""Object 1/""#) && !manifest.contains("Object 4"));
        // A picture that says so stands in for the drawing.
        let entry = r#"manifest:full-path="Pictures/plan.wmf" manifest:media-type="image/png""#;
        assert!(manifest.contains(entry), "{manifest}");
        let mut note = Vec::new();
        let mut plan = zip.by_name("Pictures/plan.wmf").unwrap();
        plan.read_to_end(&mut note).unwrap();
        assert_eq!(note, DRAWING_REMOVED);
        drop(plan);

        // A whole document inside this one is an embedded file, and a chart is not.
        policy.ooxml.embedded_files = PolicyAction::Disallow;
        assert!(protect(&odt, &policy).1.is_none());
        let without: Vec<_> = entries
            .into_iter()
            .filter(|(name, ..)| !name.starts_with("Object_5"))
            .collect();
        assert!(protect(&build_zip(&without), &policy).1.is_some());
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
