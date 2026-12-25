//! Pure-Rust Deep CDR rebuilders for standalone XML and JSON payloads.
//!
//! - **XML Deep CDR (`xml-cdr`)**: Blocks XXE/DTD (`<!DOCTYPE`, `<!ENTITY`) fail-closed,
//!   strips processing instructions (`<?...?>`), XML comments (`<!--...-->`), flattens CDATA
//!   wrappers, canonicalizes attribute ordering & whitespace, and rebuilds clean UTF-8 XML.
//! - **JSON Deep CDR (`json-cdr`)**: Validates syntax and bounded nesting depth fail-closed,
//!   recursively canonicalizes all object keys and formatting to destroy whitespace/key-order/
//!   unicode-escape covert channels, and rebuilds deterministic UTF-8 JSON.
//!
//! Both engines guarantee strict Pass-1 -> Pass-2 byte-identical idempotency.

use std::collections::BTreeMap;
use std::io::Cursor;
use std::time::Instant;

use gantry_models::{CdrAnalysisReport, CdrOutcome, CdrPolicy, PolicyAction, ProcessingResultCode};
use quick_xml::events::{BytesDecl, BytesEnd, BytesStart, BytesText, Event};
use quick_xml::{Reader, Writer, XmlVersion};
use serde_json::{Map, Value};

use super::{file_name, is_timed_out, sha256_hex, ReportCollector};

const MAX_XML_DEPTH: usize = 128;
const MAX_JSON_DEPTH: usize = 64;

pub(crate) fn looks_like_xml(bytes: &[u8]) -> bool {
    let slice = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let trimmed = slice
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map(|i| &slice[i..])
        .unwrap_or(&[]);
    trimmed.starts_with(b"<?xml")
}

pub(crate) fn looks_like_json(file_type: &str, name: &str) -> bool {
    matches!(file_type, "text/json" | "application/json")
        || file_name::opens_as_json(name)
        // In a file that opens as text, JSON is text.
        || (file_type == "code/json" && !file_name::is_plain_text(name, false))
}

/// Pure-Rust XML Deep CDR rebuilder (`xml-cdr`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn protect_xml(
    bytes: &[u8],
    file_type: &str,
    original_filename: &str,
    safe_name: &str,
    original_sha256: &str,
    policy: &CdrPolicy,
    started: Instant,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    let mut collector = ReportCollector::new();
    let mime = "application/xml".to_string();

    let raw_slice = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let had_bom = raw_slice.len() != bytes.len();
    let Ok(text) = std::str::from_utf8(raw_slice) else {
        collector.record_issue(
            6101,
            "XML-INVALID-UTF8",
            "xml.structure",
            safe_name,
            "XML payload is not valid UTF-8; blocked fail-closed",
            "high",
            ProcessingResultCode::Rejected,
        );
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "xml-cdr",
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
    };

    // Fail closed immediately on DOCTYPE / ENTITY declarations (XXE & Billion Laughs).
    let upper = text.to_ascii_uppercase();
    if upper.contains("<!DOCTYPE") || upper.contains("<!ENTITY") {
        collector.record_issue(
            6102,
            "XML-XXE-DTD",
            "xml.entities",
            safe_name,
            "Blocked XML DOCTYPE/ENTITY declaration (XXE & entity expansion protection)",
            "critical",
            ProcessingResultCode::BlockedByCdr,
        );
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "xml-cdr",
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

    if had_bom {
        collector.record_remedy(
            6103,
            "XML-BOM",
            "xml.canonical",
            safe_name,
            "Stripped UTF-8 BOM from XML payload",
            "low",
        );
    }

    let mut reader = Reader::from_str(text);
    reader.config_mut().check_end_names = true;
    let mut writer = Writer::new(Cursor::new(Vec::new()));
    if writer
        .write_event(Event::Decl(BytesDecl::new("1.0", Some("UTF-8"), None)))
        .is_err()
    {
        collector.record_issue(
            6104,
            "XML-REBUILD",
            "xml.structure",
            safe_name,
            "Failed writing canonical XML declaration",
            "high",
            ProcessingResultCode::Rejected,
        );
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "xml-cdr",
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

    let mut depth: usize = 0;
    let mut elements_seen: usize = 0;
    let mut comments_stripped: u32 = 0;
    let mut cdata_flattened: u32 = 0;
    let mut pis_stripped: u32 = 0;
    let mut attrs_reordered: u32 = 0;
    let mut browser_ns = false;
    let mut browser_active = false;

    loop {
        if collector.disallowed {
            break;
        }
        if is_timed_out(started, policy) {
            collector.record_issue(
                9005,
                "SYS-TIMEOUT",
                "sys.limits",
                safe_name,
                format!("XML CDR exceeded {}s timeout", policy.sys.timeout_secs),
                "high",
                ProcessingResultCode::TimeoutExceeded,
            );
            break;
        }
        let event = reader.read_event();
        // The parser does not mind missing end tags, a second root, or text outside the root.
        let malformed = match &event {
            Ok(Event::Start(_) | Event::Empty(_)) if depth == 0 && elements_seen > 0 => {
                Some("more than one root element")
            }
            Ok(Event::Text(text)) if depth == 0 && !text.trim().is_empty() => {
                Some("text outside the root element")
            }
            Ok(Event::CData(_) | Event::GeneralRef(_)) if depth == 0 => {
                Some("text outside the root element")
            }
            Ok(Event::Eof) if depth > 0 => Some("an element is not closed"),
            _ => None,
        };
        if let Some(problem) = malformed {
            collector.record_issue(
                6107,
                "XML-MALFORMED",
                "xml.structure",
                safe_name,
                format!("Malformed XML rejected fail-closed: {problem}"),
                "high",
                ProcessingResultCode::Rejected,
            );
            break;
        }
        match event {
            Ok(Event::Decl(_)) => {}
            Ok(Event::Comment(_)) => {
                comments_stripped = comments_stripped.saturating_add(1);
                collector.modified = true;
            }
            Ok(Event::PI(_)) => {
                let strip = collector.apply(
                    policy.html_svg.scripts,
                    6105,
                    "XML-PI",
                    "xml.processing_instructions",
                    safe_name,
                    "Stripped XML processing instruction",
                    "high",
                );
                if collector.disallowed {
                    break;
                }
                if strip {
                    pis_stripped = pis_stripped.saturating_add(1);
                }
            }
            Ok(Event::DocType(_)) => {
                collector.record_issue(
                    6102,
                    "XML-XXE-DTD",
                    "xml.entities",
                    safe_name,
                    "Blocked XML DOCTYPE event (XXE protection)",
                    "critical",
                    ProcessingResultCode::BlockedByCdr,
                );
                break;
            }
            Ok(Event::CData(cd)) => {
                cdata_flattened = cdata_flattened.saturating_add(1);
                collector.modified = true;
                let raw: &str = cd.as_ref();
                let norm = raw.replace("\r\n", "\n").replace('\r', "\n");
                if writer
                    .write_event(Event::Text(BytesText::new(&norm)))
                    .is_err()
                {
                    collector.record_issue(
                        6104,
                        "XML-REBUILD",
                        "xml.structure",
                        safe_name,
                        "Failed writing flattened CDATA text",
                        "high",
                        ProcessingResultCode::Rejected,
                    );
                    break;
                }
            }
            Ok(Event::Start(ref e)) => {
                if elements_seen == 0 && is_single_file_office_root(e) {
                    collector.record_issue(
                        6109,
                        "XML-OFFICE",
                        "xml.office_document",
                        safe_name,
                        "Office document saved as a single XML file can carry macros and embedded objects that the XML engine does not inspect; save it as DOCX, XLSX or ODF",
                        "high",
                        ProcessingResultCode::BlockedByCdr,
                    );
                    break;
                }
                let (ns, active) = browser_markup_flags(e);
                browser_ns |= ns;
                browser_active |= active;
                depth += 1;
                elements_seen += 1;
                if depth > MAX_XML_DEPTH || elements_seen > policy.sys.max_element_count() {
                    collector.record_issue(
                        6106,
                        "XML-LIMIT",
                        "sys.limits",
                        safe_name,
                        "XML nesting depth or element count exceeded policy limit",
                        "high",
                        ProcessingResultCode::StructuralLimitExceeded,
                    );
                    break;
                }
                match rebuild_canonical_tag(e, &mut attrs_reordered) {
                    Ok(rebuilt) => {
                        if writer.write_event(Event::Start(rebuilt)).is_err() {
                            collector.record_issue(
                                6104,
                                "XML-REBUILD",
                                "xml.structure",
                                safe_name,
                                "Failed writing rebuilt XML start element",
                                "high",
                                ProcessingResultCode::Rejected,
                            );
                            break;
                        }
                    }
                    Err(err) => {
                        collector.record_issue(
                            6107,
                            "XML-MALFORMED",
                            "xml.structure",
                            safe_name,
                            err,
                            "high",
                            ProcessingResultCode::Rejected,
                        );
                        break;
                    }
                }
            }
            Ok(Event::Empty(ref e)) => {
                if elements_seen == 0 && is_single_file_office_root(e) {
                    collector.record_issue(
                        6109,
                        "XML-OFFICE",
                        "xml.office_document",
                        safe_name,
                        "Office document saved as a single XML file can carry macros and embedded objects that the XML engine does not inspect; save it as DOCX, XLSX or ODF",
                        "high",
                        ProcessingResultCode::BlockedByCdr,
                    );
                    break;
                }
                let (ns, active) = browser_markup_flags(e);
                browser_ns |= ns;
                browser_active |= active;
                elements_seen += 1;
                if depth + 1 > MAX_XML_DEPTH || elements_seen > policy.sys.max_element_count() {
                    collector.record_issue(
                        6106,
                        "XML-LIMIT",
                        "sys.limits",
                        safe_name,
                        "XML nesting depth or element count exceeded policy limit",
                        "high",
                        ProcessingResultCode::StructuralLimitExceeded,
                    );
                    break;
                }
                match rebuild_canonical_tag(e, &mut attrs_reordered) {
                    Ok(rebuilt) => {
                        if writer.write_event(Event::Empty(rebuilt)).is_err() {
                            collector.record_issue(
                                6104,
                                "XML-REBUILD",
                                "xml.structure",
                                safe_name,
                                "Failed writing rebuilt XML empty element",
                                "high",
                                ProcessingResultCode::Rejected,
                            );
                            break;
                        }
                    }
                    Err(err) => {
                        collector.record_issue(
                            6107,
                            "XML-MALFORMED",
                            "xml.structure",
                            safe_name,
                            err,
                            "high",
                            ProcessingResultCode::Rejected,
                        );
                        break;
                    }
                }
            }
            Ok(Event::End(ref e)) => {
                depth = depth.saturating_sub(1);
                let qname = e.name();
                let name: &str = qname.as_ref();
                if writer.write_event(Event::End(BytesEnd::new(name))).is_err() {
                    collector.record_issue(
                        6104,
                        "XML-REBUILD",
                        "xml.structure",
                        safe_name,
                        "Failed writing rebuilt XML end element",
                        "high",
                        ProcessingResultCode::Rejected,
                    );
                    break;
                }
            }
            Ok(Event::Text(ref t)) => {
                let content = t.xml_content(XmlVersion::default());
                let Ok(unescaped) = quick_xml::escape::unescape(&content) else {
                    collector.record_issue(
                        6107,
                        "XML-ENTITY",
                        "xml.entities",
                        safe_name,
                        "Blocked malformed or custom XML entity reference",
                        "high",
                        ProcessingResultCode::BlockedByCdr,
                    );
                    break;
                };
                // Drop indentation, but keep a space between inline elements or entities.
                if unescaped.is_empty() || (unescaped.trim().is_empty() && unescaped.contains('\n'))
                {
                    continue;
                }
                let norm = unescaped.replace("\r\n", "\n").replace('\r', "\n");
                if writer
                    .write_event(Event::Text(BytesText::new(&norm)))
                    .is_err()
                {
                    collector.record_issue(
                        6104,
                        "XML-REBUILD",
                        "xml.structure",
                        safe_name,
                        "Failed writing XML text node",
                        "high",
                        ProcessingResultCode::Rejected,
                    );
                    break;
                }
            }
            Ok(Event::GeneralRef(ref r)) => {
                let name: &str = r.as_ref();
                let mut char_buf = [0u8; 4];
                let numeric = r
                    .resolve_char_ref()
                    .ok()
                    .flatten()
                    .filter(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\r'));
                let resolved: &str = match (name, numeric) {
                    (_, Some(ch)) => ch.encode_utf8(&mut char_buf),
                    ("amp", _) => "&",
                    ("lt", _) => "<",
                    ("gt", _) => ">",
                    ("quot", _) => "\"",
                    ("apos", _) => "'",
                    _ => {
                        collector.record_issue(
                            6108,
                            "XML-CUSTOM-ENTITY",
                            "xml.entities",
                            safe_name,
                            format!("Blocked custom XML entity reference '&{name};'"),
                            "high",
                            ProcessingResultCode::BlockedByCdr,
                        );
                        break;
                    }
                };
                if writer
                    .write_event(Event::Text(BytesText::new(resolved)))
                    .is_err()
                {
                    break;
                }
            }
            Ok(Event::Eof) => break,
            Err(err) => {
                collector.record_issue(
                    6107,
                    "XML-MALFORMED",
                    "xml.structure",
                    safe_name,
                    format!("Malformed XML rejected fail-closed: {err}"),
                    "high",
                    ProcessingResultCode::Rejected,
                );
                break;
            }
        }
    }

    // Data in XML may hold XHTML fragments (Atom feeds do), but script in one runs when the file is
    // opened in a browser.
    if browser_ns && browser_active && !collector.disallowed {
        collector.record_issue(
            6110,
            "XML-ACTIVE-MARKUP",
            "xml.active_content",
            safe_name,
            "XML contains XHTML/SVG markup with script, event handlers or active elements",
            "high",
            ProcessingResultCode::BlockedByCdr,
        );
    }

    if elements_seen == 0 && !collector.disallowed {
        collector.record_issue(
            6107,
            "XML-EMPTY",
            "xml.structure",
            safe_name,
            "XML document contains no root element",
            "low",
            ProcessingResultCode::Rejected,
        );
    }

    collector.object_count = elements_seen.max(1);

    let rebuilt = writer.into_inner().into_inner();
    let is_forbidden = |b: &u8| *b < b' ' && !matches!(b, b'\t' | b'\n' | b'\r');
    if !collector.disallowed && rebuilt.iter().any(is_forbidden) {
        collector.record_issue(
            6107,
            "XML-MALFORMED",
            "xml.structure",
            safe_name,
            "Malformed XML rejected fail-closed: a control character, which XML does not allow",
            "high",
            ProcessingResultCode::Rejected,
        );
    }

    if collector.disallowed {
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "xml-cdr",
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

    if comments_stripped > 0 {
        collector.apply_count(
            PolicyAction::Sanitise,
            6109,
            "XML-COMMENT",
            "xml.comments",
            safe_name,
            "Stripped XML comments to eliminate covert channels",
            "low",
            comments_stripped,
        );
    }
    if cdata_flattened > 0 {
        collector.apply_count(
            PolicyAction::Sanitise,
            6110,
            "XML-CDATA",
            "xml.cdata",
            safe_name,
            "Flattened XML CDATA sections into escaped canonical text",
            "low",
            cdata_flattened,
        );
    }
    if attrs_reordered > 0 {
        collector.apply_count(
            PolicyAction::Sanitise,
            6111,
            "XML-ATTR-CANON",
            "xml.canonical",
            safe_name,
            "Canonicalized XML attribute ordering",
            "low",
            attrs_reordered,
        );
    }
    let _ = pis_stripped;

    if rebuilt.as_slice() != bytes && !collector.modified {
        collector.record_remedy(
            6112,
            "XML-CANON",
            "xml.canonical",
            safe_name,
            "Canonically reconstructed XML payload (declaration/whitespace normalized)",
            "low",
        );
    }

    let sanitized_sha256 = sha256_hex(&rebuilt);
    let outcome = if collector.modified {
        CdrOutcome::Sanitised
    } else {
        CdrOutcome::Clean
    };

    let report = collector.into_report(
        outcome,
        policy,
        "xml-cdr",
        file_type,
        original_filename,
        safe_name.to_string(),
        mime,
        bytes.len(),
        rebuilt.len(),
        original_sha256,
        sanitized_sha256,
        "signature match",
        started,
        Vec::new(),
        None,
    );
    (report, Some(rebuilt))
}

/// Whether an element declares a namespace that browsers render, and whether it is or carries
/// something that runs script there.
fn browser_markup_flags(e: &BytesStart<'_>) -> (bool, bool) {
    let mut ns = false;
    let qname = e.local_name();
    let local: &str = qname.as_ref();
    let mut active = matches!(
        local.to_ascii_lowercase().as_str(),
        "script" | "iframe" | "object" | "embed" | "handler" | "foreignobject"
    );
    for attr in e.attributes().flatten() {
        let key: &str = attr.key.as_ref();
        let Ok(value) = attr.normalized_value(XmlVersion::default()) else {
            continue;
        };
        if key == "xmlns" || key.starts_with("xmlns:") {
            ns |= matches!(
                value.as_ref(),
                "http://www.w3.org/1999/xhtml" | "http://www.w3.org/2000/svg"
            );
        }
        let attr_local = key.rsplit(':').next().unwrap_or(key).to_ascii_lowercase();
        active |= (attr_local.len() > 2 && attr_local.starts_with("on"))
            || (matches!(
                attr_local.as_str(),
                "href" | "src" | "action" | "formaction"
            ) && super::html_svg::is_script_uri(&value));
    }
    (ns, active)
}

/// Root elements of Word 2003 XML, Excel 2003 XML, Flat OPC and Flat ODF.
fn is_single_file_office_root(e: &BytesStart<'_>) -> bool {
    let qname = e.name();
    let name: &str = qname.as_ref();
    let own_ns_key = match name.split_once(':') {
        Some((prefix, _)) => format!("xmlns:{prefix}"),
        None => "xmlns".to_string(),
    };
    e.attributes().flatten().any(|attr| {
        let key: &str = attr.key.as_ref();
        key == own_ns_key
            && attr.normalized_value(XmlVersion::default()).is_ok_and(|v| {
                matches!(
                    v.as_ref(),
                    "http://schemas.microsoft.com/office/word/2003/wordml"
                        | "urn:schemas-microsoft-com:office:spreadsheet"
                        | "http://schemas.microsoft.com/office/2006/xmlPackage"
                        | "urn:oasis:names:tc:opendocument:xmlns:office:1.0"
                )
            })
    })
}

/// Swap each number too precise for a double for a placeholder string, so canonicalising cannot
/// round it. Returns the rewritten text and the original tokens.
fn shield_precise_numbers(text: &str, tag: &str) -> (String, Vec<String>) {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut tokens = Vec::new();
    let mut i = 0usize;
    let mut copied = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    i += if bytes[i] == b'\\' { 2 } else { 1 };
                }
                i += 1;
            }
            b'-' | b'0'..=b'9' => {
                let start = i;
                while i < bytes.len()
                    && matches!(bytes[i], b'0'..=b'9' | b'+' | b'-' | b'.' | b'e' | b'E')
                {
                    i += 1;
                }
                let token = &text[start..i];
                let digits = token.bytes().filter(u8::is_ascii_digit).count();
                let fits_integer = token.parse::<i64>().is_ok() || token.parse::<u64>().is_ok();
                if digits > 15 && !fits_integer && serde_json::from_str::<Value>(token).is_ok() {
                    out.push_str(&text[copied..start]);
                    out.push_str(&format!("\"{tag}{}\"", tokens.len()));
                    tokens.push(token.to_string());
                    copied = i;
                }
            }
            _ => i += 1,
        }
    }
    out.push_str(text.get(copied..).unwrap_or_default());
    (out, tokens)
}

/// Put the numbers back that [`shield_precise_numbers`] took out.
fn unshield_precise_numbers(json: &str, tag: &str, tokens: &[String]) -> String {
    let start = format!("\"{tag}");
    let mut out = String::with_capacity(json.len());
    let mut rest = json;
    while let Some((before, after)) = rest.split_once(&start) {
        out.push_str(before);
        let digits = after.bytes().take_while(u8::is_ascii_digit).count();
        let token = after[..digits]
            .parse()
            .ok()
            .and_then(|n: usize| tokens.get(n));
        match token {
            Some(token) if after[digits..].starts_with('"') => {
                out.push_str(token);
                rest = &after[digits + 1..];
            }
            _ => {
                out.push_str(&start);
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// The parser accepts any text as a name, but XML readers do not. Characters outside ASCII are left to
/// them.
fn is_xml_name(name: &str) -> bool {
    let is_start = |c: char| c.is_ascii_alphabetic() || matches!(c, '_' | ':') || !c.is_ascii();
    name.starts_with(is_start)
        && name
            .chars()
            .all(|c| is_start(c) || c.is_ascii_digit() || matches!(c, '-' | '.'))
}

fn rebuild_canonical_tag(
    e: &BytesStart<'_>,
    attrs_reordered: &mut u32,
) -> Result<BytesStart<'static>, String> {
    let qname = e.name();
    let name: String = qname.as_ref().to_string();
    if !is_xml_name(&name) {
        return Err("Malformed XML: element without a valid name".to_string());
    }
    let mut raw_order: Vec<String> = Vec::new();
    let mut sorted: BTreeMap<String, String> = BTreeMap::new();

    for attr_res in e.attributes() {
        let attr = attr_res.map_err(|err| format!("Malformed XML attribute: {err}"))?;
        let key: String = attr.key.as_ref().to_string();
        if !is_xml_name(&key) {
            return Err("Malformed XML: attribute without a valid name".to_string());
        }
        let val = attr
            .normalized_value(XmlVersion::default())
            .map_err(|err| format!("Invalid XML attribute value for '{key}': {err}"))?
            .into_owned();
        raw_order.push(key.clone());
        sorted.insert(key, val);
    }

    let canon_order: Vec<String> = sorted.keys().cloned().collect();
    if raw_order != canon_order {
        *attrs_reordered = attrs_reordered.saturating_add(1);
    }

    let mut rebuilt = BytesStart::new(name);
    for (k, v) in sorted {
        rebuilt.push_attribute((k.as_str(), v.as_str()));
    }
    Ok(rebuilt.into_owned())
}

fn canonicalize_json_value(
    val: Value,
    depth: usize,
    max_nodes: usize,
    nodes_seen: &mut usize,
) -> Result<Value, String> {
    *nodes_seen = nodes_seen.saturating_add(1);
    if depth > MAX_JSON_DEPTH {
        return Err(format!(
            "JSON nesting depth exceeded limit ({MAX_JSON_DEPTH})"
        ));
    }
    if *nodes_seen > max_nodes {
        return Err(format!(
            "JSON node count exceeded policy limit ({max_nodes})"
        ));
    }
    match val {
        Value::Object(map) => {
            let mut sorted: BTreeMap<String, Value> = BTreeMap::new();
            for (k, v) in map {
                let cv = canonicalize_json_value(v, depth + 1, max_nodes, nodes_seen)?;
                sorted.insert(k, cv);
            }
            let mut out = Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Ok(Value::Object(out))
        }
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(canonicalize_json_value(
                    item,
                    depth + 1,
                    max_nodes,
                    nodes_seen,
                )?);
            }
            Ok(Value::Array(out))
        }
        other => Ok(other),
    }
}

/// Pure-Rust JSON Deep CDR rebuilder (`json-cdr`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn protect_json(
    bytes: &[u8],
    file_type: &str,
    original_filename: &str,
    safe_name: &str,
    original_sha256: &str,
    policy: &CdrPolicy,
    started: Instant,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    let mut collector = ReportCollector::new();
    let mime = "application/json".to_string();

    let raw_slice = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let Ok(text) = std::str::from_utf8(raw_slice) else {
        collector.record_issue(
            6201,
            "JSON-INVALID-UTF8",
            "json.structure",
            safe_name,
            "JSON payload is not valid UTF-8; blocked fail-closed",
            "high",
            ProcessingResultCode::Rejected,
        );
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "json-cdr",
                file_type,
                original_filename,
                safe_name.to_string(),
                mime,
                bytes.len(),
                0,
                original_sha256,
                String::new(),
                "extension / metadata",
                started,
                Vec::new(),
                None,
            ),
            None,
        );
    };

    let shield_tag = format!(
        "gantry-number-{}-",
        original_sha256.get(..32).unwrap_or("0")
    );
    let (shielded, precise_numbers) = shield_precise_numbers(text, &shield_tag);
    let parsed: Value = match serde_json::from_str(&shielded) {
        Ok(v) => v,
        Err(err) => {
            collector.record_issue(
                6202,
                "JSON-MALFORMED",
                "json.structure",
                safe_name,
                format!("Malformed JSON rejected fail-closed: {err}"),
                "high",
                ProcessingResultCode::Rejected,
            );
            return (
                collector.into_report(
                    CdrOutcome::Disallowed,
                    policy,
                    "json-cdr",
                    file_type,
                    original_filename,
                    safe_name.to_string(),
                    mime,
                    bytes.len(),
                    0,
                    original_sha256,
                    String::new(),
                    "extension / metadata",
                    started,
                    Vec::new(),
                    None,
                ),
                None,
            );
        }
    };

    let mut nodes_seen = 0usize;
    let max_nodes = policy.sys.max_element_count().max(1024);
    let canonical = match canonicalize_json_value(parsed, 1, max_nodes, &mut nodes_seen) {
        Ok(v) => v,
        Err(err) => {
            collector.record_issue(
                6203,
                "JSON-LIMIT",
                "sys.limits",
                safe_name,
                err,
                "high",
                ProcessingResultCode::StructuralLimitExceeded,
            );
            return (
                collector.into_report(
                    CdrOutcome::Disallowed,
                    policy,
                    "json-cdr",
                    file_type,
                    original_filename,
                    safe_name.to_string(),
                    mime,
                    bytes.len(),
                    0,
                    original_sha256,
                    String::new(),
                    "extension / metadata",
                    started,
                    Vec::new(),
                    None,
                ),
                None,
            );
        }
    };

    collector.object_count = nodes_seen.max(1);
    let rebuilt = match serde_json::to_string(&canonical) {
        Ok(json) => unshield_precise_numbers(&json, &shield_tag, &precise_numbers).into_bytes(),
        Err(err) => {
            collector.record_issue(
                6204,
                "JSON-REBUILD",
                "json.structure",
                safe_name,
                format!("Failed serializing canonical JSON: {err}"),
                "high",
                ProcessingResultCode::Rejected,
            );
            return (
                collector.into_report(
                    CdrOutcome::Disallowed,
                    policy,
                    "json-cdr",
                    file_type,
                    original_filename,
                    safe_name.to_string(),
                    mime,
                    bytes.len(),
                    0,
                    original_sha256,
                    String::new(),
                    "extension / metadata",
                    started,
                    Vec::new(),
                    None,
                ),
                None,
            );
        }
    };

    if rebuilt.as_slice() != bytes {
        collector.apply(
            PolicyAction::Sanitise,
            6205,
            "JSON-CANON",
            "json.canonical",
            safe_name,
            "Canonically rebuilt JSON (sorted keys, stripped whitespace/escape covert channels)",
            "low",
        );
    }

    let sanitized_sha256 = sha256_hex(&rebuilt);
    let outcome = if collector.modified {
        CdrOutcome::Sanitised
    } else {
        CdrOutcome::Clean
    };

    let report = collector.into_report(
        outcome,
        policy,
        "json-cdr",
        file_type,
        original_filename,
        safe_name.to_string(),
        mime,
        bytes.len(),
        rebuilt.len(),
        original_sha256,
        sanitized_sha256,
        "extension / metadata",
        started,
        Vec::new(),
        None,
    );
    (report, Some(rebuilt))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Map files hold hundreds of thousands of these. Putting each back with a search of the whole
    /// file took hours.
    #[test]
    fn long_numbers_are_kept_and_do_not_slow_the_file_down() {
        let numbers: Vec<String> = (0..200_000)
            .map(|n| format!("151.2092999999999{n:06}"))
            .collect();
        let json = format!("{{\"b\":[{}],\"a\":\"1\"}}", numbers.join(","));
        let policy = CdrPolicy::preset_default();
        let started = Instant::now();
        let (report, out) = crate::cdr::protect_bytes(json.as_bytes(), "", "a.geojson", &policy);
        assert!(started.elapsed().as_secs() < 30, "{:?}", started.elapsed());
        let expected = format!("{{\"a\":\"1\",\"b\":[{}]}}", numbers.join(","));
        assert!(
            out == Some(expected.into_bytes()),
            "{:?}",
            report.issue_items
        );

        let tokens = ["1".to_string(), "2".to_string()];
        for (json, expected) in [
            (r#"["n-1","n-0"]"#, "[2,1]"),
            (r#"["n-2","n-","n-0x","n-1"]"#, r#"["n-2","n-","n-0x",2]"#),
            (r#"{"a":"n-0"}"#, r#"{"a":1}"#),
        ] {
            assert_eq!(unshield_precise_numbers(json, "n-", &tokens), expected);
        }
    }

    #[test]
    fn elements_and_attributes_need_a_real_name() {
        for bad in ["<>x</>", "<\n/>", "<a \"=\"1\"/>", "<1a/>", "<a'b/>"] {
            let policy = CdrPolicy::preset_default();
            let (report, _) = crate::cdr::protect_bytes(bad.as_bytes(), "", "a.xml", &policy);
            assert_eq!(report.outcome, CdrOutcome::Disallowed, "{bad:?}");
        }
        let good = "<\u{e9}l\u{e9}ment x:a-b.c=\"1\"/>";
        let policy = CdrPolicy::preset_default();
        let (report, _) = crate::cdr::protect_bytes(good.as_bytes(), "", "a.xml", &policy);
        assert_ne!(report.outcome, CdrOutcome::Disallowed);
    }

    #[test]
    fn only_one_complete_root_element_is_accepted() {
        let policy = CdrPolicy::preset_default();
        for bad in [
            "<a>",
            "<a><b></b>",
            "<a/><b/>",
            "x<a/>",
            "<a/>x",
            "<a>1</a>&amp;",
        ] {
            let (report, _) = crate::cdr::protect_bytes(bad.as_bytes(), "", "a.xml", &policy);
            assert_eq!(report.outcome, CdrOutcome::Disallowed, "{bad:?}");
        }
        let good = b"<?xml version=\"1.0\"?>\n<!-- note -->\n<a>1 <b/> 2</a>\n<!-- end -->\n";
        let (report, _) = crate::cdr::protect_bytes(good, "", "a.xml", &policy);
        assert_ne!(report.outcome, CdrOutcome::Disallowed);
    }
}
