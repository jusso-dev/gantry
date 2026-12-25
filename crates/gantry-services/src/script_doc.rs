use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::Read;
use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use gantry_identify::open_zip_validated;
use gantry_models::{ServiceSpec, ServiceStage};
use regex::Regex;
use serde::Serialize;

use crate::pdf_extras::{opens_at_a_page, pdf_targets};
use crate::sdk::{
    heuristic_def, section_heuristic, service_spec, GantryService, ResultBuilder, SectionBuilder,
    ServiceOutput, ServiceRequest,
};
use crate::shortcuts::{judge_by_name, read_lnk, Findings};

const SERVICE_NAME: &str = "ScriptDocAnalyzer";
const SERVICE_VERSION: &str = "0.1.0";

/// Maximum unique URIs, external scripts, or external relationships collected per file.
const MAX_EXTRACTED_ITEMS: usize = 200;
/// Maximum byte length of a single captured URI/link sample.
const MAX_ITEM_LEN: usize = 512;
/// Maximum number of ZIP central directory entries whose names are inspected in `analyze_office`.
const MAX_OFFICE_SCAN_ENTRIES: usize = 4096;
/// Maximum number of interesting archive entries decompressed in `analyze_office`.
const MAX_OFFICE_DECOMPRESSED_ENTRIES: usize = 100;
/// Maximum bytes read from a single archive entry in `analyze_office` (2 MiB).
const MAX_OFFICE_ENTRY_BYTES: usize = 2 * 1024 * 1024;
/// Maximum aggregate decompressed bytes read across all entries in `analyze_office` (8 MiB).
const MAX_OFFICE_TOTAL_BYTES: usize = 8 * 1024 * 1024;
/// Files that Windows takes for shortcuts are smaller than this.
const MAX_SHORTCUT_BYTES: usize = 256 * 1024;
/// Maximum raw input bytes scanned as text in a single pass (16 MiB).
const MAX_RAW_TEXT_SCAN_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Serialize)]
struct IndicatorRow {
    indicator: String,
    count: usize,
    category: String,
    sample: String,
}

/// Core static analysis service inspecting PDFs, HTML/JavaScript/SVG, PowerShell/Batch/Shell/Python
/// scripts, and OLE/OOXML/ODF/RTF Office documents for active content, obfuscation, and macros.
#[derive(Debug, Default, Clone)]
pub struct ScriptDocAnalyzerService;

impl ScriptDocAnalyzerService {
    pub fn new() -> Self {
        Self
    }
}

struct DocPatterns {
    pdf_uri: Regex,
    hidden_iframe: Regex,
    script_src: Regex,
    ps_enc: Regex,
    curl_bash: Regex,
    nc_exec: Regex,
    python_exec: Regex,
    relationship: Regex,
    odf_link: Regex,
    field_code: Regex,
    markup_action: Regex,
    rtf_dde: Regex,
    binary_dde: Regex,
    macro_code: Regex,
}

fn doc_patterns() -> &'static DocPatterns {
    static P: OnceLock<DocPatterns> = OnceLock::new();
    P.get_or_init(|| DocPatterns {
        pdf_uri: Regex::new(r#"/URI\s*\((https?://[^)\s]{4,})\)"#).unwrap(),
        hidden_iframe: Regex::new(
            r#"(?is)<iframe[^>]*(?:display\s*:\s*none|visibility\s*:\s*hidden|width\s*=\s*["']?0["']?|height\s*=\s*["']?0["']?)[^>]*>"#,
        )
        .unwrap(),
        script_src: Regex::new(r#"(?i)<script[^>]+src\s*=\s*['"]([^'"]+)['"]"#).unwrap(),
        ps_enc: Regex::new(r#"(?i)(?:^|\s)-(?:enc|encodedcommand)\s+[A-Za-z0-9+/]{12,}"#).unwrap(),
        curl_bash: Regex::new(r#"(?i)(?:curl|wget)\s+[^\n|]{3,160}\|\s*(?:ba)?sh"#).unwrap(),
        nc_exec: Regex::new(r#"(?i)\bnc(?:at)?\s+-[a-z]*e\s+"#).unwrap(),
        python_exec: Regex::new(
            r#"(?i)(?:os\.system\s*\(|subprocess\.(?:Popen|call|run)\s*\(|exec\s*\(\s*base64|eval\s*\(\s*compile)"#,
        )
        .unwrap(),
        relationship: Regex::new(r"(?is)<(?:\w+:)?Relationship\s[^>]*>").unwrap(),
        odf_link: Regex::new(
            r#"(?is)<(?:[\w.-]+:)?([\w.-]+)\s[^>]*?xlink:href\s*=\s*["']([^"']+)["']"#,
        )
        .unwrap(),
        field_code: Regex::new(
            r#"(?is)<(?:\w+:)?instrText[^>]*>([^<]*)|<(?:\w+:)?fldSimple\s[^>]*?instr\s*=\s*["']([^"']*)"#,
        )
        .unwrap(),
        markup_action: Regex::new(
            r"(?i)<(?:\w+:)?ddeLink\b|<office:script[\s>]|script:event-listener\b|vnd\.sun\.star\.script:|ppaction://(?:program|macro|ole)",
        )
        .unwrap(),
        rtf_dde: Regex::new(r"(?is)\\fldinst.{0,400}?\bdde(?:auto)?\b").unwrap(),
        binary_dde: Regex::new(r"(?i)\x13\s*dde(?:auto)?\b").unwrap(),
        macro_code: Regex::new(concat!(
            r"(?i)_vba_project|attribut.{0,3}e vb_nam|createobject\s*\(",
            r"|\b(?:sub|function)\s+(?:auto_?(?:open|exec|close|new)|(?:document|workbook)_open)",
        ))
        .unwrap(),
    })
}

fn truncate_str(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

fn count_case_insensitive(haystack_lower: &str, needle_lower: &str) -> usize {
    haystack_lower.matches(needle_lower).count()
}

fn snippet_around_lower(haystack: &str, haystack_lower: &str, needle_lower: &str) -> String {
    let Some(idx) = haystack_lower.find(needle_lower) else {
        return String::new();
    };
    let start = idx.saturating_sub(24);
    let end = (idx + needle_lower.len() + 64).min(haystack.len());
    // Ensure valid UTF-8 char boundaries (`to_ascii_lowercase` preserves byte offsets)
    let mut s = start;
    while s > 0 && !haystack.is_char_boundary(s) {
        s -= 1;
    }
    let mut e = end;
    while e < haystack.len() && !haystack.is_char_boundary(e) {
        e += 1;
    }
    haystack[s..e]
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// PDF whitespace and delimiter bytes that terminate a name token (ISO 32000-1 §7.2.2).
fn is_pdf_name_terminator(b: u8) -> bool {
    matches!(
        b,
        b'\0'
            | b'\t'
            | b'\n'
            | 0x0C
            | b'\r'
            | b' '
            | b'('
            | b')'
            | b'<'
            | b'>'
            | b'['
            | b']'
            | b'{'
            | b'}'
            | b'/'
            | b'%'
    )
}

/// Byte ranges of `stream ... endstream` bodies, which hold opaque (usually compressed)
/// data. Keyword hits inside them are coincidental byte sequences, not PDF syntax.
fn pdf_stream_body_ranges(data: &[u8]) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = find_bytes(&data[pos..], b"stream") {
        let kw = pos + rel;
        let after = kw + b"stream".len();
        pos = after;
        // Skip the tail of `endstream`; a body starts only after `stream` + CRLF or LF.
        if kw >= 3 && &data[kw - 3..kw] == b"end" {
            continue;
        }
        let body = match data.get(after..after + 2) {
            Some(b"\r\n") => after + 2,
            _ if data.get(after) == Some(&b'\n') => after + 1,
            _ => continue,
        };
        let end = find_bytes(&data[body..], b"endstream")
            .map(|r| body + r)
            .unwrap_or(data.len());
        ranges.push((body, end));
        pos = end;
    }
    ranges
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Count `kw` (e.g. `/JS`) as a complete PDF name token outside stream bodies.
fn count_pdf_name_tokens(data: &[u8], streams: &[(usize, usize)], kw: &[u8]) -> usize {
    let mut count = 0usize;
    let mut pos = 0usize;
    // Hits and `streams` (sorted, non-overlapping) both ascend, so one cursor keeps this linear.
    let mut range = 0usize;
    while let Some(rel) = find_bytes(&data[pos..], kw) {
        let at = pos + rel;
        let after = at + kw.len();
        pos = at + 1;
        if after < data.len() && !is_pdf_name_terminator(data[after]) {
            continue;
        }
        while range < streams.len() && streams[range].1 <= at {
            range += 1;
        }
        if range < streams.len() && streams[range].0 <= at {
            continue;
        }
        count += 1;
    }
    count
}

/// Open a PDF with all of its objects, including those packed inside compressed object streams
/// (`/ObjStm`).
///
/// Returns `None` when the document fails to parse, or when any object the cross-reference table
/// places in an object stream was not loaded (the lenient loader can drop a malformed `/ObjStm`).
/// Callers then keep the raw byte scan over stream bodies, so a partially parsed PDF cannot hide
/// keys (fail closed).
fn parse_pdf_completely(data: &[u8]) -> Option<lopdf::Document> {
    let opts = lopdf::LoadOptions {
        max_decompressed_size: Some(64 * 1024 * 1024),
        ..Default::default()
    };
    let doc = lopdf::Document::load_mem_with_options(data, opts).ok()?;
    let objstm_members_loaded = doc.reference_table.entries.iter().all(|(num, entry)| {
        !matches!(entry, lopdf::xref::XrefEntry::Compressed { .. })
            || doc.objects.contains_key(&(*num, 0))
    });
    objstm_members_loaded.then_some(doc)
}

/// Count PDF name keys/values across every parsed object, also names written with `#xx` escapes.
/// `None` when the traversal limit is reached.
fn count_parsed_pdf_names(doc: &lopdf::Document) -> Option<BTreeMap<Vec<u8>, usize>> {
    let mut counts: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
    let mut stack: Vec<&lopdf::Object> = doc.objects.values().collect();
    stack.extend(doc.trailer.iter().map(|(_, v)| v));
    let mut visited = 0usize;
    while let Some(obj) = stack.pop() {
        visited += 1;
        if visited > 1_000_000 {
            return None;
        }
        let dict = match obj {
            lopdf::Object::Name(n) => {
                *counts.entry(n.clone()).or_default() += 1;
                continue;
            }
            lopdf::Object::Array(arr) => {
                stack.extend(arr.iter());
                continue;
            }
            lopdf::Object::Dictionary(d) => d,
            lopdf::Object::Stream(s) => &s.dict,
            _ => continue,
        };
        for (k, v) in dict.iter() {
            *counts.entry(k.clone()).or_default() += 1;
            stack.push(v);
        }
    }
    Some(counts)
}

fn analyze_pdf(data: &[u8], out: &mut ResultBuilder) {
    let bounded = &data[..data.len().min(MAX_RAW_TEXT_SCAN_BYTES)];
    let text = String::from_utf8_lossy(bounded);
    let lower = text.to_ascii_lowercase();
    let doc = parse_pdf_completely(data);
    let parsed = doc.as_ref().and_then(count_parsed_pdf_names);
    // Only discount hits inside stream bodies when the structure parsed, so a malformed
    // PDF cannot hide real keys from both passes (fail closed).
    let (searched, streams) = if parsed.is_some() {
        (bounded, pdf_stream_body_ranges(bounded))
    } else {
        (data, Vec::new())
    };
    let keywords: &[(&str, bool, &str)] = &[
        ("/JavaScript", true, "active_script"),
        ("/JS", true, "active_script"),
        ("/OpenAction", true, "auto_action"),
        ("/AA", true, "auto_action"),
        ("/Launch", true, "external_launch"),
        ("/EmbeddedFile", true, "embedded_file"),
        ("/RichMedia", true, "rich_media"),
        ("/AcroForm", false, "form"),
        ("/XFA", true, "xfa_script"),
        ("/URI", false, "external_uri"),
    ];

    let opens_at_a_page = parsed.is_some() && doc.as_ref().is_some_and(opens_at_a_page);
    let mut rows = Vec::new();
    let mut active_hits = 0usize;
    let mut sigs = BTreeMap::new();

    for &(kw, is_active, cat) in keywords {
        // Raw token scan catches malformed PDFs lopdf cannot parse; the parsed count
        // catches keys hidden in compressed object streams or `#xx`-escaped names.
        let raw = count_pdf_name_tokens(searched, &streams, kw.as_bytes());
        let structural = parsed
            .as_ref()
            .and_then(|c| c.get(kw.trim_start_matches('/').as_bytes()))
            .copied()
            .unwrap_or(0);
        let count = raw.max(structural);
        let (is_active, cat) = if kw == "/OpenAction" && opens_at_a_page {
            (false, "first_page")
        } else {
            (is_active, cat)
        };
        if count > 0 {
            if is_active {
                active_hits += count;
                sigs.insert(kw.trim_start_matches('/').to_string(), count as u32);
            }
            rows.push(IndicatorRow {
                indicator: kw.to_string(),
                count,
                category: cat.to_string(),
                sample: snippet_around_lower(&text, &lower, &kw.to_ascii_lowercase()),
            });
        }
    }

    let mut targets = doc.as_ref().map(pdf_targets).unwrap_or_default();
    if doc.is_none() {
        let found = doc_patterns().pdf_uri.captures_iter(&text);
        targets.web.extend(found.map(|cap| cap[1].to_string()));
    }
    let first = |targets: &BTreeSet<String>| -> Vec<String> {
        let targets = targets.iter().take(MAX_EXTRACTED_ITEMS);
        targets.map(|t| truncate_str(t, MAX_ITEM_LEN)).collect()
    };
    let (uris, shares) = (first(&targets.web), first(&targets.shares));
    for (kind, found) in [
        ("starts a program", first(&targets.programs)),
        ("file on a network share", shares.clone()),
    ] {
        rows.extend(found.into_iter().map(|sample| IndicatorRow {
            indicator: kind.to_string(),
            count: 1,
            category: "external_file".to_string(),
            sample,
        }));
    }

    if rows.is_empty() && uris.is_empty() {
        return;
    }

    let mut sec = SectionBuilder::new(format!(
        "PDF Active Content Analysis ({} indicators)",
        rows.len()
    ))
    .table(&rows);

    for u in &uris {
        sec = sec.tag("network.static.uri", u.clone());
    }

    if active_hits > 0 {
        sec = sec
            .heuristic(section_heuristic(
                "SCR-1",
                "Suspicious PDF Active Content",
                350,
                &["T1204"],
                sigs,
                "PDF document contains JavaScript, automatic actions, launch commands, or embedded files.",
            ))
            .tag("file.behavior", "pdf_active_content");
    }

    out.add_section(sec);

    if !shares.is_empty() {
        let mut sec = SectionBuilder::new("PDF Refers to a File on a Network Share")
            .text(shares.join("\n"))
            .heuristic(section_heuristic(
                "SCR-5",
                "PDF Link to a Network Share",
                500,
                &["T1187"],
                BTreeMap::from([("network_share".to_string(), shares.len() as u32)]),
                "Opening the file or following the link asks another computer for a file. That computer learns who the user is, and can get their password hash.",
            ));
        for share in shares {
            sec = sec.tag("network.static.unc_path", share);
        }
        out.add_section(sec);
    }
}

fn analyze_html_js(text: &str, out: &mut ResultBuilder) {
    let lower = text.to_ascii_lowercase();
    let patterns = doc_patterns();
    let mut rows = Vec::new();
    let mut sigs = BTreeMap::new();
    let mut external_scripts = Vec::new();
    let mut seen_scripts: HashSet<String> = HashSet::new();

    let js_checks: &[(&str, &str, &str)] = &[
        ("eval(", "eval(", "js_obfuscation"),
        ("unescape(", "unescape(", "js_obfuscation"),
        (
            "String.fromCharCode",
            "string.fromcharcode",
            "js_obfuscation",
        ),
        ("atob(", "atob(", "js_decoding"),
        ("document.write(", "document.write(", "dom_injection"),
        ("ActiveXObject", "activexobject", "activex_exec"),
        ("WScript.Shell", "wscript.shell", "wsh_exec"),
        ("createObjectURL", "createobjecturl", "html_smuggling"),
    ];

    for &(label, needle, cat) in js_checks {
        let cnt = count_case_insensitive(&lower, needle);
        if cnt > 0 {
            sigs.insert(label.to_string(), cnt as u32);
            rows.push(IndicatorRow {
                indicator: label.to_string(),
                count: cnt,
                category: cat.to_string(),
                sample: snippet_around_lower(text, &lower, needle),
            });
        }
    }

    let mut iframe_count = 0usize;
    let mut iframe_sample = String::new();
    for m in patterns.hidden_iframe.find_iter(text) {
        if iframe_count == 0 {
            iframe_sample = m.as_str().chars().take(100).collect();
        }
        iframe_count += 1;
        if iframe_count >= 10_000 {
            break;
        }
    }
    if iframe_count > 0 {
        sigs.insert("hidden_iframe".to_string(), iframe_count as u32);
        rows.push(IndicatorRow {
            indicator: "hidden <iframe>".to_string(),
            count: iframe_count,
            category: "html_evasion".to_string(),
            sample: iframe_sample,
        });
    }

    for cap in patterns.script_src.captures_iter(text) {
        if external_scripts.len() >= MAX_EXTRACTED_ITEMS {
            break;
        }
        let src = truncate_str(cap.get(1).unwrap().as_str(), MAX_ITEM_LEN);
        if seen_scripts.insert(src.clone()) {
            external_scripts.push(src);
        }
    }
    if !external_scripts.is_empty() {
        let sample_joined = external_scripts
            .iter()
            .take(5)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        rows.push(IndicatorRow {
            indicator: "<script src=...>".to_string(),
            count: external_scripts.len(),
            category: "external_script".to_string(),
            sample: truncate_str(&sample_joined, 512),
        });
    }

    if sigs.is_empty() {
        if !rows.is_empty() {
            let mut sec = SectionBuilder::new("HTML / JavaScript External References").table(&rows);
            for s in &external_scripts {
                if s.starts_with("http://") || s.starts_with("https://") {
                    sec = sec.tag("network.static.uri", s.clone());
                }
            }
            out.add_section(sec);
        }
        return;
    }

    let mut sec = SectionBuilder::new(format!(
        "Obfuscated JavaScript / HTML Indicators ({})",
        rows.len()
    ))
    .table(&rows)
    .heuristic(section_heuristic(
        "SCR-2",
        "Obfuscated JavaScript / HTML",
        350,
        &["T1059.007"],
        sigs,
        "HTML/JavaScript contains dynamic evaluation, decoding, DOM injection, or hidden iframe indicators.",
    ))
    .tag("file.behavior", "obfuscated_javascript");

    for s in &external_scripts {
        if s.starts_with("http://") || s.starts_with("https://") {
            sec = sec.tag("network.static.uri", s.clone());
        }
    }
    out.add_section(sec);
}

fn analyze_scripts(text: &str, out: &mut ResultBuilder) {
    let lower = text.to_ascii_lowercase();
    let patterns = doc_patterns();
    let mut rows = Vec::new();
    let mut sigs = BTreeMap::new();
    let mut ps_tags = Vec::new();

    if let Some(m) = patterns.ps_enc.find(text) {
        sigs.insert("ps_encoded_command".to_string(), 1);
        ps_tags.push("EncodedCommand".to_string());
        rows.push(IndicatorRow {
            indicator: "-EncodedCommand / -enc".to_string(),
            count: patterns.ps_enc.find_iter(text).take(10_000).count(),
            category: "powershell_obfuscation".to_string(),
            sample: m.as_str().chars().take(100).collect(),
        });
    }

    let script_checks: &[(&str, &str, &str, bool)] = &[
        (
            "Invoke-Expression",
            "invoke-expression",
            "powershell_exec",
            true,
        ),
        ("IEX", "iex ", "powershell_exec", true),
        ("IEX(", "iex(", "powershell_exec", true),
        (
            "DownloadString",
            "downloadstring",
            "powershell_download",
            true,
        ),
        ("DownloadFile", "downloadfile", "powershell_download", true),
        (
            "FromBase64String",
            "frombase64string",
            "powershell_decode",
            true,
        ),
        (
            "Net.WebClient",
            "net.webclient",
            "powershell_download",
            true,
        ),
        (
            "-WindowStyle Hidden",
            "-windowstyle hidden",
            "powershell_evasion",
            true,
        ),
        (
            "-ExecutionPolicy Bypass",
            "-executionpolicy bypass",
            "powershell_evasion",
            true,
        ),
        ("/dev/tcp/", "/dev/tcp/", "shell_reverse_shell", false),
        ("bash -i", "bash -i", "shell_reverse_shell", false),
        (
            "certutil -urlcache",
            "certutil -urlcache",
            "batch_lolbin",
            false,
        ),
        (
            "bitsadmin /transfer",
            "bitsadmin /transfer",
            "batch_lolbin",
            false,
        ),
        ("mshta http", "mshta http", "batch_lolbin", false),
    ];

    for &(label, needle, cat, is_ps) in script_checks {
        let cnt = count_case_insensitive(&lower, needle);
        if cnt > 0 {
            sigs.insert(label.to_string(), cnt as u32);
            if is_ps {
                ps_tags.push(label.to_string());
            }
            rows.push(IndicatorRow {
                indicator: label.to_string(),
                count: cnt,
                category: cat.to_string(),
                sample: snippet_around_lower(text, &lower, needle),
            });
        }
    }

    if let Some(m) = patterns.curl_bash.find(text) {
        let cnt = patterns.curl_bash.find_iter(text).take(10_000).count();
        sigs.insert("curl_pipe_shell".to_string(), cnt as u32);
        rows.push(IndicatorRow {
            indicator: "curl/wget | sh/bash".to_string(),
            count: cnt,
            category: "shell_dropper".to_string(),
            sample: m.as_str().chars().take(100).collect(),
        });
    }

    if let Some(m) = patterns.nc_exec.find(text) {
        let cnt = patterns.nc_exec.find_iter(text).take(10_000).count();
        sigs.insert("netcat_exec".to_string(), cnt as u32);
        rows.push(IndicatorRow {
            indicator: "nc -e".to_string(),
            count: cnt,
            category: "shell_reverse_shell".to_string(),
            sample: m.as_str().chars().take(100).collect(),
        });
    }

    if let Some(m) = patterns.python_exec.find(text) {
        let cnt = patterns.python_exec.find_iter(text).take(10_000).count();
        sigs.insert("python_suspicious_exec".to_string(), cnt as u32);
        rows.push(IndicatorRow {
            indicator: "Python os.system / subprocess / exec(base64)".to_string(),
            count: cnt,
            category: "python_exec".to_string(),
            sample: m.as_str().chars().take(100).collect(),
        });
    }

    if sigs.is_empty() {
        return;
    }

    let mut sec = SectionBuilder::new(format!(
        "Suspicious Script Execution Indicators ({})",
        rows.len()
    ))
    .table(&rows)
    .heuristic(section_heuristic(
        "SCR-3",
        "Suspicious Shell / PowerShell / Python Execution",
        450,
        &["T1059.001"],
        sigs,
        "Script invokes obfuscated PowerShell, remote download cradle, reverse shell, or dynamic command execution.",
    ))
    .tag("file.behavior", "suspicious_script_execution");

    for t in ps_tags {
        sec = sec.tag("file.powershell.cmdlet", t);
    }
    out.add_section(sec);
}

/// The links in an Office or OpenDocument part that load something when the document is opened, or
/// that hand it to another program. A link to a web page or an email address does neither.
fn risky_links(xml: &str) -> Vec<String> {
    let patterns = doc_patterns();
    let attribute = |tag: &str, name: &str| -> Option<String> {
        let lower = tag.to_ascii_lowercase();
        let mut from = 0;
        while let Some(at) = lower[from..].find(name) {
            let before = lower[..from + at].chars().next_back();
            from += at + name.len();
            let value = tag[from..].trim_start().strip_prefix('=');
            let value = value.map(str::trim_start);
            let quote = value.and_then(|v| v.chars().next().filter(|c| matches!(c, '"' | '\'')));
            if let (Some(value), Some(quote), true) =
                (value, quote, before.is_some_and(char::is_whitespace))
            {
                return value[1..].split(quote).next().map(str::to_string);
            }
        }
        None
    };
    let relationships = patterns.relationship.find_iter(xml).filter_map(|tag| {
        let tag = tag.as_str();
        let mode = attribute(tag, "targetmode")?;
        let kind = attribute(tag, "type").unwrap_or_default();
        let kind = kind.rsplit('/').next().unwrap_or_default().to_string();
        let target = attribute(tag, "target")?;
        mode.eq_ignore_ascii_case("external")
            .then_some((kind, target))
    });
    let links = patterns.odf_link.captures_iter(xml).filter_map(|link| {
        let (element, target) = (&link[1], &link[2]);
        let kind = if element == "a" { "hyperlink" } else { element };
        // Everything else is inside the file.
        let leaves = target.contains("://") || target.starts_with("//") || target.contains('\\');
        leaves.then(|| (kind.to_string(), target.to_string()))
    });
    relationships
        .chain(links)
        .filter(|(kind, target)| is_risky_link(kind, target))
        .map(|(_, target)| truncate_str(&target, MAX_ITEM_LEN))
        .collect()
}

fn is_risky_link(kind: &str, target: &str) -> bool {
    let target = target.trim().to_ascii_lowercase().replace('\\', "/");
    let is_web = ["http://", "https://"]
        .iter()
        .any(|s| target.starts_with(s));
    let is_message = ["mailto:", "tel:", "sms:"]
        .iter()
        .any(|s| target.starts_with(s));
    // `file:///c:/a` is on this computer, and `file://server/a` is not. Asking a server for a file
    // tells it who the user is.
    let is_local = target
        .strip_prefix("file:///")
        .is_some_and(|path| !path.starts_with('/'));
    let is_relative = !target.contains(':') && !target.starts_with("//");
    match kind.to_ascii_lowercase().as_str() {
        "hyperlink" => !(is_web || is_message || is_local || is_relative),
        // Rebuilding removes the remote ones.
        "image" | "audio" | "video" | "media" => !(is_web || is_local || is_relative),
        // Workbooks that take figures from each other.
        "externallinkpath" | "externallink" => !(is_web || is_local || is_relative),
        // Templates, linked objects, and frames are loaded with the document.
        _ => true,
    }
}

fn scan_office_text(
    text: &str,
    office_checks: &[(&'static str, &'static str, &'static str)],
    seen_labels: &mut HashSet<&'static str>,
    ordered_labels: &mut Vec<&'static str>,
    sigs: &mut BTreeMap<String, u32>,
    rows: &mut Vec<IndicatorRow>,
) {
    if seen_labels.len() >= office_checks.len() {
        return;
    }
    let lower = text.to_ascii_lowercase();
    for &(label, needle, cat) in office_checks {
        if seen_labels.contains(label) {
            continue;
        }
        let cnt = count_case_insensitive(&lower, needle);
        if cnt > 0 {
            seen_labels.insert(label);
            ordered_labels.push(label);
            sigs.insert(label.to_string(), cnt as u32);
            rows.push(IndicatorRow {
                indicator: label.to_string(),
                count: cnt,
                category: cat.to_string(),
                sample: snippet_around_lower(text, &lower, needle),
            });
        }
    }
}

fn analyze_office(data: &[u8], out: &mut ResultBuilder) {
    // Only looked for where macros are kept. Documents can be about them, and three letters turn up
    // by chance in any large picture.
    const MACRO_CHECKS: &[(&str, &str, &str)] = &[
        ("VBA", "vba", "vba_macro"),
        ("AutoOpen", "autoopen", "macro_autoexec"),
        ("Auto_Open", "auto_open", "macro_autoexec"),
        ("Document_Open", "document_open", "macro_autoexec"),
        ("Workbook_Open", "workbook_open", "macro_autoexec"),
        (
            "CreateObject(\"WScript.Shell\")",
            "createobject(\"wscript.shell\")",
            "macro_exec",
        ),
        ("WScript.Shell", "wscript.shell", "macro_exec"),
    ];

    let mut rows = Vec::new();
    let mut sigs = BTreeMap::new();
    let mut seen_labels: HashSet<&'static str> = HashSet::new();
    let mut ordered_labels: Vec<&'static str> = Vec::new();
    let mut external_links: Vec<String> = Vec::new();
    let mut seen_links: HashSet<String> = HashSet::new();
    let mut field_codes = String::new();
    let mut is_archive = false;
    let mut has_vba_project = false;
    let mut has_odf_scripts_dir = false;
    let mut is_odf = false;
    let mut invalid_utf8_names = 0usize;

    // If OOXML/ODF/ZIP (including prepended SFX/polyglot stubs), validate structure and inspect
    // archive entries incrementally under a strict aggregate decompressed-byte cap (8 MiB).
    if crate::cdr::looks_like_zip(data) {
        match open_zip_validated(data) {
            Ok(mut archive) => {
                is_archive = true;
                let total_entries = archive.len();
                let n = total_entries.min(MAX_OFFICE_SCAN_ENTRIES);
                let mut decompressed_entries = 0usize;
                let mut total_decompressed_bytes = 0usize;

                for i in 0..n {
                    let Ok(mut entry) = archive.by_index(i) else {
                        continue;
                    };
                    let (name, invalid_name) = match entry.name() {
                        Ok(raw) => (raw.into_owned(), false),
                        Err(_) => (String::from_utf8_lossy(entry.name_raw()).into_owned(), true),
                    };
                    if invalid_name {
                        invalid_utf8_names += 1;
                    }
                    let lower_name = name.to_ascii_lowercase().replace('\\', "/");
                    if lower_name.contains("vbaproject.bin") {
                        has_vba_project = true;
                    }
                    if lower_name.starts_with("basic/")
                        || lower_name.starts_with("scripts/")
                        || lower_name.contains("/basic/")
                        || lower_name.contains("/scripts/")
                    {
                        has_odf_scripts_dir = true;
                    }
                    is_odf |=
                        matches!(lower_name.as_str(), "meta-inf/manifest.xml" | "content.xml");
                    let interesting = lower_name.ends_with(".rels")
                        || lower_name.ends_with(".xml")
                        || lower_name.contains("vbaproject.bin")
                        || lower_name.ends_with(".bas")
                        || lower_name.ends_with(".xba")
                        || lower_name.ends_with(".py")
                        || lower_name.ends_with(".js");
                    if !interesting {
                        continue;
                    }
                    if decompressed_entries >= MAX_OFFICE_DECOMPRESSED_ENTRIES
                        || total_decompressed_bytes >= MAX_OFFICE_TOTAL_BYTES
                    {
                        continue;
                    }
                    let remaining = MAX_OFFICE_TOTAL_BYTES.saturating_sub(total_decompressed_bytes);
                    let entry_limit = MAX_OFFICE_ENTRY_BYTES.min(remaining);
                    if entry_limit == 0 {
                        continue;
                    }

                    let mut buf = Vec::new();
                    if entry
                        .by_ref()
                        .take(entry_limit as u64)
                        .read_to_end(&mut buf)
                        .is_ok()
                    {
                        decompressed_entries += 1;
                        total_decompressed_bytes =
                            total_decompressed_bytes.saturating_add(buf.len());
                        let text = String::from_utf8_lossy(&buf);

                        if lower_name.ends_with(".rels") || lower_name.ends_with(".xml") {
                            for link in risky_links(&text) {
                                if external_links.len() < MAX_EXTRACTED_ITEMS
                                    && seen_links.insert(link.clone())
                                {
                                    external_links.push(link);
                                }
                            }
                            let patterns = doc_patterns();
                            for code in patterns.field_code.captures_iter(&text) {
                                let code = code.get(1).or_else(|| code.get(2));
                                if field_codes.len() < MAX_OFFICE_ENTRY_BYTES {
                                    field_codes.push_str(code.map_or("", |code| code.as_str()));
                                }
                            }
                            if let Some(found) = patterns.markup_action.find(&text) {
                                sigs.insert("document_action".to_string(), 1);
                                rows.push(IndicatorRow {
                                    indicator: "Action or DDE link in the document".to_string(),
                                    count: 1,
                                    category: "document_action".to_string(),
                                    sample: found.as_str().to_string(),
                                });
                            }
                        } else {
                            // Scan immediately and drop `text`/`buf` on loop iteration end.
                            scan_office_text(
                                &text,
                                MACRO_CHECKS,
                                &mut seen_labels,
                                &mut ordered_labels,
                                &mut sigs,
                                &mut rows,
                            );
                        }
                    }
                }
            }
            Err(reason) => {
                sigs.insert("malformed_or_evasive_zip".to_string(), 1);
                rows.push(IndicatorRow {
                    indicator: "Malformed / Evasive ZIP Structure".to_string(),
                    count: 1,
                    category: "archive_evasion".to_string(),
                    sample: truncate_str(&reason, 256),
                });
            }
        }
    }

    if invalid_utf8_names > 0 {
        sigs.insert("non_utf8_zip_entry".to_string(), invalid_utf8_names as u32);
        rows.push(IndicatorRow {
            indicator: "Non-UTF-8 ZIP Entry Name".to_string(),
            count: invalid_utf8_names,
            category: "archive_evasion".to_string(),
            sample: format!("{invalid_utf8_names} archive entry name(s) required lossy decoding"),
        });
    }

    if has_vba_project {
        sigs.insert("vbaProject.bin".to_string(), 1);
        rows.push(IndicatorRow {
            indicator: "vbaProject.bin".to_string(),
            count: 1,
            category: "vba_macro".to_string(),
            sample: "Embedded OOXML VBA macro project".to_string(),
        });
    }

    // Java packages can be called this too.
    if has_odf_scripts_dir && is_odf {
        sigs.insert("odf_embedded_scripts".to_string(), 1);
        rows.push(IndicatorRow {
            indicator: "ODF Basic/Scripts Directory".to_string(),
            count: 1,
            category: "odf_macro".to_string(),
            sample: "Embedded OpenDocument script/macro container".to_string(),
        });
    }

    if !external_links.is_empty() {
        sigs.insert("external_template".to_string(), external_links.len() as u32);
        for link in external_links.iter().take(50) {
            rows.push(IndicatorRow {
                indicator: "External Document Relationship".to_string(),
                count: 1,
                category: "template_injection".to_string(),
                sample: link.clone(),
            });
        }
    }

    // The parts of an archive have been read one by one. Everything else is read as it stands.
    if !is_archive {
        let raw = &data[..data.len().min(MAX_OFFICE_TOTAL_BYTES)];
        // This turns UTF-16 into plain letters.
        let narrow: Vec<u8> = raw.iter().copied().filter(|&b| b != 0).collect();
        let text = String::from_utf8_lossy(&narrow);
        let patterns = doc_patterns();
        let is_rtf = data.trim_ascii_start().starts_with(b"{\\rt");
        if is_rtf && count_case_insensitive(&text.to_ascii_lowercase(), "\\objdata") > 0 {
            seen_labels.insert("\\objdata");
            ordered_labels.push("\\objdata");
            sigs.insert("\\objdata".to_string(), 1);
            rows.push(IndicatorRow {
                indicator: "\\objdata".to_string(),
                count: 1,
                category: "rtf_embedded_object".to_string(),
                sample: "Object embedded in an RTF document".to_string(),
            });
        }
        for dde in [&patterns.rtf_dde, &patterns.binary_dde] {
            if let Some(found) = dde.find(&text) {
                field_codes.push_str(found.as_str());
            }
        }
        if !is_rtf && patterns.macro_code.is_match(&text) {
            scan_office_text(
                &text,
                MACRO_CHECKS,
                &mut seen_labels,
                &mut ordered_labels,
                &mut sigs,
                &mut rows,
            );
        }
    }

    // Word joins the pieces of a field code, so they can be split anywhere.
    if field_codes.to_ascii_lowercase().contains("dde") {
        ordered_labels.push("DDEAUTO");
        sigs.insert("DDEAUTO".to_string(), 1);
        rows.push(IndicatorRow {
            indicator: "DDE field".to_string(),
            count: 1,
            category: "dde_exec".to_string(),
            sample: truncate_str(field_codes.trim(), MAX_ITEM_LEN),
        });
    }

    if sigs.is_empty() {
        return;
    }

    let mut sec = SectionBuilder::new(format!(
        "Office Macro / DDE Indicators ({})",
        rows.len()
    ))
    .table(&rows)
    .heuristic(section_heuristic(
        "SCR-4",
        "Office Macro / DDE Indicators",
        500,
        &["T1566.001"],
        sigs,
        "Office document contains VBA/ODF macros, DDE, a remote template or linked object, a link to a network share or another program, or evasive archive structure.",
    ))
    .tag("file.behavior", "office_macro_or_dde");

    for label in &ordered_labels {
        sec = sec.tag("file.ole.macro.suspicious_string", (*label).to_string());
    }
    for link in &external_links {
        sec = sec.tag("network.static.uri", link.clone());
    }

    out.add_section(sec);
}

impl ScriptDocAnalyzerService {
    /// Execute script & document structural analysis synchronously on the calling thread
    /// (used by the seccomp-isolated `--parser-worker` subprocess).
    pub fn execute_sync(&self, req: &ServiceRequest) -> anyhow::Result<ServiceOutput> {
        if req.file_bytes.is_empty() {
            return Ok(ServiceOutput::default());
        }
        Ok(run_script_doc_blocking(
            &req.file_bytes,
            &req.file_info.file_type,
            &req.file_name,
        ))
    }
}

#[async_trait]
impl GantryService for ScriptDocAnalyzerService {
    fn spec(&self) -> ServiceSpec {
        service_spec(
            SERVICE_NAME,
            SERVICE_VERSION,
            "Inspects PDFs, shortcuts, HTML/JavaScript/SVG, PowerShell/Batch/Shell/Python scripts, and Office OLE/OOXML/ODF documents for active content, obfuscation, and macro/DDE indicators.",
            "Static Analysis",
            ServiceStage::Core,
            "code/.*|document/pdf|document/office/.*|document/odt/.*|image/svg|text/.*|archive/apk|archive/jar|archive/zip|shortcut/.*",
            Some("empty|metadata/.*"),
            45,
            false,
            Vec::new(),
            vec![
                heuristic_def(
                    SERVICE_NAME,
                    "SCR-1",
                    "Suspicious PDF Active Content",
                    "PDF contains /JavaScript, /JS, /OpenAction, /AA, /Launch, /EmbeddedFile, or /RichMedia.",
                    "document/pdf",
                    350,
                    Some(350),
                    &["T1204"],
                ),
                heuristic_def(
                    SERVICE_NAME,
                    "SCR-2",
                    "Obfuscated JavaScript / HTML",
                    "HTML/JS/SVG uses eval, unescape, String.fromCharCode, atob, document.write, or hidden iframes.",
                    "code/.*",
                    350,
                    Some(350),
                    &["T1059.007"],
                ),
                heuristic_def(
                    SERVICE_NAME,
                    "SCR-3",
                    "Suspicious Shell / PowerShell / Python Execution",
                    "Script contains encoded PowerShell, download cradles, reverse shells, or dangerous command execution.",
                    "code/.*|text/.*",
                    450,
                    Some(450),
                    &["T1059.001"],
                ),
                heuristic_def(
                    SERVICE_NAME,
                    "SCR-4",
                    "Office Macro / DDE Indicators",
                    "Office document contains VBA/ODF macros, DDE, a remote template or linked object, or a link to a network share or another program.",
                    "document/office/.*|document/odt/.*",
                    500,
                    Some(500),
                    &["T1566.001"],
                ),
                heuristic_def(
                    SERVICE_NAME,
                    "SCR-5",
                    "PDF Link to a Network Share",
                    "PDF has a link or an action that opens a file on another computer.",
                    "document/pdf",
                    500,
                    Some(500),
                    &["T1187"],
                ),
                heuristic_def(
                    SERVICE_NAME,
                    "SCR-6",
                    "Shortcut That Runs a Command or Opens a Remote File",
                    "Shortcut or similar small file runs a command, hides part of it, has data after its end, leads to a network share, or gives a remote computer the local drives.",
                    "shortcut/.*|text/.*|code/xml",
                    500,
                    Some(500),
                    &["T1204.002", "T1187"],
                ),
            ],
        )
    }

    async fn execute(&self, req: &ServiceRequest) -> anyhow::Result<ServiceOutput> {
        if req.file_bytes.is_empty() {
            return Ok(ServiceOutput::default());
        }

        let file_bytes = Arc::clone(&req.file_bytes);
        let ftype = req.file_info.file_type.clone();
        let name = req.file_name.clone();

        tokio::task::spawn_blocking(move || run_script_doc_blocking(&file_bytes, &ftype, &name))
            .await
            .map_err(|e| anyhow::anyhow!("ScriptDocAnalyzer worker task failed: {e}"))
    }
}

/// Report a file that starts a program or leaves the computer when somebody opens it.
fn report_shortcut(rows: Vec<(&str, String)>, found: Findings, out: &mut ResultBuilder) {
    if rows.is_empty() && found.is_empty() {
        return;
    }
    let mut table: Vec<IndicatorRow> = Vec::new();
    let mut sigs = BTreeMap::new();
    for (reason, sample) in &found {
        *sigs.entry(reason.to_string()).or_insert(0) += 1;
        table.push(IndicatorRow {
            indicator: reason.to_string(),
            count: 1,
            category: "shortcut".to_string(),
            sample: sample.clone(),
        });
    }
    table.extend(rows.into_iter().map(|(what, value)| IndicatorRow {
        indicator: what.to_string(),
        count: 1,
        category: "shortcut".to_string(),
        sample: truncate_str(&value, MAX_ITEM_LEN),
    }));
    let mut section = SectionBuilder::new("Shortcut Analysis").table(&table);
    for (reason, sample) in found {
        let tag = match reason {
            "network_share" => "network.static.unc_path",
            "runs_command" => "file.shortcut.command_line",
            _ => continue,
        };
        section = section.tag(tag, sample);
    }
    if !sigs.is_empty() {
        section = section.heuristic(section_heuristic(
            "SCR-6",
            "Shortcut That Runs a Command or Opens a Remote File",
            500,
            &["T1204.002", "T1187"],
            sigs,
            "Opening this file, or in some cases only its folder, runs a command or asks another computer for a file.",
        ));
    }
    out.add_section(section);
}

fn analyze_lnk(data: &[u8], out: &mut ResultBuilder) {
    let Some(link) = read_lnk(data) else {
        return;
    };
    let rows = [
        ("target", &link.target),
        ("arguments", &link.arguments),
        ("starts in", &link.working_dir),
        ("icon", &link.icon),
        ("description", &link.description),
        ("made on computer", &link.computer),
    ];
    let rows = rows
        .into_iter()
        .filter(|(_, value)| !value.is_empty())
        .map(|(what, value)| (what, value.clone()));
    report_shortcut(rows.collect(), link.judge(data), out);
    analyze_scripts(&link.command(), out);
}

fn run_script_doc_blocking(data: &[u8], ftype: &str, name: &str) -> ServiceOutput {
    let mut out = ResultBuilder::new();

    if ftype == "shortcut/windows" {
        analyze_lnk(data, &mut out);
        return out.build();
    }
    if data.len() <= MAX_SHORTCUT_BYTES {
        // They are often saved as UTF-16.
        let text = crate::dlp::utf16_to_utf8(data);
        let text = text.unwrap_or_else(|| String::from_utf8_lossy(data).into_owned());
        if let Some(found) = judge_by_name(name, &text) {
            report_shortcut(Vec::new(), found, &mut out);
        }
    }
    if ftype == "document/pdf" || data.starts_with(b"%PDF-") {
        analyze_pdf(data, &mut out);
    } else if ftype.starts_with("document/office/")
        || ftype.starts_with("document/odt/")
        || ftype == "archive/apk"
        || ftype == "archive/jar"
        || ftype == "archive/zip"
        || data.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1])
        || crate::cdr::looks_like_zip(data)
    {
        analyze_office(data, &mut out);
    } else {
        let bounded = &data[..data.len().min(MAX_RAW_TEXT_SCAN_BYTES)];
        let text = String::from_utf8_lossy(bounded);
        let lower_preview = text.to_ascii_lowercase();
        let is_html_js = ftype == "code/html"
            || ftype == "code/javascript"
            || ftype == "image/svg"
            || lower_preview.contains("<script")
            || lower_preview.contains("<iframe")
            || lower_preview.contains("<svg");
        if is_html_js {
            analyze_html_js(&text, &mut out);
        }
        analyze_scripts(&text, &mut out);
    }

    out.build()
}

#[cfg(test)]
mod pdf_token_tests {
    use lopdf::dictionary;

    use super::*;

    fn score(data: &[u8]) -> i32 {
        run_script_doc_blocking(data, "document/pdf", "").total_score()
    }

    /// Minimal valid PDF whose single page carries an opaque (binary) content stream.
    fn pdf_with_stream_body(body: &[u8]) -> Vec<u8> {
        let mut doc = lopdf::Document::with_version("1.7");
        let pages_id = doc.new_object_id();
        let content_id =
            doc.add_object(lopdf::Stream::new(lopdf::Dictionary::new(), body.to_vec()));
        let page_id = doc.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id,
            "Contents" => content_id,
        });
        doc.objects.insert(
            pages_id,
            lopdf::Object::Dictionary(dictionary! {
                "Type" => "Pages",
                "Kids" => vec![page_id.into()],
                "Count" => 1,
            }),
        );
        let catalog_id = doc.add_object(dictionary! {
            "Type" => "Catalog",
            "Pages" => pages_id,
        });
        doc.trailer.set("Root", catalog_id);
        let mut out = Vec::new();
        doc.save_to(&mut out).unwrap();
        out
    }

    #[test]
    fn js_and_aa_bytes_inside_stream_data_are_not_active_content() {
        // Reproduces the GRiCk playbook false positive: `/JS` and `/AA` occurred by chance
        // inside compressed image data and scored SCR-1 (350).
        let mut noise = vec![0x8Fu8, 0x02, 0xE1];
        noise.extend_from_slice(b"\x9c/JSc^N6\xff\x01/AA\xd6_k'_\x00");
        noise.extend_from_slice(&[0xA7; 64]);
        assert_eq!(score(&pdf_with_stream_body(&noise)), 0);
    }

    #[test]
    fn real_javascript_action_is_still_detected() {
        let pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >>\nendobj\n%%EOF";
        assert_eq!(score(pdf), 350);
    }

    #[test]
    fn javascript_hidden_in_object_stream_is_detected() {
        // Keys packed inside a compressed /ObjStm never appear as raw bytes; the parsed
        // structure pass must still see them.
        let mut doc = lopdf::Document::with_version("1.7");
        let pages_id = doc.new_object_id();
        let js_id = doc.add_object(dictionary! {
            "S" => "JavaScript",
            "JS" => lopdf::Object::string_literal("app.alert(1)"),
        });
        let page_id = doc.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id,
            "AA" => dictionary! { "O" => js_id },
        });
        doc.objects.insert(
            pages_id,
            lopdf::Object::Dictionary(dictionary! {
                "Type" => "Pages",
                "Kids" => vec![page_id.into()],
                "Count" => 1,
            }),
        );
        let catalog_id = doc.add_object(dictionary! {
            "Type" => "Catalog",
            "Pages" => pages_id,
        });
        doc.trailer.set("Root", catalog_id);
        let mut out = Vec::new();
        let opts = lopdf::SaveOptions::builder()
            .use_object_streams(true)
            .use_xref_streams(true)
            .compression_level(6)
            .build();
        doc.save_with_options(&mut out, opts).unwrap();
        assert!(
            find_bytes(&out, b"/JS").is_none(),
            "fixture must hide /JS from raw bytes"
        );
        assert_eq!(score(&out), 350);
    }

    /// The heuristics and tags of a one-page PDF with these entries in its catalog.
    fn judged(entries: &str) -> (Vec<String>, String) {
        let pdf = format!(
            "%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R {entries} >>\nendobj\n\
             2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
             3 0 obj\n<< /Type /Page /Parent 2 0 R >>\nendobj\n\
             4 0 obj\n[3 0 R /XYZ 0 792 null]\nendobj\n\
             5 0 obj\n<< /S /GoTo /D [3 0 R /Fit] >>\nendobj\n\
             trailer\n<< /Root 1 0 R /Size 6 >>\n%%EOF"
        );
        let mut doc = lopdf::Document::load_mem(pdf.as_bytes()).unwrap();
        let mut packed = Vec::new();
        let options = lopdf::SaveOptions::builder()
            .use_object_streams(true)
            .use_xref_streams(true)
            .build();
        doc.save_with_options(&mut packed, options).unwrap();
        let found = |pdf: &[u8]| {
            let out = run_script_doc_blocking(pdf, "document/pdf", "");
            let heuristics = out.sections.iter().filter_map(|s| s.heuristic.as_ref());
            let tags = out.sections.iter().flat_map(|s| &s.tags);
            (
                heuristics.map(|h| h.heur_id.clone()).collect::<Vec<_>>(),
                format!("{:?}", tags.collect::<Vec<_>>()),
            )
        };
        let plain = found(pdf.as_bytes());
        assert_eq!(plain, found(&packed), "{entries}");
        plain
    }

    #[test]
    fn choosing_the_first_page_is_not_active_content() {
        for harmless in [
            "/OpenAction [3 0 R /Fit]",
            "/OpenAction 4 0 R",
            "/OpenAction 5 0 R",
            "/OpenAction << /S /GoTo /D (chapter1) >>",
            "/OpenAction (chapter1)",
        ] {
            assert!(judged(harmless).0.is_empty(), "{harmless}");
        }
        for active in [
            "/OpenAction << /S /URI /URI (https://a.example/) >>",
            "/OpenAction << /S /GoTo /D [3 0 R /Fit] /Next << /S /Launch /F (a.exe) >> >>",
            "/OpenAction << /S /Named /N /Print >>",
            "/OpenAction 9 0 R",
            "/OpenAction 5 0 R /AA << /WC << /S /JavaScript /JS (a) >> >>",
        ] {
            assert_eq!(judged(active).0, ["SCR-1"], "{active}");
        }
    }

    #[test]
    fn finds_where_a_pdf_leads_however_it_is_written() {
        let link = |target: &str| judged(&format!("/A << /S /URI /URI {target} >>"));
        for (written, address) in [
            (
                "(https://a.example/\\(1\\)?b=c d)",
                "https://a.example/(1)?b=c d",
            ),
            (
                "<68747470733A2F2F622E6578616D706C652F>",
                "https://b.example/",
            ),
            ("(HTTPS://c.example/\\303\\251)", "HTTPS://c.example/é"),
        ] {
            let (heuristics, tags) = link(written);
            assert!(heuristics.is_empty(), "{written}");
            assert!(tags.contains(&format!("{address:?}")), "{written}: {tags}");
        }
        for share in [
            "/A << /S /GoToR /F (\\\\\\\\files.example\\\\a\\\\b.pdf) /D [0 /Fit] >>",
            "/A << /S /GoToE /F << /Type /Filespec /UF (//files.example/a/b.pdf) >> >>",
            "/A << /S /URI /URI (file://files.example/a) >>",
            "/A << /S /URI /URI (file:////files.example/a) >>",
        ] {
            let (heuristics, tags) = judged(share);
            assert_eq!(heuristics, ["SCR-5"], "{share}");
            assert!(tags.contains("files.example"), "{share}: {tags}");
        }
        for here in [
            "/A << /S /GoToR /F (annex.pdf) /D [0 /Fit] >>",
            "/A << /S /GoToR /F (/C/Work/annex.pdf) /D [0 /Fit] >>",
            "/A << /S /URI /URI (file:///C:/Work/annex.pdf) >>",
            "/A << /S /URI /URI (mailto:a@example.org) >>",
            "/A << /S /URI /URI (//localhost/a) >>",
        ] {
            assert!(judged(here).0.is_empty(), "{here}");
        }
    }

    #[test]
    fn says_which_program_a_pdf_starts() {
        let pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /OpenAction << /S /Launch /Win << /F (cmd.exe) /P (/c calc) >> >> >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF";
        let out = run_script_doc_blocking(pdf, "document/pdf", "");
        assert!(format!("{:?}", out.sections).contains("cmd.exe /c calc"));
    }

    #[test]
    fn unparseable_pdf_fails_closed() {
        // Truncated/garbled structure: stream bodies are not discounted.
        let pdf = b"%PDF-1.7\n1 0 obj\n<< /Length 9 >>\nstream\n/JS (x) /AA <<>>\nendstream";
        assert_eq!(score(pdf), 350);
    }

    /// Hand-built PDF with an xref stream that places object 4 inside an uncompressed object
    /// stream (object 3). `objstm_body` is the object stream's raw (uncompressed) content and
    /// `objstm_dict_extra` is appended to its dictionary.
    fn pdf_with_objstm(objstm_dict_extra: &str, objstm_body: &str) -> Vec<u8> {
        let mut out = b"%PDF-1.7\n".to_vec();
        let mut offsets = Vec::new();
        let mut push = |out: &mut Vec<u8>, body: String| {
            offsets.push(out.len());
            out.extend_from_slice(body.as_bytes());
        };
        push(
            &mut out,
            "1 0 obj\n<< /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R >>\nendobj\n".into(),
        );
        push(
            &mut out,
            "2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n".into(),
        );
        push(
            &mut out,
            format!(
                "3 0 obj\n<< /Type /ObjStm /N 1 {objstm_dict_extra} /Length {} >>\nstream\n{objstm_body}\nendstream\nendobj\n",
                objstm_body.len()
            ),
        );
        let xref_off = out.len();
        // Rows: type(1) field2(2) field3(1); obj 0 free, 1-3 in-file, 4 in objstm 3 index 0, 5 xref.
        let mut rows: Vec<u8> = vec![0, 0, 0, 0];
        for off in &offsets {
            rows.extend_from_slice(&[1, (*off >> 8) as u8, *off as u8, 0]);
        }
        rows.extend_from_slice(&[2, 0, 3, 0]);
        rows.extend_from_slice(&[1, (xref_off >> 8) as u8, xref_off as u8, 0]);
        out.extend_from_slice(
            format!(
                "5 0 obj\n<< /Type /XRef /Size 6 /W [1 2 1] /Root 1 0 R /Length {} >>\nstream\n",
                rows.len()
            )
            .as_bytes(),
        );
        out.extend_from_slice(&rows);
        out.extend_from_slice(
            format!("\nendstream\nendobj\nstartxref\n{xref_off}\n%%EOF").as_bytes(),
        );
        out
    }

    #[test]
    fn javascript_in_well_formed_uncompressed_object_stream_is_detected() {
        let pdf = pdf_with_objstm("/First 4", "4 0 << /S /JavaScript /JS (app.alert(1)) >>");
        assert!(
            parse_pdf_completely(&pdf).is_some(),
            "well-formed fixture must parse fully"
        );
        assert_eq!(score(&pdf), 350);
    }

    #[test]
    fn dropped_object_stream_is_reported_incomplete_and_scanned_raw() {
        // Missing `/First`: the lenient loader drops the object stream but the document still
        // loads. The parse must be reported incomplete so stream bodies keep their raw scan.
        let pdf = pdf_with_objstm("", "4 0 << /S /JavaScript /JS (app.alert(1)) >>");
        assert!(
            lopdf::Document::load_mem(&pdf).is_ok(),
            "fixture must still load leniently"
        );
        assert!(parse_pdf_completely(&pdf).is_none());
        assert_eq!(score(&pdf), 350);
    }

    #[test]
    fn longer_names_sharing_a_prefix_are_not_counted() {
        let pdf = b"%PDF-1.7\n1 0 obj\n<< /JSONData (x) /AAPL 1 >>\nendobj\n%%EOF";
        assert_eq!(score(pdf), 0);
    }

    fn office_file(parts: &[(&str, &str)]) -> Vec<u8> {
        use std::io::Write as _;
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let stored = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for (name, body) in parts {
            zip.start_file(*name, stored).unwrap();
            zip.write_all(body.as_bytes()).unwrap();
        }
        zip.finish().unwrap().into_inner()
    }

    fn office_score(data: &[u8]) -> i32 {
        run_script_doc_blocking(data, "document/office/word", "").total_score()
    }

    fn linked(kind: &str, target: &str) -> Vec<u8> {
        let rels = format!(
            "<Relationships><Relationship Id=\"r1\" Type=\"http://schemas.openxmlformats.org/\
             officeDocument/2006/relationships/{kind}\" Target=\"{target}\" TargetMode=\"External\"/>\
             </Relationships>"
        );
        office_file(&[
            ("[Content_Types].xml", "<Types/>"),
            ("word/_rels/document.xml.rels", &rels),
        ])
    }

    #[test]
    fn ordinary_office_files_are_not_called_malicious() {
        let document = |text: &str| {
            let xml = format!("<w:p><w:r><w:t>{text}</w:t></w:r></w:p>");
            office_file(&[
                ("[Content_Types].xml", "<Types/>"),
                ("word/document.xml", &xml),
            ])
        };
        for (what, file) in [
            ("web link", linked("hyperlink", "https://www.example.org/a")),
            ("email link", linked("hyperlink", "mailto:a@example.org")),
            (
                "link to a file next to it",
                linked("hyperlink", "Annex%20A.docx"),
            ),
            (
                "web picture",
                linked("image", "https://www.example.org/a.png"),
            ),
            (
                "other workbook",
                linked("externalLinkPath", "file:///C:/Work/Book2.xlsx"),
            ),
            (
                "Java library",
                office_file(&[
                    ("META-INF/MANIFEST.MF", "Manifest-Version: 1.0"),
                    ("org/example/basic/A.class", "x"),
                ]),
            ),
            (
                "about macros",
                document("AutoOpen, VBA and WScript.Shell, and DDEAUTO"),
            ),
            (
                "three letters in a picture",
                office_file(&[
                    ("[Content_Types].xml", "<Types/>"),
                    ("word/media/image1.png", "\u{1}vBa\u{2}"),
                ]),
            ),
            (
                "LibreOffice",
                office_file(&[
                    ("mimetype", "application/vnd.oasis.opendocument.text"),
                    (
                        "content.xml",
                        "<office:document-content><office:scripts/><text:a \
                         xlink:type=\"simple\" xlink:href=\"https://www.example.org/\">x</text:a>\
                         </office:document-content>",
                    ),
                ]),
            ),
            (
                "RTF about macros",
                br"{\rtf1 VBA, AutoOpen and WScript.Shell}".to_vec(),
            ),
        ] {
            assert_eq!(office_score(&file), 0, "{what}");
        }
    }

    #[test]
    fn what_attacks_use_still_scores() {
        let part = |name: &str, body: &str| {
            office_file(&[("[Content_Types].xml", "<Types/>"), (name, body)])
        };
        let wide: Vec<u8> = "_VBA_PROJECT"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let ole2 = [&b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"[..], &wide].concat();
        for (what, file) in [
            (
                "remote template",
                linked("attachedTemplate", "https://a.example/t.dotm"),
            ),
            (
                "linked object",
                linked("oleObject", "https://a.example/a.html!"),
            ),
            ("frame", linked("frame", "https://a.example/a")),
            (
                "network share",
                linked("hyperlink", r"file://\\10.0.0.1\share\a"),
            ),
            (
                "network share picture",
                linked("image", "file://server/share/a.png"),
            ),
            (
                "network share by path",
                linked("image", r"\\server\share\a.png"),
            ),
            ("handler", linked("hyperlink", "ms-msdt:/id PCWDiagnostic")),
            ("script link", linked("hyperlink", "javascript:x()")),
            ("macros", part("word/vbaProject.bin", "x")),
            (
                "split DDE field",
                part(
                    "word/document.xml",
                    "<w:instrText>DD</w:instrText><w:t/><w:instrText>EAUTO c:\\a</w:instrText>",
                ),
            ),
            (
                "simple DDE field",
                part("word/document.xml", "<w:fldSimple w:instr=\"DDE cmd a\"/>"),
            ),
            (
                "DDE link",
                part(
                    "xl/externalLinks/externalLink1.xml",
                    "<ddeLink ddeService=\"cmd\"/>",
                ),
            ),
            (
                "program behind a button",
                part(
                    "ppt/slides/slide1.xml",
                    "<a:hlinkClick action=\"ppaction://program\"/>",
                ),
            ),
            (
                "OpenDocument event",
                part(
                    "content.xml",
                    "<script:event-listener script:language=\"ooo:script\"/>",
                ),
            ),
            (
                "OpenDocument linked section",
                part(
                    "content.xml",
                    "<text:section-source xlink:href=\"https://a.example/a\"/>",
                ),
            ),
            ("old Word macros", ole2),
            (
                "old Word DDE",
                b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1 \x13 DDEAUTO c:\\a \x14".to_vec(),
            ),
            ("RTF object", br"{\rtf1{\object{\*\objdata 01}}}".to_vec()),
            (
                "RTF DDE",
                br"{\rtf1{\field{\*\fldinst DDEAUTO c:\\a}}}".to_vec(),
            ),
        ] {
            assert_eq!(office_score(&file), 500, "{what}");
        }
    }
}
