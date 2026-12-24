use std::collections::HashSet;
use std::sync::OnceLock;

use regex::Regex;

use crate::magic::TypeMatch;

/// Maximum input byte length validated by full-buffer `serde_json` parsing.
const MAX_JSON_VALIDATE_BYTES: usize = 64 * 1024 * 1024;
/// Maximum leading whitespace/comment prefix skipped when locating markup roots.
const MAX_LEADING_SKIP_BYTES: usize = 4 * 1024 * 1024;
/// Maximum text window inspected for HTML/SVG markup signatures beyond leading padding.
const MAX_MARKUP_SCAN_BYTES: usize = 1024 * 1024;
/// Trailing byte window also inspected for HTML/SVG signatures on large text files.
const MAX_TAIL_SCAN_BYTES: usize = 64 * 1024;
/// Maximum text window inspected for scored script-language heuristics.
const MAX_SCRIPT_SCAN_BYTES: usize = 256 * 1024;
/// Maximum raw UTF-16 bytes decoded into UTF-8 for classification.
const MAX_UTF16_DECODE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Utf16Endian {
    Little,
    Big,
}

struct TextRules {
    yara_rule: Regex,
    ps_strong: Regex,
    py_strong: Regex,
    js_strong: Regex,
    vbs_strong: Regex,
    batch_strong: Regex,
    shell_strong: Regex,
    c_strong: Regex,
    svg_strong: Regex,
    html_strong: Regex,
}

fn rules() -> &'static TextRules {
    static RULES: OnceLock<TextRules> = OnceLock::new();
    RULES.get_or_init(|| TextRules {
        yara_rule: Regex::new(
            r"(?ms)^\s*(?:private\s+|global\s+)?rule\s+[A-Za-z_][A-Za-z0-9_]*\b.*\{.*\bcondition\s*:",
        )
        .unwrap(),
        ps_strong: Regex::new(
            r"(?i)\b(?:Invoke-(?:Expression|WebRequest|RestMethod|Command|Mimikatz)|Get-(?:Process|Service|ChildItem|Content|WmiObject|CimInstance)|Set-(?:ExecutionPolicy|Content|ItemProperty)|New-Object|Write-(?:Host|Output)|Start-(?:Process|Job)|FromBase64String|DownloadString|DownloadFile|-EncodedCommand|-NoProfile|-WindowStyle)\b|\$env:[A-Za-z_]|\[System\.[A-Za-z]",
        )
        .unwrap(),
        py_strong: Regex::new(
            r"(?m)^\s*(?:def\s+[A-Za-z_][A-Za-z0-9_]*\s*\([^)]*\)\s*:|class\s+[A-Za-z_][A-Za-z0-9_]*(?:\([^)]*\))?\s*:|from\s+[A-Za-z0-9_.]+\s+import\s+|import\s+[A-Za-z0-9_.,\s]+$|if\s+__name__\s*==\s*['\x22]__main__['\x22]\s*:)",
        )
        .unwrap(),
        js_strong: Regex::new(
            r"(?m)\b(?:function\s+[A-Za-z_$][A-Za-z0-9_$]*\s*\(|const\s+[A-Za-z_$][A-Za-z0-9_$]*\s*=|let\s+[A-Za-z_$][A-Za-z0-9_$]*\s*=|console\.log\s*\(|document\.(?:getElementById|querySelector|write|createElement)|window\.location|module\.exports|require\s*\(['\x22]|=>\s*\{)",
        )
        .unwrap(),
        vbs_strong: Regex::new(
            r"(?im)^\s*(?:On\s+Error\s+Resume\s+Next|Dim\s+[A-Za-z_]|Sub\s+[A-Za-z_]|End\s+Sub|Function\s+[A-Za-z_].*\n[\s\S]*End\s+Function)|\b(?:CreateObject|WScript\.(?:Shell|Echo|CreateObject|Quit)|MsgBox)\b",
        )
        .unwrap(),
        batch_strong: Regex::new(
            r"(?im)^\s*(?:@echo\s+off|setlocal\b|endlocal\b|goto\s+:|::\s)|%~dp0|\b(?:cmd\.exe\s+/c|reg\s+add|schtasks\s+/create)\b",
        )
        .unwrap(),
        shell_strong: Regex::new(
            r"(?m)^\s*(?:export\s+[A-Za-z_][A-Za-z0-9_]*=|if\s+\[\s+.*\s+\];\s*then|for\s+[A-Za-z_][A-Za-z0-9_]*\s+in\s+.*;\s*do|fi\s*$|done\s*$|chmod\s+\+x\b)",
        )
        .unwrap(),
        c_strong: Regex::new(
            r"(?m)^\s*#include\s+[<'\x22][^>'\x22]+[>'\x22]|\bint\s+main\s*\(|\btypedef\s+struct\b|\bprintf\s*\(",
        )
        .unwrap(),
        svg_strong: Regex::new(
            r"(?i)<svg(?:[\s/>]|$)|<!doctype\s+svg\b|xmlns\s*=\s*['\x22]http://www\.w3\.org/2000/svg['\x22]",
        )
        .unwrap(),
        html_strong: Regex::new(
            r"(?i)<!doctype\s+html\b|<html[\s>]|<head[\s>]|<body[\s>]|<script[\s>]|<iframe[\s>]|<object[\s>]|<embed[\s>]|<applet[\s>]|<frameset[\s>]|<meta\s[^>]*>|<form[\s>]|<style[\s>]|<base\s[^>]*href\s*=|<a\s[^>]*href\s*=|<img\s[^>]*src\s*=|<[a-z][a-z0-9]*\s+[^>]{0,256}\bon(?:load|error|click|mouseover|focus|toggle|start|animationstart)\s*=",
        )
        .unwrap(),
    })
}

/// Whether text starts with the headers of an email. Most emails hold a web page further down, so
/// this has to be known before looking for one. One header is enough if the file is `called_one`.
fn starts_as_email(text: &str, called_one: bool) -> bool {
    /// Only messages have these. Answers of web servers and settings files can have the others.
    const OF_MESSAGES: &[&str] = &[
        "from",
        "received",
        "return-path",
        "message-id",
        "mime-version",
        "delivered-to",
        "x-protective-marking",
    ];
    const COMMON: &[&str] = &[
        "to",
        "cc",
        "bcc",
        "subject",
        "date",
        "sender",
        "reply-to",
        "content-type",
    ];
    let (mut of_messages, mut known, mut in_header) = (0, HashSet::new(), false);
    let mut lines = text.lines().peekable();
    // Mailboxes put a line of their own in front of each message.
    lines.next_if(|line| line.starts_with("From "));
    for line in lines {
        if line.is_empty() {
            break;
        }
        if line.starts_with([' ', '\t']) && in_header {
            continue;
        }
        in_header = true;
        let Some((name, _)) = line.split_once(':') else {
            return false;
        };
        let is_name = |b: u8| b.is_ascii_graphic();
        if name.is_empty() || !name.trim_end().bytes().all(is_name) {
            return false;
        }
        let name = name.trim_end().to_ascii_lowercase();
        let is_of_messages = OF_MESSAGES.contains(&name.as_str());
        if (is_of_messages || COMMON.contains(&name.as_str())) && known.insert(name) {
            of_messages += usize::from(is_of_messages);
        }
    }
    (called_one && !known.is_empty()) || (of_messages > 0 && known.len() >= 2)
}

fn decode_utf16_bounded(data: &[u8], endian: Utf16Endian, max_bytes: usize) -> Option<String> {
    let slice = match endian {
        Utf16Endian::Little => data.strip_prefix(&[0xFF, 0xFE]).unwrap_or(data),
        Utf16Endian::Big => data.strip_prefix(&[0xFE, 0xFF]).unwrap_or(data),
    };
    let take_len = slice.len().min(max_bytes) & !1;
    if take_len == 0 {
        return None;
    }
    let units = slice[..take_len]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| match endian {
            Utf16Endian::Little => u16::from_le_bytes([pair[0], pair[1]]),
            Utf16Endian::Big => u16::from_be_bytes([pair[0], pair[1]]),
        });

    let mut out = String::with_capacity(take_len / 2);
    let mut total = 0usize;
    let mut bad = 0usize;
    for res in std::char::decode_utf16(units) {
        total += 1;
        match res {
            Ok('\0') => return None,
            Ok(ch) => {
                if ch.is_control() && !matches!(ch, '\n' | '\r' | '\t' | '\x0C') {
                    bad += 1;
                }
                out.push(ch);
            }
            Err(_) => {
                bad += 1;
                out.push('\u{FFFD}');
            }
        }
    }
    if total == 0 || bad * 100 / total > 2 {
        return None;
    }
    Some(out)
}

fn detect_utf16_endian(data: &[u8]) -> Option<Utf16Endian> {
    // 1. Explicit UTF-16LE / UTF-16BE BOM (excluding UTF-32LE 0xFF 0xFE 0x00 0x00)
    if data.len() >= 4
        && data[0] == 0xFF
        && data[1] == 0xFE
        && !(data[2] == 0x00 && data[3] == 0x00)
        && decode_utf16_bounded(data, Utf16Endian::Little, 8192).is_some()
    {
        return Some(Utf16Endian::Little);
    }
    if data.len() >= 4
        && data[0] == 0xFE
        && data[1] == 0xFF
        && decode_utf16_bounded(data, Utf16Endian::Big, 8192).is_some()
    {
        return Some(Utf16Endian::Big);
    }

    // 2. BOM-less alternating-NUL UTF-16LE / UTF-16BE detection
    let sample = &data[..data.len().min(8192)];
    let pairs = sample.len() / 2;
    if pairs < 4 {
        return None;
    }
    let mut even_nul = 0usize;
    let mut odd_nul = 0usize;
    let mut even_ascii_le = 0usize;
    let mut odd_ascii_be = 0usize;
    for pair in sample[..pairs * 2].as_chunks::<2>().0 {
        let lo = pair[0];
        let hi = pair[1];
        if lo == 0 {
            even_nul += 1;
            if hi == b'\n' || hi == b'\r' || hi == b'\t' || (0x20..=0x7E).contains(&hi) {
                odd_ascii_be += 1;
            }
        }
        if hi == 0 {
            odd_nul += 1;
            if lo == b'\n' || lo == b'\r' || lo == b'\t' || (0x20..=0x7E).contains(&lo) {
                even_ascii_le += 1;
            }
        }
    }

    if odd_nul * 100 / pairs >= 60
        && even_nul * 100 / pairs <= 5
        && even_ascii_le * 100 / pairs >= 60
        && decode_utf16_bounded(data, Utf16Endian::Little, 8192).is_some()
    {
        return Some(Utf16Endian::Little);
    }
    if even_nul * 100 / pairs >= 60
        && odd_nul * 100 / pairs <= 5
        && odd_ascii_be * 100 / pairs >= 60
        && decode_utf16_bounded(data, Utf16Endian::Big, 8192).is_some()
    {
        return Some(Utf16Endian::Big);
    }
    None
}

fn starts_with_ascii_ci(haystack: &str, prefix: &str) -> bool {
    haystack
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

fn starts_with_tag_ci(haystack: &str, tag: &str) -> bool {
    if !starts_with_ascii_ci(haystack, tag) {
        return false;
    }
    match haystack.as_bytes().get(tag.len()) {
        None => true,
        Some(&b) => matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/'),
    }
}

fn skip_leading_bytes_ws_and_comments(data: &[u8]) -> usize {
    let limit = data.len().min(MAX_LEADING_SKIP_BYTES);
    let mut i = 0usize;
    if limit >= 3 && &data[..3] == b"\xEF\xBB\xBF" {
        i = 3;
    }
    while i < limit {
        while i < limit && matches!(data[i], b' ' | b'\t' | b'\r' | b'\n' | 0x0C | 0x0B) {
            i += 1;
        }
        if i + 4 <= limit && &data[i..i + 4] == b"<!--" {
            if let Some(rel_end) = data[i + 4..limit].windows(3).position(|w| w == b"-->") {
                i = i + 4 + rel_end + 3;
                continue;
            }
        }
        break;
    }
    i
}

fn skip_leading_ws_and_comments(mut s: &str) -> &str {
    loop {
        s = s.trim_start_matches('\u{FEFF}').trim_start();
        if let Some(rest) = s.strip_prefix("<!--") {
            if let Some(end) = rest.find("-->") {
                s = &rest[end + 3..];
                continue;
            }
        }
        break;
    }
    s
}

fn skip_leading_xml_prolog(mut s: &str) -> &str {
    loop {
        s = skip_leading_ws_and_comments(s);
        if let Some(rest) = s.strip_prefix("<?") {
            if let Some(end) = rest.find("?>") {
                s = &rest[end + 2..];
                continue;
            }
        }
        if starts_with_ascii_ci(s, "<!doctype") {
            if let Some(end) = s.find('>') {
                s = &s[end + 1..];
                continue;
            }
        }
        break;
    }
    s
}

/// Check if byte slice looks like human-readable text (UTF-8, UTF-16LE/BE, or mostly printable ASCII).
pub fn is_likely_text(data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    if detect_utf16_endian(data).is_some() {
        return true;
    }
    let sample = &data[..data.len().min(8192)];
    if sample.contains(&0) {
        return false;
    }
    let Ok(s) = std::str::from_utf8(sample) else {
        // Check printable ASCII ratio even if trailing UTF-8 sequence was truncated at 8192 boundary
        let printable = sample
            .iter()
            .filter(|&&b| b == b'\n' || b == b'\r' || b == b'\t' || (0x20..=0x7E).contains(&b))
            .count();
        return printable * 100 / sample.len() >= 92;
    };
    let total = s.chars().count();
    if total == 0 {
        return false;
    }
    let control = s
        .chars()
        .filter(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t' | '\x0C'))
        .count();
    control * 100 / total <= 2
}

/// Check if an otherwise overwhelmingly printable buffer contains isolated NUL bytes
/// (e.g. an HTML/SVG polyglot smuggling a `ustar\0` signature) and carries strong HTML/SVG markup.
fn detect_nul_tolerant_markup(data: &[u8]) -> Option<TypeMatch> {
    let sample = &data[..data.len().min(8192)];
    if sample.is_empty() {
        return None;
    }
    let nul_count = sample.iter().filter(|&&b| b == 0).count();
    if nul_count == 0 || nul_count * 100 / sample.len() > 2 {
        return None;
    }
    let printable = sample
        .iter()
        .filter(|&&b| b == b'\n' || b == b'\r' || b == b'\t' || (0x20..=0x7E).contains(&b))
        .count();
    if printable * 100 / sample.len() < 95 {
        return None;
    }
    let scan_end = data.len().min(MAX_MARKUP_SCAN_BYTES);
    let cleaned: Vec<u8> = data[..scan_end]
        .iter()
        .copied()
        .filter(|&b| b != 0)
        .collect();
    let decoded = String::from_utf8_lossy(&cleaned);
    let markup_trimmed = skip_leading_ws_and_comments(&decoded).trim_end();
    let r = rules();
    if starts_with_ascii_ci(markup_trimmed, "<!doctype html")
        || starts_with_tag_ci(markup_trimmed, "<html")
        || starts_with_tag_ci(markup_trimmed, "<head")
        || starts_with_tag_ci(markup_trimmed, "<body")
    {
        return Some(TypeMatch::new(
            "code/html",
            "text/html",
            "HTML document text",
        ));
    }
    let after_prolog = skip_leading_xml_prolog(markup_trimmed);
    if starts_with_ascii_ci(markup_trimmed, "<!doctype svg")
        || starts_with_tag_ci(after_prolog, "<svg")
        || r.svg_strong.is_match(markup_trimmed)
    {
        return Some(TypeMatch::new(
            "image/svg",
            "image/svg+xml",
            "SVG Scalable Vector Graphics image",
        ));
    }
    if r.html_strong.is_match(markup_trimmed) {
        return Some(TypeMatch::new(
            "code/html",
            "text/html",
            "HTML document text",
        ));
    }
    None
}

/// Identify textual & script formats (JSON, SVG, HTML, XML, YARA, PowerShell, Python, Shell, Batch, VBS, JS, C, Email, Plain).
pub fn identify_text(data: &[u8], filename: Option<&str>) -> TypeMatch {
    let utf16_endian = detect_utf16_endian(data);
    if utf16_endian.is_none() && !is_likely_text(data) {
        if let Some(markup) = detect_nul_tolerant_markup(data) {
            return markup;
        }
        return TypeMatch::new("unknown", "application/octet-stream", "data");
    }

    // Decode UTF-16 or extract bounded UTF-8 scan windows (skipping leading whitespace/comments
    // so padded HTML/SVG payloads beyond 64 KiB are still accurately classified).
    let (decoded_head, decoded_markup, decoded_tail): (String, String, Option<String>) =
        if let Some(endian) = utf16_endian {
            let Some(full_decoded) = decode_utf16_bounded(data, endian, MAX_UTF16_DECODE_BYTES)
            else {
                return TypeMatch::new("unknown", "application/octet-stream", "data");
            };
            let tail = if data.len() > MAX_UTF16_DECODE_BYTES {
                let tail_start = (data.len() - MAX_TAIL_SCAN_BYTES.min(data.len())) & !1;
                decode_utf16_bounded(&data[tail_start..], endian, MAX_TAIL_SCAN_BYTES)
            } else {
                None
            };
            (full_decoded.clone(), full_decoded, tail)
        } else {
            let head_end = data.len().min(MAX_SCRIPT_SCAN_BYTES);
            let head = String::from_utf8_lossy(&data[..head_end]).into_owned();

            let skip_off = skip_leading_bytes_ws_and_comments(data);
            let markup_start = if skip_off < data.len() { skip_off } else { 0 };
            let markup_end = (markup_start + MAX_MARKUP_SCAN_BYTES).min(data.len());
            let markup = if markup_start == 0 && markup_end == head_end {
                head.clone()
            } else {
                String::from_utf8_lossy(&data[markup_start..markup_end]).into_owned()
            };

            let tail = if markup_end < data.len() {
                let tail_start = data
                    .len()
                    .saturating_sub(MAX_TAIL_SCAN_BYTES)
                    .max(markup_end);
                Some(String::from_utf8_lossy(&data[tail_start..]).into_owned())
            } else {
                None
            };
            (head, markup, tail)
        };

    let trimmed = decoded_head.trim_start_matches('\u{FEFF}').trim();
    let markup_trimmed = skip_leading_ws_and_comments(&decoded_markup).trim_end();

    // 0. Structured calendar/contact envelopes (check before loose HTML sniffing since ICS/VCF
    //    may embed X-ALT-DESC HTML payloads that must be sanitized by ics-cdr / vcf-cdr).
    if starts_with_ascii_ci(trimmed, "BEGIN:VCALENDAR") {
        return TypeMatch::new("text/calendar", "text/calendar", "iCalendar event data");
    }
    if starts_with_ascii_ci(trimmed, "BEGIN:VCARD") {
        return TypeMatch::new("text/vcard", "text/vcard", "vCard contact data");
    }
    let ext = filename
        .and_then(|f| f.rsplit('.').next())
        .map(|e| e.to_ascii_lowercase());
    // Browsers go by the name, and show whatever a web page or drawing starts with.
    let opens_in_browser = matches!(
        ext.as_deref(),
        Some("html" | "htm" | "xhtml" | "shtml" | "xht" | "hta" | "svg" | "xml")
    );
    let called_email = matches!(ext.as_deref(), Some("eml" | "mht" | "mhtml" | "mbox"));
    if !opens_in_browser && starts_as_email(trimmed, called_email) {
        return TypeMatch::new("document/email", "message/rfc822", "RFC 5322 mail text");
    }

    // 1. Shebang inspection
    if let Some(first_line) = trimmed.lines().next() {
        if let Some(shebang) = first_line.strip_prefix("#!") {
            let sb = shebang.to_ascii_lowercase();
            if sb.contains("python") {
                return TypeMatch::new(
                    "code/python",
                    "text/x-python",
                    "Python script, ASCII text executable",
                );
            }
            if sb.contains("bash")
                || sb.contains("/sh")
                || sb.contains("zsh")
                || sb.contains("dash")
            {
                return TypeMatch::new(
                    "code/shell",
                    "text/x-shellscript",
                    "POSIX shell script, ASCII text executable",
                );
            }
            if sb.contains("pwsh") || sb.contains("powershell") {
                return TypeMatch::new("code/powershell", "text/x-powershell", "PowerShell script");
            }
            if sb.contains("node") {
                return TypeMatch::new(
                    "code/javascript",
                    "application/javascript",
                    "Node.js JavaScript script",
                );
            }
            if sb.contains("perl") {
                return TypeMatch::new("code/perl", "text/x-perl", "Perl script");
            }
            if sb.contains("ruby") {
                return TypeMatch::new("code/ruby", "text/x-ruby", "Ruby script");
            }
        }
    }

    // 2. JSON (bounded to MAX_JSON_VALIDATE_BYTES and using zero-allocation IgnoredAny)
    if data.len() <= MAX_JSON_VALIDATE_BYTES
        && (trimmed.starts_with('{') || trimmed.starts_with('['))
    {
        if utf16_endian.is_some() {
            if ((trimmed.starts_with('{') && trimmed.ends_with('}'))
                || (trimmed.starts_with('[') && trimmed.ends_with(']')))
                && serde_json::from_str::<serde::de::IgnoredAny>(trimmed).is_ok()
            {
                return TypeMatch::new("code/json", "application/json", "JSON text data");
            }
        } else if let Ok(full_str) = std::str::from_utf8(data) {
            let full_trim = full_str.trim_start_matches('\u{FEFF}').trim();
            if ((full_trim.starts_with('{') && full_trim.ends_with('}'))
                || (full_trim.starts_with('[') && full_trim.ends_with(']')))
                && serde_json::from_str::<serde::de::IgnoredAny>(full_trim).is_ok()
            {
                return TypeMatch::new("code/json", "application/json", "JSON text data");
            }
        }
    }

    let r = rules();

    // 3. HTML vs SVG vs XML
    let is_html_doc_root = starts_with_ascii_ci(markup_trimmed, "<!doctype html")
        || starts_with_tag_ci(markup_trimmed, "<html")
        || starts_with_tag_ci(markup_trimmed, "<head")
        || starts_with_tag_ci(markup_trimmed, "<body");
    if is_html_doc_root {
        return TypeMatch::new("code/html", "text/html", "HTML document text");
    }

    let after_prolog = skip_leading_xml_prolog(markup_trimmed);
    let is_svg_doc = starts_with_ascii_ci(markup_trimmed, "<!doctype svg")
        || starts_with_tag_ci(after_prolog, "<svg")
        || r.svg_strong.is_match(markup_trimmed)
        || decoded_tail
            .as_deref()
            .is_some_and(|t| r.svg_strong.is_match(t));
    if is_svg_doc {
        return TypeMatch::new(
            "image/svg",
            "image/svg+xml",
            "SVG Scalable Vector Graphics image",
        );
    }

    if r.html_strong.is_match(markup_trimmed)
        || decoded_tail
            .as_deref()
            .is_some_and(|t| r.html_strong.is_match(t))
    {
        return TypeMatch::new("code/html", "text/html", "HTML document text");
    }

    if markup_trimmed.starts_with("<?xml")
        || (markup_trimmed.starts_with('<')
            && markup_trimmed.ends_with('>')
            && markup_trimmed.contains("</")
            && !markup_trimmed.starts_with("<%"))
    {
        return TypeMatch::new("code/xml", "application/xml", "XML document text");
    }

    // 4. YARA rule
    if r.yara_rule.is_match(trimmed) {
        return TypeMatch::new("code/yara", "text/plain", "YARA signature rule");
    }

    // 5. Email (RFC 5322)
    if (trimmed.starts_with("From:")
        || trimmed.starts_with("Return-Path:")
        || trimmed.starts_with("Received:"))
        && (trimmed.contains("\nSubject:") || trimmed.contains("\nMIME-Version:"))
    {
        return TypeMatch::new("document/email", "message/rfc822", "RFC 5322 mail text");
    }

    if starts_with_ascii_ci(trimmed, "<?php") {
        return TypeMatch::new("code/php", "application/x-php", "PHP script");
    }

    // 6. Scored language classification across PowerShell, Python, Batch, VBS, JS, Shell, C
    let script_scan = if markup_trimmed.len() > MAX_SCRIPT_SCAN_BYTES {
        let mut end = MAX_SCRIPT_SCAN_BYTES;
        while end > 0 && !markup_trimmed.is_char_boundary(end) {
            end -= 1;
        }
        &markup_trimmed[..end]
    } else {
        markup_trimmed
    };
    let ps_hits = r.ps_strong.find_iter(script_scan).count();
    let py_hits = r.py_strong.find_iter(script_scan).count();
    let js_hits = r.js_strong.find_iter(script_scan).count();
    let vbs_hits = r.vbs_strong.find_iter(script_scan).count();
    let bat_hits = r.batch_strong.find_iter(script_scan).count();
    let sh_hits = r.shell_strong.find_iter(script_scan).count();
    let c_hits = r.c_strong.find_iter(script_scan).count();

    let mut candidates: [(&str, &str, &str, usize); 7] = [
        (
            "code/powershell",
            "text/x-powershell",
            "PowerShell script text",
            ps_hits * 2 + usize::from(matches!(ext.as_deref(), Some("ps1" | "psm1" | "psd1"))),
        ),
        (
            "code/python",
            "text/x-python",
            "Python script text",
            py_hits * 2 + usize::from(matches!(ext.as_deref(), Some("py" | "pyw"))),
        ),
        (
            "code/javascript",
            "application/javascript",
            "JavaScript source text",
            js_hits * 2 + usize::from(matches!(ext.as_deref(), Some("js" | "mjs" | "cjs"))),
        ),
        (
            "code/vbs",
            "text/vbscript",
            "VBScript source text",
            vbs_hits * 2 + usize::from(matches!(ext.as_deref(), Some("vbs" | "vba"))),
        ),
        (
            "code/batch",
            "text/x-msdos-batch",
            "DOS batch file text",
            bat_hits * 2 + usize::from(matches!(ext.as_deref(), Some("bat" | "cmd"))),
        ),
        (
            "code/shell",
            "text/x-shellscript",
            "Shell script text",
            sh_hits * 2 + usize::from(matches!(ext.as_deref(), Some("sh" | "bash" | "zsh"))),
        ),
        (
            "code/c",
            "text/x-c",
            "C source text",
            c_hits * 2 + usize::from(matches!(ext.as_deref(), Some("c" | "h" | "cpp" | "cc"))),
        ),
    ];

    candidates.sort_by_key(|a| std::cmp::Reverse(a.3));
    if candidates[0].3 >= 2 {
        let (ft, mime, magic, _) = candidates[0];
        return TypeMatch::new(ft, mime, magic);
    }

    // Extension tiebreaker for short clean text files
    if let Some(ref e) = ext {
        match e.as_str() {
            "yar" | "yara" => return TypeMatch::new("code/yara", "text/plain", "YARA rule file"),
            "ps1" | "psm1" => {
                return TypeMatch::new(
                    "code/powershell",
                    "text/x-powershell",
                    "PowerShell script text",
                )
            }
            "py" => return TypeMatch::new("code/python", "text/x-python", "Python script text"),
            "js" | "mjs" => {
                return TypeMatch::new(
                    "code/javascript",
                    "application/javascript",
                    "JavaScript source text",
                )
            }
            "vbs" => return TypeMatch::new("code/vbs", "text/vbscript", "VBScript source text"),
            "bat" | "cmd" => {
                return TypeMatch::new("code/batch", "text/x-msdos-batch", "DOS batch file text")
            }
            "sh" | "bash" => {
                return TypeMatch::new("code/shell", "text/x-shellscript", "Shell script text")
            }
            "svg" => {
                return TypeMatch::new(
                    "image/svg",
                    "image/svg+xml",
                    "SVG Scalable Vector Graphics image",
                )
            }
            "html" | "htm" | "xhtml" | "shtml" => {
                return TypeMatch::new("code/html", "text/html", "HTML document text")
            }
            "xml" => return TypeMatch::new("code/xml", "application/xml", "XML document text"),
            "json" => return TypeMatch::new("code/json", "application/json", "JSON text data"),
            "ics" | "ical" => {
                return TypeMatch::new("text/calendar", "text/calendar", "iCalendar event data")
            }
            "vcf" | "vcard" => {
                return TypeMatch::new("text/vcard", "text/vcard", "vCard contact data")
            }
            "md" | "markdown" => {
                return TypeMatch::new("text/markdown", "text/markdown", "Markdown document text")
            }
            "c" | "h" => return TypeMatch::new("code/c", "text/x-c", "C source text"),
            _ => {}
        }
    }

    if utf16_endian.is_some() {
        TypeMatch::new("text/plain", "text/plain", "UTF-16 Unicode text")
    } else {
        TypeMatch::new("text/plain", "text/plain", "UTF-8 Unicode text")
    }
}
