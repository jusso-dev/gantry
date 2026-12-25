use std::borrow::Cow;
use std::sync::OnceLock;
use std::time::Instant;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use gantry_models::{CdrAnalysisReport, CdrOutcome, CdrPolicy, PolicyAction, ProcessingResultCode};
use regex::Regex;

use super::image::{detect_image_format, protect_image};
use super::text_encoding::{decode_utf16_strict, detect_bomless_utf16};
use super::{is_timed_out, sha256_hex, ReportCollector};
use crate::data_uri::data_uris;

const MAX_SANITISE_PASSES: usize = 16;

struct InlinePatterns {
    dangerous_uri_inline: Regex,
    plain_html_doctype: Regex,
    plain_svg_doctype: Regex,
}

fn inline_patterns() -> &'static InlinePatterns {
    static P: OnceLock<InlinePatterns> = OnceLock::new();
    P.get_or_init(|| InlinePatterns {
        dangerous_uri_inline: Regex::new(r#"(?i)\b(?:javascript|vbscript|livescript)\s*:"#)
            .unwrap(),
        plain_html_doctype: Regex::new(concat!(
            r#"(?i)^<!doctype\s+html(?:\s+system\s+["']about:legacy-compat["']"#,
            r#"|\s+public\s+["']-//(?:W3C|IETF)//DTD [\w .]+//EN["']"#,
            r#"(?:\s*["']https?://www\.w3\.org/[\w./-]*["'])?)?\s*>$"#,
        ))
        .unwrap(),
        plain_svg_doctype: Regex::new(concat!(
            r#"(?i)^<!doctype\s+svg\s+public\s+["']-//W3C//DTD SVG [\w .]+//EN["']"#,
            r#"\s*["']https?://www\.w3\.org/[\w./-]*["']\s*(?:\[\s*\]\s*)?>$"#,
        ))
        .unwrap(),
    })
}

/// Strict decoder for `protect_html_svg`: supports UTF-8 (with/without BOM) and UTF-16LE/BE
/// (with or without BOM), and fails closed on UTF-32, invalid UTF-8/UTF-16, or embedded NUL bytes.
fn decode_html_svg_strict(bytes: &[u8]) -> Result<(String, bool), &'static str> {
    if bytes.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) || bytes.starts_with(&[0x00, 0x00, 0xFE, 0xFF])
    {
        return Err("unsupported UTF-32 encoding in HTML/SVG input");
    }
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let s = decode_utf16_strict(&bytes[2..], true)?;
        if s.contains('\0') {
            return Err("unexpected embedded NUL character in UTF-16LE HTML/SVG input");
        }
        return Ok((s, true));
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let s = decode_utf16_strict(&bytes[2..], false)?;
        if s.contains('\0') {
            return Err("unexpected embedded NUL character in UTF-16BE HTML/SVG input");
        }
        return Ok((s, true));
    }
    if let Some(le) = detect_bomless_utf16(bytes) {
        let s = decode_utf16_strict(bytes, le)?;
        if s.contains('\0') {
            return Err("unexpected embedded NUL character in BOM-less UTF-16 HTML/SVG input");
        }
        return Ok((s, true));
    }
    let slice = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    if slice.contains(&0) {
        return Err("unexpected embedded NUL byte in HTML/SVG input");
    }
    let s =
        std::str::from_utf8(slice).map_err(|_| "invalid UTF-8 byte sequences in HTML/SVG input")?;
    Ok((s.to_string(), false))
}

/// Decode text bytes with UTF-16LE / UTF-16BE (BOM and BOM-less) detection and transcoding to UTF-8.
/// Returns `(decoded_text, was_utf16)`.
pub(crate) fn decode_text_with_utf16_bom(bytes: &[u8]) -> (Cow<'_, str>, bool) {
    if bytes.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) || bytes.starts_with(&[0x00, 0x00, 0xFE, 0xFF])
    {
        return (Cow::Borrowed(""), false);
    }
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        (Cow::Owned(String::from_utf16_lossy(&units)), true)
    } else if bytes.starts_with(&[0xFE, 0xFF]) {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        (Cow::Owned(String::from_utf16_lossy(&units)), true)
    } else if let Some(le) = detect_bomless_utf16(bytes) {
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| {
                if le {
                    u16::from_le_bytes([c[0], c[1]])
                } else {
                    u16::from_be_bytes([c[0], c[1]])
                }
            })
            .collect();
        (Cow::Owned(String::from_utf16_lossy(&units)), true)
    } else if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        (String::from_utf8_lossy(&bytes[3..]), false)
    } else {
        (String::from_utf8_lossy(bytes), false)
    }
}

pub(crate) fn looks_like_svg(bytes: &[u8]) -> bool {
    let (text, was_utf16) = decode_text_with_utf16_bom(bytes);
    if !was_utf16 && bytes.contains(&0) {
        return false;
    }
    let lower = text.to_ascii_lowercase();
    lower.contains("<svg") || lower.contains(":svg")
}

/// True when the first markup is an SVG root, an XML declaration or an SVG doctype, so that a
/// browser asked to guess the type does not read the file as a web page.
pub(crate) fn starts_as_svg(bytes: &[u8]) -> bool {
    let (text, _) = decode_text_with_utf16_bom(bytes);
    let start: String = text
        .trim_start_matches('\u{FEFF}')
        .trim_start()
        .chars()
        .take(64)
        .collect::<String>()
        .to_ascii_lowercase();
    if start.starts_with("<?xml") || start.starts_with("<!doctype svg") {
        return true;
    }
    let root = start
        .strip_prefix('<')
        .and_then(|r| {
            r.split(|c: char| c.is_whitespace() || c == '>' || c == '/')
                .next()
        })
        .unwrap_or("");
    root == "svg" || root.ends_with(":svg")
}

pub(crate) fn looks_like_html(bytes: &[u8]) -> bool {
    let (text, was_utf16) = decode_text_with_utf16_bom(bytes);
    if !was_utf16 && bytes.contains(&0) {
        return false;
    }
    let lower = text.to_ascii_lowercase();
    lower.contains("<!doctype html")
        || lower.contains("<html")
        || lower.contains("<body")
        || lower.contains("<script")
        || lower.contains("<iframe")
        || lower.contains(":script")
        || lower.contains(":iframe")
}

/// Decode numeric (`&#106;`, `&#x6a;`, HTML5 optional semicolon) and named HTML/XML entities
/// relevant to scheme/style/header obfuscation.
fn decode_html_entities(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;

    while i < len {
        if bytes[i] == b'&' {
            if i + 1 < len && bytes[i + 1] == b'#' {
                let mut j = i + 2;
                let is_hex = j < len && (bytes[j] == b'x' || bytes[j] == b'X');
                if is_hex {
                    j += 1;
                }
                let digits_start = j;
                while j < len
                    && ((is_hex && bytes[j].is_ascii_hexdigit())
                        || (!is_hex && bytes[j].is_ascii_digit()))
                {
                    j += 1;
                }
                if j > digits_start {
                    let digits = &input[digits_start..j];
                    let trimmed = digits.trim_start_matches('0');
                    let parsed = if trimmed.is_empty() {
                        Some(0u32)
                    } else if is_hex {
                        u32::from_str_radix(trimmed, 16).ok()
                    } else {
                        trimmed.parse::<u32>().ok()
                    };
                    if let Some(cp) = parsed {
                        if let Some(ch) = char::from_u32(cp) {
                            out.push(ch);
                            if j < len && bytes[j] == b';' {
                                j += 1;
                            }
                            i = j;
                            continue;
                        }
                    }
                }
            } else {
                // Named entity up to `;` (bounded to 16 ASCII letters)
                let mut j = i + 1;
                while j < len && j - (i + 1) < 16 && bytes[j].is_ascii_alphabetic() {
                    j += 1;
                }
                if j < len && bytes[j] == b';' {
                    let name = input[i + 1..j].to_ascii_lowercase();
                    let decoded = match name.as_str() {
                        "colon" => Some(':'),
                        "tab" => Some('\t'),
                        "newline" => Some('\n'),
                        "amp" => Some('&'),
                        "lt" => Some('<'),
                        "gt" => Some('>'),
                        "quot" => Some('"'),
                        "apos" => Some('\''),
                        "sol" => Some('/'),
                        "bsol" => Some('\\'),
                        "lpar" => Some('('),
                        "rpar" => Some(')'),
                        _ => None,
                    };
                    if let Some(ch) = decoded {
                        out.push(ch);
                        i = j + 1;
                        continue;
                    }
                }
            }
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn normalize_uri_for_scheme_check(raw: &str) -> String {
    let decoded = decode_html_entities(raw);
    decoded
        .chars()
        .filter(|&c| (c as u32) > 0x20 && !c.is_control() && !c.is_whitespace())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Strict URI scheme and `data:` MIME allowlist.
///
/// Permits relative URLs, fragment identifiers, `http:`, `https:`, `mailto:`, `tel:`, and
/// raster-image `data:` URIs (`image/png`, `image/jpeg`, `image/jpg`, `image/gif`, `image/webp`,
/// `image/bmp`, `image/x-icon`). Rejects ALL other schemes (`javascript:`, `vbscript:`, `file:`,
/// `blob:`, etc.) and ALL non-raster `data:` media types (`text/html`, `image/svg+xml`,
/// `application/xml`, `application/rdf+xml`, `text/xsl`, `application/ecmascript`, `text/css`, etc.).
/// True for URIs that run script or load an active document when followed.
pub(super) fn is_script_uri(raw: &str) -> bool {
    let norm = normalize_uri_for_scheme_check(raw);
    [
        "javascript:",
        "vbscript:",
        "livescript:",
        "data:text/html",
        "data:image/svg",
    ]
    .iter()
    .any(|p| norm.starts_with(p))
}

fn is_dangerous_uri(raw: &str) -> bool {
    let norm = normalize_uri_for_scheme_check(raw);
    if norm.is_empty() || norm.starts_with('#') || norm.starts_with('/') {
        return false;
    }

    // Locate scheme separator `:` before any path/query/fragment delimiter (`/`, `?`, `#`)
    let mut colon_pos = None;
    for (idx, b) in norm.bytes().enumerate() {
        if b == b':' {
            colon_pos = Some(idx);
            break;
        }
        if matches!(b, b'/' | b'?' | b'#') {
            break;
        }
    }

    let Some(colon) = colon_pos else {
        // Pure relative reference without scheme (e.g. "ok.png", "docs/index.html")
        return false;
    };

    let scheme = &norm[..colon];
    match scheme {
        // `cid:` names another part of the same email and is inert anywhere else.
        "http" | "https" | "mailto" | "tel" | "cid" => false,
        "data" => {
            let rest = &norm[colon + 1..];
            let media_type = rest.split([';', ',']).next().unwrap_or("");
            !matches!(
                media_type,
                "image/png"
                    | "image/jpeg"
                    | "image/jpg"
                    | "image/gif"
                    | "image/webp"
                    | "image/bmp"
                    | "image/x-icon"
            )
        }
        _ => true,
    }
}

fn is_dangerous_srcset(raw: &str) -> bool {
    for candidate in raw.split(',') {
        let url_part = candidate.split_whitespace().next().unwrap_or("");
        if !url_part.is_empty() && is_dangerous_uri(url_part) {
            return true;
        }
    }
    false
}

pub(super) fn is_dangerous_style(raw: &str) -> bool {
    let decoded = decode_html_entities(raw);
    // Strip CSS `/* ... */` comments and decode CSS hex escapes like `\75 rl(`
    let mut cleaned = String::with_capacity(decoded.len());
    let chars: Vec<char> = decoded.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '/' && i + 1 < chars.len() && chars[i + 1] == '*' {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            i = (i + 2).min(chars.len());
            continue;
        }
        if chars[i] == '\\' && i + 1 < chars.len() {
            i += 1;
            let mut hex_digits = String::new();
            while i < chars.len() && hex_digits.len() < 6 && chars[i].is_ascii_hexdigit() {
                hex_digits.push(chars[i]);
                i += 1;
            }
            if !hex_digits.is_empty() {
                if let Ok(cp) = u32::from_str_radix(&hex_digits, 16) {
                    if let Some(ch) = char::from_u32(cp) {
                        cleaned.push(ch);
                    }
                }
                if i < chars.len() && chars[i].is_ascii_whitespace() {
                    i += 1;
                }
                continue;
            }
            if i < chars.len() {
                cleaned.push(chars[i]);
                i += 1;
            }
            continue;
        }
        cleaned.push(chars[i]);
        i += 1;
    }

    let compact: String = cleaned
        .chars()
        .filter(|&c| (c as u32) > 0x20 && !c.is_control() && !c.is_whitespace())
        .map(|c| c.to_ascii_lowercase())
        .collect();

    compact.contains("expression(")
        || compact.contains("javascript:")
        || compact.contains("vbscript:")
        || compact.contains("livescript:")
        // `url(#id)` only points into the same document, as SVG gradients and clips do.
        || compact
            .replace("url(#", "")
            .replace("url(\"#", "")
            .replace("url('#", "")
            .contains("url(")
        || compact.contains("@import")
        || compact.contains("behavior:")
        || compact.contains("-moz-binding")
}

fn is_safe_declared_charset(charset: &str) -> bool {
    let norm = charset
        .trim()
        .trim_matches(|c| c == '"' || c == '\'')
        .to_ascii_lowercase();
    matches!(
        norm.as_str(),
        "" | "utf-8" | "utf8" | "us-ascii" | "ascii" | "iso-8859-1" | "latin1" | "windows-1252"
    )
}

/// Extract the local name of a potentially XML-namespaced tag or attribute name
/// (supports arbitrary XML 1.0 NCName prefixes including `.` and non-ASCII Unicode chars).
fn xml_local_name(qname: &str) -> String {
    qname
        .rsplit(':')
        .next()
        .unwrap_or(qname)
        .to_ascii_lowercase()
}

fn is_uri_attr_local_name(local: &str) -> bool {
    matches!(
        local,
        "href"
            | "src"
            | "action"
            | "formaction"
            | "data"
            | "poster"
            | "from"
            | "to"
            | "values"
            | "by"
            | "background"
            | "cite"
            | "codebase"
            | "ping"
            | "dynsrc"
            | "lowsrc"
            | "manifest"
            | "profile"
            | "archive"
            | "classid"
            | "longdesc"
            | "usemap"
            | "srcset"
    )
}

fn is_event_handler_attr_local_name(local: &str) -> bool {
    local.len() >= 3
        && local.starts_with("on")
        && local.as_bytes()[2..].iter().all(u8::is_ascii_alphabetic)
}

/// Parsed attribute inside an HTML/SVG opening tag, retaining exact byte spans so
/// attribute stripping/rewriting never desyncs quotes or alters unrelated attributes.
pub(crate) struct ParsedAttr<'a> {
    /// Byte offset where the separator immediately before this attribute begins.
    sep_start: usize,
    /// Byte offset immediately after this attribute (including its value and closing quote if any).
    end: usize,
    pub(crate) name: &'a str,
    /// Offset immediately after `=` and any whitespace before value (used when rewriting URI values).
    name_eq_end: usize,
    pub(crate) value: Option<&'a str>,
    is_quoted: bool,
}

pub(crate) struct ParsedStartTag<'a> {
    pub(crate) local_name: String,
    pub(crate) attrs: Vec<ParsedAttr<'a>>,
    pub(crate) self_closing: bool,
    /// Byte offset immediately after the closing `>` (or end of input if unclosed).
    pub(crate) end: usize,
    /// True if an unquoted `<` aborted this tag early before `>` was reached.
    aborted_at_lt: bool,
    /// Stray punctuation was skipped between attributes, where parsers disagree.
    had_stray: bool,
}

impl ParsedStartTag<'_> {
    /// True when any HTML parser would split this tag into exactly the attributes parsed here.
    fn is_unambiguous(&self, tag_name: &str) -> bool {
        fn plain_name(s: &str) -> bool {
            !s.is_empty()
                && s.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b':' | b'_' | b'-' | b'.' | b'@' | b'*')
                        || b >= 0x80
                })
        }
        !self.had_stray
            && plain_name(tag_name)
            && self.attrs.iter().all(|a| {
                plain_name(a.name)
                    && (a.is_quoted
                        || a.value.is_none_or(|v| {
                            !v.contains(['"', '\'', '<', '=', '`']) && !v.ends_with('/')
                        }))
            })
    }
}

fn is_tag_name_start(ch: char) -> bool {
    ch.is_ascii_alphabetic() || (!ch.is_ascii() && !ch.is_whitespace() && !ch.is_control())
}

fn is_tag_name_char(b: u8) -> bool {
    !b.is_ascii_whitespace() && !matches!(b, b'/' | b'>' | b'<' | b'=' | b'"' | b'\'' | b'`')
}

/// Parse an HTML/SVG start tag beginning at `start` (where `src.as_bytes()[start] == b'<'`).
/// Tracks single- and double-quoted attribute values faithfully, accepts `/` and `` ` `` inside
/// unquoted attribute values per HTML5, and supports arbitrary XML 1.0 NCName prefixes.
pub(crate) fn parse_start_tag(src: &str, start: usize) -> Option<ParsedStartTag<'_>> {
    let bytes = src.as_bytes();
    if start + 1 >= bytes.len() || bytes[start] != b'<' {
        return None;
    }
    let first_ch = src[start + 1..].chars().next()?;
    if !is_tag_name_start(first_ch) {
        return None;
    }

    let name_start = start + 1;
    let mut i = name_start + first_ch.len_utf8();
    while i < bytes.len() && is_tag_name_char(bytes[i]) {
        let ch = src[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    let tag_name = &src[name_start..i];
    let local_name = xml_local_name(tag_name);

    let mut attrs = Vec::new();
    let mut self_closing = false;
    let mut had_stray = false;

    loop {
        let sep_start = i;
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'>' {
                self_closing = true;
                i += 2;
                return Some(ParsedStartTag {
                    local_name,
                    attrs,
                    self_closing,
                    end: i,
                    aborted_at_lt: false,
                    had_stray,
                });
            }
            i += 1;
        }
        if i >= bytes.len() {
            return Some(ParsedStartTag {
                local_name,
                attrs,
                self_closing: false,
                end: i,
                aborted_at_lt: false,
                had_stray,
            });
        }
        if bytes[i] == b'>' {
            i += 1;
            return Some(ParsedStartTag {
                local_name,
                attrs,
                self_closing,
                end: i,
                aborted_at_lt: false,
                had_stray,
            });
        }
        if bytes[i] == b'<' {
            // Unquoted `<` inside tag region (e.g. `<scr<script>`): abort incomplete tag cleanly
            return Some(ParsedStartTag {
                local_name,
                attrs,
                self_closing: false,
                end: i,
                aborted_at_lt: true,
                had_stray,
            });
        }

        // Parse attribute name (supports arbitrary XML NCName prefixes including `.` and Unicode)
        let attr_name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && !matches!(bytes[i], b'=' | b'>' | b'/' | b'<' | b'"' | b'\'')
        {
            let ch = src[i..].chars().next().unwrap();
            i += ch.len_utf8();
        }
        if i == attr_name_start {
            // Unexpected punctuation (e.g. stray `=`, `"`, `'`); advance one char safely
            let ch = src[i..].chars().next().unwrap();
            i += ch.len_utf8();
            had_stray = true;
            continue;
        }
        let attr_name = &src[attr_name_start..i];

        // Optional whitespace before `=`
        let mut eq_scan = i;
        while eq_scan < bytes.len() && bytes[eq_scan].is_ascii_whitespace() {
            eq_scan += 1;
        }

        if eq_scan < bytes.len() && bytes[eq_scan] == b'=' {
            i = eq_scan + 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            let name_eq_end = i;
            if i < bytes.len() && matches!(bytes[i], b'"' | b'\'') {
                let quote = bytes[i];
                i += 1;
                let val_start = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                let val = &src[val_start..i];
                if i < bytes.len() && bytes[i] == quote {
                    i += 1;
                }
                attrs.push(ParsedAttr {
                    sep_start,
                    end: i,
                    name: attr_name,
                    name_eq_end,
                    value: Some(val),
                    is_quoted: true,
                });
            } else {
                // Unquoted HTML5 attribute value: permits `/` and `` ` `` (stops only at whitespace, `>`, or `<`)
                let val_start = i;
                while i < bytes.len()
                    && !bytes[i].is_ascii_whitespace()
                    && !matches!(bytes[i], b'>' | b'<')
                {
                    if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'>' {
                        break;
                    }
                    i += 1;
                }
                let val = &src[val_start..i];
                attrs.push(ParsedAttr {
                    sep_start,
                    end: i,
                    name: attr_name,
                    name_eq_end,
                    value: Some(val),
                    is_quoted: false,
                });
            }
        } else {
            // Boolean attribute without `=`
            attrs.push(ParsedAttr {
                sep_start,
                end: i,
                name: attr_name,
                name_eq_end: i,
                value: None,
                is_quoted: false,
            });
        }
    }
}

/// Find the end offset of a `<!DOCTYPE ...>` or `<!ENTITY ...>` declaration, respecting
/// quoted strings and `[...]` internal DTD subsets.
fn find_doctype_end(src: &str, start: usize) -> usize {
    let bytes = src.as_bytes();
    let mut i = start + 2;
    let mut bracket_depth = 0usize;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else {
            match b {
                b'"' | b'\'' => quote = Some(b),
                b'[' => bracket_depth += 1,
                b']' => bracket_depth = bracket_depth.saturating_sub(1),
                b'>' if bracket_depth == 0 => return i + 1,
                _ => {}
            }
        }
        i += 1;
    }
    bytes.len()
}

/// Find the end offset of a block element starting after its opening tag `after_open`,
/// matching closing tags by resolved local name (supporting nested occurrences of the same
/// local name). For `<script>` and `<style>`, scans raw text directly to the closing tag.
fn find_block_element_end(src: &str, after_open: usize, target_local: &str) -> usize {
    let bytes = src.as_bytes();
    let is_raw_text = matches!(target_local, "script" | "style");
    let mut i = after_open;
    let mut depth = 1usize;

    while i < bytes.len() {
        let Some(rel_lt) = src[i..].find('<') else {
            return bytes.len();
        };
        let lt = i + rel_lt;
        if lt + 1 >= bytes.len() {
            return bytes.len();
        }
        if bytes[lt + 1] == b'/' {
            let name_start = lt + 2;
            let mut j = name_start;
            while j < bytes.len() && is_tag_name_char(bytes[j]) {
                let ch = src[j..].chars().next().unwrap();
                j += ch.len_utf8();
            }
            let close_local = xml_local_name(&src[name_start..j]);
            if close_local == target_local {
                // Skip optional whitespace until `>`
                while j < bytes.len() && bytes[j] != b'>' {
                    j += 1;
                }
                let close_end = if j < bytes.len() { j + 1 } else { bytes.len() };
                depth -= 1;
                if depth == 0 {
                    return close_end;
                }
                i = close_end;
                continue;
            }
            i = lt + 2;
            continue;
        }
        if !is_raw_text {
            if let Some(tag) = parse_start_tag(src, lt) {
                if !tag.aborted_at_lt && tag.local_name == target_local && !tag.self_closing {
                    depth += 1;
                }
                i = tag.end.max(lt + 1);
                continue;
            }
        }
        i = lt + 1;
    }
    bytes.len()
}

/// Extract charset parameter from `<meta charset="...">` or `<meta http-equiv="content-type" content="...charset=...">`.
fn extract_meta_charset(attrs: &[ParsedAttr<'_>]) -> Option<String> {
    let mut is_content_type = false;
    let mut content_val: Option<String> = None;
    for attr in attrs {
        let local = xml_local_name(attr.name);
        if local == "charset" {
            if let Some(v) = attr.value {
                return Some(decode_html_entities(v).trim().to_string());
            }
        } else if local == "http-equiv" {
            if let Some(v) = attr.value {
                let dec = decode_html_entities(v).trim().to_ascii_lowercase();
                if dec == "content-type" {
                    is_content_type = true;
                }
            }
        } else if local == "content" {
            if let Some(v) = attr.value {
                content_val = Some(decode_html_entities(v));
            }
        }
    }
    if is_content_type {
        if let Some(cv) = content_val {
            let lower = cv.to_ascii_lowercase();
            if let Some(idx) = lower.find("charset") {
                let after = cv[idx + 7..].trim_start();
                if let Some(after_eq) = after.strip_prefix('=') {
                    let cs = after_eq
                        .trim_start()
                        .split([';', ' ', '\t', '\r', '\n'])
                        .next()
                        .unwrap_or("")
                        .trim_matches(|c| c == '"' || c == '\'');
                    if !cs.is_empty() {
                        return Some(cs.to_string());
                    }
                }
            }
        }
    }
    None
}

/// Extract `encoding="..."` from an `<?xml ...?>` declaration.
fn extract_xml_decl_encoding(pi: &str) -> Option<String> {
    let lower = pi.to_ascii_lowercase();
    let idx = lower.find("encoding")?;
    let after = pi[idx + 8..].trim_start();
    let after_eq = after.strip_prefix('=')?.trim_start();
    let quote = after_eq.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let rest = &after_eq[1..];
    let end = rest.find(quote)?;
    Some(rest[..end].trim().to_string())
}

#[derive(Default)]
struct PassCounters {
    doctype_cnt: u32,
    /// Those that only say which version of SVG it is, as most drawing programs write them.
    plain_doctype_cnt: u32,
    xml_pi_cnt: u32,
    script_cnt: u32,
    handler_cnt: u32,
    style_el_cnt: u32,
    iframe_cnt: u32,
    object_cnt: u32,
    embed_cnt: u32,
    applet_cnt: u32,
    foreign_obj_cnt: u32,
    math_cnt: u32,
    svg_active_cnt: u32,
    base_cnt: u32,
    link_cnt: u32,
    meta_refresh_cnt: u32,
    event_cnt: u32,
    srcdoc_cnt: u32,
    style_attr_cnt: u32,
    uri_attr_cnt: u32,
    /// Comments, bogus declarations and tags rewritten because parsers read them differently.
    ambiguous_cnt: u32,
    bad_charset: Option<String>,
}

enum PassError {
    Timeout,
    ObjLimit(usize),
}

/// Where an HTML parser ends the comment starting at `start`, and whether an XML parser agrees.
fn html_comment_end(src: &str, start: usize) -> (usize, bool) {
    let body_start = start + 4;
    let body = &src[body_start..];
    if body.starts_with('>') {
        return (body_start + 1, false);
    }
    if body.starts_with("->") {
        return (body_start + 2, false);
    }
    let std_end = body.find("-->");
    let bang_end = body.find("--!>");
    match (std_end, bang_end) {
        (Some(s), b) if b.is_none_or(|b| s < b) => {
            let inner = &body[..s];
            let agreed = !inner.contains("--") && !inner.ends_with('-');
            (body_start + s + 3, agreed)
        }
        (_, Some(b)) => (body_start + b + 4, false),
        (_, None) => (src.len(), false),
    }
}

/// End of an element whose content HTML treats as text (`title`, `textarea`): the offset of its
/// closing tag, or the end of input.
fn rcdata_end(src: &str, from: usize, name: &str) -> usize {
    let bytes = src.as_bytes();
    let mut i = from;
    while let Some(rel) = src[i..].find("</") {
        let lt = i + rel;
        let name_end = lt + 2 + name.len();
        if bytes
            .get(lt + 2..name_end)
            .is_some_and(|n| n.eq_ignore_ascii_case(name.as_bytes()))
            && bytes
                .get(name_end)
                .is_none_or(|b| b.is_ascii_whitespace() || matches!(b, b'/' | b'>'))
        {
            return lt;
        }
        i = lt + 2;
    }
    src.len()
}

/// Strip active content from markup.
///
/// With `html` set, the output must also read the same to every parser. Text that an HTML parser
/// could split into different tags than this one is dropped or escaped instead of copied, because
/// an event handler hidden that way is invisible here and live in a browser.
fn sanitize_pass(
    html: bool,
    src: &str,
    was_utf16: bool,
    policy: &CdrPolicy,
    started: Instant,
) -> Result<(String, PassCounters), PassError> {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut c = PassCounters::default();
    let mut i = 0usize;
    let mut tag_seen = 0usize;

    let strip_xml_entities = policy.html_svg.xml_entities == PolicyAction::Sanitise;
    let strip_scripts = policy.html_svg.scripts == PolicyAction::Sanitise;
    let strip_embedded = policy.html_svg.embedded_objects == PolicyAction::Sanitise;
    let strip_events = policy.html_svg.event_handlers == PolicyAction::Sanitise;
    let strip_uris = policy.html_svg.external_uris == PolicyAction::Sanitise;

    while i < bytes.len() {
        let Some(rel_lt) = src[i..].find('<') else {
            out.push_str(&src[i..]);
            break;
        };
        let lt = i + rel_lt;
        if lt > i {
            out.push_str(&src[i..lt]);
        }

        tag_seen = tag_seen.saturating_add(1);
        if tag_seen.is_multiple_of(2048) && is_timed_out(started, policy) {
            return Err(PassError::Timeout);
        }
        if tag_seen > policy.sys.max_object_count {
            return Err(PassError::ObjLimit(tag_seen));
        }

        if lt + 1 >= bytes.len() {
            out.push('<');
            break;
        }

        let next = bytes[lt + 1];

        // 1. Declarations: `<!DOCTYPE ...>`, `<!ENTITY ...>`, `<!-- ... -->`, `<![CDATA[ ... ]]>`
        if next == b'!' {
            if html && src[lt..].starts_with("<!--") {
                let (end, agreed) = html_comment_end(src, lt);
                if agreed {
                    out.push_str(&src[lt..end]);
                } else {
                    c.ambiguous_cnt = c.ambiguous_cnt.saturating_add(1);
                }
                i = end;
                continue;
            }
            if src[lt..].starts_with("<!--") {
                let end = src[lt + 4..]
                    .find("-->")
                    .map(|p| lt + 4 + p + 3)
                    .unwrap_or(bytes.len());
                out.push_str(&src[lt..end]);
                i = end;
                continue;
            }
            if !html && src[lt..].starts_with("<![CDATA[") {
                let end = src[lt + 9..]
                    .find("]]>")
                    .map(|p| lt + 9 + p + 3)
                    .unwrap_or(bytes.len());
                out.push_str(&src[lt..end]);
                i = end;
                continue;
            }
            let head_upper: String = src[lt + 2..]
                .chars()
                .take(10)
                .map(|ch| ch.to_ascii_uppercase())
                .collect();
            if head_upper.starts_with("DOCTYPE")
                || head_upper.starts_with("ENTITY")
                || head_upper.starts_with("ELEMENT")
                || head_upper.starts_with("ATTLIST")
                || head_upper.starts_with("NOTATION")
            {
                let end = find_doctype_end(src, lt);
                // Nearly every web page starts with one of these. They define nothing, but an XML
                // reader may still fetch the file they name.
                if html && inline_patterns().plain_html_doctype.is_match(&src[lt..end]) {
                    out.push_str(&src[lt..end]);
                    i = end;
                    continue;
                }
                if inline_patterns().plain_svg_doctype.is_match(&src[lt..end]) {
                    c.plain_doctype_cnt = c.plain_doctype_cnt.saturating_add(1);
                } else {
                    c.doctype_cnt = c.doctype_cnt.saturating_add(1);
                }
                if !strip_xml_entities {
                    out.push_str(&src[lt..end]);
                }
                i = end;
                continue;
            }
            if html {
                // Any other `<!` is a bogus comment that ends at the first `>`.
                c.ambiguous_cnt = c.ambiguous_cnt.saturating_add(1);
                i = src[lt..].find('>').map_or(bytes.len(), |p| lt + p + 1);
                continue;
            }
            out.push('<');
            i = lt + 1;
            continue;
        }

        // 2. Processing instructions: `<?xml ...?>`, `<?xml-stylesheet ...?>`, etc.
        if next == b'?' && html {
            // HTML ends a processing instruction at the first `>`. Keep only an XML declaration
            // that ends there for XML parsers too.
            let end = src[lt..].find('>').map_or(bytes.len(), |p| lt + p + 1);
            let pi = &src[lt..end];
            let is_xml_decl = pi.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("<?xml"))
                && pi.as_bytes().get(5).is_some_and(u8::is_ascii_whitespace)
                && pi.ends_with("?>");
            if !is_xml_decl {
                c.xml_pi_cnt = c.xml_pi_cnt.saturating_add(1);
                i = end;
                continue;
            }
        }
        if next == b'?' {
            let end = src[lt + 2..]
                .find("?>")
                .map(|p| lt + 2 + p + 2)
                .unwrap_or(bytes.len());
            let pi_slice = &src[lt..end];
            let pi_body = pi_slice[2..].strip_suffix("?>").unwrap_or(&pi_slice[2..]);
            let pi_target_len = pi_body
                .bytes()
                .take_while(|b| !b.is_ascii_whitespace())
                .count();
            let pi_target = pi_body[..pi_target_len].to_ascii_lowercase();
            if pi_target == "xml" {
                if let Some(enc) = extract_xml_decl_encoding(pi_slice) {
                    if !is_safe_declared_charset(&enc) {
                        if was_utf16 && enc.to_ascii_lowercase().starts_with("utf-16") {
                            // Rewrite UTF-16 declaration to UTF-8 after transcoding
                            out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
                            i = end;
                            continue;
                        } else if c.bad_charset.is_none() {
                            c.bad_charset = Some(enc);
                        }
                    }
                }
                out.push_str(pi_slice);
            } else {
                // `<?xml-stylesheet ...?>` or any non-xml PI
                c.xml_pi_cnt = c.xml_pi_cnt.saturating_add(1);
                if !strip_xml_entities {
                    out.push_str(pi_slice);
                }
            }
            i = end;
            continue;
        }

        if next == b'/' && html {
            // Closing tags can carry quoted attributes that swallow later markup, so a plain
            // `</name>` is written in their place.
            let name_start = lt + 2;
            let name_len = bytes[name_start..]
                .iter()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'-' | b'_' | b'.'))
                .count();
            let name_end = name_start + name_len;
            let starts_ok = bytes.get(name_start).is_some_and(u8::is_ascii_alphabetic);
            let is_plain = bytes[name_end..]
                .iter()
                .find(|b| !b.is_ascii_whitespace())
                .is_some_and(|&b| b == b'>');
            if !(starts_ok && is_plain) {
                c.ambiguous_cnt = c.ambiguous_cnt.saturating_add(1);
                i = src[lt..].find('>').map_or(bytes.len(), |p| lt + p + 1);
                if starts_ok {
                    let local = xml_local_name(&src[name_start..name_end]);
                    if !matches!(local.as_str(), "script" | "style" | "iframe" | "object") {
                        out.push_str(&format!("</{}>", &src[name_start..name_end]));
                    }
                }
                continue;
            }
        }

        // 3. Stray closing tags for stripped elements (e.g. `</script>`, `</embed>`, `</base>`, `</link>`)
        if next == b'/' {
            let name_start = lt + 2;
            let mut j = name_start;
            while j < bytes.len() && is_tag_name_char(bytes[j]) {
                let ch = src[j..].chars().next().unwrap();
                j += ch.len_utf8();
            }
            let close_local = xml_local_name(&src[name_start..j]);
            while j < bytes.len() && bytes[j] != b'>' && bytes[j] != b'<' {
                j += 1;
            }
            let end = if j < bytes.len() && bytes[j] == b'>' {
                j + 1
            } else {
                j
            };
            let drop_stray_close = match close_local.as_str() {
                "noscript" | "noembed" | "noframes" | "xmp" | "plaintext" if html => true,
                "script" | "handler" | "style" => strip_scripts,
                "iframe" | "object" | "embed" | "applet" | "foreignobject" | "math" | "animate"
                | "set" | "animatetransform" | "animatemotion" | "animatecolor" | "use"
                | "feimage" | "mpath" => strip_embedded,
                "base" | "link" => strip_uris,
                _ => false,
            };
            if !drop_stray_close {
                out.push_str(&src[lt..end]);
            }
            i = end.max(lt + 1);
            continue;
        }

        // 4. Start or self-closing tag
        if html && !next.is_ascii_alphabetic() {
            // Not a tag to an HTML parser, which shows it as text.
            out.push('<');
            i = lt + 1;
            continue;
        }
        let Some(tag) = parse_start_tag(src, lt) else {
            out.push('<');
            i = lt + 1;
            continue;
        };
        let raw_tag_name = &src[lt + 1
            ..src[lt + 1..tag.end]
                .find(|ch: char| ch.is_ascii_whitespace() || matches!(ch, '/' | '>'))
                .map_or(tag.end, |p| lt + 1 + p)];
        if html
            && !raw_tag_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-' | b'.'))
        {
            // `<a"b='>` and similar: escape the `<`, so it can only be text.
            c.ambiguous_cnt = c.ambiguous_cnt.saturating_add(1);
            out.push_str("&lt;");
            i = lt + 1;
            continue;
        }

        if tag.aborted_at_lt {
            // Incomplete tag immediately followed by another `<` (e.g. `<scr<script>`):
            // emit prefix literally and let the next iteration parse the inner `<script>`.
            if html {
                c.ambiguous_cnt = c.ambiguous_cnt.saturating_add(1);
                out.push_str("&lt;");
                i = lt + 1;
                continue;
            }
            out.push_str(&src[lt..tag.end]);
            i = tag.end.max(lt + 1);
            continue;
        }

        // 4a. Dangerous element removal by resolved local name (ignoring namespace prefix)
        match tag.local_name.as_str() {
            "script" => {
                c.script_cnt = c.script_cnt.saturating_add(1);
                let block_end = if tag.self_closing {
                    tag.end
                } else {
                    find_block_element_end(src, tag.end, "script")
                };
                if !strip_scripts {
                    out.push_str(&src[lt..block_end]);
                }
                i = block_end;
                continue;
            }
            "handler" => {
                c.handler_cnt = c.handler_cnt.saturating_add(1);
                let block_end = if tag.self_closing {
                    tag.end
                } else {
                    find_block_element_end(src, tag.end, "handler")
                };
                if !strip_scripts {
                    out.push_str(&src[lt..block_end]);
                }
                i = block_end;
                continue;
            }
            "style" => {
                c.style_el_cnt = c.style_el_cnt.saturating_add(1);
                let block_end = if tag.self_closing {
                    tag.end
                } else {
                    find_block_element_end(src, tag.end, "style")
                };
                if !strip_scripts {
                    out.push_str(&src[lt..block_end]);
                }
                i = block_end;
                continue;
            }
            "iframe" => {
                c.iframe_cnt = c.iframe_cnt.saturating_add(1);
                let block_end = if tag.self_closing {
                    tag.end
                } else {
                    find_block_element_end(src, tag.end, "iframe")
                };
                if !strip_embedded {
                    out.push_str(&src[lt..block_end]);
                }
                i = block_end;
                continue;
            }
            "object" => {
                c.object_cnt = c.object_cnt.saturating_add(1);
                let block_end = if tag.self_closing {
                    tag.end
                } else {
                    find_block_element_end(src, tag.end, "object")
                };
                if !strip_embedded {
                    out.push_str(&src[lt..block_end]);
                }
                i = block_end;
                continue;
            }
            // Raw-text elements: whether their content is markup depends on the parser and on
            // whether scripting is on. Unwrap them, so the content is always handled as markup.
            "noscript" | "noembed" | "noframes" | "xmp" | "plaintext" if html => {
                c.ambiguous_cnt = c.ambiguous_cnt.saturating_add(1);
                i = tag.end;
                continue;
            }
            "embed" => {
                c.embed_cnt = c.embed_cnt.saturating_add(1);
                let end = tag.end;
                if !strip_embedded {
                    out.push_str(&src[lt..end]);
                }
                i = end;
                continue;
            }
            "applet" => {
                c.applet_cnt = c.applet_cnt.saturating_add(1);
                let block_end = if tag.self_closing {
                    tag.end
                } else {
                    find_block_element_end(src, tag.end, "applet")
                };
                if !strip_embedded {
                    out.push_str(&src[lt..block_end]);
                }
                i = block_end;
                continue;
            }
            "foreignobject" => {
                c.foreign_obj_cnt = c.foreign_obj_cnt.saturating_add(1);
                let block_end = if tag.self_closing {
                    tag.end
                } else {
                    find_block_element_end(src, tag.end, "foreignobject")
                };
                if !strip_embedded {
                    out.push_str(&src[lt..block_end]);
                }
                i = block_end;
                continue;
            }
            "math" => {
                c.math_cnt = c.math_cnt.saturating_add(1);
                let block_end = if tag.self_closing {
                    tag.end
                } else {
                    find_block_element_end(src, tag.end, "math")
                };
                if !strip_embedded {
                    out.push_str(&src[lt..block_end]);
                }
                i = block_end;
                continue;
            }
            "animate" | "set" | "animatetransform" | "animatemotion" | "animatecolor" | "use"
            | "feimage" | "mpath" => {
                c.svg_active_cnt = c.svg_active_cnt.saturating_add(1);
                let block_end = if tag.self_closing {
                    tag.end
                } else {
                    find_block_element_end(src, tag.end, &tag.local_name)
                };
                if !strip_embedded {
                    out.push_str(&src[lt..block_end]);
                }
                i = block_end;
                continue;
            }
            "base" => {
                c.base_cnt = c.base_cnt.saturating_add(1);
                if !strip_uris {
                    out.push_str(&src[lt..tag.end]);
                }
                i = tag.end;
                continue;
            }
            "link" => {
                c.link_cnt = c.link_cnt.saturating_add(1);
                if !strip_uris {
                    out.push_str(&src[lt..tag.end]);
                }
                i = tag.end;
                continue;
            }
            "meta" => {
                let is_refresh = tag.attrs.iter().any(|a| {
                    if xml_local_name(a.name) == "http-equiv" {
                        a.value
                            .map(|v| {
                                decode_html_entities(v)
                                    .chars()
                                    .filter(|ch| !ch.is_whitespace() && !ch.is_control())
                                    .collect::<String>()
                                    .to_ascii_lowercase()
                                    .contains("refresh")
                            })
                            .unwrap_or(false)
                    } else {
                        false
                    }
                });
                if is_refresh {
                    c.meta_refresh_cnt = c.meta_refresh_cnt.saturating_add(1);
                    if !strip_uris {
                        out.push_str(&src[lt..tag.end]);
                    }
                    i = tag.end;
                    continue;
                }
                if let Some(cs) = extract_meta_charset(&tag.attrs) {
                    if !is_safe_declared_charset(&cs) {
                        if was_utf16 && cs.to_ascii_lowercase().starts_with("utf-16") {
                            out.push_str("<meta charset=\"utf-8\">");
                            i = tag.end;
                            continue;
                        } else if c.bad_charset.is_none() {
                            c.bad_charset = Some(cs);
                        }
                    }
                }
            }
            _ => {}
        }

        // 4b. Sanitize attributes on surviving tag using exact byte spans
        let tag_out_start = out.len();
        let mut kept_attrs: Vec<(&str, Option<String>)> = Vec::with_capacity(tag.attrs.len());
        let mut cursor = lt;
        for attr in &tag.attrs {
            let local = xml_local_name(attr.name);

            // Event handlers (`on*` with `=` value, e.g. `onload=...`, `onerror=/**/alert(1)`)
            if attr.value.is_some() && is_event_handler_attr_local_name(&local) {
                c.event_cnt = c.event_cnt.saturating_add(1);
                if strip_events {
                    if attr.sep_start > cursor {
                        out.push_str(&src[cursor..attr.sep_start]);
                    }
                    cursor = attr.end;
                    continue;
                }
            }

            // `srcdoc` attribute
            if attr.value.is_some() && local == "srcdoc" {
                c.srcdoc_cnt = c.srcdoc_cnt.saturating_add(1);
                if strip_embedded {
                    if attr.sep_start > cursor {
                        out.push_str(&src[cursor..attr.sep_start]);
                    }
                    cursor = attr.end;
                    continue;
                }
            }

            // Dangerous inline `style` attribute (`expression(`, `url(`, `@import`, `javascript:`)
            if local == "style" {
                if let Some(val) = attr.value {
                    if is_dangerous_style(val) {
                        c.style_attr_cnt = c.style_attr_cnt.saturating_add(1);
                        if strip_scripts {
                            if attr.sep_start > cursor {
                                out.push_str(&src[cursor..attr.sep_start]);
                            }
                            cursor = attr.end;
                            continue;
                        }
                    }
                }
            }

            // URI-bearing attributes (including arbitrary NCName-prefixed `*:href`)
            if is_uri_attr_local_name(&local) {
                if let Some(val) = attr.value {
                    let dangerous = if local == "srcset" {
                        is_dangerous_srcset(val)
                    } else {
                        is_dangerous_uri(val)
                    };
                    if dangerous {
                        c.uri_attr_cnt = c.uri_attr_cnt.saturating_add(1);
                        if strip_uris {
                            if attr.name_eq_end > cursor {
                                out.push_str(&src[cursor..attr.name_eq_end]);
                            }
                            out.push_str("\"#disarmed\"");
                            kept_attrs.push((attr.name, Some("#disarmed".to_string())));
                            cursor = attr.end;
                            continue;
                        }
                    }
                }
            }

            // Attribute kept verbatim
            kept_attrs.push((attr.name, attr.value.map(str::to_string)));
            if attr.end > cursor {
                out.push_str(&src[cursor..attr.end]);
                cursor = attr.end;
            }
        }
        if tag.end > cursor {
            out.push_str(&src[cursor..tag.end]);
        }
        i = tag.end;

        if html && !tag.is_unambiguous(raw_tag_name) {
            // Write the attributes that were checked, in a form with only one reading.
            c.ambiguous_cnt = c.ambiguous_cnt.saturating_add(1);
            out.truncate(tag_out_start);
            out.push('<');
            out.push_str(raw_tag_name);
            for (name, value) in &kept_attrs {
                let clean_name: String = name
                    .chars()
                    .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, ':' | '_' | '-' | '.'))
                    .collect();
                if clean_name.is_empty()
                    || is_event_handler_attr_local_name(&xml_local_name(&clean_name))
                {
                    continue;
                }
                out.push(' ');
                out.push_str(&clean_name);
                if let Some(v) = value {
                    out.push_str("=\"");
                    out.push_str(
                        &v.replace('"', "&quot;")
                            .replace('<', "&lt;")
                            .replace('>', "&gt;"),
                    );
                    out.push('"');
                }
            }
            out.push_str(if tag.self_closing { "/>" } else { ">" });
        }

        if html && !tag.self_closing && matches!(tag.local_name.as_str(), "title" | "textarea") {
            let close = rcdata_end(src, i, raw_tag_name);
            let text = &src[i..close];
            if text.contains('<') {
                c.ambiguous_cnt = c.ambiguous_cnt.saturating_add(1);
                out.push_str(&text.replace('<', "&lt;"));
            } else {
                out.push_str(text);
            }
            i = close;
        }
    }

    let _ = tag_seen;
    Ok((out, c))
}

/// Clean the pictures that are written into a page as `data:` addresses, like any other picture.
/// Returns the page with the cleaned ones, or `None` if it has none.
fn clean_written_pictures(
    page: &str,
    policy: &CdrPolicy,
    started: Instant,
    collector: &mut ReportCollector,
) -> Option<String> {
    let mut out = String::new();
    let mut copied = 0;
    let mut at = 0;
    while let Some(next) = page[at..].find('<') {
        at += next;
        let Some(tag) = parse_start_tag(page, at) else {
            at += 1;
            continue;
        };
        at = tag.end.max(at + 1);
        for attr in &tag.attrs {
            let local = xml_local_name(attr.name);
            let Some(value) = attr.value.filter(|_| is_uri_attr_local_name(&local)) else {
                continue;
            };
            let has_data = if local == "srcset" {
                normalize_uri_for_scheme_check(value).contains("data:")
            } else {
                normalize_uri_for_scheme_check(value).starts_with("data:")
            };
            if !has_data {
                continue;
            }
            // Browsers leave these out of an address.
            let address = decode_html_entities(value).replace(['\t', '\n', '\r'], "");
            let limit = usize::try_from(policy.sys.max_stream_bytes).unwrap_or(usize::MAX);
            let picture = match data_uris(&address, limit).as_deref() {
                Ok([]) => continue,
                Ok([picture]) => clean_written_picture(picture, policy, started, collector),
                _ => None,
            };
            if collector.disallowed {
                return None;
            }
            let picture = picture.unwrap_or_else(|| {
                collector.apply(
                    PolicyAction::Sanitise,
                    4004,
                    "IMG-CORRUPT",
                    "image.structure",
                    format!("{} attribute", attr.name),
                    "Removed a picture written into the page that could not be cleaned",
                    "medium",
                );
                "#disarmed".to_string()
            });
            out.push_str(&page[copied..attr.name_eq_end]);
            out.push('"');
            out.push_str(&picture);
            out.push('"');
            copied = attr.end;
        }
    }
    if copied == 0 {
        return None;
    }
    out.push_str(&page[copied..]);
    Some(out)
}

/// The new address of a picture, or `None` if it cannot be cleaned.
fn clean_written_picture(
    picture: &[u8],
    policy: &CdrPolicy,
    started: Instant,
    collector: &mut ReportCollector,
) -> Option<String> {
    let (format, how) = detect_image_format(picture, "")?;
    let (report, cleaned) = protect_image(
        picture,
        format,
        how,
        format.mime(),
        "picture",
        "picture",
        &sha256_hex(picture),
        policy,
        started,
    );
    const PLACE: &str = "picture in the page";
    collector.note_allowed_qr_codes(&report, PLACE);
    if report.outcome == CdrOutcome::Disallowed {
        let rules = &policy.image;
        let may_refuse = [rules.metadata, rules.trailing_data, rules.qr_codes];
        if may_refuse.contains(&PolicyAction::Disallow) {
            for mut item in report.issue_items {
                item.location = PLACE.to_string();
                collector.push_issue_item(item);
            }
            collector.disallowed = true;
        }
        return None;
    }
    for mut item in report.sanitisation_items {
        item.location = PLACE.to_string();
        collector.push_sanitisation_item(item);
        collector.modified = true;
    }
    let cleaned = STANDARD.encode(cleaned?);
    Some(format!("data:{};base64,{cleaned}", format.mime()))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn protect_html_svg(
    bytes: &[u8],
    file_type: &str,
    original_filename: &str,
    safe_name: &str,
    original_sha256: &str,
    is_svg: bool,
    detection_method: &str,
    policy: &CdrPolicy,
    started: Instant,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    let mime = if is_svg {
        "image/svg+xml".to_string()
    } else {
        "text/html".to_string()
    };
    let mut collector = ReportCollector::new();

    let (mut cur, was_utf16) = match decode_html_svg_strict(bytes) {
        Ok(v) => v,
        Err(reason) => {
            collector.record_issue(
                3005,
                "HTML-ENCODING",
                "html_svg.xml_entities",
                safe_name,
                format!("Rejected HTML/SVG input: {reason}"),
                "high",
                ProcessingResultCode::Rejected,
            );
            return (
                collector.into_report(
                    CdrOutcome::Disallowed,
                    policy,
                    "html-svg-cdr",
                    file_type,
                    original_filename,
                    safe_name.to_string(),
                    mime,
                    bytes.len(),
                    0,
                    original_sha256,
                    String::new(),
                    detection_method,
                    started,
                    Vec::new(),
                    None,
                ),
                None,
            );
        }
    };

    // A browser that takes the page to be in ISO-2022-JP lets an escape character change what the
    // characters after it mean, so that harmless text becomes an attribute. Control characters have
    // no use in markup, and XML does not allow them.
    let is_control =
        |c: char| c == '\x7F' || (c < ' ' && !matches!(c, '\t' | '\n' | '\r' | '\x0C'));
    let controls = cur.matches(is_control).count();
    if controls > 0 {
        cur.retain(|c| !is_control(c));
        collector.record_remedy(
            3009,
            "HTML-CONTROL",
            "html_svg.structure",
            safe_name,
            format!(
                "Removed {controls} control character(s), which can hide markup from inspection"
            ),
            "medium",
        );
    }

    // Count markup tags and enforce `policy.sys.max_object_count` and timeout BEFORE entering the loop
    let tag_count = cur.as_bytes().iter().filter(|&&b| b == b'<').count().max(1);
    collector.object_count = tag_count;
    if tag_count > policy.sys.max_object_count {
        collector.record_issue(
            9004,
            "SYS-OBJLIMIT",
            "sys.limits",
            safe_name,
            format!(
                "HTML/SVG tag count ({tag_count}) exceeds policy max_object_count ({})",
                policy.sys.max_object_count
            ),
            "high",
            ProcessingResultCode::StructuralLimitExceeded,
        );
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "html-svg-cdr",
                file_type,
                original_filename,
                safe_name.to_string(),
                mime,
                bytes.len(),
                0,
                original_sha256,
                String::new(),
                detection_method,
                started,
                Vec::new(),
                None,
            ),
            None,
        );
    }

    let pat = inline_patterns();
    let mut converged = false;

    for pass in 0..MAX_SANITISE_PASSES {
        if is_timed_out(started, policy) {
            collector.record_issue(
                9005,
                "SYS-TIMEOUT",
                "sys.limits",
                safe_name,
                format!("HTML/SVG CDR exceeded {}s timeout", policy.sys.timeout_secs),
                "high",
                ProcessingResultCode::TimeoutExceeded,
            );
            break;
        }

        let record_non_sanitise = pass == 0;
        let (mut next, counts) = match sanitize_pass(!is_svg, &cur, was_utf16, policy, started) {
            Ok(v) => v,
            Err(PassError::Timeout) => {
                collector.record_issue(
                    9005,
                    "SYS-TIMEOUT",
                    "sys.limits",
                    safe_name,
                    format!("HTML/SVG CDR exceeded {}s timeout", policy.sys.timeout_secs),
                    "high",
                    ProcessingResultCode::TimeoutExceeded,
                );
                break;
            }
            Err(PassError::ObjLimit(n)) => {
                collector.object_count = n;
                collector.record_issue(
                    9004,
                    "SYS-OBJLIMIT",
                    "sys.limits",
                    safe_name,
                    format!(
                        "HTML/SVG tag count ({n}) exceeds policy max_object_count ({})",
                        policy.sys.max_object_count
                    ),
                    "high",
                    ProcessingResultCode::StructuralLimitExceeded,
                );
                break;
            }
        };

        if let Some(bad_cs) = counts.bad_charset {
            collector.record_issue(
                3005,
                "HTML-ENCODING",
                "html_svg.xml_entities",
                safe_name,
                format!("Rejected HTML/SVG declaring unsafe/unsupported charset '{bad_cs}'"),
                "high",
                ProcessingResultCode::Rejected,
            );
            break;
        }

        // Record policy items for everything detected in this pass
        if counts.doctype_cnt > 0 {
            let act = policy.html_svg.xml_entities;
            if act == PolicyAction::Sanitise || record_non_sanitise {
                let _ = collector.apply_count(
                    act,
                    3005,
                    "SVG-XXE",
                    "html_svg.xml_entities",
                    "<!DOCTYPE>",
                    format!(
                        "XML/HTML DOCTYPE/DTD declaration(s) ({})",
                        counts.doctype_cnt
                    ),
                    "high",
                    counts.doctype_cnt,
                );
            }
        }
        if counts.plain_doctype_cnt > 0 {
            let act = policy.html_svg.xml_entities;
            if act == PolicyAction::Sanitise || record_non_sanitise {
                let _ = collector.apply_count(
                    act,
                    3005,
                    "SVG-DOCTYPE",
                    "html_svg.xml_entities",
                    "<!DOCTYPE svg>",
                    "Standard SVG document type, which defines nothing",
                    "low",
                    counts.plain_doctype_cnt,
                );
            }
        }
        if counts.xml_pi_cnt > 0 {
            let act = policy.html_svg.xml_entities;
            if act == PolicyAction::Sanitise || record_non_sanitise {
                let _ = collector.apply_count(
                    act,
                    3005,
                    "SVG-XXE",
                    "html_svg.xml_entities",
                    "<?xml-stylesheet?>",
                    format!("XML processing instruction(s) ({})", counts.xml_pi_cnt),
                    "high",
                    counts.xml_pi_cnt,
                );
            }
        }
        if counts.script_cnt > 0 {
            let act = policy.html_svg.scripts;
            if act == PolicyAction::Sanitise || record_non_sanitise {
                let _ = collector.apply_count(
                    act,
                    3001,
                    "HTML-SCRIPT",
                    "html_svg.scripts",
                    "<script>",
                    format!("<script> executable block(s) ({})", counts.script_cnt),
                    "high",
                    counts.script_cnt,
                );
            }
        }
        if counts.handler_cnt > 0 {
            let act = policy.html_svg.scripts;
            if act == PolicyAction::Sanitise || record_non_sanitise {
                let _ = collector.apply_count(
                    act,
                    3001,
                    "HTML-SCRIPT",
                    "html_svg.scripts",
                    "<handler>",
                    "SVG <handler> executable script element",
                    "high",
                    counts.handler_cnt,
                );
            }
        }
        if counts.style_el_cnt > 0 {
            let act = policy.html_svg.scripts;
            if act == PolicyAction::Sanitise || record_non_sanitise {
                let _ = collector.apply_count(
                    act,
                    3001,
                    "HTML-STYLE",
                    "html_svg.scripts",
                    "<style>",
                    "<style> stylesheet block",
                    "low",
                    counts.style_el_cnt,
                );
            }
        }
        if counts.iframe_cnt > 0 {
            let act = policy.html_svg.embedded_objects;
            if act == PolicyAction::Sanitise || record_non_sanitise {
                let _ = collector.apply_count(
                    act,
                    3002,
                    "HTML-IFRAME",
                    "html_svg.embedded_objects",
                    "<iframe>",
                    "<iframe> active frame element",
                    "high",
                    counts.iframe_cnt,
                );
            }
        }
        if counts.object_cnt > 0 {
            let act = policy.html_svg.embedded_objects;
            if act == PolicyAction::Sanitise || record_non_sanitise {
                let _ = collector.apply_count(
                    act,
                    3002,
                    "HTML-OBJECT",
                    "html_svg.embedded_objects",
                    "<object>",
                    "<object> embedded plugin element",
                    "high",
                    counts.object_cnt,
                );
            }
        }
        if counts.embed_cnt > 0 {
            let act = policy.html_svg.embedded_objects;
            if act == PolicyAction::Sanitise || record_non_sanitise {
                let _ = collector.apply_count(
                    act,
                    3002,
                    "HTML-EMBED",
                    "html_svg.embedded_objects",
                    "<embed>",
                    "<embed> active resource element",
                    "high",
                    counts.embed_cnt,
                );
            }
        }
        if counts.applet_cnt > 0 {
            let act = policy.html_svg.embedded_objects;
            if act == PolicyAction::Sanitise || record_non_sanitise {
                let _ = collector.apply_count(
                    act,
                    3002,
                    "HTML-APPLET",
                    "html_svg.embedded_objects",
                    "<applet>",
                    "Legacy <applet> executable element",
                    "high",
                    counts.applet_cnt,
                );
            }
        }
        if counts.foreign_obj_cnt > 0 {
            let act = policy.html_svg.embedded_objects;
            if act == PolicyAction::Sanitise || record_non_sanitise {
                let _ = collector.apply_count(
                    act,
                    3002,
                    "SVG-FOREIGNOBJECT",
                    "html_svg.embedded_objects",
                    "<foreignObject>",
                    "SVG <foreignObject> embedded HTML container",
                    "high",
                    counts.foreign_obj_cnt,
                );
            }
        }
        if counts.math_cnt > 0 {
            let act = policy.html_svg.embedded_objects;
            if act == PolicyAction::Sanitise || record_non_sanitise {
                let _ = collector.apply_count(
                    act,
                    3002,
                    "HTML-EMBED",
                    "html_svg.embedded_objects",
                    "<math>",
                    "MathML <math> foreign-content container",
                    "high",
                    counts.math_cnt,
                );
            }
        }
        if counts.svg_active_cnt > 0 {
            let act = policy.html_svg.embedded_objects;
            if act == PolicyAction::Sanitise || record_non_sanitise {
                let _ = collector.apply_count(
                    act,
                    3002,
                    "SVG-ACTIVE",
                    "html_svg.embedded_objects",
                    "SVG SMIL/use/feImage",
                    "SVG active SMIL (<animate>/<set>/<animateTransform>), <use>, or <feImage> element",
                    "high",
                    counts.svg_active_cnt,
                );
            }
        }
        if counts.base_cnt > 0 {
            let act = policy.html_svg.external_uris;
            if act == PolicyAction::Sanitise || record_non_sanitise {
                let _ = collector.apply_count(
                    act,
                    3004,
                    "HTML-BASE",
                    "html_svg.external_uris",
                    "<base>",
                    "<base> URI base override element",
                    "high",
                    counts.base_cnt,
                );
            }
        }
        if counts.link_cnt > 0 {
            let act = policy.html_svg.external_uris;
            if act == PolicyAction::Sanitise || record_non_sanitise {
                let _ = collector.apply_count(
                    act,
                    3004,
                    "HTML-LINK",
                    "html_svg.external_uris",
                    "<link>",
                    "<link> external resource / stylesheet element",
                    "low",
                    counts.link_cnt,
                );
            }
        }
        if counts.meta_refresh_cnt > 0 {
            let act = policy.html_svg.external_uris;
            if act == PolicyAction::Sanitise || record_non_sanitise {
                let _ = collector.apply_count(
                    act,
                    3004,
                    "HTML-META-REFRESH",
                    "html_svg.external_uris",
                    "<meta http-equiv=\"refresh\">",
                    "<meta http-equiv=\"refresh\"> redirect element",
                    "high",
                    counts.meta_refresh_cnt,
                );
            }
        }
        if counts.event_cnt > 0 {
            let act = policy.html_svg.event_handlers;
            if act == PolicyAction::Sanitise || record_non_sanitise {
                let _ = collector.apply_count(
                    act,
                    3003,
                    "HTML-EVENT",
                    "html_svg.event_handlers",
                    "on* attribute",
                    format!(
                        "Inline DOM event handler attribute(s) ({})",
                        counts.event_cnt
                    ),
                    "high",
                    counts.event_cnt,
                );
            }
        }
        if counts.srcdoc_cnt > 0 {
            let act = policy.html_svg.embedded_objects;
            if act == PolicyAction::Sanitise || record_non_sanitise {
                let _ = collector.apply_count(
                    act,
                    3002,
                    "HTML-SRCDOC",
                    "html_svg.embedded_objects",
                    "srcdoc attribute",
                    format!("Inline srcdoc attribute(s) ({})", counts.srcdoc_cnt),
                    "high",
                    counts.srcdoc_cnt,
                );
            }
        }
        if counts.style_attr_cnt > 0 {
            let act = policy.html_svg.scripts;
            if act == PolicyAction::Sanitise || record_non_sanitise {
                let _ = collector.apply_count(
                    act,
                    3001,
                    "HTML-STYLE",
                    "html_svg.scripts",
                    "style attribute",
                    format!(
                        "Dangerous inline style attribute(s) ({})",
                        counts.style_attr_cnt
                    ),
                    "high",
                    counts.style_attr_cnt,
                );
            }
        }
        if counts.uri_attr_cnt > 0 {
            let act = policy.html_svg.external_uris;
            if act == PolicyAction::Sanitise || record_non_sanitise {
                let _ = collector.apply_count(
                    act,
                    3004,
                    "HTML-URI",
                    "html_svg.external_uris",
                    "uri attribute",
                    format!(
                        "Executable javascript:/vbscript:/data: URI attribute(s) ({})",
                        counts.uri_attr_cnt
                    ),
                    "high",
                    counts.uri_attr_cnt,
                );
            }
        }

        if counts.ambiguous_cnt > 0 {
            collector.record_remedy(
                3006,
                "HTML-AMBIGUOUS",
                "html_svg.scripts",
                "markup",
                format!(
                    "Rewrote or removed {} markup construct(s) that browsers parse differently",
                    counts.ambiguous_cnt
                ),
                "medium",
            );
        }

        // Remaining inline javascript:/vbscript:/livescript: references inside tags. In text such
        // as "JavaScript: The Good Parts" they cannot run.
        let inside_tag = |at: usize| match (next[..at].rfind('<'), next[..at].rfind('>')) {
            (Some(open), Some(close)) => open > close,
            (open, _) => open.is_some(),
        };
        let inline_hits: Vec<(usize, usize)> = pat
            .dangerous_uri_inline
            .find_iter(&next)
            .filter(|m| is_svg || inside_tag(m.start()))
            .map(|m| (m.start(), m.end()))
            .collect();
        if !inline_hits.is_empty() {
            let cnt = inline_hits.len() as u32;
            let act = policy.html_svg.external_uris;
            if (act == PolicyAction::Sanitise || record_non_sanitise)
                && collector.apply_count(
                    act,
                    3004,
                    "HTML-URI",
                    "html_svg.external_uris",
                    "uri",
                    format!("Executable javascript:/vbscript: URI reference(s) ({cnt})"),
                    "high",
                    cnt,
                )
            {
                for &(from, to) in inline_hits.iter().rev() {
                    next.replace_range(from..to, "disarmed:");
                }
            }
        }

        if collector.disallowed {
            break;
        }

        if next == cur {
            converged = true;
            break;
        }
        cur = next;
    }

    if !converged && !collector.disallowed {
        collector.record_issue(
            3001,
            "HTML-NESTING",
            "html_svg.scripts",
            safe_name,
            format!(
                "HTML/SVG sanitization did not converge within {MAX_SANITISE_PASSES} passes (adversarial nesting)"
            ),
            "high",
            ProcessingResultCode::StructuralLimitExceeded,
        );
    }

    let with_pictures = if collector.disallowed {
        None
    } else {
        clean_written_pictures(&cur, policy, started, &mut collector)
    };
    let has_pictures = with_pictures.is_some();
    cur = with_pictures.unwrap_or(cur);

    if collector.disallowed {
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "html-svg-cdr",
                file_type,
                original_filename,
                safe_name.to_string(),
                mime,
                bytes.len(),
                0,
                original_sha256,
                String::new(),
                detection_method,
                started,
                Vec::new(),
                None,
            ),
            None,
        );
    }

    let (outcome, out_bytes, sanitized_sha256) = if collector.modified || was_utf16 || has_pictures
    {
        // The mark tells browsers that a page is UTF-8 when it does not say so itself.
        const MARK: &str = "\u{feff}";
        if !is_svg && bytes.starts_with(MARK.as_bytes()) && !cur.is_ascii() {
            cur.insert_str(0, MARK);
        }
        let b = cur.into_bytes();
        let sha = sha256_hex(&b);
        (
            if collector.modified {
                CdrOutcome::Sanitised
            } else {
                CdrOutcome::Clean
            },
            b,
            sha,
        )
    } else {
        (
            CdrOutcome::Clean,
            bytes.to_vec(),
            original_sha256.to_string(),
        )
    };

    let report = collector.into_report(
        outcome,
        policy,
        "html-svg-cdr",
        file_type,
        original_filename,
        safe_name.to_string(),
        mime,
        bytes.len(),
        out_bytes.len(),
        original_sha256,
        sanitized_sha256,
        detection_method,
        started,
        Vec::new(),
        None,
    );
    (report, Some(out_bytes))
}
