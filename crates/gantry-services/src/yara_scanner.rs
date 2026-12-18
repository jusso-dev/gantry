use std::collections::BTreeMap;

use async_trait::async_trait;
use chrono::Utc;
use gantry_models::{
    ServiceSpec, ServiceStage, Signature, SignatureStatus, Stats, DEFAULT_CLASSIFICATION,
};
use regex::bytes::RegexBuilder;
use serde::Serialize;

use crate::sdk::{
    heuristic_def, section_heuristic, service_spec, GantryService, ResultBuilder, SectionBuilder,
    ServiceOutput, ServiceRequest,
};

const SERVICE_NAME: &str = "YaraScanner";
const SERVICE_VERSION: &str = "0.1.0";
const MAX_MATCHES_PER_STRING: usize = 50;
const MAX_HEX_JUMP: usize = 4096;
const MAX_HEX_STEPS: usize = 50_000;
const MAX_HEX_TOTAL_STEPS: usize = 500_000;
const MAX_COND_DEPTH: usize = 64;

/// Parsed YARA metadata value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetaValue {
    Str(String),
    Int(i64),
    Bool(bool),
}

/// Hex byte pattern token for YARA `{ ... }` strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HexToken {
    /// Exact byte match.
    Byte(u8),
    /// Masked nibble match `(value, mask)` e.g. `4?` -> `(0x40, 0xF0)`.
    Masked(u8, u8),
    /// Any single byte (`??`).
    Any,
    /// Variable jump `[min-max]` bytes.
    Jump(usize, usize),
}

/// Kind of pattern declared in a YARA `strings:` section.
#[derive(Debug, Clone)]
pub enum StringPatternKind {
    Text {
        bytes: Vec<u8>,
        nocase: bool,
        ascii: bool,
        wide: bool,
        fullword: bool,
    },
    Hex(Vec<HexToken>),
    Regex {
        pattern: String,
        nocase: bool,
        wide: bool,
    },
}

/// One `$id = ...` declaration in a YARA rule.
#[derive(Debug, Clone)]
pub struct YaraStringDef {
    pub id: String,
    pub kind: StringPatternKind,
}

/// A parsed YARA rule ready for evaluation.
#[derive(Debug, Clone)]
pub struct YaraRule {
    pub name: String,
    pub tags: Vec<String>,
    pub meta: BTreeMap<String, MetaValue>,
    pub strings: Vec<YaraStringDef>,
    pub condition: String,
}

/// Single match offset & snippet for a YARA string identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StringMatch {
    pub id: String,
    pub offset: usize,
    pub length: usize,
    pub snippet: String,
}

/// Result of matching a single YARA rule against a byte buffer.
#[derive(Debug, Clone)]
pub struct RuleMatch {
    pub rule: YaraRule,
    pub matches: Vec<StringMatch>,
}

#[derive(Debug, Serialize)]
struct YaraMatchRow {
    identifier: String,
    offset: String,
    length: usize,
    snippet: String,
}

/// Pure-Rust YARA scanning service evaluating deployed `Signature` rules.
#[derive(Debug, Default, Clone)]
pub struct YaraScannerService;

impl YaraScannerService {
    pub fn new() -> Self {
        Self
    }
}

fn next_char_len(s: &str, idx: usize) -> usize {
    s.get(idx..)
        .and_then(|tail| tail.chars().next())
        .map_or(1, char::len_utf8)
}

/// Strip `//` and `/* ... */` comments outside quoted strings and `/regex/` literals.
/// Safely preserves multi-byte UTF-8 characters without splitting char boundaries.
fn strip_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;
    let mut in_str = false;
    let mut in_regex = false;

    while i < len {
        let b = bytes[i];
        if b >= 0x80 {
            let clen = next_char_len(src, i);
            if let Some(chunk) = src.get(i..i + clen) {
                out.push_str(chunk);
            }
            i += clen;
            continue;
        }
        if in_str {
            out.push(b as char);
            if b == b'\\' && i + 1 < len {
                i += 1;
                let clen = next_char_len(src, i);
                if let Some(chunk) = src.get(i..i + clen) {
                    out.push_str(chunk);
                }
                i += clen;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if in_regex {
            out.push(b as char);
            if b == b'\\' && i + 1 < len {
                i += 1;
                let clen = next_char_len(src, i);
                if let Some(chunk) = src.get(i..i + clen) {
                    out.push_str(chunk);
                }
                i += clen;
                continue;
            }
            if b == b'/' {
                in_regex = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            out.push('"');
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += next_char_len(src, i);
            }
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                    i += 1;
                } else {
                    i += next_char_len(src, i);
                }
            }
            if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                i += 2;
            } else {
                i = len;
            }
            continue;
        }
        // Heuristic for entering regex literal: `/` immediately after `=` (ignoring whitespace)
        if b == b'/' {
            let prev = out.trim_end().as_bytes().last().copied();
            if prev == Some(b'=') {
                in_regex = true;
            }
            out.push('/');
            i += 1;
            continue;
        }
        out.push(b as char);
        i += 1;
    }
    out
}

/// Parse one or more YARA rules from source text.
pub fn parse_yara_rules(source: &str) -> Result<Vec<YaraRule>, String> {
    let cleaned = strip_comments(source);
    let bytes = cleaned.as_bytes();
    let len = bytes.len();
    let mut pos = 0usize;
    let mut rules = Vec::new();

    while pos < len {
        skip_ws(bytes, &mut pos);
        if pos >= len {
            break;
        }
        // Skip optional `private` / `global` modifiers
        loop {
            let word = peek_ident(&cleaned, pos);
            if matches!(word.as_deref(), Some("private" | "global")) {
                pos += word.unwrap().len();
                skip_ws(bytes, &mut pos);
            } else {
                break;
            }
        }
        let kw = read_ident(&cleaned, &mut pos)
            .ok_or_else(|| format!("expected 'rule' at byte {pos}"))?;
        if kw != "rule" {
            return Err(format!("expected 'rule', found '{kw}' at byte {pos}"));
        }
        skip_ws(bytes, &mut pos);
        let name = read_ident(&cleaned, &mut pos)
            .ok_or_else(|| format!("expected rule name at byte {pos}"))?;

        let mut tags = Vec::new();
        skip_ws(bytes, &mut pos);
        if pos < len && bytes[pos] == b':' {
            pos += 1;
            loop {
                skip_ws(bytes, &mut pos);
                if pos >= len || bytes[pos] == b'{' {
                    break;
                }
                if let Some(tag) = read_ident(&cleaned, &mut pos) {
                    tags.push(tag);
                } else {
                    break;
                }
            }
        }

        skip_ws(bytes, &mut pos);
        if pos >= len || bytes[pos] != b'{' {
            return Err(format!("expected '{{' for rule '{name}'"));
        }
        let body_start = pos + 1;
        let body_end = find_matching_brace(&cleaned, pos)
            .ok_or_else(|| format!("unclosed '{{' in rule '{name}'"))?;
        pos = body_end + 1;

        let body = &cleaned[body_start..body_end];
        let rule = parse_rule_body(name, tags, body)?;
        rules.push(rule);
    }

    Ok(rules)
}

fn skip_ws(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() && bytes[*pos].is_ascii_whitespace() {
        *pos += 1;
    }
}

fn peek_ident(s: &str, pos: usize) -> Option<String> {
    let mut p = pos;
    read_ident(s, &mut p)
}

fn read_ident(s: &str, pos: &mut usize) -> Option<String> {
    let bytes = s.as_bytes();
    let start = *pos;
    while *pos < bytes.len() && (bytes[*pos].is_ascii_alphanumeric() || bytes[*pos] == b'_') {
        *pos += 1;
    }
    if *pos > start {
        Some(s[start..*pos].to_string())
    } else {
        None
    }
}

fn find_matching_brace(s: &str, open_pos: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut i = open_pos;
    let mut in_str = false;
    let mut in_regex = false;

    while i < bytes.len() {
        let b = bytes[i];
        if b >= 0x80 {
            i += next_char_len(s, i);
            continue;
        }
        if in_str {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 1;
                i += next_char_len(s, i);
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if in_regex {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 1;
                i += next_char_len(s, i);
                continue;
            }
            if b == b'/' {
                in_regex = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'/' => {
                // Check if preceded by '=' (ignoring whitespace)
                if s.get(..i)
                    .map(|p| p.trim_end().ends_with('='))
                    .unwrap_or(false)
                {
                    in_regex = true;
                }
            }
            b'{' => depth += 1,
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn parse_rule_body(name: String, tags: Vec<String>, body: &str) -> Result<YaraRule, String> {
    let mut meta_slice = "";
    let mut strings_slice = "";
    let mut cond_slice = "";

    // Find top-level section headers: meta:, strings:, condition:
    let headers = find_section_headers(body);
    for idx in 0..headers.len() {
        let (kind, content_start) = headers[idx];
        let content_end = if idx + 1 < headers.len() {
            headers[idx + 1].1 - headers[idx + 1].0.len() - 1
        } else {
            body.len()
        };
        let slice = body[content_start..content_end].trim();
        match kind {
            "meta" => meta_slice = slice,
            "strings" => strings_slice = slice,
            "condition" => cond_slice = slice,
            _ => {}
        }
    }

    if cond_slice.is_empty() {
        return Err(format!("rule '{name}' missing condition section"));
    }

    let meta = parse_meta_section(meta_slice);
    let strings = parse_strings_section(strings_slice)?;

    Ok(YaraRule {
        name,
        tags,
        meta,
        strings,
        condition: cond_slice.to_string(),
    })
}

fn find_section_headers(body: &str) -> Vec<(&'static str, usize)> {
    let mut found = Vec::new();
    let bytes = body.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut in_str = false;
    let mut in_regex = false;
    let mut brace_depth = 0usize;

    while i < len {
        let b = bytes[i];
        if b >= 0x80 {
            i += next_char_len(body, i);
            continue;
        }
        if in_str {
            if b == b'\\' && i + 1 < len {
                i += 1;
                i += next_char_len(body, i);
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if in_regex {
            if b == b'\\' && i + 1 < len {
                i += 1;
                i += next_char_len(body, i);
                continue;
            }
            if b == b'/' {
                in_regex = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => {
                in_str = true;
                i += 1;
                continue;
            }
            b'/' if body
                .get(..i)
                .map(|p| p.trim_end().ends_with('='))
                .unwrap_or(false) =>
            {
                in_regex = true;
                i += 1;
                continue;
            }
            b'{' => {
                brace_depth += 1;
                i += 1;
                continue;
            }
            b'}' => {
                brace_depth = brace_depth.saturating_sub(1);
                i += 1;
                continue;
            }
            _ => {}
        }

        if brace_depth == 0 {
            let at_boundary =
                i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_');
            if at_boundary {
                let mut matched_kw = false;
                for &(kw, label) in &[
                    ("meta:", "meta"),
                    ("strings:", "strings"),
                    ("condition:", "condition"),
                ] {
                    if bytes[i..].starts_with(kw.as_bytes()) {
                        found.push((label, i + kw.len()));
                        i += kw.len();
                        matched_kw = true;
                        break;
                    }
                }
                if matched_kw {
                    continue;
                }
            }
        }
        i += 1;
    }
    found
}

fn parse_meta_section(src: &str) -> BTreeMap<String, MetaValue> {
    let mut map = BTreeMap::new();
    let bytes = src.as_bytes();
    let mut pos = 0;
    while pos < bytes.len() {
        skip_ws(bytes, &mut pos);
        if pos >= bytes.len() {
            break;
        }
        let Some(key) = read_ident(src, &mut pos) else {
            pos += next_char_len(src, pos);
            continue;
        };
        skip_ws(bytes, &mut pos);
        if pos >= bytes.len() || bytes[pos] != b'=' {
            continue;
        }
        pos += 1;
        skip_ws(bytes, &mut pos);
        if pos >= bytes.len() {
            break;
        }
        if bytes[pos] == b'"' {
            if let Ok(raw) = parse_quoted_bytes(src, &mut pos) {
                map.insert(
                    key,
                    MetaValue::Str(String::from_utf8_lossy(&raw).into_owned()),
                );
            }
        } else {
            let start = pos;
            while pos < bytes.len() && !bytes[pos].is_ascii_whitespace() {
                pos += next_char_len(src, pos);
            }
            let tok = src.get(start..pos).unwrap_or("");
            if tok == "true" {
                map.insert(key, MetaValue::Bool(true));
            } else if tok == "false" {
                map.insert(key, MetaValue::Bool(false));
            } else if let Ok(n) = tok.parse::<i64>() {
                map.insert(key, MetaValue::Int(n));
            } else {
                map.insert(key, MetaValue::Str(tok.to_string()));
            }
        }
    }
    map
}

fn parse_quoted_bytes(src: &str, pos: &mut usize) -> Result<Vec<u8>, String> {
    let bytes = src.as_bytes();
    if *pos >= bytes.len() || bytes[*pos] != b'"' {
        return Err("expected '\"'".to_string());
    }
    *pos += 1;
    let mut out = Vec::new();
    while *pos < bytes.len() {
        let b = bytes[*pos];
        if b == b'"' {
            *pos += 1;
            return Ok(out);
        }
        if b == b'\\' && *pos + 1 < bytes.len() {
            *pos += 1;
            let esc = bytes[*pos];
            match esc {
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'\\' => out.push(b'\\'),
                b'"' => out.push(b'"'),
                b'x' if *pos + 2 < bytes.len()
                    && bytes[*pos + 1].is_ascii_hexdigit()
                    && bytes[*pos + 2].is_ascii_hexdigit() =>
                {
                    let hex_str = &src[*pos + 1..*pos + 3];
                    if let Ok(v) = u8::from_str_radix(hex_str, 16) {
                        out.push(v);
                        *pos += 2;
                    } else {
                        out.push(b'x');
                    }
                }
                other => out.push(other),
            }
            *pos += 1;
        } else {
            out.push(b);
            *pos += 1;
        }
    }
    Err("unterminated string literal".to_string())
}

fn parse_hex_pattern(inner: &str) -> Result<Vec<HexToken>, String> {
    let mut tokens = Vec::new();
    let bytes = inner.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'[' {
            let start = i + 1;
            let end = inner[start..]
                .find(']')
                .map(|o| start + o)
                .ok_or_else(|| "unclosed '[' in hex pattern".to_string())?;
            let spec = inner[start..end].trim();
            if let Some((a, b)) = spec.split_once('-') {
                let min = a.trim().parse::<usize>().unwrap_or(0).min(MAX_HEX_JUMP);
                let max = b
                    .trim()
                    .parse::<usize>()
                    .unwrap_or(min.max(64))
                    .clamp(min, MAX_HEX_JUMP);
                tokens.push(HexToken::Jump(min, max));
            } else {
                let n = spec.parse::<usize>().unwrap_or(0).min(MAX_HEX_JUMP);
                tokens.push(HexToken::Jump(n, n));
            }
            i = end + 1;
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] < 0x80 && bytes[i + 1] < 0x80 {
            let hi = bytes[i] as char;
            let lo = bytes[i + 1] as char;
            if hi == '?' && lo == '?' {
                tokens.push(HexToken::Any);
                i += 2;
                continue;
            }
            if hi == '?' && lo.is_ascii_hexdigit() {
                let val = lo.to_digit(16).unwrap() as u8;
                tokens.push(HexToken::Masked(val, 0x0F));
                i += 2;
                continue;
            }
            if hi.is_ascii_hexdigit() && lo == '?' {
                let val = (hi.to_digit(16).unwrap() as u8) << 4;
                tokens.push(HexToken::Masked(val, 0xF0));
                i += 2;
                continue;
            }
            if hi.is_ascii_hexdigit() && lo.is_ascii_hexdigit() {
                let val =
                    ((hi.to_digit(16).unwrap() as u8) << 4) | (lo.to_digit(16).unwrap() as u8);
                tokens.push(HexToken::Byte(val));
                i += 2;
                continue;
            }
        }
        let preview: String = inner.get(i..).unwrap_or("").chars().take(8).collect();
        return Err(format!("invalid hex token near '{preview}'"));
    }
    Ok(tokens)
}

fn parse_strings_section(src: &str) -> Result<Vec<YaraStringDef>, String> {
    let mut defs = Vec::new();
    let bytes = src.as_bytes();
    let mut pos = 0;

    while pos < bytes.len() {
        skip_ws(bytes, &mut pos);
        if pos >= bytes.len() {
            break;
        }
        if bytes[pos] != b'$' {
            pos += next_char_len(src, pos);
            continue;
        }
        let id_start = pos;
        pos += 1;
        while pos < bytes.len() && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'_') {
            pos += 1;
        }
        let id = src[id_start..pos].to_string();
        skip_ws(bytes, &mut pos);
        if pos >= bytes.len() || bytes[pos] != b'=' {
            return Err(format!("expected '=' after {id}"));
        }
        pos += 1;
        skip_ws(bytes, &mut pos);
        if pos >= bytes.len() {
            return Err(format!("unexpected end of strings section after {id}"));
        }

        let kind = match bytes[pos] {
            b'"' => {
                let raw = parse_quoted_bytes(src, &mut pos)?;
                let mut nocase = false;
                let mut ascii = false;
                let mut wide = false;
                let mut fullword = false;
                loop {
                    skip_ws(bytes, &mut pos);
                    let Some(m) = peek_ident(src, pos) else {
                        break;
                    };
                    match m.as_str() {
                        "nocase" => {
                            nocase = true;
                            pos += m.len();
                        }
                        "ascii" => {
                            ascii = true;
                            pos += m.len();
                        }
                        "wide" => {
                            wide = true;
                            pos += m.len();
                        }
                        "fullword" => {
                            fullword = true;
                            pos += m.len();
                        }
                        _ => break,
                    }
                }
                if !ascii && !wide {
                    ascii = true;
                }
                StringPatternKind::Text {
                    bytes: raw,
                    nocase,
                    ascii,
                    wide,
                    fullword,
                }
            }
            b'{' => {
                let start = pos + 1;
                let end = src[start..]
                    .find('}')
                    .map(|o| start + o)
                    .ok_or_else(|| format!("unclosed '{{' in hex string {id}"))?;
                let tokens = parse_hex_pattern(&src[start..end])?;
                pos = end + 1;
                StringPatternKind::Hex(tokens)
            }
            b'/' => {
                pos += 1;
                let start = pos;
                while pos < bytes.len() {
                    if bytes[pos] >= 0x80 {
                        pos += next_char_len(src, pos);
                        continue;
                    }
                    if bytes[pos] == b'\\' && pos + 1 < bytes.len() {
                        pos += 1;
                        pos += next_char_len(src, pos);
                        continue;
                    }
                    if bytes[pos] == b'/' {
                        break;
                    }
                    pos += 1;
                }
                if pos >= bytes.len() {
                    return Err(format!("unterminated regex in {id}"));
                }
                let pattern = src[start..pos].to_string();
                pos += 1; // skip closing '/'
                let mut nocase = false;
                let mut wide = false;
                // Inline regex flags like `/foo/i` or `/foo/is`
                while pos < bytes.len() && bytes[pos].is_ascii_alphabetic() {
                    if bytes[pos] == b'i' {
                        nocase = true;
                    }
                    pos += 1;
                }
                loop {
                    skip_ws(bytes, &mut pos);
                    let Some(m) = peek_ident(src, pos) else {
                        break;
                    };
                    match m.as_str() {
                        "nocase" => {
                            nocase = true;
                            pos += m.len();
                        }
                        "ascii" => {
                            pos += m.len();
                        }
                        "wide" => {
                            wide = true;
                            pos += m.len();
                        }
                        "fullword" => {
                            pos += m.len();
                        }
                        _ => break,
                    }
                }
                StringPatternKind::Regex {
                    pattern,
                    nocase,
                    wide,
                }
            }
            other => {
                return Err(format!(
                    "unexpected string value starter '{}' for {id}",
                    other as char
                ));
            }
        };

        defs.push(YaraStringDef { id, kind });
    }
    Ok(defs)
}

fn format_snippet(data: &[u8], offset: usize, len: usize) -> String {
    let end = offset.saturating_add(len).min(data.len());
    let slice = &data[offset..end];
    let max_preview = slice.len().min(80);
    let printable = slice[..max_preview]
        .iter()
        .filter(|&&b| (0x20..=0x7E).contains(&b))
        .count();
    if max_preview > 0 && printable * 10 >= max_preview * 7 {
        let mut s: String = slice[..max_preview]
            .iter()
            .map(|&b| {
                if (0x20..=0x7E).contains(&b) {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        if slice.len() > max_preview {
            s.push_str("...");
        }
        s
    } else {
        let hex_preview: Vec<String> = slice[..slice.len().min(24)]
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect();
        hex_preview.join(" ")
    }
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn find_literal_matches(
    data: &[u8],
    needle: &[u8],
    nocase: bool,
    fullword: bool,
    id: &str,
    out: &mut Vec<StringMatch>,
) {
    if needle.is_empty() || data.len() < needle.len() {
        return;
    }
    let lower_needle: Vec<u8> = if nocase {
        needle.iter().map(|b| b.to_ascii_lowercase()).collect()
    } else {
        needle.to_vec()
    };
    let nlen = lower_needle.len();
    for i in 0..=data.len() - nlen {
        let matched = if nocase {
            data[i..i + nlen]
                .iter()
                .zip(&lower_needle)
                .all(|(&a, &b)| a.to_ascii_lowercase() == b)
        } else {
            &data[i..i + nlen] == lower_needle.as_slice()
        };
        if matched {
            if fullword {
                let left_ok = i == 0 || !is_word_byte(data[i - 1]);
                let right_ok = i + nlen == data.len() || !is_word_byte(data[i + nlen]);
                if !left_ok || !right_ok {
                    continue;
                }
            }
            out.push(StringMatch {
                id: id.to_string(),
                offset: i,
                length: nlen,
                snippet: format_snippet(data, i, nlen),
            });
            if out.len() >= MAX_MATCHES_PER_STRING {
                return;
            }
        }
    }
}

fn match_hex_from(
    data: &[u8],
    pos: usize,
    tokens: &[HexToken],
    steps: &mut usize,
) -> Option<usize> {
    *steps += 1;
    if *steps > MAX_HEX_STEPS {
        return None;
    }
    if tokens.is_empty() {
        return Some(pos);
    }
    match tokens[0] {
        HexToken::Byte(b) => {
            if pos < data.len() && data[pos] == b {
                match_hex_from(data, pos + 1, &tokens[1..], steps)
            } else {
                None
            }
        }
        HexToken::Masked(val, mask) => {
            if pos < data.len() && (data[pos] & mask) == val {
                match_hex_from(data, pos + 1, &tokens[1..], steps)
            } else {
                None
            }
        }
        HexToken::Any => {
            if pos < data.len() {
                match_hex_from(data, pos + 1, &tokens[1..], steps)
            } else {
                None
            }
        }
        HexToken::Jump(min, max) => {
            let capped_min = min.min(MAX_HEX_JUMP);
            let capped_max = max.min(MAX_HEX_JUMP);
            if capped_min > capped_max {
                return None;
            }
            let cap = capped_max.min(data.len().saturating_sub(pos));
            for step in capped_min..=cap {
                if *steps > MAX_HEX_STEPS {
                    return None;
                }
                if let Some(end) = match_hex_from(data, pos + step, &tokens[1..], steps) {
                    return Some(end);
                }
            }
            None
        }
    }
}

fn find_string_matches(def: &YaraStringDef, data: &[u8]) -> Vec<StringMatch> {
    let mut matches = Vec::new();
    match &def.kind {
        StringPatternKind::Text {
            bytes,
            nocase,
            ascii,
            wide,
            fullword,
        } => {
            if *ascii {
                find_literal_matches(data, bytes, *nocase, *fullword, &def.id, &mut matches);
            }
            if *wide && matches.len() < MAX_MATCHES_PER_STRING {
                let mut wide_bytes = Vec::with_capacity(bytes.len() * 2);
                for &b in bytes {
                    wide_bytes.push(b);
                    wide_bytes.push(0x00);
                }
                find_literal_matches(data, &wide_bytes, *nocase, *fullword, &def.id, &mut matches);
            }
        }
        StringPatternKind::Hex(tokens) => {
            if tokens.is_empty() {
                return matches;
            }
            let mut total_steps = 0usize;
            for i in 0..data.len() {
                if total_steps >= MAX_HEX_TOTAL_STEPS {
                    break;
                }
                // Fast-path filter on first token to avoid entering recursive matcher unnecessarily
                match tokens[0] {
                    HexToken::Byte(b) if data[i] != b => continue,
                    HexToken::Masked(val, mask) if (data[i] & mask) != val => continue,
                    _ => {}
                }
                let mut steps = 0usize;
                let hit = match_hex_from(data, i, tokens, &mut steps);
                total_steps = total_steps.saturating_add(steps);
                if let Some(end) = hit {
                    let len = end.saturating_sub(i);
                    matches.push(StringMatch {
                        id: def.id.clone(),
                        offset: i,
                        length: len,
                        snippet: format_snippet(data, i, len),
                    });
                    if matches.len() >= MAX_MATCHES_PER_STRING {
                        break;
                    }
                }
            }
        }
        StringPatternKind::Regex {
            pattern,
            nocase,
            wide,
        } => {
            if let Ok(re) = RegexBuilder::new(pattern)
                .case_insensitive(*nocase)
                .unicode(false)
                .build()
            {
                for m in re.find_iter(data) {
                    matches.push(StringMatch {
                        id: def.id.clone(),
                        offset: m.start(),
                        length: m.len(),
                        snippet: format_snippet(data, m.start(), m.len()),
                    });
                    if matches.len() >= MAX_MATCHES_PER_STRING {
                        break;
                    }
                }
                if *wide && matches.len() < MAX_MATCHES_PER_STRING {
                    // Also check simple UTF-16LE stripped view
                    let ascii_view: Vec<u8> = data
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .filter_map(|c| if c[1] == 0 { Some(c[0]) } else { None })
                        .collect();
                    for m in re.find_iter(&ascii_view) {
                        matches.push(StringMatch {
                            id: def.id.clone(),
                            offset: m.start() * 2,
                            length: m.len() * 2,
                            snippet: format_snippet(&ascii_view, m.start(), m.len()),
                        });
                        if matches.len() >= MAX_MATCHES_PER_STRING {
                            break;
                        }
                    }
                }
            }
        }
    }
    matches
}

// ---------- Condition Lexer & Recursive-Descent Evaluator ----------

#[derive(Debug, Clone, PartialEq, Eq)]
enum CondTok {
    LParen,
    RParen,
    Comma,
    And,
    Or,
    Not,
    Of,
    Any,
    All,
    NoneKw,
    Them,
    Filesize,
    True,
    False,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Int(i64),
    StringRef(String),    // $a
    StringWild(String),   // $prefix*
    StringCount(String),  // #a
    StringOffset(String), // @a
    Ident(String),        // uint16, uint32, etc.
}

fn tokenize_condition(cond: &str) -> Result<Vec<CondTok>, String> {
    let mut toks = Vec::new();
    let bytes = cond.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match b {
            b'(' => {
                toks.push(CondTok::LParen);
                i += 1;
            }
            b')' => {
                toks.push(CondTok::RParen);
                i += 1;
            }
            b',' => {
                toks.push(CondTok::Comma);
                i += 1;
            }
            b'=' if i + 1 < len && bytes[i + 1] == b'=' => {
                toks.push(CondTok::Eq);
                i += 2;
            }
            b'!' if i + 1 < len && bytes[i + 1] == b'=' => {
                toks.push(CondTok::Ne);
                i += 2;
            }
            b'<' if i + 1 < len && bytes[i + 1] == b'=' => {
                toks.push(CondTok::Le);
                i += 2;
            }
            b'<' => {
                toks.push(CondTok::Lt);
                i += 1;
            }
            b'>' if i + 1 < len && bytes[i + 1] == b'=' => {
                toks.push(CondTok::Ge);
                i += 2;
            }
            b'>' => {
                toks.push(CondTok::Gt);
                i += 1;
            }
            b'$' | b'#' | b'@' => {
                let prefix = b;
                i += 1;
                let start = i;
                while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let name = format!("${}", &cond[start..i]);
                if prefix == b'$' && i < len && bytes[i] == b'*' {
                    i += 1;
                    toks.push(CondTok::StringWild(name));
                } else if prefix == b'$' {
                    toks.push(CondTok::StringRef(name));
                } else if prefix == b'#' {
                    toks.push(CondTok::StringCount(name));
                } else {
                    toks.push(CondTok::StringOffset(name));
                }
            }
            b'0'..=b'9' => {
                let start = i;
                let val: i64 =
                    if b == b'0' && i + 1 < len && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X') {
                        i += 2;
                        let hex_start = i;
                        while i < len && bytes[i].is_ascii_hexdigit() {
                            i += 1;
                        }
                        i64::from_str_radix(&cond[hex_start..i], 16)
                            .map_err(|_| format!("invalid hex int '{}'", &cond[start..i]))?
                    } else {
                        while i < len && bytes[i].is_ascii_digit() {
                            i += 1;
                        }
                        let base = cond[start..i]
                            .parse::<i64>()
                            .map_err(|_| format!("invalid int '{}'", &cond[start..i]))?;
                        if i + 2 <= len && bytes[i..i + 2].eq_ignore_ascii_case(b"KB") {
                            i += 2;
                            base.saturating_mul(1024)
                        } else if i + 2 <= len && bytes[i..i + 2].eq_ignore_ascii_case(b"MB") {
                            i += 2;
                            base.saturating_mul(1024 * 1024)
                        } else {
                            base
                        }
                    };
                toks.push(CondTok::Int(val));
            }
            _ if b.is_ascii_alphabetic() || b == b'_' => {
                let start = i;
                while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let word = &cond[start..i];
                let tok = match word {
                    "and" => CondTok::And,
                    "or" => CondTok::Or,
                    "not" => CondTok::Not,
                    "of" => CondTok::Of,
                    "any" => CondTok::Any,
                    "all" => CondTok::All,
                    "none" => CondTok::NoneKw,
                    "them" => CondTok::Them,
                    "filesize" => CondTok::Filesize,
                    "true" => CondTok::True,
                    "false" => CondTok::False,
                    other => CondTok::Ident(other.to_string()),
                };
                toks.push(tok);
            }
            _ => {
                let ch = cond
                    .get(i..)
                    .and_then(|tail| tail.chars().next())
                    .unwrap_or(b as char);
                return Err(format!("unexpected character '{ch}' in condition"));
            }
        }
    }
    Ok(toks)
}

struct CondEval<'a> {
    toks: Vec<CondTok>,
    pos: usize,
    depth: usize,
    data: &'a [u8],
    string_order: Vec<String>,
    matches: &'a BTreeMap<String, Vec<StringMatch>>,
}

#[derive(Debug, Clone, Copy)]
enum EvalVal {
    Bool(bool),
    Int(i64),
}

impl EvalVal {
    fn as_bool(self) -> bool {
        match self {
            EvalVal::Bool(b) => b,
            EvalVal::Int(n) => n != 0,
        }
    }

    fn as_int(self) -> i64 {
        match self {
            EvalVal::Int(n) => n,
            EvalVal::Bool(b) => i64::from(b),
        }
    }
}

impl<'a> CondEval<'a> {
    fn peek(&self) -> Option<&CondTok> {
        self.toks.get(self.pos)
    }

    fn next(&mut self) -> Option<CondTok> {
        if self.pos < self.toks.len() {
            let t = self.toks[self.pos].clone();
            self.pos += 1;
            Some(t)
        } else {
            None
        }
    }

    fn enter_depth(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_COND_DEPTH {
            return Err(format!(
                "condition recursion depth exceeds safety limit ({MAX_COND_DEPTH})"
            ));
        }
        Ok(())
    }

    fn parse_or(&mut self) -> Result<EvalVal, String> {
        self.enter_depth()?;
        let res = (|| {
            let mut lhs = self.parse_and()?;
            while matches!(self.peek(), Some(CondTok::Or)) {
                self.next();
                let rhs = self.parse_and()?;
                lhs = EvalVal::Bool(lhs.as_bool() || rhs.as_bool());
            }
            Ok(lhs)
        })();
        self.depth -= 1;
        res
    }

    fn parse_and(&mut self) -> Result<EvalVal, String> {
        let mut lhs = self.parse_not()?;
        while matches!(self.peek(), Some(CondTok::And)) {
            self.next();
            let rhs = self.parse_not()?;
            lhs = EvalVal::Bool(lhs.as_bool() && rhs.as_bool());
        }
        Ok(lhs)
    }

    fn parse_not(&mut self) -> Result<EvalVal, String> {
        self.enter_depth()?;
        let res = if matches!(self.peek(), Some(CondTok::Not)) {
            self.next();
            self.parse_not().map(|v| EvalVal::Bool(!v.as_bool()))
        } else {
            self.parse_cmp()
        };
        self.depth -= 1;
        res
    }

    fn parse_cmp(&mut self) -> Result<EvalVal, String> {
        let lhs = self.parse_primary()?;
        let op = match self.peek() {
            Some(
                t @ (CondTok::Eq
                | CondTok::Ne
                | CondTok::Lt
                | CondTok::Le
                | CondTok::Gt
                | CondTok::Ge),
            ) => t.clone(),
            _ => return Ok(lhs),
        };
        self.next();
        let rhs = self.parse_primary()?;
        let a = lhs.as_int();
        let b = rhs.as_int();
        let res = match op {
            CondTok::Eq => a == b,
            CondTok::Ne => a != b,
            CondTok::Lt => a < b,
            CondTok::Le => a <= b,
            CondTok::Gt => a > b,
            CondTok::Ge => a >= b,
            _ => unreachable!(),
        };
        Ok(EvalVal::Bool(res))
    }

    fn eval_of_set(&mut self, quantifier: &CondTok) -> Result<EvalVal, String> {
        // Expect `of`
        if !matches!(self.next(), Some(CondTok::Of)) {
            return Err("expected 'of' after quantifier".to_string());
        }
        let target_ids: Vec<String> = match self.next() {
            Some(CondTok::Them) => self.string_order.clone(),
            Some(CondTok::LParen) => {
                let mut ids = Vec::new();
                loop {
                    match self.next() {
                        Some(CondTok::StringRef(s)) => ids.push(s),
                        Some(CondTok::StringWild(prefix)) => {
                            for candidate in &self.string_order {
                                if candidate.starts_with(&prefix) {
                                    ids.push(candidate.clone());
                                }
                            }
                        }
                        Some(CondTok::RParen) => break,
                        Some(CondTok::Comma) => continue,
                        other => return Err(format!("unexpected token in string set: {other:?}")),
                    }
                    if matches!(self.peek(), Some(CondTok::Comma)) {
                        self.next();
                    } else if matches!(self.peek(), Some(CondTok::RParen)) {
                        self.next();
                        break;
                    }
                }
                ids
            }
            other => {
                return Err(format!(
                    "expected 'them' or '(...)' after 'of', got {other:?}"
                ))
            }
        };

        let matched_count = target_ids
            .iter()
            .filter(|id| {
                self.matches
                    .get(*id)
                    .map(|v| !v.is_empty())
                    .unwrap_or(false)
            })
            .count();

        let ok = match quantifier {
            CondTok::Any => matched_count >= 1,
            CondTok::All => !target_ids.is_empty() && matched_count == target_ids.len(),
            CondTok::NoneKw => matched_count == 0,
            CondTok::Int(n) => matched_count >= (*n).max(0) as usize,
            _ => false,
        };
        Ok(EvalVal::Bool(ok))
    }

    fn parse_primary(&mut self) -> Result<EvalVal, String> {
        let tok = self
            .next()
            .ok_or_else(|| "unexpected end of condition".to_string())?;
        match tok {
            CondTok::LParen => {
                let inner = self.parse_or()?;
                if !matches!(self.next(), Some(CondTok::RParen)) {
                    return Err("expected ')'".to_string());
                }
                Ok(inner)
            }
            CondTok::True => Ok(EvalVal::Bool(true)),
            CondTok::False => Ok(EvalVal::Bool(false)),
            CondTok::Filesize => Ok(EvalVal::Int(self.data.len() as i64)),
            CondTok::StringRef(id) => {
                let hit = self
                    .matches
                    .get(&id)
                    .map(|v| !v.is_empty())
                    .unwrap_or(false);
                Ok(EvalVal::Bool(hit))
            }
            CondTok::StringCount(id) => {
                let cnt = self.matches.get(&id).map(|v| v.len()).unwrap_or(0);
                Ok(EvalVal::Int(cnt as i64))
            }
            CondTok::StringOffset(id) => {
                let off = self
                    .matches
                    .get(&id)
                    .and_then(|v| v.first())
                    .map(|m| m.offset as i64)
                    .unwrap_or(-1);
                Ok(EvalVal::Int(off))
            }
            q @ (CondTok::Any | CondTok::All | CondTok::NoneKw) => self.eval_of_set(&q),
            CondTok::Int(n) => {
                if matches!(self.peek(), Some(CondTok::Of)) {
                    self.eval_of_set(&CondTok::Int(n))
                } else {
                    Ok(EvalVal::Int(n))
                }
            }
            CondTok::Ident(func) => {
                // Support uint8(off), uint16(off), uint32(off), uint16be(off), uint32be(off)
                if !matches!(self.next(), Some(CondTok::LParen)) {
                    return Err(format!("unexpected identifier '{func}' in condition"));
                }
                let off = self.parse_or()?.as_int().max(0) as usize;
                if !matches!(self.next(), Some(CondTok::RParen)) {
                    return Err(format!("expected ')' after {func}(...)"));
                }
                let val: i64 = match func.as_str() {
                    "uint8" => self.data.get(off).map(|&b| i64::from(b)).unwrap_or(-1),
                    "uint16" => self
                        .data
                        .get(off..off + 2)
                        .map(|s| i64::from(u16::from_le_bytes([s[0], s[1]])))
                        .unwrap_or(-1),
                    "uint16be" => self
                        .data
                        .get(off..off + 2)
                        .map(|s| i64::from(u16::from_be_bytes([s[0], s[1]])))
                        .unwrap_or(-1),
                    "uint32" => self
                        .data
                        .get(off..off + 4)
                        .map(|s| i64::from(u32::from_le_bytes([s[0], s[1], s[2], s[3]])))
                        .unwrap_or(-1),
                    "uint32be" => self
                        .data
                        .get(off..off + 4)
                        .map(|s| i64::from(u32::from_be_bytes([s[0], s[1], s[2], s[3]])))
                        .unwrap_or(-1),
                    _ => return Err(format!("unsupported condition function '{func}'")),
                };
                Ok(EvalVal::Int(val))
            }
            other => Err(format!("unexpected token {other:?} in condition")),
        }
    }
}

/// Evaluate a single parsed `YaraRule` against `data`, returning `Some(RuleMatch)` if matched.
pub fn evaluate_rule(rule: &YaraRule, data: &[u8]) -> Result<Option<RuleMatch>, String> {
    let mut match_map: BTreeMap<String, Vec<StringMatch>> = BTreeMap::new();
    let mut order = Vec::with_capacity(rule.strings.len());
    for def in &rule.strings {
        order.push(def.id.clone());
        let hits = find_string_matches(def, data);
        match_map.insert(def.id.clone(), hits);
    }

    let toks = tokenize_condition(&rule.condition)?;
    let mut eval = CondEval {
        toks,
        pos: 0,
        depth: 0,
        data,
        string_order: order,
        matches: &match_map,
    };
    let result = eval.parse_or()?.as_bool();
    if result {
        let mut flat = Vec::new();
        for hits in match_map.into_values() {
            flat.extend(hits);
        }
        flat.sort_by_key(|m| m.offset);
        Ok(Some(RuleMatch {
            rule: rule.clone(),
            matches: flat,
        }))
    } else {
        Ok(None)
    }
}

fn meta_str<'a>(meta: &'a BTreeMap<String, MetaValue>, keys: &[&str]) -> Option<&'a str> {
    for &k in keys {
        if let Some(MetaValue::Str(s)) = meta.get(k) {
            if !s.trim().is_empty() {
                return Some(s.trim());
            }
        }
    }
    None
}

fn meta_score(meta: &BTreeMap<String, MetaValue>) -> i32 {
    match meta.get("score") {
        Some(MetaValue::Int(n)) => *n as i32,
        Some(MetaValue::Str(s)) => s.trim().parse::<i32>().unwrap_or(500),
        _ => 500,
    }
}

fn meta_attack_ids(meta: &BTreeMap<String, MetaValue>) -> Vec<String> {
    let Some(raw) = meta_str(meta, &["mitre_attack", "attack_id", "mitre_attck"]) else {
        return Vec::new();
    };
    raw.split(|c: char| c == ',' || c.is_whitespace() || c == ';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_uppercase())
        .collect()
}

#[async_trait]
impl GantryService for YaraScannerService {
    fn spec(&self) -> ServiceSpec {
        service_spec(
            SERVICE_NAME,
            SERVICE_VERSION,
            "Pure-Rust YARA rule engine scanning files against all deployed detection signatures.",
            "Antivirus",
            ServiceStage::Core,
            ".*",
            Some("empty|metadata/.*"),
            30,
            false,
            Vec::new(),
            vec![heuristic_def(
                SERVICE_NAME,
                "YARA-1",
                "YARA Signature Match",
                "File matched one or more deployed YARA detection signatures.",
                "*",
                500,
                Some(2000),
                &[],
            )],
        )
    }

    async fn execute(&self, req: &ServiceRequest) -> anyhow::Result<ServiceOutput> {
        let data = req.file_bytes.as_slice();
        if data.is_empty() {
            return Ok(ServiceOutput::default());
        }

        let signatures = req.signatures.deployed_signatures();
        let mut out = ResultBuilder::new();

        for sig in signatures {
            if sig.status != SignatureStatus::Deployed {
                continue;
            }
            if !sig.sig_type.is_empty() && !sig.sig_type.eq_ignore_ascii_case("yara") {
                continue;
            }

            let rules = match parse_yara_rules(&sig.data) {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!(signature = %sig.name, error = %e, "skipping malformed YARA signature");
                    continue;
                }
            };

            for rule in rules {
                match evaluate_rule(&rule, data) {
                    Ok(Some(hit)) => {
                        let score = meta_score(&hit.rule.meta);
                        let attack_ids = meta_attack_ids(&hit.rule.meta);
                        let attack_refs: Vec<&str> =
                            attack_ids.iter().map(String::as_str).collect();
                        let description = meta_str(&hit.rule.meta, &["description"])
                            .map(str::to_string)
                            .or_else(|| sig.description.clone())
                            .unwrap_or_else(|| format!("Matched YARA rule {}", hit.rule.name));

                        let sig_tag = format!("{}.{}", sig.source, hit.rule.name);
                        let mut sigs = BTreeMap::new();
                        sigs.insert(sig_tag.clone(), hit.matches.len().max(1) as u32);

                        let rows: Vec<YaraMatchRow> = hit
                            .matches
                            .iter()
                            .take(50)
                            .map(|m| YaraMatchRow {
                                identifier: m.id.clone(),
                                offset: format!("0x{:X}", m.offset),
                                length: m.length,
                                snippet: m.snippet.clone(),
                            })
                            .collect();

                        let mut sec = SectionBuilder::new(format!("YARA Match: {}", hit.rule.name))
                            .table(&rows)
                            .classification(sig.classification.clone())
                            .heuristic(section_heuristic(
                                "YARA-1",
                                "YARA Signature Match",
                                score,
                                &attack_refs,
                                sigs,
                                description,
                            ))
                            .tag("file.rule.yara", sig_tag);

                        let implant =
                            meta_str(&hit.rule.meta, &["implant", "malware_family", "family"])
                                .unwrap_or(&hit.rule.name);
                        sec = sec.tag("attribution.implant", implant.to_string());

                        out.add_section(sec);
                    }
                    Ok(None) => {}
                    Err(e) => {
                        tracing::warn!(rule = %rule.name, error = %e, "YARA rule evaluation failed");
                    }
                }
            }
        }

        Ok(out.build())
    }
}

fn make_builtin_sig(id: &str, name: &str, description: &str, data: &str) -> Signature {
    Signature {
        id: id.to_string(),
        signature_id: id.to_string(),
        name: name.to_string(),
        source: "gantry_builtin".to_string(),
        sig_type: "yara".to_string(),
        data: data.trim().to_string(),
        status: SignatureStatus::Deployed,
        classification: DEFAULT_CLASSIFICATION.to_string(),
        author: Some("Gantry Built-in Rules".to_string()),
        description: Some(description.to_string()),
        last_modified: Utc::now(),
        order: 1,
        stats: Stats::default(),
    }
}

/// 12 built-in high-signal YARA signatures shipped with Gantry.
pub fn default_signatures() -> Vec<Signature> {
    vec![
        make_builtin_sig(
            "gantry_eicar_test",
            "EICAR_Test_File",
            "Detects the standard 68-byte EICAR Anti-Virus Test File.",
            r#"
rule EICAR_Test_File : test eicar {
    meta:
        description = "Standard EICAR antivirus test string"
        author = "Gantry"
        score = 1000
        mitre_attack = "T1204"
        implant = "EICAR-Test-File"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*" ascii
    condition:
        $eicar and filesize < 1KB
}
"#,
        ),
        make_builtin_sig(
            "gantry_ps_download_cradle",
            "PowerShell_Download_Cradle",
            "Detects PowerShell in-memory download and execution cradles.",
            r#"
rule PowerShell_Download_Cradle : powershell downloader {
    meta:
        description = "PowerShell download cradle combining remote fetch with IEX/Invoke-Expression"
        author = "Gantry"
        score = 600
        mitre_attack = "T1059.001, T1105"
        implant = "PowerShell-Cradle"
    strings:
        $exec1 = "Invoke-Expression" nocase ascii wide
        $exec2 = "IEX" nocase ascii wide
        $dl1 = "DownloadString" nocase ascii wide
        $dl2 = "DownloadData" nocase ascii wide
        $dl3 = "Invoke-WebRequest" nocase ascii wide
        $dl4 = "Net.WebClient" nocase ascii wide
        $enc = "-EncodedCommand" nocase ascii wide
    condition:
        (any of ($exec*) and any of ($dl*)) or ($enc and any of ($dl*))
}
"#,
        ),
        make_builtin_sig(
            "gantry_reverse_shell",
            "Reverse_Shell_Patterns",
            "Detects common Bash, Netcat, Python, and PowerShell reverse shell commands.",
            r#"
rule Reverse_Shell_Patterns : shell c2 {
    meta:
        description = "Common interactive reverse shell one-liners and socket redirects"
        author = "Gantry"
        score = 750
        mitre_attack = "T1059.004, T1071"
        implant = "ReverseShell"
    strings:
        $bash_tcp = "/dev/tcp/" ascii
        $bash_i = "bash -i" ascii
        $nc_e = /nc(at)?\s+-[a-zA-Z]*e\s+\/bin\/(ba)?sh/ ascii
        $py_sock = "socket.connect" ascii
        $py_dup = "os.dup2" ascii
        $ps_tcp = "System.Net.Sockets.TCPClient" nocase ascii wide
    condition:
        ($bash_tcp and $bash_i) or $nc_e or ($py_sock and $py_dup) or $ps_tcp
}
"#,
        ),
        make_builtin_sig(
            "gantry_pe_injection",
            "Suspicious_PE_Injection_Strings",
            "Detects Windows PE binaries referencing classic process injection APIs.",
            r#"
rule Suspicious_PE_Injection_Strings : pe injection {
    meta:
        description = "Windows executable containing process injection API cluster"
        author = "Gantry"
        score = 700
        mitre_attack = "T1055"
        implant = "PE-ProcessInjector"
    strings:
        $mz = { 4D 5A }
        $a1 = "VirtualAllocEx" ascii
        $a2 = "WriteProcessMemory" ascii
        $a3 = "CreateRemoteThread" ascii
        $a4 = "NtUnmapViewOfSection" ascii
        $a5 = "QueueUserAPC" ascii
    condition:
        $mz and 2 of ($a*)
}
"#,
        ),
        make_builtin_sig(
            "gantry_office_macro_autoopen",
            "Office_Macro_AutoOpen",
            "Detects Office documents with AutoOpen/Document_Open macro execution triggers.",
            r#"
rule Office_Macro_AutoOpen : office macro {
    meta:
        description = "Office VBA macro with auto-execution trigger and shell invocation"
        author = "Gantry"
        score = 650
        mitre_attack = "T1566.001, T1059.005"
        implant = "Office-Macro-Dropper"
    strings:
        $auto1 = "AutoOpen" nocase ascii wide
        $auto2 = "Document_Open" nocase ascii wide
        $auto3 = "Workbook_Open" nocase ascii wide
        $auto4 = "Auto_Open" nocase ascii wide
        $exec1 = "WScript.Shell" nocase ascii wide
        $exec2 = "CreateObject" nocase ascii wide
        $exec3 = "Shell(" nocase ascii wide
        $exec4 = "powershell" nocase ascii wide
    condition:
        any of ($auto*) and any of ($exec*)
}
"#,
        ),
        make_builtin_sig(
            "gantry_webshell",
            "Webshell_PHP_ASP_JSP",
            "Detects PHP, ASP, and JSP web shells executing request parameters.",
            r#"
rule Webshell_PHP_ASP_JSP : webshell {
    meta:
        description = "Server-side PHP/ASP/JSP webshell command execution pattern"
        author = "Gantry"
        score = 800
        mitre_attack = "T1059, T1190"
        implant = "WebShell"
    strings:
        $php_tag = "<?php" nocase ascii
        $php_exec = /(eval|assert|system|shell_exec|passthru)\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)/ nocase ascii
        $jsp_exec = "Runtime.getRuntime().exec(" ascii
        $asp_exec = /eval\s*\(\s*Request\.(Item|Form|QueryString)/ nocase ascii
    condition:
        ($php_tag and $php_exec) or $jsp_exec or $asp_exec
}
"#,
        ),
        make_builtin_sig(
            "gantry_cred_dumper",
            "Credential_Dumper_Mimikatz_LSASS",
            "Detects Mimikatz and LSASS memory credential dumping indicators.",
            r#"
rule Credential_Dumper_Mimikatz_LSASS : credential_access {
    meta:
        description = "Mimikatz or LSASS memory credential dumper indicators"
        author = "Gantry"
        score = 900
        mitre_attack = "T1003.001"
        implant = "Mimikatz"
    strings:
        $m1 = "sekurlsa::logonpasswords" nocase ascii wide
        $m2 = "lsadump::sam" nocase ascii wide
        $m3 = "gentilkiwi" nocase ascii wide
        $m4 = "mimikatz" nocase ascii wide
        $dump = "MiniDumpWriteDump" ascii wide
        $lsass = "lsass.exe" nocase ascii wide
    condition:
        any of ($m*) or ($dump and $lsass)
}
"#,
        ),
        make_builtin_sig(
            "gantry_ransomware_note",
            "Ransomware_Note_Indicators",
            "Detects ransomware ransom demand notes referencing file encryption and crypto payment.",
            r#"
rule Ransomware_Note_Indicators : ransomware {
    meta:
        description = "Ransomware demand note indicating encrypted files and ransom payment instructions"
        author = "Gantry"
        score = 850
        mitre_attack = "T1486"
        implant = "Ransomware-Note"
    strings:
        $enc1 = "your files have been encrypted" nocase ascii wide
        $enc2 = "all your files are encrypted" nocase ascii wide
        $enc3 = "decrypt your files" nocase ascii wide
        $pay1 = "bitcoin" nocase ascii wide
        $pay2 = "tor browser" nocase ascii wide
        $pay3 = ".onion" nocase ascii wide
        $pay4 = "ransom" nocase ascii wide
    condition:
        any of ($enc*) and any of ($pay*)
}
"#,
        ),
        make_builtin_sig(
            "gantry_pdf_js",
            "Suspicious_PDF_JavaScript",
            "Detects PDF files combining embedded JavaScript with automatic execution triggers.",
            r#"
rule Suspicious_PDF_JavaScript : pdf javascript {
    meta:
        description = "PDF document with embedded JavaScript and automatic action trigger"
        author = "Gantry"
        score = 500
        mitre_attack = "T1204.002, T1059.007"
        implant = "PDF-ActiveContent"
    strings:
        $pdf = "%PDF-" ascii
        $js1 = "/JavaScript" ascii
        $js2 = "/JS" ascii
        $act1 = "/OpenAction" ascii
        $act2 = "/AA" ascii
        $act3 = "/Launch" ascii
    condition:
        $pdf and any of ($js*) and any of ($act*)
}
"#,
        ),
        make_builtin_sig(
            "gantry_encoded_bash_dropper",
            "Encoded_Bash_Dropper",
            "Detects encoded Bash droppers decoding Base64 or curling remote scripts into a shell.",
            r#"
rule Encoded_Bash_Dropper : linux dropper {
    meta:
        description = "Shell dropper piping remote download or base64-decoded payload into sh/bash"
        author = "Gantry"
        score = 600
        mitre_attack = "T1059.004, T1027"
        implant = "Bash-Dropper"
    strings:
        $b64_pipe = /base64\s+(-d|--decode)\s*\|\s*(ba)?sh/ ascii
        $curl_pipe = /(curl|wget)\s+[^\n|]{4,120}\|\s*(ba)?sh/ ascii
    condition:
        any of them
}
"#,
        ),
        make_builtin_sig(
            "gantry_html_smuggling",
            "HTML_Smuggling_Dropper",
            "Detects HTML smuggling scripts assembling binary blobs client-side.",
            r#"
rule HTML_Smuggling_Dropper : html smuggling {
    meta:
        description = "HTML smuggling combining atob() decoding with Blob/URL.createObjectURL delivery"
        author = "Gantry"
        score = 550
        mitre_attack = "T1027.006"
        implant = "HTML-Smuggler"
    strings:
        $atob = "atob(" ascii
        $blob = "new Blob(" ascii
        $u8 = "Uint8Array" ascii
        $url = "createObjectURL" ascii
    condition:
        $atob and ($blob or $u8) and $url
}
"#,
        ),
        make_builtin_sig(
            "gantry_amsi_etw_bypass",
            "Windows_AMSI_ETW_Bypass",
            "Detects PowerShell or binary AMSI/ETW defense evasion bypasses.",
            r#"
rule Windows_AMSI_ETW_Bypass : evasion amsi {
    meta:
        description = "AMSI or ETW patching/bypass indicator"
        author = "Gantry"
        score = 750
        mitre_attack = "T1562.001"
        implant = "AMSI-Bypass"
    strings:
        $a1 = "AmsiScanBuffer" ascii wide
        $a2 = "amsiInitFailed" nocase ascii wide
        $a3 = "System.Management.Automation.AmsiUtils" nocase ascii wide
        $e1 = "EtwEventWrite" ascii wide
    condition:
        any of ($a*) or $e1
}
"#,
        ),
    ]
}
