//! Strings of YARA rules: how they are written, and where they are in a file.
//!
//! Text and the fixed bytes of hex strings are looked for together, in one pass over the file. A hex
//! string is then checked around the place where its fixed bytes were found.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use aho_corasick::{AhoCorasick, MatchKind};
use base64::alphabet::Alphabet;
use base64::engine::{general_purpose::NO_PAD, GeneralPurpose};
use base64::Engine as _;
use regex::bytes::{Regex, RegexBuilder};

use crate::yara_condition::Matches;

const MAX_STRINGS_PER_RULE: usize = 512;
const MAX_STRING_LITERAL_BYTES: usize = 65_536;
const MAX_REGEXES_PER_RULE: usize = 32;
const MAX_HEX_TOKENS: usize = 1024;
const MAX_HEX_ALTERNATIVE_DEPTH: usize = 8;
/// A longer jump splits a hex string into parts that are looked for on their own.
const MAX_INLINE_JUMP: usize = 200;
/// How many places of one part of such a hex string are kept.
const MAX_PART_MATCHES: usize = 2_000_000;
const MAX_REGEX_SIZE_LIMIT: usize = 512 * 1024;
pub(crate) const MAX_TOTAL_REGEXES: usize = 256;
/// How much work one hex string may take in one file.
const MAX_HEX_STEPS: usize = 50_000_000;
/// How many bytes the matches of one pattern may cover, when each starts within the one before.
const MAX_OVERLAPPING_BYTES: usize = 64 * 1024 * 1024;
/// How often parts of the strings may turn up in one file: those that are still of interest, and all.
const MAX_CHECKED: usize = 20_000_000;
const MAX_EVENTS: usize = 100_000_000;
/// How long to look for strings in one file. The scan cannot be stopped from outside.
const MAX_TIME: Duration = Duration::from_secs(20);
/// After how many steps to look at the clock.
const CLOCK_INTERVAL: usize = 1 << 16;

/// One part of a YARA `{ ... }` string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HexToken {
    Byte(u8),
    /// `4?`, `??`, `~41`, and `~4?`: whether the bits in `mask` are, or are not, those of `value`.
    Masked {
        value: u8,
        mask: u8,
        negated: bool,
    },
    /// `[4-8]`, or `[4-]` without an end.
    Jump(usize, Option<usize>),
    /// `( 41 | 42 43 )`
    Either(Vec<Vec<HexToken>>),
}

/// The alphabet of a `base64` string, and whether the encoded text is ASCII, UTF-16, or both.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Base64Text {
    alphabet: String,
    ascii: bool,
    wide: bool,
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
        /// The keys that the text may be combined with.
        xor: Option<(u8, u8)>,
        base64: Option<Base64Text>,
    },
    Hex(Vec<HexToken>),
    Regex {
        pattern: String,
        nocase: bool,
        /// `/s`: a dot is any byte, and not only one that does not end a line.
        dot_all: bool,
        ascii: bool,
        wide: bool,
        fullword: bool,
    },
}

/// One `$id = ...` declaration in a YARA rule.
#[derive(Debug, Clone)]
pub struct YaraStringDef {
    pub id: String,
    pub kind: StringPatternKind,
    /// Counts for the condition but is not shown.
    pub private: bool,
}

// ---------- Reading ----------

pub(crate) fn next_char_len(s: &str, idx: usize) -> usize {
    s.get(idx..)
        .and_then(|tail| tail.chars().next())
        .map_or(1, char::len_utf8)
}

pub(crate) fn skip_ws(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() && bytes[*pos].is_ascii_whitespace() {
        *pos += 1;
    }
}

pub(crate) fn read_ident(s: &str, pos: &mut usize) -> Option<String> {
    let bytes = s.as_bytes();
    let start = *pos;
    while *pos < bytes.len() && (bytes[*pos].is_ascii_alphanumeric() || bytes[*pos] == b'_') {
        *pos += 1;
    }
    (*pos > start).then(|| s[start..*pos].to_string())
}

pub(crate) fn parse_quoted_bytes(src: &str, pos: &mut usize) -> Result<Vec<u8>, String> {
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
        if out.len() >= MAX_STRING_LITERAL_BYTES {
            return Err(format!(
                "string literal exceeds maximum length ({MAX_STRING_LITERAL_BYTES} bytes)"
            ));
        }
        *pos += 1;
        if b != b'\\' || *pos >= bytes.len() {
            out.push(b);
            continue;
        }
        let escape = bytes[*pos];
        *pos += 1;
        let hex = bytes.get(*pos..*pos + 2).and_then(hex_byte);
        out.push(match (escape, hex) {
            (b'n', _) => b'\n',
            (b'r', _) => b'\r',
            (b't', _) => b'\t',
            (b'x', Some(value)) => {
                *pos += 2;
                value
            }
            _ => escape,
        });
    }
    Err("unterminated string literal".to_string())
}

fn hex_byte(digits: &[u8]) -> Option<u8> {
    let digit = |b: u8| (b as char).to_digit(16);
    match digits {
        [high, low] => Some((digit(*high)? * 16 + digit(*low)?) as u8),
        _ => None,
    }
}

/// The modifiers after a string.
#[derive(Default)]
struct Modifiers {
    nocase: bool,
    ascii: bool,
    wide: bool,
    fullword: bool,
    private: bool,
    xor: Option<(u8, u8)>,
    base64: Option<Base64Text>,
}

impl Modifiers {
    fn read(src: &str, pos: &mut usize, id: &str) -> Result<Self, String> {
        let bytes = src.as_bytes();
        let mut found = Self::default();
        loop {
            skip_ws(bytes, pos);
            if *pos >= bytes.len() || bytes[*pos] == b'$' {
                return Ok(found);
            }
            let Some(word) = read_ident(src, pos) else {
                let next = src.get(*pos..).and_then(|rest| rest.chars().next());
                return Err(format!(
                    "unexpected '{}' after {id}",
                    next.unwrap_or_default()
                ));
            };
            match word.as_str() {
                "nocase" => found.nocase = true,
                "ascii" => found.ascii = true,
                "wide" => found.wide = true,
                "fullword" => found.fullword = true,
                "private" => found.private = true,
                "xor" => {
                    let range = Self::argument(src, pos, id)?;
                    let range = range.as_deref().map_or(Some((0, 255)), xor_range);
                    found.xor = Some(range.ok_or_else(|| format!("invalid xor range for {id}"))?);
                }
                "base64" | "base64wide" => {
                    let alphabet = match Self::argument(src, pos, id)? {
                        Some(quoted) => {
                            let bytes = parse_quoted_bytes(&quoted, &mut 0)?;
                            String::from_utf8(bytes).unwrap_or_default()
                        }
                        None => base64::alphabet::STANDARD.as_str().to_string(),
                    };
                    Alphabet::new(&alphabet)
                        .map_err(|_| format!("invalid base64 alphabet for {id}"))?;
                    let text = found.base64.get_or_insert(Base64Text {
                        alphabet: alphabet.clone(),
                        ascii: false,
                        wide: false,
                    });
                    if text.alphabet != alphabet {
                        return Err(format!("{id} has two base64 alphabets"));
                    }
                    text.ascii |= word == "base64";
                    text.wide |= word == "base64wide";
                }
                _ => return Err(format!("unknown modifier '{word}' for {id}")),
            }
        }
    }

    /// `(...)` directly after a modifier.
    fn argument(src: &str, pos: &mut usize, id: &str) -> Result<Option<String>, String> {
        let bytes = src.as_bytes();
        let mut at = *pos;
        skip_ws(bytes, &mut at);
        if bytes.get(at) != Some(&b'(') {
            return Ok(None);
        }
        at += 1;
        skip_ws(bytes, &mut at);
        let start = at;
        if bytes.get(at) == Some(&b'"') {
            parse_quoted_bytes(src, &mut at)?;
        }
        let end = src
            .get(at..)
            .and_then(|rest| rest.find(')'))
            .ok_or_else(|| format!("missing ')' after a modifier of {id}"))?;
        *pos = at + end + 1;
        Ok(Some(src[start..at + end].trim().to_string()))
    }
}

fn xor_range(text: &str) -> Option<(u8, u8)> {
    let key = |text: &str| {
        let text = text.trim();
        match text.strip_prefix("0x") {
            Some(hex) => u8::from_str_radix(hex, 16).ok(),
            None => text.parse().ok(),
        }
    };
    let (from, to) = match text.split_once('-') {
        Some((from, to)) => (key(from)?, key(to)?),
        None => (key(text)?, key(text)?),
    };
    (from <= to).then_some((from, to))
}

pub(crate) fn parse_strings_section(src: &str) -> Result<Vec<YaraStringDef>, String> {
    let mut defs: Vec<YaraStringDef> = Vec::new();
    let mut regexes = 0usize;
    let bytes = src.as_bytes();
    let mut pos = 0;

    loop {
        skip_ws(bytes, &mut pos);
        if pos >= bytes.len() {
            return Ok(defs);
        }
        if bytes[pos] != b'$' {
            let next = src[pos..].chars().next().unwrap_or_default();
            return Err(format!("unexpected '{next}' in the strings section"));
        }
        if defs.len() >= MAX_STRINGS_PER_RULE {
            return Err(format!(
                "rule exceeds maximum string count ({MAX_STRINGS_PER_RULE})"
            ));
        }
        pos += 1;
        let id = format!("${}", read_ident(src, &mut pos).unwrap_or_default());
        if id != "$" && defs.iter().any(|d| d.id == id) {
            return Err(format!("{id} is defined twice"));
        }
        skip_ws(bytes, &mut pos);
        if bytes.get(pos) != Some(&b'=') {
            return Err(format!("expected '=' after {id}"));
        }
        pos += 1;
        skip_ws(bytes, &mut pos);

        let (kind, private) = match bytes.get(pos) {
            Some(b'"') => {
                let text = parse_quoted_bytes(src, &mut pos)?;
                let m = Modifiers::read(src, &mut pos, &id)?;
                let kind = StringPatternKind::Text {
                    bytes: text,
                    nocase: m.nocase,
                    ascii: m.ascii || !m.wide,
                    wide: m.wide,
                    fullword: m.fullword,
                    xor: m.xor,
                    base64: m.base64,
                };
                (kind, m.private)
            }
            Some(b'{') => {
                let start = pos + 1;
                let end = src[start..]
                    .find('}')
                    .map(|o| start + o)
                    .ok_or_else(|| format!("unclosed '{{' in hex string {id}"))?;
                let tokens = parse_hex_pattern(&src[start..end])?;
                pos = end + 1;
                let m = Modifiers::read(src, &mut pos, &id)?;
                if m.nocase
                    || m.ascii
                    || m.wide
                    || m.fullword
                    || m.xor.is_some()
                    || m.base64.is_some()
                {
                    return Err(format!("hex string {id} can only be private"));
                }
                (StringPatternKind::Hex(tokens), m.private)
            }
            Some(b'/') => {
                pos += 1;
                let start = pos;
                while pos < bytes.len() && bytes[pos] != b'/' {
                    pos += if bytes[pos] == b'\\' && pos + 1 < bytes.len() {
                        1 + next_char_len(src, pos + 1)
                    } else {
                        next_char_len(src, pos)
                    };
                }
                if pos >= bytes.len() {
                    return Err(format!("unterminated regex in {id}"));
                }
                let pattern = src[start..pos].to_string();
                pos += 1;
                let flags_start = pos;
                while pos < bytes.len() && bytes[pos].is_ascii_alphabetic() {
                    pos += 1;
                }
                let flags = &src[flags_start..pos];
                if let Some(flag) = flags.chars().find(|c| !matches!(c, 'i' | 's')) {
                    return Err(format!("unknown regex flag '{flag}' for {id}"));
                }
                let m = Modifiers::read(src, &mut pos, &id)?;
                if m.xor.is_some() || m.base64.is_some() {
                    return Err(format!("regex {id} cannot be xor or base64"));
                }
                regexes += 1;
                if regexes > MAX_REGEXES_PER_RULE {
                    return Err(format!(
                        "rule exceeds maximum regex count ({MAX_REGEXES_PER_RULE})"
                    ));
                }
                let kind = StringPatternKind::Regex {
                    pattern,
                    nocase: m.nocase || flags.contains('i'),
                    dot_all: flags.contains('s'),
                    ascii: m.ascii || !m.wide,
                    wide: m.wide,
                    fullword: m.fullword,
                };
                (kind, m.private)
            }
            Some(_) => {
                let next = src[pos..].chars().next().unwrap_or_default();
                return Err(format!("unexpected string value starter '{next}' for {id}"));
            }
            None => {
                return Err(format!("unexpected end of strings section after {id}"));
            }
        };
        defs.push(YaraStringDef { id, kind, private });
    }
}

pub(crate) fn parse_hex_pattern(inner: &str) -> Result<Vec<HexToken>, String> {
    let mut count = 0;
    let mut rest = inner;
    let mut alternatives = hex_alternatives(&mut rest, 0, &mut count)?;
    if alternatives.len() != 1 {
        return Err("hex alternatives need parentheses".to_string());
    }
    let tokens = alternatives.remove(0);
    if matches!(tokens.first(), Some(HexToken::Jump(..)))
        || matches!(tokens.last(), Some(HexToken::Jump(..)))
    {
        return Err("hex string starts or ends with a jump".to_string());
    }
    Ok(tokens)
}

/// Read tokens up to the end or the `)` that closes this group, split at `|`.
fn hex_alternatives(
    rest: &mut &str,
    depth: usize,
    count: &mut usize,
) -> Result<Vec<Vec<HexToken>>, String> {
    if depth > MAX_HEX_ALTERNATIVE_DEPTH {
        return Err("hex alternatives are nested too deeply".to_string());
    }
    let mut alternatives = vec![Vec::new()];
    loop {
        *rest = rest.trim_start();
        let invalid = |rest: &str| {
            let preview: String = rest.chars().take(8).collect();
            format!("invalid hex token near '{preview}'")
        };
        let Some(first) = rest.bytes().next() else {
            return if depth == 0 {
                Ok(alternatives)
            } else {
                Err("missing ')' in hex pattern".to_string())
            };
        };
        *count += 1;
        if *count > MAX_HEX_TOKENS {
            return Err(format!(
                "hex pattern exceeds maximum token limit ({MAX_HEX_TOKENS})"
            ));
        }
        let token = match first {
            b')' if depth > 0 => {
                *rest = &rest[1..];
                if alternatives.iter().any(Vec::is_empty) {
                    return Err("empty alternative in hex pattern".to_string());
                }
                return Ok(alternatives);
            }
            b'|' => {
                *rest = &rest[1..];
                alternatives.push(Vec::new());
                continue;
            }
            b'(' => {
                *rest = &rest[1..];
                HexToken::Either(hex_alternatives(rest, depth + 1, count)?)
            }
            b'[' => {
                let end = rest
                    .find(']')
                    .ok_or_else(|| "unclosed '[' in hex pattern".to_string())?;
                let jump = hex_jump(&rest[1..end]).ok_or_else(|| invalid(rest))?;
                if depth > 0 && jump.1.is_none_or(|to| to > MAX_INLINE_JUMP) {
                    return Err("long jump inside a hex alternative".to_string());
                }
                *rest = &rest[end + 1..];
                HexToken::Jump(jump.0, jump.1)
            }
            _ => {
                let digits = rest.strip_prefix('~').unwrap_or(rest);
                let negated = digits.len() < rest.len();
                let nibble = |b: Option<u8>| match b? {
                    b'?' => Some((0, 0)),
                    b => Some(((b as char).to_digit(16)? as u8, 0xF)),
                };
                let mut digit_bytes = digits.bytes();
                let high = nibble(digit_bytes.next()).ok_or_else(|| invalid(rest))?;
                let low = nibble(digit_bytes.next()).ok_or_else(|| invalid(rest))?;
                let (value, mask) = (high.0 << 4 | low.0, high.1 << 4 | low.1);
                if negated && mask == 0 {
                    return Err("~?? in hex pattern matches nothing".to_string());
                }
                *rest = &digits[2..];
                if mask == 0xFF && !negated {
                    HexToken::Byte(value)
                } else {
                    HexToken::Masked {
                        value,
                        mask,
                        negated,
                    }
                }
            }
        };
        if let Some(tokens) = alternatives.last_mut() {
            tokens.push(token);
        }
    }
}

fn hex_jump(text: &str) -> Option<(usize, Option<usize>)> {
    let Some((from, to)) = text.split_once('-') else {
        let exactly = text.trim().parse().ok()?;
        return Some((exactly, Some(exactly)));
    };
    let from = match from.trim() {
        "" => 0,
        from => from.parse().ok()?,
    };
    let to = match to.trim() {
        "" => None,
        to => Some(to.parse().ok()?),
    };
    to.is_none_or(|to| from <= to).then_some((from, to))
}

// ---------- Regular expressions ----------

struct Translated {
    pattern: String,
    /// Has a `$`, which only matches at the end of the file.
    has_end: bool,
}

/// Write a YARA regular expression as one for the `regex` crate. That gives a meaning to more
/// escapes and to more characters inside brackets, so everything that is meant literally is written
/// as a number.
fn translate_regex(pattern: &str) -> Result<Translated, String> {
    let bytes = pattern.as_bytes();
    let mut out = String::with_capacity(bytes.len() * 2);
    let mut has_end = false;
    let literal = |out: &mut String, b: u8| {
        if b.is_ascii_alphanumeric() {
            out.push(b as char);
        } else {
            out.push_str(&format!("\\x{b:02x}"));
        }
    };
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => match bytes.get(i + 1) {
                None => return Err("ends with a backslash".to_string()),
                Some(c @ (b'w' | b'W' | b's' | b'S' | b'd' | b'D' | b'b' | b'B')) => {
                    out.push('\\');
                    out.push(*c as char);
                    i += 2;
                }
                Some(_) => literal(&mut out, escaped_byte(bytes, &mut i)?),
            },
            b'[' => {
                i += 1;
                out.push('[');
                if bytes.get(i) == Some(&b'^') {
                    out.push('^');
                    i += 1;
                }
                let start = i;
                loop {
                    match bytes.get(i) {
                        None => return Err("missing ]".to_string()),
                        Some(b']') if i > start => break,
                        Some(b'\\')
                            if matches!(
                                bytes.get(i + 1),
                                Some(b'w' | b'W' | b's' | b'S' | b'd' | b'D')
                            ) =>
                        {
                            out.push('\\');
                            out.push(bytes[i + 1] as char);
                            i += 2;
                        }
                        Some(_) => {
                            let from = class_byte(bytes, &mut i)?;
                            literal(&mut out, from);
                            let is_range = bytes.get(i) == Some(&b'-')
                                && bytes.get(i + 1).is_some_and(|b| *b != b']');
                            if is_range {
                                i += 1;
                                let to = class_byte(bytes, &mut i)?;
                                if to < from {
                                    return Err("bad character range".to_string());
                                }
                                out.push('-');
                                literal(&mut out, to);
                            }
                        }
                    }
                }
                out.push(']');
                i += 1;
            }
            b'{' => {
                let end = pattern[i..].find('}').map(|e| i + e);
                let inner = end.map(|end| &pattern[i + 1..end]);
                let is_quantifier = inner.is_some_and(|inner| {
                    let (from, to) = inner.split_once(',').unwrap_or((inner, "0"));
                    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
                    digits(from) && digits(to) && (inner.contains(',') || !from.is_empty())
                });
                match (inner, end) {
                    (Some(inner), Some(end)) if is_quantifier => {
                        let zero = if inner.starts_with(',') { "0" } else { "" };
                        out.push_str(&format!("{{{zero}{inner}}}"));
                        i = end + 1;
                    }
                    _ => {
                        literal(&mut out, b'{');
                        i += 1;
                    }
                }
            }
            c @ (b'.' | b'*' | b'+' | b'?' | b'|' | b'(' | b')' | b'^' | b'$') => {
                has_end |= c == b'$';
                out.push(c as char);
                i += 1;
            }
            c => {
                literal(&mut out, c);
                i += 1;
            }
        }
    }
    Ok(Translated {
        pattern: out,
        has_end,
    })
}

fn class_byte(bytes: &[u8], i: &mut usize) -> Result<u8, String> {
    match bytes.get(*i) {
        Some(b'\\') => escaped_byte(bytes, i),
        Some(b) => {
            *i += 1;
            Ok(*b)
        }
        None => Err("missing ]".to_string()),
    }
}

/// The byte that the escape at `i` stands for. A letter without a meaning stands for itself.
fn escaped_byte(bytes: &[u8], i: &mut usize) -> Result<u8, String> {
    let letter = *bytes.get(*i + 1).ok_or("ends with a backslash")?;
    *i += 2;
    Ok(match letter {
        b'n' => b'\n',
        b't' => b'\t',
        b'r' => b'\r',
        b'f' => 0x0C,
        b'a' => 0x07,
        b'x' => {
            let value = bytes.get(*i..*i + 2).and_then(hex_byte);
            *i += 2;
            value.ok_or("\\x needs two hex digits")?
        }
        other => other,
    })
}

#[derive(Debug)]
struct RegexString {
    regex: Regex,
    ascii: bool,
    wide: bool,
    fullword: bool,
    has_end: bool,
}

impl RegexString {
    fn new(
        pattern: &str,
        nocase: bool,
        dot_all: bool,
        ascii: bool,
        wide: bool,
        fullword: bool,
    ) -> Result<Self, String> {
        let translated = translate_regex(pattern)?;
        let regex = RegexBuilder::new(&translated.pattern)
            .case_insensitive(nocase)
            .dot_matches_new_line(dot_all)
            .unicode(false)
            .size_limit(MAX_REGEX_SIZE_LIMIT)
            .dfa_size_limit(MAX_REGEX_SIZE_LIMIT)
            .build()
            .map_err(|e| match e {
                regex::Error::CompiledTooBig(_) => "it is too large".to_string(),
                e => e.to_string().lines().last().unwrap_or("").to_string(),
            })?;
        Ok(Self {
            regex,
            ascii,
            wide,
            fullword,
            has_end: translated.has_end,
        })
    }

    /// Every place where a match starts, from `from` on, in a text that is or stands for the bytes of
    /// a file. Gives up when `effort` is used up.
    fn each_start(
        &self,
        text: &[u8],
        from: usize,
        effort: &mut Effort,
        mut keep: impl FnMut(usize, usize),
    ) {
        let mut at = from;
        while at < text.len() && !effort.is_used_up() {
            let Some(found) = self.regex.find_at(text, at) else {
                return;
            };
            let (start, end) = (found.start(), found.end());
            effort.add(end - start);
            if end > start && (!self.fullword || is_word(text, start, end, false)) {
                effort.matches += 1;
                keep(start, end);
            }
            at = start + 1;
            if self.fullword {
                // The next one cannot start inside this word.
                let is_letter = |at: usize| text[at - 1].is_ascii_alphanumeric();
                while at < text.len() && is_letter(at) {
                    at += 1;
                }
            }
        }
    }

    fn matches(&self, data: &[u8], limit: usize, deadline: Instant) -> Matches {
        let mut collected = Collected::new(limit);
        if self.ascii {
            let mut effort = Effort::new(limit, deadline);
            let mut hits = Vec::new();
            self.each_start(data, 0, &mut effort, |start, end| {
                hits.push((start, end - start));
            });
            collected.add(hits, effort.is_used_up());
        }
        if self.wide {
            for alignment in 0..2 {
                let mut effort = Effort::new(limit, deadline);
                let mut hits = Vec::new();
                for (start, text) in WideText::new(data, alignment) {
                    // Something that is not a letter goes before the text, because `^` only
                    // matches at the start of the file, and after it for the same reason.
                    let is_file_start = start == 0;
                    let is_file_end = start + text.len() * 2 == data.len();
                    let mut padded = Vec::with_capacity(text.len() + 2);
                    if !is_file_start {
                        padded.push(0xFF);
                    }
                    let first = padded.len();
                    padded.extend_from_slice(&text);
                    let end_of_text = padded.len();
                    if self.has_end && !is_file_end {
                        padded.push(0xFF);
                    }
                    self.each_start(&padded, first, &mut effort, |from, to| {
                        if to <= end_of_text {
                            hits.push((start + (from - first) * 2, (to - from) * 2));
                        }
                    });
                    if effort.is_used_up() {
                        break;
                    }
                }
                collected.add(hits, effort.is_used_up());
            }
        }
        collected.finish()
    }
}

/// How much is done for one pattern in one file.
struct Effort {
    matches: usize,
    limit: usize,
    covered: usize,
    deadline: Instant,
    is_late: bool,
}

impl Effort {
    fn new(limit: usize, deadline: Instant) -> Self {
        Self {
            matches: 0,
            limit,
            covered: 0,
            deadline,
            is_late: false,
        }
    }

    fn add(&mut self, bytes: usize) {
        self.covered += bytes;
        // How much was read to find a match is not known, so there is no other way than the clock.
        self.is_late |= Instant::now() > self.deadline;
    }

    fn is_used_up(&self) -> bool {
        self.matches >= self.limit || self.covered > MAX_OVERLAPPING_BYTES || self.is_late
    }
}

/// Runs of UTF-16 text with only Latin letters: every second byte is zero.
struct WideText<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> WideText<'a> {
    fn new(data: &'a [u8], alignment: usize) -> Self {
        Self {
            data,
            at: alignment,
        }
    }
}

impl Iterator for WideText<'_> {
    type Item = (usize, Vec<u8>);

    fn next(&mut self) -> Option<Self::Item> {
        let is_wide = |at: usize| self.data.get(at + 1) == Some(&0);
        while self.at + 1 < self.data.len() && !is_wide(self.at) {
            self.at += 2;
        }
        let start = self.at;
        let mut text = Vec::new();
        while self.at + 1 < self.data.len() && is_wide(self.at) {
            text.push(self.data[self.at]);
            self.at += 2;
        }
        (!text.is_empty()).then_some((start, text))
    }
}

// ---------- Hex strings ----------

#[derive(Debug)]
struct HexPart {
    tokens: Vec<HexToken>,
    /// The jump before this part.
    gap: (usize, Option<usize>),
}

/// A hex string, split at its long jumps.
#[derive(Debug)]
struct HexString {
    parts: Vec<HexPart>,
}

impl HexString {
    fn new(tokens: &[HexToken]) -> Self {
        let mut parts = vec![HexPart {
            tokens: Vec::new(),
            gap: (0, Some(0)),
        }];
        for token in tokens {
            match token {
                HexToken::Jump(from, to) if to.is_none_or(|to| to > MAX_INLINE_JUMP) => {
                    parts.push(HexPart {
                        tokens: Vec::new(),
                        gap: (*from, *to),
                    });
                }
                token => {
                    if let Some(part) = parts.last_mut() {
                        part.tokens.push(token.clone());
                    }
                }
            }
        }
        // Two jumps in a row are one.
        let mut merged: Vec<HexPart> = Vec::new();
        let mut waiting = (0, Some(0));
        for part in parts {
            let gap = (
                part.gap.0 + waiting.0,
                part.gap.1.zip(waiting.1).map(|(a, b)| a + b),
            );
            if part.tokens.is_empty() {
                waiting = gap;
            } else {
                waiting = (0, Some(0));
                merged.push(HexPart { gap, ..part });
            }
        }
        Self { parts: merged }
    }

    /// The longest run of fixed bytes at a fixed distance from the start of a part: the distance and
    /// the bytes. One byte over and over does not count. Files are full of zeros, for example.
    fn anchor(&self) -> Option<(usize, Vec<u8>)> {
        let mut best: Option<(usize, Vec<u8>)> = None;
        for part in &self.parts {
            let mut run: Vec<u8> = Vec::new();
            for (distance, token) in part.tokens.iter().enumerate() {
                match token {
                    HexToken::Byte(b) => {
                        run.push(*b);
                        let is_varied = run.iter().any(|b| *b != run[0]);
                        if is_varied && best.as_ref().is_none_or(|(_, b)| run.len() > b.len()) {
                            best = Some((distance + 1 - run.len(), run.clone()));
                        }
                    }
                    HexToken::Masked { .. } => run.clear(),
                    HexToken::Jump(..) | HexToken::Either(_) => break,
                }
            }
        }
        best
    }

    /// All matches of a string with several parts, found from the last part to the first.
    fn chain(&self, data: &[u8], limit: usize, deadline: Instant) -> Matches {
        // For the parts after the current one: where they can start, and where the match then ends.
        let mut following: Option<Vec<(u32, u32)>> = None;
        let mut is_cut = false;
        let mut is_later_part_cut = false;
        let mut steps = 0;
        for (index, part) in self.parts.iter().enumerate().rev() {
            let mut starts = Vec::new();
            let mut ends = Vec::new();
            for at in 0..data.len() {
                ends.clear();
                hex_ends(&part.tokens, data, at, &mut ends, &mut steps);
                let end = match &following {
                    None => ends.iter().min().map(|e| *e as u32),
                    Some(next) => {
                        let gap = self.parts[index + 1].gap;
                        ends.iter()
                            .filter_map(|e| {
                                let first = next.partition_point(|n| (n.0 as usize) < e + gap.0);
                                let next = next.get(first)?;
                                let is_near = gap.1.is_none_or(|max| next.0 as usize <= e + max);
                                is_near.then_some(next.1)
                            })
                            .min()
                    }
                };
                let most = if index == 0 { limit } else { MAX_PART_MATCHES };
                let is_late = at.is_multiple_of(CLOCK_INTERVAL) && Instant::now() > deadline;
                if (end.is_some() && starts.len() >= most) || steps > MAX_HEX_STEPS || is_late {
                    is_cut = true;
                    is_later_part_cut |= index > 0;
                    break;
                }
                starts.extend(end.map(|end| (at as u32, end)));
            }
            if starts.is_empty() && !is_cut {
                return Matches::default();
            }
            following = Some(starts);
        }
        let found: Vec<_> = following
            .unwrap_or_default()
            .into_iter()
            .map(|(start, end)| (start as usize, (end - start) as usize))
            .collect();
        let complete_to = is_cut.then(|| match found.last() {
            Some(last) if !is_later_part_cut => last.0,
            _ => 0,
        });
        Matches { found, complete_to }
    }
}

/// Whether `token` is a byte that is, or is not, at `at`. `None` for a jump or alternatives.
fn is_byte(token: &HexToken, data: &[u8], at: usize) -> Option<bool> {
    let found = data.get(at);
    match token {
        HexToken::Byte(b) => Some(found == Some(b)),
        HexToken::Masked {
            value,
            mask,
            negated,
        } => Some(found.is_some_and(|d| (d & mask == *value) != *negated)),
        HexToken::Jump(..) | HexToken::Either(_) => None,
    }
}

/// Where a match of `tokens` that starts at `at` can end, in order. `steps` counts the work.
fn hex_ends(
    tokens: &[HexToken],
    data: &[u8],
    mut at: usize,
    ends: &mut Vec<usize>,
    steps: &mut usize,
) {
    // Usually there is only one place to go on from.
    let mut rest = tokens;
    while let Some((token, after)) = rest.split_first() {
        match is_byte(token, data, at) {
            Some(true) => (at, rest) = (at + 1, after),
            Some(false) => return,
            None => break,
        }
    }
    let mut places = vec![at];
    for token in rest {
        let mut next: Vec<usize> = Vec::new();
        *steps += places.len();
        for &place in &places {
            match token {
                HexToken::Jump(from, to) => {
                    // The places are in order, so what was added already need not be added again.
                    let first = next.last().map_or(0, |last| last + 1).max(place + from);
                    let last = (place + to.unwrap_or(*from)).min(data.len());
                    *steps += (last + 1).saturating_sub(first);
                    next.extend(first..=last);
                }
                HexToken::Either(alternatives) => {
                    for alternative in alternatives {
                        hex_ends(alternative, data, place, &mut next, steps);
                    }
                }
                token => {
                    if is_byte(token, data, place) == Some(true) {
                        next.push(place + 1);
                    }
                }
            }
        }
        if matches!(token, HexToken::Either(_)) {
            next.sort_unstable();
            next.dedup();
        }
        if next.is_empty() {
            return;
        }
        places = next;
    }
    ends.append(&mut places);
}

// ---------- All strings of a set of rules ----------

/// What to do where a literal was found.
#[derive(Debug)]
struct Target {
    string: usize,
    exact: Vec<u8>,
    nocase: bool,
    check: Check,
}

#[derive(Debug, Clone, Copy)]
enum Check {
    Text {
        wide: bool,
        fullword: bool,
    },
    /// The literal is this far from the start of a hex string.
    Hex {
        distance: usize,
    },
    /// The literal is part of a hex string that is looked for in another way if it is there at all.
    Presence,
}

#[derive(Debug)]
struct XorTarget {
    string: usize,
    text: Vec<u8>,
    keys: (u8, u8),
    wide: bool,
    fullword: bool,
}

#[derive(Debug)]
enum Pattern {
    /// Found by its literals alone.
    Literals,
    Hex(HexString),
    /// A hex string without two fixed bytes next to each other.
    LooseHex(HexString),
    Regex(RegexString),
    /// One letter with `xor`.
    XorLetter {
        letter: u8,
        keys: (u8, u8),
        ascii: bool,
        wide: bool,
        fullword: bool,
    },
    Unusable,
}

/// The strings of all rules, ready to be looked for.
#[derive(Debug, Default)]
pub(crate) struct Patterns {
    patterns: Vec<(Pattern, usize)>,
    literal_ids: HashMap<Vec<u8>, usize>,
    literals: Vec<Vec<u8>>,
    targets: Vec<Vec<Target>>,
    automaton: Option<AhoCorasick>,
    xor_literals: Vec<Vec<u8>>,
    xor_targets: Vec<XorTarget>,
    xor_automaton: Option<AhoCorasick>,
    regexes: usize,
}

/// Puts together matches of one string that were found in different ways.
struct Collected {
    found: Vec<(usize, usize)>,
    complete_to: Option<usize>,
    limit: usize,
}

impl Collected {
    fn new(limit: usize) -> Self {
        Self {
            found: Vec::new(),
            complete_to: None,
            limit,
        }
    }

    /// `is_cut` says that there may be more after the last of these.
    fn add(&mut self, hits: Vec<(usize, usize)>, is_cut: bool) {
        if is_cut {
            let last = hits.last().map_or(0, |m| m.0);
            self.complete_to = Some(self.complete_to.map_or(last, |known| known.min(last)));
        }
        self.found.extend(hits);
    }

    /// In order, with only the longest where several start at the same place.
    fn finish(mut self) -> Matches {
        self.found
            .sort_unstable_by_key(|m| (m.0, std::cmp::Reverse(m.1)));
        self.found.dedup_by_key(|m| m.0);
        if self.found.len() > self.limit {
            self.found.truncate(self.limit);
            // They are found in the order in which they end, so a long one may be missing.
            let longest = self.found.iter().map(|m| m.1).max().unwrap_or(0);
            let last = self.found.last().map_or(0, |m| m.0);
            let last = (last + 1).saturating_sub(longest);
            self.complete_to = Some(self.complete_to.map_or(last, |known| known.min(last)));
        }
        Matches {
            found: self.found,
            complete_to: self.complete_to,
        }
    }
}

impl Patterns {
    pub(crate) fn len(&self) -> usize {
        self.patterns.len()
    }

    pub(crate) fn literal_count(&self) -> usize {
        self.literals.len()
    }

    pub(crate) fn regex_count(&self) -> usize {
        self.regexes
    }

    fn literal(&mut self, target: Target) {
        let key = target.exact.to_ascii_lowercase();
        let id = *self.literal_ids.entry(key).or_insert_with_key(|key| {
            self.literals.push(key.clone());
            self.targets.push(Vec::new());
            self.literals.len() - 1
        });
        self.targets[id].push(target);
    }

    /// Add a string, of which up to `limit` matches are kept, and return its number. If it cannot be
    /// used, it is never found, and the reason is returned too.
    pub(crate) fn add(&mut self, def: &YaraStringDef, limit: usize) -> (usize, Option<String>) {
        let string = self.patterns.len();
        let added = self.pattern(def, string);
        let (pattern, problem) = match added {
            Ok(pattern) => (pattern, None),
            Err(problem) => (Pattern::Unusable, Some(problem)),
        };
        self.patterns.push((pattern, limit));
        (string, problem)
    }

    fn pattern(&mut self, def: &YaraStringDef, string: usize) -> Result<Pattern, String> {
        match &def.kind {
            StringPatternKind::Text {
                bytes,
                nocase,
                ascii,
                wide,
                fullword,
                xor,
                base64,
            } => {
                if bytes.is_empty() {
                    return Err("it is empty".to_string());
                }
                let forms = [(*ascii, false), (*wide, true)]
                    .into_iter()
                    .filter(|(wanted, _)| *wanted)
                    .map(|(_, wide)| wide);
                if let Some(encoded) = base64 {
                    if *nocase || *fullword || xor.is_some() {
                        return Err(
                            "base64 cannot be combined with its other modifiers".to_string()
                        );
                    }
                    for is_wide in forms {
                        let text = if is_wide { widen(bytes) } else { bytes.clone() };
                        for literal in base64_forms(&text, encoded)? {
                            self.literal(Target {
                                string,
                                exact: literal,
                                nocase: false,
                                check: Check::Text {
                                    wide: false,
                                    fullword: false,
                                },
                            });
                        }
                    }
                    return Ok(Pattern::Literals);
                }
                if let Some(keys) = xor {
                    if *nocase {
                        return Err("xor cannot be combined with nocase".to_string());
                    }
                    if let [letter] = bytes.as_slice() {
                        return Ok(Pattern::XorLetter {
                            letter: *letter,
                            keys: *keys,
                            ascii: *ascii,
                            wide: *wide,
                            fullword: *fullword,
                        });
                    }
                    for is_wide in forms {
                        let text = if is_wide { widen(bytes) } else { bytes.clone() };
                        self.xor_literals.push(differences(&text));
                        self.xor_targets.push(XorTarget {
                            string,
                            text,
                            keys: *keys,
                            wide: is_wide,
                            fullword: *fullword,
                        });
                    }
                    return Ok(Pattern::Literals);
                }
                for is_wide in forms {
                    let exact = if is_wide { widen(bytes) } else { bytes.clone() };
                    self.literal(Target {
                        string,
                        exact,
                        nocase: *nocase,
                        check: Check::Text {
                            wide: is_wide,
                            fullword: *fullword,
                        },
                    });
                }
                Ok(Pattern::Literals)
            }
            StringPatternKind::Hex(tokens) => {
                let hex = HexString::new(tokens);
                if hex.parts.is_empty() {
                    return Err("it is empty".to_string());
                }
                let Some((distance, exact)) = hex.anchor() else {
                    return Ok(Pattern::LooseHex(hex));
                };
                let is_whole = hex.parts.len() == 1;
                self.literal(Target {
                    string,
                    exact,
                    nocase: false,
                    check: if is_whole {
                        Check::Hex { distance }
                    } else {
                        Check::Presence
                    },
                });
                Ok(Pattern::Hex(hex))
            }
            StringPatternKind::Regex {
                pattern,
                nocase,
                dot_all,
                ascii,
                wide,
                fullword,
            } => {
                if self.regexes >= MAX_TOTAL_REGEXES {
                    return Err(format!(
                        "there are more than {MAX_TOTAL_REGEXES} regular expressions"
                    ));
                }
                let regex = RegexString::new(pattern, *nocase, *dot_all, *ascii, *wide, *fullword)?;
                self.regexes += 1;
                Ok(Pattern::Regex(regex))
            }
        }
    }

    /// Call once after the last string was added.
    pub(crate) fn build(&mut self) -> Result<(), String> {
        let build = |literals: &[Vec<u8>], nocase: bool| {
            AhoCorasick::builder()
                .ascii_case_insensitive(nocase)
                .match_kind(MatchKind::Standard)
                .build(literals)
                .map_err(|e| format!("the strings cannot be looked for: {e}"))
        };
        if !self.literals.is_empty() {
            self.automaton = Some(build(&self.literals, true)?);
        }
        if !self.xor_literals.is_empty() {
            self.xor_automaton = Some(build(&self.xor_literals, false)?);
        }
        self.literal_ids = HashMap::new();
        Ok(())
    }

    /// Look for the strings for which `wanted` is true. Returns the matches of each, and whether
    /// there was enough time to look for all of them.
    pub(crate) fn find(&self, data: &[u8], wanted: impl Fn(usize) -> bool) -> (Vec<Matches>, bool) {
        let deadline = Instant::now() + MAX_TIME;
        let is_late =
            |step: usize| step.is_multiple_of(CLOCK_INTERVAL) && Instant::now() > deadline;
        let mut hits: Vec<Vec<(usize, usize)>> = vec![Vec::new(); self.patterns.len()];
        let mut is_present = vec![false; self.patterns.len()];
        let mut is_complete = true;

        if let Some(automaton) = &self.automaton {
            let mut is_done = vec![false; self.targets.len()];
            let mut left = self.targets.len();
            let mut ends = Vec::new();
            let mut checked = 0;
            let mut steps = vec![0; self.patterns.len()];
            for (events, m) in automaton.find_overlapping_iter(data).enumerate() {
                let id = m.pattern().as_usize();
                checked += usize::from(!is_done[id]);
                if events >= MAX_EVENTS || checked > MAX_CHECKED || is_late(events) {
                    is_complete = false;
                    break;
                }
                if is_done[id] {
                    continue;
                }
                let mut is_full = true;
                for target in &self.targets[id] {
                    let found = &mut hits[target.string];
                    // One more than is kept shows that some are missing.
                    if found.len() > self.patterns[target.string].1 {
                        continue;
                    }
                    is_full = false;
                    if !target.nocase && data[m.range()] != target.exact {
                        continue;
                    }
                    match target.check {
                        Check::Text { wide, fullword } => {
                            if !fullword || is_word(data, m.start(), m.end(), wide) {
                                found.push((m.start(), m.end() - m.start()));
                            }
                        }
                        Check::Hex { distance } => {
                            let Pattern::Hex(hex) = &self.patterns[target.string].0 else {
                                continue;
                            };
                            let Some(start) = m.start().checked_sub(distance) else {
                                continue;
                            };
                            let steps = &mut steps[target.string];
                            if *steps > MAX_HEX_STEPS {
                                is_complete = false;
                                continue;
                            }
                            ends.clear();
                            hex_ends(&hex.parts[0].tokens, data, start, &mut ends, steps);
                            if let Some(end) = ends.iter().min() {
                                found.push((start, end - start));
                            }
                        }
                        Check::Presence => is_present[target.string] = true,
                    }
                }
                if is_full {
                    is_done[id] = true;
                    left -= 1;
                    if left == 0 {
                        break;
                    }
                }
            }
        }

        if let Some(automaton) = &self.xor_automaton {
            let changes = differences(data);
            for (events, m) in automaton.find_overlapping_iter(&changes).enumerate() {
                if events >= MAX_EVENTS || is_late(events) {
                    is_complete = false;
                    break;
                }
                let target = &self.xor_targets[m.pattern().as_usize()];
                let found = &mut hits[target.string];
                let key = data[m.start()] ^ target.text[0];
                if found.len() > self.patterns[target.string].1
                    || !(target.keys.0..=target.keys.1).contains(&key)
                {
                    continue;
                }
                let end = m.start() + target.text.len();
                if !target.fullword || is_word(data, m.start(), end, target.wide) {
                    found.push((m.start(), target.text.len()));
                }
            }
        }

        let matches = self
            .patterns
            .iter()
            .zip(hits)
            .enumerate()
            .map(|(string, ((pattern, limit), mut found))| {
                if !wanted(string) {
                    return Matches::default();
                }
                match pattern {
                    Pattern::Regex(regex) => regex.matches(data, *limit, deadline),
                    Pattern::Hex(hex) if hex.parts.len() > 1 => {
                        if is_present[string] {
                            hex.chain(data, *limit, deadline)
                        } else {
                            Matches::default()
                        }
                    }
                    Pattern::LooseHex(hex) => hex.chain(data, *limit, deadline),
                    Pattern::XorLetter {
                        letter,
                        keys,
                        ascii,
                        wide,
                        fullword,
                    } => {
                        for (at, b) in data.iter().enumerate() {
                            let key = b ^ letter;
                            if !(keys.0..=keys.1).contains(&key) {
                                continue;
                            }
                            let is_wide = *wide && data.get(at + 1) == Some(&key);
                            let end = at + 1 + usize::from(is_wide);
                            if (is_wide || *ascii) && (!fullword || is_word(data, at, end, is_wide))
                            {
                                found.push((at, end - at));
                                if found.len() > *limit {
                                    break;
                                }
                            }
                        }
                        kept(found, *limit)
                    }
                    Pattern::Literals | Pattern::Hex(_) => kept(found, *limit),
                    Pattern::Unusable => Matches::default(),
                }
            })
            .collect();
        (matches, is_complete && Instant::now() <= deadline)
    }
}

fn kept(found: Vec<(usize, usize)>, limit: usize) -> Matches {
    let mut collected = Collected::new(limit);
    collected.add(found, false);
    collected.finish()
}

fn widen(text: &[u8]) -> Vec<u8> {
    text.iter().flat_map(|b| [*b, 0]).collect()
}

/// Each byte combined with the one after it. This does not depend on the key of an `xor` string.
fn differences(data: &[u8]) -> Vec<u8> {
    data.windows(2).map(|pair| pair[0] ^ pair[1]).collect()
}

/// Whether there is no letter or digit next to a match.
fn is_word(data: &[u8], start: usize, end: usize, wide: bool) -> bool {
    let is_letter = |at: usize| {
        let is_letter = data.get(at).is_some_and(u8::is_ascii_alphanumeric);
        is_letter && (!wide || data.get(at + 1) == Some(&0))
    };
    let before = start.checked_sub(1 + usize::from(wide));
    !before.is_some_and(is_letter) && !is_letter(end)
}

/// What `text` looks like in base64, for each of the three places where it can start. The characters
/// that depend on what is before or after it are left out.
fn base64_forms(text: &[u8], encoded: &Base64Text) -> Result<Vec<Vec<u8>>, String> {
    if text.len() < 3 {
        return Err("base64 needs at least three characters".to_string());
    }
    let alphabet = Alphabet::new(&encoded.alphabet).map_err(|e| e.to_string())?;
    let engine = GeneralPurpose::new(&alphabet, NO_PAD);
    let mut forms = Vec::new();
    for before in 0..3usize {
        let padded = [vec![0; before], text.to_vec()].concat();
        let all = engine.encode(&padded).into_bytes();
        // A character holds six bits: these begin or end in a byte that is not known.
        let skipped = (before * 8).div_ceil(6);
        let known = padded.len() * 8 / 6;
        let form = all[skipped..known].to_vec();
        if encoded.ascii {
            forms.push(form.clone());
        }
        if encoded.wide {
            forms.push(widen(&form));
        }
    }
    Ok(forms)
}
