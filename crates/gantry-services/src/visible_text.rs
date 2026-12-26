//! Text as a reader sees it, for checks that look for words and numbers.
//!
//! `PROT<b>ECTED</b>` and `&#80;ROTECTED` both read as `PROTECTED` in a browser or mail program,
//! but searching the file itself finds neither.

use std::collections::HashMap;
use std::ops::Range;
use std::sync::OnceLock;

use regex::Regex;
use unicode_normalization::char::is_combining_mark;
use unicode_normalization::UnicodeNormalization;
use unicode_security::confusable_detection::skeleton;

use crate::text_looks::Look;

/// Elements that start a new line. The rest run on, so text either side of them forms one word.
pub(crate) const LINE_ELEMENTS: &[&str] = &[
    "address",
    "article",
    "aside",
    "blockquote",
    "body",
    "br",
    "caption",
    "center",
    "dd",
    "div",
    "dl",
    "dt",
    "fieldset",
    "figcaption",
    "figure",
    "footer",
    "form",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "head",
    "header",
    "hr",
    "html",
    "legend",
    "li",
    "main",
    "nav",
    "ol",
    "option",
    "p",
    "pre",
    "section",
    "select",
    "table",
    "tbody",
    "td",
    "textarea",
    "tfoot",
    "th",
    "thead",
    "title",
    "tr",
    "ul",
];

/// Elements that have no end tag, and nothing in them.
pub(crate) const VOID_ELEMENTS: [&str; 14] = [
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
    "track", "wbr",
];

/// Remove characters that take up no space, such as a zero-width space in the middle of a word.
/// These include NUL, which is every other byte of English text in UTF-16.
/// Returns `None` if there are none.
pub fn without_invisible_characters(text: &str) -> Option<String> {
    text.contains(is_invisible)
        .then(|| text.replace(is_invisible, ""))
}

/// Everything that Unicode says to show nothing for, and a few characters that show nothing anyway.
pub(crate) fn is_invisible(c: char) -> bool {
    matches!(c, '\0' | '\u{AD}' | '\u{34F}' | '\u{61C}' | '\u{115F}'..='\u{1160}'
        | '\u{17B4}'..='\u{17B5}' | '\u{180B}'..='\u{180F}' | '\u{200B}'..='\u{200F}'
        | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{3164}'
        | '\u{FE00}'..='\u{FE0F}' | '\u{FEFF}' | '\u{FFA0}' | '\u{FFF0}'..='\u{FFFB}'
        | '\u{1BCA0}'..='\u{1BCA3}' | '\u{1D173}'..='\u{1D17A}' | '\u{E0000}'..='\u{E0FFF}')
}

/// The byte that a variation selector stands for in a message. There are 256 of them.
fn selector_byte(c: char) -> Option<u8> {
    match c {
        '\u{FE00}'..='\u{FE0F}' => Some((c as u32 - 0xFE00) as u8),
        '\u{E0100}'..='\u{E01EF}' => Some((c as u32 - 0xE0100 + 16) as u8),
        _ => None,
    }
}

/// The message that characters nobody sees spell out, if there is one. Three ways to write one are
/// common: the tag characters, which are a second ASCII, a row of variation selectors with a byte
/// in each, and two zero-width characters as zeros and ones.
pub fn message_in_invisible_characters(text: &str) -> Option<String> {
    if text.is_ascii() || !text.contains(is_invisible) {
        return None;
    }
    let mut found: Vec<String> = Vec::new();
    let mut tags = String::new();
    // Single ones, scattered over the letters of a line.
    let mut scattered = String::new();
    let mut selectors: Vec<u8> = Vec::new();
    let mut zero_width: Vec<char> = Vec::new();
    let mut is_flag = false;
    // The end closes whatever is still open.
    for c in text.chars().chain(['\n']) {
        let is_zero_width =
            matches!(c, '\u{200B}'..='\u{200D}' | '\u{2060}'..='\u{2064}' | '\u{FEFF}');
        match c {
            // The flags of England, Scotland, and Wales are spelled with tags.
            '\u{1F3F4}' => is_flag = true,
            '\u{E007F}' => is_flag = false,
            '\u{E0020}'..='\u{E007E}' if is_flag => {}
            '\u{E0020}'..='\u{E007E}' => tags.extend(char::from_u32(c as u32 - 0xE0000)),
            _ => {
                is_flag = false;
                if tags.len() < 4 {
                    scattered.push_str(&tags);
                } else {
                    found.push(std::mem::take(&mut tags));
                }
                tags.clear();
                if c == '\n' {
                    let line = std::mem::take(&mut scattered);
                    found.extend(Some(line).filter(|line| line.len() >= 4));
                }
            }
        }
        if let Some(byte) = selector_byte(c) {
            selectors.push(byte);
        } else if !selectors.is_empty() {
            // An emoji has one.
            let bytes = std::mem::take(&mut selectors);
            if bytes.len() >= 4 {
                found.extend(readable(&bytes));
            }
        }
        if is_zero_width {
            zero_width.push(c);
        } else if !zero_width.is_empty() {
            found.extend(from_bits(&std::mem::take(&mut zero_width)));
        }
    }
    (!found.is_empty()).then(|| found.join("\n"))
}

/// Bytes as text, if they are most likely that.
fn readable(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let plain = text
        .chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'));
    (plain.count() * 10 >= text.chars().count() * 9).then(|| text.to_string())
}

fn from_bits(row: &[char]) -> Option<String> {
    let mut kinds: Vec<char> = Vec::new();
    for c in row {
        if !kinds.contains(c) {
            kinds.push(*c);
        }
    }
    // With a third one between the letters.
    let [zero, one, rest @ ..] = kinds.as_slice() else {
        return None;
    };
    if rest.len() > 1 {
        return None;
    }
    let bits: Vec<bool> = row
        .iter()
        .filter(|c| !rest.contains(c))
        .map(|c| c == one)
        .collect();
    if bits.len() < 16 || zero == one {
        return None;
    }
    [false, true].into_iter().find_map(|inverted| {
        let byte = |bits: &[bool; 8]| {
            let add = |value, bit: &bool| value << 1 | u8::from(*bit != inverted);
            bits.iter().fold(0u8, add)
        };
        let bytes: Vec<u8> = bits.as_chunks().0.iter().map(byte).collect();
        readable(&bytes).filter(|text| text.contains(|c: char| c.is_ascii_alphabetic()))
    })
}

/// Write letters that look like English ones as the English ones. Cyrillic and Greek have capitals
/// drawn just like P, O, T, and E, and there are wide, bold, and accented versions of every letter.
/// The result is only good for searching, because it garbles text that really is in another
/// alphabet. Returns `None` if there is nothing to change.
pub fn with_plain_letters(text: &str) -> Option<String> {
    if text.is_ascii() {
        return None;
    }
    let mut out = String::with_capacity(text.len());
    let mut changed = false;
    for c in text.chars() {
        if c.is_ascii() {
            out.push(c);
            continue;
        }
        // This splits accents from letters, and turns styled letters into plain ones.
        for part in c.nfkd().filter(|part| !is_combining_mark(*part)) {
            out.push(match english_lookalike(part) {
                // A capital I and a small l look the same. The letter before says which it is.
                Some('l')
                    if part.is_uppercase() || out.ends_with(|p: char| p.is_ascii_uppercase()) =>
                {
                    'I'
                }
                Some(plain) => plain,
                None => part,
            });
        }
        changed |= !out.ends_with(c);
    }
    changed.then_some(out)
}

/// The English letter or digit that `c` can be mistaken for, from the Unicode list of confusables.
fn english_lookalike(c: char) -> Option<char> {
    static LOOKALIKES: OnceLock<HashMap<char, char>> = OnceLock::new();
    if c.is_ascii() {
        return Some(c);
    }
    LOOKALIKES
        .get_or_init(|| {
            // Characters that look alike share a skeleton. Letters go last to win over digits.
            let plain: HashMap<String, char> = ('0'..='9')
                .chain('A'..='Z')
                .chain('a'..='z')
                .map(|letter| (skeleton(letter.encode_utf8(&mut [0; 4])).collect(), letter))
                .collect();
            ('\u{80}'..='\u{1FFFF}')
                .filter(|c| c.is_alphanumeric())
                .filter_map(|c| {
                    let looks: String = skeleton(c.encode_utf8(&mut [0; 4])).collect();
                    plain.get(&looks).map(|letter| (c, *letter))
                })
                .collect()
        })
        .get(&c)
        .copied()
}

/// The text a reader sees in a web page, HTML email, RTF document, or JSON file, or `None` if
/// `source` is plain text already. Some of `source` is left out, so search that as well.
pub fn displayed_text(source: &str) -> Option<String> {
    if source.trim_start().starts_with("{\\rtf") {
        let mut all = rtf_text(source, false);
        let shown = rtf_text(source, true);
        if shown != all {
            all.push('\n');
            all.push_str(&shown);
        }
        return Some(all);
    }
    // A web page shows `\u0050` as it stands, and a program reading JSON does not. The file does not
    // say which it is for, so give both readings.
    let shown = html_readings(source);
    let Some(unescaped) = without_unicode_escapes(source) else {
        return shown;
    };
    let shown_unescaped = html_readings(&unescaped);
    let readings = [shown, Some(unescaped), shown_unescaped];
    Some(
        readings
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join("\n"),
    )
}

/// Replace `\u0050` escapes, which JSON may use for any letter, with what they stand for. JSON can
/// hold more JSON as text, so this is repeated a few times. Returns `None` if there are none.
fn without_unicode_escapes(source: &str) -> Option<String> {
    const MAX_NESTING: usize = 4;
    let mut decoded: Option<String> = None;
    for _ in 0..MAX_NESTING {
        let text = decoded.as_deref().unwrap_or(source);
        if !text.contains("\\u") {
            break;
        }
        decoded = Some(decode_unicode_escapes(text));
    }
    decoded
}

fn decode_unicode_escapes(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut units: Vec<u16> = Vec::new();
    let mut rest = text;
    loop {
        let unit = rest
            .strip_prefix("\\u")
            .and_then(|r| r.get(..4))
            .filter(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()))
            .and_then(|digits| u16::from_str_radix(digits, 16).ok());
        if let Some(unit) = unit {
            units.push(unit);
            rest = &rest[6..];
            continue;
        }
        // Two escapes in a row can form one character, so decode a whole run at once.
        out.extend(char::decode_utf16(units.drain(..)).map(|c| c.unwrap_or('\u{FFFD}')));
        if let Some(after) = rest.strip_prefix("\\\\") {
            out.push('\\');
            rest = after;
            continue;
        }
        let Some(first) = rest.chars().next() else {
            return out;
        };
        let end = rest[first.len_utf8()..]
            .find('\\')
            .map_or(rest.len(), |at| at + first.len_utf8());
        out.push_str(&rest[..end]);
        rest = &rest[end..];
    }
}

/// RTF groups that hold data rather than text.
const RTF_DATA: &[&str] = &[
    "bkmkend",
    "bkmkstart",
    "blipuid",
    "colorschememapping",
    "colortbl",
    "datastore",
    "expandedcolortbl",
    "falt",
    "fontemb",
    "fonttbl",
    "generator",
    "latentstyles",
    "listoverridetable",
    "listtable",
    "objdata",
    "panose",
    "pict",
    "rsidtbl",
    "stylesheet",
    "themedata",
    "xmlnstbl",
];

/// RTF groups whose text stands apart from the text around them.
const RTF_SEPARATE: &[&str] = &[
    "annotation",
    "author",
    "category",
    "company",
    "doccomm",
    "footer",
    "footerf",
    "footerl",
    "footerr",
    "footnote",
    "header",
    "headerf",
    "headerl",
    "headerr",
    "keywords",
    "manager",
    "shptxt",
    "sn",
    "subject",
    "sv",
    "title",
];

/// The text of an RTF document. Formatting codes may appear anywhere, even inside a word:
/// `\b PROT\b0 ECTED`.
fn rtf_text(source: &str, leave_out_hidden: bool) -> String {
    let mut out = String::with_capacity(source.len() / 2);
    rtf_letters(source, |_, c, is_hidden| {
        if !(is_invisible(c) || leave_out_hidden && is_hidden) {
            out.push(c);
        }
    });
    out
}

/// Every character that an RTF document shows or hides: where it is, what it is, and whether it is
/// hidden. A break between lines or cells has no place, because the document falls apart without it,
/// and a character that only repeats the one before it is given as NUL.
pub(crate) fn rtf_letters(source: &str, mut visit: impl FnMut(Range<usize>, char, bool)) {
    #[derive(Clone, Copy)]
    struct Group {
        is_data: bool,
        look: Look,
        /// Whether it is for programs, or a remark that is not on the page.
        is_aside: bool,
        /// Whether a mark says that programs which do not know the next word pass over the group.
        is_optional: bool,
        /// What the paragraph is painted on.
        paragraph: Option<f32>,
        is_in_table: bool,
        is_separate: bool,
        /// How many characters after `\u` repeat it for programs that do not know Unicode.
        repeats: usize,
        font: i32,
    }
    let mut group = Group {
        is_data: false,
        look: Look::default(),
        is_aside: false,
        is_optional: false,
        paragraph: None,
        is_in_table: false,
        is_separate: false,
        repeats: 1,
        font: 0,
    };
    let colours = rtf_colours(source);
    let mut letters = RtfLetters::of(source);
    let colour = |number: Option<i32>| {
        let colour = usize::try_from(number.unwrap_or(0)).ok();
        colour.and_then(|n| colours.get(n)).copied().flatten()
    };
    // What the cells of the row are painted on, and which cell this is.
    let mut row: Vec<Option<f32>> = Vec::new();
    let (mut next_cell, mut cell) = (None, 0);
    let is_hidden = |group: &Group, row: &[Option<f32>], cell: usize| {
        let cell = row
            .get(cell)
            .copied()
            .flatten()
            .filter(|_| group.is_in_table);
        let ground = group.look.ground.or(group.paragraph).or(cell);
        group.is_aside || group.look.on(ground).is_unseen()
    };
    let mut outer = Vec::new();
    let mut to_skip = 0;
    let mut i = 0;
    while let Some(c) = source[i..].chars().next() {
        let start = i;
        i += c.len_utf8();
        let mut is_break = false;
        let shown = match c {
            '{' => {
                outer.push(group);
                group.is_separate = false;
                to_skip = 0;
                continue;
            }
            '}' => {
                if group.is_separate {
                    visit(i..i, '\n', false);
                }
                group = outer.pop().unwrap_or(group);
                to_skip = 0;
                continue;
            }
            '\r' | '\n' => continue,
            '\\' => {
                let Some(symbol) = source[i..].chars().next() else {
                    break;
                };
                if symbol.is_ascii_alphabetic() {
                    let (word, number, end) = rtf_control_word(source, i);
                    i = end;
                    let is_optional = std::mem::take(&mut group.is_optional);
                    if RTF_ASIDE.contains(&word) || is_optional && !RTF_SHOWN.contains(&word) {
                        group.is_aside = true;
                    } else if matches!(word, "shptxt" | "fldrslt") {
                        group.is_aside = false;
                    }
                    match word {
                        "par" | "line" | "sect" | "page" | "column" | "row" | "cell"
                        | "nestcell" | "nestrow" => {
                            is_break = true;
                            match word {
                                "cell" => cell += 1,
                                "row" => cell = 0,
                                _ => {}
                            }
                            '\n'
                        }
                        "tab" | "emspace" | "enspace" | "qmspace" => ' ',
                        "emdash" | "endash" => '-',
                        "lquote" | "rquote" => '\'',
                        "ldblquote" | "rdblquote" => '"',
                        "f" => {
                            group.font = number.unwrap_or(0);
                            continue;
                        }
                        "u" => {
                            to_skip = group.repeats;
                            let code = number.unwrap_or(0).rem_euclid(0x10000) as u32;
                            if !group.is_data {
                                let c = char::from_u32(code).unwrap_or('\0');
                                visit(start..i, c, is_hidden(&group, &row, cell));
                            }
                            continue;
                        }
                        "uc" => {
                            group.repeats = number.unwrap_or(1).clamp(0, 16) as usize;
                            continue;
                        }
                        "v" | "deleted" | "plain" | "cf" | "fs" | "highlight" | "cb"
                        | "chcbpat" | "cbpat" | "pard" | "intbl" | "trowd" | "clcbpat"
                        | "cellx" => {
                            let look = &mut group.look;
                            match word {
                                "v" | "deleted" => {
                                    look.is_marked_hidden = Some(number != Some(0));
                                }
                                "plain" => *look = Look::default(),
                                "cf" => look.lightness = colour(number),
                                "fs" => look.points = number.map(|half| half as f32 / 2.0),
                                "cbpat" => group.paragraph = colour(number),
                                "pard" => (group.paragraph, group.is_in_table) = (None, false),
                                "intbl" => group.is_in_table = true,
                                "trowd" => {
                                    row.clear();
                                    cell = 0;
                                }
                                "clcbpat" => next_cell = colour(number),
                                "cellx" => row.push(next_cell.take()),
                                _ => look.ground = colour(number),
                            }
                            continue;
                        }
                        "bin" => {
                            i = (i + number.unwrap_or(0).max(0) as usize).min(source.len());
                            while !source.is_char_boundary(i) {
                                i += 1;
                            }
                            continue;
                        }
                        _ => {
                            group.is_data |= RTF_DATA.binary_search(&word).is_ok();
                            if RTF_SEPARATE.binary_search(&word).is_ok() {
                                group.is_separate = true;
                                visit(i..i, '\n', false);
                            }
                            continue;
                        }
                    }
                } else {
                    i += symbol.len_utf8();
                    match symbol {
                        '\'' => {
                            let code = source
                                .get(i..i + 2)
                                .and_then(|hex| u8::from_str_radix(hex, 16).ok());
                            let Some(code) = code else { continue };
                            i += 2;
                            let Some(letter) = letters.read(code, group.font) else {
                                continue;
                            };
                            letter
                        }
                        '\r' | '\n' => '\n',
                        '*' => {
                            group.is_optional = true;
                            continue;
                        }
                        '~' => ' ',
                        '_' => '-',
                        '\\' | '{' | '}' => symbol,
                        _ => continue,
                    }
                }
            }
            other => other,
        };
        let is_repeated = to_skip > 0;
        to_skip -= usize::from(is_repeated);
        if !group.is_data {
            let shown = if is_repeated { '\0' } else { shown };
            let start = if is_break { i } else { start };
            visit(start..i, shown, is_hidden(&group, &row, cell));
        }
    }
}

/// The web page that Outlook wrapped in RTF (MS-OXRTFEX), or `None` if there is none. Tags are in groups
/// of their own, and what is only for programs that show the RTF is marked.
pub(crate) fn page_in_rtf(source: &str) -> Option<String> {
    #[derive(Clone, Copy, Default)]
    struct Group {
        is_tag: bool,
        is_for_rtf: bool,
        is_data: bool,
        is_optional: bool,
        repeats: usize,
        font: i32,
    }
    // It is among the first words.
    let head = source
        .char_indices()
        .nth(1_000)
        .map_or(source, |(end, _)| &source[..end]);
    if !head.contains("\\fromhtml") {
        return None;
    }
    let mut letters = RtfLetters::of(source);
    let mut out = String::new();
    let mut group = Group {
        repeats: 1,
        ..Group::default()
    };
    let (mut outer, mut to_skip, mut i) = (Vec::new(), 0, 0);
    while let Some(c) = source[i..].chars().next() {
        i += c.len_utf8();
        let mut text = None;
        match c {
            '{' => {
                outer.push(group);
                to_skip = 0;
                continue;
            }
            '}' => {
                group = outer.pop().unwrap_or(group);
                to_skip = 0;
                continue;
            }
            '\r' | '\n' => continue,
            '\\' => {
                let symbol = source[i..].chars().next()?;
                if !symbol.is_ascii_alphabetic() {
                    i += symbol.len_utf8();
                    match symbol {
                        '\'' => {
                            let code = source.get(i..i + 2);
                            let code = code.and_then(|hex| u8::from_str_radix(hex, 16).ok());
                            if let Some(code) = code {
                                i += 2;
                                text = letters.read(code, group.font);
                            }
                        }
                        '*' => group.is_optional = true,
                        '~' => text = Some('\u{A0}'),
                        '\\' | '{' | '}' => text = Some(symbol),
                        _ => {}
                    }
                } else {
                    let (word, number, end) = rtf_control_word(source, i);
                    i = end;
                    let is_optional = std::mem::take(&mut group.is_optional);
                    match word {
                        "htmltag" => group.is_tag = true,
                        "htmlrtf" => group.is_for_rtf = number != Some(0),
                        _ if is_optional => group.is_data = true,
                        "par" | "line" => text = Some('\n'),
                        "tab" => text = Some('\t'),
                        "emdash" => text = Some('\u{2014}'),
                        "endash" => text = Some('\u{2013}'),
                        "lquote" => text = Some('\u{2018}'),
                        "rquote" => text = Some('\u{2019}'),
                        "ldblquote" => text = Some('\u{201C}'),
                        "rdblquote" => text = Some('\u{201D}'),
                        "bullet" => text = Some('\u{2022}'),
                        "f" => group.font = number.unwrap_or(0),
                        "uc" => group.repeats = number.unwrap_or(1).clamp(0, 16) as usize,
                        "u" => {
                            let code = number.unwrap_or(0).rem_euclid(0x10000) as u32;
                            text = Some(char::from_u32(code).unwrap_or('\u{FFFD}'));
                            to_skip = group.repeats + 1;
                        }
                        "bin" => {
                            i = (i + number.unwrap_or(0).max(0) as usize).min(source.len());
                            while !source.is_char_boundary(i) {
                                i += 1;
                            }
                        }
                        _ => group.is_data |= RTF_DATA.binary_search(&word).is_ok(),
                    }
                }
            }
            other => text = Some(other),
        }
        let Some(text) = text else {
            continue;
        };
        // What follows a letter of Unicode repeats it for old programs.
        if to_skip > 0 {
            to_skip -= 1;
            if to_skip != group.repeats {
                continue;
            }
        }
        if group.is_tag || !(group.is_for_rtf || group.is_data) {
            out.push(text);
        }
    }
    Some(out)
}

/// Groups that nobody sees on the page.
const RTF_ASIDE: [&str; 14] = [
    "info",
    "annotation",
    "atnauthor",
    "atndate",
    "atnicn",
    "atnid",
    "atnparent",
    "atnref",
    "fldinst",
    "sn",
    "sv",
    "tc",
    "xe",
    "userprops",
];

/// Groups that can be passed over, and that programs show anyway.
const RTF_SHOWN: [&str; 6] = [
    "shpinst", "shprslt", "shptxt", "fldrslt", "footnote", "docvar",
];

/// Reads letters that are given as numbers, which mean something else in each code page.
struct RtfLetters {
    usual: &'static encoding_rs::Encoding,
    by_font: HashMap<i32, &'static encoding_rs::Encoding>,
    /// The first half of a letter that has two numbers.
    half: Option<u8>,
}

impl RtfLetters {
    fn of(source: &str) -> Self {
        let number = |text: &str| {
            let end = text
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(text.len());
            text[..end].parse::<i32>().ok()
        };
        let usual = source.split("\\ansicpg").nth(1).and_then(number);
        let page =
            |page: i32| encoding_rs::Encoding::for_label(format!("windows-{page}").as_bytes());
        let mut by_font = HashMap::new();
        for part in source
            .split("\\fcharset")
            .skip(1)
            .take(4096)
            .zip(source.split("\\fcharset"))
        {
            let (after, before) = part;
            let encoding = match number(after) {
                Some(128) => Some(encoding_rs::SHIFT_JIS),
                Some(129) => Some(encoding_rs::EUC_KR),
                Some(134) => Some(encoding_rs::GBK),
                Some(136) => Some(encoding_rs::BIG5),
                Some(161) => page(1253),
                Some(162) => page(1254),
                Some(163) => page(1258),
                Some(177) => page(1255),
                Some(178) => page(1256),
                Some(186) => page(1257),
                Some(204) => page(1251),
                Some(222) => page(874),
                Some(238) => page(1250),
                _ => None,
            };
            // `{\f1\fswiss\fcharset204 Arial;}`: the number of the font is the last one before.
            let from = before.rfind('{').map_or(0, |at| at + 1);
            let font = before[from..].split("\\f").skip(1).find_map(number);
            if let (Some(encoding), Some(font)) = (encoding, font) {
                by_font.insert(font, encoding);
            }
        }
        Self {
            usual: usual.and_then(page).unwrap_or(encoding_rs::WINDOWS_1252),
            by_font,
            half: None,
        }
    }

    /// `None` after the first half of a letter.
    fn read(&mut self, code: u8, font: i32) -> Option<char> {
        let encoding = self.by_font.get(&font).copied().unwrap_or(self.usual);
        let first = |bytes: &[u8]| {
            let (text, _, has_errors) = encoding.decode(bytes);
            text.chars().next().filter(|_| !has_errors)
        };
        if let Some(half) = self.half.take() {
            return first(&[half, code]).or(Some('\u{FFFD}'));
        }
        let letter = first(&[code]);
        if letter.is_none() && !encoding.is_single_byte() && code >= 0x81 {
            self.half = Some(code);
            return None;
        }
        letter.or(Some('\u{FFFD}'))
    }
}

/// How light the colours of an RTF document are, by their numbers. The first is what the reader uses
/// by itself.
fn rtf_colours(source: &str) -> Vec<Option<f32>> {
    let table = source.find("\\colortbl").map(|at| &source[at + 9..]);
    let table = table.and_then(|table| table.split('}').next());
    let entries = table.unwrap_or_default().split(';').take(1024);
    let part = |entry: &str, name: &str| {
        let digits = entry.split(name).nth(1)?;
        let end = digits.find(|c: char| !c.is_ascii_digit());
        digits[..end.unwrap_or(digits.len())].parse::<f32>().ok()
    };
    entries
        .map(|entry| {
            let red = part(entry, "\\red")?;
            let (green, blue) = (part(entry, "\\green")?, part(entry, "\\blue")?);
            Some((red * 0.299 + green * 0.587 + blue * 0.114) / 255.0)
        })
        .collect()
}

/// Read a control word such as `fs24 ` at `start`. Returns its name, its number, and where it ends,
/// which is after the one space that may follow.
fn rtf_control_word(source: &str, start: usize) -> (&str, Option<i32>, usize) {
    let rest = &source[start..];
    let name_len = rest
        .find(|c: char| !c.is_ascii_alphabetic())
        .unwrap_or(rest.len());
    let digits = &rest[name_len..];
    let sign = usize::from(digits.starts_with('-'));
    let digits_len = digits[sign..]
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(digits.len() - sign);
    let number_len = if digits_len == 0 {
        0
    } else {
        sign + digits_len
    };
    let number = digits[..number_len].parse().ok();
    let end = name_len + number_len;
    let space = usize::from(rest[end..].starts_with(' '));
    (&rest[..name_len], number, start + end + space)
}

/// The text of a web page or HTML email with its markup removed and character codes decoded.
/// Returns `None` if `source` has neither.
///
/// Attributes and comments are left out, so search `source` as well.
pub(crate) fn visible_html_text(source: &str, leave_out_hidden: bool) -> Option<String> {
    let bytes = source.as_bytes();
    let is_tag = |i: usize| {
        bytes
            .get(i + 1)
            .is_some_and(|&next| next.is_ascii_alphabetic() || matches!(next, b'/' | b'!' | b'?'))
    };
    let mut out = String::with_capacity(source.len());
    let mut changed = false;
    let mut i = 0;
    while let Some(next) = source[i..].find(['<', '&']) {
        out.push_str(&source[i..i + next]);
        i += next;
        if bytes[i] == b'&' {
            if let Some((decoded, len)) = character_reference(&source[i..]) {
                out.extend(decoded.filter(|&c| !is_invisible(c)));
                changed = true;
                i += len;
            } else {
                out.push('&');
                i += 1;
            }
            continue;
        }
        if !is_tag(i) {
            out.push('<');
            i += 1;
            continue;
        }
        changed = true;
        if source[i..].starts_with("<!--") {
            // `<!-->` is a complete comment.
            i = source[i + 2..]
                .find("-->")
                .map_or(source.len(), |end| i + 2 + end + 3);
            continue;
        }
        let name_start = if bytes[i + 1] == b'/' { i + 2 } else { i + 1 };
        let name_len = source[name_start..]
            .find(|c: char| !c.is_ascii_alphanumeric())
            .unwrap_or(source.len() - name_start);
        let name = source[name_start..name_start + name_len].to_ascii_lowercase();
        let closing = name_start == i + 2;
        let settings = name_start + name_len;
        i = tag_end(bytes, settings);
        if !closing && matches!(name.as_str(), "script" | "style") {
            i = find_closing(source, i, &name);
        } else if leave_out_hidden
            && !closing
            && !VOID_ELEMENTS.contains(&name.as_str())
            && is_hidden(&source[settings..i])
        {
            i = find_end_of_element(source, i, &name);
        } else if LINE_ELEMENTS.binary_search(&name.as_str()).is_ok() {
            out.push('\n');
        }
    }
    out.push_str(&source[i..]);
    changed.then_some(out)
}

/// The text of a web page, and a second time without what its own settings hide if there is any. A
/// word can be broken up with letters that nobody sees.
fn html_readings(source: &str) -> Option<String> {
    let mut all = visible_html_text(source, false)?;
    if let Some(shown) = visible_html_text(source, true).filter(|shown| *shown != all) {
        all.push('\n');
        all.push_str(&shown);
    }
    Some(all)
}

/// Whether the settings of an element hide it.
fn is_hidden(settings: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    settings.len() > 6
        && RE
            .get_or_init(|| {
                Regex::new(concat!(
                    r"(?i)display\s*:\s*none|visibility\s*:\s*(?:hidden|collapse)|mso-hide\s*:\s*all",
                    r"|(?:font-size|opacity)\s*:\s*0*\.?0+\s*(?:[a-z%;!}'\x22]|$)",
                    r"|^(?:[^'\x22]|'[^']*'|\x22[^\x22]*\x22)*\shidden(?:[\s=/>]|$)",
                ))
                .expect("hidden element regex")
            })
            .is_match(settings)
}

/// The position after the element that starts before `from`, counting others of the same name inside
/// it. An element that is not closed goes on to the end.
pub(crate) fn find_end_of_element(source: &str, from: usize, name: &str) -> usize {
    let bytes = source.as_bytes();
    let mut open = 1usize;
    let mut i = from;
    while let Some(next) = source[i..].find('<') {
        i += next + 1;
        let closing = bytes.get(i) == Some(&b'/');
        i += usize::from(closing);
        let is_same = bytes
            .get(i..i + name.len())
            .is_some_and(|tag| tag.eq_ignore_ascii_case(name.as_bytes()))
            && !bytes
                .get(i + name.len())
                .is_some_and(u8::is_ascii_alphanumeric);
        if !is_same {
            continue;
        }
        i = tag_end(bytes, i + name.len());
        open = if closing { open - 1 } else { open + 1 };
        if open == 0 {
            return i;
        }
    }
    source.len()
}

/// Where a tag ends, given a position after its name. `>` inside a quoted value does not end it.
pub(crate) fn tag_end(bytes: &[u8], mut i: usize) -> usize {
    let mut quote = None;
    while let Some(&b) = bytes.get(i) {
        i += 1;
        match quote {
            Some(open) if b == open => quote = None,
            Some(_) => {}
            // A quote only opens a value directly after `=`.
            None if matches!(b, b'"' | b'\'') => {
                let before = bytes[..i - 1]
                    .iter()
                    .rev()
                    .find(|b| !b.is_ascii_whitespace());
                if before == Some(&b'=') {
                    quote = Some(b);
                }
            }
            None if b == b'>' => break,
            None => {}
        }
    }
    i
}

/// The position of the `</name` that ends a script or style sheet, or the end of the text.
fn find_closing(source: &str, from: usize, name: &str) -> usize {
    let mut i = from;
    while let Some(next) = source[i..].find("</") {
        i += next;
        let after = source.as_bytes().get(i + 2..i + 2 + name.len());
        if after.is_some_and(|tag| tag.eq_ignore_ascii_case(name.as_bytes())) {
            return i;
        }
        i += 2;
    }
    source.len()
}

/// Decode the character reference at the start of `text`, returning it and its length.
pub(crate) fn character_reference(text: &str) -> Option<(impl Iterator<Item = char>, usize)> {
    /// Names a browser also accepts without the closing semicolon, even in the middle of a word.
    const WITHOUT_SEMICOLON: [(&str, char); 10] = [
        ("shy", '\u{200B}'),
        ("nbsp", ' '),
        ("amp", '&'),
        ("AMP", '&'),
        ("lt", '<'),
        ("LT", '<'),
        ("gt", '>'),
        ("GT", '>'),
        ("quot", '"'),
        ("QUOT", '"'),
    ];
    let body = &text[1..];
    // Some names stand for two characters.
    let decoded = |c: char, len: usize| Some((vec![c].into_iter(), len));
    if let Some(number) = body.strip_prefix('#') {
        let (digits, radix, prefix) = match number.strip_prefix(['x', 'X']) {
            Some(hex) => (hex, 16, 3),
            None => (number, 10, 2),
        };
        let len = digits
            .find(|c: char| !c.is_digit(radix))
            .unwrap_or(digits.len());
        let code = u32::from_str_radix(&digits[..len], radix).ok()?;
        let semicolon = usize::from(digits[len..].starts_with(';'));
        return decoded(char::from_u32(code)?, prefix + len + semicolon);
    }
    let len = body
        .find(|c: char| !c.is_ascii_alphanumeric())
        .unwrap_or(body.len());
    if !body[len..].starts_with(';') {
        let (name, c) = WITHOUT_SEMICOLON
            .iter()
            .find(|(name, _)| body.starts_with(name))?;
        return decoded(*c, name.len() + 1);
    }
    let c = match &body[..len] {
        "amp" | "AMP" => '&',
        "lt" | "LT" => '<',
        "gt" | "GT" => '>',
        "quot" | "QUOT" => '"',
        "apos" => '\'',
        "nbsp" | "NonBreakingSpace" | "ensp" | "emsp" | "thinsp" | "hairsp" | "numsp"
        | "puncsp" | "Tab" => ' ',
        "NewLine" => '\n',
        "shy" | "zwj" | "zwnj" | "lrm" | "rlm" | "ZeroWidthSpace" | "NoBreak" => '\u{200B}',
        "sol" => '/',
        "bsol" => '\\',
        "colon" => ':',
        "semi" => ';',
        "comma" => ',',
        "period" => '.',
        "equals" => '=',
        "lowbar" | "UnderBar" => '_',
        "hyphen" | "dash" | "ndash" | "mdash" => '-',
        "lpar" => '(',
        "rpar" => ')',
        "lsqb" | "lbrack" => '[',
        "rsqb" | "rbrack" => ']',
        "commat" => '@',
        "num" => '#',
        name => {
            let text = quick_xml::escape::resolve_html5_entity(name)?;
            return Some((text.chars().collect::<Vec<_>>().into_iter(), len + 2));
        }
    };
    decoded(c, len + 2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_elements_are_sorted_for_searching() {
        assert!(LINE_ELEMENTS.is_sorted());
        assert!(RTF_DATA.is_sorted());
        assert!(RTF_SEPARATE.is_sorted());
    }

    #[test]
    fn markup_and_character_codes_read_as_they_look() {
        for source in [
            "PROT<b>ECTED</b>",
            "<p><span class=\"a>b\">PRO</span><i>TECTED</i></p>",
            "PRO<!-- x > y -->TECTED",
            "PRO<style>b{}</style>TECTED",
            "PRO<script>if(a</b/)x</SCRIPT >TECTED",
            "PRO<wbr/>TECTED",
            "&#80;ROTECTED",
            "&#x50ROTECTED",
            "PRO&#8203;TECTED",
            "PRO&shy;TECTED",
            "PRO&shyTECTED",
            "PRO&NegativeThinSpace;TECTED",
            "PRO&NegativeMediumSpace;TECTED",
            "PRO&InvisibleComma;TECTED",
            "PRO<a title='&'>TECTED</a>",
            "PRO<b don't>TECTED",
        ] {
            let text = visible_html_text(source, false).expect(source);
            assert_eq!(text.trim(), "PROTECTED", "{source}");
        }
        assert_eq!(
            visible_html_text("<td>12</td><td>34</td>a&nbsp;b", false).unwrap(),
            "\n12\n\n34\na b"
        );
        for source in ["a < b & c", "AT&T", "I <3 you", ""] {
            assert_eq!(visible_html_text(source, false), None, "{source}");
        }
        for source in [
            "<", "&", "&#", "&#x", "<!--", "</", "<a", "<a b='", "<script>", "é<é&é",
        ] {
            let _ = visible_html_text(source, false);
        }
    }

    #[test]
    fn letters_that_a_document_hides_do_not_break_up_a_word() {
        for source in [
            "PRO<span style='font-size:0'>x</span>TECTED",
            "PRO<SPAN STYLE=\"color:red; Font-Size: 0px\">x<span>y</span>z</SPAN>TECTED",
            "PRO<i style=\"display : none\">x</i>TECTED",
            "PRO<b style='mso-hide:all'>x</b>TECTED",
            "PRO<b hidden>x</b>TECTED",
            "PRO<b class=\"a\" hidden=\"\">x</b>TECTED",
            "<i>PROTECTED</i><div style='visibility:hidden'>x",
            r"{\rtf1 PRO{\v x}TECTED}",
            r"{\rtf1 PRO\v x\v0 TECTED}",
        ] {
            let text = displayed_text(source).expect(source);
            assert!(text.contains("PROTECTED"), "{source}: {text}");
            assert!(text.contains('x'), "{source}: {text}");
        }
        for source in [
            "PRO<b style='font-size:0.9em'>x</b>TECTED",
            "PRO<b style='opacity:0.5'>x</b>TECTED",
            "PRO<b title='a hidden b'>x</b>TECTED",
            "PRO<b data-hidden=1>x</b>TECTED",
        ] {
            let text = displayed_text(source).expect(source);
            assert_eq!(text, "PROxTECTED", "{source}");
        }
        for source in ["<b hidden", "<b hidden><b hidden></b", "<b hidden></"] {
            let _ = displayed_text(source);
        }
    }

    #[test]
    fn json_escapes_read_as_the_letters_they_stand_for() {
        for source in [
            r#"{"a":"\u0050ROTECTED"}"#,
            r#"{"a":"\u0050\u0052OTECTED \ud83d\ude00"}"#,
            r#"{"a":"{\"b\":\"\\u0050ROTECTED\"}"}"#,
            r#"{"a":"\u003cb\u003ePRO\u003c/b\u003eTECTED"}"#,
            "{\"a\":1}\n{\"a\":\"\\u0050ROTECTED",
        ] {
            let text = displayed_text(source).expect(source);
            assert!(text.contains("PROTECTED"), "{source}: {text}");
        }
        assert_eq!(displayed_text(r#"{"a":"C:\\temp\n"}"#), None);
        // Neither reading may hide what the other shows.
        for source in [
            r"<p>\u003cscript\u003ePRO<b>TECTED</b>\u003c/script\u003e</p>",
            r#"{"a":"\u003cscript\u003e\u0050ROTECTED\u003c/script\u003e"}"#,
        ] {
            assert!(
                displayed_text(source).unwrap().contains("PROTECTED"),
                "{source}"
            );
        }
        for source in ["\\u", "\\u00", "\\u00é9", "\\ud83d", "\\", "\\\\u0050"] {
            let _ = displayed_text(source);
        }
    }

    #[test]
    fn rtf_reads_as_it_looks() {
        for source in [
            r"{\rtf1 PROTECTED}",
            r"{\rtf1\ansi{\fonttbl\f0 Sans;}\f0\b PROT\b0 ECTED\par}",
            r"{\rtf1 {\b PROT}{\i ECTED}}",
            r"{\rtf1 PROT\-EC\'54ED}",
            r"{\rtf1\uc1 P\u82?OTECTED}",
            r"{\rtf1\uc2 PR\u79\'4f\'4fTECTED}",
            r"{\rtf1{\*\shpinst{\sp{\sv PROTECTED}}}}",
            r"{\rtf1 {\pict 00PRO}PROTECTED}",
            "{\\rtf1 PROT\r\nECTED}",
        ] {
            let text = displayed_text(source).expect(source);
            assert_eq!(text.trim(), "PROTECTED", "{source}");
        }
        let header = displayed_text(r"{\rtf1{\header SECRET}Body\tab x\~y\cell z}").unwrap();
        assert_eq!(header, "\nSECRET\nBody x y\nz");
        for source in [
            r"{\rtf1\",
            r"{\rtf1\'",
            r"{\rtf1\u",
            r"{\rtf1\bin99 é",
            r"{\rtf1\'é}",
            r"}}{\rtf",
        ] {
            let _ = displayed_text(source);
        }
    }

    #[test]
    fn lookalike_letters_are_read_as_english() {
        for (disguised, plain) in [
            ("\u{420}ROT\u{415}CTED", "PROTECTED"),             // Cyrillic
            ("\u{405}\u{415}\u{421}R\u{415}\u{422}", "SECRET"), // Cyrillic
            ("S\u{395}CR\u{395}\u{3A4}", "SECRET"),             // Greek
            ("OFF\u{406}C\u{406}AL", "OFFICIAL"), // Cyrillic I, which is drawn like a small l
            ("OFF\u{399}C\u{399}AL", "OFFICIAL"), // Greek iota
            ("\u{FF33}\u{FF25}\u{FF23}\u{FF32}\u{FF25}\u{FF34}", "SECRET"), // full width
            (
                "\u{1D412}\u{1D404}\u{1D402}\u{1D411}\u{1D404}\u{1D413}",
                "SECRET",
            ), // mathematical bold
            ("S\u{C9}CR\u{118}T", "SECRET"),      // accents
            ("SE\u{301}CRET", "SECRET"),          // an accent as a character of its own
            ("4111 \u{FF11}\u{FF11}\u{FF11}\u{FF11}", "4111 1111"),
            ("s\u{435}cret pr\u{43E}j\u{435}ct", "secret project"),
        ] {
            assert_eq!(with_plain_letters(disguised).as_deref(), Some(plain));
        }
        assert_eq!(with_plain_letters("PROTECTED"), None);
        assert_eq!(
            with_plain_letters("\u{4FDD}\u{8B77}"),
            None,
            "nothing looks English"
        );
    }

    #[test]
    fn invisible_characters_are_removed() {
        assert_eq!(
            without_invisible_characters("PRO\u{200B}TEC\u{AD}TED").as_deref(),
            Some("PROTECTED")
        );
        assert_eq!(
            without_invisible_characters("P\0R\0O\0").as_deref(),
            Some("PRO")
        );
        assert_eq!(without_invisible_characters("PROTECTED"), None);
        for c in [
            '\u{E0001}',
            '\u{E0041}',
            '\u{E0101}',
            '\u{3164}',
            '\u{206A}',
            '\u{FFF9}',
        ] {
            let split = format!("PROT{c}ECTED");
            let whole = without_invisible_characters(&split);
            assert_eq!(whole.as_deref(), Some("PROTECTED"), "{c:?}");
        }
    }

    #[test]
    fn messages_in_invisible_characters_are_read() {
        let message = "SECRET plan";
        let tags: String = message
            .chars()
            .filter_map(|c| char::from_u32(c as u32 + 0xE0000))
            .collect();
        let selectors: String = message
            .bytes()
            .filter_map(|b| match u32::from(b) {
                b @ 0..=15 => char::from_u32(0xFE00 + b),
                b => char::from_u32(0xE0100 + b - 16),
            })
            .collect();
        let bits = |zero: char, one: char| -> String {
            let bits = message
                .bytes()
                .flat_map(|b| (0..8).rev().map(move |i| b >> i & 1));
            bits.map(|bit| if bit == 1 { one } else { zero }).collect()
        };
        for hidden in [
            &tags,
            &selectors,
            &bits('\u{200B}', '\u{200C}'),
            &bits('\u{2060}', '\u{200D}'),
        ] {
            let text = format!("See you on Friday \u{1F600}{hidden}. Bring a plate.");
            let found = message_in_invisible_characters(&text);
            assert_eq!(found.as_deref(), Some(message), "{text:?}");
        }
        let letters = "See you on Friday, bring a plate".chars();
        let scattered: String = letters
            .zip(tags.chars())
            .flat_map(|(a, b)| [a, b])
            .collect();
        let found = message_in_invisible_characters(&format!("{scattered}\n{scattered}\n"));
        assert_eq!(found, Some(format!("{message}\n{message}")));
        for ordinary in [
            "Plain text",
            "\u{FEFF}Marked as UTF-8",
            "\u{2764}\u{FE0F}\u{2764}\u{FE0F}\u{2764}\u{FE0F}\u{2764}\u{FE0F}",
            "\u{1F3F4}\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F} Scotland",
            "\u{645}\u{6CC}\u{200C}\u{62E}\u{648}\u{627}\u{647}\u{645}",
            &"\u{200B}".repeat(64),
        ] {
            assert_eq!(
                message_in_invisible_characters(ordinary),
                None,
                "{ordinary:?}"
            );
        }
    }
}
