//! The character sets that text files come in. Everything that cleans text works in UTF-8, so
//! other text is converted first, and what is released is always UTF-8.

use std::sync::OnceLock;

use regex::Regex;

/// Where a page or an XML file says what character set it is in.
const MAX_DECLARATION_BYTES: usize = 2048;

/// Convert text in UTF-16 or Windows-1252, and name the character set it was in.
///
/// Returns `None` for text that is already UTF-8, and for anything whose character set can only be
/// guessed at: read wrongly, it would be released as different text.
pub(crate) fn to_utf8(bytes: &[u8]) -> Option<(String, &'static str)> {
    let wide = |bytes: &[u8], is_little| decode_utf16_strict(bytes, is_little).ok();
    let (text, name) = if bytes.starts_with(&[0xFF, 0xFE, 0, 0]) {
        return None; // UTF-32
    } else if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        (wide(rest, true)?, "UTF-16")
    } else if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        (wide(rest, false)?, "UTF-16")
    } else if let Some(is_little) = detect_bomless_utf16(bytes) {
        (wide(bytes, is_little)?, "UTF-16")
    } else if std::str::from_utf8(bytes).is_err() && is_western(bytes) {
        let text = bytes.iter().map(|b| cp1252_char(*b)).collect();
        (text, "Windows-1252")
    } else {
        return None;
    };
    Some((declare_utf8(text), name))
}

/// Whether bytes that are not UTF-8 are Windows-1252 text. Its accented letters mostly stand alone
/// between plain ones. In Cyrillic, Greek and East Asian character sets they come in runs.
fn is_western(bytes: &[u8]) -> bool {
    let is_possible = |b: &u8| match b {
        0x20..=0x7E | b'\t' | b'\n' | b'\r' | 0x0C => true,
        0x81 | 0x8D | 0x8F | 0x90 | 0x9D => false,
        b => *b >= 0x80,
    };
    if !bytes.iter().all(is_possible) {
        return false;
    }
    let head = &bytes[..bytes.len().min(MAX_DECLARATION_BYTES)];
    let head: String = head.iter().map(|b| cp1252_char(*b)).collect();
    if declared(&head).is_some_and(|(_, name)| !is_western_name(name)) {
        return false;
    }
    let accented = bytes.iter().filter(|b| **b >= 0x80).count();
    let plain = bytes.iter().filter(|b| b.is_ascii_alphabetic()).count();
    let in_runs = bytes
        .windows(2)
        .filter(|pair| pair[0] >= 0x80 && pair[1] >= 0x80 && pair[0] != pair[1])
        .count();
    accented <= plain && in_runs * 4 <= accented
}

fn is_western_name(name: &str) -> bool {
    let known = [
        "windows-1252",
        "cp1252",
        "iso-8859-1",
        "latin1",
        "us-ascii",
        "ascii",
        // Pages often claim UTF-8 without being it.
        "utf-8",
        "utf8",
    ];
    known.iter().any(|k| name.eq_ignore_ascii_case(k))
}

/// The character set that markup says it is in, and where it says so.
fn declared(text: &str) -> Option<(std::ops::Range<usize>, &str)> {
    static DECLARED: OnceLock<Regex> = OnceLock::new();
    let declared = DECLARED.get_or_init(|| {
        Regex::new(r#"(?i)<(?:\?xml|meta)\s[^<>]*?(?:charset|encoding)\s*=\s*["']?\s*([\w.:-]+)"#)
            .expect("static regex")
    });
    let end = text.floor_char_boundary(MAX_DECLARATION_BYTES);
    let found = declared.captures(&text[..end])?.get(1)?;
    Some((found.range(), found.as_str()))
}

fn declare_utf8(mut text: String) -> String {
    if let Some((range, _)) = declared(&text) {
        text.replace_range(range, "utf-8");
    }
    text
}

/// Detect BOM-less UTF-16LE/BE text by checking whether NUL bytes dominate one byte parity.
/// Returns whether it is little-endian.
pub(crate) fn detect_bomless_utf16(bytes: &[u8]) -> Option<bool> {
    if bytes.len() < 4 || !bytes.len().is_multiple_of(2) || !bytes.contains(&0) {
        return None;
    }
    // `<?` and `<!`, as in XML 1.0, appendix F.1.
    if bytes.starts_with(b"<\0?\0") || bytes.starts_with(b"<\0!\0") {
        return Some(true);
    }
    if bytes.starts_with(b"\0<\0?") || bytes.starts_with(b"\0<\0!") {
        return Some(false);
    }
    let sample = bytes[..bytes.len().min(512) & !1].as_chunks::<2>().0;
    let even_nul = sample.iter().filter(|pair| pair[0] == 0).count();
    let odd_nul = sample.iter().filter(|pair| pair[1] == 0).count();
    let (most, few) = (sample.len() * 3, sample.len());
    if odd_nul * 4 >= most && even_nul * 4 < few {
        Some(true)
    } else if even_nul * 4 >= most && odd_nul * 4 < few {
        Some(false)
    } else {
        None
    }
}

/// Decode UTF-16 without a byte order mark, failing on anything that is not valid.
pub(crate) fn decode_utf16_strict(
    bytes: &[u8],
    little_endian: bool,
) -> Result<String, &'static str> {
    if !bytes.len().is_multiple_of(2) {
        return Err("odd byte length in UTF-16 text");
    }
    let unit = if little_endian {
        u16::from_le_bytes
    } else {
        u16::from_be_bytes
    };
    char::decode_utf16(bytes.as_chunks::<2>().0.iter().map(|pair| unit(*pair)))
        .collect::<Result<String, _>>()
        .map_err(|_| "invalid UTF-16 surrogate sequence")
}

/// Windows-1252 byte to character. Text labelled ISO-8859-1 is read the same way, as browsers and
/// mail programs do.
pub(crate) fn cp1252_char(b: u8) -> char {
    const HIGH: [char; 32] = [
        '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8d}', 'Ž',
        '\u{8f}', '\u{90}', '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\u{9d}',
        'ž', 'Ÿ',
    ];
    match b {
        0x80..=0x9F => HIGH[(b - 0x80) as usize],
        _ => b as char,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(text: &str, unit: fn(u16) -> [u8; 2]) -> Vec<u8> {
        text.encode_utf16().flat_map(unit).collect()
    }

    #[test]
    fn text_from_windows_programs_is_converted() {
        let text = "Café “résumé” – 5 €";
        let western: &[u8] = b"Caf\xE9 \x93r\xE9sum\xE9\x94 \x96 5 \x80";
        assert_eq!(to_utf8(western), Some((text.into(), "Windows-1252")));
        for unit in [u16::to_le_bytes, u16::to_be_bytes] {
            let marked = wide(&format!("\u{feff}{text}"), unit);
            assert_eq!(to_utf8(&marked), Some((text.into(), "UTF-16")));
            let plain = wide("Plain words", unit);
            assert_eq!(to_utf8(&plain), Some(("Plain words".into(), "UTF-16")));
        }
    }

    #[test]
    fn what_a_file_says_about_itself_stays_true() {
        for (from, to) in [
            (
                &b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><a>\xE9</a>"[..],
                "<?xml version=\"1.0\" encoding=\"utf-8\"?><a>é</a>",
            ),
            (
                b"<html><meta charset=windows-1252><p>caf\xE9</p>",
                "<html><meta charset=utf-8><p>café</p>",
            ),
        ] {
            assert_eq!(to_utf8(from).unwrap().0, to);
        }
        let xml = "<?xml version='1.0' encoding='utf-16'?><a>é</a>";
        let from = wide(&format!("\u{feff}{xml}"), u16::to_le_bytes);
        assert_eq!(to_utf8(&from).unwrap().0, xml.replace("utf-16", "utf-8"));
    }

    #[test]
    fn text_that_would_have_to_be_guessed_at_is_left_alone() {
        for (what, bytes) in [
            ("UTF-8", "Café".as_bytes()),
            ("ASCII", b"Plain"),
            ("nothing", b""),
            // "Привет, мир" and "こんにちは world".
            (
                "Windows-1251",
                b"\xCF\xF0\xE8\xE2\xE5\xF2, \xEC\xE8\xF0 and hello",
            ),
            (
                "Shift JIS",
                b"\x82\xB1\x82\xF1\x82\xC9\x82\xBF\x82\xCD hello world",
            ),
            (
                "a page in another character set",
                b"<html><meta charset=\"iso-8859-7\"><p>caf\xE9</p>",
            ),
            ("a program", b"MZ\x90\0\x03\0\0\0\x04"),
            ("control characters", b"caf\xE9 \x1b[31m"),
            ("UTF-32", b"\xFF\xFE\0\0a\0\0\0"),
            ("half a letter", b"\xFF\xFEa\0b"),
            ("half a pair", b"\xFF\xFE\x3D\xD8a\0"),
        ] {
            assert_eq!(to_utf8(bytes), None, "{what}");
        }
    }
}
