//! Files written as text: into a web page or a drawing as `data:` addresses, or as the whole of a
//! text file, which is how they were once sent by email. Calendar entries and contacts can have them
//! too.

use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use base64::engine::DecodePaddingMode;
use base64::Engine;

/// Anything shorter is a spacer or an icon of a few dots.
const MIN_CHARS: usize = 16;
const MAX_FILES: usize = 1024;

const CONFIG: GeneralPurposeConfig = GeneralPurposeConfig::new()
    .with_decode_padding_mode(DecodePaddingMode::Indifferent)
    .with_decode_allow_trailing_bits(true);
const DECODER: GeneralPurpose = GeneralPurpose::new(&base64::alphabet::STANDARD, CONFIG);

/// The files in `text`, up to `max_bytes` in total. Fails if there are more.
pub fn data_uris(text: &str, max_bytes: usize) -> Result<Vec<Vec<u8>>, String> {
    // Decoding makes it shorter.
    let mut files: Vec<_> = whole_file(text).into_iter().collect();
    files.extend(attached_to_card(text).take(MAX_FILES));
    let mut total = files.iter().map(Vec::len).sum::<usize>();
    let bytes = text.as_bytes();
    let mut at = 0;
    while let Some(next) = bytes[at..]
        .windows(5)
        .position(|w| w.eq_ignore_ascii_case(b"data:"))
    {
        at += next + 5;
        // The type and its settings, up to a comma.
        let head = bytes[at..].iter().take(256);
        let head =
            head.take_while(|b| b.is_ascii_graphic() && !matches!(b, b',' | b'"' | b'\'' | b'<'));
        let head = &bytes[at..at + head.count()];
        if bytes.get(at + head.len()) != Some(&b',') {
            continue;
        }
        at += head.len() + 1;
        let is_base64 = head
            .rsplit(|&b| b == b';')
            .next()
            .is_some_and(|last| last.eq_ignore_ascii_case(b"base64"));
        let data = &bytes[at..];
        let len = data
            .iter()
            .take_while(|&&b| match b {
                b'"' | b'\'' | b'<' | b'>' | b')' | b'\\' => false,
                // Long ones can be broken over several lines.
                b if b.is_ascii_whitespace() => is_base64,
                _ => b.is_ascii(),
            })
            .count();
        let data = &data[..len];
        at += len;
        if len < MIN_CHARS {
            continue;
        }
        let plain = percent_decoded(data);
        let file = if is_base64 {
            let digits: Vec<u8> = plain
                .into_iter()
                .filter(|b| !b.is_ascii_whitespace())
                .collect();
            // What cannot be decoded is not shown by a browser either.
            let Ok(file) = DECODER.decode(digits) else {
                continue;
            };
            file
        } else {
            plain
        };
        total += file.len();
        if total > max_bytes || files.len() == MAX_FILES {
            return Err("it has more files written into it than can be read".to_string());
        }
        files.push(file);
    }
    Ok(files)
}

/// The file that all of `text` stands for, in Base64 or as `uuencode` writes it.
fn whole_file(text: &str) -> Option<Vec<u8>> {
    let text = text.trim();
    let (first, rest) = text.split_once('\n').unwrap_or((text, ""));
    if first.starts_with("begin-base64 ") {
        return decoded(rest.split("====").next()?);
    }
    if first.starts_with("begin ") {
        return Some(uudecoded(rest));
    }
    if text.len() < MIN_CHARS {
        return None;
    }
    // Any long word is Base64 too, and stands for nothing that makes sense.
    let file = decoded(text)?;
    let is_text = std::str::from_utf8(&file)
        .is_ok_and(|text| !text.chars().any(|c| c.is_control() && !c.is_whitespace()));
    (is_text || gantry_identify::identify_binary(&file).is_some()).then_some(file)
}

/// The files in the properties of a calendar (`ATTACH`) or a contact (`PHOTO`).
fn attached_to_card(text: &str) -> impl Iterator<Item = Vec<u8>> + '_ {
    let start = text.trim_start_matches(['\u{feff}', ' ', '\t', '\r', '\n']);
    let is_card = ["BEGIN:VCALENDAR", "BEGIN:VCARD"].iter().any(|begin| {
        let first = start.get(..begin.len());
        first.is_some_and(|first| first.eq_ignore_ascii_case(begin))
    });
    let mut lines = if is_card { text } else { "" }.lines().peekable();
    std::iter::from_fn(move || loop {
        let line = lines.next()?;
        let Some((settings, value)) = line.split_once(':') else {
            continue;
        };
        let settings = settings.to_ascii_uppercase();
        let is_base64 = settings
            .split(';')
            .any(|s| matches!(s, "ENCODING=B" | "ENCODING=BASE64" | "BASE64"));
        if !is_base64 {
            continue;
        }
        // It goes on for as long as there is nothing else.
        let mut digits = value.trim().to_string();
        let is_digits = |line: &&str| {
            let line = line.trim();
            !line.is_empty()
                && line
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
        };
        while let Some(more) = lines.next_if(is_digits) {
            digits.push_str(more.trim());
        }
        if let Some(file) = decoded(&digits) {
            return Some(file);
        }
    })
}

fn decoded(text: &str) -> Option<Vec<u8>> {
    let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    DECODER.decode(digits).ok()
}

/// Each line starts with how many bytes it stands for, and has four characters for every three.
fn uudecoded(text: &str) -> Vec<u8> {
    let value = |b: Option<&u8>| u32::from(b.map_or(0, |b| b.wrapping_sub(b' ') & 0x3F));
    let mut out = Vec::new();
    for line in text.lines().map(str::as_bytes) {
        let Some((_, digits)) = line.split_first().filter(|_| line != b"end") else {
            break;
        };
        let end = out.len() + value(line.first()) as usize;
        for group in digits.chunks(4) {
            let bits = (0..4).fold(0, |all, n| all << 6 | value(group.get(n)));
            out.extend(&bits.to_be_bytes()[1..]);
        }
        out.truncate(end);
    }
    out
}

fn percent_decoded(data: &[u8]) -> Vec<u8> {
    let digit = |b: Option<&u8>| b.and_then(|b| char::from(*b).to_digit(16));
    let mut out = Vec::with_capacity(data.len());
    let mut at = 0;
    while let Some(&byte) = data.get(at) {
        match (byte, digit(data.get(at + 1)), digit(data.get(at + 2))) {
            (b'%', Some(high), Some(low)) => {
                out.push((high << 4 | low) as u8);
                at += 3;
            }
            _ => {
                out.push(byte);
                at += 1;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_in_addresses_are_found() {
        let read = |text: &str| -> Vec<String> {
            let files = data_uris(text, 1000).unwrap().into_iter();
            files.map(|f| String::from_utf8(f).unwrap()).collect()
        };
        let svg = "<svg>SECRET</svg>";
        let page = r#"<img src="data:image/svg+xml;base64,PHN2Zz5TRUNS
            RVQ8L3N2Zz4="> url(DATA:image/svg+xml;charset=utf-8,%3Csvg%3ESECRET%3C%2Fsvg%3E)"#;
        assert_eq!(read(page), [svg, svg]);
        assert_eq!(read("data:;base64,PHN2Zz5TRUNSRVQ8L3N2Zz4"), [svg]);
        for text in [
            "the data: it is, in short, fine",
            "data:,",
            "data:x;base64,****************",
            "data:",
        ] {
            assert!(read(text).is_empty(), "{text}");
        }
        assert!(data_uris(page, 20).is_err());
    }

    #[test]
    fn a_text_file_that_stands_for_another_is_decoded() {
        let read = |text: &str| data_uris(text, 1000).unwrap();
        let whole = [b"Project plan\nSECRET\n".to_vec()];
        assert_eq!(read("UHJvamVjdCBwbGFuClNFQ1JFVAo=\n"), whole);
        assert_eq!(read("UHJvamVjdCBw\r\nbGFuClNFQ1JF\r\nVAo"), whole);
        assert_eq!(
            read("begin-base64 644 a.txt\nUHJvamVjdCBwbGFuClNFQ1JFVAo=\n====\n"),
            whole
        );
        assert_eq!(
            read("begin 644 a.txt\n44')O:F5C=\"!P;&%N\"E-%0U)%5`H`\n`\nend\n"),
            whole
        );
        for text in [
            "antidisestablishmentarianism",
            "Begin the day early.",
            "begin ",
            "c2hvcnQ=",
        ] {
            assert!(read(text).iter().all(Vec::is_empty), "{text}");
        }
    }
}
