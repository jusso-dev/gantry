//! Text inside legacy Office files (`.doc`, `.xls`, `.ppt`) and Outlook messages (`.msg`).
//!
//! These formats keep text in binary streams, as 8-bit or UTF-16 characters. Finding every readable
//! run in either form is enough to look for markings and sensitive data, and does not depend on
//! understanding each format.

use std::borrow::Cow;
use std::io::{Cursor, Read};
use std::ops::Range;

use crate::cdr::decode_compressed_rtf;
use crate::drawings::read_drawing;
use crate::embedded::{ole10_native_file, powerpoint_objects, EmbeddedFile};
use crate::hidden_text::rtf_pieces;
use crate::office_pictures::{stored_pictures, workbook_pictures};
use crate::picture_text;
use crate::xls::workbook_text;

const MAGIC: &[u8] = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1";
/// Shorter runs are nearly always binary data that happens to look like letters.
const MIN_RUN: usize = 4;
/// The same for text with letters beyond Latin ones. Chinese and Japanese words are often this short.
const MIN_WIDE_RUN: usize = 2;
const MAX_STREAMS: usize = 4096;
/// The text of an Outlook message as compressed RTF.
const COMPRESSED_BODY: &str = "__substg1.0_1009";
/// A file attached to an Outlook message.
const ATTACHMENT: &str = "__substg1.0_3701";

/// One stream: its path in the file, its bytes, and the text found in it. Or a file that was
/// embedded in the document, unpacked from the stream that holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ole2Stream {
    pub path: String,
    pub bytes: Vec<u8>,
    pub text: String,
    /// Why some of the text could not be read, if so.
    pub unread: Option<String>,
    /// The name of an embedded file. Its text is not searched here, because it can have any format.
    pub embedded: Option<String>,
}

/// Read every stream of a legacy Office or Outlook file, up to `max_bytes` in total.
///
/// Returns `None` if `bytes` is not such a file, and an error if part of it cannot be read.
pub fn read_ole2(bytes: &[u8], max_bytes: usize) -> Option<Result<Vec<Ole2Stream>, String>> {
    bytes
        .starts_with(MAGIC)
        .then(|| read_streams(bytes, max_bytes))
}

fn read_streams(bytes: &[u8], max_bytes: usize) -> Result<Vec<Ole2Stream>, String> {
    let describe = |err: std::io::Error| format!("the file could not be read: {err}");
    let mut file = cfb::CompoundFile::open(Cursor::new(bytes)).map_err(describe)?;
    let paths: Vec<_> = file
        .walk()
        .filter(|entry| entry.is_stream())
        .map(|entry| entry.path().to_path_buf())
        .collect();
    if paths.len() > MAX_STREAMS {
        return Err(format!("it holds more than {MAX_STREAMS} streams"));
    }
    let mut streams = Vec::new();
    let mut remaining = max_bytes as u64;
    for path in paths {
        let mut content = Vec::new();
        file.open_stream(&path)
            .and_then(|stream| stream.take(remaining + 1).read_to_end(&mut content))
            .map_err(describe)?;
        if content.len() as u64 > remaining {
            return Err(format!("it holds more than {max_bytes} bytes"));
        }
        remaining -= content.len() as u64;
        let path = path.to_string_lossy().into_owned();
        let name = path.rsplit(['/', '\\']).next().unwrap_or(&path);
        let mut files = if name.eq_ignore_ascii_case("\u{1}Ole10Native") {
            // A copy of part of the stream, which is already counted.
            ole10_native_file(&content)?.into_iter().collect()
        } else if name.eq_ignore_ascii_case("PowerPoint Document") {
            let objects = powerpoint_objects(&content, remaining as usize)?;
            remaining -= objects.iter().map(|o| o.bytes.len() as u64).sum::<u64>();
            objects
        } else {
            Vec::new()
        };
        // Excel 95 calls it `Book`.
        let is_workbook =
            name.eq_ignore_ascii_case("Workbook") || name.eq_ignore_ascii_case("Book");
        let mut embedded = None;
        // Copies of parts of the stream, which are already counted.
        let pictures = if is_workbook {
            workbook_pictures(&content)
        } else {
            stored_pictures(&content)
        };
        // Pictures are full of what looks like short words.
        let mut not_text = pictures.places;
        if name.eq_ignore_ascii_case("\u{5}SummaryInformation") {
            not_text.extend(preview_picture(&content));
        }
        let (mut text, mut unread) = (readable_runs(&without(&content, &not_text)), None);
        files.extend(
            pictures
                .files
                .into_iter()
                .enumerate()
                .map(|(n, bytes)| EmbeddedFile {
                    name: format!("picture {}", n + 1),
                    bytes,
                }),
        );
        let is_picture = picture_text::is_picture(&content, "");
        if name.starts_with(ATTACHMENT) && (is_picture || read_drawing(&content).is_some()) {
            embedded = Some(name.to_string());
        }
        if is_workbook {
            match workbook_text(&content) {
                Ok(more) => text.push_str(&more),
                Err(reason) => unread = Some(reason),
            }
        }
        if name.starts_with(COMPRESSED_BODY) {
            let rtf = decode_compressed_rtf(&content, max_bytes);
            let rtf = rtf.ok_or("the text of a message is damaged")?;
            // Its letters, with and without what is between them.
            let source = encoding_rs::WINDOWS_1252.decode(&rtf).0;
            for piece in rtf_pieces(&source) {
                text.push_str(&piece.text);
            }
            text.push_str("\n\n");
            text.push_str(&source);
        }
        streams.push(Ole2Stream {
            text,
            unread,
            path: path.clone(),
            bytes: content,
            embedded,
        });
        for file in files {
            streams.push(Ole2Stream {
                path: format!("{path}/{}", file.name),
                bytes: file.bytes,
                text: String::new(),
                unread: None,
                embedded: Some(file.name),
            });
        }
    }
    Ok(streams)
}

/// The bytes outside of `places`, which are in order. Nothing from both sides of one runs together.
fn without<'a>(bytes: &'a [u8], places: &[Range<usize>]) -> Cow<'a, [u8]> {
    if places.is_empty() {
        return Cow::Borrowed(bytes);
    }
    let mut left = Vec::new();
    let mut at = 0;
    for place in places {
        left.extend(bytes.get(at..place.start).unwrap_or_default());
        // Keeps UTF-16 at the same offset, although both are looked at.
        left.extend([0; 4]);
        at = place.end;
    }
    left.extend(bytes.get(at..).unwrap_or_default());
    Cow::Owned(left)
}

/// Where a document's properties have the small picture of its first page (MS-OLEPS).
fn preview_picture(properties: &[u8]) -> Option<Range<usize>> {
    const PREVIEW: u32 = 17;
    const CLIPBOARD_DATA: u32 = 71;
    let number = |at: usize| {
        let bytes = properties.get(at..at.checked_add(4)?)?;
        Some(u32::from_le_bytes(bytes.try_into().ok()?))
    };
    let section = number(44)? as usize;
    let count = number(section.checked_add(4)?)?.min(1000) as usize;
    let entry = (0..count)
        .map(|n| section + 8 + n * 8)
        .find(|at| number(*at) == Some(PREVIEW))?;
    let value = section.checked_add(number(entry + 4)? as usize)?;
    let start = value.checked_add(8)?;
    let end = start.checked_add(number(value + 4)? as usize)?;
    (number(value)? == CLIPBOARD_DATA && end <= properties.len()).then_some(start..end)
}

/// Every run of printable characters, read as 8-bit text and as UTF-16.
pub(crate) fn readable_runs(bytes: &[u8]) -> String {
    let mut out = String::new();
    collect_runs(bytes.iter().map(|&b| Some(char::from(b))), &mut out);
    out + &wide_runs(bytes)
}

/// Every run of printable UTF-16 characters, starting at an even or an odd byte.
pub fn wide_runs(bytes: &[u8]) -> String {
    let mut out = String::new();
    for offset in 0..2 {
        let (units, _) = bytes.get(offset..).unwrap_or_default().as_chunks::<2>();
        let units = units.iter().map(|unit| u16::from_le_bytes(*unit));
        collect_runs(char::decode_utf16(units).map(Result::ok), &mut out);
    }
    out
}

/// [`wide_runs`] of data that is mostly not text, where almost any two bytes look like a letter.
/// It takes at least four letters of one alphabet in a row, or eight Chinese, Japanese, or Korean.
pub fn wide_runs_in_noise(bytes: &[u8]) -> String {
    let script = |unit: &[u8; 2]| match u16::from_le_bytes(*unit) {
        0x09 | 0x0A | 0x0D | 0x20..0x7F | 0xA0..0x600 | 0x2000..0x2070 => Some((0, 4)),
        unit @ 0x600..0x2000 => Some((unit >> 8, 4)),
        0x3000..0xA000 => Some((0x30, 8)),
        0xAC00..0xD7A4 => Some((0xAC, 8)),
        _ => None,
    };
    let mut out = String::new();
    for offset in 0..2 {
        let (units, _) = bytes.get(offset..).unwrap_or_default().as_chunks::<2>();
        for run in units.chunk_by(|a, b| script(a) == script(b)) {
            if script(&run[0]).is_some_and(|(_, least)| run.len() >= least) {
                let run = run.iter().map(|unit| u16::from_le_bytes(*unit));
                out.extend(char::decode_utf16(run).flatten());
                out.push('\n');
            }
        }
    }
    out
}

fn collect_runs(chars: impl Iterator<Item = Option<char>>, out: &mut String) {
    let mut run = String::new();
    let mut length = 0;
    let mut wide = false;
    for c in chars.chain([None]) {
        match c.filter(|c| !c.is_control() || matches!(c, '\t' | '\r' | '\n')) {
            Some(c) => {
                run.push(c);
                length += 1;
                wide |= c >= '\u{0250}' && c.is_alphabetic();
            }
            None => {
                if length >= MIN_RUN || (wide && length >= MIN_WIDE_RUN) {
                    out.push_str(&run);
                    out.push('\n');
                }
                run.clear();
                length = 0;
                wide = false;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn file(streams: &[(&str, &[u8])]) -> Vec<u8> {
        let mut file = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
        for (name, content) in streams {
            file.create_stream(name)
                .unwrap()
                .write_all(content)
                .unwrap();
        }
        file.flush().unwrap();
        file.into_inner().into_inner()
    }

    #[test]
    fn finds_eight_bit_and_utf16_text_at_either_offset() {
        let utf16: Vec<u8> = "SECRET plan"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        for content in [
            b"\x01\x02OFFICIAL SECRET plan\x00\x07".to_vec(),
            utf16.clone(),
            [&[0x05], utf16.as_slice()].concat(),
        ] {
            let streams = read_ole2(&file(&[("/WordDocument", &content)]), 1 << 20)
                .unwrap()
                .unwrap();
            assert!(streams[0].text.contains("SECRET plan"), "{streams:?}");
        }
    }

    #[test]
    fn pictures_are_not_read_as_text() {
        let picture = |content: &[u8]| {
            let mut record = [0x6E00u16.to_le_bytes(), 0xF01Eu16.to_le_bytes()].concat();
            record.extend((content.len() as u32 + 17).to_le_bytes());
            record.extend([1; 17]);
            [&record, content].concat()
        };
        let stream = [
            b"before \0".as_slice(),
            &picture(b"\x89PNG\x01noise\x02"),
            b"between\0",
            &picture(b"\x89PNG\x01noise\x02"),
            b"\0after",
        ]
        .concat();
        // One property, which is the preview: what it holds, its size, and the picture itself.
        let mut properties = vec![0; 44];
        for number in [48u32, 0, 1, 17, 16, 71, 9] {
            properties.extend(number.to_le_bytes());
        }
        properties.extend(b"\x03noise\0\0\0title");
        let file = file(&[
            ("/Pictures", &stream),
            ("/\u{5}SummaryInformation", &properties),
        ]);
        let streams = read_ole2(&file, 1 << 20).unwrap().unwrap();
        let text: String = streams.iter().map(|s| s.text.as_str()).collect();
        for shown in ["before", "between", "after", "title"] {
            assert!(text.contains(shown), "{shown}: {text}");
        }
        assert!(!text.contains("noise"), "{text}");
    }

    #[test]
    fn finds_text_in_other_scripts() {
        for word in ["СЕКРЕТ", "ΑΠΟΡΡΗΤΟ", "机密", "سري للغاية", "𠮷野家"]
        {
            let utf16: Vec<u8> = word.encode_utf16().flat_map(u16::to_le_bytes).collect();
            let content = [&[0x02, 0x00], utf16.as_slice(), &[0x01, 0x00]].concat();
            let streams = read_ole2(&file(&[("/WordDocument", &content)]), 1 << 20)
                .unwrap()
                .unwrap();
            assert!(streams[0].text.contains(word), "{word}: {streams:?}");
        }
    }

    #[test]
    fn refuses_what_it_cannot_read() {
        assert!(read_ole2(b"plain text", 10).is_none());
        assert!(read_ole2(&[MAGIC, &[0; 600]].concat(), 1 << 20)
            .unwrap()
            .is_err());
        assert!(read_ole2(&file(&[("/a", &[1; 100])]), 10).unwrap().is_err());
        let compressed = file(&[("/__substg1.0_10090102", b"LZFu")]);
        assert!(read_ole2(&compressed, 1 << 20).unwrap().is_err());

        // Neither can the text of a message inside it.
        let mut nested = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
        nested.create_storage("/inner").unwrap();
        for name in ["/__substg1.0_1000001F", "/inner/__substg1.0_10090102"] {
            let mut stream = nested.create_stream(name).unwrap();
            stream.write_all(b"text").unwrap();
        }
        nested.flush().unwrap();
        let nested = nested.into_inner().into_inner();
        assert!(read_ole2(&nested, 1 << 20).unwrap().is_err());
    }
}
