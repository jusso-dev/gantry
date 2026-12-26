//! What is written in a PDF, whether or not a page shows it: the strings of its objects, and those in
//! the instructions that draw its pages.

use std::collections::{BTreeMap, HashSet};

use lopdf::{Dictionary, Document, Object, ObjectId};

/// More objects than this are not looked at. A file of 100 MB has a few million.
const MOST_OBJECTS: usize = 10_000_000;
const DEEPEST: usize = 64;

/// The text of a string, which is in UTF-16 if it starts with a mark for that.
fn decoded(bytes: &[u8]) -> String {
    let wide = |rest: &[u8], unit: fn([u8; 2]) -> u16| {
        let units: Vec<u16> = rest.as_chunks::<2>().0.iter().map(|&c| unit(c)).collect();
        String::from_utf16_lossy(&units)
    };
    match bytes {
        [0xFE, 0xFF, rest @ ..] => wide(rest, u16::from_be_bytes),
        [0xFF, 0xFE, rest @ ..] => wide(rest, u16::from_le_bytes),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

/// The strings of objects, up to a limit.
pub(crate) struct PdfStrings {
    pub(crate) text: String,
    /// Whether there was more than the limit allows.
    pub(crate) is_cut: bool,
    most: usize,
    seen: usize,
}

impl PdfStrings {
    pub(crate) fn new(most: usize) -> Self {
        Self {
            text: String::new(),
            is_cut: false,
            most,
            seen: 0,
        }
    }

    pub(crate) fn push(&mut self, text: &str) {
        let text = text.trim();
        if text.is_empty() {
            return;
        }
        let room = self.most.saturating_sub(self.text.len());
        self.is_cut |= text.len() > room;
        self.text.push_str(&text[..text.floor_char_boundary(room)]);
        self.text.push('\n');
    }

    pub(crate) fn add(&mut self, object: &Object, depth: usize) {
        if depth > DEEPEST || self.seen >= MOST_OBJECTS {
            self.is_cut = true;
            return;
        }
        self.seen += 1;
        match object {
            // Shorter ones are IDs and marks of formats.
            Object::String(bytes, _) if bytes.len() >= 4 => self.push(&decoded(bytes)),
            Object::Array(items) => items.iter().for_each(|item| self.add(item, depth + 1)),
            Object::Dictionary(dict) => self.add_values(dict, depth),
            Object::Stream(stream) => self.add_values(&stream.dict, depth),
            _ => {}
        }
    }

    fn add_values(&mut self, dict: &Dictionary, depth: usize) {
        for (_, value) in dict.iter() {
            self.add(value, depth + 1);
        }
    }
}

/// The streams that have the instructions to draw pages, and the forms and stamps on them.
pub(crate) fn drawing_streams(doc: &Document) -> HashSet<ObjectId> {
    let mut found = HashSet::new();
    for page in doc.get_pages().into_values() {
        found.extend(doc.get_page_contents(page));
    }
    for (id, object) in &doc.objects {
        if let Object::Stream(stream) = object {
            let subtype = stream.dict.get(b"Subtype").and_then(Object::as_name);
            if subtype.is_ok_and(|name| name == b"Form") {
                found.insert(*id);
            }
        }
    }
    found
}

/// The text in the strings and comments of drawing instructions, also of those that show nothing.
/// The parts of a word that is drawn letter by letter are put together.
pub fn strings_of_instructions(content: &[u8]) -> String {
    let mut out = String::new();
    let mut add = |bytes: &[u8], ends_line: bool| {
        let text = decoded(bytes);
        let printable = text.chars().filter(|c| !c.is_control());
        let before = out.len();
        out.extend(printable);
        if ends_line && out.len() > before {
            out.push('\n');
        }
    };
    let mut is_in_array = false;
    let mut at = 0;
    while let Some(&byte) = content.get(at) {
        at += 1;
        match byte {
            b'[' => is_in_array = true,
            b']' => {
                is_in_array = false;
                add(b" ", true);
            }
            b'%' => {
                let rest = &content[at..];
                let end = rest.iter().position(|b| matches!(b, b'\r' | b'\n'));
                let end = end.unwrap_or(rest.len());
                add(&rest[..end], true);
                at += end;
            }
            b'(' => {
                let (string, length) = literal(&content[at..]);
                add(&string, !is_in_array);
                at += length;
            }
            b'<' if content.get(at) == Some(&b'<') => at += 1,
            b'<' => {
                let rest = &content[at..];
                let end = rest.iter().position(|&b| b == b'>').unwrap_or(rest.len());
                let digits = rest[..end]
                    .iter()
                    .filter_map(|&b| char::from(b).to_digit(16));
                let digits: Vec<u8> = digits.map(|digit| digit as u8).collect();
                let bytes: Vec<u8> = digits
                    .chunks(2)
                    .map(|pair| pair[0] << 4 | pair.get(1).unwrap_or(&0))
                    .collect();
                add(&bytes, !is_in_array);
                at += (end + 1).min(rest.len());
            }
            _ => {}
        }
    }
    out
}

/// A string in brackets, without the first of them, and how long it is with the last.
fn literal(content: &[u8]) -> (Vec<u8>, usize) {
    let mut string = Vec::new();
    let mut open = 1;
    let mut at = 0;
    while let Some(&byte) = content.get(at) {
        at += 1;
        match byte {
            b'(' => open += 1,
            b')' => {
                open -= 1;
                if open == 0 {
                    break;
                }
            }
            b'\\' => {
                let Some(&escaped) = content.get(at) else {
                    break;
                };
                at += 1;
                match escaped {
                    b'0'..=b'7' => {
                        let mut value = u32::from(escaped - b'0');
                        for _ in 0..2 {
                            let Some(digit @ b'0'..=b'7') = content.get(at) else {
                                break;
                            };
                            value = value * 8 + u32::from(digit - b'0');
                            at += 1;
                        }
                        string.push(value as u8);
                    }
                    // The string goes on in the next line.
                    b'\r' | b'\n' => {
                        if escaped == b'\r' && content.get(at) == Some(&b'\n') {
                            at += 1;
                        }
                    }
                    b'n' | b'r' | b't' | b'b' | b'f' => string.push(b' '),
                    _ => string.push(escaped),
                }
                continue;
            }
            _ => {}
        }
        string.push(byte);
    }
    (string, at)
}

/// IDs of streams whose decoded bytes are PDF syntax or binary rather than document text,
/// established from their document role rather than from keys they carry:
/// - embedded font programs: streams referenced from a `/FontDescriptor`'s
///   `/FontFile`, `/FontFile2` or `/FontFile3` entry;
/// - image XObjects: `/Type /XObject` (or untyped) streams with `/Subtype /Image`;
/// - cross-reference streams (`/Type /XRef`);
/// - object streams (`/Type /ObjStm`), but only when every object the xref table places
///   in them was loaded into `doc.objects`, so their members are walked for strings.
///
/// Printable runs from these streams are integer arrays (glyph widths, offsets) that
/// spuriously satisfy checksum-validated ID rules such as `123 456 782`-formatted TFNs.
/// Anything not positively identified (metadata, attachments, content) is still scanned.
pub fn streams_without_text(doc: &Document) -> HashSet<ObjectId> {
    let mut ids = HashSet::new();
    let name_of = |d: &Dictionary, key: &[u8]| -> Option<Vec<u8>> {
        d.get(key)
            .ok()
            .and_then(|o| o.as_name().ok())
            .map(|n| n.to_vec())
    };

    // Objects the xref table says live in each object stream.
    let mut objstm_members: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for (num, entry) in &doc.reference_table.entries {
        if let lopdf::xref::XrefEntry::Compressed { container, .. } = entry {
            objstm_members.entry(*container).or_default().push(*num);
        }
    }

    for (id, obj) in &doc.objects {
        match obj {
            Object::Stream(stream) => {
                let ty = name_of(&stream.dict, b"Type");
                let subtype = name_of(&stream.dict, b"Subtype");
                let is_image = subtype.as_deref() == Some(b"Image".as_slice())
                    && matches!(ty.as_deref(), None | Some(b"XObject"));
                let is_xref = ty.as_deref() == Some(b"XRef".as_slice());
                let is_loaded_objstm = ty.as_deref() == Some(b"ObjStm".as_slice())
                    && objstm_members.get(&id.0).is_some_and(|members| {
                        members.iter().all(|n| doc.objects.contains_key(&(*n, 0)))
                    });
                if is_image || is_xref || is_loaded_objstm {
                    ids.insert(*id);
                }
            }
            Object::Dictionary(dict)
                if name_of(dict, b"Type").as_deref() == Some(b"FontDescriptor".as_slice()) =>
            {
                for key in [b"FontFile".as_slice(), b"FontFile2", b"FontFile3"] {
                    if let Ok(Object::Reference(r)) = dict.get(key) {
                        if matches!(doc.objects.get(r), Some(Object::Stream(_))) {
                            ids.insert(*r);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    ids
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings_are_read_however_they_are_written() {
        for (content, expected) in [
            ("BT (PROTECTED) Tj ET", "PROTECTED\n"),
            ("[(PRO) -20 (TECT) 5 (ED)] TJ", "PROTECTED \n"),
            ("<50524F54> Tj <4> Tj", "PROT\n@\n"),
            (r"(a \(nested (one)\) \120\122) Tj", "a (nested (one)) PR\n"),
            ("(one \\\nline) Tj", "one line\n"),
            (
                "1 0 0 1 0 0 cm % to be removed\n(x) Tj",
                " to be removed\nx\n",
            ),
            ("/P <</MCID 0 /ActualText (SECRET)>> BDC", "SECRET\n"),
            ("(never closed", "never closed\n"),
            ("(ends with \\", "ends with \n"),
            ("<FEFF0050> Tj", "P\n"),
            ("0.5 w 10 20 m 30 40 l S", ""),
        ] {
            assert_eq!(strings_of_instructions(content.as_bytes()), expected);
        }
    }

    #[test]
    fn what_does_not_fit_is_said() {
        let string = |text: &str| Object::string_literal(text);
        let mut strings = PdfStrings::new(12);
        strings.add(&Object::Array(vec![string("one two"), string("abc")]), 0);
        assert_eq!(
            (strings.text.as_str(), strings.is_cut),
            ("one two\n", false)
        );
        strings.add(&string("three four"), 0);
        assert!(strings.is_cut);

        let mut deep = string("deep");
        for _ in 0..DEEPEST + 1 {
            deep = Object::Array(vec![deep]);
        }
        let mut strings = PdfStrings::new(100);
        strings.add(&deep, 0);
        assert!(strings.is_cut);
    }
}
