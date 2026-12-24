//! What a PDF holds besides its pages: notes, form fields, bookmarks, and attached files.

use std::collections::{BTreeMap, BTreeSet};

use lopdf::{Dictionary, Document, Object, ObjectId};

use crate::embedded::EmbeddedFile;

/// Entries whose text a reader can see: notes, what a form was filled in with, tooltips, bookmarks,
/// and why something was signed. The choices that a form offers are not among them.
const SHOWN: &[&[u8]] = &[
    b"ActualText",
    b"Alt",
    b"Contents",
    b"Location",
    b"RC",
    b"Reason",
    b"Subj",
    b"TU",
    b"Title",
    b"V",
];

fn every_dictionary<'a>(doc: &'a Document, mut visit: impl FnMut(&'a Dictionary)) {
    let mut waiting: Vec<&Object> = doc.objects.values().collect();
    while let Some(object) = waiting.pop() {
        let dict = match object {
            Object::Dictionary(dict) => dict,
            Object::Stream(stream) => &stream.dict,
            Object::Array(items) => {
                waiting.extend(items);
                continue;
            }
            _ => continue,
        };
        visit(dict);
        waiting.extend(dict.iter().map(|(_, value)| value));
    }
}

/// Text that is shown but is not part of a page, one entry on each line.
pub fn pdf_notes(doc: &Document) -> String {
    let mut lines = BTreeSet::new();
    every_dictionary(doc, |dict| {
        let mut add = |key: &[u8]| {
            let value = dict.get_deref(key, doc);
            let text = match value {
                Ok(Object::String(bytes, _)) => decoded(bytes),
                // The button that was chosen in a form.
                Ok(Object::Name(name)) if key == b"V" => String::from_utf8_lossy(name).into_owned(),
                _ => return,
            };
            if !text.trim().is_empty() {
                lines.insert(text);
            }
        };
        // What a signature calls its contents is not text.
        let is_signature = dict.has(b"ByteRange");
        let shown = SHOWN
            .iter()
            .filter(|key| !(is_signature && **key == b"Contents"));
        shown.for_each(|key| add(key));
        // A layer, and what comes before a page number.
        if dict.has_type(b"OCG") {
            add(b"Name");
        }
        add(b"P");
    });
    Vec::from_iter(lines).join("\n")
}

/// Where the files attached to a PDF are, and what they are called.
pub(crate) fn attached_files(doc: &Document) -> BTreeMap<ObjectId, String> {
    let mut names: BTreeMap<ObjectId, String> = BTreeMap::new();
    every_dictionary(doc, |dict| {
        let Ok(Object::Dictionary(files)) = dict.get_deref(b"EF", doc) else {
            return;
        };
        let name = [b"UF".as_slice(), b"F"]
            .iter()
            .find_map(|key| dict.get_deref(key, doc).and_then(Object::as_str).ok());
        let name = name.map_or("attachment".to_string(), decoded);
        for id in files
            .iter()
            .filter_map(|(_, file)| file.as_reference().ok())
        {
            names.insert(id, name.clone());
        }
    });
    for (id, object) in &doc.objects {
        let is_file = object
            .as_stream()
            .is_ok_and(|s| s.dict.has_type(b"EmbeddedFile"));
        if is_file && !names.contains_key(id) {
            names.insert(*id, "attachment".to_string());
        }
    }
    names
}

/// The files attached to a PDF, up to `max_bytes` in total. Fails if one cannot be read.
pub fn pdf_attachments(doc: &Document, max_bytes: usize) -> Result<Vec<EmbeddedFile>, String> {
    let mut remaining = max_bytes;
    let mut files = Vec::new();
    for (id, name) in attached_files(doc) {
        let Ok(stream) = doc.get_object(id).and_then(Object::as_stream) else {
            continue;
        };
        let bytes = if stream.dict.has(b"Filter") {
            stream
                .decompressed_content_with_limit(remaining.max(1))
                .map_err(|_| format!("the attached file '{name}' could not be read"))?
        } else {
            stream.content.clone()
        };
        if bytes.len() > remaining {
            return Err("its attached files are larger than can be read".to_string());
        }
        remaining -= bytes.len();
        files.push(EmbeddedFile { name, bytes });
    }
    Ok(files)
}

/// Text as a PDF stores it outside its pages.
fn decoded(bytes: &[u8]) -> String {
    let wide = |bytes: &[u8], unit: fn([u8; 2]) -> u16| {
        let units = bytes.as_chunks::<2>().0.iter();
        String::from_utf16_lossy(&units.map(|u| unit(*u)).collect::<Vec<_>>())
    };
    match bytes {
        [0xFE, 0xFF, rest @ ..] => wide(rest, u16::from_be_bytes),
        [0xFF, 0xFE, rest @ ..] => wide(rest, u16::from_le_bytes),
        [0xEF, 0xBB, 0xBF, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        _ => bytes.iter().copied().map(char::from).collect(),
    }
}
