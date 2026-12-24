//! What a PDF holds besides its pages: notes, form fields, bookmarks, scripts, links, and attached
//! files.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::OnceLock;

use lopdf::{Dictionary, Document, LoadOptions, Object, ObjectId};
use regex::Regex;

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
    match readable_attachments(doc, max_bytes) {
        (files, None) => Ok(files),
        (_, Some(problem)) => Err(problem),
    }
}

/// The attached files that can be read, and what is wrong with the first that cannot.
pub(crate) fn readable_attachments(
    doc: &Document,
    max_bytes: usize,
) -> (Vec<EmbeddedFile>, Option<String>) {
    let mut remaining = max_bytes;
    let mut files = Vec::new();
    let mut problem = None;
    for (id, name) in attached_files(doc) {
        let Ok(stream) = doc.get_object(id).and_then(Object::as_stream) else {
            continue;
        };
        let bytes = if stream.dict.has(b"Filter") {
            stream
                .decompressed_content_with_limit(remaining.max(1))
                .map_err(|_| format!("the attached file '{name}' could not be read"))
        } else if stream.content.len() > remaining {
            Err("its attached files are larger than can be read".to_string())
        } else {
            Ok(stream.content.clone())
        };
        match bytes {
            Ok(bytes) => {
                remaining = remaining.saturating_sub(bytes.len());
                files.push(EmbeddedFile { name, bytes });
            }
            Err(why) => {
                problem.get_or_insert(why);
            }
        }
    }
    (files, problem)
}

/// Whether a PDF can be read, before looking into it.
pub enum OpenedPdf {
    Readable(Box<Document>),
    /// It needs a password, or a certificate.
    Encrypted,
    Damaged,
}

/// Open a PDF. One that only restricts printing or copying needs no password.
pub fn open_pdf(bytes: &[u8]) -> OpenedPdf {
    match Document::load_mem(bytes) {
        Ok(doc) if !doc.is_encrypted() => OpenedPdf::Readable(Box::new(doc)),
        Ok(_) => OpenedPdf::Encrypted,
        Err(_) if bytes.windows(8).any(|w| w == b"/Encrypt") => OpenedPdf::Encrypted,
        Err(_) => OpenedPdf::Damaged,
    }
}

/// A copy of an encrypted PDF that opens without a password, or `None` if `password` is wrong.
pub fn unlock_pdf(bytes: &[u8], password: &str) -> Option<Vec<u8>> {
    let mut doc =
        Document::load_mem_with_options(bytes, LoadOptions::with_password(password)).ok()?;
    if doc.is_encrypted() {
        doc.decrypt(password).ok()?;
    }
    if let Ok(settings) = doc.trailer.get(b"Encrypt").and_then(Object::as_reference) {
        doc.objects.remove(&settings);
    }
    doc.trailer.remove(b"Encrypt");
    doc.encryption_state = None;
    doc.renumber_objects();
    let mut copy = Vec::new();
    doc.save_to(&mut copy).ok()?;
    Some(copy)
}

/// All scripts in a PDF, one after another, up to `max_bytes`. Fails if one cannot be read.
pub(crate) fn pdf_scripts(doc: &Document, max_bytes: usize) -> Result<String, String> {
    static IN_FORM: OnceLock<Regex> = OnceLock::new();
    let in_form = IN_FORM.get_or_init(|| {
        Regex::new(r"(?is)<(?:\w+:)?script\b[^>]*[^/>]>(.*?)</(?:\w+:)?script\s*>").expect("static")
    });
    let mut scripts = Vec::new();
    let mut seen = HashSet::new();
    let mut remaining = max_bytes;
    let mut problem = None;
    let mut read = |value: &Object| -> String {
        let value = match value.as_reference() {
            Ok(id) => doc.get_object(id).ok(),
            Err(_) => Some(value),
        };
        let bytes = match value {
            Some(Object::String(bytes, _)) => bytes.clone(),
            Some(Object::Stream(stream)) if !stream.dict.has(b"Filter") => stream.content.clone(),
            Some(Object::Stream(stream)) => {
                match stream.decompressed_content_with_limit(remaining.max(1)) {
                    Ok(bytes) => bytes,
                    Err(_) => {
                        problem.get_or_insert("a script could not be read");
                        return String::new();
                    }
                }
            }
            _ => return String::new(),
        };
        if bytes.len() > remaining {
            problem.get_or_insert("its scripts are larger than can be read");
            return String::new();
        }
        remaining -= bytes.len();
        decoded(&bytes)
    };
    every_dictionary(doc, |dict| {
        if let Ok(script) = dict.get(b"JS") {
            scripts.push(read(script));
        }
        // A form of another kind, which is XML in one part or in several.
        if let Ok(form) = dict.get_deref(b"XFA", doc) {
            let xml: String = match form {
                Object::Array(parts) => parts.iter().skip(1).step_by(2).map(&mut read).collect(),
                form => read(form),
            };
            for script in in_form.captures_iter(&xml) {
                let script = script[1].trim();
                let plain = script
                    .strip_prefix("<![CDATA[")
                    .and_then(|s| s.strip_suffix("]]>"));
                let plain = plain.map(str::to_string).or_else(|| {
                    let script = quick_xml::escape::unescape(script).ok()?;
                    Some(script.into_owned())
                });
                scripts.push(plain.unwrap_or_else(|| script.to_string()));
            }
        }
    });
    if let Some(problem) = problem {
        return Err(problem.to_string());
    }
    scripts.retain(|script| !script.trim().is_empty() && seen.insert(script.clone()));
    Ok(scripts.join("\n"))
}

/// Whether all that happens when a PDF is opened is that it shows a certain page at a certain size,
/// which `/OpenAction` is mostly used for.
pub(crate) fn opens_at_a_page(doc: &Document) -> bool {
    let shows_a_page = |value: &Object| {
        let value = match value.as_reference() {
            Ok(id) => doc.get_object(id).ok(),
            Err(_) => Some(value),
        };
        match value {
            Some(Object::Name(_) | Object::String(..)) => true,
            Some(Object::Array(place)) => place.iter().all(|part| {
                matches!(
                    part,
                    Object::Reference(_)
                        | Object::Name(_)
                        | Object::Integer(_)
                        | Object::Real(_)
                        | Object::Null
                )
            }),
            Some(Object::Dictionary(action)) => {
                let kind = action.get_deref(b"S", doc).and_then(Object::as_name);
                !action.has(b"Next") && kind.ok() == Some(b"GoTo")
            }
            _ => false,
        }
    };
    let (mut any, mut all) = (false, true);
    every_dictionary(doc, |dict| {
        if let Ok(value) = dict.get(b"OpenAction") {
            any = true;
            all &= shows_a_page(value);
        }
    });
    any && all
}

/// Where the links and actions of a PDF lead.
#[derive(Debug, Default)]
pub(crate) struct PdfTargets {
    pub web: BTreeSet<String>,
    /// Files on other computers. Asking for one tells that computer who the user is.
    pub shares: BTreeSet<String>,
    /// Programs that it starts, with what they are given.
    pub programs: BTreeSet<String>,
}

pub(crate) fn pdf_targets(doc: &Document) -> PdfTargets {
    let mut found = PdfTargets::default();
    every_dictionary(doc, |dict| {
        let text = |dict: &Dictionary, key: &[u8]| {
            let value = dict.get_deref(key, doc).and_then(Object::as_str).ok()?;
            let value = decoded(value).trim().to_string();
            (!value.is_empty()).then_some(value)
        };
        for key in [b"URI".as_slice(), b"F", b"UF", b"DOS", b"Unix", b"Mac"] {
            let Some(target) = text(dict, key) else {
                continue;
            };
            let lower = target.to_ascii_lowercase();
            if lower.starts_with("http://") || lower.starts_with("https://") {
                found.web.insert(target);
            } else if is_on_a_share(&lower) {
                found.shares.insert(target);
            }
        }
        if dict.get(b"S").and_then(Object::as_name).ok() == Some(b"Launch") {
            let windows = dict.get_deref(b"Win", doc).and_then(Object::as_dict).ok();
            let file = dict.get_deref(b"F", doc).and_then(Object::as_dict).ok();
            let program = windows
                .and_then(|w| text(w, b"F"))
                .or_else(|| text(dict, b"F"))
                .or_else(|| file.and_then(|f| text(f, b"UF").or_else(|| text(f, b"F"))));
            if let Some(program) = program {
                let given = windows.and_then(|w| text(w, b"P")).unwrap_or_default();
                found
                    .programs
                    .insert(format!("{program} {given}").trim().to_string());
            }
        }
    });
    found
}

/// Whether a path is on another computer, as in `\\server\share`, `//server/share`, or
/// `file://server/share`. `file:///C:/a` and `\\.\device` are on this one.
fn is_on_a_share(path: &str) -> bool {
    let path = path.replace('\\', "/");
    let path = path.strip_prefix("file:").unwrap_or(&path);
    let host = path.trim_start_matches('/');
    let slashes = path.len() - host.len();
    let host = host.split(['/', '@', ':']).next().unwrap_or_default();
    (slashes == 2 || slashes == 4) && !matches!(host, "" | "." | "?" | "localhost" | "127.0.0.1")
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
        // Many programs write UTF-8 without saying so. Other text hardly ever happens to be valid.
        _ => match std::str::from_utf8(bytes) {
            Ok(text) => text.to_string(),
            Err(_) => bytes.iter().copied().map(char::from).collect(),
        },
    }
}
