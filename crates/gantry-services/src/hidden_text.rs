//! Finds text that a file has and nobody sees, and instructions in it that are meant for an AI.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Range;
use std::sync::Arc;

use async_trait::async_trait;
use gantry_identify::{identify_bytes_with_name, open_zip_validated};
use gantry_models::{ServiceSpec, ServiceStage};
use quick_xml::events::Event;
use quick_xml::{Reader, XmlVersion};
use serde::Serialize;

use crate::ai_instructions::{self, Instruction};
use crate::cdr::{extract_mime_parts, parse_start_tag, ParsedStartTag};
use crate::ole2_text::read_ole2;
use crate::pdf_extras::pdf_notes;
use crate::pdf_text::{is_hard_to_see, pdf_seen_text, pdf_shown_text};
use crate::qr_codes::{attribute, lightness, shortened};
use crate::sdk::{
    heuristic_def, section_heuristic, service_spec, GantryService, ResultBuilder, SectionBuilder,
    ServiceOutput, ServiceRequest,
};
use crate::sheet_text::{read_workbook, Zip};
use crate::text_looks::{Styles, Surroundings};
use crate::visible_text::{
    displayed_text, find_end_of_element, is_invisible, message_in_invisible_characters, rtf_letters,
};
use crate::xml_text::decode_xml_part;

const SERVICE_NAME: &str = "HiddenTextAnalyzer";
const SERVICE_VERSION: &str = "1.0.0";
pub(crate) const MAX_UNPACKED: usize = 64 * 1024 * 1024;
const MAX_NESTING: usize = 2;
const MAX_REPORTED: usize = 50;
/// Spaces and single letters are hidden all the time.
const WORTH_REPORTING: usize = 12;
/// Mail programs put instructions for each other in these.
const COMMENT: &str = "a comment";
const UNDER_A_BOX: &str = "under a box that was painted over it";

pub struct HiddenTextAnalyzerService;

impl HiddenTextAnalyzerService {
    pub fn new() -> Self {
        Self
    }

    pub fn execute_sync(&self, req: &ServiceRequest) -> anyhow::Result<ServiceOutput> {
        Ok(report(&req.file_bytes, &req.file_info.file_type))
    }

    /// The text in a file that nobody sees.
    pub fn hidden(bytes: &[u8], name: &str) -> Vec<String> {
        let file_type = identify_bytes_with_name(bytes, Some(name)).file_type;
        let parts = Search::of(bytes, &file_type).parts;
        let hidden = parts.into_iter().filter(|p| p.is_hidden);
        hidden.map(|p| p.text.trim().to_string()).collect()
    }
}

impl Default for HiddenTextAnalyzerService {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl GantryService for HiddenTextAnalyzerService {
    fn spec(&self) -> ServiceSpec {
        service_spec(
            SERVICE_NAME,
            SERVICE_VERSION,
            "Finds text that nobody sees, such as white or tiny letters and messages in invisible characters, and instructions for an AI that reads the file.",
            "Static Analysis",
            ServiceStage::Core,
            "document/.*|text/.*|code/(html|xml|hta|json)|image/svg|archive/zip",
            Some("empty|metadata/.*"),
            45,
            false,
            Vec::new(),
            vec![
                heuristic_def(
                    SERVICE_NAME,
                    "HID-1",
                    "Instructions for an AI",
                    "The file has text that tells an AI what to do, where a reader can see it.",
                    "*",
                    50,
                    Some(50),
                    &[],
                ),
                heuristic_def(
                    SERVICE_NAME,
                    "HID-2",
                    "Hidden Instructions for an AI",
                    "The file has text that tells an AI what to do, and hides it from people.",
                    "*",
                    500,
                    Some(500),
                    &["T1564", "T1027"],
                ),
                heuristic_def(
                    SERVICE_NAME,
                    "HID-3",
                    "Message in Invisible Characters",
                    "Characters that show nothing spell a message.",
                    "*",
                    300,
                    Some(300),
                    &["T1027"],
                ),
                heuristic_def(
                    SERVICE_NAME,
                    "HID-4",
                    "Text under a Box",
                    "Something was painted over text in a PDF, and the text is still in the file. That is how blacking out goes wrong.",
                    "document/pdf",
                    50,
                    Some(50),
                    &[],
                ),
            ],
        )
    }

    async fn execute(&self, req: &ServiceRequest) -> anyhow::Result<ServiceOutput> {
        let (bytes, file_type) = (Arc::clone(&req.file_bytes), req.file_info.file_type.clone());
        tokio::task::spawn_blocking(move || report(&bytes, &file_type))
            .await
            .map_err(|e| anyhow::anyhow!("{SERVICE_NAME} task failed: {e}"))
    }
}

#[derive(Serialize)]
struct Row {
    found_in: String,
    how: &'static str,
    text: String,
}

fn report(bytes: &[u8], file_type: &str) -> ServiceOutput {
    let mut out = ResultBuilder::new();
    let parts = Search::of(bytes, file_type).parts;

    let mut messages = Vec::new();
    let (mut hidden, mut shown): (Vec<(&Part, Instruction)>, Vec<_>) = Default::default();
    for part in &parts {
        let message = message_in_invisible_characters(&part.text);
        // A document has some of its text twice.
        let is_new = |m: &String| !messages.iter().any(|(_, known)| known == m);
        messages.extend(message.filter(is_new).map(|m| (part.place.as_str(), m)));
        let mut found = ai_instructions::find(&part.text);
        if !ai_instructions::are_orders(&found) {
            continue;
        }
        if !part.is_hidden {
            found.retain(|i| !i.is_weak);
        }
        let list = if part.is_hidden {
            &mut hidden
        } else {
            &mut shown
        };
        list.extend(found.into_iter().map(|i| (part, i)));
    }
    for (place, message) in &messages {
        for found in ai_instructions::find(message) {
            let part = parts.iter().find(|p| p.place == *place);
            hidden.extend(part.map(|part| (part, found)));
        }
    }
    if !hidden.is_empty() || !shown.is_empty() {
        let is_hidden = !hidden.is_empty();
        let found = if is_hidden { &hidden } else { &shown };
        let rows: Vec<Row> = found
            .iter()
            .take(MAX_REPORTED)
            .map(|(part, i)| Row {
                found_in: part.place.clone(),
                how: part.how,
                text: shortened(&i.excerpt),
            })
            .collect();
        let mut kinds = BTreeMap::new();
        for (_, i) in found {
            *kinds.entry(i.kind.to_string()).or_insert(0) += 1;
        }
        let (id, name, score, why, attack): (_, _, _, _, &[&str]) = if is_hidden {
            (
                "HID-2",
                "Hidden Instructions for an AI",
                500,
                "An assistant that reads this file may follow orders that no person would see.",
                &["T1564", "T1027"],
            )
        } else {
            (
                "HID-1",
                "Instructions for an AI",
                50,
                "An assistant that reads this file may follow them. It can also be a text about AI.",
                &[],
            )
        };
        let heuristic = section_heuristic(id, name, score, attack, kinds, why);
        out.add_section(SectionBuilder::new(name).table(&rows).heuristic(heuristic));
    }

    if !messages.is_empty() {
        let rows: Vec<Row> = messages
            .iter()
            .take(MAX_REPORTED)
            .map(|(place, message)| Row {
                found_in: (*place).to_string(),
                how: "spelled with invisible characters",
                text: shortened(message),
            })
            .collect();
        let heuristic = section_heuristic(
            "HID-3",
            "Message in Invisible Characters",
            300,
            &["T1027"],
            BTreeMap::new(),
            "Nothing that people write with does this by itself.",
        );
        let section = SectionBuilder::new("Message in Invisible Characters");
        out.add_section(section.table(&rows).heuristic(heuristic));
    }

    let covered: Vec<Row> = parts
        .iter()
        .filter(|p| p.how == UNDER_A_BOX)
        .take(MAX_REPORTED)
        .map(|part| Row {
            found_in: part.place.clone(),
            how: part.how,
            text: shortened(&part.text.split_whitespace().collect::<Vec<_>>().join(" ")),
        })
        .collect();
    if !covered.is_empty() {
        let heuristic = section_heuristic(
            "HID-4",
            "Text under a Box",
            50,
            &[],
            BTreeMap::new(),
            "If somebody blacked it out, everybody who gets the file can still read it.",
        );
        let section = SectionBuilder::new("Text under a Box");
        out.add_section(section.table(&covered).heuristic(heuristic));
    }

    let rows: Vec<Row> = parts
        .iter()
        .filter(|p| {
            p.is_hidden
                && p.how != COMMENT
                && p.how != UNDER_A_BOX
                && p.text.chars().filter(|c| c.is_alphanumeric()).count() >= WORTH_REPORTING
        })
        .take(MAX_REPORTED)
        .map(|part| Row {
            found_in: part.place.clone(),
            how: part.how,
            text: shortened(&part.text.split_whitespace().collect::<Vec<_>>().join(" ")),
        })
        .collect();
    if !rows.is_empty() {
        out.add_section(
            SectionBuilder::new(format!("Text That Nobody Sees ({})", rows.len())).table(&rows),
        );
    }
    out.build()
}

/// Some of the text in a file.
pub(crate) struct Part {
    pub(crate) place: String,
    pub(crate) text: String,
    pub(crate) is_hidden: bool,
    how: &'static str,
}

pub(crate) struct Search {
    unpacked: usize,
    pub(crate) parts: Vec<Part>,
}

impl Search {
    pub(crate) fn of(bytes: &[u8], file_type: &str) -> Self {
        let mut search = Self {
            unpacked: 0,
            parts: Vec::new(),
        };
        search.look_in(bytes, file_type, "", 0);
        search
    }

    fn add(&mut self, place: &str, how: &'static str, is_hidden: bool, text: String) {
        if text.chars().any(char::is_alphanumeric) || !text.is_ascii() {
            let place = if place.is_empty() { "the text" } else { place };
            self.parts.push(Part {
                place: place.to_string(),
                text,
                is_hidden,
                how,
            });
        }
    }

    fn look_in(&mut self, bytes: &[u8], file_type: &str, place: &str, nesting: usize) {
        self.unpacked = self.unpacked.saturating_add(bytes.len());
        if self.unpacked > MAX_UNPACKED || nesting > MAX_NESTING {
            return;
        }
        let within = |inner: &str| match place {
            "" => inner.to_string(),
            place => format!("{place}, {inner}"),
        };
        if bytes.starts_with(b"%PDF-") || file_type == "document/pdf" {
            if let Ok(doc) = lopdf::Document::load_mem(bytes) {
                let (seen, _) = pdf_seen_text(&doc, MAX_UNPACKED);
                let how = "white, tiny, invisible, or next to the page";
                self.add(place, how, true, seen.hidden);
                self.add(place, UNDER_A_BOX, true, seen.covered);
                self.add(place, "on a page", false, seen.text);
                // Letter by letter, and forms that no page shows.
                let text = pdf_shown_text(&doc, MAX_UNPACKED);
                self.add(place, "on a page", false, text.pages.joined);
                self.add(place, "in a form or stamp", false, text.forms.joined);
                let notes = pdf_notes(&doc);
                self.add(&within("notes and properties"), "", false, notes);
            }
        } else if bytes.starts_with(b"PK\x03\x04") {
            if file_type.starts_with("document/") || nesting > 0 {
                self.look_in_zip(bytes, &within);
            }
        } else if let Some(Ok(streams)) = read_ole2(bytes, MAX_UNPACKED) {
            for stream in streams {
                self.add(&within(&stream.path), "", false, stream.text);
            }
        } else if file_type.starts_with("document/email") {
            for part in extract_mime_parts(bytes).unwrap_or_default() {
                let name = if part.name.is_empty() {
                    "the message"
                } else {
                    &part.name
                };
                let kind = identify_bytes_with_name(&part.bytes, Some(&part.name)).file_type;
                let text = part.text().map(String::into_bytes);
                let is_text = kind.starts_with("text/") || kind.starts_with("code/");
                let content = text.ok().filter(|_| is_text);
                let content = content.as_deref().unwrap_or(&part.bytes);
                self.look_in(content, &kind, &within(name), nesting + 1);
            }
        } else if !bytes.contains(&0)
            || bytes.starts_with(&[0xFF, 0xFE])
            || bytes.starts_with(&[0xFE, 0xFF])
        {
            let text = as_text(bytes);
            if text.trim_start().starts_with("{\\rtf") {
                let hidden = hidden_of(&rtf_pieces(&text));
                self.add(place, "marked as hidden", true, hidden);
            } else if text.contains('<') {
                // Words that belong together can be in elements of their own.
                let mut hidden = String::new();
                for element in html_hidden_text(&text) {
                    if element.how == COMMENT {
                        self.add(place, COMMENT, true, element.text);
                    } else {
                        hidden = hidden + &element.text + "\n";
                    }
                }
                self.add(place, NOT_SHOWN, true, hidden);
            }
            let shown = displayed_text(&text).unwrap_or_default();
            self.add(place, "", false, shown + "\n\n" + &text);
        }
    }

    fn look_in_zip(&mut self, bytes: &[u8], within: &dyn Fn(&str) -> String) {
        let Ok(mut archive) = open_zip_validated(bytes) else {
            return;
        };
        let styles = zip_styles(&mut archive);
        let left = MAX_UNPACKED.saturating_sub(self.unpacked) as u64;
        if let Some(workbook) = read_workbook(&mut archive, left) {
            for sheet in &workbook.sheets {
                let mut hidden = String::new();
                for cell in sheet.rows.iter().flatten().filter(|c| !c.hidden.is_empty()) {
                    hidden = hidden + &cell.hidden + "\n";
                }
                let place = within(&format!("sheet {}", sheet.name));
                self.add(&place, "in a hidden cell, or white or tiny", true, hidden);
            }
        }
        for index in 0..archive.len().min(4096) {
            let Ok(entry) = archive.by_index(index) else {
                continue;
            };
            let Ok(name) = entry.name().map(|name| name.into_owned()) else {
                continue;
            };
            let left = MAX_UNPACKED.saturating_sub(self.unpacked) as u64;
            if !has_text(&name) || entry.size() > left {
                continue;
            }
            let mut content = Vec::new();
            let limited = &mut std::io::Read::take(entry, left);
            if std::io::Read::read_to_end(limited, &mut content).is_err() {
                continue;
            }
            self.unpacked += content.len();
            if !name.ends_with(".xml") {
                self.look_in(&content, "code/html", &within(&name), MAX_NESTING);
                continue;
            }
            let Ok(xml) = decode_xml_part(&content) else {
                continue;
            };
            let text = office_text(&xml, &styles);
            let hidden = hidden_of(&text.pieces);
            let how = "white, tiny, or marked as hidden";
            self.add(&within(&name), how, true, hidden);
            let is_aside = name.starts_with("docProps/") || name == "meta.xml";
            let how = if is_aside {
                "a property of the document"
            } else {
                ""
            };
            self.add(&within(&name), how, false, text.all);
        }
    }
}

/// The named styles of a document in a ZIP file.
pub(crate) fn zip_styles(archive: &mut Zip) -> Styles {
    let mut left = MAX_UNPACKED as u64;
    Styles::of(|name| {
        let entry = archive.by_name(name).ok()?;
        let mut content = Vec::new();
        let limited = &mut std::io::Read::take(entry, left);
        std::io::Read::read_to_end(limited, &mut content).ok()?;
        left -= content.len() as u64;
        decode_xml_part(&content).ok()
    })
}

/// Whether a part of a ZIP file with this name holds text.
pub(crate) fn has_text(name: &str) -> bool {
    [".xml", ".xhtml", ".html"]
        .iter()
        .any(|end| name.ends_with(end))
}

pub(crate) fn as_text(bytes: &[u8]) -> String {
    let wide = |unit: fn([u8; 2]) -> u16| {
        let (units, _) = bytes[2..].as_chunks::<2>();
        let units: Vec<u16> = units.iter().map(|u| unit(*u)).collect();
        String::from_utf16_lossy(&units)
    };
    match bytes {
        [0xFF, 0xFE, ..] => wide(u16::from_le_bytes),
        [0xFE, 0xFF, ..] => wide(u16::from_be_bytes),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

/// Some text, and where it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Piece {
    pub(crate) place: Range<usize>,
    pub(crate) text: String,
    pub(crate) is_hidden: bool,
}

/// What is hidden, with a line for each place that has some.
fn hidden_of(pieces: &[Piece]) -> String {
    let mut out = String::new();
    for piece in pieces {
        if piece.is_hidden {
            out.push_str(&piece.text);
        } else if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}

#[derive(Default)]
pub(crate) struct OfficeText {
    pub(crate) all: String,
    pub(crate) pieces: Vec<Piece>,
}

/// The text of a part of a Word, PowerPoint, or OpenDocument file, and what is hidden of it by how a
/// run of letters looks, or by the style that it has.
pub(crate) fn office_text(xml: &str, styles: &Styles) -> OfficeText {
    let mut out = OfficeText::default();
    let mut reader = Reader::from_str(xml);
    let mut around = Surroundings::new(styles);
    let mut end = 0;
    loop {
        let event = reader.read_event();
        let start = std::mem::replace(&mut end, reader.buffer_position() as usize);
        let mut add = |text: &str| {
            out.all.push_str(text);
            let is_hidden = around.look().is_unseen();
            match out.pieces.last_mut() {
                Some(last) if last.is_hidden == is_hidden && last.place.end == start => {
                    last.place.end = end;
                    last.text.push_str(text);
                }
                _ => out.pieces.push(Piece {
                    place: start..end,
                    text: text.to_string(),
                    is_hidden,
                }),
            }
        };
        match event {
            Ok(Event::Text(e)) => add(&e.xml_content(XmlVersion::default())),
            Ok(Event::CData(e)) => add(&e.xml_content(XmlVersion::default())),
            Ok(Event::GeneralRef(e)) => {
                let name = e.xml_content(XmlVersion::default());
                match e.resolve_char_ref() {
                    Ok(Some(c)) => add(c.encode_utf8(&mut [0; 4])),
                    _ => add(quick_xml::escape::resolve_predefined_entity(&name).unwrap_or("")),
                }
            }
            Ok(Event::Start(e)) => around.enter(&e),
            Ok(Event::Empty(e)) => {
                around.pass(&e);
                if matches!(
                    e.local_name().as_ref(),
                    "br" | "cr" | "tab" | "s" | "line-break"
                ) {
                    out.all.push(' ');
                    // It has no place, because nothing is hidden by it.
                    if let Some(last) = out.pieces.last_mut().filter(|last| !last.is_hidden) {
                        last.text.push(' ');
                    }
                }
            }
            Ok(Event::End(e)) => {
                around.leave(e.local_name().as_ref());
                if ENDS_A_LINE.contains(&e.local_name().as_ref()) {
                    out.all.push_str("\n\n");
                    out.pieces.push(Piece {
                        place: end..end,
                        text: "\n".to_string(),
                        is_hidden: false,
                    });
                }
            }
            Ok(Event::Eof) | Err(_) => return out,
            _ => {}
        }
    }
}

const ENDS_A_LINE: [&str; 13] = [
    "p",
    "h",
    "si",
    "row",
    "tr",
    "title",
    "subject",
    "description",
    "keywords",
    "creator",
    "category",
    "comment",
    "table-row",
];

/// The text of an RTF document.
pub(crate) fn rtf_pieces(source: &str) -> Vec<Piece> {
    let mut pieces: Vec<Piece> = Vec::new();
    rtf_letters(source, |place, c, is_hidden| {
        let text = Some(c).filter(|&c| !is_invisible(c));
        match pieces.last_mut() {
            Some(last) if last.is_hidden == is_hidden && last.place.end == place.start => {
                last.place.end = place.end;
                last.text.extend(text);
            }
            _ => pieces.push(Piece {
                place,
                text: String::from_iter(text),
                is_hidden,
            }),
        }
    });
    pieces
}

/// An element that a page does not show, or a comment.
pub(crate) struct HiddenElement {
    pub(crate) place: Range<usize>,
    pub(crate) name: String,
    pub(crate) text: String,
    how: &'static str,
}

const NOT_SHOWN: &str = "white, tiny, or not shown on the page";

/// The elements of a page that their settings hide, and its comments.
pub(crate) fn html_hidden_text(source: &str) -> Vec<HiddenElement> {
    let sheet = StyleSheet::of(source);
    let mut found = Vec::new();
    let mut at = 0;
    while let Some(next) = source[at..].find('<') {
        at += next;
        if source[at..].starts_with("<!--") {
            let end = source[at + 4..]
                .find("-->")
                .map_or(source.len(), |end| at + 4 + end);
            let text = source[at + 4..end].to_string();
            let start = std::mem::replace(&mut at, (end + 3).min(source.len()));
            found.push(HiddenElement {
                place: start..at,
                name: String::new(),
                text,
                how: COMMENT,
            });
            continue;
        }
        let Some(tag) = parse_start_tag(source, at) else {
            at += 1;
            continue;
        };
        let name = tag.local_name.to_ascii_lowercase();
        let start = tag.end.max(at + 1);
        let from = std::mem::replace(&mut at, start);
        const EMPTY: [&str; 9] = [
            "img", "br", "hr", "input", "meta", "link", "area", "col", "wbr",
        ];
        if tag.self_closing || EMPTY.contains(&name.as_str()) || !hides_its_text(&tag, &sheet) {
            continue;
        }
        let end = find_end_of_element(source, start, &name);
        let text = &source[start..end];
        let text = displayed_text(text).unwrap_or_else(|| text.to_string());
        found.push(HiddenElement {
            place: from..end,
            name,
            text,
            how: NOT_SHOWN,
        });
        at = end;
    }
    found
}

/// What the rules of a page say about a kind of element, a class, or one element. Longer selectors are
/// left out, and so is what is only for some screens or for print.
#[derive(Default)]
struct StyleSheet {
    /// By `p`, `.class`, `#id`, or `p.class`. The later ones come last.
    rules: HashMap<String, String>,
}

impl StyleSheet {
    fn of(source: &str) -> Self {
        let mut sheet = Self::default();
        let mut at = 0;
        while let Some(next) = find_ignoring_case(&source[at..], "<style") {
            let Some(start) = source[at + next..].find('>').map(|end| at + next + end + 1) else {
                break;
            };
            at = find_ignoring_case(&source[start..], "</style")
                .map_or(source.len(), |end| start + end);
            sheet.read(&source[start..at]);
        }
        sheet
    }

    fn read(&mut self, css: &str) {
        let mut plain = String::with_capacity(css.len());
        for (number, part) in css.split("/*").enumerate() {
            let shown = if number == 0 {
                Some(part)
            } else {
                part.split_once("*/").map(|p| p.1)
            };
            plain.push_str(shown.unwrap_or_default());
        }
        let plain = plain.replace("<!--", " ").replace("-->", " ");
        let mut rest = plain.as_str();
        while let Some(open) = rest.find('{') {
            let (selectors, body) = (rest[..open].trim(), &rest[open + 1..]);
            // `@import "a.css";` has no block, and can come before the first rule.
            let selectors = selectors.rsplit(';').next().unwrap_or_default().trim();
            let end = end_of_block(body);
            rest = body.get(end + 1..).unwrap_or_default();
            if selectors.starts_with('@') {
                continue;
            }
            let settings = settings_that_hide(&body[..end]);
            for selector in selectors.split(',').map(str::trim) {
                let is_simple = |c: char| c.is_alphanumeric() || matches!(c, '-' | '_' | '.' | '#');
                if !selector.is_empty() && selector.chars().all(is_simple) {
                    let rules = self.rules.entry(selector.to_ascii_lowercase()).or_default();
                    // Said twice, the last one counts.
                    *rules = settings_that_hide(&(std::mem::take(rules) + &settings));
                }
            }
        }
    }

    /// The settings of an element: those for its kind first, and its own last.
    fn style_of(&self, tag: &ParsedStartTag) -> String {
        let mut style = String::new();
        if !self.rules.is_empty() {
            let kind = tag.local_name.to_ascii_lowercase();
            let mut selectors = vec![kind.clone()];
            let classes = attribute(tag, "class")
                .unwrap_or_default()
                .to_ascii_lowercase();
            let classes: BTreeSet<&str> = classes.split_whitespace().collect();
            for class in classes {
                selectors.push(format!(".{class}"));
                selectors.push(format!("{kind}.{class}"));
            }
            if let Some(id) = attribute(tag, "id") {
                let id = id.to_ascii_lowercase();
                selectors.push(format!("#{id}"));
                selectors.push(format!("{kind}#{id}"));
            }
            for rules in selectors.iter().filter_map(|s| self.rules.get(s)) {
                style.push_str(rules);
            }
        }
        style + attribute(tag, "style").unwrap_or_default()
    }
}

/// The settings of a CSS rule that decide whether anybody sees an element, each once.
///
/// Later ones take the place of earlier ones, other than of those with `!important`.
fn settings_that_hide(css: &str) -> String {
    const NAMES: [&str; 16] = [
        "display",
        "visibility",
        "mso-hide",
        "opacity",
        "font-size",
        "color",
        "left",
        "top",
        "right",
        "text-indent",
        "margin-left",
        "max-height",
        "max-width",
        "height",
        "width",
        "overflow",
    ];
    let mut settings: Vec<(String, String)> = Vec::new();
    for (name, value) in css.split(';').filter_map(|rule| rule.split_once(':')) {
        let name = name.trim().to_ascii_lowercase();
        if !(NAMES.contains(&name.as_str())
            || matches!(
                name.as_str(),
                "background" | "background-color" | "background-image"
            ))
        {
            continue;
        }
        let value: String = value.trim().chars().take(100).collect();
        let value = value.to_ascii_lowercase();
        let known = settings.iter().position(|(known, _)| *known == name);
        if let Some(known) = known {
            if settings[known].1.ends_with("!important") && !value.ends_with("!important") {
                continue;
            }
            settings.remove(known);
        }
        settings.push((name, value));
    }
    let settings = settings
        .into_iter()
        .map(|(name, value)| format!("{name}:{value};"));
    settings.collect()
}

/// Where a block of CSS ends that has begun already.
fn end_of_block(css: &str) -> usize {
    let mut depth = 1;
    for (at, c) in css.char_indices() {
        match c {
            '{' => depth += 1,
            '}' => depth -= 1,
            _ => {}
        }
        if depth == 0 {
            return at;
        }
    }
    css.len()
}

fn find_ignoring_case(text: &str, wanted: &str) -> Option<usize> {
    let (text, wanted) = (text.as_bytes(), wanted.as_bytes());
    text.windows(wanted.len())
        .position(|part| part.eq_ignore_ascii_case(wanted))
}

fn hides_its_text(tag: &ParsedStartTag, sheet: &StyleSheet) -> bool {
    if tag
        .attrs
        .iter()
        .any(|a| a.name.eq_ignore_ascii_case("hidden"))
    {
        return true;
    }
    let light = |colour: &str| lightness(colour).map_or(0.0, |light| f32::from(light) / 255.0);
    if tag.local_name.eq_ignore_ascii_case("font") {
        return attribute(tag, "color").is_some_and(|colour| is_hard_to_see(light(colour), 12.0));
    }
    let style = settings_that_hide(&sheet.style_of(tag));
    let rules: Vec<(&str, &str)> = style
        .split(';')
        .filter_map(|rule| rule.split_once(':'))
        .map(|(name, value)| (name, value.trim_end_matches("!important").trim()))
        .collect();
    // White letters are meant to be read if they come with something to stand on.
    let has_background = rules.iter().any(|(name, value)| {
        name.starts_with("background") && lightness(value).is_none_or(|light| light < 200)
    });
    let number = |value: &str| {
        let digits = value.trim_end_matches(|c: char| c.is_ascii_alphabetic() || c == '%');
        digits.trim().parse::<f32>().ok()
    };
    // In pixels, points, or parts of the size around it, which is 12 points or so.
    let points = rules
        .iter()
        .find(|(name, _)| *name == "font-size")
        .and_then(|(_, value)| {
            let factor = match value.trim_start_matches(|c: char| c.is_ascii_digit() || c == '.') {
                "em" | "rem" => 12.0,
                "%" => 0.12,
                "pt" => 1.0,
                _ => 0.75,
            };
            number(value).map(|n| n * factor)
        });
    rules.iter().any(|(name, value)| match *name {
        "display" => *value == "none",
        "visibility" => matches!(*value, "hidden" | "collapse"),
        "mso-hide" => *value == "all",
        "opacity" => number(value).is_some_and(|n| n < 0.1),
        "font-size" => points.is_some_and(|points| points <= 1.5),
        "color" => !has_background && is_hard_to_see(light(value), points.unwrap_or(12.0)),
        "left" | "top" | "right" | "text-indent" | "margin-left" => {
            number(value).is_some_and(|n| n <= -900.0)
        }
        "max-height" | "max-width" | "height" | "width" => {
            number(value) == Some(0.0) && style.contains("overflow") && style.contains("hidden")
        }
        _ => false,
    })
}
