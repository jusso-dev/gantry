//! The text of a file as a person sees it, for programs that read files instead of people.
//!
//! An assistant reads everything that a file holds, also what the file hides from people. So this puts
//! the text together from what is shown, says what it left out, and says when it cannot be sure.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;

use gantry_identify::{identify_bytes_with_name, open_zip_validated};
use lopdf::Document;
use quick_xml::events::Event;
use quick_xml::{Reader, XmlVersion};
use serde::Serialize;

use crate::cdr::{decode_encoded_words, extract_mime_parts, MimePart, MimePartKind};
use crate::hidden_text::{as_text, rtf_pieces, zip_styles, MAX_UNPACKED};
use crate::outlook::{self, Content, Message};
use crate::page_text::{page_text, Fate};
use crate::pdf_text::{pdf_seen_text, pdf_shown_text};
use crate::picture_text::{is_picture, read_pdf_pictures, read_picture, PictureText};
use crate::sheet_text::{read_workbook, relations, Workbook, Zip};
use crate::text_looks::{value_of, Styles, Surroundings};
use crate::visible_text::is_invisible;
use crate::xml_text::decode_xml_part;

/// Files in mails, and mails in them.
const DEEPEST: usize = 2;
/// Empty cells that are kept between two others.
const MOST_GAP: usize = 30;
const MOST_CHARACTERS: usize = 10_000_000;

#[derive(Debug, Default, Serialize)]
pub struct SafeText {
    pub text: String,
    /// What the file holds and the text does not.
    pub left_out: Vec<LeftOut>,
    /// Why some of what a person sees may be missing.
    pub not_read: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LeftOut {
    pub what: String,
    pub words: usize,
}

/// The text that `file` shows. The error says why there is none to give.
pub fn safe_text(file: &[u8], name: &str) -> Result<SafeText, String> {
    let mut out = SafeText::default();
    out.read(file, name, 0)?;
    let is_long = out.text.chars().count() > MOST_CHARACTERS;
    let kept = out.text.chars().take(MOST_CHARACTERS);
    let kept: String = kept.filter(|&c| !is_invisible(c)).collect();
    if is_long {
        let why = format!("The file has more than {MOST_CHARACTERS} characters");
        out.not_read.push(why);
    }
    out.text = tidy(&kept);
    out.not_read.dedup();
    Ok(out)
}

/// Without spaces at the ends of lines, and more than one empty line in a row.
fn tidy(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut empty = 0;
    for line in text.lines().map(str::trim_end) {
        if line.trim().is_empty() {
            empty += 1;
            continue;
        }
        if !out.is_empty() {
            out.push_str(if empty > 0 { "\n\n" } else { "\n" });
        }
        empty = 0;
        out.push_str(line);
    }
    out
}

fn words(text: &str) -> usize {
    let words = text.split_whitespace();
    words
        .filter(|w| w.chars().any(char::is_alphanumeric))
        .count()
}

impl SafeText {
    fn leave_out(&mut self, what: &str, text: &str) {
        let words = words(text);
        if words == 0 {
            return;
        }
        match self.left_out.iter_mut().find(|known| known.what == what) {
            Some(known) => known.words += words,
            None => self.left_out.push(LeftOut {
                what: what.to_string(),
                words,
            }),
        }
    }

    fn part(&mut self, title: &str, text: &str) {
        if text.trim().is_empty() {
            return;
        }
        if !self.text.is_empty() {
            self.text.push_str("\n\n");
        }
        if !title.is_empty() {
            self.text = std::mem::take(&mut self.text) + title + "\n";
        }
        self.text.push_str(text);
    }

    fn picture(&mut self, title: &str, found: PictureText) {
        self.part(title, &found.text);
        if let Some(why) = found.unread {
            self.not_read.push(format!("Text in a picture: {why}"));
        }
    }

    fn read(&mut self, file: &[u8], name: &str, nesting: usize) -> Result<(), String> {
        let kind = identify_bytes_with_name(file, Some(name)).file_type;
        if file.starts_with(b"%PDF-") || kind == "document/pdf" {
            return self.read_pdf(file);
        }
        if file.starts_with(b"PK\x03\x04") {
            return self.read_zip(file, &kind);
        }
        if file.starts_with(b"\xD0\xCF\x11\xE0") {
            let has = |name: &str| {
                let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
                file.windows(name.len()).any(|part| part == name)
            };
            if outlook::is_message(file) {
                let message = outlook::read(file, MAX_UNPACKED)?;
                return self.read_outlook(&message, nesting);
            }
            return Err(match () {
                () if has("EncryptedPackage") => "The file has a password".to_string(),
                () => {
                    "Files of old Office versions do not say well enough what they hide. Save the \
                       document as a .docx, .xlsx, or .pptx file"
                        .to_string()
                }
            });
        }
        if is_picture(file, name) {
            if !crate::picture_text::is_enabled() {
                return Err("Gantry is not set up to read text in pictures".to_string());
            }
            let found = read_picture(file, name).unwrap_or_default();
            self.picture("", found);
            return Ok(());
        }
        if kind.starts_with("document/email") {
            return self.read_mail(file, nesting);
        }
        let is_wide = file.starts_with(&[0xFF, 0xFE]) || file.starts_with(&[0xFE, 0xFF]);
        if file.contains(&0) && !is_wide {
            return Err("Gantry cannot read text in this kind of file".to_string());
        }
        let text = as_text(file);
        if text.trim_start().starts_with("{\\rtf") {
            self.read_rtf(&text);
        } else if matches!(
            kind.as_str(),
            "code/html" | "code/hta" | "image/svg" | "code/xml"
        ) || kind.starts_with("code/x")
            || is_page(&text)
        {
            self.read_page(&text);
        } else {
            self.part("", &text);
        }
        Ok(())
    }

    fn read_pdf(&mut self, file: &[u8]) -> Result<(), String> {
        let doc = Document::load_mem(file).map_err(|_| "The PDF cannot be opened".to_string())?;
        if doc.is_encrypted() {
            return Err("The PDF has a password".to_string());
        }
        let (seen, is_incomplete) = pdf_seen_text(&doc, MAX_UNPACKED);
        self.part("", &seen.text);
        self.leave_out(HIDDEN, &seen.hidden);
        self.leave_out("text under a box that was painted over it", &seen.covered);
        self.leave_out(
            "the invisible words behind a scanned page",
            &seen.behind_scan,
        );
        let notes = crate::pdf_extras::pdf_notes(&doc);
        self.leave_out("notes and properties", &notes);
        if is_incomplete {
            let why = "Some letters of the PDF, which do not say what they are, or are too many";
            self.not_read.push(why.to_string());
        }
        let inline = pdf_shown_text(&doc, MAX_UNPACKED).inline_pictures;
        let is_right_to_left =
            |c: char| matches!(c, '\u{590}'..='\u{8FF}' | '\u{FB1D}'..='\u{FEFC}');
        if self.text.chars().any(is_right_to_left) {
            let why =
                "Whether Arabic and Hebrew words are in the right order, which a PDF does not say";
            self.not_read.push(why.to_string());
        }
        if let Some(pictures) = read_pdf_pictures(&doc, &inline) {
            if crate::picture_text::is_enabled() {
                self.picture("Text in pictures:", pictures);
            } else {
                self.not_read.push(NO_PICTURES.to_string());
            }
        }
        Ok(())
    }

    fn read_rtf(&mut self, source: &str) {
        let (mut shown, mut hidden) = (String::new(), String::new());
        for piece in rtf_pieces(source) {
            let into = if piece.is_hidden {
                &mut hidden
            } else {
                &mut shown
            };
            into.push_str(&piece.text);
        }
        self.part("", &shown);
        self.leave_out(HIDDEN, &hidden);
        if source.contains("\\pict") {
            self.not_read.push(NO_PICTURES.to_string());
        }
    }

    fn read_page(&mut self, source: &str) {
        let page = page_text(source);
        let mut shown = String::new();
        for span in page.spans {
            match span.fate {
                // Spaces before a new line or cell are not shown.
                Fate::Shown if span.place.is_empty() && !span.text.trim().is_empty() => {
                    shown.push_str(&span.text);
                }
                Fate::Shown if span.place.is_empty() => {
                    while shown.ends_with(' ') {
                        shown.pop();
                    }
                    shown.push_str(&span.text);
                }
                Fate::Shown => {
                    let is_start = shown.is_empty() || shown.ends_with(['\n', '\t', ' ']);
                    shown.push_str(if is_start {
                        span.text.trim_start_matches(' ')
                    } else {
                        &span.text
                    });
                }
                Fate::Hidden => self.leave_out(HIDDEN, &span.text),
                Fate::Comment => self.leave_out("comments", &span.text),
            }
        }
        if page.is_unsure {
            let why =
                "Whether the layout of the page hides some of the text, which Gantry cannot tell";
            self.not_read.push(why.to_string());
        }
        if page.has_added_text {
            self.not_read
                .push("Text that the style sheet of the page adds".to_string());
        }
        self.part("", &shown);
    }

    fn read_mail(&mut self, file: &[u8], nesting: usize) -> Result<(), String> {
        if nesting >= DEEPEST {
            return Err("It is a mail in a mail in a mail".to_string());
        }
        let parts = extract_mime_parts(file).map_err(|why| format!("The mail: {why}"))?;
        self.part("", &shown_headers(file));
        let is_page = |part: &MimePart| {
            let name = part.name.to_ascii_lowercase();
            part.kind == MimePartKind::Text && (name.ends_with(".html") || name.ends_with(".htm"))
        };
        // Of two ways to say the same, a mail program shows the page.
        let has_page = |part: &MimePart| {
            let mut others = parts.iter().filter(|other| is_page(other));
            part.alternative.is_some() && others.any(|other| other.alternative == part.alternative)
        };
        for part in &parts {
            match part.kind {
                MimePartKind::Text => match part.text() {
                    Ok(page) if is_page(part) => self.read_page(&page),
                    Ok(text) if has_page(part) => {
                        self.leave_out("the plain text that comes with the page", &text);
                    }
                    Ok(text) => self.part("", &text),
                    Err(why) => self.not_read.push(format!("The message: {why}")),
                },
                // They are in the message before them.
                MimePartKind::Enclosed => {}
                MimePartKind::Attachment | MimePartKind::Message => {
                    let mut inner = Self::default();
                    let read = inner.read(&part.bytes, &part.name, nesting + 1);
                    self.attachment(&part.name, inner, read);
                }
            }
        }
        Ok(())
    }

    /// Add what was read in a file that comes with a mail.
    fn attachment(&mut self, name: &str, inner: Self, read: Result<(), String>) {
        if let Err(why) = read {
            self.not_read.push(format!("{name}: {why}"));
            return;
        }
        self.part(&format!("Attachment {name}:"), &inner.text);
        for left in inner.left_out {
            let what = format!("{} of {name}", left.what);
            self.left_out.push(LeftOut { what, ..left });
        }
        let not_read = inner.not_read.into_iter();
        self.not_read
            .extend(not_read.map(|why| format!("{name}: {why}")));
    }

    fn read_outlook(&mut self, message: &Message, nesting: usize) -> Result<(), String> {
        if nesting >= DEEPEST {
            return Err("It is a mail in a mail in a mail".to_string());
        }
        self.part("", &message.shown_headers());
        self.leave_out(
            "headers that a mail program does not show",
            &message.headers,
        );
        let mut others = vec![&message.plain];
        if let Some(page) = &message.page {
            self.read_page(page);
        } else if let Some(rtf) = &message.rtf {
            self.read_rtf(rtf);
        } else if let Some(plain) = others.pop().and_then(Option::as_ref) {
            self.part("", plain);
        }
        for text in others.into_iter().flatten() {
            self.leave_out("the plain text that comes with the page", text);
        }
        for attachment in &message.attachments {
            let mut inner = Self::default();
            let read = match &attachment.content {
                Content::File(file) => inner.read(file, &attachment.name, nesting + 1),
                Content::Message(message) => inner.read_outlook(message, nesting + 1),
                Content::Other => Err("It is an object of another program, or a link".to_string()),
            };
            // Pictures in the text are not listed either.
            if attachment.is_hidden && !inner.text.is_empty() {
                self.leave_out("attachments that a mail program does not show", &inner.text);
                continue;
            }
            self.attachment(&attachment.name, inner, read);
        }
        Ok(())
    }

    fn read_zip(&mut self, file: &[u8], kind: &str) -> Result<(), String> {
        let mut left = Left {
            bytes: MAX_UNPACKED as u64,
            has_missed: false,
        };
        let result = self.read_parts(file, kind, &mut left);
        if left.has_missed {
            let why = "Some parts of the file, because of the size, or because they are damaged";
            self.not_read.push(why.to_string());
        }
        result
    }

    fn read_parts(&mut self, file: &[u8], kind: &str, left: &mut Left) -> Result<(), String> {
        let mut zip = open_zip_validated(file).map_err(|_| "The file is damaged".to_string())?;
        let styles = zip_styles(&mut zip);

        let has = |zip: &Zip, start: &str| {
            zip.file_names()
                .any(|n| n.is_ok_and(|n| n.starts_with(start)))
        };
        if let Some(document) = part_of(&mut zip, "word/document.xml", left) {
            self.show("", &document, &styles);
            let relations = part_of(&mut zip, "word/_rels/document.xml.rels", left);
            let relations = relations
                .map(|xml| relations_of(&xml, ""))
                .unwrap_or_default();
            let used = pages_with(&document, &relations);
            let mut others: Vec<String> = names(&zip, "word/", ".xml");
            others.retain(|n| {
                ["header", "footer", "footnotes", "endnotes"]
                    .iter()
                    .any(|k| n.contains(k))
            });
            for name in others {
                let part = part_of(&mut zip, &name, left);
                let short = name.trim_start_matches("word/");
                if (name.contains("header") || name.contains("footer")) && !used.contains(short) {
                    let part = shown_in(&part.unwrap_or_default(), &styles, true);
                    self.leave_out("headers and footers that no page has", &part.shown);
                    continue;
                }
                let title = match () {
                    () if name.contains("header") => "At the top of the page:",
                    () if name.contains("footer") => "At the bottom of the page:",
                    () => "Notes:",
                };
                self.show(title, &part.unwrap_or_default(), &styles);
            }
            let comments = part_of(&mut zip, "word/comments.xml", left);
            self.leave_out(
                "comments",
                &shown_in(&comments.unwrap_or_default(), &styles, true).shown,
            );
            for name in names(&zip, "word/diagrams/data", ".xml") {
                let diagram = part_of(&mut zip, &name, left).unwrap_or_default();
                self.show("In a diagram:", &diagram, &styles);
            }
            for (is_there, what) in [
                (has(&zip, "word/media/"), NO_PICTURES),
                (has(&zip, "word/charts/"), CHARTS),
                (
                    document.contains("<w:altChunk"),
                    "Parts of the document that are other files",
                ),
                (
                    document.contains("<w:numPr") || styles.has_numbers,
                    "Numbers of lists and clauses",
                ),
                (
                    has_far_boxes(&document),
                    "Whether all boxes are on the page",
                ),
            ] {
                if is_there {
                    self.not_read.push(what.to_string());
                }
            }
            return Ok(());
        }
        if let Some(show) = part_of(&mut zip, "ppt/presentation.xml", left) {
            let relations = part_of(&mut zip, "ppt/_rels/presentation.xml.rels", left);
            let relations = relations
                .map(|xml| relations_of(&xml, "ppt/"))
                .unwrap_or_default();
            let mut styles = styles;
            styles.slide = size_of_slides(&show);
            // The layouts and masters by name: how light they are, what is behind them, and their text.
            let mut behind: BTreeMap<String, (Option<f32>, Option<String>, String)> =
                BTreeMap::new();
            let mut number = 0;
            let mut unlisted = names(&zip, "ppt/slides/", ".xml");
            for id in slides_of(&show) {
                number += 1;
                let path = relations.get(&id).cloned();
                unlisted.retain(|name| Some(name) != path.as_ref());
                // What a slide has from its layout, and that from its master.
                let mut next = self.behind(&mut zip, path.as_deref(), "slideLayouts/", left);
                styles.ground = None;
                // A layout, and a master behind it.
                for _ in 0..2 {
                    let Some(name) = next.take() else { break };
                    if !behind.contains_key(&name) {
                        let part = part_of(&mut zip, &name, left).unwrap_or_default();
                        let master = self.behind(&mut zip, Some(&name), "slideMasters/", left);
                        // A master has layouts, and none behind it.
                        let master = master.filter(|_| name.contains("slideLayouts/"));
                        let text = without_placeholders(&part);
                        behind.insert(name.clone(), (ground_of(&part), master, text));
                    }
                    let (ground, master, _) = &behind[&name];
                    styles.ground = styles.ground.or(*ground);
                    next = master.clone();
                }
                let slide = path.and_then(|path| part_of(&mut zip, &path, left));
                let Some(slide) = slide else {
                    self.not_read.push(format!("Slide {number}"));
                    continue;
                };
                if is_hidden_slide(&slide) {
                    self.leave_out("hidden slides", &shown_in(&slide, &styles, true).shown);
                } else {
                    self.show(&format!("Slide {number}:"), &slide, &styles);
                }
            }
            for (_, _, text) in behind.into_values() {
                self.show("On several slides:", &text, &styles);
            }
            for name in names(&zip, "ppt/diagrams/data", ".xml") {
                let diagram = part_of(&mut zip, &name, left).unwrap_or_default();
                self.show("In a diagram:", &diagram, &styles);
            }
            if has(&zip, "ppt/charts/") {
                self.not_read.push(CHARTS.to_string());
            }
            for name in unlisted {
                let slide = part_of(&mut zip, &name, left).unwrap_or_default();
                let found = shown_in(&slide, &styles, true);
                let text = found.shown + " " + &found.hidden;
                self.leave_out("slides that the presentation does not show", &text);
            }
            for name in names(&zip, "ppt/notesSlides/", ".xml") {
                let notes = part_of(&mut zip, &name, left).unwrap_or_default();
                self.leave_out(
                    "notes of the speaker",
                    &shown_in(&notes, &styles, true).shown,
                );
            }
            if has(&zip, "ppt/media/") {
                self.not_read.push(NO_PICTURES.to_string());
            }
            return Ok(());
        }
        if let Some(workbook) = read_workbook(&mut zip, left.bytes) {
            self.read_sheets(&workbook);
            if workbook.has_conditions {
                let why = "Whether a condition makes some letters white";
                self.not_read.push(why.to_string());
            }
            for name in names(&zip, "xl/drawings/", ".xml") {
                let drawing = part_of(&mut zip, &name, left).unwrap_or_default();
                self.show("In shapes:", &drawing, &styles);
            }
            for name in names(&zip, "xl/comments", ".xml") {
                let comments = part_of(&mut zip, &name, left).unwrap_or_default();
                self.leave_out("comments", &shown_in(&comments, &styles, true).shown);
            }
            if has(&zip, "xl/charts/") || has(&zip, "xl/media/") {
                self.not_read
                    .push("Text in pictures and charts".to_string());
            }
            return Ok(());
        }
        if let Some(content) = part_of(&mut zip, "content.xml", left) {
            self.show("", &content, &styles);
            if let Some(pages) = part_of(&mut zip, "styles.xml", left) {
                let masters = pages
                    .find("<office:master-styles")
                    .map_or("", |at| &pages[at..]);
                self.show("At the top and bottom of the page:", masters, &styles);
            }
            if kind.contains("spreadsheet") || kind.contains("calc") || kind.contains("ods") {
                let why = "Whether sheets or columns are hidden, which can be in the text";
                self.not_read.push(why.to_string());
            }
            if has(&zip, "Pictures/") {
                self.not_read.push(NO_PICTURES.to_string());
            }
            return Ok(());
        }
        Err(match kind.starts_with("archive/") {
            true => "An archive has no text of its own. Ask for one of the files in it".to_string(),
            false => "Gantry cannot read text in this kind of file".to_string(),
        })
    }

    /// The part of this kind that another one builds on.
    fn behind(
        &self,
        zip: &mut Zip,
        name: Option<&str>,
        kind: &str,
        left: &mut Left,
    ) -> Option<String> {
        let (folder, name) = name?.rsplit_once('/')?;
        let relations = part_of(zip, &format!("{folder}/_rels/{name}.rels"), left)?;
        let all = relations_of(&relations, "");
        let target = all.into_values().find(|target| target.contains(kind))?;
        Some(format!(
            "ppt/{}",
            target.trim_start_matches("../").trim_start_matches("ppt/")
        ))
    }

    fn show(&mut self, title: &str, xml: &str, styles: &Styles) {
        let found = shown_in(
            xml,
            styles,
            !(xml.contains("<office:") || xml.contains("<text:")),
        );
        self.part(title, &found.shown);
        self.leave_out(HIDDEN, &found.hidden);
        self.leave_out("deleted text of tracked changes", &found.deleted);
    }

    fn read_sheets(&mut self, workbook: &Workbook) {
        for sheet in &workbook.sheets {
            let mut text = String::new();
            for row in &sheet.rows {
                let mut column = row.first().map_or(0, |cell| cell.column);
                for cell in row {
                    let gap = cell.column.saturating_sub(column).min(MOST_GAP);
                    text.push_str(&"\t".repeat(gap));
                    text.push_str(&cell.shown.replace(['\n', '\r', '\t'], " "));
                    column = cell.column;
                    let what = if sheet.is_hidden {
                        "hidden sheets"
                    } else {
                        "hidden cells, and cells in white or tiny letters"
                    };
                    self.leave_out(what, &cell.hidden);
                }
                text.push('\n');
            }
            if !sheet.is_hidden {
                self.part(&format!("Sheet {}:", sheet.name), &text);
                self.part("On each printed page:", &sheet.on_pages);
            }
        }
        if workbook.is_cut {
            self.not_read
                .push("Some sheets, because of the size".to_string());
        }
    }
}

const HIDDEN: &str = "hidden, white, or tiny text";
const NO_PICTURES: &str = "Text in pictures";
const CHARTS: &str = "Text and numbers in charts";

fn is_page(text: &str) -> bool {
    let start: String = text.trim_start().chars().take(200).collect();
    let start = start.to_ascii_lowercase();
    ["<!doctype html", "<html", "<body", "<head"]
        .iter()
        .any(|tag| start.contains(tag))
}

/// The lines at the top of a mail that a mail program shows.
fn shown_headers(mail: &[u8]) -> String {
    const SHOWN: [&str; 5] = ["from", "to", "cc", "date", "subject"];
    let text = String::from_utf8_lossy(&mail[..mail.len().min(256 * 1024)]);
    let text = text.replace("\r\n", "\n");
    let headers = text.split("\n\n").next().unwrap_or_default();
    let unfolded = headers.replace("\n ", " ").replace("\n\t", " ");
    let lines = unfolded.lines().filter(|line| {
        let name = line.split(':').next().unwrap_or_default().trim();
        SHOWN.contains(&name.to_ascii_lowercase().as_str())
    });
    let lines: Vec<String> = lines.map(decode_encoded_words).collect();
    lines.join("\n")
}

/// How much may still be unpacked, and whether something was not.
struct Left {
    bytes: u64,
    has_missed: bool,
}

/// The text of a part. `None` if it is not there, or if it cannot be read, which is noted.
fn part_of(zip: &mut Zip, name: &str, left: &mut Left) -> Option<String> {
    let entry = zip.by_name(name).ok()?;
    let read = || {
        if entry.size() > left.bytes {
            return None;
        }
        let mut content = Vec::new();
        entry.take(left.bytes).read_to_end(&mut content).ok()?;
        left.bytes -= content.len() as u64;
        decode_xml_part(&content).ok()
    };
    let part = read();
    left.has_missed |= part.is_none();
    part
}

/// The parts whose names start and end like this, in the order of their numbers.
fn names(zip: &Zip, start: &str, end: &str) -> Vec<String> {
    let all = zip.file_names().filter_map(|name| name.ok());
    let mut names: Vec<String> = all
        .filter(|name| name.starts_with(start) && name.ends_with(end) && !name.contains("_rels"))
        .map(|name| name.to_string())
        .collect();
    names.sort_by_key(|name| (name.len(), name.clone()));
    names
}

/// The parts that a part names, by their IDs. `folder` is where it is itself.
fn relations_of(xml: &str, folder: &str) -> HashMap<String, String> {
    let mut all = relations(xml);
    for target in all.values_mut() {
        *target = match target.strip_prefix('/') {
            Some(path) => path.to_string(),
            None => format!("{folder}{target}"),
        };
    }
    all
}

/// The headers and footers that some page of a Word document has.
fn pages_with(document: &str, relations: &HashMap<String, String>) -> HashSet<String> {
    let mut used = HashSet::new();
    let (mut firsts, mut has_first) = (Vec::new(), false);
    crate::sheet_text::each_element(document, |e| match e.local_name().as_ref() {
        "headerReference" | "footerReference" => {
            let name = value_of(e, "id").and_then(|id| relations.get(&id).cloned());
            // One for the first page only counts if the section says that its first page is special.
            match value_of(e, "type").as_deref() {
                Some("first") => firsts.extend(name),
                _ => used.extend(name),
            }
        }
        "titlePg" => has_first |= !matches!(value_of(e, "val").as_deref(), Some("0" | "false")),
        _ => {}
    });
    if has_first {
        used.extend(firsts);
    }
    used
}

/// Whether some box is so far from where it belongs that it may be next to the page.
fn has_far_boxes(document: &str) -> bool {
    const FAR: f64 = 7_500_000.0;
    let places = document
        .split("posOffset>")
        .skip(1)
        .filter_map(|rest| rest.split('<').next());
    places
        .filter_map(|place| place.parse::<f64>().ok())
        .any(|place| !(-1_000_000.0..FAR).contains(&place))
}

fn size_of_slides(show: &str) -> Option<(f32, f32)> {
    let mut size = None;
    crate::sheet_text::each_element(show, |e| {
        if e.local_name().as_ref() == "sldSz" {
            let number = |name| value_of(e, name).and_then(|n| n.parse::<f32>().ok());
            size = number("cx").zip(number("cy"));
        }
    });
    size
}

/// How light the background is that a layout or a master paints.
fn ground_of(xml: &str) -> Option<f32> {
    let start = xml.find("<p:bg>")?;
    let end = xml[start..].find("</p:bg>")? + start;
    let mut ground = None;
    crate::sheet_text::each_element(&xml[start..end], |e| {
        let value = value_of(e, "val").unwrap_or_default();
        match e.local_name().as_ref() {
            "srgbClr" => {
                let light = crate::qr_codes::lightness(&value);
                ground = ground.or(light.map(|light| f32::from(light) / 255.0));
            }
            "schemeClr" => {
                let is_light = matches!(value.as_str(), "bg1" | "lt1" | "bg2" | "lt2");
                ground = ground.or(Some(if is_light { 1.0 } else { 0.4 }));
            }
            _ => {}
        }
    });
    ground
}

/// A layout or master without the places that slides fill, which say things such as "Click to add a
/// title".
fn without_placeholders(xml: &str) -> String {
    let mut out = String::with_capacity(xml.len());
    let mut rest = xml;
    while let Some(start) = rest.find("<p:sp>") {
        let end = rest[start..]
            .find("</p:sp>")
            .map_or(rest.len(), |end| start + end + 7);
        out.push_str(&rest[..start]);
        let shape = &rest[start..end];
        if !shape.contains("<p:ph") {
            out.push_str(shape);
        }
        rest = &rest[end..];
    }
    out + rest
}

/// The slides of a presentation in their order.
fn slides_of(xml: &str) -> Vec<String> {
    let mut slides = Vec::new();
    crate::sheet_text::each_element(xml, |e| {
        if e.local_name().as_ref() == "sldId" {
            // The other `id` is a number.
            let id = e
                .attributes()
                .flatten()
                .find(|a| a.key.as_ref().ends_with(":id"));
            let id = id.and_then(|a| {
                a.normalized_value(XmlVersion::default())
                    .ok()
                    .map(|v| v.into_owned())
            });
            slides.extend(id);
        }
    });
    slides
}

fn is_hidden_slide(xml: &str) -> bool {
    let mut is_hidden = false;
    crate::sheet_text::each_element(xml, |e| {
        if e.local_name().as_ref() == "sld" {
            is_hidden |= matches!(value_of(e, "show").as_deref(), Some("0" | "false"));
        }
    });
    is_hidden
}

#[derive(Default)]
struct Shown {
    shown: String,
    hidden: String,
    deleted: String,
}

/// What a part of a Word, PowerPoint, or OpenDocument file shows, with a line for each paragraph and
/// row, and a tab between cells.
fn shown_in(xml: &str, styles: &Styles, is_microsoft: bool) -> Shown {
    /// Other forms of the same content, and what is not part of the text.
    const PASSED_OVER: [&str; 8] = [
        "Fallback",
        "instrText",
        "annotation",
        "tracked-changes",
        "automatic-styles",
        "scripts",
        "font-face-decls",
        "sequence-decls",
    ];
    let mut out = Shown::default();
    let mut around = Surroundings::new(styles);
    let mut passed_over = 0;
    let (mut in_deleted, mut in_cell) = (0_usize, 0_usize);
    // Other elements of Word and PowerPoint have numbers in them, such as where a box is.
    let mut in_text = !is_microsoft;
    // A box that can be ticked: how it is at first, and what somebody made of it.
    let mut tick: Option<bool> = None;
    let mut reader = Reader::from_str(xml);
    loop {
        let event = reader.read_event();
        let text = match &event {
            Ok(Event::Start(e)) => {
                let name = e.local_name();
                if passed_over > 0 || PASSED_OVER.contains(&name.as_ref()) {
                    passed_over += 1;
                    continue;
                }
                around.enter(e);
                match name.as_ref() {
                    "t" | "delText" if is_microsoft => in_text = true,
                    "checkBox" => tick = Some(false),
                    "del" | "moveFrom" => in_deleted += 1,
                    "tc" | "table-cell" => in_cell += 1,
                    _ => {}
                }
                continue;
            }
            Ok(Event::End(e)) => {
                if passed_over > 0 {
                    passed_over -= 1;
                    continue;
                }
                let name = e.local_name();
                around.leave(name.as_ref());
                match name.as_ref() {
                    "t" | "delText" if is_microsoft => in_text = false,
                    "checkBox" => {
                        let is_on = tick.take().unwrap_or(false);
                        out.shown.push_str(if is_on { "[x]" } else { "[ ]" });
                    }
                    "del" | "moveFrom" => in_deleted = in_deleted.saturating_sub(1),
                    "tc" | "table-cell" => {
                        in_cell = in_cell.saturating_sub(1);
                        while out.shown.ends_with([' ', '\n']) {
                            out.shown.pop();
                        }
                        out.shown.push('\t');
                    }
                    "tr" | "table-row" => out.shown.push('\n'),
                    // A cell is one line of the table.
                    "p" | "h" => out.shown.push(if in_cell > 0 { ' ' } else { '\n' }),
                    _ => {}
                }
                continue;
            }
            Ok(Event::Empty(e)) => {
                if passed_over == 0 {
                    around.pass(e);
                    match e.local_name().as_ref() {
                        "tab" | "ptab" => out.shown.push('\t'),
                        "br" | "cr" | "line-break" => out.shown.push('\n'),
                        "s" | "noBreakHyphen" => out.shown.push(' '),
                        "default" | "checked" if tick.is_some() => {
                            let value = value_of(e, "val");
                            tick = Some(!matches!(value.as_deref(), Some("0" | "false")));
                        }
                        "sym" => out
                            .shown
                            .push_str(symbol(&value_of(e, "char").unwrap_or_default())),
                        "table-cell" => out.shown.push('\t'),
                        "p" | "h" if in_cell == 0 => out.shown.push('\n'),
                        _ => {}
                    }
                }
                continue;
            }
            Ok(Event::Eof) | Err(_) => return out,
            Ok(event) => crate::sheet_text::text_of(event),
        };
        let Some(text) = text.filter(|_| passed_over == 0 && in_text) else {
            continue;
        };
        let into = if in_deleted > 0 {
            &mut out.deleted
        } else if around.look().is_unseen() {
            &mut out.hidden
        } else {
            &mut out.shown
        };
        into.push_str(&text);
    }
}

/// What a letter of a font with signs stands for, as far as it is a tick.
fn symbol(code: &str) -> &'static str {
    match code
        .to_ascii_uppercase()
        .trim_start_matches("F0")
        .trim_start_matches("00")
    {
        "FE" | "FD" | "FC" | "FB" | "52" | "53" | "54" | "78" => "[x]",
        "A8" | "6F" | "71" | "72" | "A3" => "[ ]",
        _ => "",
    }
}
