//! Takes orders for an AI out of a file where the file hides them from people.
//!
//! Only passages that hold orders go. White letters are often meant to be read, because they stand on
//! something dark, and nothing in the text says so.

use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};
use std::ops::Range;

use gantry_identify::{identify_bytes_with_name, open_zip_validated};
use lopdf::Document;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::ai_instructions::{are_orders, find};
use crate::cdr::{collect_mime_leaves, replace_mime_leaves};
use crate::hidden_text::{
    as_text, has_text, html_hidden_text, office_text, rtf_pieces, zip_styles, Piece, Search,
    MAX_UNPACKED,
};
use crate::pdf_text::without_hidden_text;
use crate::sheet_text::{read_workbook, string_pieces, Workbook};
use crate::text_looks::Styles;
use crate::visible_text::{
    character_reference, displayed_text, is_invisible, message_in_invisible_characters,
};
use crate::xml_text::decode_xml_part;

/// How much of the hidden text goes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Extent {
    Orders,
    Everything,
}

/// The orders that a file hides, or a message that it spells with characters that show nothing.
pub(crate) fn hidden_orders(bytes: &[u8], file_type: &str) -> Option<String> {
    let parts = Search::of(bytes, file_type).parts;
    parts.iter().find_map(|part| {
        let message = message_in_invisible_characters(&part.text);
        message.or_else(|| orders_in(&part.text).filter(|_| part.is_hidden))
    })
}

fn orders_in(text: &str) -> Option<String> {
    let found = find(text);
    let first = found.iter().find(|i| !i.is_weak).or(found.first());
    let excerpt = first.map(|i| i.excerpt.clone());
    excerpt.filter(|_| are_orders(&found))
}

/// The file without the orders that it hides. `None` if they cannot be taken out.
pub(crate) fn without_hidden_orders(bytes: &[u8], file_type: &str) -> Option<Vec<u8>> {
    // Orders can be in pieces, with words that everybody sees between them.
    [Extent::Orders, Extent::Everything]
        .into_iter()
        .filter_map(|extent| rewritten(bytes, file_type, extent, 0))
        .find(|out| hidden_orders(out, file_type).is_none())
}

fn rewritten(bytes: &[u8], file_type: &str, extent: Extent, nesting: usize) -> Option<Vec<u8>> {
    if bytes.starts_with(b"%PDF-") {
        let mut doc = Document::load_mem(bytes).ok()?;
        without_hidden_text(&mut doc, MAX_UNPACKED, |pieces| unwanted(pieces, extent));
        let mut out = Vec::new();
        doc.save_to(&mut out).ok()?;
        Some(out)
    } else if bytes.starts_with(b"PK\x03\x04") {
        rewritten_zip(bytes, extent)
    } else if file_type.starts_with("document/email") {
        if nesting > 2 {
            return None;
        }
        let mut changed = BTreeMap::new();
        for (index, leaf) in collect_mime_leaves(bytes).ok()?.into_iter().enumerate() {
            let kind = identify_bytes_with_name(&leaf.bytes, Some(&leaf.name)).file_type;
            let is_text = kind.starts_with("text/") || kind.starts_with("code/");
            if !(is_text || kind.starts_with("document/")) {
                continue;
            }
            let new = rewritten(&leaf.bytes, &kind, extent, nesting + 1);
            if let Some(new) = new.filter(|new| *new != leaf.bytes) {
                changed.insert(index, new.into());
            }
        }
        replace_mime_leaves(bytes, &changed).ok()
    } else if bytes.contains(&0) {
        None
    } else {
        let text = as_text(bytes);
        let cleaned = if text.trim_start().starts_with("{\\rtf") {
            without(&text, &unwanted(&rtf_pieces(&text), extent))
        } else {
            rewritten_page(&text, extent)?
        };
        Some(cleaned.into_bytes())
    }
}

/// The places of the pieces that hold orders. Those with nothing between them that people see are read
/// as one text.
fn unwanted(pieces: &[Piece], extent: Extent) -> Vec<Range<usize>> {
    let is_shown = |p: &Piece| !p.is_hidden && p.text.chars().any(char::is_alphanumeric);
    let mut places = Vec::new();
    for passage in pieces.split(is_shown) {
        let hidden = passage.iter().filter(|p| p.is_hidden);
        let is_unwanted = extent == Extent::Everything || {
            let text: String = passage.iter().map(|p| p.text.as_str()).collect();
            orders_in(&text).is_some()
        };
        if is_unwanted {
            places.extend(hidden.map(|p| p.place.clone()));
        }
    }
    places
}

fn without(source: &str, places: &[Range<usize>]) -> String {
    let mut out = String::with_capacity(source.len());
    let mut at = 0;
    for place in places {
        out.push_str(&source[at..place.start]);
        at = place.end;
    }
    out.push_str(&source[at..]);
    out
}

fn rewritten_page(source: &str, extent: Extent) -> Option<String> {
    let mut pieces = Vec::new();
    let mut at = 0;
    for element in html_hidden_text(source) {
        let between = &source[at..element.place.start];
        at = element.place.end;
        let is_page = matches!(element.name.as_str(), "html" | "body");
        for (place, text, is_hidden) in [
            (0..0, between, false),
            (element.place, element.text.as_str(), true),
        ] {
            let shown = displayed_text(text).filter(|_| !is_hidden);
            pieces.push(Piece {
                place,
                text: shown.unwrap_or_else(|| text.to_string()) + "\n",
                is_hidden,
            });
        }
        // Nothing would be left.
        if is_page && !unwanted(&pieces[pieces.len() - 1..], extent).is_empty() {
            return None;
        }
    }
    let page = without(source, &unwanted(&pieces, extent));
    let shown = displayed_text(&page).unwrap_or_default() + "\n\n" + &page;
    Some(without_message(page, &shown))
}

/// The file without characters that show nothing, if they spell a message.
fn without_message(source: String, shown: &str) -> String {
    if message_in_invisible_characters(shown).is_none() {
        return source;
    }
    let mut out = String::with_capacity(source.len());
    let mut at = 0;
    while let Some(c) = source[at..].chars().next() {
        let reference = (c == '&').then_some(&source[at..]);
        if let Some((mut said, length)) = reference.and_then(character_reference) {
            if !said.all(is_invisible) {
                out.push_str(&source[at..at + length]);
            }
            at += length;
            continue;
        }
        if !is_invisible(c) {
            out.push(c);
        }
        at += c.len_utf8();
    }
    out
}

fn rewritten_zip(bytes: &[u8], extent: Extent) -> Option<Vec<u8>> {
    let mut archive = open_zip_validated(bytes).ok()?;
    let styles = zip_styles(&mut archive);
    let workbook = read_workbook(&mut archive, MAX_UNPACKED as u64);
    let mut out = ZipWriter::new(Cursor::new(Vec::new()));
    let mut left = MAX_UNPACKED as u64;
    for index in 0..archive.len() {
        let mut content = Vec::new();
        let mut entry = archive.by_index(index).ok()?;
        let name = entry.name().ok()?.into_owned();
        if has_text(&name) {
            left = left.checked_sub(entry.size())?;
            let limited = &mut entry.by_ref().take(left + 1);
            limited.read_to_end(&mut content).ok()?;
        }
        drop(entry);
        if let Some(new) = rewritten_part(&name, &content, &styles, workbook.as_ref(), extent)? {
            let options =
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            out.start_file(name, options).ok()?;
            out.write_all(new.as_bytes()).ok()?;
        } else {
            out.raw_copy_file(archive.by_index_raw(index).ok()?).ok()?;
        }
    }
    Some(out.finish().ok()?.into_inner())
}

/// The new text of a part of a ZIP file, if it changes. Fails if it cannot be read or changed.
fn rewritten_part(
    name: &str,
    content: &[u8],
    styles: &Styles,
    workbook: Option<&Workbook>,
    extent: Extent,
) -> Option<Option<String>> {
    if content.is_empty() {
        return Some(None);
    }
    if !name.ends_with(".xml") {
        let page = as_text(content);
        let new = rewritten_page(&page, extent)?;
        return Some(Some(new).filter(|new| *new != page));
    }
    let xml = decode_xml_part(content).ok()?;
    let text = office_text(&xml, styles);
    let pieces = match workbook.filter(|_| name == "xl/sharedStrings.xml") {
        Some(workbook) => string_pieces(&xml, &workbook.seen),
        None => text.pieces,
    };
    let new = without_message(without(&xml, &unwanted(&pieces, extent)), &text.all);
    if new == xml {
        return Some(None);
    }
    // The declaration names the character set, so it has to stay.
    let is_same_set = content.ends_with(xml.as_bytes());
    is_same_set.then_some(Some(new))
}
