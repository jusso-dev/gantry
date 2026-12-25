//! What the cells of an Excel workbook show, and what they hide.

use std::collections::{HashMap, HashSet};
use std::io::{Cursor, Read};

use chrono::{Duration, NaiveDate};
use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion};
use zip::ZipArchive;

use crate::hidden_text::Piece;
use crate::text_looks::{excel_colour, value_of, Look};
use crate::xml_text::decode_xml_part;

/// Cells that are read at most, from all sheets.
const MOST_CELLS: usize = 1_000_000;

#[derive(Debug, Default)]
pub(crate) struct Workbook {
    pub(crate) sheets: Vec<Sheet>,
    /// The passages of shared strings that some cell shows, by the number of the string and of the
    /// passage in it.
    pub(crate) seen: HashSet<(usize, usize)>,
    /// Whether there was more than is read.
    pub(crate) is_cut: bool,
}

#[derive(Debug, Default)]
pub(crate) struct Sheet {
    pub(crate) name: String,
    pub(crate) is_hidden: bool,
    pub(crate) rows: Vec<Vec<Cell>>,
}

#[derive(Debug, Default)]
pub(crate) struct Cell {
    /// From 0.
    pub(crate) column: usize,
    pub(crate) shown: String,
    pub(crate) hidden: String,
}

/// Some text with the same look.
struct Passage {
    text: String,
    look: Look,
}

/// How a cell looks, by the number of its style.
#[derive(Clone, Copy, Default)]
struct Style {
    look: Look,
    is_date: bool,
}

pub(crate) type Zip<'a> = ZipArchive<Cursor<&'a [u8]>>;

/// `None` if this is no workbook.
pub(crate) fn read_workbook(zip: &mut Zip, mut left: u64) -> Option<Workbook> {
    let mut part = |name: &str| {
        let entry = zip.by_name(name).ok()?;
        if entry.size() > left {
            return None;
        }
        let mut content = Vec::new();
        entry.take(left).read_to_end(&mut content).ok()?;
        left -= content.len() as u64;
        decode_xml_part(&content).ok()
    };
    let workbook = part("xl/workbook.xml")?;
    let relations = relations(&part("xl/_rels/workbook.xml.rels")?);
    let strings = part("xl/sharedStrings.xml").map_or_else(Vec::new, |xml| strings(&xml));
    let styles = part("xl/styles.xml").map_or_else(Vec::new, |xml| styles(&xml));
    let mut out = Workbook::default();
    let mut cells = 0;
    each_element(&workbook, |e| {
        if e.local_name().as_ref() != "sheet" {
            return;
        }
        let target = value_of(e, "id").and_then(|id| relations.get(&id));
        let Some(target) = target else { return };
        let path = match target.strip_prefix('/') {
            Some(path) => path.to_string(),
            None => format!("xl/{target}"),
        };
        let mut sheet = Sheet {
            name: value_of(e, "name").unwrap_or_default(),
            is_hidden: value_of(e, "state").is_some_and(|state| state != "visible"),
            rows: Vec::new(),
        };
        match part(&path) {
            Some(xml) => {
                let mut reading = Reading {
                    strings: &strings,
                    styles: &styles,
                    seen: &mut out.seen,
                    cells: &mut cells,
                };
                out.is_cut |= !reading.read(&xml, &mut sheet);
            }
            None => out.is_cut = true,
        }
        out.sheets.push(sheet);
    });
    Some(out)
}

pub(crate) fn each_element(xml: &str, mut visit: impl FnMut(&BytesStart)) {
    let mut reader = Reader::from_str(xml);
    loop {
        match reader.read_event() {
            Ok(Event::Start(e) | Event::Empty(e)) => visit(&e),
            Ok(Event::Eof) | Err(_) => return,
            _ => {}
        }
    }
}

pub(crate) fn relations(xml: &str) -> HashMap<String, String> {
    let mut all = HashMap::new();
    each_element(xml, |e| {
        if let (Some(id), Some(target)) = (value_of(e, "Id"), value_of(e, "Target")) {
            all.insert(id, target);
        }
    });
    all
}

fn styles(xml: &str) -> Vec<Style> {
    let (mut fonts, mut fills, mut all) = (Vec::new(), Vec::new(), Vec::new());
    let mut formats: HashMap<String, String> = HashMap::new();
    let mut section = String::new();
    let mut is_filled = false;
    let mut reader = Reader::from_str(xml);
    loop {
        let e = match reader.read_event() {
            Ok(Event::Start(e) | Event::Empty(e)) => e,
            Ok(Event::Eof) | Err(_) => return all,
            _ => continue,
        };
        let name = e.local_name();
        let name = name.as_ref();
        let number = |attribute| value_of(&e, attribute).and_then(|v| v.parse::<usize>().ok());
        match (section.as_str(), name) {
            (
                _,
                "fonts" | "fills" | "cellXfs" | "cellStyleXfs" | "dxfs" | "numFmts" | "borders",
            ) => {
                section = name.to_string();
            }
            ("numFmts", "numFmt") => {
                let format = (value_of(&e, "numFmtId"), value_of(&e, "formatCode"));
                if let (Some(id), Some(code)) = format {
                    formats.insert(id, code);
                }
            }
            ("fonts", "font") => fonts.push(Look::default()),
            ("fonts", _) => {
                if let Some(font) = fonts.last_mut() {
                    font.follow_excel(&e);
                }
            }
            ("fills", "fill") => fills.push(None),
            ("fills", "patternFill") => {
                is_filled = value_of(&e, "patternType").is_some_and(|kind| kind != "none");
            }
            ("fills", "fgColor") if is_filled => {
                if let Some(fill) = fills.last_mut() {
                    *fill = excel_colour(&e);
                }
            }
            ("cellXfs", "xf") => {
                let font = number("fontId").and_then(|id| fonts.get(id)).copied();
                let fill = number("fillId").and_then(|id| fills.get(id)).copied();
                let id = value_of(&e, "numFmtId").unwrap_or_default();
                let format = formats.get(&id).map(String::as_str);
                let mut look = font.unwrap_or_default().on(fill.flatten());
                // Nothing for a positive number, a negative one, zero, and text.
                if format.is_some_and(|code| code.trim() == ";;;") {
                    look = Look::hidden();
                }
                let is_date = match format {
                    Some(code) => is_date_format(code),
                    None => matches!(id.parse(), Ok(14..=17 | 22 | 27..=36 | 50..=58)),
                };
                all.push(Style { look, is_date });
            }
            _ => {}
        }
    }
}

/// Whether a format has a day, a month, or a year outside of quotes and brackets.
fn is_date_format(code: &str) -> bool {
    let mut is_text = false;
    let mut in_brackets = false;
    let mut letters = code.chars();
    while let Some(c) = letters.next() {
        match c {
            '"' => is_text = !is_text,
            '\\' | '_' | '*' => drop(letters.next()),
            '[' => in_brackets = true,
            ']' => in_brackets = false,
            'd' | 'y' | 'D' | 'Y' if !is_text && !in_brackets => return true,
            _ => {}
        }
    }
    false
}

/// The shared strings. Each has a passage for each look.
fn strings(xml: &str) -> Vec<Vec<Passage>> {
    let mut all: Vec<Vec<Passage>> = Vec::new();
    let mut look = Look::default();
    let mut in_text = false;
    let mut reader = Reader::from_str(xml);
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => match e.local_name().as_ref() {
                "si" => all.push(Vec::new()),
                "r" => look = Look::default(),
                // How to say it is not shown in the cell.
                "rPh" => in_text = false,
                "t" => {
                    in_text = true;
                    if let Some(string) = all.last_mut() {
                        let text = String::new();
                        string.push(Passage { text, look });
                    }
                }
                _ => look.follow_excel(&e),
            },
            Ok(Event::Empty(e)) => match e.local_name().as_ref() {
                "si" => all.push(Vec::new()),
                _ => look.follow_excel(&e),
            },
            Ok(Event::End(e)) => match e.local_name().as_ref() {
                "t" => in_text = false,
                "r" | "si" => look = Look::default(),
                _ => {}
            },
            Ok(Event::Eof) | Err(_) => return all,
            Ok(event) if in_text => {
                let passage = all.last_mut().and_then(|string| string.last_mut());
                if let (Some(passage), Some(text)) = (passage, text_of(&event)) {
                    passage.text.push_str(&text);
                }
            }
            _ => {}
        }
    }
}

/// The text of the shared strings with its places. What no cell shows is hidden.
pub(crate) fn string_pieces(xml: &str, seen: &HashSet<(usize, usize)>) -> Vec<Piece> {
    let mut pieces: Vec<Piece> = Vec::new();
    // The number of the string, and of the passage in it, each from 1.
    let (mut string, mut passage) = (0_usize, 0_usize);
    let mut in_text = false;
    let mut reader = Reader::from_str(xml);
    let mut end = 0;
    loop {
        let event = reader.read_event();
        let start = std::mem::replace(&mut end, reader.buffer_position() as usize);
        match event {
            Ok(Event::Start(e)) => match e.local_name().as_ref() {
                "si" => {
                    (string, passage) = (string + 1, 0);
                    // Cells have nothing to do with each other. Formulas may need the others.
                    pieces.push(Piece {
                        place: end..end,
                        text: "Another cell\n".to_string(),
                        is_hidden: false,
                    });
                }
                "t" => (passage, in_text) = (passage + 1, true),
                _ => {}
            },
            Ok(Event::Empty(e)) if e.local_name().as_ref() == "si" => string += 1,
            Ok(Event::End(e)) if e.local_name().as_ref() == "t" => in_text = false,
            Ok(Event::Eof) | Err(_) => return pieces,
            Ok(event) if in_text && string > 0 => {
                if let Some(text) = text_of(&event) {
                    pieces.push(Piece {
                        place: start..end,
                        text: text + "\n",
                        is_hidden: !seen.contains(&(string - 1, passage - 1)),
                    });
                }
            }
            _ => {}
        }
    }
}

pub(crate) fn text_of(event: &Event) -> Option<String> {
    match event {
        Event::Text(e) => Some(e.xml_content(XmlVersion::default()).into_owned()),
        Event::CData(e) => Some(e.xml_content(XmlVersion::default()).into_owned()),
        Event::GeneralRef(e) => match e.resolve_char_ref() {
            Ok(Some(c)) => Some(c.to_string()),
            _ => {
                let name = e.xml_content(XmlVersion::default());
                quick_xml::escape::resolve_predefined_entity(&name).map(str::to_string)
            }
        },
        _ => None,
    }
}

struct Reading<'a> {
    strings: &'a [Vec<Passage>],
    styles: &'a [Style],
    seen: &'a mut HashSet<(usize, usize)>,
    cells: &'a mut usize,
}

impl Reading<'_> {
    /// Read the rows of a sheet. `false` if there were more than are read.
    fn read(&mut self, xml: &str, sheet: &mut Sheet) -> bool {
        let is_set =
            |e: &BytesStart, name| value_of(e, name).is_some_and(|v| v == "1" || v == "true");
        let is_flat = |e: &BytesStart, name| {
            value_of(e, name).is_some_and(|v| v.parse::<f32>().is_ok_and(|size| size < 0.5))
        };
        let mut hidden_columns = Vec::new();
        let mut is_row_hidden = false;
        let mut cell: Option<(Cell, String, Style)> = None;
        let mut value: Option<String> = None;
        let mut reader = Reader::from_str(xml);
        loop {
            match reader.read_event() {
                Ok(Event::Empty(e)) if e.local_name().as_ref() == "col" => {
                    if is_set(&e, "hidden") || is_flat(&e, "width") {
                        let number = |name| value_of(&e, name)?.parse::<usize>().ok();
                        let (min, max) = (number("min").unwrap_or(1), number("max").unwrap_or(1));
                        hidden_columns.push(min.saturating_sub(1)..max);
                    }
                }
                Ok(Event::Start(e)) => match e.local_name().as_ref() {
                    "row" => {
                        is_row_hidden = is_set(&e, "hidden") || is_flat(&e, "ht");
                        sheet.rows.push(Vec::new());
                    }
                    "c" => {
                        *self.cells += 1;
                        if *self.cells > MOST_CELLS {
                            return false;
                        }
                        let after_last = sheet.rows.last().and_then(|row| row.last());
                        let next = after_last.map_or(0, |last: &Cell| last.column + 1);
                        let column = value_of(&e, "r").and_then(|place| column_of(&place));
                        let style = value_of(&e, "s").and_then(|s| s.parse::<usize>().ok());
                        let mut style = self
                            .styles
                            .get(style.unwrap_or(0))
                            .copied()
                            .unwrap_or_default();
                        let column = column.unwrap_or(next);
                        let is_column_hidden = hidden_columns.iter().any(|c| c.contains(&column));
                        if sheet.is_hidden || is_row_hidden || is_column_hidden {
                            style.look = Look::hidden();
                        }
                        let empty = Cell {
                            column,
                            ..Cell::default()
                        };
                        cell = Some((empty, value_of(&e, "t").unwrap_or_default(), style));
                    }
                    "v" | "t" if cell.is_some() => value = Some(value.take().unwrap_or_default()),
                    "rPh" => value = None,
                    _ => {}
                },
                Ok(Event::End(e)) if e.local_name().as_ref() == "c" => {
                    let filled = cell.take().map(|(cell, kind, style)| {
                        self.fill(cell, &kind, style, value.take().unwrap_or_default())
                    });
                    let filled = filled.filter(|c| !(c.shown.is_empty() && c.hidden.is_empty()));
                    if let (Some(row), Some(cell)) = (sheet.rows.last_mut(), filled) {
                        row.push(cell);
                    }
                }
                Ok(Event::Eof) => return true,
                Err(_) => return false,
                Ok(event) => {
                    if let (Some(value), Some(text)) = (&mut value, text_of(&event)) {
                        value.push_str(&text);
                    }
                }
            }
        }
    }

    fn fill(&mut self, mut cell: Cell, kind: &str, style: Style, value: String) -> Cell {
        if kind == "s" {
            let index = value.trim().parse::<usize>().unwrap_or(usize::MAX);
            let passages = self.strings.get(index).map_or(&[][..], Vec::as_slice);
            for (number, passage) in passages.iter().enumerate() {
                if style.look.then(passage.look).is_unseen() {
                    cell.hidden.push_str(&passage.text);
                } else {
                    self.seen.insert((index, number));
                    cell.shown.push_str(&passage.text);
                }
            }
            return cell;
        }
        let text = match (kind, value.trim()) {
            ("b", "1") => "TRUE".to_string(),
            ("b", _) => "FALSE".to_string(),
            ("" | "n", number) if style.is_date => date(number).unwrap_or(value),
            _ => value,
        };
        if style.look.is_unseen() {
            cell.hidden = text;
        } else {
            cell.shown = text;
        }
        cell
    }
}

/// `BC12` is in the column 54, from 0.
fn column_of(place: &str) -> Option<usize> {
    let letters = place.bytes().take_while(u8::is_ascii_alphabetic);
    let number = letters.take(3).fold(0, |sum, letter| {
        sum * 26 + usize::from(letter.to_ascii_uppercase() - b'A') + 1
    });
    number.checked_sub(1)
}

/// The day that Excel stores as a number of days, and the time if there is one.
fn date(number: &str) -> Option<String> {
    let days: f64 = number.parse().ok()?;
    if !(1.0..2_958_466.0).contains(&days) {
        return None;
    }
    // Excel believes that 1900 was a leap year.
    let from = if days < 60.0 {
        (1899, 12, 31)
    } else {
        (1899, 12, 30)
    };
    let start = NaiveDate::from_ymd_opt(from.0, from.1, from.2)?.and_hms_opt(0, 0, 0)?;
    let at = start + Duration::seconds((days * 86_400.0).round() as i64);
    let has_time = days.fract() > 1e-6;
    Some(
        at.format(if has_time {
            "%Y-%m-%d %H:%M"
        } else {
            "%Y-%m-%d"
        })
        .to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn places_and_dates_of_cells() {
        assert_eq!(column_of("A1"), Some(0));
        assert_eq!(column_of("BC12"), Some(54));
        assert_eq!(column_of("7"), None);
        assert_eq!(date("46382").as_deref(), Some("2026-12-26"));
        assert_eq!(date("46382.75").as_deref(), Some("2026-12-26 18:00"));
        assert_eq!(date("-3"), None);
        assert!(is_date_format("dd/mm/yyyy") && is_date_format("[$-C09]d mmmm yyyy;@"));
        assert!(
            !is_date_format("0.00")
                && !is_date_format("#,##0 \"days\"")
                && !is_date_format("[Red]0")
        );
    }
}
