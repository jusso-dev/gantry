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
/// Bytes of text in all cells. Many cells can have the same long one.
const MOST_TEXT: usize = 32 * 1024 * 1024;
/// Columns that a sheet can have.
const COLUMNS: usize = 16_384;

#[derive(Debug, Default)]
pub(crate) struct Workbook {
    pub(crate) sheets: Vec<Sheet>,
    /// The passages of shared strings that some cell shows, by the number of the string and of the
    /// passage in it.
    pub(crate) seen: HashSet<(usize, usize)>,
    /// Whether there was more than is read.
    pub(crate) is_cut: bool,
    /// Whether white letters depend on what a cell says.
    pub(crate) has_conditions: bool,
}

#[derive(Debug, Default)]
pub(crate) struct Sheet {
    pub(crate) name: String,
    pub(crate) is_hidden: bool,
    pub(crate) rows: Vec<Vec<Cell>>,
    /// What is printed at the top and bottom of each page.
    pub(crate) on_pages: String,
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
    form: Form,
    /// Whether the format leaves out text, and shows only numbers.
    hides_text: bool,
}

/// How Excel writes a number.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Form {
    #[default]
    Plain,
    Date,
    Time,
    /// Hours that go on after 24.
    Hours,
    Percent,
}

pub(crate) type Zip<'a> = ZipArchive<Cursor<&'a [u8]>>;

/// `None` if this is no workbook.
pub(crate) fn read_workbook(zip: &mut Zip, mut left: u64) -> Option<Workbook> {
    let has_missed = std::cell::Cell::new(false);
    let mut part = |name: &str| {
        let entry = zip.by_name(name).ok()?;
        has_missed.set(true);
        if entry.size() > left {
            return None;
        }
        let mut content = Vec::new();
        entry.take(left).read_to_end(&mut content).ok()?;
        left -= content.len() as u64;
        let xml = decode_xml_part(&content).ok()?;
        has_missed.set(false);
        Some(xml)
    };
    let workbook = part("xl/workbook.xml")?;
    let relations = relations(&part("xl/_rels/workbook.xml.rels")?);
    let strings = part("xl/sharedStrings.xml").map_or_else(Vec::new, |xml| strings(&xml));
    let mut out = Workbook {
        is_cut: has_missed.get(),
        ..Workbook::default()
    };
    let (styles, has_white_conditions) =
        part("xl/styles.xml").map_or_else(Default::default, |xml| styles(&xml));
    let mut is_from_1904 = false;
    each_element(&workbook, |e| {
        let start = (e.local_name().as_ref() == "workbookPr").then(|| value_of(e, "date1904"));
        is_from_1904 |= matches!(start.flatten().as_deref(), Some("1" | "true"));
    });
    let mut cells = 0;
    let mut text_left = MOST_TEXT;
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
            on_pages: String::new(),
        };
        match part(&path) {
            Some(xml) => {
                sheet.on_pages = crate::office_text::sheet_page_headers(&xml);
                out.has_conditions |=
                    has_white_conditions && xml.contains("<conditionalFormatting");
                let mut reading = Reading {
                    is_from_1904,
                    strings: &strings,
                    styles: &styles,
                    seen: &mut out.seen,
                    cells: &mut cells,
                    text_left: &mut text_left,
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

/// The styles of cells, and whether a condition can make letters white.
fn styles(xml: &str) -> (Vec<Style>, bool) {
    let mut has_white_conditions = false;
    let (mut fonts, mut fills, mut all) = (Vec::new(), Vec::new(), Vec::new());
    let mut formats: HashMap<String, String> = HashMap::new();
    let mut section = String::new();
    let mut is_filled = false;
    let mut reader = Reader::from_str(xml);
    loop {
        let e = match reader.read_event() {
            Ok(Event::Start(e) | Event::Empty(e)) => e,
            Ok(Event::Eof) | Err(_) => return (all, has_white_conditions),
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
            ("dxfs", "color") => {
                has_white_conditions |= excel_colour(&e).is_some_and(|light| light > 0.9);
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
                if format.is_some_and(shows_nothing) {
                    look = Look::hidden();
                }
                let form = match (format, id.parse()) {
                    (Some(code), _) => form_of(code),
                    (None, Ok(14..=17 | 22 | 27..=36 | 50..=58)) => Form::Date,
                    (None, Ok(46)) => Form::Hours,
                    (None, Ok(18..=21 | 45 | 47)) => Form::Time,
                    (None, Ok(9 | 10)) => Form::Percent,
                    _ => Form::Plain,
                };
                // The fourth part of a format is for text.
                let of_text = format.and_then(|code| code.split(';').nth(3));
                let hides_text = of_text.is_some_and(shows_nothing_of_text);
                if format.is_some_and(|code| code.to_ascii_lowercase().starts_with("[white]")) {
                    look.lightness = Some(1.0);
                }
                all.push(Style {
                    look,
                    form,
                    hides_text,
                });
            }
            _ => {}
        }
    }
}

/// The signs of a format that stand for something, without text in quotes and what is in brackets.
fn signs(code: &str) -> String {
    let (mut is_text, mut in_brackets) = (false, false);
    let mut out = String::new();
    let mut letters = code.chars();
    while let Some(c) = letters.next() {
        match c {
            '"' => is_text = !is_text,
            '\\' | '_' | '*' => drop(letters.next()),
            '[' => in_brackets = true,
            ']' => in_brackets = false,
            c if !is_text && !in_brackets => out.push(c.to_ascii_lowercase()),
            _ => {}
        }
    }
    out
}

fn form_of(code: &str) -> Form {
    let signs = signs(code);
    match () {
        () if signs.contains("general") => Form::Plain,
        () if signs.contains(['d', 'y']) => Form::Date,
        () if code.to_ascii_lowercase().contains("[h") => Form::Hours,
        () if signs.contains(['h', 's']) => Form::Time,
        () if signs.contains('%') => Form::Percent,
        () => Form::Plain,
    }
}

/// Whether the part of a format that is for text has no place for it.
fn shows_nothing_of_text(code: &str) -> bool {
    !signs(code).contains(['@', 'g'])
}

/// Whether a format leaves out what is in the cell, such as `;;;`, or `"";"";""`.
fn shows_nothing(code: &str) -> bool {
    let signs = signs(code);
    let stands_for = |c: char| {
        matches!(
            c,
            '0'..='9' | '#' | '?' | '@' | 'd' | 'm' | 'y' | 'h' | 's' | 'e' | 'g'
        )
    };
    !code.trim().is_empty() && !signs.contains(stands_for)
}

/// The shared strings. Each has a passage for each look.
fn strings(xml: &str) -> Vec<Vec<Passage>> {
    let mut all: Vec<Vec<Passage>> = Vec::new();
    let mut look = Look::default();
    let mut in_text = false;
    let mut in_sounds = false;
    let mut reader = Reader::from_str(xml);
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => match e.local_name().as_ref() {
                "si" => all.push(Vec::new()),
                "r" => look = Look::default(),
                // How to say it is not shown in the cell.
                "rPh" => in_sounds = true,
                "t" if in_sounds => {}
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
                "rPh" => in_sounds = false,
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
    let mut in_sounds = false;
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
                "rPh" => in_sounds = true,
                "t" if in_sounds => {}
                "t" => (passage, in_text) = (passage + 1, true),
                _ => {}
            },
            Ok(Event::Empty(e)) if e.local_name().as_ref() == "si" => string += 1,
            Ok(Event::End(e)) if e.local_name().as_ref() == "t" => in_text = false,
            Ok(Event::End(e)) if e.local_name().as_ref() == "rPh" => in_sounds = false,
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
    is_from_1904: bool,
    strings: &'a [Vec<Passage>],
    styles: &'a [Style],
    seen: &'a mut HashSet<(usize, usize)>,
    cells: &'a mut usize,
    text_left: &'a mut usize,
}

impl Reading<'_> {
    /// Read the rows of a sheet. `false` if there were more than are read.
    fn read(&mut self, xml: &str, sheet: &mut Sheet) -> bool {
        let is_set =
            |e: &BytesStart, name| value_of(e, name).is_some_and(|v| v == "1" || v == "true");
        let is_flat = |e: &BytesStart, name| {
            value_of(e, name).is_some_and(|v| v.parse::<f32>().is_ok_and(|size| size < 0.5))
        };
        let mut hidden_columns = vec![false; COLUMNS];
        let mut is_row_hidden = false;
        let mut cell: Option<(Cell, String, Style)> = None;
        let mut value: Option<String> = None;
        // Letters in the cell itself can have looks of their own.
        let mut run = Look::default();
        let mut in_sounds = false;
        let mut hidden_inline = String::new();
        let mut merged = Vec::new();
        let mut numbers: Vec<usize> = Vec::new();
        let mut reader = Reader::from_str(xml);
        loop {
            match reader.read_event() {
                Ok(Event::Empty(e)) if e.local_name().as_ref() == "col" => {
                    if is_set(&e, "hidden") || is_flat(&e, "width") {
                        let number = |name| value_of(&e, name)?.parse::<usize>().ok();
                        let (min, max) = (number("min").unwrap_or(1), number("max").unwrap_or(1));
                        let from = min.saturating_sub(1).min(COLUMNS);
                        hidden_columns[from..max.clamp(from, COLUMNS)].fill(true);
                    }
                }
                Ok(Event::Start(e)) => match e.local_name().as_ref() {
                    "row" => {
                        is_row_hidden = is_set(&e, "hidden") || is_flat(&e, "ht");
                        let number = value_of(&e, "r").and_then(|r| r.parse().ok());
                        numbers.push(number.unwrap_or(numbers.last().map_or(1, |last| last + 1)));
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
                        let is_column_hidden =
                            hidden_columns.get(column).is_some_and(|hidden| *hidden);
                        if sheet.is_hidden || is_row_hidden || is_column_hidden {
                            style.look = Look::hidden();
                        }
                        let empty = Cell {
                            column,
                            ..Cell::default()
                        };
                        cell = Some((empty, value_of(&e, "t").unwrap_or_default(), style));
                    }
                    "rPh" => in_sounds = true,
                    "t" if in_sounds => {}
                    "v" | "t" if cell.is_some() => value = Some(value.take().unwrap_or_default()),
                    "r" => run = Look::default(),
                    _ => run.follow_excel(&e),
                },
                Ok(Event::Empty(e)) if e.local_name().as_ref() == "mergeCell" => {
                    merged.extend(
                        value_of(&e, "ref")
                            .as_deref()
                            .and_then(range_of)
                            .filter(|_| merged.len() < 10_000),
                    );
                }
                Ok(Event::Empty(e)) if cell.is_some() => run.follow_excel(&e),
                Ok(Event::End(e)) if e.local_name().as_ref() == "rPh" => in_sounds = false,
                Ok(Event::End(e)) if e.local_name().as_ref() == "c" => {
                    run = Look::default();
                    let hidden = std::mem::take(&mut hidden_inline);
                    let filled = cell.take().map(|(cell, kind, style)| {
                        let value = value.take().unwrap_or_default();
                        let mut cell = self.fill(cell, &kind, style, value);
                        cell.hidden.push_str(&hidden);
                        cell
                    });
                    let filled = filled.filter(|c| !(c.shown.is_empty() && c.hidden.is_empty()));
                    if let (Some(row), Some(cell)) = (sheet.rows.last_mut(), filled) {
                        let length = cell.shown.len() + cell.hidden.len();
                        row.push(cell);
                        match self.text_left.checked_sub(length) {
                            Some(left) => *self.text_left = left,
                            None => return false,
                        }
                    }
                }
                Ok(Event::Eof) => {
                    return hide_merged(sheet, &numbers, &merged);
                }
                Err(_) => return false,
                Ok(event) => {
                    let text = text_of(&event).filter(|_| !in_sounds);
                    if let (Some(value), Some(text)) = (&mut value, text) {
                        if run.is_unseen() && run != Look::default() {
                            hidden_inline.push_str(&text);
                        } else {
                            value.push_str(&text);
                        }
                    }
                }
            }
        }
    }

    fn fill(&mut self, mut cell: Cell, kind: &str, mut style: Style, value: String) -> Cell {
        if style.hides_text && matches!(kind, "s" | "str" | "inlineStr") {
            style.look = Look::hidden();
        }
        if kind == "s" {
            let index = value.trim().parse::<usize>().unwrap_or(usize::MAX);
            let passages = self.strings.get(index).map_or(&[][..], Vec::as_slice);
            for (number, passage) in passages.iter().enumerate() {
                // The cell after this one is not read any more.
                if passage.text.len() > *self.text_left {
                    cell.hidden = "…".repeat(self.text_left.div_ceil(3) + 1);
                    break;
                }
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
            ("" | "n", number) => written(number, style.form, self.is_from_1904).unwrap_or(value),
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

/// The rows and columns of `B2:D5`, from 1 and from 0.
fn range_of(range: &str) -> Option<[usize; 4]> {
    let (from, to) = range.split_once(':')?;
    let row = |place: &str| {
        place
            .trim_start_matches(|c: char| c.is_ascii_alphabetic())
            .parse()
            .ok()
    };
    Some([row(from)?, row(to)?, column_of(from)?, column_of(to)?])
}

/// Of cells that were merged, only the first one is shown. `false` if there are too many to look at.
fn hide_merged(sheet: &mut Sheet, numbers: &[usize], merged: &[[usize; 4]]) -> bool {
    const MOST_COMPARISONS: usize = 20_000_000;
    let mut comparisons = 0;
    for &[top, bottom, left, right] in merged {
        // Rows come in their order.
        let from = numbers.partition_point(|number| *number < top);
        for (row, number) in sheet.rows.iter_mut().zip(numbers).skip(from) {
            if *number > bottom {
                break;
            }
            comparisons += 1 + row.len();
            if comparisons > MOST_COMPARISONS {
                return false;
            }
            for cell in row
                .iter_mut()
                .filter(|cell| (left..=right).contains(&cell.column))
            {
                if (*number, cell.column) != (top, left) {
                    let shown = std::mem::take(&mut cell.shown);
                    cell.hidden.push_str(&shown);
                }
            }
        }
    }
    true
}

/// A number as Excel writes it, if that says more than the number does.
fn written(number: &str, form: Form, is_from_1904: bool) -> Option<String> {
    let value: f64 = number.parse().ok()?;
    match form {
        // All digits, as a cell that is wide enough has them.
        Form::Plain if number.contains(['e', 'E']) && value.abs() < 1e16 => {
            Some(format!("{value}"))
        }
        Form::Plain => None,
        Form::Percent => {
            let percent = (value * 1e8).round() / 1e6;
            Some(format!("{percent}%"))
        }
        Form::Time | Form::Hours if (0.0..1e7).contains(&value) => {
            // A date can have a time, and then only that is shown.
            let days = if form == Form::Time {
                value.fract()
            } else {
                value
            };
            let minutes = (days * 1440.0).round() as i64;
            Some(format!("{}:{:02}", minutes / 60, minutes % 60))
        }
        Form::Time | Form::Hours => None,
        Form::Date => {
            let days = value + if is_from_1904 { 1462.0 } else { 0.0 };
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_are_written_as_excel_does() {
        assert_eq!(column_of("A1"), Some(0));
        assert_eq!(column_of("BC12"), Some(54));
        assert_eq!(column_of("7"), None);
        assert_eq!(range_of("B2:D15"), Some([2, 15, 1, 3]));
        for (number, code, wanted) in [
            ("46382", "dd/mm/yyyy", Some("2026-12-26")),
            (
                "46382.75",
                "[$-C09]d mmmm yyyy h:mm;@",
                Some("2026-12-26 18:00"),
            ),
            ("-3", "d/m", None),
            ("0.75", "h:mm", Some("18:00")),
            ("46382.75", "h:mm", Some("18:00")),
            ("1.5", "[h]:mm", Some("36:00")),
            ("-0.5", "h:mm", None),
            ("0.15", "0%", Some("15%")),
            ("0.0725", "0.00%", Some("7.25%")),
            ("12", "#,##0 \"days\"", None),
            ("12", "[Red]0.00", None),
        ] {
            assert_eq!(
                written(number, form_of(code), false).as_deref(),
                wanted,
                "{code}"
            );
        }
        assert_eq!(
            written("44920", Form::Date, true).as_deref(),
            Some("2026-12-26")
        );
        for (code, wanted) in [
            (";;;", true),
            ("\"\";\"\"", true),
            ("0;;", false),
            ("General", false),
            ("@", false),
        ] {
            assert_eq!(shows_nothing(code), wanted, "{code}");
        }
    }
}
