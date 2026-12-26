//! The text of files of old Office versions (`.doc`, `.xls`, `.ppt`), in the order in which a reader
//! gets it, and what of it nobody sees.
//!
//! This is for a person who decides about a file. These formats have many ways to hide something, and
//! only the usual ones are known here, so an assistant does not get this text.

use std::collections::{BTreeMap, HashSet};
use std::ops::Range;

use crate::office_text::excel_page_headers;
use crate::ole2_text::read_ole2;
use crate::xls::{record, shared_strings};
use crate::xlsb::{number, rk_value};

const MOST_BYTES: usize = 256 << 20;
/// Letters of all sheets of a workbook.
const MOST_TEXT: usize = 32 << 20;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct OldOfficeText {
    pub text: String,
    /// Letters that are marked as hidden, white, or tiny, and hidden sheets, rows, and columns.
    pub hidden: Vec<String>,
}

/// The text of the file, or `None` if it is not one of these formats, or damaged.
pub fn old_office_text(file: &[u8]) -> Option<OldOfficeText> {
    let streams = read_ole2(file, MOST_BYTES)?.ok()?;
    let stream = |names: &[&str]| {
        let is_named = |path: &str| {
            let path = path.trim_start_matches(['/', '\\']);
            names.iter().any(|name| path.eq_ignore_ascii_case(name))
        };
        streams
            .iter()
            .find(|s| is_named(&s.path))
            .map(|s| s.bytes.as_slice())
    };
    if let Some(main) = stream(&["WordDocument"]) {
        let table = u16_at(main, 0x0A)? & 0x0200 != 0;
        let table = stream(&[if table { "1Table" } else { "0Table" }])?;
        return document(main, table);
    }
    if let Some(book) = stream(&["Workbook", "Book"]) {
        return workbook(book);
    }
    stream(&["PowerPoint Document"]).map(slides)
}

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        data.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        data.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

impl OldOfficeText {
    fn part(&mut self, title: &str, text: &str) {
        let text = text.trim_matches(['\n', ' ']);
        if text.trim().is_empty() {
            return;
        }
        if !self.text.is_empty() {
            self.text.push_str("\n\n");
        }
        if !title.is_empty() {
            self.text.push_str(title);
            self.text.push('\n');
        }
        self.text.push_str(text);
    }

    fn hide(&mut self, text: &str) {
        if text.chars().any(char::is_alphanumeric) {
            self.hidden.push(text.trim().to_string());
        }
    }
}

// ---- Word (MS-DOC) ----

/// Where a run of letters is in the main stream, and whether each takes one byte.
struct Run {
    letters: Range<usize>,
    at: usize,
    is_narrow: bool,
}

fn document(main: &[u8], table: &[u8]) -> Option<OldOfficeText> {
    const WORD: u16 = 0xA5EC;
    const ENCRYPTED: u16 = 0x0100;
    if u16_at(main, 0)? != WORD || u16_at(main, 0x0A)? & ENCRYPTED != 0 {
        return None;
    }
    let place = |at: usize| {
        let (from, size) = (u32_at(main, at)? as usize, u32_at(main, at + 4)? as usize);
        table.get(from..from.checked_add(size)?)
    };
    let runs = runs(place(0x01A2)?)?;
    let unseen = unseen_places(main, place(0x00FA).unwrap_or_default());
    // The document is one long text: its pages, and then the parts that are not in their place.
    let mut read = OldOfficeText::default();
    let mut from = 0;
    for (at, title) in [
        (0x4C, ""),
        (0x50, "Notes at the bottom of the page:"),
        (0x54, "At the top and bottom of pages:"),
        (0x58, ""),
        (0x5C, "Comments:"),
        (0x60, "Notes at the end:"),
        (0x64, "In text boxes:"),
        (0x68, "In text boxes at the top and bottom of pages:"),
    ] {
        let to = from + u32_at(main, at)? as usize;
        let (shown, hidden) = letters(main, &runs, &unseen, from..to);
        read.part(title, &shown);
        for text in hidden {
            read.hide(&text);
        }
        from = to;
    }
    Some(read)
}

/// The pieces that the text was cut into by editing it.
fn runs(clx: &[u8]) -> Option<Vec<Run>> {
    const PIECES: u8 = 2;
    let mut at = 0;
    while *clx.get(at)? != PIECES {
        at += 3 + usize::from(u16_at(clx, at + 1)?);
    }
    let size = u32_at(clx, at + 1)? as usize;
    let list = clx.get(at + 5..(at + 5).checked_add(size)?)?;
    let count = size.checked_sub(4)? / 12;
    let mut runs = Vec::with_capacity(count);
    for n in 0..count {
        let letters = u32_at(list, n * 4)? as usize..u32_at(list, n * 4 + 4)? as usize;
        let place = u32_at(list, (count + 1) * 4 + n * 8 + 2)?;
        let is_narrow = place & 0x4000_0000 != 0;
        let at = (place & 0x3FFF_FFFF) as usize;
        let at = if is_narrow { at / 2 } else { at };
        runs.push(Run {
            letters,
            at,
            is_narrow,
        });
    }
    Some(runs)
}

/// Places in the main stream whose letters are marked as hidden, or are white or tiny.
fn unseen_places(main: &[u8], list: &[u8]) -> Vec<Range<usize>> {
    const PAGE: usize = 512;
    let mut found = Vec::new();
    let count = list.len().saturating_sub(4) / 8;
    for n in 0..count {
        let page = u32_at(list, (count + 1) * 4 + n * 4).unwrap_or_default() & 0x003F_FFFF;
        let start = page as usize * PAGE;
        let Some(page) = main.get(start..start + PAGE) else {
            continue;
        };
        let runs = usize::from(page[PAGE - 1]);
        for run in 0..runs {
            let place = u32_at(page, run * 4).zip(u32_at(page, run * 4 + 4));
            let look = page
                .get((runs + 1) * 4 + run)
                .map(|at| usize::from(*at) * 2);
            let look = look.filter(|at| *at > 0).and_then(|at| {
                let size = usize::from(*page.get(at)?);
                page.get(at + 1..at + 1 + size)
            });
            if let (Some((from, to)), Some(look)) = (place, look) {
                if is_unseen(look) {
                    found.push(from as usize..to as usize);
                }
            }
        }
    }
    found.sort_by_key(|place| place.start);
    found
}

/// Whether letters with these settings cannot be seen.
fn is_unseen(settings: &[u8]) -> bool {
    /// Half a point. Nobody reads letters of two points.
    const TINY: u16 = 4;
    let (mut at, mut is_hidden, mut is_white, mut has_ground, mut size) =
        (0, false, false, false, 20);
    while let Some(code) = u16_at(settings, at) {
        at += 2;
        let value = settings.get(at..).unwrap_or_default();
        let first = value.first().copied().unwrap_or_default();
        match code {
            0x083C => is_hidden = first == 1,
            0x2A42 => is_white = first == 8,
            0x6870 => is_white = value.get(..3) == Some(&[0xFF; 3]),
            0x4A43 => size = u16_at(value, 0).unwrap_or(size),
            // Shading, and a marker pen.
            0x4866 | 0xCA71 | 0x2A0C => has_ground = true,
            _ => {}
        }
        at += match code >> 13 {
            0 | 1 => 1,
            2 | 4 | 5 => 2,
            3 => 4,
            7 => 3,
            _ => 1 + usize::from(first),
        };
    }
    is_hidden || size <= TINY || is_white && !has_ground
}

/// The letters in `wanted`, and those of them that nobody sees.
fn letters(
    main: &[u8],
    runs: &[Run],
    unseen: &[Range<usize>],
    wanted: Range<usize>,
) -> (String, Vec<String>) {
    let (mut shown, mut hidden) = (String::new(), Vec::new());
    let mut passage = String::new();
    // What a field does, which only its result shows.
    let mut in_field: Vec<bool> = Vec::new();
    let mut half = None;
    for run in runs {
        let from = run.letters.start.max(wanted.start);
        let to = run.letters.end.min(wanted.end);
        for letter in from..to {
            let step = letter - run.letters.start;
            let at = run.at + if run.is_narrow { step } else { step * 2 };
            let unit = match run.is_narrow {
                true => main.get(at).map(|b| {
                    let (text, ..) = encoding_rs::WINDOWS_1252.decode(std::slice::from_ref(b));
                    text.encode_utf16().next().unwrap_or(0xFFFD)
                }),
                false => u16_at(main, at),
            };
            let Some(unit) = unit else {
                return (shown, hidden);
            };
            let c = match (half.take(), unit) {
                (Some(first), 0xDC00..=0xDFFF) => {
                    let pair = char::decode_utf16([first, unit]).next();
                    pair.and_then(Result::ok).unwrap_or('\u{FFFD}')
                }
                (_, 0xD800..=0xDBFF) => {
                    half = Some(unit);
                    continue;
                }
                (_, unit) => char::from_u32(unit.into()).unwrap_or('\u{FFFD}'),
            };
            let c = match c {
                '\u{13}' => {
                    in_field.push(true);
                    continue;
                }
                '\u{14}' => {
                    if let Some(is_code) = in_field.last_mut() {
                        *is_code = false;
                    }
                    continue;
                }
                '\u{15}' => {
                    in_field.pop();
                    continue;
                }
                '\r' | '\u{B}' | '\u{C}' => '\n',
                // Two in a row are the end of a row.
                '\u{7}' if shown.ends_with('\t') => {
                    shown.pop();
                    '\n'
                }
                '\u{7}' => '\t',
                '\u{1E}' => '-',
                '\t' => '\t',
                c if c.is_control() => continue,
                c => c,
            };
            let known = unseen.partition_point(|place| place.end <= at);
            let is_unseen = unseen.get(known).is_some_and(|place| place.start <= at);
            if is_unseen || in_field.contains(&true) {
                passage.push(c);
                continue;
            }
            if !passage.is_empty() {
                hidden.push(std::mem::take(&mut passage));
            }
            shown.push(c);
        }
    }
    if !passage.is_empty() {
        hidden.push(passage);
    }
    (shown, hidden)
}

// ---- Excel (MS-XLS) ----

/// Records of a workbook that are used here.
mod kind {
    pub const EOF: u16 = 0x000A;
    pub const HEADER: u16 = 0x0014;
    pub const FOOTER: u16 = 0x0015;
    pub const NOTE: u16 = 0x001C;
    pub const FONT: u16 = 0x0031;
    pub const CONTINUE: u16 = 0x003C;
    pub const COLINFO: u16 = 0x007D;
    pub const BOUNDSHEET: u16 = 0x0085;
    pub const MULRK: u16 = 0x00BD;
    pub const XF: u16 = 0x00E0;
    pub const SST: u16 = 0x00FC;
    pub const LABELSST: u16 = 0x00FD;
    pub const NUMBER: u16 = 0x0203;
    pub const LABEL: u16 = 0x0204;
    pub const BOOLERR: u16 = 0x0205;
    pub const FORMULA: u16 = 0x0006;
    pub const STRING: u16 = 0x0207;
    pub const ROW: u16 = 0x0208;
    pub const RK: u16 = 0x027E;
}

/// The records from `at` on until the end of that part, with those that continue them.
fn records(book: &[u8], mut at: usize) -> impl Iterator<Item = (u16, Vec<&[u8]>)> {
    let mut is_done = false;
    std::iter::from_fn(move || {
        if is_done {
            return None;
        }
        let (kind, data) = record(book, at)?;
        at += 4 + data.len();
        let mut pieces = vec![data];
        while let Some((kind::CONTINUE, data)) = record(book, at) {
            at += 4 + data.len();
            pieces.push(data);
        }
        is_done = kind == kind::EOF;
        Some((kind, pieces))
    })
}

fn workbook(book: &[u8]) -> Option<OldOfficeText> {
    let mut strings: Vec<String> = Vec::new();
    let mut sheets: Vec<(usize, bool, String)> = Vec::new();
    // Whether letters in each font are white or tiny, and the font of each style, if no ground is behind it.
    let (mut fonts, mut styles): (Vec<bool>, Vec<Option<usize>>) = Default::default();
    for (kind, pieces) in records(book, 0) {
        let data = pieces[0];
        match kind {
            kind::SST => strings = shared_strings(pieces)?,
            kind::BOUNDSHEET => {
                let is_hidden = data.get(4)? & 3 != 0;
                sheets.push((u32_at(data, 0)? as usize, is_hidden, short_text(data, 6)?));
            }
            kind::FONT => {
                let (height, colour) = (u16_at(data, 0)?, u16_at(data, 4)?);
                fonts.push(height <= 40 || matches!(colour, 1 | 9));
            }
            kind::XF => {
                let has_ground = u32_at(data, 14).is_some_and(|borders| borders >> 26 != 0);
                let font = usize::from(u16_at(data, 0)?);
                // There is no font with the number 4.
                let font = if font > 4 { font - 1 } else { font };
                styles.push(Some(font).filter(|_| !has_ground));
            }
            _ => {}
        }
    }
    let is_unseen = |style: u16| {
        let font = styles.get(usize::from(style)).copied().flatten();
        font.and_then(|font| fonts.get(font))
            .copied()
            .unwrap_or(false)
    };
    let mut read = OldOfficeText::default();
    for (at, is_hidden, name) in sheets {
        let mut sheet = OldSheet::default();
        sheet.read(book, at, &strings, &is_unseen);
        let (shown, unseen) = sheet.text();
        if is_hidden {
            read.hide(&format!("Sheet {name}:\n{shown}"));
        } else {
            read.part(&format!("Sheet {name}:"), &shown);
        }
        for text in unseen {
            read.hide(&text);
        }
        if read.text.len() > MOST_TEXT {
            break;
        }
    }
    Some(read)
}

/// A text with its length and the width of its letters in front.
fn short_text(data: &[u8], at: usize) -> Option<String> {
    let count = usize::from(*data.get(at)?);
    letters_at(data, at + 1, count)
}

fn letters_at(data: &[u8], at: usize, count: usize) -> Option<String> {
    let is_wide = data.get(at)? & 1 != 0;
    let text = data.get(at + 1..)?;
    Some(match is_wide {
        true => {
            let (units, _) = text.get(..count * 2)?.as_chunks::<2>();
            let units: Vec<u16> = units.iter().map(|unit| u16::from_le_bytes(*unit)).collect();
            String::from_utf16_lossy(&units)
        }
        false => text.get(..count)?.iter().map(|b| char::from(*b)).collect(),
    })
}

#[derive(Default)]
struct OldSheet {
    /// By row and column: what it says, and whether nobody sees it.
    cells: BTreeMap<(u16, u16), (String, bool)>,
    hidden_rows: HashSet<u16>,
    hidden_columns: Vec<Range<u16>>,
    on_pages: Vec<String>,
    letters: usize,
}

impl OldSheet {
    fn read(
        &mut self,
        book: &[u8],
        at: usize,
        strings: &[String],
        is_unseen: &dyn Fn(u16) -> bool,
    ) {
        let mut last = (0, 0, 0);
        for (kind, pieces) in records(book, at) {
            let data = pieces[0];
            let place = || Some((u16_at(data, 0)?, u16_at(data, 2)?, u16_at(data, 4)?));
            let value = match kind {
                kind::LABELSST => u32_at(data, 6)
                    .and_then(|n| strings.get(n as usize))
                    .cloned(),
                kind::LABEL => {
                    u16_at(data, 6).and_then(|count| letters_at(data, 8, usize::from(count)))
                }
                kind::NUMBER => f64_at(data, 6).map(number),
                kind::RK => u32_at(data, 6).map(|rk| number(rk_value(rk))),
                kind::BOOLERR if data.get(7) == Some(&0) => data
                    .get(6)
                    .map(|b| if *b == 0 { "FALSE" } else { "TRUE" }.to_string()),
                kind::FORMULA => {
                    last = place().unwrap_or_default();
                    // Its result is text, which comes in the next record, an error, or true or false.
                    let is_number = data.get(12..14) != Some(&[0xFF, 0xFF]);
                    f64_at(data, 6).filter(|_| is_number).map(number)
                }
                kind::STRING => {
                    let count = u16_at(data, 0).map(usize::from);
                    if let Some(text) = count.and_then(|count| letters_at(data, 2, count)) {
                        self.put(last, text, is_unseen);
                    }
                    continue;
                }
                kind::MULRK => {
                    if let Some((row, column, _)) = place() {
                        let cells = data
                            .get(4..data.len().saturating_sub(2))
                            .unwrap_or_default();
                        for (n, cell) in cells.as_chunks::<6>().0.iter().enumerate() {
                            let style = u16::from_le_bytes([cell[0], cell[1]]);
                            let value = u32_at(cell, 2).unwrap_or_default();
                            let column = column.saturating_add(n as u16);
                            self.put((row, column, style), number(rk_value(value)), is_unseen);
                        }
                    }
                    continue;
                }
                kind::ROW => {
                    if u16_at(data, 12).is_some_and(|flags| flags & 0x20 != 0) {
                        self.hidden_rows.extend(u16_at(data, 0));
                    }
                    continue;
                }
                kind::COLINFO => {
                    if let Some((first, end, _)) =
                        place().filter(|_| u16_at(data, 8).is_some_and(|flags| flags & 1 != 0))
                    {
                        self.hidden_columns.push(first..end.saturating_add(1));
                    }
                    continue;
                }
                kind::HEADER | kind::FOOTER => {
                    let count = u16_at(data, 0).map(usize::from);
                    let text = count.and_then(|count| letters_at(data, 2, count));
                    let text = text.map(|codes| excel_page_headers(&codes));
                    self.on_pages
                        .extend(text.filter(|text| !text.trim().is_empty()));
                    continue;
                }
                // The author of a remark. Its text is in a drawing.
                kind::NOTE => continue,
                _ => continue,
            };
            if let (Some(place), Some(value)) = (place(), value) {
                self.put(place, value, is_unseen);
            }
        }
    }

    fn put(&mut self, place: (u16, u16, u16), value: String, is_unseen: &dyn Fn(u16) -> bool) {
        let (row, column, style) = place;
        self.letters += value.len();
        if !value.is_empty() && self.letters <= MOST_TEXT {
            self.cells.insert((row, column), (value, is_unseen(style)));
        }
    }

    /// The rows with a tab between cells, and the texts that nobody sees.
    fn text(&self) -> (String, Vec<String>) {
        let (mut shown, mut hidden) = (String::new(), Vec::new());
        let (mut row, mut next) = (None, 0u16);
        for ((r, c), (value, is_unseen)) in &self.cells {
            let is_hidden = *is_unseen
                || self.hidden_rows.contains(r)
                || self
                    .hidden_columns
                    .iter()
                    .any(|columns| columns.contains(c));
            if is_hidden {
                hidden.push(value.clone());
                continue;
            }
            if row != Some(*r) {
                if row.is_some() {
                    shown.push('\n');
                }
                (row, next) = (Some(*r), 0);
            }
            let gap = c.saturating_sub(next).min(8);
            shown.push_str(&"\t".repeat(usize::from(gap)));
            shown.push_str(&value.replace(['\n', '\r', '\t'], " "));
            next = *c;
        }
        if !self.on_pages.is_empty() {
            let lines = self.on_pages.iter().map(|text| text.trim());
            let lines: Vec<&str> = lines.collect();
            shown = shown + "\nOn each printed page: " + &lines.join(" ");
        }
        (shown, hidden)
    }
}

fn f64_at(data: &[u8], at: usize) -> Option<f64> {
    Some(f64::from_le_bytes(data.get(at..at + 8)?.try_into().ok()?))
}

// ---- PowerPoint (MS-PPT) ----

/// What text belongs to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    Slides,
    Notes,
    Masters,
}

fn slides(stream: &[u8]) -> OldOfficeText {
    let mut found = Slides::default();
    found.look_in(stream, None, 0);
    let mut read = OldOfficeText::default();
    read.part("", &found.slides.join("\n"));
    read.part("Notes of the speaker:", &found.notes.join("\n"));
    read
}

#[derive(Default)]
struct Slides {
    slides: Vec<String>,
    notes: Vec<String>,
    letters: usize,
}

impl Slides {
    fn look_in(&mut self, data: &[u8], place: Option<Place>, depth: usize) {
        const DEEPEST: usize = 24;
        let mut at = 0;
        while let (Some(head), Some(kind), Some(size)) =
            (u16_at(data, at), u16_at(data, at + 2), u32_at(data, at + 4))
        {
            let body = at + 8;
            let end = body.saturating_add(size as usize).min(data.len());
            let inner = data.get(body..end).unwrap_or_default();
            at = end.max(at + 8);
            let place = match (kind, head >> 4) {
                (1006, _) | (4080, 0) => Some(Place::Slides),
                (1008, _) | (4080, 2) => Some(Place::Notes),
                (1016 | 4080, _) => Some(Place::Masters),
                _ => place,
            };
            let text = match kind {
                4000 => {
                    let (units, _) = inner.as_chunks::<2>();
                    let units: Vec<u16> = units.iter().map(|u| u16::from_le_bytes(*u)).collect();
                    String::from_utf16_lossy(&units)
                }
                4008 => inner.iter().map(|b| char::from(*b)).collect(),
                _ => {
                    // A record with others in it.
                    if head & 0xF == 0xF && depth < DEEPEST {
                        self.look_in(inner, place, depth + 1);
                    }
                    continue;
                }
            };
            let text = text.replace(['\r', '\u{B}'], "\n");
            self.letters += text.len();
            let into = match place {
                Some(Place::Slides) => &mut self.slides,
                Some(Place::Notes) => &mut self.notes,
                _ => continue,
            };
            // The text of a slide is in an outline, too.
            if self.letters <= MOST_TEXT && !text.trim().is_empty() && !into.contains(&text) {
                into.push(text);
            }
        }
    }
}
