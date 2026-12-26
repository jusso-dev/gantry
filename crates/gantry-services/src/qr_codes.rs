//! Finds QR codes in pictures, and those that are drawn with text characters or table cells.
//!
//! People scan them with a phone that nothing protects, and cannot see where a code leads before
//! they do. A code can also carry text out of a network in what looks like a decoration.

use std::borrow::Cow;
use std::collections::HashMap;

use image::imageops::{self, FilterType};
use image::{DynamicImage, GenericImage, GenericImageView, GrayImage, Luma, Rgba};
use rqrr::{Point, PreparedImage};

use crate::cdr::{parse_start_tag, ParsedStartTag};
use crate::pdf_squares::painted_squares;
use crate::picture_text::to_grey;
use crate::svg_squares;
use crate::visible_text::displayed_text;

/// Codes are found at this size in a fraction of the time that a whole scanned page takes.
const SMALL_SIDE: u32 = 1600;
const MAX_SIDE: u32 = 4000;
/// Smaller pictures are enlarged as well, because a module may be a single dot.
const ENLARGE_BELOW: u32 = 800;
/// No real picture has more. Each is up to 3 KB of text.
const MAX_CODES: usize = 100;
/// How many pixels may be copied to find the codes in one picture at one size. Codes need a small
/// part of it, and noise would take hours.
const MAX_COPIED: usize = 2 << 30;
/// The smallest code has 21 modules on each side.
const MIN_MODULES: usize = 21;
const MAX_DRAWN_LINES: usize = 400;
const MAX_DRAWN_COLUMNS: usize = 800;

/// Where a code is in its picture, as its left, top, right, and bottom edges.
type Edges = [i64; 4];

/// The codes in a picture.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QrCodes {
    pub texts: Vec<String>,
    /// How many look like codes and could not be read. A phone may do better.
    pub unreadable: usize,
    places: Vec<Edges>,
}

impl QrCodes {
    pub fn is_empty(&self) -> bool {
        self.places.is_empty()
    }

    /// For the report on a cleaned file.
    pub(crate) fn describe(&self) -> String {
        let mut texts: Vec<String> = self.texts.iter().take(5).map(|t| shortened(t)).collect();
        if self.unreadable > 0 {
            texts.push(format!("{} that could not be read", self.unreadable));
        }
        format!("QR code: {}", texts.join(", "))
    }

    /// Add the codes of another picture, whose places mean nothing here.
    fn join(&mut self, other: Self) {
        let texts = other.texts.into_iter().map(Some);
        for text in texts.chain(std::iter::repeat_n(None, other.unreadable)) {
            let apart = 2 * self.places.len() as i64;
            self.add(text, [apart, 0, apart + 1, 1]);
        }
    }

    fn add(&mut self, text: Option<String>, place: Edges) {
        let known = self.places.iter().position(|p| overlaps(p, &place));
        match (text, known) {
            (Some(text), _) if self.texts.contains(&text) => {}
            (Some(text), known) => {
                self.texts.push(text);
                match known {
                    // It was found at another size, where it could not be read.
                    Some(_) => self.unreadable = self.unreadable.saturating_sub(1),
                    None => self.places.push(place),
                }
            }
            (None, Some(_)) => {}
            (None, None) => {
                self.unreadable += 1;
                self.places.push(place);
            }
        }
    }
}

/// What a code says, on one line.
pub(crate) fn shortened(text: &str) -> String {
    const MOST: usize = 300;
    let mut shown: String = text
        .chars()
        .take(MOST)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if text.chars().count() > MOST {
        shown.push('…');
    }
    shown
}

fn overlaps(a: &Edges, b: &Edges) -> bool {
    a[0] < b[2] && b[0] < a[2] && a[1] < b[3] && b[1] < a[3]
}

/// Look for codes in a picture, dark on light and light on dark.
pub fn in_picture(picture: &GrayImage) -> QrCodes {
    let mut found = QrCodes::default();
    let (width, height) = picture.dimensions();
    let longest = width.max(height);
    if (width.min(height) as usize) < MIN_MODULES {
        return found;
    }
    let small = resized(picture, longest.min(SMALL_SIDE));
    // Blur and noise disappear at half the size.
    let half = (longest > 400).then(|| resized(&small, longest.min(SMALL_SIDE) / 2).into_owned());
    let large = match longest {
        ..ENLARGE_BELOW => Some(resized(picture, longest * 2)),
        ENLARGE_BELOW..=SMALL_SIDE => None,
        _ => Some(resized(picture, longest.min(MAX_SIDE))),
    };
    let mut inverted = small.clone().into_owned();
    imageops::invert(&mut inverted);
    let sizes = [
        Some(small),
        Some(Cow::Owned(inverted)),
        large,
        half.map(Cow::Owned),
    ];
    let mut is_complete = true;
    for sized in sizes.into_iter().flatten() {
        let side = sized.width().max(sized.height());
        let scale = f64::from(side) / f64::from(longest);
        is_complete &= look(&sized, scale, &mut found);
        if found.texts.len() >= MAX_CODES {
            break;
        }
    }
    if !is_complete {
        // A phone may read more, so nothing in the picture can be relied on.
        found.unreadable += 1;
        if found.places.is_empty() {
            found.places.push([0, 0, width.into(), height.into()]);
        }
    }
    found
}

/// The picture with another longest side.
fn resized(picture: &GrayImage, side: u32) -> Cow<'_, GrayImage> {
    let (width, height) = picture.dimensions();
    let longest = width.max(height);
    if side == longest {
        return Cow::Borrowed(picture);
    }
    let scale = f64::from(side) / f64::from(longest);
    let scaled = |side: u32| ((f64::from(side) * scale) as u32).max(1);
    let (width, height) = (scaled(width), scaled(height));
    // Averages are as good for this when a picture shrinks, and take a fraction of the time.
    Cow::Owned(if side < longest {
        imageops::thumbnail(picture, width, height)
    } else {
        imageops::resize(picture, width, height, FilterType::Triangle)
    })
}

/// Add the codes in a picture. Returns whether all of it was looked at.
fn look(picture: &GrayImage, scale: f64, found: &mut QrCodes) -> bool {
    let (width, height) = picture.dimensions();
    let codes = unless_it_panics(|| {
        let mut prepared =
            PreparedImage::prepare_from_greyscale(width as usize, height as usize, |x, y| {
                picture.get_pixel(x as u32, y as u32).0[0]
            });
        let (grids, is_complete) = prepared.detect_grids(MAX_COPIED);
        let is_complete = is_complete && grids.len() <= MAX_CODES;
        let codes = grids.into_iter().take(MAX_CODES).map(|grid| {
            let text = unless_it_panics(|| {
                let mut raw = Vec::new();
                let is_read = grid.decode_to(&mut raw).is_ok();
                is_read.then(|| String::from_utf8_lossy(&raw).into_owned())
            });
            (text.flatten(), edges(&grid.bounds, scale))
        });
        (codes.collect::<Vec<_>>(), is_complete)
    });
    let (codes, is_complete) = codes.unwrap_or_default();
    for (text, place) in codes {
        found.add(text, place);
    }
    is_complete
}

/// The library stops with a panic at some distorted pictures.
fn unless_it_panics<T>(read: impl FnOnce() -> T) -> Option<T> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(read)).ok()
}

fn edges(corners: &[Point; 4], scale: f64) -> Edges {
    let at = |side: i32| (f64::from(side) / scale) as i64;
    let xs = corners.map(|c| at(c.x));
    let ys = corners.map(|c| at(c.y));
    let (left, right) = (xs.into_iter().min(), xs.into_iter().max());
    let (top, bottom) = (ys.into_iter().min(), ys.into_iter().max());
    [left, top, right, bottom].map(Option::unwrap_or_default)
}

/// Paint over the codes that were found in a picture, and look again, because covering one can make
/// it easier to see another. Returns whether none is left.
pub fn cover(picture: &mut DynamicImage, found: &QrCodes) -> bool {
    const GREY: Rgba<u8> = Rgba([190, 190, 190, 255]);
    let mut left = found.clone();
    for _ in 0..4 {
        if left.is_empty() {
            return true;
        }
        let (width, height) = picture.dimensions();
        for [x0, y0, x1, y1] in &left.places {
            // The corners can be a little off, and a few modules at an edge can be repaired.
            let margin = ((x1 - x0).max(y1 - y0) / 20).max(2);
            let within = |at: i64, side: u32| at.clamp(0, i64::from(side)) as u32;
            for y in within(y0 - margin, height)..within(y1 + margin, height) {
                for x in within(x0 - margin, width)..within(x1 + margin, width) {
                    picture.put_pixel(x, y, GREY);
                }
            }
        }
        left = in_picture(&to_grey(picture.clone()));
    }
    left.is_empty()
}

/// Look for codes that are drawn with characters, such as `█` and `▄`, or `##` and spaces.
pub fn in_text(text: &str) -> QrCodes {
    let mut found = QrCodes::default();
    let mut drawing: Vec<&str> = Vec::new();
    for line in text.lines().chain([""]) {
        let is_drawn = is_drawn(line);
        // Lines without a dark module are part of a code only if it goes on.
        if is_drawn || (!drawing.is_empty() && line.trim().is_empty() && !line.is_empty()) {
            drawing.push(line);
            if drawing.len() < MAX_DRAWN_LINES {
                continue;
            }
        }
        // A character can be two modules high.
        if drawing.len() * 2 + 1 >= MIN_MODULES {
            for picture in [painted(&drawing, 16), painted(&drawing, 8)] {
                let codes = in_picture(&picture);
                found.join(codes);
            }
        }
        drawing.clear();
        if found.texts.len() >= MAX_CODES {
            break;
        }
    }
    found
}

/// Whether a line is made of a few characters that repeat, as in a drawing.
fn is_drawn(line: &str) -> bool {
    let line = line.trim_end();
    let mut kinds: Vec<char> = Vec::new();
    let (mut count, mut blocks) = (0, 0);
    for c in line.chars() {
        count += 1;
        blocks += usize::from(is_block(c));
        if !c.is_whitespace() && kinds.len() < 5 && !kinds.contains(&c) {
            kinds.push(c);
        }
    }
    // The finder patterns in the corners alone take that many characters.
    let is_long = (MIN_MODULES / 2..=MAX_DRAWN_COLUMNS).contains(&count);
    is_long && (blocks * 2 > count || (!kinds.is_empty() && kinds.len() <= 2 && count >= 18))
}

fn is_block(c: char) -> bool {
    matches!(c, '\u{2580}'..='\u{259F}' | '\u{25A0}'..='\u{25A1}' | '\u{2800}'..='\u{28FF}')
        || is_square(c)
}

/// Squares that are as wide as two letters.
fn is_square(c: char) -> bool {
    matches!(c, '\u{2B1B}' | '\u{2B1C}' | '\u{1F532}'..='\u{1F533}' | '\u{1F7E5}'..='\u{1F7EB}')
}

/// Which of the 4 by 4 dots in the place of a character are dark, from the top left.
fn dots(c: char) -> u16 {
    const LEFT: u16 = 0b0011_0011_0011_0011;
    const RIGHT: u16 = !LEFT;
    const UPPER: u16 = 0x00FF;
    const LOWER: u16 = 0xFF00;
    match c {
        '\u{2580}' => UPPER,
        '\u{2584}' => LOWER,
        // From one eighth to seven eighths, from below, and then from the left.
        '\u{2581}'..='\u{2583}' | '\u{2594}' => 0,
        '\u{2585}'..='\u{2588}' => u16::MAX,
        '\u{2589}'..='\u{258B}' => u16::MAX,
        '\u{258C}' => LEFT,
        '\u{258D}'..='\u{258F}' | '\u{2595}' => 0,
        '\u{2590}' => RIGHT,
        '\u{2591}' | '\u{25A1}' | '\u{2B1C}' | '\u{1F533}' => 0,
        '\u{2592}' | '\u{2593}' => u16::MAX,
        '\u{2596}' => LEFT & LOWER,
        '\u{2597}' => RIGHT & LOWER,
        '\u{2598}' => LEFT & UPPER,
        '\u{2599}' => LEFT | LOWER,
        '\u{259A}' => (LEFT & UPPER) | (RIGHT & LOWER),
        '\u{259B}' => LEFT | UPPER,
        '\u{259C}' => RIGHT | UPPER,
        '\u{259D}' => RIGHT & UPPER,
        '\u{259E}' => (RIGHT & UPPER) | (LEFT & LOWER),
        '\u{259F}' => RIGHT | LOWER,
        '\u{2800}'..='\u{28FF}' => {
            // Two columns of three dots, and then the two at the bottom.
            const ROWS: [(u32, u32); 8] = [
                (0, 0),
                (1, 0),
                (2, 0),
                (0, 1),
                (1, 1),
                (2, 1),
                (3, 0),
                (3, 1),
            ];
            let pattern = c as u32 - 0x2800;
            let dot = |(i, (row, column)): (usize, &(u32, u32))| {
                let is_dark = pattern >> i & 1 == 1;
                u16::from(is_dark) * (0b11 << (row * 4 + column * 2))
            };
            ROWS.iter().enumerate().map(dot).sum()
        }
        c if c.is_whitespace() => 0,
        _ => u16::MAX,
    }
}

/// Paint lines of characters that are 8 dots wide and `height` high.
fn painted(lines: &[&str], height: u32) -> GrayImage {
    let mut kinds: Vec<char> = Vec::new();
    for c in lines.iter().flat_map(|l| l.chars()) {
        if !kinds.contains(&c) {
            kinds.push(c);
        }
        if kinds.len() > 2 {
            break;
        }
    }
    // With `1` and `0`, or `X` and `.`, one of the two is the background, whichever that is.
    let background = match kinds.as_slice() {
        [a, b] if !(is_block(*a) && is_block(*b)) => {
            let is_first = a.is_whitespace() || is_block(*b);
            Some(if is_first { *a } else { *b })
        }
        _ => None,
    };
    let wide = |line: &str| line.chars().map(|c| 1 + usize::from(is_square(c))).sum();
    let columns: usize = lines.iter().map(|line| wide(line)).max().unwrap_or(0);
    let columns = columns.min(MAX_DRAWN_COLUMNS) as u32;
    const EDGE: u32 = 32;
    let size = (
        columns * 8 + 2 * EDGE,
        lines.len() as u32 * height + 2 * EDGE,
    );
    let mut picture = GrayImage::from_pixel(size.0, size.1, Luma([255]));
    for (row, line) in lines.iter().enumerate() {
        let mut column = 0;
        for c in line.chars() {
            let width = if is_square(c) { 2 } else { 1 };
            if column + width > columns {
                break;
            }
            let dots = if Some(c) == background { 0 } else { dots(c) };
            let (left, top) = (EDGE + column * 8, EDGE + row as u32 * height);
            for y in 0..height {
                for x in 0..width * 8 {
                    if dots >> ((y * 4 / height) * 4 + x * 4 / (width * 8)) & 1 == 1 {
                        picture.put_pixel(left + x, top + y, Luma([0]));
                    }
                }
            }
            column += width;
        }
    }
    picture
}

/// Look for codes in a web page, a drawing, or the body of an email that are drawn with characters,
/// with shapes, or with tables whose cells are dark and light.
pub fn in_html(source: &str) -> QrCodes {
    let mut found = in_text(source);
    // Most pages have nothing of the kind, and are read many times.
    let has = |what: &str, at_least: usize| source.matches(what).take(at_least).count() == at_least;
    let has_letters = has("&#", 100) || source.chars().filter(|c| is_block(*c)).nth(100).is_some();
    let shown = has_letters.then(|| displayed_text(source)).flatten();
    let shown = shown.map(|shown| in_text(&shown));
    let has_cells = has("<td", 100) || has("<TD", 100);
    let tables = if has_cells {
        tables(source)
    } else {
        Vec::new()
    };
    let has_shapes = has("<rect", 60) || has("<path", 1) || has(":path", 1) || has(":rect", 60);
    let shapes = has_shapes.then(|| painted_squares(&svg_squares::operations(source)));
    let drawn = tables.into_iter().chain(shapes.flatten());
    let drawn = drawn.map(|picture| in_picture(&picture));
    for codes in shown.into_iter().chain(drawn) {
        found.join(codes);
    }
    found
}

/// What the codes in a page or text say, to search like the rest of it.
pub fn said_in(source: &str) -> Option<String> {
    let texts = in_html(source).texts;
    (!texts.is_empty()).then(|| texts.join("\n"))
}

/// The cells of a table that is being read.
struct Table {
    cells: HashMap<(u32, u32), u8>,
    /// How light it is where a cell does not say.
    background: u8,
    row_background: u8,
    rows: u32,
    column: u32,
    columns: u32,
}

impl Table {
    fn add_row(&mut self, tag: &ParsedStartTag) {
        self.row_background = colour_of(tag).unwrap_or(self.background);
        self.rows += 1;
        self.column = 0;
    }

    fn add_cell(&mut self, tag: &ParsedStartTag) {
        let row = self.rows.saturating_sub(1);
        // Cells of earlier rows can reach down here.
        while self.cells.contains_key(&(row, self.column)) {
            self.column += 1;
        }
        let span = |name| {
            let span = attribute(tag, name).and_then(|s| s.trim().parse::<u32>().ok());
            span.unwrap_or(1).clamp(1, 100)
        };
        let colour = colour_of(tag).unwrap_or(self.row_background);
        let (down, right) = (span("rowspan"), span("colspan"));
        let is_within_limits =
            row + down < MAX_DRAWN_LINES as u32 && self.column + right < MAX_DRAWN_COLUMNS as u32;
        if is_within_limits {
            for place in (0..down).flat_map(|y| (0..right).map(move |x| (y, x))) {
                self.cells
                    .insert((row + place.0, self.column + place.1), colour);
            }
            self.column += right;
            self.columns = self.columns.max(self.column);
        }
    }

    /// The table with a square for each cell, or `None` if it is too small for a code.
    fn painted(&self) -> Option<GrayImage> {
        const DOTS: u32 = 6;
        const EDGE: u32 = 4;
        let rows = self.rows.min(MAX_DRAWN_LINES as u32);
        if (rows.min(self.columns) as usize) < MIN_MODULES {
            return None;
        }
        let size = ((self.columns + 2 * EDGE) * DOTS, (rows + 2 * EDGE) * DOTS);
        Some(GrayImage::from_fn(size.0, size.1, |x, y| {
            let at = |dot: u32| (dot / DOTS).checked_sub(EDGE);
            let cell = at(y).zip(at(x)).and_then(|at| self.cells.get(&at));
            Luma([cell.copied().unwrap_or(self.background)])
        }))
    }
}

/// The tables in a web page that are large enough to hold a code.
fn tables(source: &str) -> Vec<GrayImage> {
    const MAX_TABLES: usize = 100;
    let mut done = Vec::new();
    let mut open: Vec<Table> = Vec::new();
    let mut at = 0;
    while let Some(next) = source[at..].find('<') {
        at += next;
        if source[at..].starts_with("</") {
            let is_table = source.get(at + 2..at + 7);
            if is_table.is_some_and(|name| name.eq_ignore_ascii_case("table")) {
                done.extend(open.pop().and_then(|table| table.painted()));
            }
            at += 2;
        } else if let Some(tag) = parse_start_tag(source, at) {
            at = tag.end.max(at + 1);
            let name = tag.local_name.to_ascii_lowercase();
            if name == "table" && open.len() < 20 {
                let background = colour_of(&tag).unwrap_or(255);
                open.push(Table {
                    cells: HashMap::new(),
                    background,
                    row_background: background,
                    rows: 0,
                    column: 0,
                    columns: 0,
                });
            } else if let Some(table) = open.last_mut() {
                match name.as_str() {
                    "tr" => table.add_row(&tag),
                    "td" | "th" => table.add_cell(&tag),
                    _ => {}
                }
            }
        } else {
            at += 1;
        }
        if done.len() >= MAX_TABLES {
            return done;
        }
    }
    done.extend(open.iter().filter_map(Table::painted));
    done
}

pub(crate) fn attribute<'a>(tag: &ParsedStartTag<'a>, name: &str) -> Option<&'a str> {
    let attribute = tag.attrs.iter().find(|a| a.name.eq_ignore_ascii_case(name));
    attribute.and_then(|a| a.value)
}

/// How light the background of an element is.
fn colour_of(tag: &ParsedStartTag) -> Option<u8> {
    let style = attribute(tag, "style").unwrap_or_default();
    let from_style = style.split(';').rev().find_map(|rule| {
        let (name, value) = rule.split_once(':')?;
        let is_background = matches!(
            name.trim().to_ascii_lowercase().as_str(),
            "background" | "background-color"
        );
        is_background.then(|| lightness(value)).flatten()
    });
    from_style.or_else(|| lightness(attribute(tag, "bgcolor")?))
}

pub(crate) fn lightness(colour: &str) -> Option<u8> {
    let colour = colour.trim().trim_end_matches("!important").trim();
    let colour = colour.to_ascii_lowercase();
    let grey = |r: u32, g: u32, b: u32| ((r * 299 + g * 587 + b * 114) / 1000).min(255) as u8;
    if let Some(list) = colour.strip_prefix("rgb") {
        let list = list.trim_start_matches('a').trim_start_matches('(');
        let mut parts = list
            .split([',', ' ', ')', '/'])
            .filter_map(|p| p.trim().parse().ok());
        return Some(grey(parts.next()?, parts.next()?, parts.next()?));
    }
    let digits = colour.strip_prefix('#').unwrap_or(&colour);
    if digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        let at =
            |from: usize, len: usize| u32::from_str_radix(digits.get(from..from + len)?, 16).ok();
        return match digits.len() {
            3 => Some(grey(at(0, 1)? * 17, at(1, 1)? * 17, at(2, 1)? * 17)),
            6 => Some(grey(at(0, 2)?, at(2, 2)?, at(4, 2)?)),
            _ => None,
        };
    }
    match digits {
        "black" | "navy" | "maroon" | "darkblue" | "darkred" | "darkgreen" | "indigo"
        | "midnightblue" | "darkslategray" | "purple" | "green" | "blue" | "red" => Some(0),
        "white" | "whitesmoke" | "snow" | "ivory" | "transparent" | "none" | "yellow"
        | "lightgray" | "lightgrey" | "silver" => Some(255),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qrcode::render::unicode;
    use qrcode::{Color, QrCode};

    const LINK: &str = "https://login.example.com/verify?session=8f14e45fceea167a5a36dedd4bea2543";

    fn code(text: &str) -> QrCode {
        QrCode::new(text).unwrap()
    }

    fn picture(text: &str, module: u32) -> GrayImage {
        let code = code(text);
        code.render::<Luma<u8>>()
            .module_dimensions(module, module)
            .build()
    }

    fn on_page(code: &GrayImage, size: (u32, u32), at: (i64, i64)) -> GrayImage {
        let mut page = GrayImage::from_pixel(size.0, size.1, Luma([255]));
        imageops::overlay(&mut page, code, at.0, at.1);
        page
    }

    #[test]
    fn codes_are_read_at_any_size_and_either_way_round() {
        for module in [1, 2, 4, 9] {
            assert_eq!(in_picture(&picture(LINK, module)).texts, [LINK], "{module}");
        }
        let small = on_page(&picture(LINK, 2), (2480, 3508), (1900, 3000));
        assert_eq!(in_picture(&small).texts, [LINK]);
        let mut white = picture(LINK, 5);
        imageops::invert(&mut white);
        assert_eq!(in_picture(&white).texts, [LINK]);
        let turned = imageops::rotate90(&small);
        assert_eq!(in_picture(&turned).texts, [LINK]);

        let mut two = on_page(&picture(LINK, 4), (900, 500), (20, 20));
        imageops::overlay(&mut two, &picture("second", 4), 500, 100);
        let mut texts = in_picture(&two).texts;
        texts.sort();
        assert_eq!(texts, [LINK, "second"]);
        assert!(in_picture(&GrayImage::from_pixel(900, 900, Luma([200]))).is_empty());
    }

    /// Codes next to each other, eight in a row.
    fn sheet(count: u32) -> GrayImage {
        let codes: Vec<_> = (0..count)
            .map(|i| picture(&format!("{LINK}/{i}"), 3))
            .collect();
        let side = codes.iter().map(GrayImage::width).max().unwrap();
        let mut page = GrayImage::from_pixel(8 * side, count.div_ceil(8) * side, Luma([255]));
        for (i, code) in (0..).zip(&codes) {
            let at = (i64::from(i % 8 * side), i64::from(i / 8 * side));
            imageops::replace(&mut page, code, at.0, at.1);
        }
        page
    }

    #[test]
    fn all_codes_on_a_sheet_are_read() {
        let found = in_picture(&sheet(24));
        assert_eq!((found.texts.len(), found.unreadable), (24, 0));
        // There are more than are listed.
        let found = in_picture(&sheet(120));
        assert!(found.texts.len() >= MAX_CODES && found.unreadable > 0);
    }

    #[test]
    fn noise_does_not_take_long() {
        let mut number = 1u32;
        let mut noise = GrayImage::from_fn(1600, 1200, |_, _| {
            number = number.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            Luma([(number >> 24) as u8])
        });
        // As many corner marks as fit, which belong to no code.
        for (x, y, pixel) in noise.enumerate_pixels_mut().filter(|(x, ..)| *x < 800) {
            let (a, b) = (x / 2 % 8, y / 2 % 8);
            let ring = a.min(6u32.wrapping_sub(a)).min(b.min(6u32.wrapping_sub(b)));
            let is_gap = a == 7 || b == 7 || ring == 1;
            *pixel = Luma([if is_gap { 255 } else { 0 }]);
        }
        let started = std::time::Instant::now();
        in_picture(&noise);
        let took = started.elapsed();
        assert!(took.as_secs() < 60, "{took:?}");
    }

    #[test]
    fn a_covered_code_is_gone_and_the_rest_stays() {
        let mut page = on_page(&picture(LINK, 4), (900, 700), (300, 200));
        page.put_pixel(5, 5, Luma([1]));
        let found = in_picture(&page);
        let mut page = DynamicImage::ImageLuma8(page);
        assert!(cover(&mut page, &found));
        let page = page.to_luma8();
        assert!(in_picture(&page).is_empty());
        assert_eq!(page.get_pixel(5, 5), &Luma([1]));
        assert_eq!(page.get_pixel(290, 190), &Luma([255]));
    }

    #[test]
    fn codes_drawn_with_characters_are_read() {
        let code = code(LINK);
        let half = code.render::<unicode::Dense1x2>().build();
        let dark = code
            .render::<unicode::Dense1x2>()
            .dark_color(unicode::Dense1x2::Light)
            .light_color(unicode::Dense1x2::Dark)
            .build();
        let hashes = code.render::<char>().module_dimensions(2, 1).build();
        let letters = hashes.replace(' ', ".");
        let squares = hashes.replace("██", "⬛").replace("  ", "⬜");
        for drawing in [&half, &dark, &hashes, &letters, &squares] {
            let text = format!("Scan this to sign in:\n\n{drawing}\n\nThank you\n");
            assert_eq!(in_text(&text).texts, [LINK], "\n{drawing}");
        }
        let page = format!("<p>Scan this</p><pre>{half}</pre>");
        assert_eq!(in_html(&page).texts, [LINK]);
        let page = format!("<div>{}</div>", half.replace('\n', "<br>"));
        assert_eq!(in_html(&page).texts, [LINK]);
    }

    #[test]
    fn codes_drawn_with_tables_are_read() {
        let code = code(LINK);
        let width = code.width();
        let cells: Vec<bool> = code.to_colors().iter().map(|c| *c == Color::Dark).collect();
        let table = |cell: &dyn Fn(bool) -> String| -> String {
            let rows = cells.chunks(width).map(|row| {
                let row: String = row.iter().map(|dark| cell(*dark)).collect();
                format!("<tr>{row}</tr>")
            });
            format!("<table>{}</table>", rows.collect::<String>())
        };
        let by_attribute = table(&|dark| {
            format!(
                "<td bgcolor=\"{}\"></td>",
                if dark { "#000000" } else { "white" }
            )
        });
        let by_style = table(&|dark| match dark {
            true => "<td style=\"width:4px; background-color: rgb(20, 30, 40)\"></td>".into(),
            false => "<td></td>".into(),
        });
        for page in [by_attribute, by_style] {
            assert_eq!(in_html(&page).texts, [LINK]);
        }
        let plain = "<table>".to_string() + &"<tr><td>1</td><td>2</td></tr>".repeat(100);
        assert!(in_html(&plain).is_empty());
    }

    #[test]
    fn ordinary_text_is_no_drawing() {
        for text in [
            "# Heading\n\n########################################\n\nText\n",
            &"----------------------------------------\n".repeat(30),
            &"a,b,c\n1,2,3\n".repeat(500),
            &"0000000000000000000000000000000000\n".repeat(60),
        ] {
            assert!(in_text(text).is_empty());
        }
    }
}
