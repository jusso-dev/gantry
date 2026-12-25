//! What a person sees of the text in a PDF, page by page.
//!
//! Follows a page as it is drawn. Letters are not seen if they have the colour of what is behind them,
//! are tiny, are next to the page or outside of the part that is drawn, or if something is painted over
//! them. The last is how people black out names, although the names are still in the file.

use std::collections::{BTreeMap, HashMap};

use lopdf::content::{Content, Operation};
use lopdf::{Dictionary, Object, ObjectId, Stream};

use crate::hidden_text::Piece as PlacedPiece;
use crate::pdf_text::{page_box, plain_content, Reader};

/// Forms in forms.
const DEEPEST: usize = 8;
/// How often boxes and letters on a page are compared. Drawings can have very many boxes.
const MOST_COMPARISONS: usize = 50_000_000;
/// Pieces of text on a page.
const MOST_PIECES: usize = 200_000;

/// The left, bottom, right, and top edge of something.
type Edges = [f32; 4];
/// Red, green, and blue, or `None` for a picture, and for what cannot be told.
type Colour = Option<[f32; 3]>;

/// What the numbers of a colour mean.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ColourSpace {
    /// Light, or four inks.
    Usual,
    /// How much there is of an ink of its own.
    Ink,
    Unknown,
}

fn colour_of(numbers: &[f32], space: ColourSpace) -> Colour {
    match (space, numbers) {
        (ColourSpace::Unknown, _) => None,
        // Most inks are black, or at least dark.
        (ColourSpace::Ink, inks) => {
            let most = inks.iter().copied().fold(0.0, f32::max);
            Some([1.0 - most; 3])
        }
        (ColourSpace::Usual, &[grey]) => Some([grey; 3]),
        (ColourSpace::Usual, &[red, green, blue]) => Some([red, green, blue]),
        (ColourSpace::Usual, &[c, m, y, k]) => {
            Some([c, m, y].map(|ink| (1.0 - ink.min(1.0)) * (1.0 - k.min(1.0))))
        }
        _ => None,
    }
}

/// How well letters stand out, from 0 to 1.
fn contrast(letters: Colour, ground: Colour) -> f32 {
    let Some(letters) = letters else { return 1.0 };
    let Some(ground) = ground else {
        // A white picture is the careful guess, because it makes white letters hidden.
        let is_white = letters.iter().all(|part| *part > 0.95);
        return if is_white { 0.0 } else { 1.0 };
    };
    let differences = letters.iter().zip(ground).map(|(a, b)| (a - b).abs());
    differences.fold(0.0, f32::max)
}

/// The place of an instruction: the page or form that it is in, and its number.
type Place = (ObjectId, usize);

#[derive(Debug, Default)]
pub(crate) struct Seen {
    pub(crate) text: String,
    pub(crate) hidden: String,
    /// What is under a box that was painted over it.
    pub(crate) covered: String,
    /// The words that programs put behind a scanned page. Nobody sees them.
    pub(crate) behind_scan: String,
    /// Whether some page was too large to follow.
    pub(crate) is_cut: bool,
    /// The same by what draws it.
    pub(crate) drawn: BTreeMap<ObjectId, Vec<PlacedPiece>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fate {
    Seen,
    Hidden,
    Covered,
    Invisible,
}

struct Piece {
    text: String,
    fate: Fate,
    place: Place,
    /// Where it is on the page.
    edges: Edges,
    /// Where the line begins and goes on, and which way it runs.
    start: (f32, f32),
    end: (f32, f32),
    direction: (f32, f32),
    height: f32,
}

/// What is between two pieces of text: nothing, a space, a gap as in a table, or a new line.
fn between(before: &Piece, after: &Piece) -> &'static str {
    let height = before.height.max(after.height).max(0.01);
    let (dx, dy) = (after.start.0 - before.end.0, after.start.1 - before.end.1);
    let (ux, uy) = after.direction;
    let along = (dx * ux + dy * uy) / height;
    let across = (dy * ux - dx * uy).abs() / height;
    let is_apart =
        before.text.ends_with(char::is_whitespace) || after.text.starts_with(char::is_whitespace);
    match () {
        () if across > 1.9 => "\n\n",
        () if across > 0.5 || along < -0.5 => "\n",
        () if along > 1.0 => "\t",
        () if along > 0.15 && !is_apart => " ",
        () => "",
    }
}

fn joined<'a>(pieces: impl Iterator<Item = &'a Piece>) -> String {
    let mut out = String::new();
    let mut last: Option<&Piece> = None;
    for piece in pieces {
        out.push_str(last.map_or("", |last| between(last, piece)));
        out.push_str(&piece.text);
        last = Some(piece);
    }
    if !out.is_empty() {
        out.push_str("\n\n");
    }
    out
}

/// Something that is painted on a page.
struct Painted {
    edges: Edges,
    colour: Colour,
}

#[derive(Default)]
struct Page {
    pieces: Vec<Piece>,
    boxes: Vec<Painted>,
    edges: Option<Edges>,
    comparisons: usize,
    is_cut: bool,
}

type Matrix = [f32; 6];

const UNCHANGED: Matrix = [1.0, 0.0, 0.0, 1.0, 0.0, 0.0];

/// First `inner`, then `outer`.
fn combined([a, b, c, d, e, f]: Matrix, [oa, ob, oc, od, oe, of]: Matrix) -> Matrix {
    [
        a * oa + b * oc,
        a * ob + b * od,
        c * oa + d * oc,
        c * ob + d * od,
        e * oa + f * oc + oe,
        e * ob + f * od + of,
    ]
}

fn placed([a, b, c, d, e, f]: Matrix, x: f32, y: f32) -> (f32, f32) {
    (a * x + c * y + e, b * x + d * y + f)
}

/// How things are drawn at the moment.
#[derive(Clone, Copy)]
struct State<'a> {
    matrix: Matrix,
    /// The part of the page that is drawn on.
    clip: Option<Edges>,
    /// Whether only a frame is drawn on, and nothing inside of it. Browsers draw round borders that way.
    is_frame: bool,
    /// Whether what is behind shines through, as with a marker.
    is_see_through: bool,
    /// What shapes and letters are filled with.
    fill: Colour,
    space: ColourSpace,
    font: Option<&'a Dictionary>,
    size: f32,
    /// More space after each letter and each word, wider letters, the height of a line, and how far
    /// letters are above it.
    letter_gap: f32,
    word_gap: f32,
    stretch: f32,
    leading: f32,
    rise: f32,
    /// Neither filled nor outlined, or only kept as the edge of what is drawn next.
    is_invisible: bool,
}

impl State<'_> {
    const START: Self = Self {
        matrix: UNCHANGED,
        clip: None,
        is_frame: false,
        is_see_through: false,
        fill: Some([0.0; 3]),
        space: ColourSpace::Usual,
        font: None,
        size: 1.0,
        letter_gap: 0.0,
        word_gap: 0.0,
        stretch: 1.0,
        leading: 0.0,
        rise: 0.0,
        is_invisible: false,
    };
}

/// The path that is being drawn. It can have several shapes.
#[derive(Default)]
struct Path {
    shapes: Vec<Vec<(f32, f32)>>,
}

impl Path {
    fn go_to(&mut self, state: &State, x: f32, y: f32) {
        let at = placed(state.matrix, x, y);
        if self.shapes.is_empty() {
            self.shapes.push(Vec::new());
        }
        self.shapes.last_mut().unwrap().push(at);
    }

    fn rectangle(&mut self, state: &State, [x, y, width, height]: [f32; 4]) {
        self.shapes.push(Vec::new());
        for (x, y) in [
            (x, y),
            (x + width, y),
            (x + width, y + height),
            (x, y + height),
        ] {
            self.go_to(state, x, y);
        }
        self.shapes.push(Vec::new());
    }

    /// The edges of the shapes that are boxes, with or without round corners. A frame is none: one box
    /// in another is a hole if it goes the other way round, or always with the even-odd rule.
    fn boxes(&self, is_even_odd: bool) -> Vec<Edges> {
        let shapes = self.shapes.iter().filter_map(|shape| {
            let turns_left = area(shape) > 0.0;
            box_of(shape).map(|edges| (edges, turns_left))
        });
        let shapes: Vec<(Edges, bool)> = shapes.collect();
        if shapes.len() > 64 {
            return shapes.into_iter().map(|(edges, _)| edges).collect();
        }
        let is_frame = |at: usize| {
            let (edges, turns_left) = shapes[at];
            shapes
                .iter()
                .enumerate()
                .any(|(other, &(others, others_left))| {
                    let both = common(edges, others);
                    other != at
                        && (both == edges || both == others)
                        && (is_even_odd || turns_left != others_left)
                })
        };
        let painted = (0..shapes.len()).filter(|&at| !is_frame(at));
        painted.map(|at| shapes[at].0).collect()
    }

    fn edges(&self) -> Option<Edges> {
        let points: Vec<(f32, f32)> = self.shapes.iter().flatten().copied().collect();
        edges_of(&points)
    }
}

/// Twice the area of a shape. It is below zero if the outline goes clockwise.
fn area(points: &[(f32, f32)]) -> f32 {
    let next = points.iter().cycle().skip(1);
    points
        .iter()
        .zip(next)
        .map(|(a, b)| a.0 * b.1 - b.0 * a.1)
        .sum()
}

fn edges_of(points: &[(f32, f32)]) -> Option<Edges> {
    let start = [f32::MAX, f32::MAX, f32::MIN, f32::MIN];
    let edges = points.iter().fold(start, |edges, &(x, y)| {
        [
            edges[0].min(x),
            edges[1].min(y),
            edges[2].max(x),
            edges[3].max(y),
        ]
    });
    (!points.is_empty()).then_some(edges)
}

/// The edges of a shape, if all of its corners are on them.
fn box_of(points: &[(f32, f32)]) -> Option<Edges> {
    let edges = edges_of(points).filter(|_| points.len() > 2)?;
    let near = |a: f32, b: f32, size: f32| (a - b).abs() <= 0.02 * size + 0.1;
    let (width, height) = (edges[2] - edges[0], edges[3] - edges[1]);
    let is_box = points.iter().all(|&(x, y)| {
        near(x, edges[0], width)
            || near(x, edges[2], width)
            || near(y, edges[1], height)
            || near(y, edges[3], height)
    });
    is_box.then_some(edges)
}

impl Page {
    /// Something was painted. It hides what is under it.
    fn paint(&mut self, edges: Edges, colour: Colour, state: &State) {
        let edges = match state.clip {
            Some(clip) => common(edges, clip),
            None => edges,
        };
        if state.is_see_through || state.is_frame || edges[0] >= edges[2] || edges[1] >= edges[3] {
            return;
        }
        self.comparisons += self.pieces.len();
        if self.comparisons > MOST_COMPARISONS {
            self.is_cut = true;
            return;
        }
        for piece in &mut self.pieces {
            if piece.fate == Fate::Seen && covers(edges, piece) {
                piece.fate = Fate::Covered;
            }
        }
        self.boxes.push(Painted { edges, colour });
    }

    /// Some text that starts at the origin of `matrix` and is `width` long.
    fn write(&mut self, text: String, matrix: Matrix, width: f32, place: Place, state: &State) {
        self.comparisons += self.boxes.len();
        if self.pieces.len() >= MOST_PIECES || self.comparisons > MOST_COMPARISONS {
            self.is_cut = true;
            return;
        }
        let size = state.size;
        let corners = [
            (0.0, 0.0),
            (width, 0.0),
            (0.0, 0.7 * size),
            (width, 0.7 * size),
        ];
        let corners = corners.map(|(x, y)| placed(matrix, x, y + state.rise));
        let edges = edges_of(&corners).unwrap_or_default();
        let [a, b, c, d, ..] = matrix;
        let height = size.abs() * (c * c + d * d).sqrt();
        let length = (a * a + b * b).sqrt().max(f32::MIN_POSITIVE);
        let inside = placed(
            matrix,
            0.2 * size.abs().min(width.abs()),
            0.3 * size + state.rise,
        );
        let is_in = |[left, bottom, right, top]: Edges| {
            (left..=right).contains(&inside.0) && (bottom..=top).contains(&inside.1)
        };
        let behind = self.boxes.iter().rev().find(|painted| is_in(painted.edges));
        let ground = behind.map_or(Some([1.0; 3]), |painted| painted.colour);
        let contrast = contrast(state.fill, ground);
        let is_outside = |edges: Edges| {
            let [left, bottom, right, top] = edges;
            !is_in([left - height, bottom - height, right + height, top + height])
        };
        const SMALLEST: f32 = 1.5;
        let is_hidden = contrast < 0.05
            || contrast < 0.4 && height < 6.0
            || height < SMALLEST
            || self.edges.is_some_and(is_outside)
            || state.clip.is_some_and(is_outside);
        self.pieces.push(Piece {
            text,
            fate: match state.is_invisible {
                _ if is_hidden => Fate::Hidden,
                true => Fate::Invisible,
                false => Fate::Seen,
            },
            place,
            edges,
            start: placed(matrix, 0.0, 0.0),
            end: placed(matrix, width, 0.0),
            direction: (a / length, b / length),
            height,
        });
    }
}

fn common(a: Edges, b: Edges) -> Edges {
    [
        a[0].max(b[0]),
        a[1].max(b[1]),
        a[2].min(b[2]),
        a[3].min(b[3]),
    ]
}

/// Whether a box hides some of the letters, and does not only underline or strike them out.
fn covers(edges: Edges, piece: &Piece) -> bool {
    let [left, bottom, right, top] = common(edges, piece.edges);
    let is_high = top - bottom > 0.6 * (piece.edges[3] - piece.edges[1]);
    is_high && right - left > 0.3 * piece.height
}

/// The edges of a rectangle after it was moved, turned, and scaled.
fn moved(matrix: Matrix, [x, y, width, height]: [f32; 4]) -> Edges {
    let corners = [
        (x, y),
        (x + width, y),
        (x, y + height),
        (x + width, y + height),
    ];
    edges_of(&corners.map(|(x, y)| placed(matrix, x, y))).unwrap_or_default()
}

/// How wide the letters of a font are, for a size of 1.
struct Widths {
    /// Whether a letter has two bytes.
    is_wide: bool,
    by_code: HashMap<u16, f32>,
    other: f32,
}

impl Widths {
    fn of(font: Option<&Dictionary>, reader: &Reader) -> Self {
        /// Of the fonts that every reader has, and that a file need not describe.
        const USUAL: f32 = 0.5;
        let doc = reader.doc;
        let mut widths = Self {
            is_wide: false,
            by_code: HashMap::new(),
            other: USUAL,
        };
        let Some(font) = font else { return widths };
        let number = |dict: &Dictionary, key: &[u8]| {
            let number = dict.get_deref(key, doc).ok()?;
            number.as_float().ok()
        };
        if font.get(b"Subtype").and_then(Object::as_name).ok() == Some(b"Type0") {
            widths.is_wide = true;
            let inner = font
                .get_deref(b"DescendantFonts", doc)
                .and_then(Object::as_array);
            let inner = inner
                .ok()
                .and_then(|fonts| doc.dereference(fonts.first()?).ok());
            let Some((_, Object::Dictionary(inner))) = inner else {
                return widths;
            };
            widths.other = number(inner, b"DW").unwrap_or(1000.0) / 1000.0;
            let list = inner.get_deref(b"W", doc).and_then(Object::as_array);
            let mut list = list.map_or(&[][..], Vec::as_slice).iter();
            // `7 [500 400]` is for the codes 7 and 8, and `7 9 500` for all from 7 to 9.
            while let (Some(first), Some(next)) = (list.next(), list.next()) {
                let first = first.as_i64().unwrap_or(0).clamp(0, 0xFFFF) as u16;
                match doc.dereference(next).map(|(_, next)| next) {
                    Ok(Object::Array(each)) => {
                        for (code, width) in (first..=0xFFFF).zip(each) {
                            let width = width.as_float().unwrap_or(0.0) / 1000.0;
                            widths.by_code.insert(code, width);
                        }
                    }
                    Ok(last) => {
                        let last = last.as_i64().unwrap_or(0).clamp(0, 0xFFFF) as u16;
                        let width = list.next().and_then(|width| width.as_float().ok());
                        let width = width.unwrap_or(0.0) / 1000.0;
                        widths
                            .by_code
                            .extend((first..=last).map(|code| (code, width)));
                    }
                    Err(_) => return widths,
                }
            }
            return widths;
        }
        // The letters of these fonts are drawings, with a scale of their own.
        let scale = numbers::<6>(font.get_deref(b"FontMatrix", doc).ok()).map_or(0.001, |m| m[0]);
        let first = number(font, b"FirstChar").unwrap_or(0.0).clamp(0.0, 255.0) as u16;
        if let Ok(each) = font.get_deref(b"Widths", doc).and_then(Object::as_array) {
            for (code, width) in (first..256).zip(each) {
                let width = doc
                    .dereference(width)
                    .ok()
                    .and_then(|(_, width)| width.as_float().ok());
                widths.by_code.insert(code, width.unwrap_or(0.0) * scale);
            }
        }
        widths
    }

    /// How far a string moves the pen, with the gaps that the state asks for.
    fn length(&self, codes: &[u8], state: &State) -> f32 {
        let step = if self.is_wide { 2 } else { 1 };
        let each = codes.chunks(step).map(|code| {
            let code = code.iter().fold(0, |sum, byte| sum << 8 | u16::from(*byte));
            let width = self.by_code.get(&code).copied().unwrap_or(self.other);
            let gap = if code == 32 && !self.is_wide {
                state.word_gap
            } else {
                0.0
            };
            width * state.size + state.letter_gap + gap
        });
        each.sum::<f32>() * state.stretch
    }
}

type Fonts = HashMap<*const Dictionary, Widths>;

/// The matrices of text: of the line, and of the next letter.
struct Pen {
    line: Matrix,
    at: Matrix,
}

impl Pen {
    fn go_to_line(&mut self, x: f32, y: f32) {
        self.line = combined([1.0, 0.0, 0.0, 1.0, x, y], self.line);
        self.at = self.line;
    }
}

impl<'a> Reader<'a> {
    /// What a person sees on all pages.
    pub(crate) fn see_pages(&mut self) -> Seen {
        let mut seen = Seen::default();
        let mut has_other_text = false;
        let mut fonts = Fonts::new();
        let mut drawn = Vec::new();
        for id in self.doc.get_pages().into_values() {
            let mut page = Page {
                edges: page_box(self.doc, id),
                ..Page::default()
            };
            let resources = self.page_resources(id);
            match self.doc.get_page_content_with_limit(id, self.budget) {
                Ok(content) => {
                    self.follow(
                        &content,
                        id,
                        resources,
                        State::START,
                        0,
                        &mut page,
                        &mut fonts,
                    );
                }
                Err(_) => self.incomplete = true,
            }
            self.see_notes(id, &mut page, &mut fonts);
            has_other_text |= page
                .pieces
                .iter()
                .any(|p| p.fate == Fate::Seen && !p.text.trim().is_empty());
            seen.is_cut |= page.is_cut;
            let with = |fate: Fate| joined(page.pieces.iter().filter(|piece| piece.fate == fate));
            seen.text.push_str(&with(Fate::Seen));
            seen.hidden.push_str(&with(Fate::Hidden));
            seen.covered.push_str(&with(Fate::Covered));
            seen.behind_scan.push_str(&with(Fate::Invisible));
            for (at, piece) in page.pieces.iter().enumerate() {
                let space = at
                    .checked_sub(1)
                    .map_or("", |last| between(&page.pieces[last], piece));
                let text = format!("{space}{}", piece.text);
                drawn.push((piece.place, text, piece.fate));
            }
        }
        // Next to text that is seen, invisible letters are not those of a scan.
        if has_other_text {
            let behind = std::mem::take(&mut seen.behind_scan);
            seen.hidden.push_str(&behind);
        }
        // Several pages can draw the same form. It is hidden if none of them shows it.
        let mut places: BTreeMap<Place, (String, bool)> = BTreeMap::new();
        for (place, text, fate) in drawn {
            let is_hidden = match fate {
                Fate::Seen => false,
                Fate::Hidden | Fate::Covered => true,
                Fate::Invisible => has_other_text,
            };
            let known = places.entry(place).or_insert((text, true));
            known.1 &= is_hidden;
        }
        for ((id, number), (text, is_hidden)) in places {
            seen.drawn.entry(id).or_default().push(PlacedPiece {
                place: number..number + 1,
                text,
                is_hidden,
            });
        }
        seen
    }

    fn page_resources(&self, page: ObjectId) -> Option<&'a Dictionary> {
        let mut dict = self.doc.get_dictionary(page).ok()?;
        for _ in 0..32 {
            let found = dict
                .get_deref(b"Resources", self.doc)
                .and_then(Object::as_dict);
            if let Ok(resources) = found {
                return Some(resources);
            }
            let parent = dict
                .get_deref(b"Parent", self.doc)
                .and_then(Object::as_dict);
            dict = parent.ok()?;
        }
        None
    }

    fn resource(
        &self,
        resources: Option<&'a Dictionary>,
        kind: &[u8],
        name: &[u8],
    ) -> Option<&'a Object> {
        let all = resources?.get_deref(kind, self.doc).ok()?.as_dict().ok()?;
        all.get_deref(name, self.doc).ok()
    }

    fn colour_space(&self, resources: Option<&'a Dictionary>, name: &[u8]) -> ColourSpace {
        let kind = match self.resource(resources, b"ColorSpace", name) {
            Some(Object::Array(space)) => space.first().and_then(|kind| kind.as_name().ok()),
            Some(Object::Name(kind)) => Some(kind.as_slice()),
            _ => Some(name),
        };
        match kind {
            Some(b"Separation" | b"DeviceN") => ColourSpace::Ink,
            Some(b"Indexed" | b"Lab" | b"Pattern") => ColourSpace::Unknown,
            _ => ColourSpace::Usual,
        }
    }

    /// The colour of a shading, or of a pattern of one, on average.
    fn average_colour(&self, object: &Object, depth: usize) -> Colour {
        let dict = match object {
            Object::Dictionary(dict) => dict,
            Object::Stream(stream) => &stream.dict,
            _ => return None,
        };
        let end = |key: &[u8]| {
            let numbers = dict.get_deref(key, self.doc).ok()?.as_array().ok()?;
            let numbers: Vec<f32> = numbers.iter().filter_map(|n| n.as_float().ok()).collect();
            colour_of(&numbers, ColourSpace::Usual)
        };
        if let (Some(from), Some(to)) = (end(b"C0"), end(b"C1")) {
            return Some(std::array::from_fn(|part| (from[part] + to[part]) / 2.0));
        }
        if depth > 4 {
            return None;
        }
        for key in [&b"Shading"[..], b"Function"] {
            if let Ok(inner) = dict.get_deref(key, self.doc) {
                return self.average_colour(inner, depth + 1);
            }
        }
        let parts = dict
            .get_deref(b"Functions", self.doc)
            .ok()?
            .as_array()
            .ok()?;
        let parts = parts.iter().filter_map(|part| {
            let (_, part) = self.doc.dereference(part).ok()?;
            self.average_colour(part, depth + 1)
        });
        let parts: Vec<[f32; 3]> = parts.collect();
        let count = parts.len() as f32;
        let average = |part: usize| parts.iter().map(|colour| colour[part]).sum::<f32>() / count;
        (count > 0.0).then(|| std::array::from_fn(average))
    }

    /// Form fields, stamps, and other notes, which a page shows on top.
    fn see_notes(&mut self, id: ObjectId, page: &mut Page, fonts: &mut Fonts) {
        const HIDDEN: i64 = 1 << 1 | 1 << 5;
        let doc = self.doc;
        let notes = doc
            .get_dictionary(id)
            .and_then(|page| page.get_deref(b"Annots", doc));
        let Ok(Object::Array(notes)) = notes else {
            return;
        };
        for note in notes {
            let Ok((_, Object::Dictionary(note))) = doc.dereference(note) else {
                continue;
            };
            let looks = note.get_deref(b"AP", doc).and_then(Object::as_dict);
            let Ok((mut form, mut normal)) =
                looks.and_then(|looks| doc.dereference(looks.get(b"N")?))
            else {
                continue;
            };
            // A box that can be ticked has a look for each state.
            if let Object::Dictionary(states) = normal {
                let state = note.get(b"AS").and_then(Object::as_name);
                let state = state.and_then(|state| doc.dereference(states.get(state)?));
                let Ok(state) = state else { continue };
                (form, normal) = state;
            }
            let place = numbers::<4>(note.get_deref(b"Rect", doc).ok());
            let (Object::Stream(stream), Some([x1, y1, x2, y2])) = (normal, place) else {
                continue;
            };
            let bounds =
                numbers(stream.dict.get_deref(b"BBox", doc).ok()).unwrap_or([0.0, 0.0, 1.0, 1.0]);
            // The place is for the form after its own matrix.
            let own = numbers::<6>(stream.dict.get_deref(b"Matrix", doc).ok()).unwrap_or(UNCHANGED);
            let [left, bottom, right, top] = moved(
                own,
                [
                    bounds[0],
                    bounds[1],
                    bounds[2] - bounds[0],
                    bounds[3] - bounds[1],
                ],
            );
            let (sx, sy) = (
                (x2 - x1).abs() / (right - left).max(0.001),
                (y2 - y1).abs() / (top - bottom).max(0.001),
            );
            let mut state = State::START;
            state.matrix = [
                sx,
                0.0,
                0.0,
                sy,
                x1.min(x2) - left * sx,
                y1.min(y2) - bottom * sy,
            ];
            // Markers and frames do not hide what is under them.
            state.is_see_through = matches!(
                note.get(b"Subtype").and_then(Object::as_name),
                Ok(b"Highlight" | b"Underline" | b"StrikeOut" | b"Squiggly" | b"Link")
            );
            let form = (form.unwrap_or_default(), stream);
            let flags = note.get(b"F").and_then(Object::as_i64).unwrap_or(0);
            if flags & HIDDEN == 0 {
                self.follow_form(form, None, state, 1, page, fonts);
                continue;
            }
            let mut aside = Page::default();
            self.follow_form(form, None, state, 1, &mut aside, fonts);
            for piece in &mut aside.pieces {
                piece.fate = Fate::Hidden;
            }
            page.pieces.append(&mut aside.pieces);
        }
    }

    fn follow_form(
        &mut self,
        (id, form): (ObjectId, &'a Stream),
        resources: Option<&'a Dictionary>,
        mut state: State<'a>,
        depth: usize,
        page: &mut Page,
        fonts: &mut Fonts,
    ) {
        if let Some(matrix) = numbers::<6>(form.dict.get_deref(b"Matrix", self.doc).ok()) {
            state.matrix = combined(matrix, state.matrix);
        }
        if let Some([x1, y1, x2, y2]) = numbers(form.dict.get_deref(b"BBox", self.doc).ok()) {
            let bounds = moved(state.matrix, [x1, y1, x2 - x1, y2 - y1]);
            state.clip = Some(state.clip.map_or(bounds, |clip| common(clip, bounds)));
        }
        let own = form
            .dict
            .get_deref(b"Resources", self.doc)
            .and_then(Object::as_dict);
        match plain_content(form, self.budget) {
            Some(content) => {
                self.follow(
                    &content,
                    id,
                    own.ok().or(resources),
                    state,
                    depth,
                    page,
                    fonts,
                );
            }
            None => self.incomplete = true,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn follow(
        &mut self,
        content: &[u8],
        source: ObjectId,
        resources: Option<&'a Dictionary>,
        mut state: State<'a>,
        depth: usize,
        page: &mut Page,
        fonts: &mut Fonts,
    ) {
        self.budget = self.budget.saturating_sub(content.len());
        let Ok(content) = Content::decode(content) else {
            self.incomplete = true;
            return;
        };
        if depth > DEEPEST || self.budget == 0 {
            page.is_cut = true;
            return;
        }
        let mut states = Vec::new();
        let mut pen = Pen {
            line: UNCHANGED,
            at: UNCHANGED,
        };
        let mut path = Path::default();
        // How the path cuts off what is drawn next, if it does.
        let mut clip: Option<&str> = None;
        for (index, operation) in content.operations.iter().enumerate() {
            let operands = &operation.operands;
            let number = |i: usize| {
                operands
                    .get(i)
                    .and_then(|n| n.as_float().ok())
                    .unwrap_or(0.0)
            };
            let name = || operands.first().and_then(|n| n.as_name().ok());
            let six = || std::array::from_fn(number);
            let operator = operation.operator.as_str();
            match operator {
                "q" if states.len() < 256 => states.push(state),
                "Q" => state = states.pop().unwrap_or(state),
                "cm" => state.matrix = combined(six(), state.matrix),
                "gs" => {
                    let settings =
                        name().and_then(|name| self.resource(resources, b"ExtGState", name));
                    if let Some(Ok(settings)) = settings.map(Object::as_dict) {
                        if let Ok(opacity) = settings.get(b"ca").and_then(Object::as_float) {
                            state.is_see_through = opacity < 0.9;
                        }
                        if let Ok(blend) = settings.get(b"BM").and_then(Object::as_name) {
                            state.is_see_through |= !matches!(blend, b"Normal" | b"Compatible");
                        }
                    }
                }
                "Do" => {
                    let forms = resources
                        .and_then(|r| r.get_deref(b"XObject", self.doc).ok()?.as_dict().ok());
                    let object = name().and_then(|name| forms?.get(name).ok());
                    let object = object.and_then(|object| self.doc.dereference(object).ok());
                    let Some((id, Object::Stream(drawn))) = object else {
                        continue;
                    };
                    let kind = drawn.dict.get(b"Subtype").and_then(Object::as_name).ok();
                    if kind == Some(b"Form") {
                        let form = (id.unwrap_or_default(), drawn);
                        self.follow_form(form, resources, state, depth + 1, page, fonts);
                    }
                    // A picture with a mask can have holes, so it hides nothing for sure.
                    let masks = [&b"SMask"[..], b"Mask", b"ImageMask"];
                    let has_holes = masks.iter().any(|mask| drawn.dict.has(mask));
                    if kind == Some(b"Image") && !has_holes {
                        page.paint(moved(state.matrix, [0.0, 0.0, 1.0, 1.0]), None, &state);
                    }
                }
                "sh" => {
                    let shading =
                        name().and_then(|name| self.resource(resources, b"Shading", name));
                    let colour = shading.and_then(|shading| self.average_colour(shading, 0));
                    let place = state.clip.or(page.edges).unwrap_or_default();
                    page.paint(place, colour, &state);
                }
                "scn"
                    if name().is_some() || operands.last().is_some_and(|n| n.as_name().is_ok()) =>
                {
                    let name = operands.last().and_then(|n| n.as_name().ok());
                    let pattern = name.and_then(|name| self.resource(resources, b"Pattern", name));
                    state.fill = pattern.and_then(|pattern| self.average_colour(pattern, 0));
                }
                "cs" => {
                    state.space = self.colour_space(resources, name().unwrap_or_default());
                    state.fill = colour_of(&[0.0], ColourSpace::Usual);
                }
                "g" | "rg" | "k" | "sc" | "scn" => {
                    let numbers = operands.iter().filter_map(|n| n.as_float().ok());
                    let numbers: Vec<f32> = numbers.take(32).collect();
                    if !matches!(operator, "sc" | "scn") {
                        state.space = ColourSpace::Usual;
                    }
                    state.fill = colour_of(&numbers, state.space);
                }
                "re" => path.rectangle(&state, [number(0), number(1), number(2), number(3)]),
                "m" => {
                    path.shapes.push(Vec::new());
                    path.go_to(&state, number(0), number(1));
                }
                "l" => path.go_to(&state, number(0), number(1)),
                "c" => path.go_to(&state, number(4), number(5)),
                "v" | "y" => path.go_to(&state, number(2), number(3)),
                "W" | "W*" => clip = Some(operator),
                "f" | "F" | "f*" | "B" | "B*" | "b" | "b*" | "n" | "S" | "s" => {
                    if !matches!(operator, "n" | "S" | "s") {
                        for edges in path.boxes(operator.ends_with('*')) {
                            page.paint(edges, state.fill, &state);
                        }
                    }
                    // Of other shapes, this is somewhat more than is drawn on.
                    if let Some(edges) = path.edges().filter(|_| clip.is_some()) {
                        let is_even_odd = clip == Some("W*");
                        state.is_frame |=
                            path.shapes.len() > 1 && path.boxes(is_even_odd).is_empty();
                        state.clip = Some(state.clip.map_or(edges, |clip| common(clip, edges)));
                    }
                    path = Path::default();
                    clip = None;
                }
                "BT" => (pen.line, pen.at) = (UNCHANGED, UNCHANGED),
                "Tm" => (pen.line, pen.at) = (six(), six()),
                "Td" => pen.go_to_line(number(0), number(1)),
                "TD" => {
                    state.leading = -number(1);
                    pen.go_to_line(number(0), number(1));
                }
                "T*" => pen.go_to_line(0.0, -state.leading),
                "TL" => state.leading = number(0),
                "Tc" => state.letter_gap = number(0),
                "Tw" => state.word_gap = number(0),
                "Tz" => state.stretch = number(0) / 100.0,
                "Ts" => state.rise = number(0),
                "Tr" => state.is_invisible = matches!(number(0) as i32, 3 | 7),
                "Tf" => {
                    let font = name().and_then(|name| self.resource(resources, b"Font", name));
                    state.font = font.and_then(|font| font.as_dict().ok());
                    state.size = number(1);
                }
                "Tj" | "TJ" | "'" | "\"" => {
                    if operator == "\"" {
                        (state.word_gap, state.letter_gap) = (number(0), number(1));
                    }
                    if matches!(operator, "'" | "\"") {
                        pen.go_to_line(0.0, -state.leading);
                    }
                    let (text, width) = self.string(operation, &state, fonts);
                    let place = (source, index);
                    let matrix = combined(pen.at, state.matrix);
                    if !text.is_empty() {
                        page.write(text, matrix, width, place, &state);
                    }
                    pen.at = combined([1.0, 0.0, 0.0, 1.0, width, 0.0], pen.at);
                }
                _ => {}
            }
        }
    }

    /// The letters that an instruction draws, and how long they are together.
    fn string(
        &mut self,
        operation: &Operation,
        state: &State<'a>,
        fonts: &mut Fonts,
    ) -> (String, f32) {
        /// More space than this, in thousandths of the size, looks like one.
        const GAP: f32 = 200.0;
        let key = state.font.map_or(std::ptr::null(), std::ptr::from_ref);
        let font = state.font;
        let widths = fonts.entry(key).or_insert_with(|| Widths::of(font, self));
        let (mut text, mut width) = (String::new(), 0.0);
        let items = operation.operands.iter().flat_map(|operand| match operand {
            Object::Array(items) => items.as_slice(),
            other => std::slice::from_ref(other),
        });
        let has_numbers_first = operation.operator == "\"";
        for item in items.skip(if has_numbers_first { 2 } else { 0 }) {
            if let Object::String(codes, _) = item {
                text.push_str(&self.decode(codes, state.font));
                width += widths.length(codes, state);
            } else if let Ok(back) = item.as_float() {
                width -= back / 1000.0 * state.size * state.stretch;
                if back < -GAP && !text.ends_with(char::is_whitespace) && !text.is_empty() {
                    text.push(' ');
                }
            }
        }
        (text, width)
    }
}

fn numbers<const N: usize>(object: Option<&Object>) -> Option<[f32; N]> {
    let items = object?.as_array().ok()?;
    let numbers: Vec<f32> = items.iter().filter_map(|n| n.as_float().ok()).collect();
    numbers.try_into().ok()
}
