//! What a person sees of the text in a PDF, page by page.
//!
//! Follows a page as it is drawn. Letters are not seen if they have the colour of what is behind them,
//! are tiny, are next to the page or outside of the part that is drawn, or if something is painted over
//! them. The last is how people black out names, although the names are still in the file.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;

use lopdf::content::{Content, Operation};
use lopdf::{Dictionary, Object, ObjectId, Stream};

use crate::hidden_text::Piece as PlacedPiece;
use crate::pdf_text::{page_box, plain_content, Reader};

/// Forms in forms.
const DEEPEST: usize = 8;
/// How often boxes and letters on a page are compared. Drawings can have very many boxes.
const MOST_COMPARISONS: usize = 100_000_000;
/// Areas in areas that are drawn on. Each is let go of within the one before it.
const MOST_CLIPS: usize = 64;
/// Instructions in the whole file. Pages can draw the same form again and again.
const MOST_INSTRUCTIONS: usize = 5_000_000;
/// To begin with a form takes as long as many instructions.
const START_OF_A_FORM: usize = 250;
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

/// Some shape on a page.
#[derive(Debug, Clone)]
struct Shape {
    edges: Edges,
    rule: Rule,
    /// Lines from corner to corner. Curves are many short ones.
    outlines: Vec<Vec<(f32, f32)>>,
}

/// What is inside of outlines that are in each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rule {
    /// Everything within the edges.
    Box,
    NonZero,
    EvenOdd,
    /// Inside of any of them.
    Any,
}

impl Shape {
    fn new(outlines: Vec<Vec<(f32, f32)>>, rule: Rule) -> Option<Self> {
        let points: Vec<(f32, f32)> = outlines.iter().flatten().copied().collect();
        let edges = edges_of(&points)?;
        let is_box = outlines.len() == 1 && is_box(&outlines[0], edges);
        let rule = if is_box { Rule::Box } else { rule };
        Some(Self {
            edges,
            rule,
            outlines: if is_box { Vec::new() } else { outlines },
        })
    }

    fn of_box(edges: Edges) -> Self {
        Self {
            edges,
            rule: Rule::Box,
            outlines: Vec::new(),
        }
    }

    fn is_same_box(&self, other: &Self) -> bool {
        self.rule == Rule::Box && other.rule == Rule::Box && self.edges == other.edges
    }

    fn corners(&self) -> usize {
        1 + self.outlines.iter().map(Vec::len).sum::<usize>()
    }

    fn has(&self, (x, y): (f32, f32)) -> bool {
        let [left, bottom, right, top] = self.edges;
        if !((left..=right).contains(&x) && (bottom..=top).contains(&y)) {
            return false;
        }
        let turns = |outline: &Vec<(f32, f32)>| {
            let next = outline.iter().cycle().skip(1);
            let turns = outline.iter().zip(next).map(|(a, b)| {
                if (a.1 > y) == (b.1 > y) || x >= (b.0 - a.0) * (y - a.1) / (b.1 - a.1) + a.0 {
                    0
                } else if b.1 > a.1 {
                    1
                } else {
                    -1
                }
            });
            turns.sum::<i32>()
        };
        match self.rule {
            Rule::Box => true,
            Rule::Any => self.outlines.iter().any(|outline| turns(outline) != 0),
            Rule::NonZero => self.outlines.iter().map(turns).sum::<i32>() != 0,
            Rule::EvenOdd => self.outlines.iter().map(turns).sum::<i32>() % 2 != 0,
        }
    }
}

/// Whether an outline is a rectangle that stands straight.
fn is_box(points: &[(f32, f32)], edges: Edges) -> bool {
    let is_near = |a: f32, b: f32| (a - b).abs() < 0.05;
    let is_corner = |&(x, y): &(f32, f32)| {
        (is_near(x, edges[0]) || is_near(x, edges[2]))
            && (is_near(y, edges[1]) || is_near(y, edges[3]))
    };
    let area = area(points).abs() / 2.0;
    let whole = (edges[2] - edges[0]) * (edges[3] - edges[1]);
    points.iter().all(is_corner) && (area - whole).abs() <= 0.01 * whole
}

/// Where a page is drawn on: only what is inside of all these shapes.
struct Clip {
    shape: Shape,
    outer: Option<Rc<Clip>>,
    /// What it takes to look at all of them, and how many there are.
    corners: usize,
    depth: usize,
}

fn corners_of(clip: &Option<Rc<Clip>>) -> usize {
    clip.as_ref().map_or(0, |clip| clip.corners)
}

fn is_drawn(clip: &Option<Rc<Clip>>, at: (f32, f32)) -> bool {
    let mut next = clip.as_deref();
    while let Some(clip) = next {
        if !clip.shape.has(at) {
            return false;
        }
        next = clip.outer.as_deref();
    }
    true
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
    edges: Edges,
    /// Where it begins and goes on, and which way the line runs.
    start: (f32, f32),
    end: (f32, f32),
    direction: (f32, f32),
    /// From the line to the top of the letters.
    up: (f32, f32),
    height: f32,
    /// Which of the points in it something was painted over.
    covered: u16,
}

/// Points in a word, in three rows. A line through a word or below it covers one row at most.
const POINTS: [(f32, f32); 15] = [
    (0.1, 0.12),
    (0.3, 0.12),
    (0.5, 0.12),
    (0.7, 0.12),
    (0.9, 0.12),
    (0.1, 0.3),
    (0.3, 0.3),
    (0.5, 0.3),
    (0.7, 0.3),
    (0.9, 0.3),
    (0.1, 0.48),
    (0.3, 0.48),
    (0.5, 0.48),
    (0.7, 0.48),
    (0.9, 0.48),
];
/// As many of them make a word unreadable.
const UNREADABLE: u32 = 8;

impl Piece {
    fn points(&self) -> [(f32, f32); 15] {
        let (dx, dy) = (self.end.0 - self.start.0, self.end.1 - self.start.1);
        POINTS.map(|(along, high)| {
            (
                self.start.0 + along * dx + high * self.up.0,
                self.start.1 + along * dy + high * self.up.1,
            )
        })
    }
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
    shape: Shape,
    colour: Colour,
    clip: Option<Rc<Clip>>,
}

#[derive(Default)]
struct Page {
    pieces: Vec<Piece>,
    painted: Vec<Painted>,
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
#[derive(Clone)]
struct State<'a> {
    matrix: Matrix,
    clip: Option<Rc<Clip>>,
    /// How much of what is behind is hidden, for fills and for lines, from 0 to 1.
    opacity: f32,
    line_opacity: f32,
    /// Whether colours are mixed with those behind, as with a marker.
    is_blended: bool,
    /// Whether a mask decides what is seen.
    is_masked: bool,
    /// The same for everything in the group that is being drawn.
    group_opacity: f32,
    is_group_masked: bool,
    fill: Colour,
    space: ColourSpace,
    line: Colour,
    line_space: ColourSpace,
    line_width: f32,
    font: Option<&'a Dictionary>,
    size: f32,
    /// More space after each letter and each word, wider letters, the height of a line, and how far
    /// letters are above it.
    letter_gap: f32,
    word_gap: f32,
    stretch: f32,
    leading: f32,
    rise: f32,
    /// Whether letters are filled, outlined, both, or neither.
    mode: i32,
    /// In a layer that is turned off, or a note that is hidden.
    is_off: bool,
}

impl State<'_> {
    const START: Self = Self {
        matrix: UNCHANGED,
        clip: None,
        opacity: 1.0,
        line_opacity: 1.0,
        is_blended: false,
        is_masked: false,
        group_opacity: 1.0,
        is_group_masked: false,
        fill: Some([0.0; 3]),
        space: ColourSpace::Usual,
        line: Some([0.0; 3]),
        line_space: ColourSpace::Usual,
        line_width: 1.0,
        font: None,
        size: 1.0,
        letter_gap: 0.0,
        word_gap: 0.0,
        stretch: 1.0,
        leading: 0.0,
        rise: 0.0,
        mode: 0,
        is_off: false,
    };

    /// Draw only inside of `shape` from now on.
    fn cut(&mut self, shape: Shape) {
        let outer = self.clip.take();
        // Most clips are the page, again and again.
        if outer
            .as_ref()
            .is_some_and(|outer| outer.shape.is_same_box(&shape))
        {
            self.clip = outer;
            return;
        }
        let depth = 1 + outer.as_ref().map_or(0, |outer| outer.depth);
        if depth > MOST_CLIPS {
            // One box in place of all of them, which is somewhat more than is drawn on.
            let mut edges = shape.edges;
            let mut next = outer.as_deref();
            while let Some(clip) = next {
                edges = common(edges, clip.shape.edges);
                next = clip.outer.as_deref();
            }
            let shape = Shape::of_box(edges);
            self.clip = Some(Rc::new(Clip {
                corners: shape.corners(),
                shape,
                outer: None,
                depth: 1,
            }));
            return;
        }
        let corners = shape.corners() + corners_of(&outer);
        self.clip = Some(Rc::new(Clip {
            shape,
            outer,
            corners,
            depth,
        }));
    }
}

/// The path that is being drawn. It can have several outlines.
#[derive(Default)]
struct Path {
    outlines: Vec<Vec<(f32, f32)>>,
    /// Which of them are closed.
    closed: HashSet<usize>,
}

impl Path {
    fn go_to(&mut self, matrix: Matrix, x: f32, y: f32) {
        if self.outlines.is_empty() {
            self.outlines.push(Vec::new());
        }
        self.outlines.last_mut().unwrap().push(placed(matrix, x, y));
    }

    fn start(&mut self, matrix: Matrix, x: f32, y: f32) {
        self.outlines.push(Vec::new());
        self.go_to(matrix, x, y);
    }

    fn curve(&mut self, a: (f32, f32), b: (f32, f32), end: (f32, f32)) {
        const STEPS: u8 = 6;
        let start = self.last().unwrap_or(a);
        for step in 1..=STEPS {
            let t = f32::from(step) / f32::from(STEPS);
            let u = 1.0 - t;
            let at = |s: f32, a: f32, b: f32, e: f32| {
                u * u * u * s + 3.0 * u * u * t * a + 3.0 * u * t * t * b + t * t * t * e
            };
            let point = (at(start.0, a.0, b.0, end.0), at(start.1, a.1, b.1, end.1));
            if let Some(outline) = self.outlines.last_mut() {
                outline.push(point);
            }
        }
    }

    fn last(&self) -> Option<(f32, f32)> {
        self.outlines.last()?.last().copied()
    }

    fn close(&mut self) {
        if let Some(outline) = self.outlines.last() {
            let start = outline.first().copied();
            self.closed.insert(self.outlines.len() - 1);
            // What follows goes on from where this one began.
            self.outlines.push(start.into_iter().collect());
        }
    }

    fn rectangle(&mut self, matrix: Matrix, [x, y, width, height]: [f32; 4]) {
        self.start(matrix, x, y);
        self.go_to(matrix, x + width, y);
        self.go_to(matrix, x + width, y + height);
        self.go_to(matrix, x, y + height);
        self.close();
    }

    fn filled(&self, is_even_odd: bool) -> Option<Shape> {
        let rule = if is_even_odd {
            Rule::EvenOdd
        } else {
            Rule::NonZero
        };
        let outlines = self.outlines.iter().filter(|outline| outline.len() > 2);
        Shape::new(outlines.cloned().collect(), rule)
    }

    /// The area of the lines themselves, if they are thick enough to hide something.
    fn outlined(&self, width: f32) -> Option<Shape> {
        const THIN: f32 = 1.5;
        if width < THIN {
            return None;
        }
        let mut lines = Vec::new();
        for (number, outline) in self.outlines.iter().enumerate() {
            let back = self
                .closed
                .contains(&number)
                .then(|| outline.first())
                .flatten();
            let next = outline.iter().skip(1).chain(back);
            for (a, b) in outline.iter().zip(next) {
                let (dx, dy) = (b.0 - a.0, b.1 - a.1);
                let length = (dx * dx + dy * dy).sqrt();
                if length > 0.0 {
                    let (nx, ny) = (-dy / length * width / 2.0, dx / length * width / 2.0);
                    // Somewhat longer, so that there are no gaps where lines meet.
                    let (ex, ey) = (dx / length * width / 4.0, dy / length * width / 4.0);
                    lines.push(vec![
                        (a.0 + nx - ex, a.1 + ny - ey),
                        (b.0 + nx + ex, b.1 + ny + ey),
                        (b.0 - nx + ex, b.1 - ny + ey),
                        (a.0 - nx - ex, a.1 - ny - ey),
                    ]);
                }
            }
        }
        Shape::new(lines, Rule::Any)
    }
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

/// Twice the area of a shape. It is below zero if the outline goes clockwise.
fn area(points: &[(f32, f32)]) -> f32 {
    let next = points.iter().cycle().skip(1);
    points
        .iter()
        .zip(next)
        .map(|(a, b)| a.0 * b.1 - b.0 * a.1)
        .sum()
}

impl Page {
    /// Something was painted. It hides what is under it.
    fn paint(&mut self, shape: Option<Shape>, colour: Colour, opacity: f32, state: &State) {
        /// Nobody can read what is behind something like this.
        const SOLID: f32 = 0.8;
        let is_masked = state.is_masked || state.is_group_masked;
        let opacity = opacity * state.group_opacity;
        let Some(shape) = shape.filter(|_| !(state.is_off || is_masked)) else {
            return;
        };
        let is_dark = colour.is_some_and(|parts| parts.iter().all(|part| *part < 0.3));
        // Dark ink is dark on everything, and a yellow marker leaves letters as they are.
        if opacity < SOLID || state.is_blended && !is_dark {
            return;
        }
        self.comparisons += self.pieces.len() + shape.corners();
        if self.comparisons > MOST_COMPARISONS {
            self.is_cut = true;
            return;
        }
        for piece in &mut self.pieces {
            let is_far = common(piece.edges, shape.edges);
            if piece.fate != Fate::Seen || is_far[0] > is_far[2] || is_far[1] > is_far[3] {
                continue;
            }
            self.comparisons += (shape.corners() + corners_of(&state.clip)) * POINTS.len();
            if self.comparisons > MOST_COMPARISONS {
                self.is_cut = true;
                return;
            }
            for (number, point) in piece.points().into_iter().enumerate() {
                if shape.has(point) && is_drawn(&state.clip, point) {
                    piece.covered |= 1 << number;
                }
            }
            if piece.covered.count_ones() >= UNREADABLE {
                piece.fate = Fate::Covered;
            }
        }
        self.painted.push(Painted {
            shape,
            colour,
            clip: state.clip.clone(),
        });
    }

    /// Some text that starts at the origin of `matrix` and is `width` long.
    fn write(&mut self, text: String, matrix: Matrix, width: f32, place: Place, state: &State) {
        self.comparisons += self.painted.len() + corners_of(&state.clip) * POINTS.len();
        if self.pieces.len() >= MOST_PIECES || self.comparisons > MOST_COMPARISONS {
            self.is_cut = true;
            return;
        }
        let [a, b, c, d, ..] = matrix;
        let height = state.size.abs() * (c * c + d * d).sqrt();
        let length = (a * a + b * b).sqrt();
        let run = length.max(f32::MIN_POSITIVE);
        let start = placed(matrix, 0.0, state.rise);
        let end = placed(matrix, width, state.rise);
        let up = (c * state.size, d * state.size);
        let corners = [
            start,
            end,
            (start.0 + up.0, start.1 + up.1),
            (end.0 + up.0, end.1 + up.1),
        ];
        let mut piece = Piece {
            text,
            fate: Fate::Seen,
            place,
            edges: edges_of(&corners).unwrap_or_default(),
            start,
            end,
            direction: (a / run, b / run),
            up,
            height,
            covered: 0,
        };
        let points = piece.points();
        let middle = points[7];
        let mut ground = Some([1.0; 3]);
        for behind in self.painted.iter().rev() {
            self.comparisons += behind.shape.corners() + corners_of(&behind.clip);
            if behind.shape.has(middle) && is_drawn(&behind.clip, middle) {
                ground = behind.colour;
                break;
            }
            if self.comparisons > MOST_COMPARISONS {
                self.is_cut = true;
                return;
            }
        }
        let is_filled = matches!(state.mode, 0 | 2 | 4 | 6);
        let is_outlined = matches!(state.mode, 1 | 2 | 5 | 6);
        let filled = contrast(state.fill, ground) * state.opacity * state.group_opacity;
        let outlined = contrast(state.line, ground) * state.line_opacity * state.group_opacity;
        let contrast = f32::max(
            if is_filled { filled } else { 0.0 },
            if is_outlined { outlined } else { 0.0 },
        );
        let page = self.edges.map(Shape::of_box);
        let is_shown = |point: &&(f32, f32)| {
            page.as_ref().is_none_or(|page| page.has(**point)) && is_drawn(&state.clip, **point)
        };
        let shown = points.iter().filter(is_shown).count();
        const SMALLEST: f32 = 1.5;
        /// Light grey on white is below that.
        const PALE: f32 = 0.1;
        let is_hidden = state.is_off
            || state.is_masked
            || state.is_group_masked
            || contrast < PALE || contrast < 0.4 && height < 6.0
            // Letters can also be squeezed together.
            || height < SMALLEST
            || state.size.abs() * length < SMALLEST
            || shown < POINTS.len() / 3;
        piece.fate = match state.mode {
            3 | 7 if !state.is_off => Fate::Invisible,
            _ if is_hidden => Fate::Hidden,
            _ => Fate::Seen,
        };
        self.pieces.push(piece);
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

/// A rectangle after it was moved, turned, and scaled.
fn moved(matrix: Matrix, rectangle: [f32; 4]) -> Option<Shape> {
    let mut path = Path::default();
    path.rectangle(matrix, rectangle);
    path.filled(false)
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
            // Each letter counts, however often its width is given.
            let mut left = 200_000_usize;
            while let (Some(first), Some(next)) = (list.next(), list.next()) {
                if left == 0 {
                    break;
                }
                let first = first.as_i64().unwrap_or(0).clamp(0, 0xFFFF) as u16;
                match doc.dereference(next).map(|(_, next)| next) {
                    Ok(Object::Array(each)) => {
                        left = left.saturating_sub(each.len());
                        for (code, width) in (first..=0xFFFF).zip(each) {
                            let width = width.as_float().unwrap_or(0.0) / 1000.0;
                            widths.by_code.insert(code, width);
                        }
                    }
                    Ok(last) => {
                        let last = last.as_i64().unwrap_or(0).clamp(0, 0xFFFF) as u16;
                        let width = list.next().and_then(|width| width.as_float().ok());
                        let width = width.unwrap_or(0.0) / 1000.0;
                        left = left.saturating_sub(usize::from(last.saturating_sub(first)));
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

    /// How far each letter moves the pen, with the gaps that the state asks for.
    fn steps(&self, codes: &[u8], state: &State) -> Vec<f32> {
        let step = if self.is_wide { 2 } else { 1 };
        let each = codes.chunks(step).map(|code| {
            let code = code.iter().fold(0, |sum, byte| sum << 8 | u16::from(*byte));
            let width = self.by_code.get(&code).copied().unwrap_or(self.other);
            let gap = if code == 32 && !self.is_wide {
                state.word_gap
            } else {
                0.0
            };
            (width * state.size + state.letter_gap + gap) * state.stretch
        });
        each.collect()
    }
}

/// A letter, and where it begins and ends on its line.
struct Letter {
    letter: char,
    from: f32,
    to: f32,
}

/// What is the same for the whole file.
struct Known {
    widths: HashMap<*const Dictionary, Widths>,
    instructions: usize,
    /// How much of what is behind them pictures hide, and how much of their masks may be read.
    solidity: HashMap<*const Stream, f32>,
    mask_bytes: usize,
    hidden_layers: HashSet<ObjectId>,
}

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
    /// The layers that are not shown when the file is opened.
    fn hidden_layers(&self) -> HashSet<ObjectId> {
        let dict = |parent: &'a Dictionary, key: &[u8]| {
            parent
                .get_deref(key, self.doc)
                .and_then(Object::as_dict)
                .ok()
        };
        let list = |parent: &'a Dictionary, key: &[u8]| {
            let list = parent.get_deref(key, self.doc).and_then(Object::as_array);
            let list = list.map_or(&[][..], Vec::as_slice).iter();
            list.filter_map(|layer| layer.as_reference().ok())
        };
        let catalog = self.doc.catalog().ok();
        let Some(layers) = catalog.and_then(|catalog| dict(catalog, b"OCProperties")) else {
            return HashSet::new();
        };
        let Some(usual) = dict(layers, b"D") else {
            return HashSet::new();
        };
        let mut hidden: HashSet<ObjectId> = HashSet::new();
        if usual.get(b"BaseState").and_then(Object::as_name).ok() == Some(b"OFF") {
            hidden.extend(list(layers, b"OCGs"));
            for shown in list(usual, b"ON") {
                hidden.remove(&shown);
            }
        }
        hidden.extend(list(usual, b"OFF"));
        hidden
    }

    /// Whether something is only in layers that are not shown.
    fn is_layer_off(&self, layer: &'a Object, hidden: &HashSet<ObjectId>) -> bool {
        if hidden.is_empty() {
            return false;
        }
        if layer.as_reference().is_ok_and(|id| hidden.contains(&id)) {
            return true;
        }
        // It can also name several layers.
        let Ok((_, Object::Dictionary(group))) = self.doc.dereference(layer) else {
            return false;
        };
        match group.get(b"OCGs") {
            Ok(Object::Reference(id)) if hidden.contains(id) => true,
            Ok(layers) => {
                let layers = self
                    .doc
                    .dereference(layers)
                    .ok()
                    .and_then(|(_, l)| l.as_array().ok());
                // More than a few at once are not worth the time for each passage.
                let layers = layers.into_iter().flatten().take(64);
                let mut layers = layers.filter_map(|l| l.as_reference().ok()).peekable();
                layers.peek().is_some() && layers.all(|id| hidden.contains(&id))
            }
            Err(_) => false,
        }
    }

    /// What a person sees on all pages.
    pub(crate) fn see_pages(&mut self) -> Seen {
        let mut seen = Seen::default();
        let mut has_other_text = false;
        let mut known = Known {
            widths: HashMap::new(),
            instructions: 0,
            solidity: HashMap::new(),
            mask_bytes: 128 * 1024 * 1024,
            hidden_layers: self.hidden_layers(),
        };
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
                        &mut known,
                    );
                }
                Err(_) => self.incomplete = true,
            }
            self.see_notes(id, &mut page, &mut known);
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
    fn average_colour(&self, object: &Object, depth: usize, looks: &mut usize) -> Colour {
        // Functions can name each other, and themselves.
        const MOST_FUNCTIONS: usize = 32;
        *looks += 1;
        if *looks > MOST_INSTRUCTIONS {
            return None;
        }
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
        if depth > 2 {
            return None;
        }
        for key in [&b"Shading"[..], b"Function"] {
            if let Ok(inner) = dict.get_deref(key, self.doc) {
                return self.average_colour(inner, depth + 1, looks);
            }
        }
        let parts = dict
            .get_deref(b"Functions", self.doc)
            .ok()?
            .as_array()
            .ok()?;
        let parts = parts.iter().take(MOST_FUNCTIONS).filter_map(|part| {
            let (_, part) = self.doc.dereference(part).ok()?;
            self.average_colour(part, depth + 1, looks)
        });
        let parts: Vec<[f32; 3]> = parts.collect();
        let count = parts.len() as f32;
        let average = |part: usize| parts.iter().map(|colour| colour[part]).sum::<f32>() / count;
        (count > 0.0).then(|| std::array::from_fn(average))
    }

    /// Form fields, stamps, and other notes, which a page shows on top.
    fn see_notes(&mut self, id: ObjectId, page: &mut Page, known: &mut Known) {
        const HIDDEN: i64 = 1 << 1 | 1 << 5;
        let doc = self.doc;
        let notes = doc
            .get_dictionary(id)
            .and_then(|page| page.get_deref(b"Annots", doc));
        let Ok(Object::Array(notes)) = notes else {
            return;
        };
        for note in notes {
            let Ok((note_id, Object::Dictionary(note))) = doc.dereference(note) else {
                continue;
            };
            let Some([x1, y1, x2, y2]) = numbers::<4>(note.get_deref(b"Rect", doc).ok()) else {
                continue;
            };
            let mut state = State::START;
            let flags = note.get(b"F").and_then(Object::as_i64).unwrap_or(0);
            let layer = note.get(b"OC").ok();
            state.is_off = flags & HIDDEN != 0
                || layer.is_some_and(|layer| self.is_layer_off(layer, &known.hidden_layers));
            let kind = note
                .get(b"Subtype")
                .and_then(Object::as_name)
                .unwrap_or_default();
            if kind == b"Popup" {
                continue;
            }
            let place = (note_id.unwrap_or_default(), 0);
            let (left, bottom) = (x1.min(x2), y1.min(y2));
            let height = (y2 - y1).abs();
            if let Some(said) = self.field_text(note, kind) {
                // A tick is a drawing, and a field without a look gets one from the reader.
                state.size = height.clamp(6.0, 12.0);
                let width = (x2 - x1).abs();
                let matrix = [1.0, 0.0, 0.0, 1.0, left, bottom + 0.2 * height];
                page.write(said, matrix, width, place, &state);
                continue;
            }
            let looks = note.get_deref(b"AP", doc).and_then(Object::as_dict);
            let normal = looks.and_then(|looks| doc.dereference(looks.get(b"N")?));
            let Ok((form, Object::Stream(stream))) = normal else {
                continue;
            };
            let bounds = stream.dict.get_deref(b"BBox", doc).ok();
            let bounds = numbers(bounds).unwrap_or([0.0, 0.0, 1.0, 1.0]);
            // The place is for the form after its own matrix.
            let own = numbers::<6>(stream.dict.get_deref(b"Matrix", doc).ok()).unwrap_or(UNCHANGED);
            let [from_x, from_y, to_x, to_y] = bounds;
            let bounds = moved(own, [from_x, from_y, to_x - from_x, to_y - from_y]);
            let [form_left, form_bottom, form_right, form_top] =
                bounds.map_or([0.0; 4], |b| b.edges);
            let (sx, sy) = (
                (x2 - x1).abs() / (form_right - form_left).max(0.001),
                height / (form_top - form_bottom).max(0.001),
            );
            state.matrix = [
                sx,
                0.0,
                0.0,
                sy,
                left - form_left * sx,
                bottom - form_bottom * sy,
            ];
            // Markers let the letters under them through.
            state.is_blended = kind == b"Highlight";
            self.follow_form(
                (form.unwrap_or_default(), stream),
                None,
                state,
                1,
                page,
                known,
            );
        }
    }

    /// What a form field says, if that cannot be read from how it looks.
    fn field_text(&self, field: &'a Dictionary, kind: &[u8]) -> Option<String> {
        const PUSH_BUTTON: i64 = 1 << 16;
        let looks = field.get_deref(b"AP", self.doc).and_then(Object::as_dict);
        let has_look = looks.is_ok_and(|looks| looks.has(b"N"));
        if kind == b"FreeText" && !has_look {
            let text =
                lopdf::decode_text_string(field.get_deref(b"Contents", self.doc).ok()?).ok()?;
            return Some(text).filter(|text| !text.trim().is_empty());
        }
        if kind != b"Widget" {
            return None;
        }
        // A field can take these from the group that it is in.
        let inherited = |key: &[u8]| {
            let mut dict = field;
            for _ in 0..16 {
                if let Ok(value) = dict.get_deref(key, self.doc) {
                    return Some(value);
                }
                dict = dict.get_deref(b"Parent", self.doc).ok()?.as_dict().ok()?;
            }
            None
        };
        let kind = inherited(b"FT").and_then(|kind| kind.as_name().ok())?;
        let flags = inherited(b"Ff")
            .and_then(|flags| flags.as_i64().ok())
            .unwrap_or(0);
        if kind == b"Btn" {
            if flags & PUSH_BUTTON != 0 {
                return None;
            }
            let state = field.get(b"AS").and_then(Object::as_name).ok();
            let state = state.or_else(|| inherited(b"V")?.as_name().ok());
            let is_on = state.is_some_and(|state| state != b"Off");
            return Some(if is_on { "[x]" } else { "[ ]" }.to_string());
        }
        if has_look {
            return None;
        }
        let value = lopdf::decode_text_string(inherited(b"V")?).ok()?;
        Some(value).filter(|value| !value.trim().is_empty())
    }

    fn follow_form(
        &mut self,
        (id, form): (ObjectId, &'a Stream),
        resources: Option<&'a Dictionary>,
        mut state: State<'a>,
        depth: usize,
        page: &mut Page,
        known: &mut Known,
    ) {
        if let Some(matrix) = numbers::<6>(form.dict.get_deref(b"Matrix", self.doc).ok()) {
            state.matrix = combined(matrix, state.matrix);
        }
        if let Some([x1, y1, x2, y2]) = numbers(form.dict.get_deref(b"BBox", self.doc).ok()) {
            if let Some(bounds) = moved(state.matrix, [x1, y1, x2 - x1, y2 - y1]) {
                state.cut(bounds);
            }
        }
        if let Ok(layer) = form.dict.get(b"OC") {
            state.is_off |= self.is_layer_off(layer, &known.hidden_layers);
        }
        if form.dict.has(b"Group") {
            state.group_opacity *= state.opacity;
            state.is_group_masked |= state.is_masked;
            (state.opacity, state.line_opacity, state.is_masked) = (1.0, 1.0, false);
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
                    known,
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
        known: &mut Known,
    ) {
        self.budget = self.budget.saturating_sub(content.len());
        let Ok(content) = Content::decode(content) else {
            self.incomplete = true;
            return;
        };
        known.instructions += content.operations.len() + START_OF_A_FORM;
        if depth > DEEPEST || self.budget == 0 || known.instructions > MOST_INSTRUCTIONS {
            page.is_cut = true;
            return;
        }
        let mut states: Vec<State<'a>> = Vec::new();
        let mut pen = Pen {
            line: UNCHANGED,
            at: UNCHANGED,
        };
        let mut path = Path::default();
        // How the path cuts off what is drawn next, if it does.
        let mut clip: Option<&str> = None;
        // Whether each of the passages that are marked is in a layer that is off.
        let was_off = state.is_off;
        let mut marks: Vec<bool> = Vec::new();
        for (index, operation) in content.operations.iter().enumerate() {
            if known.instructions > MOST_INSTRUCTIONS {
                page.is_cut = true;
                return;
            }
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
                "q" if states.len() < 256 => states.push(state.clone()),
                "Q" => {
                    let is_off = state.is_off;
                    state = states.pop().unwrap_or(state);
                    state.is_off = is_off;
                }
                "cm" => state.matrix = combined(six(), state.matrix),
                "gs" => {
                    let settings =
                        name().and_then(|name| self.resource(resources, b"ExtGState", name));
                    if let Some(Ok(settings)) = settings.map(Object::as_dict) {
                        self.follow_settings(settings, &mut state);
                    }
                }
                "BDC" | "BMC" => {
                    let layer = operands.get(1).and_then(|layer| layer.as_name().ok());
                    let layer = layer.filter(|_| name() == Some(b"OC")).and_then(|layer| {
                        let all = resources?.get_deref(b"Properties", self.doc).ok()?;
                        all.as_dict().ok()?.get(layer).ok()
                    });
                    marks.push(layer.is_some_and(|l| self.is_layer_off(l, &known.hidden_layers)));
                    state.is_off = was_off || marks.contains(&true);
                }
                "EMC" => {
                    marks.pop();
                    state.is_off = was_off || marks.contains(&true);
                }
                "Do" => {
                    let forms = resources
                        .and_then(|r| r.get_deref(b"XObject", self.doc).ok()?.as_dict().ok());
                    let object = name().and_then(|name| forms?.get(name).ok());
                    let object = object.and_then(|object| self.doc.dereference(object).ok());
                    let Some((id, Object::Stream(drawn))) = object else {
                        continue;
                    };
                    match drawn.dict.get(b"Subtype").and_then(Object::as_name) {
                        Ok(b"Form") => {
                            let form = (id.unwrap_or_default(), drawn);
                            self.follow_form(
                                form,
                                resources,
                                state.clone(),
                                depth + 1,
                                page,
                                known,
                            );
                        }
                        Ok(b"Image") => {
                            let is_stencil = drawn.dict.get(b"ImageMask").and_then(Object::as_bool);
                            let colour = state.fill.filter(|_| is_stencil.unwrap_or(false));
                            let solidity = self.solidity(drawn, known);
                            let opacity = state.opacity * solidity;
                            let place = moved(state.matrix, [0.0, 0.0, 1.0, 1.0]);
                            page.paint(place, colour, opacity, &state);
                        }
                        _ => {}
                    }
                }
                "sh" => {
                    let shading =
                        name().and_then(|name| self.resource(resources, b"Shading", name));
                    let colour = shading.and_then(|shading| {
                        self.average_colour(shading, 0, &mut known.instructions)
                    });
                    let place = state.clip.as_ref().map(|clip| clip.shape.clone());
                    let place = place.or(page.edges.map(Shape::of_box));
                    page.paint(place, colour, state.opacity, &state);
                }
                "scn" | "SCN" if operands.last().is_some_and(|n| n.as_name().is_ok()) => {
                    let name = operands.last().and_then(|n| n.as_name().ok());
                    let pattern = name.and_then(|name| self.resource(resources, b"Pattern", name));
                    let colour = pattern.and_then(|pattern| {
                        self.average_colour(pattern, 0, &mut known.instructions)
                    });
                    *(if operator == "scn" {
                        &mut state.fill
                    } else {
                        &mut state.line
                    }) = colour;
                }
                "cs" | "CS" => {
                    let space = self.colour_space(resources, name().unwrap_or_default());
                    let black = colour_of(&[0.0], ColourSpace::Usual);
                    if operator == "cs" {
                        (state.space, state.fill) = (space, black);
                    } else {
                        (state.line_space, state.line) = (space, black);
                    }
                }
                "g" | "rg" | "k" | "sc" | "scn" | "G" | "RG" | "K" | "SC" | "SCN" => {
                    let numbers = operands.iter().filter_map(|n| n.as_float().ok());
                    let numbers: Vec<f32> = numbers.take(32).collect();
                    let is_fill = operator.starts_with(|c: char| c.is_ascii_lowercase());
                    let (space, colour) = if is_fill {
                        (&mut state.space, &mut state.fill)
                    } else {
                        (&mut state.line_space, &mut state.line)
                    };
                    if !operator.eq_ignore_ascii_case("sc") && !operator.eq_ignore_ascii_case("scn")
                    {
                        *space = ColourSpace::Usual;
                    }
                    *colour = colour_of(&numbers, *space);
                }
                "w" => state.line_width = number(0),
                "re" => path.rectangle(state.matrix, std::array::from_fn(number)),
                "m" => path.start(state.matrix, number(0), number(1)),
                "l" => path.go_to(state.matrix, number(0), number(1)),
                "c" | "v" | "y" => {
                    let at = |i: usize| placed(state.matrix, number(i), number(i + 1));
                    match operator {
                        "c" => path.curve(at(0), at(2), at(4)),
                        "v" => path.curve(path.last().unwrap_or(at(0)), at(0), at(2)),
                        _ => path.curve(at(0), at(2), at(2)),
                    }
                }
                "h" => path.close(),
                "W" | "W*" => clip = Some(operator),
                "f" | "F" | "f*" | "B" | "B*" | "b" | "b*" | "n" | "S" | "s" => {
                    if matches!(operator, "b" | "b*" | "s") {
                        path.close();
                    }
                    if !matches!(operator, "n" | "S" | "s") {
                        let shape = path.filled(operator.ends_with('*'));
                        page.paint(shape, state.fill, state.opacity, &state);
                    }
                    if matches!(operator, "S" | "s" | "B" | "B*" | "b" | "b*") {
                        let [a, b, c, d, ..] = state.matrix;
                        let scale = (a * d - b * c).abs().sqrt();
                        let shape = path.outlined(state.line_width * scale);
                        page.paint(shape, state.line, state.line_opacity, &state);
                    }
                    if let Some(cut) = clip.take() {
                        let shape = path.filled(cut == "W*");
                        // Nothing is inside of nothing.
                        state.cut(shape.unwrap_or(Shape::of_box([0.0, 0.0, -1.0, -1.0])));
                    }
                    path = Path::default();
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
                "Tr" => state.mode = number(0) as i32,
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
                    let (letters, width) = self.letters(operation, &state, known);
                    for word in words_of(&letters) {
                        let text: String = word.iter().map(|letter| letter.letter).collect();
                        let (from, to) = (word[0].from, word[word.len() - 1].to);
                        let matrix = combined([1.0, 0.0, 0.0, 1.0, from, 0.0], pen.at);
                        let matrix = combined(matrix, state.matrix);
                        page.write(text, matrix, to - from, (source, index), &state);
                    }
                    pen.at = combined([1.0, 0.0, 0.0, 1.0, width, 0.0], pen.at);
                }
                _ => {}
            }
        }
    }

    fn follow_settings(&self, settings: &'a Dictionary, state: &mut State) {
        let number = |key: &[u8]| settings.get_deref(key, self.doc).ok()?.as_float().ok();
        if let Some(opacity) = number(b"ca") {
            state.opacity = opacity;
        }
        if let Some(opacity) = number(b"CA") {
            state.line_opacity = opacity;
        }
        if let Some(width) = number(b"LW") {
            state.line_width = width;
        }
        if let Ok(blend) = settings.get_deref(b"BM", self.doc) {
            let blend = blend
                .as_array()
                .ok()
                .and_then(|all| all.first())
                .unwrap_or(blend);
            let blend = blend.as_name().unwrap_or(b"Normal");
            state.is_blended = !matches!(blend, b"Normal" | b"Compatible");
        }
        if let Ok(mask) = settings.get_deref(b"SMask", self.doc) {
            state.is_masked = mask.as_name().is_err();
        }
    }

    /// How much of what is behind a picture is hidden by it, from 0 to 1.
    fn solidity(&self, picture: &'a Stream, known: &mut Known) -> f32 {
        let key = std::ptr::from_ref(picture);
        if let Some(solidity) = known.solidity.get(&key) {
            return *solidity;
        }
        let solidity = self.judge_mask(picture, &mut known.mask_bytes);
        known.solidity.insert(key, solidity);
        solidity
    }

    fn judge_mask(&self, picture: &'a Stream, left: &mut usize) -> f32 {
        const MOST: usize = 32 * 1024 * 1024;
        let mut average = |mask: &Stream, turned: bool| {
            let bits = mask
                .dict
                .get(b"BitsPerComponent")
                .and_then(Object::as_i64)
                .unwrap_or(1);
            let data = plain_content(mask, MOST.min(*left)).filter(|data| !data.is_empty())?;
            *left = left.saturating_sub(data.len());
            let share = match bits {
                8 => data
                    .iter()
                    .map(|byte| f64::from(*byte) / 255.0)
                    .sum::<f64>(),
                1 => data
                    .iter()
                    .map(|byte| f64::from(byte.count_ones()) / 8.0)
                    .sum::<f64>(),
                _ => return None,
            };
            let share = (share / data.len() as f64) as f32;
            let decode = numbers::<2>(mask.dict.get_deref(b"Decode", self.doc).ok());
            let is_turned = turned != (decode == Some([1.0, 0.0]));
            Some(if is_turned { 1.0 - share } else { share })
        };
        if picture
            .dict
            .get(b"ImageMask")
            .and_then(Object::as_bool)
            .unwrap_or(false)
        {
            // Zeros are painted.
            return average(picture, true).unwrap_or(0.0);
        }
        for (key, turned) in [(&b"SMask"[..], false), (b"Mask", true)] {
            if let Ok(mask) = picture.dict.get_deref(key, self.doc) {
                let mask = mask.as_stream().ok();
                return mask.and_then(|mask| average(mask, turned)).unwrap_or(0.0);
            }
        }
        1.0
    }

    /// The letters that an instruction draws, and how far they move the pen.
    fn letters(
        &mut self,
        operation: &Operation,
        state: &State<'a>,
        known: &mut Known,
    ) -> (Vec<Letter>, f32) {
        /// More space than this, in thousandths of the size, looks like one.
        const GAP: f32 = 200.0;
        let key = state.font.map_or(std::ptr::null(), std::ptr::from_ref);
        let font = state.font;
        let widths = known
            .widths
            .entry(key)
            .or_insert_with(|| Widths::of(font, self));
        let (mut letters, mut at) = (Vec::new(), 0.0);
        let items = operation.operands.iter().flat_map(|operand| match operand {
            Object::Array(items) => items.as_slice(),
            other => std::slice::from_ref(other),
        });
        let has_numbers_first = operation.operator == "\"";
        for item in items.skip(if has_numbers_first { 2 } else { 0 }) {
            if let Object::String(codes, _) = item {
                let steps = widths.steps(codes, state);
                let text: Vec<char> = self.decode(codes, font).chars().collect();
                let whole: f32 = steps.iter().sum();
                if text.len() == steps.len() {
                    for (letter, step) in text.into_iter().zip(steps) {
                        letters.push(Letter {
                            letter,
                            from: at,
                            to: at + step,
                        });
                        at += step;
                    }
                } else {
                    // One code can stand for several letters.
                    let step = whole / text.len().max(1) as f32;
                    for (number, letter) in text.into_iter().enumerate() {
                        let from = at + step * number as f32;
                        letters.push(Letter {
                            letter,
                            from,
                            to: from + step,
                        });
                    }
                    at += whole;
                }
            } else if let Ok(back) = item.as_float() {
                let gap = -back / 1000.0 * state.size * state.stretch;
                let is_apart = letters
                    .last()
                    .is_none_or(|last: &Letter| last.letter.is_whitespace());
                if back < -GAP && !is_apart {
                    letters.push(Letter {
                        letter: ' ',
                        from: at,
                        to: at + gap,
                    });
                }
                at += gap;
            }
        }
        (letters, at)
    }
}

/// Words with the space after them. Long ones are in parts, so that each is judged on its own.
fn words_of(letters: &[Letter]) -> impl Iterator<Item = &[Letter]> {
    const LONGEST: usize = 12;
    let mut length = 0;
    letters.chunk_by(move |a, b| {
        length += 1;
        let is_same = length < LONGEST && !(a.letter.is_whitespace() && !b.letter.is_whitespace());
        if !is_same {
            length = 0;
        }
        is_same
    })
}

fn numbers<const N: usize>(object: Option<&Object>) -> Option<[f32; N]> {
    let items = object?.as_array().ok()?;
    let numbers: Vec<f32> = items.iter().filter_map(|n| n.as_float().ok()).collect();
    numbers.try_into().ok()
}
