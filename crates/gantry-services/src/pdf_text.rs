//! The text a PDF shows, for checks that look for words and numbers.
//!
//! Most programs do not store PDF text as letters. They store the numbers of the glyphs to draw,
//! and each font has a table that says which letter each glyph is.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Range;

use lopdf::content::{Content, Operation};
use lopdf::{Dictionary, Document, Encoding, Object, ObjectId, Stream};

use crate::hidden_text::Piece;
use crate::pdf_squares::painted_squares;
use crate::picture_text::InlinePictures;

/// Glyphs that cannot be read before the text as a whole counts as unread. Bullets and other
/// symbols often come from fonts that do not say what they are.
const MAX_UNREAD_GLYPHS: usize = 16;
/// Different unread glyphs side by side that must be a word, such as a heading in a font of its own.
/// The shortest caveats have this many letters. A row of stars or boxes repeats one or two.
const MIN_UNREAD_WORD: usize = 3;

/// Text drawn by one part of a document. A word may be drawn whole, or one letter at a time with
/// a move between each, so it is given both ways.
#[derive(Debug, Default)]
pub struct ShownText {
    /// With a line break wherever the drawing position moves.
    pub split: String,
    /// With breaks only where the move is large enough to look like one.
    pub joined: String,
}

#[derive(Debug, Default)]
pub struct PdfText {
    pub pages: ShownText,
    /// Forms, watermarks, stamps, and annotations, which pages draw by reference.
    pub forms: ShownText,
    /// What a page draws so that nobody sees it: in invisible or white letters, too small to read, or
    /// next to the page. White letters can also stand on something dark.
    pub hidden: String,
    /// Whether some of the text could not be read.
    pub incomplete: bool,
    pub inline_pictures: InlinePictures,
}

/// Read the text of every page and form, unpacking at most `max_bytes` of drawing instructions.
pub fn pdf_shown_text(doc: &Document, max_bytes: usize) -> PdfText {
    read_document(doc, max_bytes, None).0
}

/// What draws each piece of text: a page or a form, and the number of the instruction in it.
type Drawn = BTreeMap<ObjectId, Vec<Piece>>;

/// Take instructions that draw text which nobody sees out of a file. `unwanted` picks them, by their
/// numbers, from all that draw text on the same page or form.
pub(crate) fn without_hidden_text(
    doc: &mut Document,
    max_bytes: usize,
    unwanted: impl Fn(&[Piece]) -> Vec<Range<usize>>,
) {
    let (_, drawn) = read_document(doc, max_bytes, Some(Drawn::new()));
    let pages: HashSet<ObjectId> = doc.get_pages().into_values().collect();
    for (id, pieces) in drawn.unwrap_or_default() {
        let unwanted: HashSet<usize> = unwanted(&pieces).into_iter().flatten().collect();
        if unwanted.is_empty() {
            continue;
        }
        let is_page = pages.contains(&id);
        let content = if is_page {
            doc.get_page_content_with_limit(id, max_bytes).ok()
        } else {
            let form = doc.get_object(id).and_then(Object::as_stream).ok();
            form.and_then(|form| plain_content(form, max_bytes))
        };
        let Some(Ok(mut content)) = content.map(|content| {
            let content = Content::decode(&content)?;
            let operations = content.operations.into_iter().enumerate();
            let kept = operations.filter_map(|(number, operation)| {
                if !unwanted.contains(&number) {
                    return Some(operation);
                }
                // These also go to the next line.
                let goes_on = matches!(operation.operator.as_str(), "'" | "\"");
                goes_on.then(|| Operation::new("T*", Vec::new()))
            });
            let operations = kept.collect::<Vec<_>>();
            Content { operations }.encode()
        }) else {
            continue;
        };
        if is_page {
            // Another page can draw the same content, somewhere else.
            let mut stream = Stream::new(Dictionary::new(), content);
            let _ = stream.compress();
            let stream = doc.add_object(stream);
            if let Ok(page) = doc.get_dictionary_mut(id) {
                page.set("Contents", stream);
            }
        } else if let Ok(Object::Stream(form)) = doc.get_object_mut(id) {
            form.set_plain_content(std::mem::take(&mut content));
            let _ = form.compress();
        }
    }
    doc.prune_objects();
    doc.renumber_objects();
}

/// The drawing instructions of a form.
fn plain_content(form: &Stream, max_bytes: usize) -> Option<Vec<u8>> {
    match form.decompressed_content_with_limit(max_bytes) {
        Ok(content) => Some(content),
        Err(_) if form.is_compressed() => None,
        Err(_) => Some(form.content.clone()),
    }
}

fn read_document(
    doc: &Document,
    max_bytes: usize,
    drawn: Option<Drawn>,
) -> (PdfText, Option<Drawn>) {
    let mut reader = Reader {
        doc,
        encodings: HashMap::new(),
        budget: max_bytes,
        glyphs: 0,
        unread_glyphs: 0,
        unread_word: Vec::new(),
        incomplete: doc.is_encrypted(),
        no_fonts: !doc.objects.values().any(declares_font),
        inline_pictures: InlinePictures::default(),
        hidden: Hidden::default(),
        page: None,
        drawn_by: (0, 0),
        drawn,
        invisible: Vec::new(),
    };
    let (mut pages, mut forms) = (ShownText::default(), ShownText::default());
    let mut every_font = BTreeMap::new();
    let mut page_streams = HashSet::new();
    for page in doc.get_pages().into_values() {
        reader.page = page_box(doc, page);
        reader.drawn_by = page;
        page_streams.extend(doc.get_page_contents(page));
        let fonts = doc.get_page_fonts(page).unwrap_or_default();
        every_font.extend(fonts.iter().map(|(name, font)| (name.clone(), *font)));
        match doc.get_page_content_with_limit(page, reader.budget) {
            Ok(content) => reader.read(&content, &[&fonts], &mut pages),
            Err(_) => reader.incomplete = true,
        }
    }
    // Where a form goes is up to the page that draws it.
    reader.page = None;
    for (id, object) in &doc.objects {
        let Object::Stream(stream) = object else {
            continue;
        };
        let is_form = stream.dict.get(b"Subtype").and_then(Object::as_name).ok() == Some(b"Form");
        if page_streams.contains(id) || !(is_form || stream.dict.has(b"PatternType")) {
            continue;
        }
        let fonts = form_fonts(doc, &stream.dict);
        reader.drawn_by = *id;
        match plain_content(stream, reader.budget) {
            Some(content) => reader.read(&content, &[&fonts, &every_font], &mut forms),
            None => reader.incomplete = true,
        }
    }
    let unread = reader.unread_glyphs;
    // A few unread symbols among readable text are normal. Nothing readable at all is not.
    let too_many = unread > MAX_UNREAD_GLYPHS && unread * 5 > reader.glyphs;
    let nothing_read = unread > 0 && unread == reader.glyphs;
    if let Some(drawn) = reader.drawn.as_mut() {
        // As it is with the text as a whole.
        for (id, index) in reader.invisible {
            if let Some(piece) = drawn.get_mut(&id).and_then(|p| p.get_mut(index)) {
                piece.is_hidden = reader.hidden.shown_glyphs > 0;
            }
        }
    }
    let text = PdfText {
        pages,
        forms,
        hidden: reader.hidden.text(),
        incomplete: reader.incomplete || too_many || nothing_read,
        inline_pictures: reader.inline_pictures,
    };
    (text, reader.drawn)
}

/// The left, bottom, right, and top edge of a page. A page can take them from a group of pages.
fn page_box(doc: &Document, page: ObjectId) -> Option<[f32; 4]> {
    let mut dict = doc.get_dictionary(page).ok()?;
    for _ in 0..32 {
        let edges = dict.get_deref(b"CropBox", doc);
        let edges = edges.or_else(|_| dict.get_deref(b"MediaBox", doc));
        if let Ok(Object::Array(edges)) = edges {
            let edges: Vec<f32> = edges.iter().filter_map(|n| n.as_float().ok()).collect();
            let [a, b, c, d] = edges.try_into().ok()?;
            return Some([a.min(c), b.min(d), a.max(c), b.max(d)]);
        }
        dict = dict
            .get_deref(b"Parent", doc)
            .and_then(Object::as_dict)
            .ok()?;
    }
    None
}

#[derive(Default)]
struct Hidden {
    /// Drawn in invisible letters. Programs that recognise the words in a scan put them there that
    /// way, so this says nothing if the file has no other text.
    invisible: String,
    other: String,
    shown_glyphs: usize,
}

impl Hidden {
    fn text(self) -> String {
        if self.shown_glyphs == 0 {
            self.other
        } else {
            self.other + &self.invisible
        }
    }
}

/// Whether letters disappear on white paper: white ones, and pale ones that are small too.
pub(crate) fn is_hard_to_see(lightness: f32, points: f32) -> bool {
    lightness > 0.95 || (lightness > 0.6 && points < 6.0)
}

/// How a page draws letters at the moment, as far as it decides whether anybody sees them.
#[derive(Clone, Copy)]
struct Look {
    /// Scales, turns, and moves what is drawn.
    matrix: [f32; 6],
    /// From black, 0, to white, 1.
    lightness: f32,
    is_invisible: bool,
}

impl Look {
    const PLAIN: Self = Self {
        matrix: [1.0, 0.0, 0.0, 1.0, 0.0, 0.0],
        lightness: 0.0,
        is_invisible: false,
    };

    fn follow(&mut self, operator: &str, n: &[f32]) {
        match (operator, n) {
            ("cm", &[a, b, c, d, e, f]) => {
                let [ma, mb, mc, md, me, mf] = self.matrix;
                self.matrix = [
                    a * ma + b * mc,
                    a * mb + b * md,
                    c * ma + d * mc,
                    c * mb + d * md,
                    e * ma + f * mc + me,
                    e * mb + f * md + mf,
                ];
            }
            // Neither filled nor outlined, or only kept as the edge of what is drawn next.
            ("Tr", &[mode]) => self.is_invisible = mode == 3.0 || mode == 7.0,
            ("cs", _) => self.lightness = 0.0,
            // By the darkest part, so that a strong colour counts as dark.
            ("g" | "rg" | "sc" | "scn", light) if matches!(light.len(), 1 | 3) => {
                self.lightness = light.iter().copied().fold(1.0, f32::min);
            }
            ("k" | "sc" | "scn", ink) if ink.len() == 4 => {
                self.lightness = 1.0 - ink.iter().copied().fold(0.0, f32::max);
            }
            _ => {}
        }
    }

    /// Whether letters of the height `em` that start at `at` cannot be seen on `page`.
    fn hides(&self, at: (f32, f32), em: f32, page: Option<[f32; 4]>) -> bool {
        const SMALLEST: f32 = 1.5;
        let [a, b, c, d, e, f] = self.matrix;
        let height = em * (c * c + d * d).sqrt();
        let (x, y) = (a * at.0 + c * at.1 + e, b * at.0 + d * at.1 + f);
        let is_off_page = page.is_some_and(|[left, bottom, right, top]| {
            x < left - 1.0 || x > right + 1.0 || y < bottom - height || y > top + 1.0
        });
        is_hard_to_see(self.lightness, height) || height < SMALLEST || is_off_page
    }
}

type Fonts<'a> = BTreeMap<Vec<u8>, &'a Dictionary>;

fn form_fonts<'a>(doc: &'a Document, form: &'a Dictionary) -> Fonts<'a> {
    let dictionary = |parent: &'a Dictionary, key: &[u8]| {
        parent.get_deref(key, doc).and_then(Object::as_dict).ok()
    };
    let Some(fonts) = dictionary(form, b"Resources").and_then(|r| dictionary(r, b"Font")) else {
        return Fonts::new();
    };
    fonts
        .iter()
        .filter_map(|(name, _)| Some((name.clone(), dictionary(fonts, name)?)))
        .collect()
}

struct Reader<'a> {
    doc: &'a Document,
    /// Decoded font tables, keyed by the font's address because fonts are shared between pages.
    encodings: HashMap<*const Dictionary, Option<Encoding<'a>>>,
    budget: usize,
    glyphs: usize,
    unread_glyphs: usize,
    /// The different glyphs in the unread word being drawn. The same code in another font is another
    /// glyph, so the font's address is part of it.
    unread_word: Vec<(Option<*const Dictionary>, Vec<u8>)>,
    incomplete: bool,
    /// The file declares no font at all, so a viewer can only show its text as plain letters.
    no_fonts: bool,
    inline_pictures: InlinePictures,
    hidden: Hidden,
    /// The edges of the page that is being read.
    page: Option<[f32; 4]>,
    /// The page or form that is being read.
    drawn_by: ObjectId,
    drawn: Option<Drawn>,
    /// Which pieces are in invisible letters.
    invisible: Vec<(ObjectId, usize)>,
}

/// True when `object` declares a font or could select one.
fn declares_font(object: &Object) -> bool {
    let in_dictionary = |dict: &Dictionary| {
        dict.has(b"Font")
            || has_name(dict, b"Type", b"Font")
            || dict.iter().any(|(_, value)| declares_font(value))
    };
    match object {
        Object::Dictionary(dict) => in_dictionary(dict),
        Object::Stream(stream) => in_dictionary(&stream.dict),
        Object::Array(items) => items.iter().any(declares_font),
        _ => false,
    }
}

/// Text drawn in one go, and where it starts.
struct Stretch {
    at: (f32, f32),
    /// The height of a line.
    em: f32,
    text: String,
}

impl Stretch {
    fn is_on_line_of(&self, other: &Self) -> bool {
        (self.at.1 - other.at.1).abs() <= 0.3 * self.em.max(other.em)
    }
}

/// The lines whose pieces were not drawn one after the other from left to right, as they look on
/// the page. Every other line is right as it was drawn.
fn lines_by_position(pieces: &[Stretch]) -> String {
    let mut order: Vec<usize> = (0..pieces.len()).collect();
    order.sort_by(|&a, &b| pieces[b].at.1.total_cmp(&pieces[a].at.1));
    let mut out = String::new();
    for line in order.chunk_by_mut(|&a, &b| pieces[a].is_on_line_of(&pieces[b])) {
        line.sort_by(|&a, &b| pieces[a].at.0.total_cmp(&pieces[b].at.0));
        if line.is_sorted_by(|a, b| a + 1 == *b) {
            continue;
        }
        let mut end = f32::INFINITY;
        for piece in line.iter().map(|&at| &pieces[at]) {
            if piece.at.0 > end {
                out.push(' ');
            }
            out.push_str(&piece.text);
            let glyphs = piece.text.chars().count() as f32;
            end = piece.at.0 + piece.em * (1.1 * glyphs + 0.3);
        }
        out.push('\n');
    }
    out
}

/// The drawing position, relative to the text shown last.
struct Pen {
    size: f32,
    scale: f32,
    /// The start of the current line, and of the text shown last, as far as they are known.
    line: (f32, f32),
    shown_at: (f32, f32),
    shown_glyphs: usize,
    moved: bool,
}

impl<'a> Reader<'a> {
    fn read(&mut self, content: &[u8], fonts: &[&Fonts<'a>], out: &mut ShownText) {
        self.budget = self.budget.saturating_sub(content.len());
        let Ok(content) = Content::decode(content) else {
            self.incomplete = true;
            return;
        };
        self.inline_pictures
            .drawn
            .extend(painted_squares(&content.operations));
        let mut font = None;
        let mut pen = Pen {
            size: 1.0,
            scale: 1.0,
            line: (0.0, 0.0),
            shown_at: (0.0, 0.0),
            shown_glyphs: 0,
            moved: false,
        };
        let mut pieces: Vec<Stretch> = Vec::new();
        let mut by_position = String::new();
        let mut look = Look::PLAIN;
        let mut looks = Vec::new();
        for (index, operation) in content.operations.iter().enumerate() {
            let number = |i: usize| {
                let operand = operation.operands.get(i);
                operand.and_then(|n| n.as_float().ok()).unwrap_or(0.0)
            };
            match operation.operator.as_str() {
                "q" if looks.len() < 256 => looks.push(look),
                "Q" => look = looks.pop().unwrap_or(look),
                operator => {
                    let numbers = operation.operands.iter().filter_map(|n| n.as_float().ok());
                    look.follow(operator, &numbers.take(6).collect::<Vec<_>>());
                }
            }
            match operation.operator.as_str() {
                "Tf" => {
                    let name = operation.operands.first().and_then(|n| n.as_name().ok());
                    font = name.and_then(|name| fonts.iter().find_map(|f| f.get(name).copied()));
                    pen.size = number(1);
                }
                "BT" => pen.line = (0.0, 0.0),
                "Tm" => {
                    pen.scale = number(0).abs().max(number(1).abs());
                    pen.line = (number(4), number(5));
                    pen.moved = true;
                }
                "Td" | "TD" => {
                    pen.line.0 += number(0) * pen.scale;
                    pen.line.1 += number(1) * pen.scale;
                    pen.moved = true;
                }
                "T*" => {
                    pen.line.1 -= pen.size * pen.scale;
                    pen.moved = true;
                }
                "BI" => match operation.operands.first() {
                    Some(Object::Stream(picture)) => {
                        self.inline_pictures.pictures.push(picture.clone());
                    }
                    _ => self.inline_pictures.unread = true,
                },
                // The page itself moved, by an amount that is not tracked.
                "cm" | "Do" => {
                    self.unread_word.clear();
                    out.joined.push('\n');
                    pen.moved = true;
                    by_position.push_str(&lines_by_position(&pieces));
                    pieces.clear();
                }
                "Tj" | "TJ" | "'" | "\"" => {
                    if matches!(operation.operator.as_str(), "'" | "\"") {
                        pen.line.1 -= pen.size * pen.scale;
                        pen.moved = true;
                    }
                    let has_moved = pen.moved;
                    if pen.start_text(out) {
                        self.unread_word.clear();
                    }
                    let from = out.joined.len();
                    self.show(&operation.operands, font, &mut pen, out);
                    let text = &out.joined[from..];
                    let em = (pen.size * pen.scale).abs();
                    let is_hidden = look.hides(pen.line, em, self.page);
                    if let Some(drawn) = self.drawn.as_mut() {
                        let pieces = drawn.entry(self.drawn_by).or_default();
                        if look.is_invisible && !is_hidden {
                            self.invisible.push((self.drawn_by, pieces.len()));
                        }
                        let space = if has_moved { " " } else { "" };
                        pieces.push(Piece {
                            place: index..index + 1,
                            text: format!("{text}{space}"),
                            is_hidden,
                        });
                    }
                    let hidden = if is_hidden {
                        &mut self.hidden.other
                    } else if look.is_invisible {
                        &mut self.hidden.invisible
                    } else {
                        self.hidden.shown_glyphs += text.trim().len();
                        &mut String::new()
                    };
                    hidden.push_str(text);
                    if has_moved {
                        hidden.push(' ');
                    }
                    match pieces.last_mut().filter(|_| !has_moved) {
                        Some(piece) => piece.text.push_str(text),
                        None => pieces.push(Stretch {
                            at: pen.line,
                            em: (pen.size * pen.scale).abs(),
                            text: text.to_string(),
                        }),
                    }
                }
                _ => {}
            }
        }
        out.split.push('\n');
        out.joined.push('\n');
        by_position.push_str(&lines_by_position(&pieces));
        out.joined.push_str(&by_position);
        self.unread_word.clear();
    }

    fn show(
        &mut self,
        operands: &[Object],
        font: Option<&'a Dictionary>,
        pen: &mut Pen,
        out: &mut ShownText,
    ) {
        for operand in operands {
            match operand {
                Object::String(codes, _) => {
                    let text = self.decode(codes, font);
                    pen.shown_glyphs += text.chars().count();
                    out.split.push_str(&text);
                    out.joined.push_str(&text);
                }
                Object::Array(items) => {
                    for item in items {
                        match item {
                            Object::String(..) => {
                                self.show(std::slice::from_ref(item), font, pen, out);
                            }
                            // Thousandths of the font size. Kerning is far smaller than this.
                            other if other.as_float().is_ok_and(|gap| gap < -250.0) => {
                                self.unread_word.clear();
                                out.joined.push(' ');
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn decode(&mut self, codes: &[u8], font: Option<&'a Dictionary>) -> String {
        // This draws nothing, so it does not end a word either.
        if codes.is_empty() {
            return String::new();
        }
        let two_byte = font.is_some_and(|f| has_name(f, b"Subtype", b"Type0"));
        let width = if two_byte { 2 } else { 1 };
        if self.no_fonts {
            self.glyphs += codes.len();
            self.unread_word.clear();
            return codes.iter().map(|&code| char::from(code)).collect();
        }
        let doc = self.doc;
        let limit = self.budget.max(1 << 20);
        let encoding = font.and_then(|font| {
            self.encodings
                .entry(std::ptr::from_ref(font))
                .or_insert_with(|| {
                    let encoding = font.get_font_encoding_with_limit(doc, limit).ok()?;
                    // Without a table that can be read, two-byte codes are positions in the font
                    // and nothing more, but the library passes them off as letters.
                    let readable = match &encoding {
                        Encoding::UnicodeMapEncoding(_) => true,
                        Encoding::SimpleEncoding(name) => !two_byte || name.starts_with(b"Uni"),
                        _ => !two_byte,
                    };
                    readable.then_some(encoding)
                })
                .as_ref()
        });
        let decode = |codes: &[u8]| encoding.and_then(|e| Document::decode_text(e, codes).ok());
        let text = decode(codes);
        // Some two-byte fonts mix codes of one to four bytes. The library knows where those end, and
        // always gives a character for each.
        let varying = two_byte
            && text.is_some()
            && !font.is_some_and(|f| {
                has_name(f, b"Encoding", b"Identity-H") || has_name(f, b"Encoding", b"Identity-V")
            });
        let glyphs = match &text {
            Some(text) if varying => text.chars().count(),
            _ => codes.len().div_ceil(width),
        };
        let read = text
            .as_deref()
            .map_or(0, |text| text.chars().filter(is_readable).count());
        self.glyphs += glyphs;
        self.unread_glyphs += glyphs.saturating_sub(read);
        let font = font.map(std::ptr::from_ref);
        if read >= glyphs {
            self.unread_word.clear();
        } else if let Some(text) = text.as_ref().filter(|_| varying) {
            for (at, c) in text.char_indices() {
                // The code is not known, so take each for a different glyph.
                self.see_glyph(font, &at.to_ne_bytes(), is_readable(&c));
            }
        } else {
            let is_read = |glyph: &[u8]| {
                decode(glyph).is_some_and(|text| text.chars().any(|c| is_readable(&c)))
            };
            let glyphs: Vec<_> = codes.chunks(width).map(|g| (g, is_read(g))).collect();
            for (glyph, is_read) in glyphs {
                let layout = !two_byte && glyph[0].is_ascii_whitespace();
                if is_read || !layout {
                    self.see_glyph(font, glyph, is_read);
                }
            }
        }
        text.unwrap_or_else(|| String::from_utf8_lossy(codes).into_owned())
    }

    /// Follow the word being drawn, and give up on the file once it has a word that cannot be read.
    fn see_glyph(&mut self, font: Option<*const Dictionary>, code: &[u8], is_read: bool) {
        if is_read {
            self.unread_word.clear();
        } else if !self.incomplete {
            let is_new = |(seen_font, seen): &(_, Vec<u8>)| *seen_font != font || seen != code;
            if self.unread_word.iter().all(is_new) {
                self.unread_word.push((font, code.to_vec()));
                self.incomplete = self.unread_word.len() >= MIN_UNREAD_WORD;
            }
        }
    }
}

/// False for characters that stand for "unknown" or that each font defines for itself.
fn is_readable(c: &char) -> bool {
    *c != char::REPLACEMENT_CHARACTER && !matches!(c, '\u{E000}'..='\u{F8FF}')
}

fn has_name(dict: &Dictionary, key: &[u8], name: &[u8]) -> bool {
    dict.get(key).and_then(Object::as_name).ok() == Some(name)
}

impl Pen {
    /// Separate the text about to be shown from what came before, if the position has moved.
    /// Returns whether it starts a new word.
    fn start_text(&mut self, out: &mut ShownText) -> bool {
        if !self.moved {
            return false;
        }
        self.moved = false;
        out.split.push('\n');
        let em = (self.size * self.scale).abs();
        let (dx, dy) = (self.line.0 - self.shown_at.0, self.line.1 - self.shown_at.1);
        let gap = if dy.abs() > em * 0.3 {
            Some('\n')
        } else if dx < 0.0 || dx > em * (1.1 * self.shown_glyphs as f32 + 0.3) {
            Some(' ')
        } else {
            None
        };
        out.joined.extend(gap);
        self.shown_at = self.line;
        self.shown_glyphs = 0;
        gap.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lopdf::{dictionary, Stream};

    #[test]
    fn text_in_a_file_without_fonts_is_read_as_letters() {
        let mut doc = document("BT /F1 12 Tf (SECRET) Tj ET", "", false);
        for object in doc.objects.values_mut() {
            if let Object::Dictionary(dict) = object {
                dict.remove(b"Resources");
                dict.remove(b"Font");
                if has_name(dict, b"Type", b"Font") {
                    *dict = Dictionary::new();
                }
            }
            if let Object::Stream(stream) = object {
                stream.dict.remove(b"Resources");
            }
        }
        let text = pdf_shown_text(&doc, 1 << 20);
        assert!(text.pages.joined.contains("SECRET"), "{text:?}");
        assert!(!text.incomplete);
    }

    /// A page that draws `content` with font F1, whose glyph numbers are letters plus one, and a
    /// form that draws `form` the same way.
    fn document(content: &str, form: &str, with_table: bool) -> Document {
        let mut doc = Document::with_version("1.5");
        let table = "/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n\
            /CMapName /Adobe-Identity-UCS def\n/CMapType 2 def\n\
            1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
            1 beginbfrange\n<0021> <007F> <0020>\nendbfrange\n\
            endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend";
        let mut font = dictionary! {
            "Type" => "Font", "Subtype" => "Type0", "BaseFont" => "ABCDEF+Sans",
            "Encoding" => "Identity-H",
        };
        if with_table {
            let table = doc.add_object(Stream::new(dictionary! {}, table.into()));
            font.set("ToUnicode", table);
        }
        let font = doc.add_object(font);
        let copies = ["F2", "F3"].map(|name| (name, doc.objects[&font].clone()));
        let mut fonts = dictionary! { "F1" => font };
        for (name, copy) in copies {
            fonts.set(name, doc.add_object(copy));
        }
        let resources = dictionary! { "Font" => fonts };
        let form = doc.add_object(Stream::new(
            dictionary! {
                "Type" => "XObject", "Subtype" => "Form", "Resources" => resources.clone(),
            },
            form.into(),
        ));
        let mut resources = resources;
        resources.set("XObject", dictionary! { "X1" => form });
        let content = doc.add_object(Stream::new(dictionary! {}, content.into()));
        let pages = doc.new_object_id();
        let page = doc.add_object(dictionary! {
            "Type" => "Page", "Parent" => pages, "Contents" => content, "Resources" => resources,
        });
        let tree = dictionary! { "Type" => "Pages", "Kids" => vec![page.into()], "Count" => 1 };
        doc.objects.insert(pages, Object::Dictionary(tree));
        let catalog = doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages });
        doc.trailer.set("Root", catalog);
        doc
    }

    fn codes(text: &str) -> String {
        let codes: String = text.bytes().map(|b| format!("{:04X}", b + 1)).collect();
        format!("<{codes}>")
    }

    #[test]
    fn glyph_numbers_are_read_through_the_font_table() {
        let line = |text: &str| format!("BT /F1 10 Tf 1 0 0 1 50 700 Tm {} Tj ET", codes(text));
        let text = pdf_shown_text(&document(&line("PROTECTED"), &line("DRAFT"), true), 1 << 20);
        assert_eq!(text.pages.joined.trim(), "PROTECTED");
        assert_eq!(text.forms.joined.trim(), "DRAFT");
        assert!(!text.incomplete);

        // Too short to be many glyphs, but none of them could be read.
        assert!(pdf_shown_text(&document(&line("SECRET"), "", false), 1 << 20).incomplete);
        let long = line("Nothing says which letters these are");
        assert!(pdf_shown_text(&document(&long, "", false), 1 << 20).incomplete);
        assert!(pdf_shown_text(&document(&long, "", true), 10).incomplete);
        let mut damaged = document(&long, "", true);
        for object in damaged.objects.values_mut() {
            if let Object::Stream(stream) = object {
                if stream.content.starts_with(b"/CIDInit") {
                    stream.content = b"damaged".to_vec();
                }
            }
        }
        assert!(pdf_shown_text(&damaged, 1 << 20).incomplete);
    }

    #[test]
    fn an_unread_word_counts_however_much_of_the_rest_is_read() {
        // Glyphs that the font's table leaves out.
        let unread = |glyphs: &str| {
            let codes: String = glyphs
                .bytes()
                .map(|b| format!("{:04X}", u16::from(b) + 0x200))
                .collect();
            format!("<{codes}>")
        };
        let body = format!("0 -20 Td {} Tj ", codes("Ordinary text that is read. ")).repeat(40);
        let incomplete = |drawing: &str| {
            let content = format!("BT /F1 10 Tf 50 700 Td {drawing} {body} ET");
            pdf_shown_text(&document(&content, "", true), 1 << 20).incomplete
        };
        let one_by_one = |glyphs: &str, step: u32| -> String {
            let show = |c: char| format!("{} Tj {step} 0 Td ", unread(&c.to_string()));
            glyphs.chars().map(show).collect()
        };
        let mixed = format!("[{} {}] TJ", codes("Marked "), unread("SECRET"));
        let spaced = format!("[{} () {} () {}] TJ", unread("R"), unread("E"), unread("L"));
        // The same code in three fonts, each with a letter of its own there.
        let fonts = ["F1", "F2", "F3"]
            .map(|f| format!("/{f} 10 Tf {} Tj ", unread("A")))
            .concat();
        for heading in [
            spaced,
            fonts + "/F1 10 Tf",
            format!("{} Tj", unread("SECRET")),
            format!("[{} -20 {}] TJ", unread("SEC"), unread("RET")),
            one_by_one("REL", 7),
            mixed,
        ] {
            assert!(incomplete(&heading), "{heading}");
        }
        for symbols in [
            String::new(),
            format!("{} Tj", unread("*")),
            // A rating, and three icons with space between them.
            format!("{} Tj", unread("*****-----")),
            one_by_one("abc", 40),
            // Bullets of different kinds, each with its own line of text.
            ["a", "b", "c", "d"]
                .map(|b| format!("{} Tj {} Tj 0 -12 Td ", unread(b), codes(" item")))
                .concat(),
        ] {
            assert!(!incomplete(&symbols), "{symbols}");
        }
    }

    #[test]
    fn long_codes_are_not_taken_for_several_unread_glyphs() {
        let mut doc = document("BT /F1 10 Tf <0102030405060708> Tj ET", "", true);
        let table = "begincmap\n/CMapName /Adobe-Identity-UCS def\n/CMapType 2 def\n\
            1 begincodespacerange\n<00000000> <FFFFFFFF>\nendcodespacerange\n\
            2 beginbfchar\n<01020304> <0041>\n<05060708> <0042>\nendbfchar\n\
            endcmap\nCMapName currentdict /CMap defineresource pop";
        let own_encoding = doc.add_object(Stream::new(dictionary! {}, Vec::new()));
        for object in doc.objects.values_mut() {
            match object {
                Object::Stream(s) if s.content.starts_with(b"/CIDInit") => {
                    s.content = format!(
                        "/CIDInit /ProcSet findresource begin\n12 dict begin\n{table}\nend\nend"
                    )
                    .into_bytes();
                }
                Object::Dictionary(d) if d.has(b"BaseFont") => d.set("Encoding", own_encoding),
                _ => {}
            }
        }
        let text = pdf_shown_text(&doc, 1 << 20);
        assert_eq!((text.pages.joined.trim(), text.incomplete), ("AB", false));
    }

    #[test]
    fn many_different_unread_glyphs_take_no_extra_time() {
        let every_code: String = (0..=u16::MAX).map(|code| format!("{code:04X}")).collect();
        let content = format!("BT /F1 10 Tf <{every_code}> Tj <{every_code}> Tj ET");
        let started = std::time::Instant::now();
        assert!(pdf_shown_text(&document(&content, "", false), 1 << 20).incomplete);
        assert!(started.elapsed().as_secs() < 10);
    }

    #[test]
    fn words_drawn_in_pieces_are_put_back_together() {
        let word = "PROTECTED";
        let letters: String = word
            .chars()
            .map(|c| format!("{} Tj 7 0 Td ", codes(&c.to_string())))
            .collect();
        let kerned = format!("[{} -20 {}] TJ", codes("PROT"), codes("ECTED"));
        let backwards = format!("63 0 Td {}", {
            let letters = word.chars().rev();
            let letters = letters.map(|c| format!("-7 0 Td {} Tj ", codes(&c.to_string())));
            letters.collect::<String>()
        });
        // Half of the word, something on the next line, and then the rest of it.
        let halves = format!(
            "{} Tj 0 -24 Td {} Tj 28 24 Td {} Tj",
            codes("PROT"),
            codes("Below"),
            codes("ECTED")
        );
        for (what, drawing) in [
            ("letters", letters.as_str()),
            ("kerned", kerned.as_str()),
            ("backwards", backwards.as_str()),
            ("halves", halves.as_str()),
        ] {
            let content = format!(
                "BT /F1 10 Tf 50 700 Td {} Tj 60 0 Td {drawing} 0 -12 Td {} Tj ET",
                codes("Page"),
                codes("Next"),
            );
            let text = pdf_shown_text(&document(&content, "", true), 1 << 20);
            assert!(
                text.pages.joined.split_whitespace().any(|w| w == word),
                "{what}: {text:?}"
            );
        }
    }

    #[test]
    fn text_that_nobody_sees_is_told_apart() {
        let hidden = |content: &str| {
            let mut doc = document("", "", false);
            for object in doc.objects.values_mut() {
                if let Object::Dictionary(dict) = object {
                    dict.remove(b"Resources");
                    if has_name(dict, b"Type", b"Font") {
                        *dict = Dictionary::new();
                    }
                    if has_name(dict, b"Type", b"Page") {
                        dict.set("MediaBox", vec![0.into(), 0.into(), 595.into(), 842.into()]);
                    }
                }
            }
            let page = *doc.get_pages().values().next().unwrap();
            doc.change_page_content(page, content.as_bytes().to_vec())
                .unwrap();
            pdf_shown_text(&doc, 1 << 20).hidden.trim().to_string()
        };
        let shown = "BT /F1 12 Tf 72 700 Td (Dear reader) Tj ET ";
        for (how, content) in [
            (
                "white",
                "q 1 1 1 rg BT /F1 12 Tf 72 500 Td (secret) Tj ET Q",
            ),
            (
                "white in four inks",
                "q 0 0 0 0 k BT /F1 12 Tf 72 500 Td (secret) Tj ET Q",
            ),
            ("tiny", "BT /F1 1 Tf 72 500 Td (secret) Tj ET"),
            (
                "shrunk",
                "q 0.01 0 0 0.01 72 500 cm BT /F1 12 Tf (secret) Tj ET Q",
            ),
            (
                "pale and small",
                "q 0.67 g BT /F1 5 Tf 72 500 Td (secret) Tj ET Q",
            ),
            (
                "off the page",
                "BT /F1 12 Tf 1 0 0 1 900 500 Tm (secret) Tj ET",
            ),
            ("invisible", "BT /F1 12 Tf 72 500 Td 3 Tr (secret) Tj ET"),
        ] {
            assert_eq!(hidden(&format!("{shown}{content}")), "secret", "{how}");
        }
        for content in [
            "q 0.67 g BT /F1 9 Tf 72 500 Td (footnote) Tj ET Q",
            "q 0.1 0.1 0.4 rg BT /F1 12 Tf 72 500 Td (heading) Tj ET Q",
            "q 0.1 0 0 0.1 0 0 cm BT /F1 120 Tf 720 5000 Td (large numbers) Tj ET Q",
            "BT /F1 1 Tf 12 0 0 12 72 500 Tm (scaled) Tj ET",
        ] {
            assert_eq!(hidden(&format!("{shown}{content}")), "", "{content}");
        }
        // The words of a scanned page.
        assert_eq!(hidden("BT 3 Tr /F1 12 Tf 72 500 Td (scanned) Tj ET"), "");
    }
}
