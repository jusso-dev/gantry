//! What a web page shows of its text, and what it hides.
//!
//! Follows the elements of a page with the settings that they have from those around them, from the
//! style sheet, and of their own. This is no browser: where things are on the page is not worked out, so
//! the answer says if the layout may hide more.

use std::collections::HashMap;
use std::ops::Range;

use crate::cdr::{parse_start_tag, ParsedStartTag};
use crate::qr_codes::{attribute, lightness};
use crate::visible_text::{
    character_reference, is_invisible, tag_end, LINE_ELEMENTS, VOID_ELEMENTS,
};

/// How far up a selector looks, and an end tag for its start.
const FARTHEST: usize = 400;
const MOST_RULES: usize = 20_000;
const MOST_CLASSES: usize = 100;
/// How often rules and elements are compared.
const MOST_COMPARISONS: usize = 20_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fate {
    Shown,
    Hidden,
    Comment,
}

#[derive(Debug)]
pub(crate) struct Span {
    /// Where it is in the page. Empty for what is between lines and cells.
    pub(crate) place: Range<usize>,
    pub(crate) text: String,
    pub(crate) fate: Fate,
}

#[derive(Debug, Default)]
pub(crate) struct PageText {
    pub(crate) spans: Vec<Span>,
    /// Whether the layout may hide text that counts as shown.
    pub(crate) is_unsure: bool,
    /// Whether the style sheet adds text of its own.
    pub(crate) has_added_text: bool,
}

type Rgb = [f32; 3];

/// An element that the text is in, with what counts for the text in it.
#[derive(Debug, Clone)]
struct Frame {
    name: String,
    id: String,
    classes: Vec<String>,
    /// Only kept if a rule asks for them.
    attributes: Vec<(String, String)>,
    /// Whether nothing in it can be seen, whatever its own settings say.
    is_gone: bool,
    is_invisible: bool,
    /// From 0, which shows nothing, to 1.
    opacity: f32,
    colour: Rgb,
    colour_opacity: f32,
    /// What it stands on. `None` for a picture.
    ground: Option<Rgb>,
    /// In pixels.
    size: f32,
    is_preformatted: bool,
    /// A box of details that is closed shows only its summary.
    is_closed: bool,
}

impl Frame {
    fn page() -> Self {
        Self {
            name: String::new(),
            id: String::new(),
            classes: Vec::new(),
            attributes: Vec::new(),
            is_gone: false,
            is_invisible: false,
            opacity: 1.0,
            colour: [0.0; 3],
            colour_opacity: 1.0,
            ground: Some([1.0; 3]),
            size: 16.0,
            is_preformatted: false,
            is_closed: false,
        }
    }

    fn shows_text(&self) -> bool {
        const SMALLEST: f32 = 2.0;
        let contrast = match self.ground {
            Some(ground) => {
                let parts = self.colour.iter().zip(ground).map(|(a, b)| (a - b).abs());
                parts.fold(0.0, f32::max)
            }
            None if self.colour.iter().all(|part| *part > 0.95) => 0.0,
            None => 1.0,
        };
        let contrast = contrast * self.opacity * self.colour_opacity;
        let is_pale = contrast < 0.1 || contrast < 0.4 && self.size < 8.0;
        !(self.is_gone || self.is_closed || self.is_invisible || is_pale || self.size <= SMALLEST)
    }
}

pub(crate) fn page_text(source: &str) -> PageText {
    let mut walk = Walk {
        source,
        sheet: StyleSheet::of(source),
        out: PageText::default(),
        frames: vec![Frame::page()],
    };
    walk.run();
    walk.out.is_unsure |= walk.sheet.is_unsure;
    walk.out.has_added_text = walk.sheet.has_added_text;
    walk.out
}

struct Walk<'a> {
    source: &'a str,
    sheet: StyleSheet,
    out: PageText,
    frames: Vec<Frame>,
}

/// Elements whose content a browser does not show, or only if it cannot do something.
const NEVER_SHOWN: [&str; 17] = [
    "template", "noscript", "object", "iframe", "audio", "video", "canvas", "datalist", "defs",
    "metadata", "desc", "symbol", "noembed", "noframes", "applet", "map", "head",
];
/// These end a paragraph that has no end tag.
const BLOCKS: [&str; 30] = [
    "address",
    "article",
    "aside",
    "blockquote",
    "center",
    "details",
    "dialog",
    "div",
    "dl",
    "fieldset",
    "figure",
    "footer",
    "form",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "header",
    "hr",
    "main",
    "menu",
    "nav",
    "ol",
    "p",
    "pre",
    "section",
    "table",
    "ul",
];

impl Walk<'_> {
    fn run(&mut self) {
        let source = self.source;
        let mut at = 0;
        while at < source.len() {
            let next = source[at..]
                .find('<')
                .map_or(source.len(), |next| at + next);
            if next > at {
                self.text(at..next);
                at = next;
                continue;
            }
            let rest = &source[at..];
            if let Some(comment) = rest.strip_prefix("<!--") {
                // `<!-->` is a complete comment.
                let end = if comment.starts_with('>') {
                    5
                } else {
                    rest[4..].find("-->").map_or(rest.len(), |end| end + 7)
                };
                self.out.spans.push(Span {
                    place: at..at + end,
                    text: rest[4.min(end)..end].trim_end_matches("-->").to_string(),
                    fate: Fate::Comment,
                });
                at += end;
            } else if rest.starts_with("</")
                && rest[2..].starts_with(|c: char| c.is_ascii_alphabetic())
            {
                let name: String = rest[2..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric())
                    .collect();
                self.leave(&name.to_ascii_lowercase());
                at = tag_end(source.as_bytes(), at + 2);
            } else if rest.starts_with("<!") || rest.starts_with("<?") || rest.starts_with("</") {
                at = tag_end(source.as_bytes(), at + 1);
            } else if let Some(tag) = parse_start_tag(source, at).filter(|tag| tag.end > at) {
                at = self.enter(&tag);
            } else {
                self.text(at..at + 1);
                at += 1;
            }
        }
    }

    fn top(&self) -> &Frame {
        self.frames.last().expect("the page itself stays")
    }

    fn push(&mut self, place: Range<usize>, text: String) {
        let fate = if self.top().shows_text() {
            Fate::Shown
        } else {
            Fate::Hidden
        };
        match self.out.spans.last_mut() {
            Some(last)
                if last.fate == fate && last.place.end == place.start && !place.is_empty() =>
            {
                last.place.end = place.end;
                last.text.push_str(&text);
            }
            _ => self.out.spans.push(Span { place, text, fate }),
        }
    }

    /// A break between lines or cells, which is not hidden by anything.
    fn gap(&mut self, text: &str) {
        self.out.spans.push(Span {
            place: 0..0,
            text: text.to_string(),
            fate: Fate::Shown,
        });
    }

    fn text(&mut self, place: Range<usize>) {
        let raw = &self.source[place.clone()];
        let is_preformatted = self.top().is_preformatted;
        let mut text = String::with_capacity(raw.len());
        let mut at = 0;
        while let Some(c) = raw[at..].chars().next() {
            if let Some((letters, length)) = (c == '&')
                .then(|| character_reference(&raw[at..]))
                .flatten()
            {
                text.extend(letters.filter(|c| !is_invisible(*c)));
                at += length;
                continue;
            }
            at += c.len_utf8();
            if is_preformatted || !c.is_whitespace() {
                text.push(c);
            } else if !text.ends_with(' ') {
                text.push(' ');
            }
        }
        self.push(place, text);
    }

    fn leave(&mut self, name: &str) {
        let nearest = self.frames.iter().rev().take(FARTHEST);
        let Some(up) = nearest
            .take_while(|frame| !frame.name.is_empty())
            .position(|f| f.name == name)
        else {
            return;
        };
        self.frames.truncate(self.frames.len() - up - 1);
        match name {
            "td" | "th" => self.gap("\t"),
            name if LINE_ELEMENTS.binary_search(&name).is_ok() => self.gap("\n"),
            _ => {}
        }
    }

    /// End elements that a new one ends without an end tag.
    fn end_before(&mut self, name: &str) {
        let ended: &[&str] = match name {
            "li" => &["li"],
            "dt" | "dd" => &["dt", "dd"],
            "td" | "th" => &["td", "th"],
            "tr" => &["tr", "td", "th"],
            "option" => &["option"],
            name if BLOCKS.contains(&name) => &["p"],
            _ => return,
        };
        // Not those around a table or a list in it.
        const WALLS: [&str; 7] = ["table", "ul", "ol", "dl", "select", "div", "button"];
        let near = self.frames.iter().rev().take(FARTHEST);
        let mut found = None;
        for (up, frame) in near.enumerate() {
            if ended.contains(&frame.name.as_str()) {
                found = Some(up);
                if name != "tr" {
                    break;
                }
            } else if frame.name.is_empty() || WALLS.contains(&frame.name.as_str()) {
                break;
            }
        }
        if let Some(up) = found {
            self.frames.truncate(self.frames.len() - up - 1);
            self.gap(if matches!(name, "td" | "th") {
                "\t"
            } else {
                "\n"
            });
        }
    }

    /// Go into an element. Returns where to go on.
    fn enter(&mut self, tag: &ParsedStartTag) -> usize {
        const IN_HEAD: [&str; 9] = [
            "title", "meta", "link", "base", "style", "script", "noscript", "template", "head",
        ];
        let name = tag.local_name.to_ascii_lowercase();
        // The head of a page ends with the first thing that is not for it.
        if self.top().name == "head" && !IN_HEAD.contains(&name.as_str()) {
            self.frames.pop();
        }
        self.end_before(&name);
        let value = |name: &str| decoded(attribute(tag, name).unwrap_or_default());
        let classes = value("class").to_ascii_lowercase();
        let around = self.top();
        let mut frame = Frame {
            name: name.clone(),
            id: value("id").to_ascii_lowercase(),
            classes: classes
                .split_whitespace()
                .take(MOST_CLASSES)
                .map(str::to_string)
                .collect(),
            attributes: match self.sheet.has_attributes {
                true => tag
                    .attrs
                    .iter()
                    .map(|a| {
                        let value = decoded(a.value.unwrap_or_default()).to_ascii_lowercase();
                        (a.name.to_ascii_lowercase(), value)
                    })
                    .collect(),
                false => Vec::new(),
            },
            is_gone: around.is_gone,
            is_invisible: around.is_invisible,
            opacity: around.opacity,
            colour: around.colour,
            colour_opacity: around.colour_opacity,
            ground: around.ground,
            size: around.size,
            is_preformatted: around.is_preformatted,
            is_closed: around.is_closed,
        };
        self.out.is_unsure |= classes.split_whitespace().count() > MOST_CLASSES;
        // The summary is the part of a closed box that is shown.
        frame.is_closed &= name != "summary";
        frame.is_preformatted |= matches!(name.as_str(), "pre" | "textarea" | "listing");
        frame.is_gone |= NEVER_SHOWN.contains(&name.as_str())
            || tag
                .attrs
                .iter()
                .any(|a| a.name.eq_ignore_ascii_case("hidden"));
        let has = |wanted: &str| {
            tag.attrs
                .iter()
                .any(|a| a.name.eq_ignore_ascii_case(wanted))
        };
        if matches!(name.as_str(), "details" | "dialog") && !has("open") {
            frame.is_closed = true;
        }
        if name == "title" {
            // In a drawing it is only for programs. That of the page is at the top of the window.
            let in_drawing = self
                .frames
                .iter()
                .rev()
                .take(FARTHEST)
                .any(|f| f.name == "svg");
            frame.is_gone = in_drawing;
        }
        if matches!(name.as_str(), "font" | "body") {
            let colour = value(if name == "font" { "color" } else { "text" });
            if let Some((colour, opacity)) = colour_of(&colour) {
                (frame.colour, frame.colour_opacity) = (colour, opacity);
            }
        }
        if let Some((ground, _)) = colour_of(&value("bgcolor")) {
            frame.ground = Some(ground);
        }
        // Drawings have an attribute for each setting. The rules count more, and the style most.
        let mut style = Style::default();
        for name in [
            "fill",
            "opacity",
            "display",
            "visibility",
            "font-size",
            "transform",
        ] {
            let setting = value(name);
            if !setting.is_empty() {
                style.add(&format!("{name}:{setting}"));
            }
        }
        let rules = self.sheet.style_for(&frame, &self.frames);
        style.add_all(&rules);
        style.add(&value("style"));
        self.apply(&style, &mut frame);

        if LINE_ELEMENTS.binary_search(&name.as_str()).is_ok()
            && !matches!(name.as_str(), "td" | "th")
        {
            self.gap("\n");
        }
        let end = tag.end;
        if matches!(name.as_str(), "script" | "style") {
            let rest = &self.source[end..];
            let close = format!("</{name}");
            return find_ignoring_case(rest, &close).map_or(self.source.len(), |at| {
                tag_end(self.source.as_bytes(), end + at + 2)
            });
        }
        // The rules in another file are not here to be read.
        self.out.is_unsure |=
            name == "link" && value("rel").to_ascii_lowercase().contains("stylesheet");
        if name == "input" {
            let kind = value("type").to_ascii_lowercase();
            let text = match kind.as_str() {
                "hidden" | "password" | "file" | "image" | "color" | "range" => String::new(),
                "checkbox" | "radio" if has("checked") => "[x] ".to_string(),
                "checkbox" | "radio" => "[ ] ".to_string(),
                _ => value("value") + " ",
            };
            self.frames.push(frame);
            if !text.trim().is_empty() {
                self.push(0..0, text);
            }
            self.frames.pop();
            return end;
        }
        let is_foreign = self
            .frames
            .iter()
            .rev()
            .take(FARTHEST)
            .any(|f| matches!(f.name.as_str(), "svg" | "math"));
        if VOID_ELEMENTS.contains(&name.as_str()) || tag.self_closing && is_foreign {
            return end;
        }
        if self.frames.len() < 100_000 {
            self.frames.push(frame);
        }
        end
    }

    /// Take in the settings of an element.
    fn apply(&mut self, style: &Style, frame: &mut Frame) {
        let get = |name: &str| style.get(name);
        let outer_size = frame.size;
        if let Some(size) = get("font").and_then(|font| {
            // `bold 12px/1.5 Arial`: the first length.
            font.split_whitespace()
                .find_map(|part| pixels(part.split('/').next()?, outer_size))
        }) {
            frame.size = size;
        }
        if let Some(size) = get("font-size").and_then(|size| pixels(size, outer_size)) {
            frame.size = size;
        }
        if let Some((colour, opacity)) = get("color").and_then(colour_of) {
            (frame.colour, frame.colour_opacity) = (colour, opacity);
        }
        for name in ["background", "background-color"] {
            let Some(ground) = get(name) else { continue };
            let ground = ground.to_string();
            if ground.contains("url(") {
                frame.ground = None;
            } else if ground.contains("gradient(") {
                let colours: Vec<Rgb> = colours_in(&ground);
                let count = colours.len() as f32;
                let average = |part: usize| colours.iter().map(|c| c[part]).sum::<f32>() / count;
                frame.ground = (count > 0.0).then(|| std::array::from_fn(average));
            } else {
                let found =
                    colour_of(&ground).or_else(|| ground.split_whitespace().find_map(colour_of));
                if let Some((ground, opacity)) = found {
                    if opacity > 0.5 {
                        frame.ground = Some(ground);
                    }
                }
            }
        }
        if let Some(opacity) = get("opacity").and_then(fraction) {
            frame.opacity *= opacity.clamp(0.0, 1.0);
        }
        match get("visibility") {
            Some("hidden" | "collapse") => frame.is_invisible = true,
            Some("visible") => frame.is_invisible = false,
            _ => {}
        }
        let is = |name: &str, wanted: &str| get(name) == Some(wanted);
        frame.is_gone |=
            is("display", "none") || is("mso-hide", "all") || is("content-visibility", "hidden");
        if get("white-space").is_some_and(|space| space.starts_with("pre")) {
            frame.is_preformatted = true;
        }

        let length = |name: &str| get(name).and_then(|value| pixels(value, outer_size));
        let is_placed = matches!(get("position"), Some("absolute" | "fixed"));
        let is_moved = is_placed || is("position", "relative");
        let sides = ["left", "top", "right", "bottom"];
        let is_off = is_moved
            && sides
                .iter()
                .any(|side| length(side).is_some_and(|n| n <= -100.0));
        let pushed = ["text-indent", "margin-left", "margin-top"];
        let is_pushed = pushed
            .iter()
            .any(|name| length(name).is_some_and(|n| n <= -300.0));
        let cuts = ["overflow", "overflow-x", "overflow-y"];
        let is_cutting = cuts
            .iter()
            .any(|name| matches!(get(name), Some("hidden" | "clip")));
        let sizes = ["width", "height", "max-width", "max-height"];
        let is_flat = is_cutting
            && sizes
                .iter()
                .any(|name| length(name).is_some_and(|n| n <= 1.5));
        let clip = get("clip").is_some_and(|clip| {
            let numbers = clip
                .split(['(', ')', ',', ' '])
                .filter_map(|n| pixels(n, outer_size));
            clip.starts_with("rect") && numbers.fold(0.0, f32::max) <= 1.5
        });
        let path = get("clip-path").unwrap_or("none");
        let cut = path.split(['(', ' ', ')']).nth(1).unwrap_or_default();
        let is_cut = path.starts_with("inset")
            && fraction(cut).is_some_and(|n| n >= 0.5)
            && cut.ends_with('%')
            || (path.starts_with("circle") || path.starts_with("ellipse"))
                && cut
                    .trim_start_matches('0')
                    .trim_start_matches(['p', 'x', '%'])
                    .is_empty();
        let transform = get("transform").unwrap_or("none");
        let is_squeezed = transform.split(')').any(|step| {
            let Some((what, by)) = step.trim().split_once('(') else {
                return false;
            };
            let mut numbers = by.split(',').map(str::trim);
            match what {
                "scale" | "scalex" | "scaley" | "scale3d" => {
                    numbers.any(|n| fraction(n).is_some_and(|n| n.abs() < 0.1))
                }
                "translate" | "translatex" | "translatey" | "translate3d" => numbers.any(|n| {
                    pixels(n, outer_size).is_some_and(|n| n.abs() >= 1000.0)
                        || n.ends_with("vw") && fraction(n).is_some_and(|n| n.abs() >= 100.0)
                }),
                _ => false,
            }
        });
        frame.is_gone |= is_off || is_pushed || is_flat || clip || is_cut || is_squeezed;

        let has_size = sizes.iter().any(|name| get(name).is_some());
        self.out.is_unsure |= is_placed
            || is_moved && get("z-index").is_some_and(|z| z.starts_with('-'))
            || is_cutting && (has_size || is("white-space", "nowrap"))
            || !matches!(path, "none")
            || get("mask")
                .or(get("mask-image"))
                .or(get("-webkit-mask-image"))
                .is_some();
    }
}

/// The settings of an element. Later ones take the place of earlier ones, other than of those with
/// `!important`.
#[derive(Debug, Clone, Default)]
struct Style(HashMap<String, (String, bool)>);

/// Settings that decide whether somebody sees an element.
const SETTINGS: [&str; 34] = [
    "display",
    "visibility",
    "mso-hide",
    "content-visibility",
    "opacity",
    "font",
    "font-size",
    "color",
    "background",
    "background-color",
    "position",
    "left",
    "top",
    "right",
    "bottom",
    "text-indent",
    "margin-left",
    "margin-top",
    "overflow",
    "overflow-x",
    "overflow-y",
    "width",
    "height",
    "max-width",
    "max-height",
    "clip",
    "clip-path",
    "transform",
    "white-space",
    "z-index",
    "mask",
    "mask-image",
    "-webkit-mask-image",
    "content",
];

impl Style {
    fn add(&mut self, css: &str) {
        for (name, value) in css.split(';').filter_map(|setting| setting.split_once(':')) {
            let mut name = name.trim().to_ascii_lowercase();
            if name == "fill" {
                name = "color".to_string();
            }
            if !SETTINGS.contains(&name.as_str()) {
                continue;
            }
            let value: String = value.trim().chars().take(300).collect();
            let value = value.to_ascii_lowercase();
            let is_important = value.ends_with("!important") || value.ends_with("! important");
            if self
                .0
                .get(&name)
                .is_some_and(|(_, is_kept)| *is_kept && !is_important)
            {
                continue;
            }
            let value = value
                .split('!')
                .next()
                .unwrap_or_default()
                .trim()
                .to_string();
            // It says what the background is altogether.
            if name == "background" {
                self.0.remove("background-color");
            }
            self.0.insert(name, (value, is_important));
        }
    }

    fn add_all(&mut self, other: &Self) {
        for (name, (value, is_important)) in &other.0 {
            let is_kept = self
                .0
                .get(name)
                .is_some_and(|(_, is_kept)| *is_kept && !is_important);
            if !is_kept {
                self.0.insert(name.clone(), (value.clone(), *is_important));
            }
        }
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(|(value, _)| value.as_str())
    }

    fn may_hide(&self) -> bool {
        self.0.keys().any(|name| {
            !matches!(
                name.as_str(),
                "width"
                    | "font"
                    | "margin-left"
                    | "margin-top"
                    | "left"
                    | "top"
                    | "right"
                    | "bottom"
                    | "background"
                    | "background-color"
                    | "white-space"
                    | "content"
            )
        }) && (matches!(self.get("display"), Some("none"))
            || matches!(self.get("visibility"), Some("hidden" | "collapse"))
            || self.get("color").is_some()
            || self.get("opacity").is_some()
            || self.get("clip").is_some()
            || self
                .get("font-size")
                .and_then(|size| pixels(size, 16.0))
                .is_some_and(|size| size < 4.0))
    }
}

/// One element that a selector names, such as `p.note[lang]`.
#[derive(Debug, Clone, Default)]
struct Compound {
    name: String,
    id: String,
    classes: Vec<String>,
    /// The name, how to compare, and the value.
    attributes: Vec<(String, char, String)>,
    /// Whether the one before it is right around it, and not somewhere.
    is_child: bool,
}

impl Compound {
    fn fits(&self, frame: &Frame) -> bool {
        (self.name.is_empty() || self.name == "*" || self.name == frame.name)
            && (self.id.is_empty() || self.id == frame.id)
            && self
                .classes
                .iter()
                .all(|class| frame.classes.contains(class))
            && self.attributes.iter().all(|(name, how, wanted)| {
                let value = frame.attributes.iter().find(|(known, _)| known == name);
                value.is_some_and(|(_, value)| match how {
                    '=' => value == wanted,
                    '^' => value.starts_with(wanted),
                    '$' => value.ends_with(wanted),
                    '*' => value.contains(wanted),
                    '~' => value.split_whitespace().any(|word| word == wanted),
                    '|' => value.split('-').next() == Some(wanted),
                    _ => true,
                })
            })
    }
}

#[derive(Debug)]
struct RuleOf {
    /// The last one is the element itself.
    selector: Vec<Compound>,
    /// How much it says about which element, and its number.
    weight: (usize, usize, usize, usize),
    style: std::rc::Rc<Style>,
}

/// The rules of a page.
#[derive(Debug, Default)]
struct StyleSheet {
    /// By the ID, a class, or the kind of the element that they are for.
    rules: HashMap<String, Vec<RuleOf>>,
    count: usize,
    comparisons: usize,
    has_attributes: bool,
    is_unsure: bool,
    has_added_text: bool,
}

impl StyleSheet {
    fn of(source: &str) -> Self {
        /// What is in these is text, or only for programs.
        const NO_TAGS_IN: [&str; 8] = [
            "script", "textarea", "title", "template", "noscript", "xmp", "iframe", "noframes",
        ];
        let mut sheet = Self::default();
        let mut at = 0;
        while let Some(next) = source[at..].find('<') {
            at += next;
            let rest = &source[at..];
            if let Some(comment) = rest.strip_prefix("<!--") {
                at += comment.find("-->").map_or(rest.len(), |end| end + 7);
                continue;
            }
            let name: String = rest[1..]
                .chars()
                .take(10)
                .take_while(char::is_ascii_alphanumeric)
                .collect();
            let name = name.to_ascii_lowercase();
            if name != "style" && !NO_TAGS_IN.contains(&name.as_str()) {
                at += 1;
                continue;
            }
            let Some(tag) = parse_start_tag(source, at).filter(|tag| tag.end > at) else {
                at += 1;
                continue;
            };
            let start = tag.end;
            let close = format!("</{name}");
            at = find_ignoring_case(&source[start..], &close)
                .map_or(source.len(), |end| start + end);
            if name != "style" {
                continue;
            }
            let value = |name: &str| {
                decoded(attribute(&tag, name).unwrap_or_default()).to_ascii_lowercase()
            };
            let (media, kind) = (value("media"), value("type"));
            if !is_for_a_screen(&media) || !(kind.is_empty() || kind == "text/css") {
                continue;
            }
            let mut css = String::with_capacity(at - start);
            for (number, part) in source[start..at].split("/*").enumerate() {
                let part = if number == 0 {
                    Some(part)
                } else {
                    part.split_once("*/").map(|p| p.1)
                };
                css.push_str(part.unwrap_or_default());
            }
            sheet.read(&css.replace("<!--", " ").replace("-->", " "), 0);
        }
        sheet
    }

    fn read(&mut self, css: &str, depth: usize) {
        let mut rest = css;
        while let Some(open) = rest.find('{') {
            let (selectors, body) = (rest[..open].trim(), &rest[open + 1..]);
            // `@import "a.css";` has no block, and can come before the first rule.
            self.is_unsure |= selectors.contains("@import");
            let selectors = selectors.rsplit(';').next().unwrap_or_default().trim();
            let end = end_of_block(body);
            let block = &body[..end];
            rest = body.get(end + 1..).unwrap_or_default();
            let lower = selectors.to_ascii_lowercase();
            if let Some(media) = lower.strip_prefix("@media") {
                if is_for_a_screen(media) && depth < 8 {
                    self.read(block, depth + 1);
                }
                continue;
            }
            if lower.starts_with("@supports")
                || lower.starts_with("@layer")
                || lower.starts_with("@container")
            {
                if depth < 8 {
                    self.read(block, depth + 1);
                }
                continue;
            }
            if lower.starts_with('@') {
                continue;
            }
            // A rule can have rules in it.
            self.is_unsure |= block.contains('{');
            let mut style = Style::default();
            style.add(block);
            if style.0.is_empty() {
                continue;
            }
            let style = std::rc::Rc::new(style);
            for selector in lower.split(',') {
                self.add(selector.trim(), &style);
            }
        }
    }

    fn add(&mut self, selector: &str, style: &std::rc::Rc<Style>) {
        if let Some((_, kind)) = selector.split_once(':') {
            let kind = kind.trim_start_matches(':');
            if kind.starts_with("before") || kind.starts_with("after") {
                let content = style.get("content").unwrap_or_default();
                self.has_added_text |=
                    content.chars().any(char::is_alphanumeric) && !content.starts_with('\\');
                return;
            }
            // Only for a moment, or for links as they are at first.
            let is_passing = [
                "hover",
                "focus",
                "active",
                "visited",
                "target",
                "selection",
                "placeholder",
                "marker",
                "checked",
                "disabled",
            ];
            if is_passing.iter().any(|name| kind.starts_with(name)) {
                return;
            }
        }
        let Some(selector) = compounds(selector) else {
            self.is_unsure |= style.may_hide();
            return;
        };
        if self.count >= MOST_RULES {
            self.is_unsure = true;
            return;
        }
        self.count += 1;
        self.has_attributes |= selector.iter().any(|part| !part.attributes.is_empty());
        let Some(last) = selector.last() else { return };
        let key = match last {
            last if !last.id.is_empty() => format!("#{}", last.id),
            last if !last.classes.is_empty() => format!(".{}", last.classes[0]),
            last if !last.name.is_empty() => last.name.clone(),
            _ => "*".to_string(),
        };
        let weight = selector.iter().fold((0, 0, 0, self.count), |weight, part| {
            let is_named = !part.name.is_empty() && part.name != "*";
            (
                weight.0 + usize::from(!part.id.is_empty()),
                weight.1 + part.classes.len() + part.attributes.len(),
                weight.2 + usize::from(is_named),
                weight.3,
            )
        });
        self.rules.entry(key).or_default().push(RuleOf {
            selector,
            weight,
            style: std::rc::Rc::clone(style),
        });
    }

    /// What the rules say about an element in `around`.
    fn style_for(&mut self, frame: &Frame, around: &[Frame]) -> Style {
        let mut style = Style::default();
        if self.rules.is_empty() {
            return style;
        }
        let mut keys = vec!["*".to_string(), frame.name.clone()];
        let mut classes: Vec<&String> = frame.classes.iter().collect();
        classes.sort_unstable();
        classes.dedup();
        keys.extend(classes.into_iter().map(|class| format!(".{class}")));
        if !frame.id.is_empty() {
            keys.push(format!("#{}", frame.id));
        }
        let rules = keys.iter().filter_map(|key| self.rules.get(key)).flatten();
        let depth = around.len().min(FARTHEST);
        let mut fitting: Vec<&RuleOf> = Vec::new();
        for rule in rules {
            self.comparisons += if rule.selector.len() > 1 {
                1 + depth
            } else {
                1
            };
            if self.comparisons > MOST_COMPARISONS {
                self.is_unsure = true;
                break;
            }
            if is_fitting(&rule.selector, frame, around) {
                self.comparisons += SETTINGS.len();
                fitting.push(rule);
            }
        }
        fitting.sort_by_key(|rule| rule.weight);
        for rule in fitting {
            style.add_all(&rule.style);
        }
        style
    }
}

fn is_fitting(selector: &[Compound], frame: &Frame, around: &[Frame]) -> bool {
    let Some((last, outer)) = selector.split_last() else {
        return false;
    };
    if !last.fits(frame) {
        return false;
    }
    let mut ancestors = around.iter().rev().take(FARTHEST);
    let mut is_child = last.is_child;
    for part in outer.iter().rev() {
        let is_found = if is_child {
            ancestors.next().is_some_and(|frame| part.fits(frame))
        } else {
            ancestors.any(|frame| part.fits(frame))
        };
        if !is_found {
            return false;
        }
        is_child = part.is_child;
    }
    true
}

/// The parts of a selector. `None` if it has something that is not followed.
fn compounds(selector: &str) -> Option<Vec<Compound>> {
    // Spaces and signs within brackets are part of a value.
    let mut spaced = String::with_capacity(selector.len() + 8);
    let mut in_brackets = false;
    for c in selector.chars() {
        match c {
            '[' => in_brackets = true,
            ']' => in_brackets = false,
            '>' if !in_brackets => {
                spaced.push_str(" > ");
                continue;
            }
            c if in_brackets && c.is_whitespace() => {
                spaced.push('\0');
                continue;
            }
            _ => {}
        }
        spaced.push(c);
    }
    let mut all = Vec::new();
    let mut is_child = false;
    for part in spaced.split_whitespace() {
        if part == ">" {
            is_child = true;
            continue;
        }
        let mut compound = Compound {
            is_child: std::mem::take(&mut is_child),
            ..Compound::default()
        };
        let mut rest = part;
        while let Some(mark) = rest.chars().next() {
            if mark == '[' {
                let (inner, after) = rest[1..].split_once(']')?;
                let (name, value) = inner.split_once('=').unwrap_or((inner, ""));
                let how = name.chars().last().filter(|c| "^$*~|".contains(*c));
                let how = how.unwrap_or(if inner.contains('=') { '=' } else { ' ' });
                let name = name.trim_end_matches(['^', '$', '*', '~', '|']);
                let value = value.replace('\0', " ");
                let value = value
                    .trim()
                    .trim_end_matches(" i")
                    .trim_matches(['"', '\'']);
                compound.attributes.push((
                    name.trim_matches('\0').to_string(),
                    how,
                    value.to_string(),
                ));
                rest = after;
                continue;
            }
            let name = if matches!(mark, '.' | '#') {
                &rest[1..]
            } else {
                rest
            };
            let end = name.find(['.', '#', '[']).unwrap_or(name.len());
            let (name, after) = name.split_at(end);
            let is_name = |c: char| c.is_alphanumeric() || matches!(c, '-' | '_' | '*');
            if name.is_empty() || !name.chars().all(is_name) {
                return None;
            }
            match mark {
                '.' => compound.classes.push(name.to_string()),
                '#' => compound.id = name.to_string(),
                _ => compound.name = name.to_string(),
            }
            rest = after;
        }
        all.push(compound);
    }
    Some(all)
}

/// The value of an attribute, with what codes in it stand for.
fn decoded(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut rest = value.trim();
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        match character_reference(rest) {
            Some((letters, length)) => {
                out.extend(letters);
                rest = &rest[length..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out + rest
}

/// Whether a media rule is for a usual screen.
fn is_for_a_screen(media: &str) -> bool {
    const WIDTH: f32 = 1200.0;
    media.split(',').any(|query| {
        if query.contains("print") || query.contains("speech") || query.contains("prefers-") {
            return query.contains("not print");
        }
        let limits = query
            .split(['(', ')'])
            .filter_map(|part| part.split_once(':'));
        limits.into_iter().all(|(name, value)| {
            let Some(width) = pixels(value.trim(), 16.0) else {
                return true;
            };
            match name.trim() {
                "max-width" | "max-device-width" => width >= WIDTH,
                "min-width" | "min-device-width" => width <= WIDTH,
                "max-height" => width >= 800.0,
                "min-height" => width <= 800.0,
                _ => true,
            }
        })
    })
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
    let found = text.windows(wanted.len());
    found
        .into_iter()
        .position(|part| part.eq_ignore_ascii_case(wanted))
}

/// The number at the start of a value.
fn number(value: &str) -> Option<(f32, &str)> {
    let value = value.trim();
    let end = value.find(|c: char| !(c.is_ascii_digit() || matches!(c, '.' | '-' | '+')));
    let (digits, unit) = value.split_at(end.unwrap_or(value.len()));
    Some((digits.parse().ok()?, unit))
}

/// A number, or a percentage as a part of 1.
fn fraction(value: &str) -> Option<f32> {
    let (number, unit) = number(value)?;
    Some(if unit.starts_with('%') {
        number / 100.0
    } else {
        number
    })
}

/// A length in pixels. Those that depend on more than the size of the letters are left out.
fn pixels(value: &str, size: f32) -> Option<f32> {
    let (number, unit) = number(value)?;
    let factor = match unit {
        "" if number == 0.0 => 0.0,
        "px" => 1.0,
        "pt" => 4.0 / 3.0,
        "em" => size,
        "%" => size / 100.0,
        "rem" => 16.0,
        "ex" | "ch" => size / 2.0,
        "in" => 96.0,
        "cm" => 37.8,
        "mm" => 3.78,
        _ => return None,
    };
    Some(number * factor)
}

/// The colours of a gradient.
fn colours_in(value: &str) -> Vec<Rgb> {
    let inner = value.split_once('(').map_or(value, |(_, inner)| inner);
    let mut colours = Vec::new();
    let mut depth = 0;
    let stops = inner.split(|c: char| {
        depth += i32::from(c == '(') - i32::from(c == ')');
        c == ',' && depth == 0
    });
    for stop in stops {
        let stop = stop.trim();
        // `rgb(0, 0, 0) 40%` or `#000 40%`.
        let end = stop
            .find(')')
            .map_or_else(|| stop.find(' '), |end| Some(end + 1));
        let colour = colour_of(&stop[..end.unwrap_or(stop.len())]);
        colours.extend(colour.map(|(colour, _)| colour));
    }
    colours
}

/// A colour, and how much of what is behind it hides.
fn colour_of(value: &str) -> Option<(Rgb, f32)> {
    let value = value.trim();
    if value.is_empty() || value.len() > 60 {
        return None;
    }
    let grey = |light: f32| Some(([light; 3], 1.0));
    if let Some(list) = value.strip_prefix("rgb") {
        let list = list
            .trim_start_matches('a')
            .trim_start_matches('(')
            .trim_end_matches(')');
        let parts = list.split([',', ' ', '/']).filter(|part| !part.is_empty());
        let parts: Vec<f32> = parts
            .enumerate()
            .filter_map(|(at, part)| {
                let (number, unit) = number(part)?;
                let whole = if unit == "%" {
                    100.0
                } else if at < 3 {
                    255.0
                } else {
                    1.0
                };
                Some(number / whole)
            })
            .collect();
        let colour = [*parts.first()?, *parts.get(1)?, *parts.get(2)?];
        return Some((colour, parts.get(3).copied().unwrap_or(1.0)));
    }
    if let Some(list) = value.strip_prefix("hsl") {
        let list = list
            .trim_start_matches('a')
            .trim_start_matches('(')
            .trim_end_matches(')');
        let mut parts = list.split([',', ' ', '/']).filter(|part| !part.is_empty());
        let light = fraction(parts.nth(2)?)?;
        let opacity = parts.next().and_then(fraction).unwrap_or(1.0);
        return Some(([light; 3], opacity));
    }
    if let Some(digits) = value.strip_prefix('#') {
        if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let long: String = match digits.len() {
            3 | 4 => digits.chars().flat_map(|c| [c, c]).collect(),
            6 | 8 => digits.to_string(),
            _ => return None,
        };
        let part = |at: usize| {
            u8::from_str_radix(long.get(at..at + 2)?, 16)
                .ok()
                .map(|n| f32::from(n) / 255.0)
        };
        return Some(([part(0)?, part(2)?, part(4)?], part(6).unwrap_or(1.0)));
    }
    match value {
        "transparent" => Some(([1.0; 3], 0.0)),
        "white" => grey(1.0),
        "black" => grey(0.0),
        "red" => Some(([1.0, 0.0, 0.0], 1.0)),
        "yellow" => Some(([1.0, 1.0, 0.0], 1.0)),
        "inherit" | "initial" | "unset" | "currentcolor" | "none" | "canvastext" => None,
        name if name.bytes().all(|b| b.is_ascii_hexdigit()) && name.len() == 6 => {
            colour_of(&format!("#{name}"))
        }
        name => {
            let light = lightness(name)?;
            grey(f32::from(light) / 255.0)
        }
    }
}
