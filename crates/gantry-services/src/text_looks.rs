//! How letters look by the named styles of a document, as far as that decides whether anybody sees them.

use std::collections::HashMap;

use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion};

use crate::pdf_text::is_hard_to_see;
use crate::qr_codes::lightness;

/// Darker than this, white letters can be read on it.
const DARK: f32 = 0.8;
const MOST_PARENTS: usize = 16;

/// What a style, or a run of letters itself, says about the letters. `None` leaves it as it was.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub(crate) struct Look {
    pub(crate) is_marked_hidden: Option<bool>,
    /// From black, 0, to white, 1.
    pub(crate) lightness: Option<f32>,
    /// How high the letters are.
    pub(crate) points: Option<f32>,
    /// How light it is behind them.
    pub(crate) ground: Option<f32>,
}

impl Look {
    pub(crate) fn is_unseen(self) -> bool {
        const SMALLEST: f32 = 2.0;
        let points = self.points.unwrap_or(12.0);
        let is_on_dark = self.ground.is_some_and(|ground| ground < DARK);
        self.is_marked_hidden == Some(true)
            || points <= SMALLEST
            || !is_on_dark && is_hard_to_see(self.lightness.unwrap_or(0.0), points)
    }

    /// With what `closer` says instead, where it says something.
    #[must_use]
    pub(crate) fn then(self, closer: Self) -> Self {
        Self {
            is_marked_hidden: closer.is_marked_hidden.or(self.is_marked_hidden),
            lightness: closer.lightness.or(self.lightness),
            points: closer.points.or(self.points),
            ground: closer.ground.or(self.ground),
        }
    }

    /// Take in a setting of Word or PowerPoint, which has an element for each.
    pub(crate) fn follow(&mut self, setting: &BytesStart) {
        let value = |name| value_of(setting, name);
        let number = |name| value(name).and_then(|v| v.parse::<f32>().ok());
        match setting.local_name().as_ref() {
            "vanish" => {
                let is_off = matches!(value("val").as_deref(), Some("0" | "false" | "off"));
                self.is_marked_hidden = Some(!is_off);
            }
            // PowerPoint has an element for a colour, and one for a colour of the theme.
            "color" | "srgbClr" => self.lightness = Some(light(value("val")).unwrap_or(0.0)),
            // As a rule, that is the background.
            "schemeClr" if value("val").as_deref() == Some("bg1") => self.lightness = Some(1.0),
            "shd" => self.ground = light(value("fill")).or(self.ground),
            "highlight" => self.ground = light(value("val")).or(self.ground),
            "sz" => self.points = number("val").map(|half| half / 2.0),
            "rPr" => {
                self.points = number("sz")
                    .map(|hundredth| hundredth / 100.0)
                    .or(self.points)
            }
            _ => {}
        }
    }

    /// Take in a setting of the letters of Excel.
    pub(crate) fn follow_excel(&mut self, setting: &BytesStart) {
        match setting.local_name().as_ref() {
            "color" => self.lightness = excel_colour(setting),
            "sz" => self.points = value_of(setting, "val").and_then(|v| v.parse().ok()),
            _ => {}
        }
    }

    /// With what Excel paints behind them.
    #[must_use]
    pub(crate) fn on(self, ground: Option<f32>) -> Self {
        Self { ground, ..self }
    }

    pub(crate) fn hidden() -> Self {
        Self {
            is_marked_hidden: Some(true),
            ..Self::default()
        }
    }

    /// Take in what a shape is filled with. Colours of the theme count as dark, other than the one that
    /// is the background as a rule.
    fn fill(&mut self, setting: &BytesStart) {
        let value = value_of(setting, "val");
        match setting.local_name().as_ref() {
            "noFill" => self.ground = Some(1.0),
            "srgbClr" => self.ground = light(value),
            "schemeClr" => {
                let is_light = matches!(value.as_deref(), Some("bg1" | "lt1" | "bg2" | "lt2"));
                self.ground = Some(if is_light { 1.0 } else { 0.0 });
            }
            // What is behind shines through.
            "alpha"
                if value
                    .and_then(|v| v.parse::<u32>().ok())
                    .is_some_and(|v| v < 50_000) =>
            {
                self.ground = Some(1.0);
            }
            _ => {}
        }
    }

    /// The settings of OpenDocument, which are attributes of one element.
    fn of_text_properties(element: &BytesStart) -> Self {
        let value = |name| value_of(element, name);
        let size = value("font-size").filter(|size| size.ends_with("pt"));
        Self {
            is_marked_hidden: value("display").map(|display| display == "none"),
            lightness: light(value("color")),
            points: size.and_then(|size| size.trim_end_matches("pt").parse().ok()),
            ground: light(value("background-color").filter(|c| c != "transparent")),
        }
    }
}

fn light(colour: Option<String>) -> Option<f32> {
    let colour = colour?;
    // Excel has two digits in front for how much shines through.
    let is_with_alpha = colour.len() == 8 && colour.bytes().all(|b| b.is_ascii_hexdigit());
    let light = lightness(if is_with_alpha { &colour[2..] } else { &colour })?;
    Some(f32::from(light) / 255.0)
}

/// How light a colour of Excel is. The first of the theme, and two of the old palette, are white.
pub(crate) fn excel_colour(setting: &BytesStart) -> Option<f32> {
    let is_white = match (value_of(setting, "theme"), value_of(setting, "indexed")) {
        (Some(theme), _) => theme == "0",
        (None, Some(index)) => matches!(index.as_str(), "1" | "9"),
        (None, None) => return light(value_of(setting, "rgb")),
    };
    Some(if is_white { 1.0 } else { 0.0 })
}

/// The value of an attribute, whatever its prefix.
pub(crate) fn value_of(element: &BytesStart, name: &str) -> Option<String> {
    element.attributes().flatten().find_map(|a| {
        let is_wanted = a.key.local_name().as_ref() == name;
        let value = a.normalized_value(XmlVersion::default()).ok();
        value.filter(|_| is_wanted).map(|v| v.into_owned())
    })
}

/// The styles of a document by name.
#[derive(Debug, Default)]
pub(crate) struct Styles(HashMap<String, (Look, Option<String>)>);

impl Styles {
    /// The styles of a document, of which `part` gives a part by its name.
    pub(crate) fn of(mut part: impl FnMut(&str) -> Option<String>) -> Self {
        let mut styles = Self::default();
        // An OpenDocument file has more of them in the part with the text.
        for name in ["word/styles.xml", "styles.xml", "content.xml"] {
            if let Some(xml) = part(name) {
                styles.read(&xml);
            }
        }
        styles
    }

    /// Take in the styles of a part of a Word or OpenDocument file.
    pub(crate) fn read(&mut self, xml: &str) {
        let mut reader = Reader::from_str(xml);
        let mut style: Option<(String, Look, Option<String>)> = None;
        let mut in_letters = false;
        loop {
            let (event, is_empty) = match reader.read_event() {
                Ok(Event::Start(e)) => (e, false),
                Ok(Event::Empty(e)) => (e, true),
                Ok(Event::End(e)) => {
                    match e.local_name().as_ref() {
                        "rPr" => in_letters = false,
                        "style" => {
                            if let Some((name, look, parent)) = style.take() {
                                self.0.insert(name, (look, parent));
                            }
                        }
                        _ => {}
                    }
                    continue;
                }
                Ok(Event::Eof) | Err(_) => return,
                _ => continue,
            };
            let name = event.local_name();
            if name.as_ref() == "style" {
                let id = value_of(&event, "styleId").or_else(|| value_of(&event, "name"));
                let parent = value_of(&event, "parent-style-name");
                style = id
                    .filter(|_| !is_empty)
                    .map(|id| (id, Look::default(), parent));
                in_letters = false;
                continue;
            }
            let Some((_, look, parent)) = &mut style else {
                continue;
            };
            match name.as_ref() {
                "basedOn" => *parent = value_of(&event, "val"),
                "rPr" => in_letters = !is_empty,
                "text-properties" => *look = look.then(Look::of_text_properties(&event)),
                "paragraph-properties" | "table-cell-properties" => {
                    let ground = value_of(&event, "background-color");
                    look.ground = light(ground.filter(|c| c != "transparent")).or(look.ground);
                }
                _ if in_letters => look.follow(&event),
                // A paragraph can stand on a colour too.
                "shd" => look.follow(&event),
                _ => {}
            }
        }
    }

    /// How letters with a style look, with what they have from the styles that it is based on.
    pub(crate) fn look(&self, name: &str) -> Look {
        let mut chain = Vec::new();
        let mut next = Some(name);
        while let Some((look, parent)) = next.and_then(|name| self.0.get(name)) {
            chain.push(*look);
            next = parent.as_deref().filter(|_| chain.len() < MOST_PARENTS);
        }
        let farthest_first = chain.into_iter().rev();
        farthest_first.fold(Look::default(), Look::then)
    }
}

/// Everything that a run of letters is in, while a part of a document is read from the start.
pub(crate) struct Surroundings<'a> {
    styles: &'a Styles,
    /// Tables, cells, shapes, paragraphs, and passages, each with what it has from those around it.
    outer: Vec<Look>,
    runs: Vec<Look>,
    /// How deep the reader is in the settings of a run, and of something else.
    in_run_settings: bool,
    in_shape_settings: bool,
    in_paragraph_settings: bool,
    /// In settings that are not about the letters, such as the line around them.
    aside: usize,
}

impl<'a> Surroundings<'a> {
    pub(crate) fn new(styles: &'a Styles) -> Self {
        Self {
            styles,
            outer: Vec::new(),
            runs: Vec::new(),
            in_run_settings: false,
            in_shape_settings: false,
            in_paragraph_settings: false,
            aside: 0,
        }
    }

    /// How letters look at this place.
    pub(crate) fn look(&self) -> Look {
        let run = self.runs.last().copied().unwrap_or_default();
        self.top().then(run)
    }

    fn top(&self) -> Look {
        self.outer.last().copied().unwrap_or_default()
    }

    fn named(&self, element: &BytesStart, attribute: &str) -> Look {
        let name = value_of(element, attribute);
        name.map_or(Look::default(), |name| self.styles.look(&name))
    }

    /// Go into an element.
    pub(crate) fn enter(&mut self, e: &BytesStart) {
        match e.local_name().as_ref() {
            // Letters in these stand on what is behind them, and have nothing else from it.
            "tbl" | "tc" | "table" | "table-cell" | "sp" | "wsp" | "cSld" => {
                let ground = self.top().ground;
                let own = self.named(e, "style-name");
                let behind = Look {
                    ground,
                    ..Look::default()
                };
                self.outer.push(behind.then(own));
            }
            "p" | "h" | "span" | "a" => self
                .outer
                .push(self.top().then(self.named(e, "style-name"))),
            "r" | "fld" => self.runs.push(Look::default()),
            "pPr" => self.in_paragraph_settings = true,
            "spPr" | "bgPr" | "tcPr" => self.in_shape_settings = true,
            name if ASIDE.contains(&name) => self.aside += 1,
            // Those are only about the mark at the end of the paragraph.
            "rPr" if self.in_paragraph_settings => self.aside += 1,
            "rPr" => {
                self.in_run_settings = true;
                self.set(e);
            }
            _ => self.set(e),
        }
    }

    /// Go past an element without content.
    pub(crate) fn pass(&mut self, e: &BytesStart) {
        match e.local_name().as_ref() {
            "rPr" if !self.in_paragraph_settings => {
                self.in_run_settings = true;
                self.set(e);
                self.in_run_settings = false;
            }
            _ => self.set(e),
        }
    }

    pub(crate) fn leave(&mut self, name: &str) {
        match name {
            "tbl" | "tc" | "table" | "table-cell" | "sp" | "wsp" | "cSld" | "p" | "h" | "span"
            | "a" => drop(self.outer.pop()),
            "r" | "fld" => drop(self.runs.pop()),
            "pPr" => self.in_paragraph_settings = false,
            "spPr" | "bgPr" | "tcPr" => self.in_shape_settings = false,
            name if ASIDE.contains(&name) => self.aside = self.aside.saturating_sub(1),
            "rPr" if self.in_paragraph_settings => self.aside = self.aside.saturating_sub(1),
            "rPr" => self.in_run_settings = false,
            _ => {}
        }
    }

    fn set(&mut self, e: &BytesStart) {
        if self.aside > 0 {
            return;
        }
        let name = e.local_name();
        let (Some(outer), run) = (self.outer.last_mut(), self.runs.last_mut()) else {
            return;
        };
        match name.as_ref() {
            "rStyle" | "pStyle" => {
                let style = value_of(e, "val").map(|name| self.styles.look(&name));
                let into = if name.as_ref() == "rStyle" {
                    run
                } else {
                    Some(outer)
                };
                if let (Some(into), Some(style)) = (into, style) {
                    *into = into.then(style);
                }
            }
            _ if self.in_run_settings => {
                if let Some(run) = run {
                    run.follow(e);
                }
            }
            // Only for shapes that say nothing themselves, which comes before.
            "fillRef" if outer.ground.is_none() && value_of(e, "idx").as_deref() != Some("0") => {
                outer.ground = Some(0.0);
            }
            "shd" => outer.follow(e),
            _ if self.in_shape_settings => outer.fill(e),
            _ => {}
        }
    }
}

/// Settings with colours that are not those of the letters, nor what they stand on.
const ASIDE: [&str; 9] = [
    "ln",
    "lnL",
    "lnR",
    "lnT",
    "lnB",
    "effectLst",
    "highlight",
    "uFill",
    "uLn",
];
