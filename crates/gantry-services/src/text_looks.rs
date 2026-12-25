//! How letters look by the named styles of a document, as far as that decides whether anybody sees them.

use std::collections::HashMap;

use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion};

use crate::qr_codes::lightness;

/// A colour of the theme that is not known. Black and white letters can both be read on most of them.
const SOMEHOW_DARK: f32 = 0.4;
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
        let ground = self.ground.unwrap_or(1.0);
        let contrast = (ground - self.lightness.unwrap_or(0.0)).abs();
        self.is_marked_hidden == Some(true)
            || points <= SMALLEST
            || contrast < 0.05
            || contrast < 0.4 && points < 6.0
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
        let part = |name| number(name).map(|n| n / 100_000.0);
        match setting.local_name().as_ref() {
            "vanish" => {
                let is_off = matches!(value("val").as_deref(), Some("0" | "false" | "off"));
                self.is_marked_hidden = Some(!is_off);
            }
            "color" => {
                // The colour can be one of the theme, with more black or white in it.
                let is_white = matches!(
                    value("themeColor").as_deref(),
                    Some("background1" | "light1")
                );
                let shade = |name| {
                    u8::from_str_radix(&value(name)?, 16)
                        .ok()
                        .map(|n| f32::from(n) / 255.0)
                };
                let of_theme =
                    if is_white { 1.0 } else { 0.0 } * shade("themeShade").unwrap_or(1.0);
                self.lightness = Some(light(value("val")).unwrap_or(of_theme));
            }
            // PowerPoint has an element for a colour, and one for a colour of the theme.
            "srgbClr" => self.lightness = Some(light(value("val")).unwrap_or(0.0)),
            "schemeClr" => {
                let is_white = matches!(value("val").as_deref(), Some("bg1" | "lt1"));
                self.lightness = Some(if is_white { 1.0 } else { 0.0 });
            }
            "lumMod" | "shade" => {
                let factor = part("val").unwrap_or(1.0);
                self.lightness = self.lightness.map(|light| light * factor);
            }
            "lumOff" => {
                let more = part("val").unwrap_or(0.0);
                self.lightness = self.lightness.map(|light| (light + more).min(1.0));
            }
            // Letters that are not filled, or can be seen through. Word counts that the other way.
            "noFill" => self.is_marked_hidden = Some(true),
            "alpha" => {
                let share = part("val").unwrap_or(1.0);
                let is_words = setting.name().as_ref().starts_with("w14");
                let solid = if is_words { 1.0 - share } else { share };
                if solid < 0.1 {
                    self.is_marked_hidden = Some(true);
                }
            }
            // Squeezed until nothing is left.
            "w" if number("val").is_some_and(|percent| percent < 10.0) => {
                self.is_marked_hidden = Some(true);
            }
            "shd" => self.ground = light(value("fill")).or(self.ground),
            "highlight" => self.ground = light(value("val")).or(self.ground),
            "sz" => self.points = number("val").map(|half| half / 2.0),
            "rPr" => {
                self.points = number("sz")
                    .map(|hundredth| hundredth / 100.0)
                    .or(self.points);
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
                self.ground = Some(if is_light { 1.0 } else { SOMEHOW_DARK });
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
        let opacity = value("opacity").and_then(|o| o.trim_end_matches('%').parse::<f32>().ok());
        let is_clear = opacity.is_some_and(|percent| percent < 10.0);
        let display = value("display").map(|display| display == "none");
        Self {
            is_marked_hidden: if is_clear { Some(true) } else { display },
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
    let light = if is_white { 1.0 } else { 0.0 };
    // More black in it, below zero, or more white.
    let tint = value_of(setting, "tint").and_then(|t| t.parse::<f32>().ok());
    Some(match tint.unwrap_or(0.0) {
        tint if tint < 0.0 => light * (1.0 + tint),
        tint => light + (1.0 - light) * tint,
    })
}

/// The value of an attribute, whatever its prefix.
pub(crate) fn value_of(element: &BytesStart, name: &str) -> Option<String> {
    element.attributes().flatten().find_map(|a| {
        let is_wanted = a.key.local_name().as_ref() == name;
        let value = a.normalized_value(XmlVersion::default()).ok();
        value.filter(|_| is_wanted).map(|v| v.into_owned())
    })
}

/// The styles of a document, and what else its text looks like by itself.
#[derive(Debug, Default)]
pub(crate) struct Styles {
    by_name: HashMap<String, (Look, Option<String>)>,
    /// What all letters of a Word file have, and the style of paragraphs that name none.
    letters: Look,
    paragraph: Option<String>,
    is_word: bool,
    /// Whether a style of paragraphs numbers them.
    pub(crate) has_numbers: bool,
    /// How the first row of a table with a style looks.
    headings: HashMap<String, Look>,
    /// How large a slide is, and what it is painted with.
    pub(crate) slide: Option<(f32, f32)>,
    pub(crate) ground: Option<f32>,
}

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
        let mut in_defaults = false;
        // How some rows or columns look, and whether that is the first row.
        let mut some_rows: Option<(bool, Look)> = None;
        loop {
            let (event, is_empty) = match reader.read_event() {
                Ok(Event::Start(e)) => (e, false),
                Ok(Event::Empty(e)) => (e, true),
                Ok(Event::End(e)) => {
                    match e.local_name().as_ref() {
                        "rPr" => in_letters = false,
                        "rPrDefault" => in_defaults = false,
                        "tblStylePr" => {
                            let heading = some_rows.take().filter(|(is_heading, _)| *is_heading);
                            if let (Some((_, look)), Some((id, ..))) = (heading, &style) {
                                self.headings.insert(id.clone(), look);
                            }
                        }
                        "style" => {
                            if let Some((name, look, parent)) = style.take() {
                                self.by_name.insert(name, (look, parent));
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
                let is_usual = matches!(value_of(&event, "default").as_deref(), Some("1" | "true"));
                if is_usual && value_of(&event, "type").as_deref() == Some("paragraph") {
                    self.paragraph.clone_from(&id);
                    self.is_word = true;
                }
                style = id
                    .filter(|_| !is_empty)
                    .map(|id| (id, Look::default(), parent));
                in_letters = false;
                continue;
            }
            let Some((_, look, parent)) = &mut style else {
                match name.as_ref() {
                    "rPrDefault" => {
                        in_defaults = !is_empty;
                        self.is_word = true;
                    }
                    _ if in_defaults => self.letters.follow(&event),
                    _ => {}
                }
                continue;
            };
            match name.as_ref() {
                "basedOn" => *parent = value_of(&event, "val"),
                "numPr" => self.has_numbers = true,
                "rPr" => in_letters = !is_empty,
                "text-properties" => *look = look.then(Look::of_text_properties(&event)),
                "paragraph-properties" | "table-cell-properties" => {
                    let ground = value_of(&event, "background-color");
                    look.ground = light(ground.filter(|c| c != "transparent")).or(look.ground);
                }
                "drawing-page-properties" => {
                    let visibility = value_of(&event, "visibility");
                    look.is_marked_hidden =
                        visibility.map(|v| v == "hidden").or(look.is_marked_hidden);
                }
                "tblStylePr" if !is_empty => {
                    let is_heading = value_of(&event, "type").as_deref() == Some("firstRow");
                    some_rows = Some((is_heading, Look::default()));
                }
                "shd" if some_rows.is_some() => {
                    if let Some((_, look)) = &mut some_rows {
                        look.follow(&event);
                    }
                }
                _ if in_letters && some_rows.is_some() => {
                    if let Some((_, look)) = &mut some_rows {
                        look.follow(&event);
                    }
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
        while let Some((look, parent)) = next.and_then(|name| self.by_name.get(name)) {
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
    /// How the next row of each table looks, if it is the heading.
    headings: Vec<Option<Look>>,
    /// Groups of shapes, which have places of their own, and the place of the shape.
    groups: usize,
    place: Option<(f32, f32)>,
}

/// Letters in these stand on what is behind them, and have nothing else from it.
const CONTAINERS: [&str; 18] = [
    "tbl",
    "tr",
    "tc",
    "table",
    "table-row",
    "table-cell",
    "sp",
    "wsp",
    "pic",
    "grpSp",
    "graphicFrame",
    "cxnSp",
    "inline",
    "anchor",
    "cSld",
    "section",
    "page",
    "notes",
];
const PASSAGES: [&str; 5] = ["p", "h", "span", "a", "hidden-text"];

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
            headings: Vec::new(),
            groups: 0,
            place: None,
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
            name if CONTAINERS.contains(&name) => {
                let behind = match name {
                    // A cell has what the row says about letters.
                    "tc" => self.top(),
                    _ => Look {
                        ground: self.top().ground,
                        is_marked_hidden: self.top().is_marked_hidden,
                        ..Look::default()
                    },
                };
                let mut look = behind.then(self.named(e, "style-name"));
                match name {
                    "cSld" => look.ground = look.ground.or(self.styles.ground),
                    "tbl" => self.headings.push(None),
                    "tr" => {
                        let heading = self.headings.last_mut().and_then(Option::take);
                        look = look.then(heading.unwrap_or_default());
                    }
                    "grpSp" => self.groups += 1,
                    _ => {}
                }
                let is = |name, wanted: &[&str]| {
                    value_of(e, name).is_some_and(|value| wanted.contains(&value.as_str()))
                };
                let is_hidden = name == "notes"
                    || is("display", &["none"])
                    || is("visibility", &["collapse", "filter"]);
                if is_hidden {
                    look.is_marked_hidden = Some(true);
                }
                self.outer.push(look);
            }
            name if PASSAGES.contains(&name) => {
                let mut look = self.top();
                match name {
                    "p" if self.styles.is_word => {
                        let style = self.styles.paragraph.as_deref().unwrap_or_default();
                        // What all letters have counts less than what the table says.
                        look = self.styles.letters.then(look).then(self.styles.look(style));
                    }
                    _ => look = look.then(self.named(e, "style-name")),
                }
                if value_of(e, "is-hidden").as_deref() == Some("true") {
                    look.is_marked_hidden = Some(true);
                }
                self.outer.push(look);
            }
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
            name if CONTAINERS.contains(&name) => {
                match name {
                    "tbl" => drop(self.headings.pop()),
                    "grpSp" => self.groups = self.groups.saturating_sub(1),
                    _ => {}
                }
                self.outer.pop();
            }
            name if PASSAGES.contains(&name) => drop(self.outer.pop()),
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
        let around = self.outer.len().checked_sub(2).map(|at| self.outer[at]);
        let (Some(outer), run) = (self.outer.last_mut(), self.runs.last_mut()) else {
            return;
        };
        let number = |name| value_of(e, name).and_then(|v| v.parse::<f32>().ok());
        let is_on = |name| matches!(value_of(e, name).as_deref(), Some("1" | "true"));
        match e.local_name().as_ref() {
            "rStyle" => {
                let style = value_of(e, "val").map(|name| self.styles.look(&name));
                if let (Some(run), Some(style)) = (run, style) {
                    *run = run.then(style);
                }
            }
            // In place of the style that paragraphs have if they name none.
            "pStyle" => {
                let style = value_of(e, "val").map(|name| self.styles.look(&name));
                let letters = self.styles.letters.then(around.unwrap_or_default());
                *outer = letters.then(style.unwrap_or_default());
            }
            "tblStyle" => {
                let style = value_of(e, "val").unwrap_or_default();
                outer.ground = outer.ground.or(self.styles.look(&style).ground);
                if let Some(heading) = self.headings.last_mut() {
                    *heading = self.styles.headings.get(&style).copied();
                }
            }
            _ if self.in_run_settings => {
                if let Some(run) = run {
                    run.follow(e);
                }
            }
            "docPr" | "cNvPr" if is_on("hidden") => outer.is_marked_hidden = Some(true),
            "hidden-paragraph" if is_on("is-hidden") => outer.is_marked_hidden = Some(true),
            // A line or a row that is too low for any letter.
            "spacing" if value_of(e, "lineRule").as_deref() == Some("exact") => {
                if number("line").is_some_and(|height| height < 60.0) {
                    outer.is_marked_hidden = Some(true);
                }
            }
            "trHeight" if value_of(e, "hRule").as_deref() == Some("exact") => {
                if number("val").is_some_and(|height| height < 60.0) {
                    outer.is_marked_hidden = Some(true);
                }
            }
            "off" if self.groups == 0 => self.place = number("x").zip(number("y")),
            "ext" if self.place.is_some() => {
                let (x, y) = self.place.take().unwrap_or_default();
                let (width, height) = (number("cx").unwrap_or(0.0), number("cy").unwrap_or(0.0));
                if let Some((right, bottom)) = self.styles.slide {
                    let is_off = x >= right || y >= bottom || x + width <= 0.0 || y + height <= 0.0;
                    if is_off {
                        outer.is_marked_hidden = Some(true);
                    }
                }
            }
            // Only for shapes that say nothing themselves, which comes before.
            "fillRef" if outer.ground.is_none() && value_of(e, "idx").as_deref() != Some("0") => {
                outer.ground = Some(SOMEHOW_DARK);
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
