//! Reads the rectangles that an SVG drawing is made of, in the form in which a PDF page has them.

use lopdf::content::Operation;
use lopdf::Object;

use crate::cdr::{parse_start_tag, ParsedStartTag};
use crate::qr_codes::{attribute, lightness};

const MAX_OPERATIONS: usize = 1_000_000;

/// The rectangles, paths, and lines of all drawings in a file or web page. Transformations are left
/// out: programs that draw codes use one for the whole code, if any.
pub(crate) fn operations(source: &str) -> Vec<Operation> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(next) = source[at..].find('<') {
        at += next;
        let Some(tag) = parse_start_tag(source, at) else {
            at += 1;
            continue;
        };
        at = tag.end.max(at + 1);
        match tag.local_name.as_str() {
            "rect" => {
                let number = |name| length(setting(&tag, name));
                let (x, y) = (number("x").unwrap_or(0.0), number("y").unwrap_or(0.0));
                if let (Some(w), Some(h)) = (number("width"), number("height")) {
                    // A page is measured from the bottom, and a drawing from the top.
                    add(&mut out, "re", &[x, -y - h, w, h]);
                    paint(&tag, &mut out);
                }
            }
            "path" => {
                if let Some(d) = attribute(&tag, "d") {
                    add_path(d, &mut out);
                    paint(&tag, &mut out);
                }
            }
            _ => {}
        }
        if out.len() > MAX_OPERATIONS {
            break;
        }
    }
    out
}

fn add(out: &mut Vec<Operation>, operator: &str, numbers: &[f32]) {
    let operands = numbers
        .iter()
        .map(|n| Object::Real(f64::from(*n)))
        .collect();
    out.push(Operation::new(operator, operands));
}

/// A setting of a shape, which can be in its style.
fn setting<'a>(tag: &ParsedStartTag<'a>, name: &str) -> Option<&'a str> {
    let style = attribute(tag, "style").unwrap_or_default();
    let in_style = style.split(';').find_map(|rule| {
        let (key, value) = rule.split_once(':')?;
        key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
    });
    in_style.or_else(|| attribute(tag, name))
}

fn length(text: Option<&str>) -> Option<f32> {
    let text = text?.trim();
    text.trim_end_matches(|c: char| c.is_ascii_alphabetic() || c == '%')
        .parse()
        .ok()
}

fn paint(tag: &ParsedStartTag, out: &mut Vec<Operation>) {
    let shade = |name| {
        setting(tag, name)
            .filter(|c| *c != "none")
            .and_then(lightness)
    };
    let has_fill = setting(tag, "fill") != Some("none");
    if let (Some(stroke), false) = (shade("stroke"), has_fill) {
        add(out, "G", &[f32::from(stroke) / 255.0]);
        add(
            out,
            "w",
            &[length(setting(tag, "stroke-width")).unwrap_or(1.0)],
        );
        add(out, "S", &[]);
    } else if has_fill {
        add(out, "g", &[f32::from(shade("fill").unwrap_or(0)) / 255.0]);
        add(out, "f", &[]);
    } else {
        add(out, "n", &[]);
    }
}

fn add_path(d: &str, out: &mut Vec<Operation>) {
    let (mut x, mut y) = (0.0f32, 0.0f32);
    let mut start = (0.0, 0.0);
    let mut command = ' ';
    let mut numbers = Numbers(d);
    loop {
        if let Some(next) = numbers.command() {
            command = next;
            if matches!(command, 'z' | 'Z') {
                (x, y) = start;
                continue;
            }
        }
        let is_relative = command.is_ascii_lowercase();
        let from = if is_relative { (x, y) } else { (0.0, 0.0) };
        let mut next = || numbers.number();
        match command.to_ascii_uppercase() {
            'M' => {
                let (Some(dx), Some(dy)) = (next(), next()) else {
                    return;
                };
                (x, y) = (from.0 + dx, from.1 + dy);
                start = (x, y);
                add(out, "m", &[x, -y]);
                // More pairs after the first are lines.
                command = if is_relative { 'l' } else { 'L' };
                continue;
            }
            'L' => {
                let (Some(dx), Some(dy)) = (next(), next()) else {
                    return;
                };
                (x, y) = (from.0 + dx, from.1 + dy);
            }
            'H' => match next() {
                Some(dx) => x = from.0 + dx,
                None => return,
            },
            'V' => match next() {
                Some(dy) => y = from.1 + dy,
                None => return,
            },
            // Curves are not part of a code that is made of squares.
            _ => {
                add(out, "c", &[]);
                return;
            }
        }
        add(out, "l", &[x, -y]);
        if out.len() > MAX_OPERATIONS {
            return;
        }
    }
}

/// The commands and numbers of a path, which can follow each other without a space.
struct Numbers<'a>(&'a str);

impl Numbers<'_> {
    fn skip_separators(&mut self) {
        self.0 = self
            .0
            .trim_start_matches(|c: char| c.is_ascii_whitespace() || c == ',');
    }

    fn command(&mut self) -> Option<char> {
        self.skip_separators();
        let c = self.0.chars().next().filter(char::is_ascii_alphabetic)?;
        self.0 = &self.0[1..];
        Some(c)
    }

    fn number(&mut self) -> Option<f32> {
        self.skip_separators();
        let (mut has_point, mut has_exponent) = (false, false);
        let mut before = ' ';
        let end = self.0.find(|c: char| {
            let belongs = match c {
                '0'..='9' => true,
                '+' | '-' => matches!(before, ' ' | 'e' | 'E'),
                '.' => !std::mem::replace(&mut has_point, true) && !has_exponent,
                'e' | 'E' => !std::mem::replace(&mut has_exponent, true),
                _ => false,
            };
            before = c;
            !belongs
        });
        let (number, rest) = self.0.split_at(end.unwrap_or(self.0.len()));
        self.0 = rest;
        number.parse().ok()
    }
}
