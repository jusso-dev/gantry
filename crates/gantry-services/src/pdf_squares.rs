//! Paints what a PDF page draws with filled rectangles. Programs that write invoices and letters
//! often draw QR codes that way, with one rectangle for each module or row of modules.

use image::{GrayImage, Luma};
use lopdf::content::Operation;

/// The three finder patterns of the smallest code alone take this many rows of modules.
const MIN_RECTANGLES: usize = 60;
const MAX_RECTANGLES: usize = 200_000;
const MAX_SIDE: f32 = 4000.0;

#[derive(Clone, Copy)]
struct Rectangle {
    left: f32,
    bottom: f32,
    right: f32,
    top: f32,
    shade: u8,
}

impl Rectangle {
    fn thickness(&self) -> f32 {
        (self.right - self.left).min(self.top - self.bottom)
    }
}

/// How a page is drawn at the moment.
#[derive(Clone, Copy)]
struct State {
    /// Scales, turns, and moves what is drawn.
    matrix: [f32; 6],
    fill: u8,
    stroke: u8,
    line_width: f32,
}

impl State {
    fn place(&self, (x, y): (f32, f32)) -> (f32, f32) {
        let [a, b, c, d, e, f] = self.matrix;
        (a * x + c * y + e, b * x + d * y + f)
    }

    fn rectangle(&self, from: (f32, f32), to: (f32, f32), shade: u8) -> Rectangle {
        let ((x0, y0), (x1, y1)) = (self.place(from), self.place(to));
        Rectangle {
            left: x0.min(x1),
            bottom: y0.min(y1),
            right: x0.max(x1),
            top: y0.max(y1),
            shade,
        }
    }
}

/// The part of a page that has many small rectangles, or `None` if there is none.
pub(crate) fn painted_squares(operations: &[Operation]) -> Option<GrayImage> {
    let rectangles = rectangles(operations);
    let dark = |r: &&Rectangle| r.shade < 128 && r.thickness() > 0.0;
    let mut sizes: Vec<f32> = rectangles
        .iter()
        .filter(dark)
        .map(Rectangle::thickness)
        .collect();
    if sizes.len() < MIN_RECTANGLES {
        return None;
    }
    sizes.sort_by(f32::total_cmp);
    // Rows of modules can be of any length, but they are all as thick as one.
    let module = sizes[sizes.len() / 2];
    let is_module = |r: &&Rectangle| dark(r) && (0.7..1.4).contains(&(r.thickness() / module));
    let modules: Vec<_> = rectangles.iter().filter(is_module).collect();
    if modules.len() < MIN_RECTANGLES {
        return None;
    }
    let edge = |pick: fn(&Rectangle) -> f32, better: fn(f32, f32) -> f32| {
        modules
            .iter()
            .map(|r| pick(r))
            .reduce(better)
            .unwrap_or(0.0)
    };
    // A code has an empty edge four modules wide.
    let margin = module * 5.0;
    let left = edge(|r| r.left, f32::min) - margin;
    let right = edge(|r| r.right, f32::max) + margin;
    let bottom = edge(|r| r.bottom, f32::min) - margin;
    let top = edge(|r| r.top, f32::max) + margin;
    let longest = (right - left).max(top - bottom);
    let scale = (4.0 / module).min(MAX_SIDE / longest);
    if !scale.is_finite() || scale * module < 1.5 {
        return None;
    }
    let size = |length: f32| ((length * scale).ceil() as u32).clamp(1, MAX_SIDE as u32);
    let (width, height) = (size(right - left), size(top - bottom));
    let mut picture = GrayImage::from_pixel(width, height, Luma([255]));
    for r in &rectangles {
        let across = |x: f32| (((x - left) * scale).round().max(0.0) as u32).min(width);
        // A page is measured from the bottom, and a picture from the top.
        let down = |y: f32| (((top - y) * scale).round().max(0.0) as u32).min(height);
        for y in down(r.top)..down(r.bottom) {
            for x in across(r.left)..across(r.right) {
                picture.put_pixel(x, y, Luma([r.shade]));
            }
        }
    }
    Some(picture)
}

fn rectangles(operations: &[Operation]) -> Vec<Rectangle> {
    let mut state = State {
        matrix: [1.0, 0.0, 0.0, 1.0, 0.0, 0.0],
        fill: 0,
        stroke: 0,
        line_width: 1.0,
    };
    let mut saved = Vec::new();
    // Rectangles, and corners of other shapes, that are drawn together.
    let mut path: Vec<((f32, f32), (f32, f32))> = Vec::new();
    let mut shapes: Vec<Vec<(f32, f32)>> = Vec::new();
    let mut out: Vec<Rectangle> = Vec::new();
    for operation in operations {
        let n: Vec<f32> = operation
            .operands
            .iter()
            .filter_map(|o| o.as_float().ok())
            .collect();
        match (operation.operator.as_str(), n.as_slice()) {
            ("q", _) if saved.len() < 256 => saved.push(state),
            ("Q", _) => state = saved.pop().unwrap_or(state),
            ("cm", &[a, b, c, d, e, f]) => {
                let [ma, mb, mc, md, me, mf] = state.matrix;
                state.matrix = [
                    a * ma + b * mc,
                    a * mb + b * md,
                    c * ma + d * mc,
                    c * mb + d * md,
                    e * ma + f * mc + me,
                    e * mb + f * md + mf,
                ];
            }
            ("w", &[width]) => state.line_width = width,
            ("g" | "rg" | "k" | "sc" | "scn", colour) => state.fill = shade(colour, state.fill),
            ("G" | "RG" | "K" | "SC" | "SCN", colour) => state.stroke = shade(colour, state.stroke),
            ("re", &[x, y, w, h]) => path.push(((x, y), (x + w, y + h))),
            ("m", &[x, y]) => shapes.push(vec![(x, y)]),
            ("l", &[x, y]) => {
                if let Some(shape) = shapes.last_mut() {
                    shape.push((x, y));
                }
            }
            // Curves are not part of a code that is made of squares.
            ("c" | "v" | "y", _) => {
                shapes.pop();
            }
            ("f" | "F" | "f*" | "B" | "B*" | "b" | "b*", _) => {
                path.extend(shapes.drain(..).filter_map(|shape| corners(&shape)));
                out.extend(
                    path.drain(..)
                        .map(|(a, b)| state.rectangle(a, b, state.fill)),
                );
            }
            ("S" | "s", _) => {
                path.clear();
                for shape in shapes.drain(..) {
                    for line in shape.windows(2) {
                        out.extend(thick_line(&state, line[0], line[1]));
                    }
                }
            }
            ("n", _) => {
                path.clear();
                shapes.clear();
            }
            _ => {}
        }
        if out.len() + path.len() + shapes.len() > MAX_RECTANGLES {
            break;
        }
    }
    out
}

/// Opposite corners of a shape, if it is a rectangle.
fn corners(shape: &[(f32, f32)]) -> Option<((f32, f32), (f32, f32))> {
    let (first, rest) = shape.split_first()?;
    let rest = rest.strip_suffix(&[*first]).unwrap_or(rest);
    let [second, third, fourth] = rest else {
        return None;
    };
    let is_level = |a: &(f32, f32), b: &(f32, f32)| a.0 == b.0 || a.1 == b.1;
    let is_rectangle = is_level(first, second)
        && is_level(second, third)
        && is_level(third, fourth)
        && is_level(fourth, first);
    is_rectangle.then_some((*first, *third))
}

/// A row of modules can be a line that is as thick as one.
fn thick_line(state: &State, from: (f32, f32), to: (f32, f32)) -> Option<Rectangle> {
    let half = state.line_width / 2.0;
    let (low, high) = if from.1 == to.1 {
        ((from.0, from.1 - half), (to.0, to.1 + half))
    } else if from.0 == to.0 {
        ((from.0 - half, from.1), (to.0 + half, to.1))
    } else {
        return None;
    };
    Some(state.rectangle(low, high, state.stroke))
}

/// How light a colour is. `before` is for patterns, which have no numbers.
fn shade(colour: &[f32], before: u8) -> u8 {
    let light = match *colour {
        [grey] => grey,
        [r, g, b] => r * 0.299 + g * 0.587 + b * 0.114,
        [c, m, y, k] => 1.0 - (c * 0.299 + m * 0.587 + y * 0.114 + k).min(1.0),
        _ => return before,
    };
    (light * 255.0).clamp(0.0, 255.0) as u8
}
