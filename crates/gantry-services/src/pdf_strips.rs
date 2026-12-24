//! Scanned pages that a PDF holds as strips, one under the other.
//!
//! Some scanners store a page as dozens of pictures, a few lines of dots high each. A cut goes
//! through the letters, so none of it can be read until the strips are put together.

use lopdf::content::Content;
use lopdf::{Dictionary, Document, Object, ObjectId};

/// The drawing instructions of a scanned page are short.
const MAX_CONTENT_BYTES: usize = 1 << 20;
/// Each is compared to every other one on the page.
const MAX_PICTURES: usize = 2000;

/// How a point in a picture is placed on the page: `x` and `y` across and up, and then the origin.
type Matrix = [f32; 6];

fn combined(inner: Matrix, outer: Matrix) -> Matrix {
    let [a, b, c, d, e, f] = inner;
    let [p, q, r, s, t, u] = outer;
    [
        a * p + b * r,
        a * q + b * s,
        c * p + d * r,
        c * q + d * s,
        e * p + f * r + t,
        e * q + f * s + u,
    ]
}

/// The pictures of each page that is cut into strips, from top to bottom.
pub(crate) fn strips(doc: &Document) -> Vec<Vec<ObjectId>> {
    doc.page_iter()
        .flat_map(|page| stacked(&placed_pictures(doc, page).unwrap_or_default()))
        .collect()
}

/// The pictures on a page, and where each is.
fn placed_pictures(doc: &Document, page: ObjectId) -> Option<Vec<(ObjectId, Matrix)>> {
    let pictures = named_pictures(doc, page)?;
    if pictures.len() < 2 {
        return None;
    }
    let content = doc
        .get_page_content_with_limit(page, MAX_CONTENT_BYTES)
        .ok()?;
    let content = Content::decode(&content).ok()?;
    let mut now: Matrix = [1.0, 0.0, 0.0, 1.0, 0.0, 0.0];
    let mut saved = Vec::new();
    let mut placed = Vec::new();
    for operation in &content.operations {
        match operation.operator.as_str() {
            "q" => saved.push(now),
            "Q" => now = saved.pop().unwrap_or(now),
            "cm" => {
                let numbers = operation.operands.iter().map(|n| n.as_float().ok());
                let numbers: Option<Vec<f32>> = numbers.collect();
                if let Some(Ok(change)) = numbers.map(Matrix::try_from) {
                    now = combined(change, now);
                }
            }
            "Do" => {
                let name = operation.operands.first().and_then(|n| n.as_name().ok());
                let id = name.and_then(|n| pictures.iter().find(|(known, _)| *known == n));
                if let Some((_, id)) = id {
                    placed.push((*id, now));
                }
            }
            _ => {}
        }
    }
    (placed.len() <= MAX_PICTURES).then_some(placed)
}

/// The names that a page gives to pictures.
fn named_pictures(doc: &Document, page: ObjectId) -> Option<Vec<(&[u8], ObjectId)>> {
    let (own, inherited) = doc.get_page_resources(page).ok()?;
    let inherited = inherited
        .iter()
        .filter_map(|id| doc.get_dictionary(*id).ok());
    let is_picture = |id: ObjectId| {
        let stream = doc.get_object(id).and_then(Object::as_stream);
        let kind = stream.and_then(|s| s.dict.get_deref(b"Subtype", doc)?.as_name());
        kind.is_ok_and(|kind| kind == b"Image")
    };
    let named = own.into_iter().chain(inherited).filter_map(|resources| {
        let objects: &Dictionary = resources.get_deref(b"XObject", doc).ok()?.as_dict().ok()?;
        Some(objects.iter().filter_map(|(name, object)| {
            let id = object.as_reference().ok()?;
            is_picture(id).then_some((name.as_slice(), id))
        }))
    });
    Some(named.flatten().collect())
}

/// Pictures of one width that touch, whichever way up the page is, in the order of their rows.
fn stacked(placed: &[(ObjectId, Matrix)]) -> Vec<Vec<ObjectId>> {
    let is_below = |upper: &Matrix, lower: &Matrix| {
        let near = |a: f32, b: f32, limit: f32| (a - b).abs() <= limit;
        // The lower one ends where the upper one starts.
        let gap = 0.6 + 0.02 * (upper[2].abs() + upper[3].abs());
        near(lower[4] + lower[2], upper[4], gap)
            && near(lower[5] + lower[3], upper[5], gap)
            && near(lower[0], upper[0], 1.0)
            && near(lower[1], upper[1], 1.0)
    };
    let below: Vec<Option<usize>> = (0..placed.len())
        .map(|upper| {
            (0..placed.len())
                .find(|&lower| lower != upper && is_below(&placed[upper].1, &placed[lower].1))
        })
        .collect();
    let mut is_top = vec![true; placed.len()];
    for lower in below.iter().flatten() {
        is_top[*lower] = false;
    }
    let mut taken = vec![false; placed.len()];
    let mut stacks = Vec::new();
    for top in (0..placed.len()).filter(|&n| is_top[n]) {
        let mut stack = Vec::new();
        let mut next = Some(top);
        while let Some(n) = next.filter(|&n| !std::mem::replace(&mut taken[n], true)) {
            stack.push(placed[n].0);
            next = below[n];
        }
        if stack.len() > 1 {
            stacks.push(stack);
        }
    }
    stacks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_are_put_in_order_whatever_the_order_and_turn_of_the_page() {
        let id = |n: u32| (n, 0);
        let upright =
            |n: u32, bottom: f32, height: f32| (id(n), [595.0, 0.0, 0.0, height, 0.0, bottom]);
        let page = [
            upright(2, 400.0, 200.0),
            upright(1, 600.0, 242.0),
            upright(3, 0.0, 400.2),
            // A logo somewhere else.
            (id(9), [80.0, 0.0, 0.0, 40.0, 500.0, 780.0]),
        ];
        assert_eq!(stacked(&page), [[id(1), id(2), id(3)]]);
        // On its side, so that the rows run up the page.
        let turned = |n: u32, x: f32| (id(n), [0.0, 842.0, -100.0, 0.0, x, 0.0]);
        assert_eq!(
            stacked(&[turned(1, 100.0), turned(2, 200.0), turned(3, 300.0)]),
            [[id(1), id(2), id(3)]]
        );
        // Two in the same place, and pictures side by side, are not strips.
        let same = [upright(1, 0.0, 100.0), upright(2, 0.0, 100.0)];
        assert!(stacked(&same).is_empty());
        let beside = |x: f32| (id(1), [100.0, 0.0, 0.0, 100.0, x, 0.0]);
        assert!(stacked(&[beside(0.0), beside(100.0)]).is_empty());
        // A picture without a height is below itself.
        assert!(stacked(&[upright(1, 0.0, 0.0), upright(2, 0.0, 0.0)]).len() <= 1);
    }
}
