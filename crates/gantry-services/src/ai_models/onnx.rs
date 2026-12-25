//! The ONNX format: a list of operations, and the numbers that they use.

use std::collections::BTreeSet;

use super::protobuf::{fields, put, put_bytes, Content};

/// Models can have models in them, for the two ways that a condition can go.
const MAX_DEPTH: usize = 40;

/// The operations that the standard describes, and those that Microsoft's program adds to it.
const KNOWN_SETS: &[&str] = &[
    "",
    "ai.onnx",
    "ai.onnx.ml",
    "ai.onnx.training",
    "ai.onnx.preview",
    "ai.onnx.preview.training",
    "com.microsoft",
    "com.microsoft.nchwc",
    "com.microsoft.experimental",
    "com.ms.internal.nhwc",
];

#[derive(Debug, Default)]
pub struct Model {
    pub producer: String,
    pub operations: usize,
    pub tensors: usize,
    /// Sets of operations that need another program to be installed.
    pub other_sets: BTreeSet<String>,
    /// Operations that run Python.
    pub python: BTreeSet<String>,
    /// Files next to the model that have some of its numbers.
    pub files: BTreeSet<String>,
    /// Those of them that are not next to it.
    pub outside: BTreeSet<String>,
    pub notes: Vec<(String, String)>,
}

/// The parts of a model that others are in, by the numbers of their fields.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    Model,
    Graph,
    Node,
    Attribute,
    Tensor,
    SparseTensor,
    Training,
    Function,
    OperatorSet,
    Pair,
    /// Everything without anything else in it that matters.
    Other,
}

/// What is in a field of a part, or `None` if the standard does not have the field.
fn inside(part: Part, id: u32) -> Option<Part> {
    use Part::*;
    Some(match (part, id) {
        (Model, 1..=6) => Other,
        (Model, 7) => Graph,
        (Model, 8) => OperatorSet,
        (Model, 14) => Pair,
        (Model, 20) => Training,
        (Model, 25) => Function,
        (Model, 26) => Other,
        (Graph, 1) => Node,
        (Graph, 5) => Tensor,
        (Graph, 15) => SparseTensor,
        (Graph, 2 | 10..=14) => Other,
        (Graph, 16) => Pair,
        (Node, 1..=4 | 6..=8 | 10) => Other,
        (Node, 5) => Attribute,
        (Node, 9) => Pair,
        (Attribute, 5 | 10) => Tensor,
        (Attribute, 6 | 11) => Graph,
        (Attribute, 22 | 23) => SparseTensor,
        (Attribute, 1..=4 | 7..=9 | 13..=15 | 20 | 21) => Other,
        (Tensor, 1..=12 | 14) => Other,
        (Tensor, 13 | 16) => Pair,
        (SparseTensor, 1 | 2) => Tensor,
        (SparseTensor, 3) => Other,
        (Training, 1 | 2) => Graph,
        (Training, 3 | 4) => Pair,
        (Function, 1 | 4 | 5 | 6 | 8 | 10 | 12 | 13) => Other,
        (Function, 7) => Node,
        (Function, 9) => OperatorSet,
        (Function, 11) => Attribute,
        (Function, 14) => Pair,
        (OperatorSet | Pair, 1 | 2) => Other,
        _ => return None,
    })
}

/// Words that only people read.
fn is_note(part: Part, id: u32) -> bool {
    use Part::*;
    matches!(
        (part, id),
        (Model, 6 | 14)
            | (Graph, 10 | 16)
            | (Node, 6 | 9)
            | (Attribute, 13)
            | (Tensor, 12 | 16)
            | (Function, 8 | 14)
    )
}

pub fn read(bytes: &[u8]) -> Result<Model, String> {
    let mut model = Model::default();
    let mut pair = Vec::new();
    look(&mut model, Part::Model, bytes, 0, &mut pair)?;
    Ok(model)
}

fn look(
    model: &mut Model,
    part: Part,
    bytes: &[u8],
    depth: usize,
    pairs: &mut Vec<(String, String)>,
) -> Result<(), String> {
    if depth > MAX_DEPTH {
        return Err("The model is nested too deeply".to_string());
    }
    let (mut operation, mut set) = (String::new(), String::new());
    let (mut own_pairs, mut is_elsewhere) = (Vec::new(), false);
    let mut pair = (String::new(), String::new());
    for field in fields(bytes) {
        let field = field?;
        let text = || field.text().unwrap_or_default().to_string();
        match (part, field.id) {
            (Part::Model, 2) => model.producer = text(),
            (Part::Node, 4) => operation = text(),
            (Part::Node, 7) => set = text(),
            (Part::Tensor, 14) => is_elsewhere = field.content == Content::Number(1),
            (Part::Pair, 1) => pair.0 = text(),
            (Part::Pair, 2) => pair.1 = text(),
            _ => {}
        }
        let inner = inside(part, field.id).filter(|inner| *inner != Part::Other);
        if let Some((inner, bytes)) = inner.zip(field.bytes()) {
            look(model, inner, bytes, depth + 1, &mut own_pairs)?;
        }
    }
    match part {
        Part::Pair => pairs.push(pair),
        Part::Model => model.notes = own_pairs,
        Part::Node => {
            model.operations += 1;
            if operation == "PyOp" || operation == "PythonOp" {
                model.python.insert(operation);
            } else if !KNOWN_SETS.contains(&&*set) {
                model.other_sets.insert(set);
            }
        }
        Part::Tensor => {
            model.tensors += 1;
            let place = own_pairs.iter().find(|(key, _)| key == "location");
            if let Some((_, place)) = place {
                if is_outside(place) {
                    model.outside.insert(place.clone());
                }
                model.files.insert(place.clone());
            } else if is_elsewhere {
                return Err("Some numbers are elsewhere, and the model does not say where".into());
            }
        }
        _ => {}
    }
    Ok(())
}

/// Whether a file that a model refers to is in another folder.
fn is_outside(place: &str) -> bool {
    let place = place.trim();
    place.is_empty()
        || place.starts_with(['/', '\\', '~'])
        || place.contains([':', '\0'])
        || place.split(['/', '\\']).any(|part| part == "..")
}

/// The model again, with only the parts that the standard has. Also says how many were left out.
pub fn rebuilt(bytes: &[u8], keep_notes: bool) -> Result<(Vec<u8>, usize), String> {
    let mut left_out = 0;
    let out = rebuild(Part::Model, bytes, keep_notes, 0, &mut left_out)?;
    Ok((out, left_out))
}

fn rebuild(
    part: Part,
    bytes: &[u8],
    keep_notes: bool,
    depth: usize,
    left_out: &mut usize,
) -> Result<Vec<u8>, String> {
    if depth > MAX_DEPTH {
        return Err("The model is nested too deeply".to_string());
    }
    let mut out = Vec::with_capacity(bytes.len());
    for field in fields(bytes) {
        let field = field?;
        match (inside(part, field.id), field.bytes()) {
            (None, _) => *left_out += 1,
            _ if is_note(part, field.id) && !keep_notes => *left_out += 1,
            (Some(Part::Other), _) | (_, None) => put(&mut out, &field),
            (Some(inner), Some(bytes)) => {
                let inner = rebuild(inner, bytes, keep_notes, depth + 1, left_out)?;
                put_bytes(&mut out, field.id, &inner);
            }
        }
    }
    Ok(out)
}
