//! Recognises files with AI models in them.

use crate::magic::{open_zip_validated, TypeMatch};
use crate::pickle::is_pickle;

fn of(file_type: &str, magic: &str) -> Option<TypeMatch> {
    Some(TypeMatch::new(file_type, "application/octet-stream", magic))
}

/// Recognise a model from the first bytes, and those without any from how they are built.
pub fn identify_model(data: &[u8]) -> Option<TypeMatch> {
    if data.starts_with(b"PK\x03\x04") {
        let archive = open_zip_validated(data).ok()?;
        let names = archive.file_names().map(|n| n.map(|n| n.into_owned()));
        return identify_model_archive(&names.collect::<Result<Vec<_>, _>>().ok()?);
    }
    if data.starts_with(b"GGUF") && matches!(data.get(4..8), Some([_, 0, 0, 0] | [0, 0, 0, _])) {
        return of("model/gguf", "GGUF language model");
    }
    if data.starts_with(b"\x93NUMPY") {
        return of("model/numpy", "NumPy array");
    }
    if data.starts_with(b"\x89HDF\r\n\x1A\n") {
        return of("model/hdf5", "HDF5 data");
    }
    if data.get(4..8) == Some(b"TFL3") {
        return of("model/tflite", "TensorFlow Lite model");
    }
    if is_safetensors(data) {
        return of("model/safetensors", "Safetensors model");
    }
    if is_pickle(data) {
        return of("model/pickle", "Python pickle");
    }
    let fields = fields_of(data)?;
    let has = |id, kind| fields.contains(&(id, kind));
    let all = |known: &dyn Fn(u32) -> bool| fields.iter().all(|(id, _)| known(*id));
    // A model has a version, a graph, and says which operations it uses.
    if has(1, 0) && has(7, 2) && has(8, 2) && all(&|id| matches!(id, 1..=8 | 14 | 20 | 25 | 26)) {
        return of("model/onnx", "ONNX model");
    }
    let is_saved = has(2, 2) && all(&|id| id <= 2) && data.starts_with(b"\x08\x01\x12");
    if is_saved
        && data
            .windows(12)
            .take(1 << 20)
            .any(|part| part == b"saved_model_")
    {
        return of("model/tensorflow", "TensorFlow model");
    }
    None
}

/// Whether `data` starts with the size of a list of tensors, and that list.
fn is_safetensors(data: &[u8]) -> bool {
    let Some((size, rest)) = data.split_first_chunk::<8>() else {
        return false;
    };
    let size = u64::from_le_bytes(*size);
    if size > rest.len() as u64 || !rest.starts_with(b"{\"") {
        return false;
    }
    // Some start with long notes on how they were made.
    let list = &rest[..size as usize];
    let mut parts = list.windows(8);
    list.starts_with(b"{\"__metadata__\"") || parts.any(|part| part == b"\"dtype\":")
}

/// The numbers and kinds of the fields if `data` is a message of protocol buffers.
fn fields_of(data: &[u8]) -> Option<Vec<(u32, u8)>> {
    fn number(data: &[u8], at: &mut usize) -> Option<u64> {
        let mut out = 0u64;
        for shift in (0..64).step_by(7) {
            let byte = *data.get(*at)?;
            *at += 1;
            out |= u64::from(byte & 0x7F) << shift;
            if byte & 0x80 == 0 {
                return Some(out);
            }
        }
        None
    }
    let mut out = Vec::new();
    let mut at = 0;
    // Models have few parts at the top. Other files stop making sense soon.
    while at < data.len() {
        let tag = number(data, &mut at)?;
        let (id, kind) = (u32::try_from(tag >> 3).ok()?, (tag & 7) as u8);
        match kind {
            0 => {
                number(data, &mut at)?;
            }
            2 => {
                let size = usize::try_from(number(data, &mut at)?).ok()?;
                at = at.checked_add(size).filter(|at| *at <= data.len())?;
            }
            _ => return None,
        }
        if id == 0 || out.len() > 10_000 {
            return None;
        }
        out.push((id, kind));
    }
    Some(out)
}

/// The kind of model that a ZIP archive with these members is, if it has nothing else in it.
pub fn identify_model_archive(names: &[String]) -> Option<TypeMatch> {
    if names.iter().any(|name| name == "config.json") {
        const PARTS: [&str; 3] = ["config.json", "metadata.json", "model.weights.h5"];
        let is_whole = PARTS
            .iter()
            .all(|part| names.iter().any(|name| name == part));
        return (is_whole && names.len() == PARTS.len())
            .then(|| of("model/keras", "Keras model"))?;
    }
    let mut folders = names
        .iter()
        .filter_map(|name| name.strip_suffix("data.pkl"));
    let folder = folders.next()?;
    let is_number = |name: &str| name.bytes().all(|b| b.is_ascii_digit());
    let mut is_program = false;
    for name in names {
        let name = name.strip_prefix(folder)?;
        let is_part = match name.split_once('/') {
            None => [
                "data.pkl",
                "version",
                "byteorder",
                ".format_version",
                ".storage_alignment",
            ]
            .contains(&name),
            Some(("data", number)) => is_number(number),
            Some((".data", "serialization_id")) => true,
            _ => false,
        };
        let is_code = name == "constants.pkl"
            || matches!(
                name.split_once('/'),
                Some(("code" | "constants" | "extra", _))
            );
        if !is_part && !is_code {
            return None;
        }
        is_program |= is_code;
    }
    if is_program {
        of("model/torchscript", "TorchScript program")
    } else {
        of("model/pytorch", "PyTorch model")
    }
}
