//! The GGUF format, in which language models are kept for llama.cpp and programs that are built on it:
//! settings, a list of tensors, and their numbers.

use std::collections::HashSet;
use std::io::{Read, Seek, SeekFrom, Write};

const MAGIC: &[u8; 4] = b"GGUF";
const MAX_SETTINGS: u64 = 10_000;
const MAX_TENSORS: u64 = 200_000;
const MAX_NAME: u64 = 65_535;
/// The words that a model knows take the most, and are a few megabytes.
const MAX_HEADER: u64 = 128 << 20;
const DEFAULT_ALIGNMENT: u64 = 32;
const TEXT: u32 = 8;
const LIST: u32 = 9;

/// How many numbers a block of each type has, and how many bytes it takes.
const TYPES: &[(u32, &str, u64, u64)] = &[
    (0, "F32", 1, 4),
    (1, "F16", 1, 2),
    (2, "Q4_0", 32, 18),
    (3, "Q4_1", 32, 20),
    (6, "Q5_0", 32, 22),
    (7, "Q5_1", 32, 24),
    (8, "Q8_0", 32, 34),
    (9, "Q8_1", 32, 40),
    (10, "Q2_K", 256, 84),
    (11, "Q3_K", 256, 110),
    (12, "Q4_K", 256, 144),
    (13, "Q5_K", 256, 176),
    (14, "Q6_K", 256, 210),
    (15, "Q8_K", 256, 292),
    (16, "IQ2_XXS", 256, 66),
    (17, "IQ2_XS", 256, 74),
    (18, "IQ3_XXS", 256, 98),
    (19, "IQ1_S", 256, 50),
    (20, "IQ4_NL", 32, 18),
    (21, "IQ3_S", 256, 110),
    (22, "IQ2_S", 256, 82),
    (23, "IQ4_XS", 256, 136),
    (24, "I8", 1, 1),
    (25, "I16", 1, 2),
    (26, "I32", 1, 4),
    (27, "I64", 1, 8),
    (28, "F64", 1, 8),
    (29, "IQ1_M", 256, 56),
    (30, "BF16", 1, 2),
    (34, "TQ1_0", 256, 54),
    (35, "TQ2_0", 256, 66),
    (39, "MXFP4", 32, 17),
    (40, "NVFP4", 64, 36),
    (41, "Q1_0", 128, 18),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setting {
    pub name: String,
    /// Its text, if it is one.
    pub text: Option<String>,
    /// A number or a truth value, as people write it.
    pub number: Option<String>,
    kind: u32,
    /// As it is in the file.
    raw: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tensor {
    pub name: String,
    pub kind: &'static str,
    pub shape: Vec<u64>,
    kind_id: u32,
    /// Where its numbers start, from the start of all numbers on, and how many bytes they take.
    at: u64,
    size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Model {
    pub version: u32,
    pub settings: Vec<Setting>,
    /// In the order of their numbers.
    pub tensors: Vec<Tensor>,
    alignment: u64,
    data_at: u64,
}

impl Model {
    pub fn text(&self, name: &str) -> Option<&str> {
        let found = self.settings.iter().find(|s| s.name == name);
        found.and_then(|s| s.text.as_deref())
    }

    /// The texts that turn a conversation into what the model reads. There can be several.
    pub fn templates(&self) -> impl Iterator<Item = (&str, &str)> {
        let is_template = |s: &&Setting| s.name.starts_with("tokenizer.chat_template");
        let found = self.settings.iter().filter(is_template);
        found.filter_map(|s| Some((s.name.as_str(), s.text.as_deref()?)))
    }
}

struct Reader<R> {
    file: R,
    at: u64,
    length: u64,
}

impl<R: Read> Reader<R> {
    fn take(&mut self, count: u64) -> Result<Vec<u8>, String> {
        let end = self.at.checked_add(count).filter(|end| *end <= self.length);
        let end = end.ok_or("The file ends in the middle of its description")?;
        if end > MAX_HEADER {
            return Err("The description of the model is too large to check".to_string());
        }
        let mut out = vec![0; count as usize];
        let failed = |_| "The file cannot be read".to_string();
        self.file.read_exact(&mut out).map_err(failed)?;
        self.at = end;
        Ok(out)
    }

    fn u32(&mut self) -> Result<u32, String> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes(bytes.try_into().expect("four bytes")))
    }

    fn u64(&mut self) -> Result<u64, String> {
        let bytes = self.take(8)?;
        Ok(u64::from_le_bytes(bytes.try_into().expect("eight bytes")))
    }

    fn text(&mut self) -> Result<String, String> {
        let size = self.u64()?;
        let bytes = self.take(size)?;
        String::from_utf8(bytes).map_err(|_| "The file has a text that is none".to_string())
    }

    /// A value as it is in the file.
    fn value(&mut self, kind: u32, depth: usize) -> Result<Vec<u8>, String> {
        if let Some(width) = width_of(kind) {
            return self.take(width);
        }
        let mut raw = Vec::new();
        match kind {
            TEXT => {
                let size = self.u64()?;
                raw.extend(size.to_le_bytes());
                raw.extend(self.take(size)?);
            }
            LIST if depth < 4 => {
                let (kind, count) = (self.u32()?, self.u64()?);
                raw.extend(kind.to_le_bytes());
                raw.extend(count.to_le_bytes());
                if let Some(width) = width_of(kind) {
                    let size = count.checked_mul(width);
                    raw.extend(self.take(size.ok_or("A list is too long")?)?);
                } else {
                    for _ in 0..count {
                        raw.extend(self.value(kind, depth + 1)?);
                    }
                }
            }
            _ => return Err(format!("A setting has the unknown type {kind}")),
        }
        Ok(raw)
    }
}

fn width_of(kind: u32) -> Option<u64> {
    match kind {
        0 | 1 | 7 => Some(1),
        2 | 3 => Some(2),
        4..=6 => Some(4),
        10..=12 => Some(8),
        _ => None,
    }
}

fn as_text(kind: u32, raw: &[u8]) -> Option<String> {
    (kind == TEXT).then(|| String::from_utf8(raw.get(8..)?.to_vec()).ok())?
}

fn as_number(kind: u32, raw: &[u8]) -> Option<String> {
    Some(match (kind, raw) {
        (0, [n]) => n.to_string(),
        (1, [n]) => (*n as i8).to_string(),
        (2, _) => u16::from_le_bytes(raw.try_into().ok()?).to_string(),
        (3, _) => i16::from_le_bytes(raw.try_into().ok()?).to_string(),
        (4, _) => u32::from_le_bytes(raw.try_into().ok()?).to_string(),
        (5, _) => i32::from_le_bytes(raw.try_into().ok()?).to_string(),
        (6, _) => f32::from_le_bytes(raw.try_into().ok()?).to_string(),
        (7, [n]) => (*n != 0).to_string(),
        (10, _) => u64::from_le_bytes(raw.try_into().ok()?).to_string(),
        (11, _) => i64::from_le_bytes(raw.try_into().ok()?).to_string(),
        (12, _) => f64::from_le_bytes(raw.try_into().ok()?).to_string(),
        _ => return None,
    })
}

/// Read everything but the numbers of the tensors, and check that those are where they should be.
pub fn read<R: Read + Seek>(mut file: R) -> Result<Model, String> {
    let failed = |_| "The file cannot be read".to_string();
    let length = file.seek(SeekFrom::End(0)).map_err(failed)?;
    file.seek(SeekFrom::Start(0)).map_err(failed)?;
    let mut reader = Reader {
        file: std::io::BufReader::new(file),
        at: 0,
        length,
    };
    if reader.take(4)? != MAGIC {
        return Err("The file does not start as a GGUF model does".to_string());
    }
    let version = reader.u32()?;
    if !(2..=3).contains(&version) {
        return Err(format!("Version {version} of the format is not known"));
    }
    let (tensors, settings) = (reader.u64()?, reader.u64()?);
    if tensors > MAX_TENSORS || settings > MAX_SETTINGS {
        return Err("The model has too many parts to check".to_string());
    }
    let mut seen = HashSet::new();
    let mut model = Model {
        version,
        settings: Vec::new(),
        tensors: Vec::new(),
        alignment: DEFAULT_ALIGNMENT,
        data_at: 0,
    };
    for _ in 0..settings {
        let name = reader.text()?;
        if name.is_empty() || name.len() as u64 > MAX_NAME || !seen.insert(name.clone()) {
            return Err(format!(
                "The setting '{name}' is there twice, or has no proper name"
            ));
        }
        let kind = reader.u32()?;
        let raw = reader.value(kind, 0)?;
        if kind == TEXT && as_text(kind, &raw).is_none() {
            return Err(format!("The setting '{name}' has a text that is none"));
        }
        if name == "general.alignment" {
            let value = as_number(kind, &raw).and_then(|n| n.parse().ok());
            let is_proper = |n: &u64| (1..=1 << 20).contains(n) && n.is_power_of_two();
            model.alignment = value
                .filter(is_proper)
                .ok_or("The alignment makes no sense")?;
        }
        model.settings.push(Setting {
            text: as_text(kind, &raw),
            number: as_number(kind, &raw),
            name,
            kind,
            raw,
        });
    }
    seen.clear();
    for _ in 0..tensors {
        let name = reader.text()?;
        if name.is_empty() || !seen.insert(name.clone()) {
            return Err(format!(
                "The tensor '{name}' is there twice, or has no name"
            ));
        }
        let sides = reader.u32()?;
        if sides > 8 {
            return Err(format!("The tensor '{name}' has too many dimensions"));
        }
        let shape = (0..sides)
            .map(|_| reader.u64())
            .collect::<Result<Vec<_>, _>>()?;
        let (kind_id, at) = (reader.u32()?, reader.u64()?);
        let known = TYPES.iter().find(|(id, ..)| *id == kind_id);
        let (_, kind, per_block, block) =
            known.ok_or_else(|| format!("The tensor '{name}' has numbers of an unknown type"))?;
        let mut all = shape.iter();
        let count = all.try_fold(1u64, |n, side| n.checked_mul(*side));
        // Blocks do not go on in the next row.
        let is_whole = shape.first().copied().unwrap_or(1) % per_block == 0;
        let size = count.filter(|_| is_whole);
        let size = size.and_then(|count| (count / per_block).checked_mul(*block));
        model.tensors.push(Tensor {
            size: size.ok_or_else(|| format!("The size of the tensor '{name}' makes no sense"))?,
            name,
            kind,
            shape,
            kind_id,
            at,
        });
    }
    model.data_at = reader.at.next_multiple_of(model.alignment);
    model.tensors.sort_by_key(|t| (t.at, t.size));
    let mut end = 0u64;
    for tensor in &model.tensors {
        if tensor.at != end.next_multiple_of(model.alignment) {
            return Err(format!(
                "There is something in the file before '{}' that nothing describes",
                tensor.name
            ));
        }
        end = tensor
            .at
            .checked_add(tensor.size)
            .ok_or("The model is too large")?;
    }
    // Some programs fill up the last tensor, and others do not.
    let last = model.data_at + end;
    let filled = model.data_at + end.next_multiple_of(model.alignment);
    let is_empty = model.tensors.is_empty() && length == reader.at;
    if !(last..=filled).contains(&length) && !is_empty {
        return Err("The file does not end where its last tensor does".to_string());
    }
    Ok(model)
}

/// Write the model again, with only what its description names. `keep` says which settings stay.
pub fn write<R: Read + Seek, W: Write>(
    model: &Model,
    from: &mut R,
    to: &mut W,
    keep: &dyn Fn(&Setting) -> bool,
) -> Result<(), String> {
    let settings: Vec<&Setting> = model.settings.iter().filter(|s| keep(s)).collect();
    let text = |out: &mut Vec<u8>, text: &str| {
        out.extend((text.len() as u64).to_le_bytes());
        out.extend(text.as_bytes());
    };
    let mut head = MAGIC.to_vec();
    head.extend(model.version.to_le_bytes());
    head.extend((model.tensors.len() as u64).to_le_bytes());
    head.extend((settings.len() as u64).to_le_bytes());
    for setting in settings {
        text(&mut head, &setting.name);
        head.extend(setting.kind.to_le_bytes());
        head.extend(&setting.raw);
    }
    for tensor in &model.tensors {
        text(&mut head, &tensor.name);
        head.extend((tensor.shape.len() as u32).to_le_bytes());
        for side in &tensor.shape {
            head.extend(side.to_le_bytes());
        }
        head.extend(tensor.kind_id.to_le_bytes());
        head.extend(tensor.at.to_le_bytes());
    }
    let failed = |e: std::io::Error| format!("The model cannot be written: {e}");
    let fill = |size: u64| vec![0; (size.next_multiple_of(model.alignment) - size) as usize];
    head.extend(fill(head.len() as u64));
    to.write_all(&head).map_err(failed)?;
    for tensor in &model.tensors {
        from.seek(SeekFrom::Start(model.data_at + tensor.at))
            .map_err(failed)?;
        let copied = std::io::copy(&mut from.by_ref().take(tensor.size), to).map_err(failed)?;
        if copied != tensor.size {
            return Err("The file ends before its last tensor does".to_string());
        }
        to.write_all(&fill(tensor.at + tensor.size))
            .map_err(failed)?;
    }
    Ok(())
}
