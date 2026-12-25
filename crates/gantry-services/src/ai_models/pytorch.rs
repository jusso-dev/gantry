//! The files that PyTorch writes: a pickle with the shape of the model, and the numbers next to it.

use std::collections::HashMap;
use std::io::{Read, Seek};
use std::rc::Rc;

use zip::ZipArchive;

use super::pickle::{self, Pickle, Value};
use super::weights::Storage;

/// Those of the largest models take a few megabytes.
const MAX_PICKLE: u64 = 64 << 20;
/// Written at the start of files from before version 1.6.
const OLD_MAGIC: &[u8] = b"\x8a\x0a\x6c\xfc\x9c\x46\xf9\x20\x6a\xa8\x50\x19.";
const TOO_LARGE: &str = "The description of the model is too large to check";

/// A PyTorch file, with what its pickle says.
pub struct Checkpoint<N> {
    pub pickle: Pickle,
    pub numbers: N,
}

/// The numbers of a file that is a ZIP archive.
pub struct Members<R> {
    archive: ZipArchive<R>,
    folder: String,
}

/// Read what a PyTorch file that is a ZIP archive says about itself.
pub fn open_zip<R: Read + Seek>(
    mut archive: ZipArchive<R>,
) -> Result<Checkpoint<Members<R>>, String> {
    let damaged = |_| "The archive is damaged".to_string();
    let names = archive
        .file_names()
        .map(|name| name.map(|n| n.into_owned()));
    let names: Vec<String> = names.collect::<Result<_, _>>().map_err(|_| damaged(()))?;
    let mut found = names.iter().filter_map(|name| {
        let folder = name.strip_suffix("data.pkl")?;
        (folder.is_empty() || folder.ends_with('/')).then(|| folder.to_string())
    });
    let folder = found.next().ok_or("There is no description of a model")?;
    if found.next().is_some() {
        return Err("There are two descriptions of a model".to_string());
    }
    let mut read = |name: &str| -> Result<Option<Vec<u8>>, String> {
        let name = format!("{folder}{name}");
        if !names.contains(&name) {
            return Ok(None);
        }
        let file = archive.by_name(&name).map_err(|_| damaged(()))?;
        let mut bytes = Vec::new();
        let read = file.take(MAX_PICKLE + 1).read_to_end(&mut bytes);
        read.map_err(|_| damaged(()))?;
        if bytes.len() as u64 > MAX_PICKLE {
            return Err(TOO_LARGE.to_string());
        }
        Ok(Some(bytes))
    };
    if read("byteorder")?.is_some_and(|order| order != b"little") {
        return Err("The numbers are written in the order of another kind of computer".to_string());
    }
    let description = read("data.pkl")?.ok_or("There is no description of a model")?;
    Ok(Checkpoint {
        pickle: pickle::read(&description, 0),
        numbers: Members { archive, folder },
    })
}

impl<R: Read + Seek> Storage for Members<R> {
    fn load(&mut self, key: &str, buffer: &mut Vec<u8>) -> Result<(), String> {
        let missing = || format!("The numbers '{key}' are not in the file");
        let name = format!("{}data/{key}", self.folder);
        let file = self.archive.by_name(&name).map_err(|_| missing())?;
        let size = file.size();
        // The size is only a claim.
        buffer.reserve(size.min(MAX_PICKLE) as usize);
        let read = file.take(size).read_to_end(buffer).ok();
        read.filter(|read| *read as u64 == size)
            .ok_or_else(missing)?;
        Ok(())
    }
}

/// The numbers of a file from before version 1.6, which has one after another.
pub struct Slices<'a> {
    bytes: &'a [u8],
    places: HashMap<Rc<str>, (usize, usize)>,
}

pub fn is_old(bytes: &[u8]) -> bool {
    matches!(bytes, [0x80, 0..=5, rest @ ..] if rest.starts_with(OLD_MAGIC))
}

/// Read a file from before version 1.6: a number that stands for the format, its version, notes on the
/// computer, the model, the names of its numbers, and the numbers. All but the last are pickles, and
/// PyTorch opens each, so what any of them can do counts.
pub fn open_old(bytes: &[u8]) -> Result<Checkpoint<Slices<'_>>, String> {
    let mut at = 0;
    let mut pickles = Vec::new();
    for _ in 0..5 {
        let read = pickle::read(bytes, at);
        at = read.end;
        let is_broken = read.broken.is_some();
        pickles.push(read);
        if is_broken {
            break;
        }
    }
    let is_whole = pickles.len() == 5;
    let names = pickles.pop().filter(|_| is_whole).unwrap_or_default();
    let mut model = if is_whole {
        pickles.pop().expect("there are five")
    } else {
        Pickle {
            broken: Some("The file ends before its numbers do".to_string()),
            ..Pickle::default()
        }
    };
    for other in pickles.into_iter().chain([Pickle {
        imports: names.imports.clone(),
        surprises: names.surprises.clone(),
        broken: names.broken.clone(),
        ..Pickle::default()
    }]) {
        model.imports.extend(other.imports);
        model.surprises.extend(other.surprises);
        model.broken = model.broken.or(other.broken);
    }

    let mut widths: HashMap<Rc<str>, usize> = HashMap::new();
    for value in &model.values {
        let Value::Outside(entry) = value else {
            continue;
        };
        let [_, class, key, ..] = model.list(*entry).unwrap_or_default() else {
            continue;
        };
        let width = model.import(*class).and_then(|class| width_of(&class.name));
        if let Some((key, width)) = model.str(*key).zip(width) {
            widths.insert(key, width);
        }
    }
    let mut places = HashMap::new();
    let listed = names.root.and_then(|root| names.list(root));
    for key in listed.unwrap_or_default() {
        let Some(key) = names.str(*key) else { break };
        let Some(count) = bytes.get(at..at + 8) else {
            break;
        };
        let count = u64::from_le_bytes(count.try_into().expect("eight bytes"));
        let width = widths.get(&key).copied();
        let size = usize::try_from(count).ok().zip(width);
        let Some(size) = size.and_then(|(count, width)| count.checked_mul(width)) else {
            break;
        };
        let start = at + 8;
        let Some(end) = start.checked_add(size).filter(|end| *end <= bytes.len()) else {
            break;
        };
        places.insert(key, (start, end));
        at = end;
    }
    Ok(Checkpoint {
        pickle: model,
        numbers: Slices { bytes, places },
    })
}

impl Storage for Slices<'_> {
    fn load(&mut self, key: &str, buffer: &mut Vec<u8>) -> Result<(), String> {
        let place = self.places.get(key);
        let (start, end) =
            place.ok_or_else(|| format!("The numbers '{key}' are not in the file"))?;
        buffer.extend_from_slice(&self.bytes[*start..*end]);
        Ok(())
    }
}

fn width_of(storage: &str) -> Option<usize> {
    Some(match storage {
        "BoolStorage" | "ByteStorage" | "CharStorage" | "UntypedStorage" => 1,
        "ShortStorage" | "HalfStorage" | "BFloat16Storage" => 2,
        "IntStorage" | "FloatStorage" => 4,
        "LongStorage" | "DoubleStorage" | "ComplexFloatStorage" => 8,
        "ComplexDoubleStorage" => 16,
        _ => return None,
    })
}
