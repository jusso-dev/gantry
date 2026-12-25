//! Checks and converts models where they are. The largest take more room than memory has, so only what is
//! needed is read.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use zip::ZipArchive;

use super::pickle::Pickle;
use super::weights::{self, Storage};
use super::{inspect, inspect_checkpoint, inspect_gguf, inspect_safetensors, inspect_settings};
use super::{pytorch, Report};

/// Files of other kinds are read as a whole.
const MOST_IN_MEMORY: u64 = 4 << 30;

/// What is known about the model at `path`. `None` if it is not a model, and has nothing to do with one.
pub fn check(path: &Path) -> Result<Option<Report>, String> {
    let failed = |e: std::io::Error| format!("{}: {e}", path.display());
    let mut file = File::open(path).map_err(failed)?;
    let mut head = [0; 16];
    let size = file.read(&mut head).map_err(failed)?;
    file.seek(SeekFrom::Start(0)).map_err(failed)?;
    let head = &head[..size];
    if head.starts_with(b"GGUF") {
        return Ok(Some(inspect_gguf(file)));
    }
    if head.get(8..10) == Some(b"{\"") {
        return Ok(Some(inspect_safetensors(&mut file)));
    }
    if head.starts_with(b"PK\x03\x04") {
        let Ok(archive) = ZipArchive::new(file) else {
            return Ok(None);
        };
        let names = archive.file_names().map(|n| n.map(|n| n.into_owned()));
        let names: Vec<String> = names.collect::<Result<_, _>>().unwrap_or_default();
        let kind = gantry_identify::identify_model_archive(&names).map(|found| found.file_type);
        return Ok(match kind.as_deref() {
            Some("model/pytorch") => {
                let opened = pytorch::open_zip(archive).map(|c| c.pickle);
                Some(inspect_checkpoint(opened))
            }
            Some(kind) => inspect(&whole(path)?, kind),
            None => None,
        });
    }
    let bytes = whole(path)?;
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let kind = gantry_identify::identify_model(&bytes).map(|found| found.file_type);
    let report = kind.and_then(|kind| inspect(&bytes, &kind));
    let is_template = name.to_ascii_lowercase().ends_with(".jinja");
    let settings_type = if is_template {
        "code/jinja"
    } else {
        "code/json"
    };
    Ok(report.or_else(|| inspect_settings(&bytes, settings_type, &name)))
}

fn whole(path: &Path) -> Result<Vec<u8>, String> {
    let failed = |e: std::io::Error| format!("{}: {e}", path.display());
    if path.metadata().map_err(failed)?.len() > MOST_IN_MEMORY {
        return Err(format!(
            "{}: too large for a file of this kind",
            path.display()
        ));
    }
    std::fs::read(path).map_err(failed)
}

/// Write the weights of the PyTorch model at `path` next to it as safetensors, and say where and how many.
pub fn convert(path: &Path) -> Result<(PathBuf, usize), String> {
    let failed = |e: std::io::Error| format!("{}: {e}", path.display());
    let to = path.with_extension("safetensors");
    if to.exists() {
        return Err(format!("{} is there already", to.display()));
    }
    let mut file = File::open(path).map_err(failed)?;
    let mut head = [0; 4];
    file.read_exact(&mut head).map_err(failed)?;
    file.seek(SeekFrom::Start(0)).map_err(failed)?;
    if &head == b"PK\x03\x04" {
        let archive = ZipArchive::new(file).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut opened = pytorch::open_zip(archive)?;
        return write(&opened.pickle, &mut opened.numbers, to);
    }
    let bytes = whole(path)?;
    if !pytorch::is_old(&bytes) {
        return Err(format!("{} is not a PyTorch model", path.display()));
    }
    let mut opened = pytorch::open_old(&bytes)?;
    write(&opened.pickle, &mut opened.numbers, to)
}

fn write(
    pickle: &Pickle,
    numbers: &mut dyn Storage,
    to: PathBuf,
) -> Result<(PathBuf, usize), String> {
    let weights = weights::find(pickle)?;
    if weights.tensors.is_empty() {
        return Err("There are no weights in it that could be converted".to_string());
    }
    let mut metadata = BTreeMap::from([("format".to_string(), "pt".to_string())]);
    for (name, note) in &weights.notes {
        metadata.entry(name.clone()).or_insert_with(|| note.clone());
    }
    // Nobody finds half a model under the name of a whole one.
    let part = to.with_extension("safetensors.part");
    let failed = |e: std::io::Error| format!("{}: {e}", part.display());
    let mut out = BufWriter::new(File::create(&part).map_err(failed)?);
    let written = weights.write(numbers, &metadata, &mut out, &|| true);
    let written = written.and_then(|()| out.flush().map_err(failed));
    let written = written.and_then(|()| std::fs::rename(&part, &to).map_err(failed));
    if let Err(why) = written {
        let _ = std::fs::remove_file(&part);
        return Err(why);
    }
    Ok((to, weights.tensors.len()))
}
