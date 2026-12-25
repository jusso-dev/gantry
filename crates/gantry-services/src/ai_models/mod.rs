//! Reads AI models without running them, and turns those that can run code into those that cannot.

pub mod gguf;
pub mod keras;
pub mod numpy;
pub mod on_disk;
pub mod onnx;
pub mod pickle;
mod protobuf;
pub mod pytorch;
pub mod safetensors;
pub mod template;
pub mod tensorflow;
pub mod weights;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read, Seek};

use serde_json::Value;
use zip::ZipArchive;

use pickle::{Pickle, Trust};
use template::Template;
use weights::Weights;

/// What a model can do to the computer or the people that use it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Risk {
    /// Worth knowing.
    Note,
    /// It has something in it that its format has no place for, or it is damaged.
    Damaged,
    /// Its template reacts to words that people write, or tells the model to work against them.
    Manipulates,
    /// It needs code that is not known to be harmless.
    CanRunCode,
    /// It runs commands, opens files, or talks to the network when it is opened.
    RunsCode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub risk: Risk,
    pub what: String,
    /// Such as the names of functions.
    pub details: Vec<String>,
}

#[derive(Debug, Default)]
pub struct Report {
    /// The format, in words.
    pub kind: &'static str,
    /// Such as its name and size.
    pub facts: Vec<(&'static str, String)>,
    pub findings: Vec<Finding>,
}

impl Risk {
    /// Whether the model should not be used as it is.
    pub fn is_bad(self) -> bool {
        self != Self::Note
    }
}

impl Report {
    fn new(kind: &'static str) -> Self {
        Self {
            kind,
            ..Self::default()
        }
    }

    pub fn risk(&self) -> Option<Risk> {
        self.findings.iter().map(|f| f.risk).max()
    }

    fn fact(&mut self, name: &'static str, value: impl Into<String>) {
        let value = value.into();
        if !value.is_empty() {
            self.facts.push((name, value));
        }
    }

    fn find(&mut self, risk: Risk, what: impl Into<String>, details: Vec<String>) {
        self.findings.push(Finding {
            risk,
            what: what.into(),
            details,
        });
    }

    fn damaged(&mut self, why: String) {
        self.find(Risk::Damaged, why, Vec::new());
    }

    fn pickle(&mut self, pickle: &Pickle) {
        for (trust, risk, what) in [
            (
                Trust::Dangerous,
                Risk::RunsCode,
                "It runs commands or opens files when it is opened",
            ),
            (
                Trust::Unknown,
                Risk::CanRunCode,
                "It runs code that is not known to be harmless when it is opened",
            ),
        ] {
            let names = pickle.uses(trust);
            if !names.is_empty() {
                self.find(risk, what, names.into_iter().take(100).collect());
            }
        }
        if !pickle.surprises.is_empty() {
            let what = "It does something that models have no need for";
            self.find(Risk::CanRunCode, what, pickle.surprises.clone());
        }
        if let Some(why) = &pickle.broken {
            let what = "It cannot be followed to its end, and what comes before that runs anyway";
            self.find(Risk::CanRunCode, what, vec![why.clone()]);
        }
    }

    fn weights(&mut self, weights: Result<&Weights, &String>) {
        match weights {
            Ok(weights) => {
                self.fact("Tensors", weights.tensors.len().to_string());
                self.fact("Parameters", grouped(weights.count()));
                self.fact("Types of numbers", joined(weights.dtypes()));
            }
            Err(why) => self.find(Risk::Note, why.clone(), Vec::new()),
        }
    }

    fn template(&mut self, name: &str, found: Template) {
        if !found.escapes.is_empty() {
            let what = format!("The template '{name}' reaches out of itself, which runs code");
            self.find(Risk::RunsCode, what, found.escapes);
        }
        if !found.watches_for.is_empty() {
            let what = format!("The template '{name}' waits for words that people write");
            self.find(Risk::Manipulates, what, found.watches_for);
        }
        if !found.orders.is_empty() {
            let what = format!("The template '{name}' tells the model to work against its user");
            self.find(Risk::Manipulates, what, found.orders);
        }
    }

    /// The names and types of tensors that are listed in the file.
    fn tensors<'a>(&mut self, tensors: impl Iterator<Item = (&'a str, &'a [u64])>) {
        let mut types: BTreeMap<&str, usize> = BTreeMap::new();
        let (mut count, mut numbers) = (0, 0u64);
        for (kind, shape) in tensors {
            *types.entry(kind).or_insert(0) += 1;
            count += 1;
            let mut sides = shape.iter();
            let size = sides.try_fold(1u64, |n, side| n.checked_mul(*side));
            numbers = numbers.saturating_add(size.unwrap_or(u64::MAX));
        }
        self.fact("Tensors", count.to_string());
        self.fact("Parameters", grouped(numbers));
        self.fact("Types of numbers", joined(types.keys()));
    }
}

fn joined<T: ToString>(items: impl IntoIterator<Item = T>) -> String {
    let items: Vec<String> = items.into_iter().map(|i| i.to_string()).collect();
    items.join(", ")
}

/// A number with a comma after each three digits.
fn grouped(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (at, digit) in digits.chars().enumerate() {
        if at > 0 && (digits.len() - at).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

/// What is known about a model. `None` if `file_type` is not one of a model.
pub fn inspect(bytes: &[u8], file_type: &str) -> Option<Report> {
    let zip = || gantry_identify::open_zip_validated(bytes);
    Some(match file_type {
        "model/pickle" => {
            if pytorch::is_old(bytes) {
                inspect_checkpoint(pytorch::open_old(bytes).map(|c| c.pickle))
            } else {
                inspect_pickles(bytes)
            }
        }
        "model/pytorch" | "model/torchscript" => match zip() {
            Ok(archive) => {
                let mut report = inspect_checkpoint(pytorch::open_zip(archive).map(|c| c.pickle));
                if file_type == "model/torchscript" {
                    report.kind = "TorchScript program";
                    let what = "It is a program, which PyTorch runs when the model is used";
                    report.find(Risk::CanRunCode, what, Vec::new());
                }
                report
            }
            Err(why) => broken("PyTorch model", why),
        },
        "model/safetensors" => inspect_safetensors(&mut Cursor::new(bytes)),
        "model/gguf" => inspect_gguf(Cursor::new(bytes)),
        "model/onnx" => inspect_onnx(bytes),
        "model/numpy" => inspect_numpy(bytes),
        "model/tensorflow" => inspect_tensorflow(bytes),
        "model/keras" => match zip() {
            Ok(archive) => inspect_keras(archive),
            Err(why) => broken("Keras model", why),
        },
        "model/hdf5" => inspect_hdf5(bytes),
        _ => return None,
    })
}

fn broken(kind: &'static str, why: String) -> Report {
    let mut report = Report::new(kind);
    report.damaged(why);
    report
}

fn inspect_pickles(bytes: &[u8]) -> Report {
    let mut report = Report::new("Python pickle");
    let mut at = 0;
    // A file can have several, and a program that expects them opens one after another.
    for _ in 0..100 {
        let pickle = pickle::read(bytes, at);
        report.pickle(&pickle);
        if at == 0 {
            let weights = weights::find(&pickle);
            if weights.as_ref().is_ok_and(|w| !w.tensors.is_empty()) {
                report.weights(weights.as_ref());
            }
        }
        at = pickle.end;
        if pickle.broken.is_some() || !matches!(bytes.get(at..), Some([0x80, 0..=5, ..])) {
            break;
        }
    }
    if report.findings.is_empty() && at < bytes.len() {
        report.damaged(format!("{} bytes come after its end", bytes.len() - at));
    }
    report
}

pub fn inspect_checkpoint(pickle: Result<Pickle, String>) -> Report {
    let mut report = Report::new("PyTorch model");
    match pickle {
        Ok(pickle) => {
            report.pickle(&pickle);
            report.weights(weights::find(&pickle).as_ref());
        }
        Err(why) => report.damaged(why),
    }
    report
}

pub fn inspect_safetensors<R: Read + Seek>(file: &mut R) -> Report {
    let mut report = Report::new("Safetensors model");
    match safetensors::read_header(file) {
        Ok(header) => {
            for (name, key) in [
                ("Name", "modelspec.title"),
                ("Author", "modelspec.author"),
                ("Licence", "modelspec.license"),
                ("Architecture", "modelspec.architecture"),
                ("Made for", "format"),
            ] {
                if let Some(value) = header.metadata.get(key) {
                    report.fact(name, crate::qr_codes::shortened(value));
                }
            }
            let tensors = header.tensors.iter();
            report.tensors(tensors.map(|t| (t.dtype.as_str(), t.shape.as_slice())));
        }
        Err(why) => report.damaged(why),
    }
    report
}

pub fn inspect_gguf<R: Read + Seek>(file: R) -> Report {
    let mut report = Report::new("GGUF language model");
    let model = match gguf::read(file) {
        Ok(model) => model,
        Err(why) => {
            report.damaged(why);
            return report;
        }
    };
    for (name, key) in [
        ("Name", "general.name"),
        ("Author", "general.author"),
        ("Organisation", "general.organization"),
        ("Licence", "general.license"),
        ("Architecture", "general.architecture"),
        ("Made from", "general.base_model.0.name"),
        ("Size", "general.size_label"),
    ] {
        if let Some(value) = model.text(key) {
            report.fact(name, crate::qr_codes::shortened(value));
        }
    }
    report.tensors(model.tensors.iter().map(|t| (t.kind, t.shape.as_slice())));
    for (name, text) in model.templates() {
        report.template(name, template::check(text));
    }
    report
}

fn inspect_onnx(bytes: &[u8]) -> Report {
    let mut report = Report::new("ONNX model");
    let model = match onnx::read(bytes) {
        Ok(model) => model,
        Err(why) => {
            report.damaged(why);
            return report;
        }
    };
    report.fact("Made by", crate::qr_codes::shortened(&model.producer));
    report.fact("Operations", model.operations.to_string());
    report.fact("Tensors", model.tensors.to_string());
    let list = |items: BTreeSet<String>| items.into_iter().take(100).collect::<Vec<_>>();
    if !model.python.is_empty() {
        let what = "It has operations that run Python";
        report.find(Risk::CanRunCode, what, list(model.python));
    }
    if !model.outside.is_empty() {
        let what = "It opens files in other folders when it is opened";
        report.find(Risk::RunsCode, what, list(model.outside));
    }
    if !model.other_sets.is_empty() {
        let what = "It needs another program with its operations";
        report.find(Risk::Note, what, list(model.other_sets));
    }
    if !model.files.is_empty() {
        let what = "Some of its numbers are in other files";
        report.find(Risk::Note, what, list(model.files));
    }
    report
}

fn inspect_numpy(bytes: &[u8]) -> Report {
    let mut report = Report::new("NumPy array");
    match numpy::read(bytes) {
        Ok(array) => {
            report.fact("Types of numbers", array.dtype.clone());
            report.fact("Shape", joined(&array.shape));
            if array.has_objects() {
                report.pickle(&pickle::read(bytes, array.start));
            } else if array.end.is_some_and(|end| end != bytes.len()) {
                report.damaged("It does not end where its last number does".to_string());
            }
        }
        Err(why) => report.damaged(why),
    }
    report
}

fn inspect_tensorflow(bytes: &[u8]) -> Report {
    let mut report = Report::new("TensorFlow model");
    match tensorflow::read(bytes) {
        Ok(model) => {
            report.fact("Operations", model.operations.to_string());
            if !model.acts.is_empty() {
                let what = "It has operations that use files or run Python";
                report.find(Risk::CanRunCode, what, model.acts.into_iter().collect());
            }
        }
        Err(why) => report.damaged(why),
    }
    report
}

/// Report what the descriptions of a Keras model say.
fn keras(report: &mut Report, descriptions: &[serde_json::Value]) {
    let mut all = keras::Model::default();
    for description in descriptions {
        let model = keras::read(description);
        all.code.extend(model.code);
        all.other_classes.extend(model.other_classes);
        all.layers += model.layers;
    }
    report.fact("Parts", all.layers.to_string());
    if !all.code.is_empty() {
        let what = "It has layers with code in them";
        report.find(Risk::CanRunCode, what, all.code.into_iter().collect());
    }
    if !all.other_classes.is_empty() {
        let what = "It needs classes that do not come with Keras";
        let classes = all.other_classes.into_iter().take(100);
        report.find(Risk::CanRunCode, what, classes.collect());
    }
}

fn inspect_keras<R: Read + Seek>(mut archive: ZipArchive<R>) -> Report {
    const MOST: u64 = 64 << 20;
    let mut report = Report::new("Keras model");
    let mut description = Vec::new();
    let read = archive.by_name("config.json").ok();
    let read = read.and_then(|file| file.take(MOST).read_to_end(&mut description).ok());
    match read.and_then(|_| serde_json::from_slice(&description).ok()) {
        Some(description) => keras(&mut report, &[description]),
        None => report.damaged("Its description cannot be read".to_string()),
    }
    report
}

fn inspect_hdf5(bytes: &[u8]) -> Report {
    let mut report = Report::new("HDF5 data");
    let descriptions = keras::descriptions(bytes);
    if !descriptions.is_empty() {
        report.kind = "Keras model";
        keras(&mut report, &descriptions);
    }
    report
}

/// The files next to a model that say how to use it.
pub fn inspect_settings(bytes: &[u8], file_type: &str, name: &str) -> Option<Report> {
    let mut report = Report {
        kind: "Settings of a language model",
        ..Report::default()
    };
    if file_type == "code/jinja" {
        let text = std::str::from_utf8(bytes).ok()?;
        report.template(name, template::check(text));
        return Some(report);
    }
    let name = name.rsplit(['/', '\\']).next().unwrap_or(name);
    if !["config.json", "tokenizer_config.json", "chat_template.json"].contains(&name) {
        return None;
    }
    let settings: Value = serde_json::from_slice(bytes).ok()?;
    if let Some(classes) = settings.get("auto_map").and_then(Value::as_object) {
        let classes = classes.iter().take(100);
        report.findings.push(Finding {
            risk: Risk::CanRunCode,
            what: "It asks for Python files that come with the model".to_string(),
            details: classes
                .map(|(what, class)| format!("{what}: {class}"))
                .collect(),
        });
    }
    match settings.get("chat_template") {
        Some(Value::String(text)) => report.template("chat_template", template::check(text)),
        Some(Value::Array(several)) => {
            for one in several {
                let text = |key: &str| one.get(key).and_then(Value::as_str);
                let name = text("name").unwrap_or("chat_template");
                report.template(name, template::check(text("template").unwrap_or_default()));
            }
        }
        _ => {}
    }
    (!report.findings.is_empty()).then_some(report)
}
