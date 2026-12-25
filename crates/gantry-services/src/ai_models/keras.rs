//! What a Keras model says about its layers. Some layers have code of Python in them.

use std::collections::BTreeSet;

use aho_corasick::AhoCorasick;
use serde_json::Value;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Model {
    /// Layers with code in them.
    pub code: BTreeSet<String>,
    /// Classes that do not come with Keras.
    pub other_classes: BTreeSet<String>,
    pub layers: usize,
}

/// Look through the description of a model, which is JSON.
pub fn read(description: &Value) -> Model {
    let mut model = Model::default();
    look(description, &mut model, 0);
    model
}

fn look(value: &Value, model: &mut Model, depth: usize) {
    // `serde_json` does not go deeper either.
    if depth > 128 {
        return;
    }
    match value {
        Value::Object(entries) => {
            let text = |key: &str| entries.get(key).and_then(Value::as_str);
            if let Some(class) = text("class_name") {
                model.layers += 1;
                let module = text("module").unwrap_or("keras");
                let is_own = ["keras", "tf_keras", "tensorflow", "builtins"]
                    .contains(&module.split('.').next().unwrap_or(module));
                let registered = text("registered_name").filter(|name| name.contains('>'));
                if ["Lambda", "__lambda__", "TorchModuleWrapper", "TFSMLayer"].contains(&class) {
                    model.code.insert(class.to_string());
                } else if !is_own || registered.is_some_and(|name| !name.starts_with("keras")) {
                    model.other_classes.insert(format!("{module}.{class}"));
                }
            }
            for value in entries.values() {
                look(value, model, depth + 1);
            }
        }
        Value::Array(items) => {
            for item in items {
                look(item, model, depth + 1);
            }
        }
        _ => {}
    }
}

/// The descriptions in an HDF5 file, in which older versions of Keras keep a model. They are JSON, and
/// written in one piece.
pub fn descriptions(bytes: &[u8]) -> Vec<Value> {
    const STARTS: [&str; 2] = ["{\"class_name\"", "{\"module\""];
    const MOST: usize = 20;
    let starts = AhoCorasick::new(STARTS).expect("two words");
    let mut out = Vec::new();
    let mut read_to = 0;
    for start in starts.find_iter(bytes) {
        // What is in a description that was read is not another one.
        if start.start() < read_to {
            continue;
        }
        let from = &bytes[start.start()..];
        let mut stream = serde_json::Deserializer::from_slice(from).into_iter::<Value>();
        if let Some(Ok(description)) = stream.next() {
            read_to = start.start() + stream.byte_offset();
            out.push(description);
        }
        if out.len() == MOST {
            break;
        }
    }
    out
}
