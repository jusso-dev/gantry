//! The files in which TensorFlow saves a model: a list of operations, some of which use files.

use std::collections::BTreeSet;

use super::protobuf::fields;

/// Operations that read or write files, or run Python, when the model is used.
const ACTS: &[&str] = &[
    "EagerPyFunc",
    "FixedLengthRecordReader",
    "FixedLengthRecordReaderV2",
    "LookupTableImport",
    "MatchingFiles",
    "PrintV2",
    "PyFunc",
    "PyFuncStateless",
    "ReadFile",
    "TextLineReader",
    "TextLineReaderV2",
    "WholeFileReader",
    "WholeFileReaderV2",
    "WriteFile",
];

#[derive(Debug, Default)]
pub struct Model {
    pub operations: usize,
    pub acts: BTreeSet<String>,
}

/// Read a `saved_model.pb`: the saved model has graphs, and those have operations and functions.
pub fn read(bytes: &[u8]) -> Result<Model, String> {
    let mut model = Model::default();
    let inner = |bytes, id| -> Result<Vec<&[u8]>, String> {
        let mut found = Vec::new();
        for field in fields(bytes) {
            let field = field?;
            found.extend(field.bytes().filter(|_| field.id == id));
        }
        Ok(found)
    };
    for graph_with_notes in inner(bytes, 2)? {
        for graph in inner(graph_with_notes, 2)? {
            let mut operations = inner(graph, 1)?;
            for library in inner(graph, 2)? {
                for function in inner(library, 1)? {
                    operations.extend(inner(function, 3)?);
                }
            }
            for operation in operations {
                model.operations += 1;
                for name in inner(operation, 2)? {
                    let name = String::from_utf8_lossy(name);
                    if ACTS.contains(&&*name) {
                        model.acts.insert(name.into_owned());
                    }
                }
            }
        }
    }
    Ok(model)
}
