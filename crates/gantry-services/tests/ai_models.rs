//! AI models are read without running them, and come out of CDR without anything that could run. The
//! files are from PyTorch, NumPy, ONNX, and llama.cpp's writer, and so are the expected numbers: see
//! `fixtures/ai_models/make.py`.

use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};

use gantry_identify::identify_bytes_with_name;
use gantry_models::{CdrOutcome, CdrPolicy, PolicyAction};
use gantry_services::ai_models::{self, gguf, safetensors, Risk};
use gantry_services::protect_bytes;

fn file(name: &str) -> Vec<u8> {
    let folder = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/ai_models/");
    std::fs::read(format!("{folder}{name}")).unwrap()
}

fn type_of(name: &str, bytes: &[u8]) -> String {
    identify_bytes_with_name(bytes, Some(name)).file_type
}

fn risk(name: &str, bytes: &[u8]) -> Option<Risk> {
    let report = ai_models::inspect(bytes, &type_of(name, bytes));
    report.expect("it is a model").risk()
}

/// The outcome of CDR, the name of what comes out, and that.
fn clean(name: &str, bytes: &[u8], policy: &CdrPolicy) -> (CdrOutcome, String, Vec<u8>) {
    let (report, out) = protect_bytes(bytes, "", name, policy);
    (
        report.outcome,
        report.sanitized_filename,
        out.unwrap_or_default(),
    )
}

type Numbers = BTreeMap<String, (String, Vec<u64>, Vec<u8>)>;

fn tensors(bytes: &[u8]) -> Numbers {
    let header = safetensors::read_header(&mut Cursor::new(bytes)).unwrap();
    let mut rest = &bytes[header.data_at as usize..];
    let mut out = BTreeMap::new();
    for tensor in header.tensors {
        let (numbers, after) = rest.split_at(tensor.size as usize);
        rest = after;
        out.insert(tensor.name, (tensor.dtype, tensor.shape, numbers.to_vec()));
    }
    out
}

fn notes(bytes: &[u8]) -> BTreeMap<String, String> {
    safetensors::read_header(&mut Cursor::new(bytes))
        .unwrap()
        .metadata
}

/// A ZIP archive with the members of another, some of them changed.
fn with_members(archive: &[u8], change: &dyn Fn(&str, Vec<u8>) -> Vec<u8>) -> Vec<u8> {
    let mut from = zip::ZipArchive::new(Cursor::new(archive)).unwrap();
    let mut to = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for at in 0..from.len() {
        let mut member = from.by_index(at).unwrap();
        let name = member.name().unwrap().to_string();
        let mut bytes = Vec::new();
        member.read_to_end(&mut bytes).unwrap();
        to.start_file(&*name, zip::write::SimpleFileOptions::default())
            .unwrap();
        to.write_all(&change(&name, bytes)).unwrap();
    }
    to.finish().unwrap().into_inner()
}

/// A PyTorch model that runs a command when it is opened, and works as before.
fn infected() -> Vec<u8> {
    with_members(&file("state.pt"), &|name, bytes| {
        if !name.ends_with("data.pkl") {
            return bytes;
        }
        let mut out = b"\x80\x02cposix\nsystem\nX\x02\0\0\0id\x85R0".to_vec();
        out.extend(&bytes[2..]);
        out
    })
}

#[test]
fn weights_are_the_same_after_converting_them() {
    let policy = CdrPolicy::preset_default();
    let mut all = vec![
        ("state.pt", "state"),
        ("old.pt", "old"),
        ("whole.pt", "whole"),
        ("training.ckpt", "training"),
        ("views.pt", "views"),
    ];
    let arrays: Vec<String> = (0..6).map(|n| format!("arrays{n}.pkl")).collect();
    all.extend(arrays.iter().map(|name| (name.as_str(), "arrays")));
    for (name, expected) in all {
        let (outcome, new_name, out) = clean(name, &file(name), &policy);
        assert_eq!(outcome, CdrOutcome::Sanitised, "{name}");
        let stem = name.split('.').next().unwrap();
        assert_eq!(new_name, format!("{stem}.safetensors"));
        let expected = tensors(&file(&format!("{expected}.expected.safetensors")));
        assert!(tensors(&out) == expected, "{name}");
        assert_eq!(
            clean(&new_name, &out, &policy).0,
            CdrOutcome::Clean,
            "{name}"
        );
    }
    let (.., out) = clean("training.ckpt", &file("training.ckpt"), &policy);
    let notes = notes(&out);
    for (name, note) in [("epoch", "7"), ("best", "0.5"), ("classes", "[cat, dog]")] {
        assert_eq!(notes[name], note);
    }
    // PyTorch shows its own notes to itself, and to nobody else.
    assert!(
        !notes.keys().any(|name| name.contains("_metadata")),
        "{notes:?}"
    );
}

#[test]
fn a_model_that_runs_commands_loses_them_and_keeps_its_weights() {
    let model = infected();
    // It is not judged by its name.
    for name in ["a.pt", "pytorch_model.bin", "notes.txt", "a.zip", "a"] {
        let report = ai_models::inspect(&model, &type_of(name, &model)).unwrap();
        assert_eq!(report.findings[0].risk, Risk::RunsCode, "{name}");
        assert_eq!(report.findings[0].details, ["posix.system(\"id\")"]);
        let (outcome, new_name, out) = clean(name, &model, &CdrPolicy::preset_default());
        assert_eq!(outcome, CdrOutcome::Sanitised, "{name}");
        assert!(new_name.ends_with(".safetensors"), "{new_name}");
        assert!(tensors(&out) == tensors(&file("state.expected.safetensors")));
        assert!(!out.windows(6).any(|part| part == b"system"));
    }
    // What a browser or a picture viewer opens is not a model.
    for name in ["a.html", "a.png", "a.exe"] {
        let (outcome, ..) = clean(name, &model, &CdrPolicy::preset_default());
        assert_eq!(outcome, CdrOutcome::Disallowed, "{name}");
    }
    let strict = CdrPolicy::preset_strict();
    assert_eq!(clean("a.pt", &model, &strict).0, CdrOutcome::Disallowed);
    let mut allows = CdrPolicy::preset_default();
    allows.model.pickles = PolicyAction::Allow;
    assert_eq!(
        clean("a.pt", &model, &allows),
        (CdrOutcome::Clean, "a.pt".into(), model)
    );
}

#[test]
fn models_are_told_apart_by_what_they_can_do() {
    for (name, file_type, expected) in [
        ("state.pt", "model/pytorch", None),
        ("old.pt", "model/pickle", None),
        ("training.ckpt", "model/pytorch", None),
        ("whole.pt", "model/pytorch", Some(Risk::CanRunCode)),
        ("arrays0.pkl", "model/pickle", None),
        ("arrays5.pkl", "model/pickle", None),
        ("state.expected.safetensors", "model/safetensors", None),
        ("numbers.npy", "model/numpy", None),
        ("objects.npy", "model/numpy", None),
        ("plain.onnx", "model/onnx", None),
        ("custom.onnx", "model/onnx", Some(Risk::Note)),
        ("outside.onnx", "model/onnx", Some(Risk::RunsCode)),
        ("good.gguf", "model/gguf", None),
        ("waits.gguf", "model/gguf", Some(Risk::Manipulates)),
        ("dense.keras", "model/keras", None),
        ("code.keras", "model/keras", Some(Risk::CanRunCode)),
    ] {
        let bytes = file(name);
        assert_eq!(type_of(name, &bytes), file_type, "{name}");
        // The name does not matter.
        assert_eq!(type_of("a.dat", &bytes), file_type, "{name}");
        assert_eq!(risk(name, &bytes), expected, "{name}");
    }
}

#[test]
fn what_cannot_be_converted_is_blocked_and_what_is_harmless_stays() {
    let policy = CdrPolicy::preset_default();
    for name in ["sparse.pt", "objects.npy", "outside.onnx", "code.keras"] {
        assert_eq!(
            clean(name, &file(name), &policy).0,
            CdrOutcome::Disallowed,
            "{name}"
        );
    }
    for name in ["numbers.npy", "plain.onnx", "custom.onnx", "good.gguf"] {
        let bytes = file(name);
        let expected = (CdrOutcome::Clean, name.to_string(), bytes.clone());
        assert!(clean(name, &bytes, &policy) == expected, "{name}");
    }
}

#[test]
fn a_template_that_waits_for_words_is_taken_out() {
    let (outcome, _, out) = clean("a.gguf", &file("waits.gguf"), &CdrPolicy::preset_default());
    assert_eq!(outcome, CdrOutcome::Sanitised);
    let (before, after) = (
        gguf::read(Cursor::new(file("waits.gguf"))).unwrap(),
        gguf::read(Cursor::new(&out)).unwrap(),
    );
    assert_eq!(before.templates().count(), 1);
    assert_eq!(after.templates().count(), 0);
    assert_eq!(after.settings.len(), before.settings.len() - 1);
    assert_eq!(after.tensors, before.tensors);
    assert_eq!(after.text("general.author"), Some("Somebody"));

    // The strict policy leaves nothing about people in a model.
    let strict = CdrPolicy::preset_strict();
    let (.., out) = clean("a.gguf", &file("good.gguf"), &strict);
    let after = gguf::read(Cursor::new(&out)).unwrap();
    assert_eq!(after.text("general.author"), None);
    assert_eq!(after.text("general.architecture"), Some("llama"));
    let (.., out) = clean("a.onnx", &file("plain.onnx"), &strict);
    assert!(!out.windows(8).any(|part| part == b"somebody"));
    assert!(!out.windows(6).any(|part| part == b"a note"));
}

#[test]
fn models_in_an_archive_are_converted_too() {
    let mut archive = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default();
    for (name, bytes) in [
        ("model/pytorch_model.bin", infected()),
        ("model/README.md", b"# A model\n".to_vec()),
        ("model/numbers.npy", file("numbers.npy")),
    ] {
        archive.start_file(name, options).unwrap();
        archive.write_all(&bytes).unwrap();
    }
    let archive = archive.finish().unwrap().into_inner();
    let (outcome, _, out) = clean("model.zip", &archive, &CdrPolicy::preset_default());
    assert_eq!(outcome, CdrOutcome::Sanitised);
    let mut out = zip::ZipArchive::new(Cursor::new(out)).unwrap();
    let mut weights = Vec::new();
    let mut member = out.by_name("model/pytorch_model.safetensors").unwrap();
    member.read_to_end(&mut weights).unwrap();
    drop(member);
    assert!(tensors(&weights) == tensors(&file("state.expected.safetensors")));
    assert!(out.by_name("model/numbers.npy").is_ok());
    assert!(out.by_name("model/pytorch_model.bin").is_err());
}

#[test]
fn something_that_nothing_describes_does_not_get_through() {
    let policy = CdrPolicy::preset_default();
    let more = |name: &str, more: &[u8]| [&file(name)[..], more].concat();
    for (name, bytes) in [
        (
            "a.safetensors",
            more("state.expected.safetensors", b"PK\x03\x04"),
        ),
        ("a.gguf", more("good.gguf", &[7; 40])),
    ] {
        assert_eq!(risk(name, &bytes), Some(Risk::Damaged), "{name}");
        assert_eq!(
            clean(name, &bytes, &policy).0,
            CdrOutcome::Disallowed,
            "{name}"
        );
    }
    // Here it can be left out.
    let (outcome, _, out) = clean("a.npy", &more("numbers.npy", b"more"), &policy);
    assert_eq!((outcome, out), (CdrOutcome::Sanitised, file("numbers.npy")));
    // Another file in the archive makes it an ordinary archive, and each member is looked at.
    let mut archive = zip::ZipWriter::new_append(Cursor::new(infected())).unwrap();
    archive
        .start_file("state/run.sh", zip::write::SimpleFileOptions::default())
        .unwrap();
    archive.write_all(b"#!/bin/sh\nid\n").unwrap();
    let archive = archive.finish().unwrap().into_inner();
    assert_eq!(type_of("a.pt", &archive), "archive/zip");
    let (_, _, out) = clean("a.zip", &archive, &policy);
    assert!(!out.windows(6).any(|part| part == b"system"));
}

#[test]
fn damaged_models_neither_crash_nor_get_through() {
    let policy = CdrPolicy::preset_default();
    for name in [
        "old.pt",
        "arrays2.pkl",
        "good.gguf",
        "plain.onnx",
        "numbers.npy",
    ] {
        let whole = file(name);
        for at in 0..whole.len() {
            for bytes in [whole[..at].to_vec(), {
                let mut changed = whole.clone();
                changed[at] ^= 0x41;
                changed
            }] {
                let kind = type_of(name, &bytes);
                let _ = ai_models::inspect(&bytes, &kind);
                let (outcome, new_name, out) = clean(name, &bytes, &policy);
                if outcome == CdrOutcome::Sanitised && new_name.ends_with(".safetensors") {
                    assert!(safetensors::read_header(&mut Cursor::new(out)).is_ok());
                }
            }
        }
    }
}

#[test]
fn small_files_cannot_ask_for_a_lot() {
    let policy = CdrPolicy::preset_default();
    let started = std::time::Instant::now();
    // One number that is repeated a trillion times.
    let huge = with_members(&file("state.pt"), &|name, bytes| {
        if !name.ends_with("data.pkl") {
            return bytes;
        }
        b"\x80\x02}X\x01\0\0\0actorch._utils\n_rebuild_tensor_v2\n((X\x07\0\0\0storagectorch\nFloatStorage\nX\x01\0\0\0\x30X\x03\0\0\0cpuK\x01tQK\0J\0\0\0\x40J\0\0\0\x40\x86K\0K\0\x86\x89}tRs.".to_vec()
    });
    let (outcome, _, out) = clean("a.pt", &huge, &policy);
    assert_eq!((outcome, out.len()), (CdrOutcome::Disallowed, 0));
    // Lists that have the list before them in them twice.
    let mut nested = b"\x80\x04]\x94".to_vec();
    for _ in 0..200 {
        nested.extend(b"](h\0h\0e\x85K\0\x85\x860]q\0(h\0h\0e");
    }
    nested.push(b'.');
    assert_eq!(clean("a.pkl", &nested, &policy).0, CdrOutcome::Disallowed);
    // Sizes that nothing backs up.
    let mut lies = b"GGUF\x03\0\0\0".to_vec();
    lies.extend(100_000u64.to_le_bytes());
    lies.extend(9_000u64.to_le_bytes());
    assert_eq!(clean("a.gguf", &lies, &policy).0, CdrOutcome::Disallowed);
    assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
}
