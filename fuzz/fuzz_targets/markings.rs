//! A protective marking must be found whatever text surrounds it and however it is wrapped.
#![no_main]
use std::io::{Cursor, Write};
use std::sync::OnceLock;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use gantry_core::inspect_file_markings_and_keywords;
use gantry_fuzz::named_file;
use gantry_markings::{au_pspf_ism_config, ClassificationEngine};
use gantry_models::DirectionalPolicy;
use libfuzzer_sys::fuzz_target;

fn inspect(bytes: &[u8], name: &str) -> gantry_core::ContentInspectionReport {
    static SETUP: OnceLock<(ClassificationEngine, DirectionalPolicy)> = OnceLock::new();
    let (engine, policy) = SETUP.get_or_init(|| {
        (
            ClassificationEngine::new(au_pspf_ism_config()).unwrap(),
            DirectionalPolicy::preset_external_exchange(),
        )
    });
    inspect_file_markings_and_keywords(bytes, name, "OFFICIAL", "OFFICIAL", policy, engine)
}

fn zip_of(name: &str, content: &[u8]) -> Vec<u8> {
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    zip.start_file(name, zip::write::SimpleFileOptions::default())
        .unwrap();
    zip.write_all(content).unwrap();
    zip.finish().unwrap().into_inner()
}

fuzz_target!(|data: &[u8]| {
    let Some((name, file)) = named_file(data) else {
        return;
    };
    let _ = inspect(file, name);

    let Ok(around) = std::str::from_utf8(file) else {
        return;
    };
    let middle = (0..=around.len() / 2)
        .rev()
        .find(|at| around.is_char_boundary(*at))
        .unwrap_or(0);
    let (before, after) = around.split_at(middle);
    let text = format!("{before} PROTECTED {after}");
    let email = |headers: &str, body: &str| {
        format!("From: a@example.com\r\nTo: b@example.com\r\nSubject: x\r\n{headers}\r\n\r\n{body}")
    };
    let encoded = email("Content-Transfer-Encoding: base64", &STANDARD.encode(&text));
    let attached = email(
        "Content-Type: multipart/mixed; boundary=B",
        &format!(
            "--B\r\nContent-Type: application/zip; name=a.zip\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{}\r\n--B--",
            STANDARD.encode(zip_of("a.txt", text.as_bytes()))
        ),
    );
    for (wrapping, bytes, name) in [
        ("text", text.clone().into_bytes(), "a.txt"),
        ("zip", zip_of("a.txt", text.as_bytes()), "a.zip"),
        ("encoded email", encoded.into_bytes(), "a.eml"),
        ("zip in an email", attached.into_bytes(), "a.eml"),
    ] {
        // A file that cannot be fully read is held for a person to check.
        let report = inspect(&bytes, name);
        assert!(
            report.exceeds_target_classification || !report.hold_reasons.is_empty(),
            "marking missed in {wrapping}: {text:?}"
        );
    }
});
