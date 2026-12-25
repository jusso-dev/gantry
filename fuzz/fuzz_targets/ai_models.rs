//! Models that come out of CDR hold no code, and are written the same a second time.
#![no_main]
use std::io::Cursor;

use gantry_identify::identify_model;
use gantry_models::{CdrOutcome, CdrPolicy};
use gantry_services::ai_models::{inspect, safetensors, Risk};
use gantry_services::protect_bytes;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some(kind) = identify_model(data) else {
        return;
    };
    let _ = inspect(data, &kind.file_type);
    let policy = CdrPolicy::preset_default();
    let (report, out) = protect_bytes(data, "", "a.bin", &policy);
    let is_delivered = matches!(report.outcome, CdrOutcome::Clean | CdrOutcome::Sanitised);
    let Some(out) = out.filter(|_| is_delivered) else {
        return;
    };
    let kind = identify_model(&out).map(|kind| kind.file_type);
    if report.sanitized_filename.ends_with(".safetensors") {
        safetensors::read_header(&mut Cursor::new(&out)).expect("a whole model");
    }
    let risk = kind
        .and_then(|kind| inspect(&out, &kind))
        .and_then(|r| r.risk());
    assert!(
        risk.is_none_or(|risk| risk == Risk::Note),
        "delivered a model that is {risk:?}"
    );
    let (again, second) = protect_bytes(&out, "", &report.sanitized_filename, &policy);
    assert_eq!(
        again.outcome,
        CdrOutcome::Clean,
        "{:?}",
        again.sanitisation_items
    );
    assert!(second.as_ref() == Some(&out));
});
