#![no_main]
use gantry_models::{CdrOutcome, CdrPolicy};
use gantry_services::cdr::protect_bytes;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    gantry_fuzz::let_qr_library_panic();
    if data.len() > 256 * 1024 {
        return;
    }
    let policy = CdrPolicy::default();
    for (ft, name) in [
        ("document/office/word", "fuzz.docx"),
        ("document/office/excel", "fuzz.xlsx"),
        ("document/office/powerpoint", "fuzz.pptx"),
        ("document/odt/text", "fuzz.odt"),
    ] {
        let (rep, out) = protect_bytes(data, ft, name, &policy);
        if matches!(
            rep.outcome,
            CdrOutcome::Disallowed | CdrOutcome::Unsupported
        ) {
            assert!(out.is_none());
        }
    }
});
