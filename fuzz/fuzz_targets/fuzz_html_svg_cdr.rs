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
        ("code/html", "fuzz.html"),
        ("image/svg", "fuzz.svg"),
        ("code/xml", "fuzz.xml"),
    ] {
        let (rep, out) = protect_bytes(data, ft, name, &policy);
        if matches!(rep.outcome, CdrOutcome::Clean | CdrOutcome::Sanitised) {
            // A page can be cleaned down to nothing, and an empty file is refused.
            if let Some(clean) = out.filter(|clean| !clean.is_empty()) {
                let (rep2, again) = protect_bytes(&clean, ft, name, &policy);
                assert!(
                    rep2.outcome == CdrOutcome::Clean || again.as_ref() == Some(&clean),
                    "{name}: second pass was {:?}",
                    rep2.outcome
                );
            }
        } else {
            assert!(out.is_none());
        }
    }
});
