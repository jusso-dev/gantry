#![no_main]
use gantry_models::{CdrOutcome, CdrPolicy};
use gantry_services::cdr::protect_bytes;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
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
            if let Some(clean) = out {
                let (rep2, _) = protect_bytes(&clean, ft, name, &policy);
                assert_eq!(rep2.outcome, CdrOutcome::Clean);
            }
        } else {
            assert!(out.is_none());
        }
    }
});
