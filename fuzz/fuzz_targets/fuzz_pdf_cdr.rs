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
    let (rep, out) = protect_bytes(data, "document/pdf", "fuzz.pdf", &policy);
    match rep.outcome {
        CdrOutcome::Clean | CdrOutcome::Sanitised => {
            if let Some(clean) = out {
                let (rep2, _) = protect_bytes(&clean, "document/pdf", "fuzz.pdf", &policy);
                assert_eq!(rep2.outcome, CdrOutcome::Clean);
                assert!(rep2.sanitisation_items.is_empty());
            }
        }
        CdrOutcome::Disallowed | CdrOutcome::Unsupported => {
            assert!(out.is_none());
        }
    }
});
