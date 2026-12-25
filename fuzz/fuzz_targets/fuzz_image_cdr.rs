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
        ("image/png", "fuzz.png"),
        ("image/jpg", "fuzz.jpg"),
        ("image/gif", "fuzz.gif"),
        ("image/webp", "fuzz.webp"),
        ("image/bmp", "fuzz.bmp"),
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
