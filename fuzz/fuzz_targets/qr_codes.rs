//! Nothing may upset the reader of QR codes, and a policy that takes them out must leave none.
#![no_main]
use gantry_fuzz::named_file;
use gantry_models::{CdrPolicy, PolicyAction};
use gantry_services::{protect_bytes, qr_codes, QrCodeReaderService};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((name, file)) = named_file(data) else {
        return;
    };
    let _ = QrCodeReaderService::read(file, name);
    let _ = qr_codes::in_html(&String::from_utf8_lossy(file));

    let mut policy = CdrPolicy::preset_default();
    policy.image.qr_codes = PolicyAction::Sanitise;
    if let (report, Some(output)) = protect_bytes(file, "", name, &policy) {
        let left = QrCodeReaderService::read(&output, &report.sanitized_filename);
        assert!(left.is_empty(), "{name} still has {left:?}");
    }
});
