//! Output that DLP has redacted must contain nothing left to redact.
#![no_main]
use gantry_fuzz::named_file;
use gantry_services::{redact_bytes_dlp, scan_bytes_dlp, DlpAction, DlpPolicy};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((name, file)) = named_file(data) else {
        return;
    };
    let _ = scan_bytes_dlp(file, "", name, &DlpPolicy::preset_strict());

    let policy = DlpPolicy::preset_redact();
    let (report, output) = redact_bytes_dlp(file, "", name, &policy);
    let Some(output) = output else {
        return;
    };
    assert!(!report.blocked, "blocked {name} was still delivered");
    let left = scan_bytes_dlp(&output, "", name, &policy);
    let missed: Vec<_> = left
        .findings
        .iter()
        .filter(|f| f.action_taken == DlpAction::Redact)
        .collect();
    assert!(
        missed.is_empty(),
        "redacted {name} still contains {missed:?}"
    );
});
