//! Documents saved by real programs, which store text in ways that hand-made samples do not.
//!
//! Each file in `fixtures/real_documents` holds a protective marking and a test card number. Part
//! of each is bold in all but `chrome.pdf` and `macos.pdf`. Nothing else in them is sensitive.

use gantry_core::inspect_file_markings_and_keywords;
use gantry_markings::{au_pspf_ism_config, ClassificationEngine};
use gantry_models::{CdrPolicy, DirectionalPolicy};
use gantry_services::{protect_bytes, scan_bytes_dlp, DlpPolicy};

#[test]
fn markings_and_card_numbers_are_found_before_and_after_rebuilding() {
    let engine = ClassificationEngine::new(au_pspf_ism_config()).unwrap();
    let policy = DirectionalPolicy::preset_external_exchange();
    let check = |name: &str, bytes: &[u8]| {
        let markings = inspect_file_markings_and_keywords(
            bytes, name, "OFFICIAL", "OFFICIAL", &policy, &engine,
        );
        assert_eq!(
            markings.highest_detected_marking.as_deref(),
            Some("PROTECTED"),
            "{name}"
        );
        let dlp = scan_bytes_dlp(bytes, "", name, &DlpPolicy::preset_strict());
        assert!(!dlp.truncated, "{name}: {dlp:?}");
        let found = dlp.findings.iter().any(|f| f.rule_id == "DLP-CC-LUHN");
        assert!(found, "{name}: {dlp:?}");
    };
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/real_documents");
    let mut checked = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap();
        let bytes = std::fs::read(&path).unwrap();
        check(name, &bytes);
        let (report, rebuilt) = protect_bytes(&bytes, "", name, &CdrPolicy::preset_default());
        let rebuilt = rebuilt.unwrap_or_else(|| panic!("{name} was refused: {report:?}"));
        check(name, &rebuilt);
        checked += 1;
    }
    assert_eq!(checked, 11);
}
