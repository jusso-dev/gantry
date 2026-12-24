//! Files embedded in documents must be checked as if they had been sent on their own.

#[path = "support/embedded_samples.rs"]
mod embedded_samples;

use embedded_samples::samples;
use gantry_core::{
    inspect_file_markings_and_keywords, GantryEngine, ReleaseScanRequest, ScanScope,
};
use gantry_markings::{au_pspf_ism_config, ClassificationEngine};
use gantry_models::DirectionalPolicy;
use gantry_services::dlp::{scan_bytes_dlp, DlpPolicy};
use gantry_store::Storage;

const EICAR: &str = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

fn marking(name: &str, bytes: &[u8]) -> (Option<String>, Vec<String>) {
    let engine = ClassificationEngine::new(au_pspf_ism_config()).unwrap();
    let policy = DirectionalPolicy::preset_external_exchange();
    let report =
        inspect_file_markings_and_keywords(bytes, name, "OFFICIAL", "OFFICIAL", &policy, &engine);
    (report.highest_detected_marking, report.hold_reasons)
}

/// A workbook that stops in the middle of a sheet, with `text` in a file embedded in it.
fn damaged_workbook(text: &str) -> Vec<u8> {
    let start = [0x09, 0x08, 4, 0, 0, 6, 0x10, 0];
    let sheet = [&start[..], &[0x03, 0x02, 14, 0, 0, 0]].concat();
    let file = embedded_samples::ole10_native("plan.txt.gz", &embedded_samples::gzip(text));
    embedded_samples::ole2(&[("/Workbook", &sheet), ("/MBD0001/\u{1}Ole10Native", &file)])
}

#[tokio::test]
async fn embedded_files_are_checked_like_any_other() {
    let dir = tempfile::tempdir().unwrap();
    let markings = ClassificationEngine::new(au_pspf_ism_config()).unwrap();
    let engine = GantryEngine::with_defaults(Storage::open(dir.path(), markings).unwrap());
    engine.bootstrap().unwrap();
    let scan = |name: &'static str, bytes: Vec<u8>| {
        engine.scan_for_release(ReleaseScanRequest {
            bytes,
            filename: name.to_string(),
            source: "test".to_string(),
            classification: "OFFICIAL".to_string(),
            actor: "test".to_string(),
            clearance: None,
            scope: ScanScope::LocalOnly,
            timeout_secs: 30,
        })
    };
    let dlp = DlpPolicy::preset_strict();

    let hiding = |text: &str| {
        let damaged = ("damaged workbook", "a.xls", damaged_workbook(text));
        samples(text).into_iter().chain([damaged])
    };

    let mut missed = Vec::new();
    for (how, name, bytes) in hiding(EICAR) {
        let outcome = scan(name, bytes).await;
        if outcome.score < 500 {
            missed.push(format!(
                "{how}: malware (score {}, {:?})",
                outcome.score, outcome.hold_reason
            ));
        }
    }
    for (how, name, bytes) in hiding("PROTECTED") {
        let (found, reasons) = marking(name, &bytes);
        if found.as_deref() != Some("PROTECTED") {
            missed.push(format!("{how}: marking ({found:?}, {reasons:?})"));
        }
    }
    for (how, name, bytes) in hiding("Card 4111 1111 1111 1111") {
        let report = scan_bytes_dlp(&bytes, "", name, &dlp);
        if !report
            .findings
            .iter()
            .any(|f| f.rule_id != "DLP-INSPECTION-LIMIT")
        {
            missed.push(format!(
                "{how}: card number (truncated: {})",
                report.truncated
            ));
        }
    }
    // An ordinary attachment is no reason to hold a document.
    for (how, name, bytes) in samples("Quarterly figures") {
        let outcome = scan(name, bytes.clone()).await;
        let (found, reasons) = marking(name, &bytes);
        let report = scan_bytes_dlp(&bytes, "", name, &dlp);
        if outcome.hold_reason.is_some()
            || found.is_some()
            || !reasons.is_empty()
            || report.truncated
        {
            missed.push(format!(
                "{how}: held without need ({:?}, {found:?}, {reasons:?}, {})",
                outcome.hold_reason, report.truncated
            ));
        }
    }
    assert!(missed.is_empty(), "\n{}", missed.join("\n"));
}

#[test]
fn a_file_is_checked_wherever_it_hides_in_a_document() {
    let page = embedded_samples::gzip("PROTECTED");
    let nested = |levels: usize| {
        let mut bytes = page.clone();
        for _ in 0..levels {
            let native = embedded_samples::ole10_native("inner.doc", &bytes);
            bytes = embedded_samples::ole2(&[("/\u{1}Ole10Native", &native)]);
        }
        bytes
    };
    for (how, name, bytes) in [
        // Any ZIP can claim to be an Office document.
        (
            "beside the document",
            "a.docx",
            embedded_samples::docx("notes.txt", b"PROTECTED"),
        ),
        (
            "in an unusual folder",
            "a.zip",
            embedded_samples::docx("other/page.txt.gz", &page),
        ),
        (
            "beside the text",
            "a.odt",
            embedded_samples::odt("notes.txt", b"PROTECTED"),
        ),
        ("two levels down", "a.doc", nested(2)),
    ] {
        let (found, _) = marking(name, &bytes);
        assert_eq!(found.as_deref(), Some("PROTECTED"), "{how}");
    }
    // Too deep to look, which must not pass for having looked.
    let (_, reasons) = marking("a.doc", &nested(6));
    assert!(
        reasons.iter().any(|r| r.contains("recursion depth")),
        "{reasons:?}"
    );
    // The file's own name counts as well.
    let native = embedded_samples::ole10_native("PROTECTED_plan.txt", b"text");
    let named = embedded_samples::ole2(&[("/\u{1}Ole10Native", &native)]);
    assert_eq!(marking("a.doc", &named).0.as_deref(), Some("PROTECTED"));
}

#[test]
fn legacy_workbooks_are_read_like_new_ones() {
    let found = |bytes: &[u8]| {
        let (marking, reasons) = marking("a.xls", bytes);
        let dlp = scan_bytes_dlp(bytes, "", "a.xls", &DlpPolicy::preset_strict());
        (marking, dlp.findings.len(), dlp.truncated, reasons)
    };
    let workbook = |text: &str, number: f64| found(&embedded_samples::xls(text, number));
    let (marking, cards, truncated, reasons) = workbook("PROTECTED", 1.0);
    assert_eq!(marking.as_deref(), Some("PROTECTED"));
    assert_eq!((cards, truncated), (0, false));
    // Held for the marking, not because the file could not be read.
    assert!(!reasons.is_empty() && reasons.iter().all(|r| r.contains("'PROTECTED' exceeds")));
    assert_eq!(workbook("Card 4111 1111 1111 1111", 1.0).1, 1);
    assert_eq!(workbook("Card", 4_111_111_111_111_111.0).1, 1);
    assert_eq!(workbook("Card", 4_300_000_000_000_000_000.0).1, 1);
    assert_eq!(
        workbook("Quarterly figures", 1250.5),
        (None, 0, false, vec![])
    );

    // A sheet that stops in the middle is not taken for one that was read.
    let (_, _, truncated, reasons) = found(&damaged_workbook("Quarterly figures"));
    assert!(truncated && !reasons.is_empty());
}

#[test]
fn binary_workbooks_are_read_and_never_delivered_empty() {
    let found = |text: &str, number: f64| {
        let workbook = embedded_samples::xlsb(text, number);
        let (marking, _) = marking("a.xlsb", &workbook);
        let dlp = scan_bytes_dlp(&workbook, "", "a.xlsb", &DlpPolicy::preset_strict());
        (marking, dlp.findings.len())
    };
    assert_eq!(found("PROTECTED", 1.0), (Some("PROTECTED".to_string()), 0));
    assert_eq!(found("Card 4111 1111 1111 1111", 1.0).1, 1);
    assert_eq!(found("Card", 4_111_111_111_111_111.0).1, 1);
    assert_eq!(found("Quarterly figures", 1250.5), (None, 0));

    // Rebuilding would drop every sheet, whatever the main part is called.
    let usual = embedded_samples::xlsb("Quarterly figures", 1250.5);
    let mut renamed = usual.clone();
    let name = b"xl/workbook.bin";
    for at in 0..renamed.len() - name.len() {
        if &renamed[at..at + name.len()] == name {
            renamed[at..at + name.len()].copy_from_slice(b"xl/mainpart.bin");
        }
    }
    let policy = gantry_models::CdrPolicy::preset_default();
    for workbook in [usual, renamed] {
        let (report, output) = gantry_services::protect_bytes(&workbook, "", "a.xlsb", &policy);
        assert_eq!(report.outcome, gantry_models::CdrOutcome::Disallowed);
        assert!(output.is_none());
        assert!(report.issue_items[0].description.contains(".xlsx"));
    }

    // Printer settings in an ordinary workbook are binary too, and hold nothing to miss.
    let settings = [0x53, 0, 0x6E, 0, 0xFF, 0xFF, 0xFF, 0x80, 1, 2, 3];
    for (part, incomplete) in [
        ("xl/printerSettings/printerSettings1.bin", false),
        ("xl/worksheets/sheet1.bin", true),
    ] {
        let workbook = embedded_samples::docx(part, &settings);
        let report = scan_bytes_dlp(&workbook, "", "a.xlsx", &DlpPolicy::preset_strict());
        assert_eq!(report.truncated, incomplete, "{part}");
    }
}
