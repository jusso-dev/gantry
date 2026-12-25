//! Whatever CDR delivers must be free of active content, and CDR must have nothing left to change.
#![no_main]
use gantry_fuzz::{active_content, named_file};
use gantry_identify::identify_bytes_with_name;
use gantry_models::{CdrOutcome, CdrPolicy, CdrReportItem};
use gantry_services::{
    ai_instructions, cdr::collect_mime_leaves, protect_bytes, HiddenTextAnalyzerService,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((name, file)) = named_file(data) else {
        return;
    };
    let policy = CdrPolicy::preset_default();
    let (report, output) = protect_bytes(file, "", name, &policy);
    if !matches!(report.outcome, CdrOutcome::Clean | CdrOutcome::Sanitised) {
        return;
    }
    let output = output.unwrap_or_else(|| file.to_vec());
    if output.is_empty() {
        return;
    }
    if let Some(found) = active_content(name, &output, 0) {
        panic!("delivered {name} contains {found}");
    }
    // The scanner reads some files, such as a mail with a broken part, that the check goes without.
    let hidden = HiddenTextAnalyzerService::hidden(&output, name);
    // A mail with broken headers is no mail to the scanner. It reads tags in plain text as a page.
    let kind = identify_bytes_with_name(&output, Some(name)).file_type;
    let is_read_as_sent = name != "a.eml" || kind.starts_with("document/email");
    let orders = hidden.iter().map(|text| ai_instructions::find(text));
    for found in orders.filter(|_| is_read_as_sent) {
        assert!(
            !ai_instructions::are_orders(&found),
            "delivered {name} hides orders for an AI: {found:?}"
        );
    }
    let (again, second) = protect_bytes(&output, "", &report.sanitized_filename, &policy);
    let unchanged = second
        .is_some_and(|second| second == output || name == "a.eml" && same_leaves(&second, &output));
    // Taking the markup out of a tiny page can leave a few words, which CDR does not handle.
    let only_words =
        again.outcome == CdrOutcome::Unsupported && std::str::from_utf8(&output).is_ok();
    // Junk with an SVG tag in it is cleaned as a picture. Without the tag, it is XML that is broken.
    let was_picture = |item: &CdrReportItem| item.category.starts_with("html_svg");
    let is_junk = report.sanitisation_items.iter().any(was_picture)
        && !again.issue_items.is_empty()
        && again.issue_items.iter().all(|i| i.code == "XML-MALFORMED");
    assert!(
        again.outcome == CdrOutcome::Clean || unchanged || only_words || is_junk,
        "second pass over {name} was {:?}: {:?} {:?}",
        again.outcome,
        again.sanitisation_items,
        again.issue_items
    );
});

/// Whether two messages hold the same files. Boundaries may differ.
fn same_leaves(a: &[u8], b: &[u8]) -> bool {
    let leaves = |message| {
        let leaves = collect_mime_leaves(message).ok()?;
        Some(
            leaves
                .into_iter()
                .map(|l| (l.name, l.bytes))
                .collect::<Vec<_>>(),
        )
    };
    leaves(a).is_some_and(|a| Some(a) == leaves(b))
}
