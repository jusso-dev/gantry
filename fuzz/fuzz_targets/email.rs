//! The email gateway replaces attachments in place. The rest of the message must not change, and
//! the result must still contain the same parts.
#![no_main]
use gantry_services::{extract_mime_parts, replace_mime_parts, MimePartKind, MimeReplacement};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|raw: &[u8]| {
    let Ok(parts) = extract_mime_parts(raw) else {
        return;
    };
    for part in &parts {
        let _ = part.text();
    }
    assert_eq!(replace_mime_parts(raw, Vec::new()).unwrap(), raw);

    let replaceable = |kind| matches!(kind, MimePartKind::Attachment | MimePartKind::Message);
    let replacements: Vec<_> = parts
        .iter()
        .filter(|part| replaceable(part.kind))
        .map(|part| MimeReplacement {
            part,
            bytes: part.bytes.clone(),
            renamed: None,
        })
        .collect();
    let Ok(rebuilt) = replace_mime_parts(raw, replacements) else {
        return;
    };
    let after = extract_mime_parts(&rebuilt).expect("rebuilt message can be read");
    let summary = |parts: &[gantry_services::MimePart]| {
        // A message has to end in a line break, so one may be added. In quoted-printable text
        // that also uses up a stray `=` at the end.
        let fields = parts.iter().map(|p| (p.kind, trimmed(&p.bytes).to_vec()));
        fields.collect::<Vec<_>>()
    };
    assert_eq!(summary(&parts), summary(&after));
});

fn trimmed(text: &[u8]) -> &[u8] {
    let end = text
        .iter()
        .rposition(|b| !b.is_ascii_whitespace() && *b != b'=');
    &text[..end.map_or(0, |last| last + 1)]
}
