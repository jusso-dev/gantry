//! The email gateway replaces parts in place. Replacing nothing must change nothing, and a rebuilt
//! message must hold the same files with the same contents.
#![no_main]
use std::collections::BTreeMap;

use gantry_services::cdr::{collect_mime_leaves, replace_mime_leaves, MimeLeaf};
use gantry_services::extract_mime_parts;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|raw: &[u8]| {
    if let Ok(parts) = extract_mime_parts(raw) {
        for part in &parts {
            let _ = part.text();
        }
    }
    let Ok(leaves) = collect_mime_leaves(raw) else {
        return;
    };
    assert_eq!(replace_mime_leaves(raw, &BTreeMap::new()).unwrap(), raw);

    let same: BTreeMap<_, _> = leaves
        .iter()
        .map(|leaf| leaf.bytes.clone().into())
        .enumerate()
        .collect();
    let rebuilt = replace_mime_leaves(raw, &same).expect("a message that was read can be rebuilt");
    let after = collect_mime_leaves(&rebuilt).expect("a rebuilt message can be read");
    let summary = |leaves: Vec<MimeLeaf>| -> Vec<_> {
        // These two cannot be written in a header as they are.
        let name = |l: &MimeLeaf| l.name.replace(['"', '\\'], "_");
        leaves.into_iter().map(|l| (name(&l), l.bytes)).collect()
    };
    assert_eq!(summary(leaves), summary(after));
});
