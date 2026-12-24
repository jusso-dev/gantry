//! Gantry's YARA engine finds what the original one does. `scripts/yara_reference_cases.py` made the
//! cases.

use std::collections::BTreeSet;

use gantry_services::{check_rules, parse_yara_rules, CompiledYaraRuleset};
use serde::Deserialize;

#[derive(Deserialize)]
struct Case {
    rules: String,
    file: String,
    /// The rules that match, and the name and place of each string that was found.
    hits: Vec<(String, BTreeSet<(String, usize)>)>,
}

/// How many matches of a string are kept if the rule does not ask for more.
const KEPT: usize = 50;

#[test]
fn rules_mean_the_same_as_in_yara() {
    let checked_in = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/yara_reference.jsonl"
    );
    let path = std::env::var("GANTRY_YARA_CASES").unwrap_or(checked_in.to_string());
    let cases = std::fs::read_to_string(path).unwrap();
    let mut differences = Vec::new();
    let mut count = 0;
    for line in cases.lines() {
        let case: Case = serde_json::from_str(line).unwrap();
        count += 1;
        let file = hex::decode(&case.file).unwrap();
        let rules = parse_yara_rules(&case.rules).and_then(|rules| {
            check_rules(&rules)?;
            Ok(rules)
        });
        let found = rules.map(|rules| {
            let hits = CompiledYaraRuleset::compile(rules).scan(&file);
            let mut found = Vec::new();
            for hit in hits {
                let strings = hit.matches.into_iter().map(|m| (m.id, m.offset));
                found.push((hit.rule.name, strings.collect::<BTreeSet<_>>()));
            }
            found
        });
        let is_same = found.as_ref().is_ok_and(|found| {
            found.len() == case.hits.len()
                && found.iter().zip(&case.hits).all(|(ours, theirs)| {
                    ours.0 == theirs.0
                        && (ours.1 == theirs.1
                            || (ours.1.len() >= KEPT && ours.1.is_subset(&theirs.1)))
                })
        });
        if !is_same {
            let file = file.escape_ascii();
            let hits = &case.hits;
            differences.push(format!(
                "{}\n  in \"{file}\"\n  YARA:   {hits:?}\n  Gantry: {found:?}",
                case.rules
            ));
        }
    }
    assert!(count >= 500, "only {count} cases");
    assert!(
        differences.is_empty(),
        "{} of {count} differ, such as:\n{}",
        differences.len(),
        differences[..differences.len().min(5)].join("\n")
    );
}
