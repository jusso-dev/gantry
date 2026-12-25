//! The documentation has every setting, and no setting that does not exist.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use clap::CommandFactory;
use gantry_server::ServerConfig;

/// Secrets in the examples, whose names are up to whoever sets up a connector or provider.
const EXAMPLES: [&str; 3] = ["MDE_PROD_SECRET", "MFT_S3_SECRET", "OIDC_CLIENT_SECRET"];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(path: &str) -> String {
    fs::read_to_string(root().join(path)).unwrap()
}

/// Everything in `text` that looks like the name of a setting.
fn names(text: &str) -> BTreeSet<String> {
    let is_part = |c: char| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_';
    text.split("GANTRY_")
        .skip(1)
        .map(|rest| rest.split(|c| !is_part(c)).next().unwrap())
        // `GANTRY_MFT_*` stands for many.
        .filter(|name| !name.is_empty() && !name.ends_with('_'))
        .map(|name| format!("GANTRY_{name}"))
        .collect()
}

/// The text of every file below `directories`.
fn texts(directories: &[&str]) -> Vec<String> {
    let mut found = Vec::new();
    let mut waiting: Vec<_> = directories.iter().map(|d| root().join(d)).collect();
    while let Some(path) = waiting.pop() {
        if path.is_dir() {
            waiting.extend(fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
        } else {
            found.extend(fs::read_to_string(&path).ok());
        }
    }
    found
}

/// The settings that the program reads.
fn names_in_source() -> BTreeSet<String> {
    let crates = [
        "markings", "models", "identify", "store", "services", "core", "server",
    ];
    let crates = crates.map(|name| format!("crates/gantry-{name}/src"));
    let mut found = BTreeSet::new();
    for text in texts(&crates.each_ref().map(String::as_str)) {
        let code = text.split("#[cfg(test)]\nmod ").next().unwrap();
        // In quotes, because comments and messages can name what is not read.
        for quoted in code.split('"').filter(|q| q.starts_with("GANTRY_")) {
            found.extend(names(quoted).into_iter().filter(|name| name == quoted));
        }
    }
    found
}

#[test]
fn every_setting_is_documented_and_every_documented_setting_exists() {
    let reference = read("docs/reference/CONFIGURATION.md");
    let console = read("frontend/src/docs/pages/configuration.ts");
    let mut missing = Vec::new();
    for argument in ServerConfig::command().get_arguments() {
        let flag = format!("--{}", argument.get_long().unwrap());
        if !argument.is_hide_set() && !["--help", "--version"].contains(&flag.as_str()) {
            for (document, text) in [("reference", &reference), ("console", &console)] {
                if !text.contains(&format!("`{flag}")) {
                    missing.push(format!("{flag} ({document})"));
                }
            }
        }
    }
    let mut read_by_code = names_in_source();
    // These are names of events in a SIEM.
    let events = ["ALERT", "EVENT", "SUBMISSION", "TEST"].map(|e| format!("GANTRY_{e}"));
    read_by_code.retain(|name| !events.contains(name));
    assert!(read_by_code.len() > 80, "{}", read_by_code.len());
    for (document, text) in [("reference", &reference), ("console", &console)] {
        for name in read_by_code.difference(&names(text)) {
            missing.push(format!("{name} ({document})"));
        }
    }
    assert!(missing.is_empty(), "not documented: {missing:#?}");

    let mut known = read_by_code;
    known.extend(names(&read("docker-compose.yml")));
    for text in texts(&["scripts", "frontend/e2e"]) {
        known.extend(names(&text));
    }
    known.extend(EXAMPLES.map(|name| format!("GANTRY_{name}")));
    for (document, text) in [("reference", &reference), ("console", &console)] {
        let unknown: Vec<_> = names(text).difference(&known).cloned().collect();
        assert!(unknown.is_empty(), "only in the {document}: {unknown:#?}");
    }
}
