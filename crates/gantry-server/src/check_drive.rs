//! `gantry --check-drive`: whether everything on a drive is as Gantry released it.

use std::path::Path;

use anyhow::Context;
use gantry_core::drive_list::check as compare;

/// Files that are named for each kind of problem.
const MOST: usize = 50;

/// Check the drive at `folder` with the public key in the file `key`, and return the exit code.
pub fn check(folder: &Path, key: &Path) -> anyhow::Result<i32> {
    let key = std::fs::read_to_string(key)
        .with_context(|| format!("The public key {} cannot be read", key.display()))?;
    let report = compare(folder, &key)?;
    for import in &report.imports {
        println!(
            "Import {} \"{}\", {}, {} {}, {}",
            import.import,
            import.label.escape_debug(),
            import.classification.escape_debug(),
            import.files.len(),
            if import.files.len() == 1 {
                "file"
            } else {
                "files"
            },
            import.made_at.format("%Y-%m-%d %H:%M UTC")
        );
    }
    for (list, why) in &report.bad_lists {
        println!("NOT VALID {}: {why}", list.escape_debug());
    }
    for (what, files) in [
        ("CHANGED  ", &report.changed),
        ("MISSING  ", &report.missing),
        ("ADDED    ", &report.added),
        ("UNREADABLE", &report.unread),
        (
            "not checked, a folder of the system:",
            &report.of_the_system,
        ),
    ] {
        for file in files.iter().take(MOST) {
            println!("{what} {}", file.escape_debug());
        }
        if files.len() > MOST {
            println!("{what} … and {} more", files.len() - MOST);
        }
    }
    let is_as_released = report.is_as_released();
    println!(
        "{}",
        match (is_as_released, report.imports.is_empty()) {
            (true, _) => format!("OK: {} files are as Gantry released them", report.unchanged),
            (false, true) => "NOT OK: Gantry did not sign a list for this drive".to_string(),
            (false, false) => "NOT OK: the drive is not as Gantry released it".to_string(),
        }
    );
    Ok(if is_as_released { 0 } else { 2 })
}
