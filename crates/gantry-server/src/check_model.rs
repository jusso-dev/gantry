//! `gantry --check-model`: says what the AI models in a folder are, and what they can do.

use std::path::{Path, PathBuf};

use gantry_services::ai_models::{on_disk, Risk};

/// Check the model at `path`, or all in the folder, and return the exit code.
pub fn check(path: &Path) -> anyhow::Result<i32> {
    let mut waiting = vec![path.to_path_buf()];
    let mut files: Vec<PathBuf> = Vec::new();
    while let Some(path) = waiting.pop() {
        // A link in a folder can lead anywhere, also back to the folder.
        if path.is_dir() {
            for entry in std::fs::read_dir(&path)? {
                let entry = entry?;
                if !entry.file_type()?.is_symlink() {
                    waiting.push(entry.path());
                }
            }
        } else {
            files.push(path);
        }
    }
    files.sort();
    let (mut models, mut bad, mut unread) = (0, 0, 0);
    for file in files {
        let report = match on_disk::check(&file) {
            Ok(Some(report)) => report,
            Ok(None) => continue,
            Err(why) => {
                unread += 1;
                println!("COULD NOT CHECK {why}");
                continue;
            }
        };
        models += 1;
        let is_bad = report.risk().is_some_and(Risk::is_bad);
        bad += usize::from(is_bad);
        let verdict = if is_bad { "WARNING" } else { "ok     " };
        println!("{verdict} {} ({})", file.display(), report.kind);
        for (name, value) in &report.facts {
            println!("          {name}: {value}");
        }
        for finding in &report.findings {
            let mark = if finding.risk.is_bad() { "!" } else { "-" };
            println!("        {mark} {}", finding.what);
            for detail in &finding.details {
                println!("            {}", detail.escape_debug());
            }
        }
    }
    println!("{models} models, {bad} with warnings, {unread} that could not be checked");
    Ok(if bad + unread > 0 { 2 } else { 0 })
}
