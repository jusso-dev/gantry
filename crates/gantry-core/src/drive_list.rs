//! The signed list of files that Gantry released onto a drive, and the check of a drive against it.
//!
//! The list is what `sha256sum` writes, and the signature is a plain Ed25519 one, so a computer
//! without Gantry can check both: with `openssl` and `sha256sum`.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::signing::{verify_bytes, AgencySigningKey};

/// The folder on a drive with a folder for each time that files were copied, which has these three.
pub const LISTS: &str = "_gantry";
pub const SUMS: &str = "SHA256SUMS";
pub const SIGNATURE: &str = "SHA256SUMS.sig";
pub const ABOUT: &str = "import.json";

/// What is in `import.json`. It leaves the building with the files, so it does not say who took them
/// from where, or why. The server knows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AboutImport {
    pub import: String,
    pub label: String,
    pub classification: String,
    pub made_at: DateTime<Utc>,
    pub key_id: String,
    pub files: Vec<ListedFile>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListedFile {
    /// Where it is on the drive, with `/` between folders.
    pub path: String,
    pub sha256: String,
    pub transfer: String,
}

/// The three files, ready to be written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SignedList {
    /// The folder that they belong in.
    pub folder: String,
    pub sums: String,
    pub signature_b64: String,
    pub about: String,
}

/// Whether a path stays on the drive, and means the same on every computer.
pub fn is_safe_path(path: &str) -> bool {
    let is_safe = |part: &str| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && !part.contains(['\\', ':'])
            && !part.contains(char::is_control)
    };
    path.split('/').all(is_safe)
}

/// List and sign what is on a drive.
pub fn sign(key: &AgencySigningKey, about: &AboutImport) -> Result<SignedList> {
    if !is_safe_path(&about.import) || about.import.contains('/') {
        bail!("'{}' cannot be the name of a folder", about.import);
    }
    // Whoever comes back for more files gets another list, and the one before stays valid.
    let at = about.made_at.format("%Y%m%d-%H%M%S");
    let folder = format!("{LISTS}/{} {at}", about.import);
    let text = serde_json::to_string_pretty(about)? + "\n";
    let mut sums = String::new();
    for file in &about.files {
        if !is_safe_path(&file.path) || file.path.split('/').next() == Some(LISTS) {
            bail!("'{}' cannot be listed", file.path);
        }
        sums.push_str(&format!(
            "{}  {}\n",
            file.sha256.to_ascii_lowercase(),
            file.path
        ));
    }
    let of_text = hex::encode(Sha256::digest(text.as_bytes()));
    sums.push_str(&format!("{of_text}  {folder}/{ABOUT}\n"));
    Ok(SignedList {
        signature_b64: key.sign_bytes(sums.as_bytes()),
        folder,
        sums,
        about: text,
    })
}

/// How a drive compares with its lists.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct DriveReport {
    /// The imports that put files on it.
    pub imports: Vec<AboutImport>,
    /// Lists that are not signed with the key, or cannot be read, and why.
    pub bad_lists: BTreeMap<String, String>,
    pub unchanged: usize,
    pub changed: Vec<String>,
    pub missing: Vec<String>,
    /// Files that are on no list.
    pub added: Vec<String>,
    /// Files that cannot be read.
    pub unread: Vec<String>,
    /// Folders that computers add to every drive. Nobody listed what is in them.
    pub of_the_system: Vec<String>,
}

impl DriveReport {
    /// Whether everything on the drive is as Gantry released it.
    pub fn is_as_released(&self) -> bool {
        !self.imports.is_empty()
            && self.bad_lists.is_empty()
            && [&self.changed, &self.missing, &self.added, &self.unread]
                .iter()
                .all(|files| files.is_empty())
    }
}

/// Folders and files that Windows and macOS put on a drive by themselves.
pub const OF_THE_SYSTEM: [&str; 8] = [
    "System Volume Information",
    "$RECYCLE.BIN",
    ".Spotlight-V100",
    ".fseventsd",
    ".Trashes",
    ".TemporaryItems",
    ".DocumentRevisions-V100",
    ".DS_Store",
];

/// Compare all that is in `folder` with the lists on it that `public_key_pem` signed.
pub fn check(folder: &Path, public_key_pem: &str) -> Result<DriveReport> {
    let mut report = DriveReport::default();
    let mut expected: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut of_lists: BTreeSet<String> = BTreeSet::new();
    let lists = folder.join(LISTS);
    let is_folder = |path: &Path| std::fs::symlink_metadata(path).is_ok_and(|m| m.is_dir());
    if !is_folder(folder) {
        bail!("{} is not a folder", folder.display());
    }
    if is_folder(&lists) {
        for entry in std::fs::read_dir(&lists)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if !entry.file_type()?.is_dir() {
                continue; // It is on no list, and is reported below.
            }
            let place = format!("{LISTS}/{name}");
            of_lists.extend([format!("{place}/{SUMS}"), format!("{place}/{SIGNATURE}")]);
            match read_list(&entry.path(), &place, public_key_pem) {
                Ok((about, sums)) => {
                    report.imports.push(about);
                    for (path, sum) in sums {
                        expected.entry(path).or_default().insert(sum);
                    }
                }
                Err(why) => {
                    report.bad_lists.insert(place, format!("{why:#}"));
                }
            }
        }
    }
    report.imports.sort_by_key(|import| import.made_at);

    let mut waiting = vec![(folder.to_path_buf(), String::new())];
    let mut seen: BTreeSet<String> = BTreeSet::new();
    while let Some((path, within)) = waiting.pop() {
        let entries = match std::fs::read_dir(&path) {
            Ok(entries) => entries,
            Err(_) => {
                report.unread.push(within);
                continue;
            }
        };
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let place = match within.as_str() {
                "" => name.clone(),
                within => format!("{within}/{name}"),
            };
            if within.is_empty() && OF_THE_SYSTEM.contains(&name.as_str()) {
                report.of_the_system.push(place);
                continue;
            }
            let kind = entry.file_type()?;
            if kind.is_dir() {
                waiting.push((entry.path(), place));
                continue;
            }
            seen.insert(place.clone());
            if of_lists.contains(&place) {
                continue;
            }
            let Some(sums) = expected.get(&place) else {
                report.added.push(place);
                continue;
            };
            // A link leads to something that is not on the list, and a pipe never ends.
            let sum = kind.is_file().then(|| sha256_of(&entry.path())).flatten();
            match sum {
                Some(sum) if sums.contains(&sum) => report.unchanged += 1,
                Some(_) => report.changed.push(place),
                None => report.unread.push(place),
            }
        }
    }
    let missing = expected.into_keys().filter(|path| !seen.contains(path));
    report.missing = missing.collect();
    for files in [
        &mut report.changed,
        &mut report.added,
        &mut report.unread,
        &mut report.of_the_system,
    ] {
        files.sort();
    }
    Ok(report)
}

type Sums = Vec<(String, String)>;

fn read_list(folder: &Path, place: &str, public_key_pem: &str) -> Result<(AboutImport, Sums)> {
    const LONGEST: u64 = 64 << 20;
    let read = |name: &str| -> Result<Vec<u8>> {
        let path = folder.join(name);
        let kind =
            std::fs::symlink_metadata(&path).with_context(|| format!("{name} is missing"))?;
        if !kind.is_file() || kind.len() > LONGEST {
            bail!("{name} is not a list");
        }
        Ok(std::fs::read(&path)?)
    };
    let (sums, signature) = (read(SUMS)?, read(SIGNATURE)?);
    verify_bytes(public_key_pem, &sums, &STANDARD.encode(signature))
        .context("It is not signed with this key, or was changed")?;
    let mut all = Sums::new();
    for line in std::str::from_utf8(&sums)?.lines() {
        let (sum, path) = line
            .split_once("  ")
            .context("A line is not one of a list")?;
        if !is_safe_path(path) {
            bail!("'{}' is not a path on the drive", path.escape_debug());
        }
        all.push((path.to_string(), sum.to_string()));
    }
    // The signature covers this file through its line in the list.
    let about = read(ABOUT)?;
    let sum = hex::encode(Sha256::digest(&about));
    if !all.contains(&(format!("{place}/{ABOUT}"), sum)) {
        bail!("{ABOUT} was changed");
    }
    Ok((serde_json::from_slice(&about)?, all))
}

fn sha256_of(path: &Path) -> Option<String> {
    let mut file = std::fs::File::open(path).ok()?;
    let mut sum = Sha256::new();
    let mut buffer = vec![0u8; 1 << 16];
    loop {
        match file.read(&mut buffer).ok()? {
            0 => return Some(hex::encode(sum.finalize())),
            n => sum.update(&buffer[..n]),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(folder: &Path, path: &str, content: &[u8]) {
        let path = folder.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    fn drive(key: &AgencySigningKey, import: &str, files: &[(&str, &[u8])]) -> tempfile::TempDir {
        let folder = tempfile::tempdir().unwrap();
        add(folder.path(), key, import, files);
        folder
    }

    fn add(folder: &Path, key: &AgencySigningKey, import: &str, files: &[(&str, &[u8])]) {
        let listed = files.iter().map(|(path, content)| ListedFile {
            path: path.to_string(),
            sha256: hex::encode(Sha256::digest(content)),
            transfer: "tx-1".to_string(),
        });
        let about = AboutImport {
            import: import.to_string(),
            label: "Field camera 3".to_string(),
            classification: "TLP:GREEN".to_string(),
            made_at: "2026-12-26T10:00:00Z".parse().unwrap(),
            key_id: key.key_id().to_string(),
            files: listed.collect(),
        };
        let list = sign(key, &about).unwrap();
        write(
            folder,
            &format!("{}/{SUMS}", list.folder),
            list.sums.as_bytes(),
        );
        write(
            folder,
            &format!("{}/{ABOUT}", list.folder),
            list.about.as_bytes(),
        );
        let signature = STANDARD.decode(&list.signature_b64).unwrap();
        write(folder, &format!("{}/{SIGNATURE}", list.folder), &signature);
        for (path, content) in files {
            write(folder, path, content);
        }
    }

    #[test]
    fn a_drive_is_as_released_until_somebody_touches_it() {
        let key = AgencySigningKey::generate().unwrap();
        let files: [(&str, &[u8]); 2] = [("plans/a b.txt", b"one"), ("c.txt", b"two")];
        let drive = drive(&key, "di-1", &files);
        // A second import, and what Windows adds.
        add(drive.path(), &key, "di-2", &[("d.txt", b"three")]);
        write(
            drive.path(),
            "System Volume Information/WPSettings.dat",
            b"x",
        );
        let look = || check(drive.path(), key.public_key_pem()).unwrap();
        let report = look();
        assert!(report.is_as_released(), "{report:?}");
        assert_eq!((report.unchanged, report.imports.len()), (5, 2));
        assert_eq!(report.of_the_system, ["System Volume Information"]);

        write(drive.path(), "plans/a b.txt", b"ONE");
        write(drive.path(), "autorun.inf", b"x");
        write(drive.path(), "_gantry/note.txt", b"x");
        std::fs::remove_file(drive.path().join("c.txt")).unwrap();
        let report = look();
        assert!(!report.is_as_released());
        assert_eq!(report.changed, ["plans/a b.txt"]);
        assert_eq!(report.missing, ["c.txt"]);
        assert_eq!(report.added, ["_gantry/note.txt", "autorun.inf"]);
    }

    #[test]
    fn a_list_counts_only_with_the_right_signature() {
        let (key, other) = (
            AgencySigningKey::generate().unwrap(),
            AgencySigningKey::generate().unwrap(),
        );
        let drive = drive(&other, "di-1", &[("a.txt", b"one")]);
        let report = check(drive.path(), key.public_key_pem()).unwrap();
        assert!(!report.is_as_released());
        assert_eq!(report.bad_lists.len(), 1);
        assert_eq!(
            report.added,
            ["_gantry/di-1 20261226-100000/import.json", "a.txt"]
        );

        // Somebody edits the list, or what it says about itself.
        let sums = "_gantry/di-1 20261226-100000/SHA256SUMS";
        let list = std::fs::read_to_string(drive.path().join(sums)).unwrap();
        write(
            drive.path(),
            sums,
            list.replace("a.txt", "b.txt").as_bytes(),
        );
        let report = check(drive.path(), other.public_key_pem()).unwrap();
        assert_eq!(report.bad_lists.len(), 1);
        write(drive.path(), sums, list.as_bytes());
        write(
            drive.path(),
            "_gantry/di-1 20261226-100000/import.json",
            b"{}",
        );
        let report = check(drive.path(), other.public_key_pem()).unwrap();
        assert!(report.bad_lists["_gantry/di-1 20261226-100000"].contains("changed"));

        // A drive without a list is not fine either.
        let empty = tempfile::tempdir().unwrap();
        assert!(!check(empty.path(), key.public_key_pem())
            .unwrap()
            .is_as_released());
    }

    #[cfg(unix)]
    #[test]
    fn a_link_is_not_the_file_that_was_released() {
        let key = AgencySigningKey::generate().unwrap();
        let drive = drive(&key, "di-1", &[("a.txt", b"one")]);
        let elsewhere = tempfile::tempdir().unwrap();
        write(elsewhere.path(), "same.txt", b"one");
        std::fs::remove_file(drive.path().join("a.txt")).unwrap();
        std::os::unix::fs::symlink(
            elsewhere.path().join("same.txt"),
            drive.path().join("a.txt"),
        )
        .unwrap();
        let report = check(drive.path(), key.public_key_pem()).unwrap();
        assert_eq!(report.unread, ["a.txt"]);
        assert!(!report.is_as_released());
    }

    #[test]
    fn paths_that_leave_the_drive_are_refused() {
        for path in ["../a", "/a", "a//b", "a\\b", "C:a", "a\nb", ".", ""] {
            assert!(!is_safe_path(path), "{path:?}");
        }
        assert!(is_safe_path("Ünïcode/a b (2).txt"));
    }
}
