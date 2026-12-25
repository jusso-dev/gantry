//! Backups that are made while Gantry runs, can be checked without it, and are restored whole.
//!
//! A backup is a directory with a snapshot of the database, the stored files as they are on disk
//! (encrypted if they are encrypted there), and the digest of each. The database is copied first:
//! the files that it names are then still there, or were deleted on purpose in the meantime. The
//! other way around, a file that arrives in between would be in the database only.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{bail, ensure, Context, Result};
use chrono::{DateTime, Utc};
use gantry_store::{sync_directory, write_private, Datastore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const DATABASE: &str = "gantry.db";
const MANIFEST: &str = "backup.json";
/// In the format of `sha256sum`, so that a backup can also be checked without Gantry.
const SUMS: &str = "SHA256SUMS";
const PREFIX: &str = "gantry-";
/// Keys do not belong next to what they encrypt or sign. They may already be in place when a backup
/// is restored.
const KEYS: [&str; 2] = ["gantry.master.key", "agency_signing_key.pem"];
/// Directories of the data directory that are copied.
const DIRECTORIES: [&str; 2] = ["filestore", "transfers"];

/// What is in a backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupManifest {
    pub format: u32,
    pub created_at: DateTime<Utc>,
    pub gantry_version: String,
    pub files: u64,
    pub bytes: u64,
    /// Files that did not change since the last backup and share their disk space with it.
    pub unchanged_files: u64,
    /// Files that the database names but that were not stored any more.
    pub missing_files: Vec<String>,
    pub audit_entries: u64,
    pub audit_head: String,
    /// The master key that is needed to read the secrets and files, if they are encrypted.
    pub master_key_id: Option<String>,
    pub sums_sha256: String,
}

/// Back up `data_dir` into a new directory under `root`, and return that directory.
pub fn create(data_dir: &Path, root: &Path) -> Result<(PathBuf, BackupManifest)> {
    let database = data_dir.join(DATABASE);
    ensure!(
        database.is_file(),
        "there is no Gantry database in {}",
        data_dir.display()
    );
    make_private_dir(root)?;
    let (data_dir, root) = (data_dir.canonicalize()?, root.canonicalize()?);
    ensure!(
        !root.starts_with(&data_dir),
        "the backup must not be inside the data directory, which it is to protect"
    );

    let created_at = Utc::now();
    let name = format!("{PREFIX}{}", created_at.format("%Y%m%dT%H%M%SZ"));
    let finished = root.join(&name);
    ensure!(!finished.exists(), "{} already exists", finished.display());
    let previous = latest(&root)?;
    // Only a complete backup gets its name.
    let partial = root.join(format!(".{name}.partial"));
    make_private_dir(&partial)?;

    let result = fill(&data_dir, &partial, previous.as_deref(), created_at);
    let manifest = match result {
        Ok(manifest) => manifest,
        Err(err) => {
            let _ = fs::remove_dir_all(&partial);
            return Err(err);
        }
    };
    fs::rename(&partial, &finished)?;
    sync_directory(&root)?;
    Ok((finished, manifest))
}

fn fill(
    data_dir: &Path,
    target: &Path,
    previous: Option<&Path>,
    created_at: DateTime<Utc>,
) -> Result<BackupManifest> {
    let database = target.join(DATABASE);
    Datastore::snapshot(data_dir.join(DATABASE), &database)
        .context("could not copy the database")?;
    let mut sums = BTreeMap::from([(DATABASE.to_string(), digest(&database)?)]);
    let mut bytes = fs::metadata(&database)?.len();

    let copied = Datastore::open_read_only(&database)?;
    let master_key_id = copied.master_key_id()?;
    let before = match previous {
        // With another key, the same files are encrypted differently.
        Some(previous) if read_manifest(previous)?.master_key_id == master_key_id => {
            read_sums(previous)?
        }
        _ => BTreeMap::new(),
    };
    let mut unchanged_files = 0;
    for directory in DIRECTORIES {
        for file in files_in(data_dir, directory)? {
            // A stored file has another name until it is complete.
            if directory == "filestore" && !is_digest(file.rsplit('/').next().unwrap_or("")) {
                continue;
            }
            let (from, to) = (data_dir.join(&file), target.join(&file));
            make_private_dir(to.parent().unwrap_or(target))?;
            // Stored files are named after their content, so they never change. But they get longer
            // when encryption is turned on.
            let known = before.get(&file).filter(|_| directory == "filestore");
            if let (Some(sum), Some(previous)) = (known, previous) {
                let old = previous.join(&file);
                let is_same = matches!((size(&old), size(&from)), (Ok(a), Ok(b)) if a == b);
                if is_same && fs::hard_link(&old, &to).is_ok() {
                    bytes += fs::metadata(&to)?.len();
                    unchanged_files += 1;
                    sums.insert(file, sum.clone());
                    continue;
                }
            }
            match copy(&from, &to) {
                Ok((sum, size)) => {
                    bytes += size;
                    sums.insert(file, sum);
                }
                // Deleted since the directory was listed.
                Err(err) if is_not_found(&err) => {}
                Err(err) => {
                    return Err(err.context(format!("could not copy {}", from.display())));
                }
            }
        }
    }

    let audit = copied.verify_audit_chain()?;
    let text: String = sums
        .iter()
        .map(|(file, sum)| format!("{sum}  {file}\n"))
        .collect();
    write_private(&target.join(SUMS), text.as_bytes())?;
    let manifest = BackupManifest {
        format: 1,
        created_at,
        gantry_version: env!("CARGO_PKG_VERSION").to_string(),
        files: sums.len() as u64,
        bytes,
        unchanged_files,
        missing_files: missing_files(&copied, &sums)?,
        audit_entries: audit.total_entries,
        audit_head: audit.head_hash,
        master_key_id,
        sums_sha256: hex::encode(Sha256::digest(text)),
    };
    write_private(
        &target.join(MANIFEST),
        &serde_json::to_vec_pretty(&manifest)?,
    )?;
    sync_directory(target)?;
    Ok(manifest)
}

fn read_manifest(backup: &Path) -> Result<BackupManifest> {
    let manifest: BackupManifest = serde_json::from_slice(
        &fs::read(backup.join(MANIFEST))
            .with_context(|| format!("{} is not a complete backup", backup.display()))?,
    )
    .context("the description of the backup is damaged")?;
    ensure!(
        manifest.format == 1,
        "this backup was made by a newer version of Gantry ({})",
        manifest.gantry_version
    );
    Ok(manifest)
}

/// Check a backup, and return what is wrong with it.
pub fn verify(backup: &Path) -> Result<(BackupManifest, Vec<String>)> {
    let manifest = read_manifest(backup)?;
    let mut problems = Vec::new();
    if digest(&backup.join(SUMS))? != manifest.sums_sha256 {
        problems.push(format!("{SUMS} has been changed"));
    }
    let sums = read_sums(backup)?;
    for (file, expected) in &sums {
        match digest(&backup.join(file)) {
            Ok(sum) if sum == *expected => {}
            Ok(_) => problems.push(format!("{file} is damaged")),
            Err(err) if is_not_found(&err) => problems.push(format!("{file} is missing")),
            Err(err) => problems.push(format!("{file} cannot be read: {err:#}")),
        }
    }
    for directory in DIRECTORIES {
        for file in files_in(backup, directory)? {
            if !sums.contains_key(&file) {
                problems.push(format!("{file} is not part of the backup"));
            }
        }
    }
    if problems.is_empty() {
        let database = Datastore::open_read_only(backup.join(DATABASE))?;
        problems.extend(database.integrity_problems()?);
        let audit = database.verify_audit_chain()?;
        if !audit.valid {
            problems.push("the audit log has been altered".to_string());
        } else if (audit.total_entries, &audit.head_hash)
            != (manifest.audit_entries, &manifest.audit_head)
        {
            problems.push("the audit log is not the one that was backed up".to_string());
        }
        if missing_files(&database, &sums)? != manifest.missing_files {
            problems.push("the database names files that are not in the backup".to_string());
        }
    }
    Ok((manifest, problems))
}

/// Put a backup into an empty `data_dir`, after checking it.
pub fn restore(backup: &Path, data_dir: &Path) -> Result<BackupManifest> {
    let (manifest, problems) = verify(backup)?;
    if !problems.is_empty() {
        bail!("the backup cannot be used: {}", problems.join("; "));
    }
    make_private_dir(data_dir)?;
    for entry in fs::read_dir(data_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        // A new volume of the container has empty directories in it.
        ensure!(
            KEYS.iter().any(|key| name == *key) || has_no_files(&entry.path())?,
            "{} is not empty. Stop Gantry and move it out of the way first: nothing in it is overwritten",
            data_dir.display()
        );
    }
    for (file, expected) in read_sums(backup)? {
        let to = data_dir.join(&file);
        make_private_dir(to.parent().unwrap_or(data_dir))?;
        let (sum, _) =
            copy(&backup.join(&file), &to).with_context(|| format!("could not restore {file}"))?;
        ensure!(sum == expected, "{file} changed while it was restored");
    }
    sync_directory(data_dir)?;
    Ok(manifest)
}

/// Whether `path` is a directory with nothing but such directories in it.
fn has_no_files(path: &Path) -> Result<bool> {
    if !fs::symlink_metadata(path)?.is_dir() {
        return Ok(false);
    }
    for entry in fs::read_dir(path)? {
        if !has_no_files(&entry?.path())? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The newest complete backup under `root`.
fn latest(root: &Path) -> Result<Option<PathBuf>> {
    let mut backups = Vec::new();
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let is_backup = entry.file_name().to_string_lossy().starts_with(PREFIX);
        if is_backup && entry.path().join(MANIFEST).is_file() {
            backups.push(entry.path());
        }
    }
    Ok(backups.into_iter().max())
}

/// Files that the database names and that are not among `sums`.
fn missing_files(database: &Datastore, sums: &BTreeMap<String, String>) -> Result<Vec<String>> {
    let stored: BTreeSet<&str> = sums
        .keys()
        .filter_map(|file| file.strip_prefix("filestore/")?.rsplit('/').next())
        .collect();
    let named = database.stored_file_digests()?;
    Ok(named
        .into_iter()
        .filter(|sha256| !stored.contains(sha256.as_str()))
        .collect())
}

/// The regular files below `root/directory`, relative to `root`. Links are left out, because they
/// can lead anywhere.
fn files_in(root: &Path, directory: &str) -> Result<BTreeSet<String>> {
    let mut found = BTreeSet::new();
    let mut waiting = vec![directory.to_string()];
    while let Some(directory) = waiting.pop() {
        let entries = match fs::read_dir(root.join(&directory)) {
            Ok(entries) => entries,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => return Err(err).with_context(|| format!("could not read {directory}")),
        };
        for entry in entries {
            let entry = entry?;
            let Ok(name) = entry.file_name().into_string() else {
                bail!("a file in {directory} has a name that is not text");
            };
            ensure!(
                !name.contains(['\n', '\r']),
                "a file in {directory} has a line break in its name"
            );
            let path = format!("{directory}/{name}");
            match entry.file_type() {
                Ok(kind) if kind.is_dir() => waiting.push(path),
                Ok(kind) if kind.is_file() => {
                    found.insert(path);
                }
                _ => {}
            }
        }
    }
    Ok(found)
}

fn size(path: &Path) -> std::io::Result<u64> {
    Ok(fs::metadata(path)?.len())
}

fn is_digest(name: &str) -> bool {
    name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit())
}

fn read_sums(backup: &Path) -> Result<BTreeMap<String, String>> {
    let text = fs::read_to_string(backup.join(SUMS))
        .with_context(|| format!("{} has no {SUMS}", backup.display()))?;
    text.lines()
        .map(|line| {
            let (sum, file) = line
                .split_once("  ")
                .with_context(|| format!("{SUMS} has a line that cannot be read"))?;
            // It says what is written where when the backup is restored.
            let is_inside = file == DATABASE
                || DIRECTORIES.iter().any(|d| {
                    file.strip_prefix(d)
                        .is_some_and(|rest| rest.starts_with('/'))
                });
            let is_plain = !file.contains('\\')
                && file.split('/').all(|part| !matches!(part, "" | "." | ".."));
            ensure!(is_inside && is_plain, "{SUMS} names {file:?}");
            Ok((file.to_string(), sum.to_string()))
        })
        .collect()
}

/// Copy a file, and return the digest and size of the copy.
fn copy(from: &Path, to: &Path) -> Result<(String, u64)> {
    let source = fs::File::open(from)?;
    let mut target = new_private_file(to)?;
    let copied = read_through(source, |bytes| target.write_all(bytes))?;
    target.sync_all()?;
    Ok(copied)
}

fn digest(path: &Path) -> Result<String> {
    Ok(read_through(fs::File::open(path)?, |_| Ok(()))?.0)
}

/// Read a file to its end, and return its digest and size.
fn read_through(
    mut file: fs::File,
    mut each: impl FnMut(&[u8]) -> std::io::Result<()>,
) -> std::io::Result<(String, u64)> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; 256 * 1024];
    let mut size = 0;
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            return Ok((hex::encode(hasher.finalize()), size));
        }
        hasher.update(&buffer[..n]);
        each(&buffer[..n])?;
        size += n as u64;
    }
}

fn new_private_file(path: &Path) -> std::io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

fn make_private_dir(path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
        .create(path)
        .with_context(|| format!("could not create {}", path.display()))
}

fn is_not_found(err: &anyhow::Error) -> bool {
    err.downcast_ref::<std::io::Error>()
        .is_some_and(|err| err.kind() == ErrorKind::NotFound)
}
