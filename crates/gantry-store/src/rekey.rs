//! Encrypting everything in a data directory with another master key, while Gantry is stopped.
//!
//! Every stored file and secret says which key it was encrypted with. So this can be interrupted at
//! any point, and goes on where it stopped when it is started again with the same two keys. Until
//! it is finished, the database has a mark that keeps Gantry from starting.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;

use rusqlite::params;
use uuid::Uuid;

use crate::crypto::{blob_key_id, encrypted_string_key_id, AtRestCipher};
use crate::datastore::{change_documents, secrets_in, Datastore, SecretColumn, SECRET_COLUMNS};
use crate::error::{StoreError, StoreResult};
use crate::filestore::{content_matches_key, is_sha256_hex_bytes};

/// Kept in `system_meta` from the first change to the last, with the identifier of the new key.
pub(crate) const UNFINISHED: &str = "master_key_change";

/// What was encrypted with the new key.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Rekeyed {
    pub files: u64,
    pub secrets: u64,
    /// What could not be read with the old key either, and was left as it is.
    pub unreadable: Vec<String>,
}

/// Encrypt the files and secrets in `data_dir` with `new`. They may be encrypted with `old`, or not
/// at all. `progress` is told how many files of how many are done.
pub fn change_master_key(
    data_dir: &Path,
    old: Option<&AtRestCipher>,
    new: &AtRestCipher,
    progress: impl Fn(usize, usize) + Sync,
) -> StoreResult<Rekeyed> {
    let database = data_dir.join("gantry.db");
    if !database.is_file() {
        return Err(StoreError::Crypto(format!(
            "there is no Gantry database in {}",
            data_dir.display()
        )));
    }
    let _alone = DataDirLock::exclusive(data_dir)?;
    let db = Datastore::open(&database)?;
    let used = db.master_key_id()?;
    let is_right_key = |used: &str| used == new.key_id() || old.is_some_and(|k| k.key_id() == used);
    if let Some(used) = used.as_deref().filter(|used| !is_right_key(used)) {
        return Err(StoreError::Crypto(format!(
            "this data is encrypted with master key '{used}', which is neither the key that Gantry \
             has now nor the new one"
        )));
    }
    let unfinished = db.meta(UNFINISHED)?;
    if let Some(other) = unfinished.filter(|id| id != new.key_id()) {
        return Err(StoreError::Crypto(format!(
            "a change to master key '{other}' was interrupted. Finish that first"
        )));
    }
    db.set_meta(UNFINISHED, Some(new.key_id()))?;
    // This also makes sure that the mark is on the disk before the first file changes.
    db.empty_write_ahead_log();

    let mut done = rekey_files(&data_dir.join("filestore"), old, new, progress)?;
    rekey_secrets(&db, old, new, &mut done)?;
    let detail = serde_json::json!({
        "previous": used,
        "files": done.files,
        "secrets": done.secrets,
        "unreadable": done.unreadable.len(),
    });
    db.append_audit_log(
        "system",
        "storage.master_key.change",
        new.key_id(),
        "success",
        detail,
    )?;
    // So that nothing of what the old key can read is left in it.
    db.empty_write_ahead_log();
    Ok(done)
}

fn rekey_files(
    filestore: &Path,
    old: Option<&AtRestCipher>,
    new: &AtRestCipher,
    progress: impl Fn(usize, usize) + Sync,
) -> StoreResult<Rekeyed> {
    let mut files = Vec::new();
    let mut waiting = vec![filestore.to_path_buf()];
    while let Some(directory) = waiting.pop() {
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_dir() {
                waiting.push(entry.path());
            } else if kind.is_file() && is_sha256_hex_bytes(entry.file_name().as_encoded_bytes()) {
                files.push(entry.path());
            }
        }
    }

    let (next, changed) = (AtomicUsize::new(0), AtomicU64::new(0));
    let unreadable = Mutex::new(Vec::new());
    let work = || -> StoreResult<()> {
        while let Some(file) = files.get(next.fetch_add(1, Ordering::Relaxed)) {
            match rekey_file(file, old, new) {
                Ok(true) => {
                    changed.fetch_add(1, Ordering::Relaxed);
                }
                Ok(false) => {}
                Err(StoreError::Crypto(why)) => {
                    let mut unreadable = unreadable.lock().unwrap_or_else(|e| e.into_inner());
                    unreadable.push(format!("{}: {why}", file.display()));
                }
                Err(err) => {
                    // The others need not go on.
                    next.store(files.len(), Ordering::Relaxed);
                    return Err(err);
                }
            }
            progress(next.load(Ordering::Relaxed).min(files.len()), files.len());
        }
        Ok(())
    };
    let workers = std::thread::available_parallelism().map_or(2, |n| n.get().min(8));
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..workers).map(|_| scope.spawn(work)).collect();
        workers
            .into_iter()
            .try_for_each(|w| w.join().expect("a worker does not panic"))
    })?;
    let mut unreadable = unreadable.into_inner().unwrap_or_else(|e| e.into_inner());
    unreadable.sort();
    Ok(Rekeyed {
        files: changed.into_inner(),
        secrets: 0,
        unreadable,
    })
}

/// Encrypt one stored file with `new`. `false` if it already is.
fn rekey_file(path: &Path, old: Option<&AtRestCipher>, new: &AtRestCipher) -> StoreResult<bool> {
    let sha256 = path.file_name().unwrap_or_default().to_string_lossy();
    let mut stored = Vec::new();
    fs::File::open(path)?.read_to_end(&mut stored)?;
    let content = if content_matches_key(&sha256, &stored) {
        stored
    } else {
        match (blob_key_id(&stored).as_deref(), old) {
            (Some(id), _) if id == new.key_id() => return Ok(false),
            (Some(id), Some(old)) if id == old.key_id() => old.decrypt_blob(&sha256, &stored)?,
            (Some(id), _) => {
                return Err(StoreError::Crypto(format!(
                    "it is encrypted with master key '{id}'"
                )))
            }
            (None, _) => return Err(StoreError::Crypto("it is damaged".to_string())),
        }
    };

    let directory = path.parent().unwrap_or(Path::new("."));
    let temporary = directory.join(format!(".{sha256}.{}.tmp", Uuid::new_v4().simple()));
    let result = write_private(&temporary, &new.encrypt_blob(&sha256, &content)?)
        .and_then(|()| fs::rename(&temporary, path))
        // The new name has to be on the disk before the database says which key is used.
        .and_then(|()| sync_directory(directory));
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result?;
    Ok(true)
}

fn rekey_secrets(
    db: &Datastore,
    old: Option<&AtRestCipher>,
    new: &AtRestCipher,
    done: &mut Rekeyed,
) -> StoreResult<()> {
    db.in_transaction(|tx| {
        for SecretColumn {
            table,
            key,
            value,
            context,
        } in SECRET_COLUMNS
        {
            let mut select = tx.prepare(&format!("SELECT {key}, {value} FROM {table}"))?;
            let rows = select
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            let update = format!("UPDATE {table} SET {value} = ?1 WHERE {key} = ?2");
            for (id, stored) in rows {
                let context = format!("{context}:{id}");
                match rekeyed(&context, &stored, old, new) {
                    Ok(Some(encrypted)) => {
                        tx.execute(&update, params![encrypted, id])?;
                        done.secrets += 1;
                    }
                    Ok(None) => {}
                    Err(why) => done.unreadable.push(format!("{context}: {why}")),
                }
            }
        }
        change_documents(tx, |table, id, document| {
            let mut changed = 0;
            for secret in secrets_in(table, document) {
                let context = format!("{table}:{id}");
                match rekeyed(&context, secret.as_str().unwrap_or_default(), old, new) {
                    Ok(Some(encrypted)) => {
                        *secret = encrypted.into();
                        changed += 1;
                    }
                    Ok(None) => {}
                    Err(why) => done.unreadable.push(format!("{context}: {why}")),
                }
            }
            done.secrets += changed;
            Ok(changed)
        })?;
        Datastore::write_meta(tx, "master_key_id", Some(new.key_id()))?;
        Datastore::write_meta(tx, UNFINISHED, None)
    })
}

/// `stored` encrypted with `new`, or `None` if it already is.
fn rekeyed(
    context: &str,
    stored: &str,
    old: Option<&AtRestCipher>,
    new: &AtRestCipher,
) -> StoreResult<Option<String>> {
    let secret = match (encrypted_string_key_id(stored), old) {
        (None, _) => stored.to_string(),
        (Some(key_id), _) if key_id == new.key_id() => return Ok(None),
        (Some(_), Some(old)) => old.decrypt_string(context, stored)?,
        (Some(key_id), None) => {
            return Err(StoreError::Crypto(format!(
                "it is encrypted with master key '{key_id}'"
            )))
        }
    };
    new.encrypt_string(context, &secret).map(Some)
}

/// Write a new file that only its owner can read, down to the disk.
pub fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Make sure that new names in a directory survive a power cut.
pub fn sync_directory(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    fs::File::open(path)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Says that somebody works with a data directory, until it is dropped.
///
/// Servers share it, because a new one can start before the old one has stopped. What must not
/// happen next to a server takes it alone.
#[derive(Debug)]
pub struct DataDirLock {
    _file: fs::File,
}

impl DataDirLock {
    fn file(data_dir: &Path) -> std::io::Result<fs::File> {
        let mut options = fs::OpenOptions::new();
        options.read(true).append(true).create(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        options.open(Self::path(data_dir))
    }

    fn path(data_dir: &Path) -> PathBuf {
        data_dir.join("gantry.lock")
    }

    pub fn shared(data_dir: &Path) -> std::io::Result<Self> {
        let file = Self::file(data_dir)?;
        file.try_lock_shared()?;
        Ok(Self { _file: file })
    }

    pub fn exclusive(data_dir: &Path) -> StoreResult<Self> {
        let file = Self::file(data_dir)?;
        match file.try_lock() {
            Ok(()) => Ok(Self { _file: file }),
            Err(fs::TryLockError::WouldBlock) => Err(StoreError::Crypto(format!(
                "Gantry is running with {}. Stop it first",
                data_dir.display()
            ))),
            Err(fs::TryLockError::Error(err)) => Err(err.into()),
        }
    }
}
