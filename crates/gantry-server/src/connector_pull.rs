//! Pulls files from remote servers into a connector's staging directory.
//!
//! The rule throughout: a remote file is deleted only after its bytes are safely on local disk.
//! Every failure leaves the remote copy in place, so the worst outcome is ingesting a file twice.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use chrono::Utc;
use gantry_core::{
    claimed_file, is_claimed, is_partial_upload_name, is_too_large, local_name_for_remote,
    remote_file_problem, resolve_mft_secret, RemoteMftObject, TOO_LARGE_PROBLEM,
};
use gantry_models::{ConnectorKind, MftEndpointConfig, TransferConnector};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::routes::transfers::sha256_hex;
use crate::routes::transfers::MAX_CONNECTOR_SWEEP_FILES;
use crate::state::AppState;

/// Files in a watch directory with this prefix are Gantry's own unfinished writes.
pub(crate) const TEMP_PREFIX: &str = ".tmp-";
const MAX_LISTING_PAGES: usize = 50;
/// Time between listing a file and downloading it. A file that changes size in between is still
/// being uploaded.
const REMOTE_SETTLE: Duration = Duration::from_secs(2);
/// Most bytes fetched from an SFTP or SMB server in one sweep.
const MAX_SWEEP_BYTES: u64 = 256 * 1024 * 1024;
/// SFTP listings give times to the minute, so a rewrite within the same minute looks like the same
/// version. A file left at its source is compared once more after this long.
const RECHECK_AFTER_SECS: i64 = 61;

/// Where each connector's next listing resumes when the last one stopped before the end, so files
/// after a long run of already ingested ones are still reached.
static LISTING_POSITIONS: LazyLock<Mutex<HashMap<(String, String), String>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Files that could not be downloaded, by connector and source, and in what order that happened.
/// They wait behind the others, or enough of them would take every place in every sweep.
static FAILED_DOWNLOADS: LazyLock<Mutex<HashMap<(String, String), FailedFiles>>> =
    LazyLock::new(Mutex::default);
type FailedFiles = HashMap<String, u64>;

fn note(name: &str, status: &str, reason: impl std::fmt::Display) -> Value {
    json!({ "filename": name, "status": status, "reason": reason.to_string() })
}

/// One connector's pull into its staging directory.
struct Pull<'a> {
    state: &'a AppState,
    conn: &'a TransferConnector,
    mft: &'a MftEndpointConfig,
    staging: &'a Path,
    /// Identifies the server and folder, so changing either starts a fresh history.
    source: String,
    /// Ignore files this connector has already ingested and left at the source.
    skip_seen: bool,
    /// Content hashes of files being compared once more, by remote name.
    rechecks: HashMap<String, String>,
    notes: Vec<Value>,
}

/// Pull waiting files from the connector's remote server into `staging`.
///
/// Returns a note for each file that could not be pulled or removed. Fails only when the server
/// itself cannot be used.
pub(crate) async fn pull_remote_files(
    state: &AppState,
    conn: &TransferConnector,
    staging: &Path,
    skip_seen: bool,
) -> Result<Vec<Value>> {
    let Some(ref mft) = conn.mft_config else {
        return Ok(Vec::new());
    };
    let mut pull = Pull {
        state,
        conn,
        mft,
        staging,
        source: source_id(conn.kind, mft),
        skip_seen,
        rechecks: HashMap::new(),
        notes: Vec::new(),
    };
    match conn.kind {
        ConnectorKind::S3 => pull.pull_s3().await?,
        ConnectorKind::AzureBlob => pull.pull_azure().await?,
        ConnectorKind::Sharepoint => pull.pull_sharepoint().await?,
        ConnectorKind::Sftp | ConnectorKind::Smb => pull.pull_file_server().await?,
        ConnectorKind::WatchedFolder | ConnectorKind::ScheduledPull => {}
    }
    Ok(pull.notes)
}

/// What the connector's history says about a file at the source.
enum History {
    New,
    Ingested,
    /// Ingested, but the version marker is too coarse to be sure this is the same content.
    Recheck(String),
}

fn source_id(kind: ConnectorKind, mft: &MftEndpointConfig) -> String {
    let source = json!([
        kind.as_str(),
        mft.endpoint.trim(),
        mft.port,
        mft.bucket_or_drive,
        mft.region_or_tenant,
        mft.username_or_client_id,
        mft.remote_inbound_path.trim(),
    ]);
    sha256_hex(source.to_string().as_bytes())[..16].to_string()
}

/// A version recorded together with the content it stood for and when that was read.
fn provisional_version(version: &str, sha256: &str) -> String {
    format!("{version}?{}:{sha256}", Utc::now().timestamp())
}

fn read_history(recorded: Option<&str>, version: &str, now: i64) -> History {
    let Some(recorded) = recorded else {
        return History::New;
    };
    if recorded == version {
        return History::Ingested;
    }
    let provisional = recorded
        .strip_prefix(version)
        .and_then(|rest| rest.strip_prefix('?'))
        .and_then(|rest| rest.split_once(':'));
    match provisional {
        Some((at, sha256)) => match at.parse::<i64>() {
            Ok(at) if now.saturating_sub(at) < RECHECK_AFTER_SECS => History::Ingested,
            _ => History::Recheck(sha256.to_string()),
        },
        None => History::New,
    }
}

impl Pull<'_> {
    fn object_key(&self, file: &RemoteMftObject) -> String {
        format!("{}/{}", self.source, file.remote_key)
    }

    fn history(&self, file: &RemoteMftObject) -> Result<History> {
        if !self.skip_seen {
            return Ok(History::New);
        }
        let recorded = self
            .state
            .db()
            .connector_object_version(&self.conn.id, &self.object_key(file))?;
        Ok(read_history(
            recorded.as_deref(),
            &file.version,
            Utc::now().timestamp(),
        ))
    }

    /// Put files that failed before after the rest, longest ago first.
    fn failed_last(&self, files: Vec<RemoteMftObject>) -> Vec<RemoteMftObject> {
        let failures = FAILED_DOWNLOADS.lock().unwrap_or_else(|e| e.into_inner());
        let Some(failed) = failures.get(&(self.conn.id.clone(), self.source.clone())) else {
            return files;
        };
        let (mut again, mut ordered): (Vec<_>, Vec<_>) = files
            .into_iter()
            .partition(|file| failed.contains_key(&file.remote_key));
        again.sort_by_key(|file| failed.get(&file.remote_key).copied());
        ordered.append(&mut again);
        ordered
    }

    fn failed_before(&self, file: &RemoteMftObject) -> bool {
        FAILED_DOWNLOADS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(self.conn.id.clone(), self.source.clone()))
            .is_some_and(|failed| failed.contains_key(&file.remote_key))
    }

    fn remember_download(&self, file: &RemoteMftObject, worked: bool) {
        /// Far more than one sweep can meet. Beyond it, start again.
        const MOST_REMEMBERED: usize = 10_000;
        let mut failures = FAILED_DOWNLOADS.lock().unwrap_or_else(|e| e.into_inner());
        let failed = failures
            .entry((self.conn.id.clone(), self.source.clone()))
            .or_default();
        if worked {
            failed.remove(&file.remote_key);
            return;
        }
        if failed.len() >= MOST_REMEMBERED {
            failed.clear();
        }
        let last = failed.values().copied().max().unwrap_or(0);
        failed.insert(file.remote_key.clone(), last + 1);
    }

    fn mark_seen(&self, file: &RemoteMftObject) -> Result<()> {
        self.record(file, &file.version)
    }

    fn record(&self, file: &RemoteMftObject, version: &str) -> Result<()> {
        Ok(self.state.db().record_connector_object(
            &self.conn.id,
            &self.object_key(file),
            version,
        )?)
    }

    /// Collect files to pull from a store that lists its contents in pages.
    async fn list_wanted<F, Fut>(&mut self, list_page: F) -> Result<Vec<RemoteMftObject>>
    where
        F: Fn(Option<String>) -> Fut,
        Fut: Future<Output = Result<gantry_core::ObjectPage>>,
    {
        let positions = || LISTING_POSITIONS.lock().unwrap_or_else(|e| e.into_inner());
        let position_key = (self.conn.id.clone(), self.source.clone());
        // Taking the position out means a stale one can fail only once.
        let mut page_token = positions().remove(&position_key);
        if !self.skip_seen {
            page_token = None;
        }

        let mut wanted = Vec::new();
        let mut again = Vec::new();
        for _ in 0..MAX_LISTING_PAGES {
            let (page, next) = list_page(page_token.clone()).await?;
            for file in page {
                if matches!(self.history(&file)?, History::Ingested) {
                    continue;
                }
                if is_too_large(&file) {
                    self.notes
                        .push(note(&file.filename, "error", TOO_LARGE_PROBLEM));
                } else if self.failed_before(&file) {
                    again.push(file);
                } else {
                    wanted.push(file);
                }
            }
            if wanted.len() >= MAX_CONNECTOR_SWEEP_FILES {
                // Come back to this page, which may hold more than one sweep takes.
                break;
            }
            page_token = next;
            if page_token.is_none() {
                break;
            }
        }
        if let Some(token) = page_token.filter(|_| self.skip_seen) {
            positions().insert(position_key, token);
        }
        wanted.extend(self.failed_last(again));
        wanted.truncate(MAX_CONNECTOR_SWEEP_FILES);
        Ok(wanted)
    }

    /// Note the outcome of deleting an ingested file. `Ok(false)` means it had been replaced.
    fn after_delete(&mut self, file: &RemoteMftObject, deleted: Result<bool>) -> Result<()> {
        match deleted {
            Ok(true) => Ok(()),
            Ok(false) => {
                self.notes.push(note(
                    &file.filename,
                    "waiting",
                    "replaced on the server during ingestion; the new version is still to come",
                ));
                Ok(())
            }
            Err(err) => self.left_at_source(file, err),
        }
    }

    async fn pull_s3(&mut self) -> Result<()> {
        let http = &self.state.oidc_http;
        let mft = self.mft;
        let secret = resolve_mft_secret(mft)?.unwrap_or_default();
        let secret = secret.as_str();
        let wanted = self
            .list_wanted(|token| async move {
                gantry_core::s3_list_page(http, mft, secret, token.as_deref()).await
            })
            .await?;

        for file in wanted {
            let fetched = gantry_core::s3_get_object(http, mft, secret, &file.remote_key).await;
            if !self.stage(&file, fetched).await? {
                continue;
            }
            if self.conn.delete_source_after_ingest {
                let deleted = gantry_core::s3_delete_object(http, mft, secret, &file).await;
                self.after_delete(&file, deleted)?;
            } else {
                self.mark_seen(&file)?;
            }
        }
        Ok(())
    }

    async fn pull_azure(&mut self) -> Result<()> {
        let http = &self.state.oidc_http;
        let mft = self.mft;
        let secret = resolve_mft_secret(mft)?;
        let auth = gantry_core::azure_blob_resolve_auth(http, mft, secret.as_deref()).await?;
        let auth = &auth;
        let wanted = self
            .list_wanted(|marker| async move {
                gantry_core::azure_blob_list_page(http, mft, auth, marker.as_deref()).await
            })
            .await?;

        for file in wanted {
            let fetched =
                gantry_core::azure_blob_get_object(http, mft, auth, &file.remote_key).await;
            if !self.stage(&file, fetched).await? {
                continue;
            }
            if self.conn.delete_source_after_ingest {
                let deleted = gantry_core::azure_blob_delete_object(http, mft, auth, &file).await;
                self.after_delete(&file, deleted)?;
            } else {
                self.mark_seen(&file)?;
            }
        }
        Ok(())
    }

    /// Gantry does not delete from SharePoint, so ingested files are always remembered.
    async fn pull_sharepoint(&mut self) -> Result<()> {
        let http = &self.state.oidc_http;
        let mft = self.mft;
        let secret = resolve_mft_secret(mft)?.unwrap_or_default();
        let bearer = gantry_core::sharepoint_acquire_token(http, mft, &secret).await?;
        let bearer = bearer.as_str();
        let wanted = self
            .list_wanted(|link| async move {
                gantry_core::sharepoint_list_page(http, mft, bearer, link.as_deref()).await
            })
            .await?;

        for file in wanted {
            let fetched =
                gantry_core::sharepoint_download_item(http, mft, bearer, &file.remote_key).await;
            if self.stage(&file, fetched).await? {
                self.mark_seen(&file)?;
            }
        }
        Ok(())
    }

    async fn list_file_server(&self, password: Option<&str>) -> Result<Vec<RemoteMftObject>> {
        if self.conn.kind == ConnectorKind::Smb {
            gantry_core::smb_list_files(self.mft, password).await
        } else {
            gantry_core::sftp_list_files(self.mft).await
        }
    }

    /// SFTP and SMB servers expose files while they are still being written, so each file must
    /// look the same over a short wait and again after the download.
    async fn pull_file_server(&mut self) -> Result<()> {
        let password = match self.conn.kind {
            ConnectorKind::Smb => resolve_mft_secret(self.mft)?,
            _ => None,
        };
        let password = password.as_deref();

        let mut wanted: Vec<RemoteMftObject> = Vec::new();
        let mut budget = MAX_SWEEP_BYTES;
        let listed = self.list_file_server(password).await?;
        for file in self.failed_last(listed) {
            if is_partial_upload_name(&file.remote_key) {
                continue;
            }
            match self.history(&file)? {
                History::New => {}
                History::Ingested => continue,
                History::Recheck(sha256) => {
                    self.rechecks.insert(file.remote_key.clone(), sha256);
                }
            }
            if let Some(problem) = remote_file_problem(&file) {
                self.notes.push(note(&file.filename, "error", problem));
                continue;
            }
            let size = file.size.unwrap_or(0);
            if wanted.len() >= MAX_CONNECTOR_SWEEP_FILES || size > budget {
                break;
            }
            budget -= size;
            wanted.push(file);
        }
        if wanted.is_empty() {
            return Ok(());
        }
        tokio::time::sleep(REMOTE_SETTLE).await;
        let settled = self.list_file_server(password).await?;
        wanted.retain(|file| {
            let unchanged = settled.contains(file);
            if !unchanged {
                self.notes
                    .push(note(&file.filename, "waiting", "file is still changing"));
            }
            unchanged
        });
        if wanted.is_empty() {
            return Ok(());
        }

        // Only this connector uses this directory, and only one sweep per connector runs at once.
        let downloads = self
            .staging
            .join(format!("{TEMP_PREFIX}pull-{}", self.conn.id));
        if tokio::fs::try_exists(&downloads).await? {
            tokio::fs::remove_dir_all(&downloads).await?;
        }
        tokio::fs::create_dir(&downloads).await?;
        let result = self.download_and_stage(wanted, &downloads, password).await;
        let _ = tokio::fs::remove_dir_all(&downloads).await;
        let staged = result?;

        if staged.is_empty() || !self.conn.delete_source_after_ingest {
            return Ok(());
        }
        let remaining = if self.conn.kind == ConnectorKind::Smb {
            gantry_core::smb_delete_files(self.mft, password, &staged).await
        } else {
            gantry_core::sftp_delete_files(self.mft, &staged).await
        };
        match remaining {
            Ok(remaining) => {
                let left: HashSet<_> = remaining.iter().map(|f| f.remote_key.as_str()).collect();
                for file in &staged {
                    if left.contains(file.remote_key.as_str()) {
                        self.left_at_source(file, "the server refused to delete it")?;
                    }
                }
            }
            Err(err) => {
                for file in &staged {
                    self.left_at_source(file, &err)?;
                }
            }
        }
        Ok(())
    }

    /// Returns the files that are safely in staging and can be deleted from the server.
    async fn download_and_stage(
        &mut self,
        wanted: Vec<RemoteMftObject>,
        downloads: &Path,
        password: Option<&str>,
    ) -> Result<Vec<RemoteMftObject>> {
        // Files to be deleted later are renamed first, so that what is deleted is what was read.
        let mut listed_names = Vec::new();
        let mut files = Vec::new();
        for file in wanted {
            let claim = self
                .conn
                .delete_source_after_ingest
                .then(|| claimed_file(&file))
                .flatten();
            files.push(claim.unwrap_or_else(|| file.clone()));
            listed_names.push(file.remote_key);
        }
        let renames: Vec<(&str, &str)> = listed_names
            .iter()
            .zip(&files)
            .map(|(from, to)| (from.as_str(), to.remote_key.as_str()))
            .filter(|(from, to)| from != to)
            .collect();
        let after = if self.conn.kind == ConnectorKind::Smb {
            gantry_core::smb_fetch_files(self.mft, password, &renames, &files, downloads).await?
        } else {
            gantry_core::sftp_fetch_files(self.mft, &renames, &files, downloads).await?
        };

        let mut staged = Vec::new();
        for (idx, file) in files.iter().enumerate() {
            let path = downloads.join(idx.to_string());
            let fetched = match tokio::fs::metadata(&path).await {
                Ok(meta) if !after.contains(file) || file.size != Some(meta.len()) => {
                    // Still being written. The next sweep will try again.
                    self.notes
                        .push(note(&file.filename, "waiting", "file is still changing"));
                    continue;
                }
                Ok(_) => tokio::fs::read(&path).await.map_err(Into::into),
                Err(_) => Err(anyhow::anyhow!("the server did not send the file")),
            };
            let sha256 = fetched.as_deref().map(sha256_hex).unwrap_or_default();
            let recheck = self.rechecks.remove(&file.remote_key);
            if recheck.as_ref() == Some(&sha256) {
                self.mark_seen(file)?;
                continue;
            }
            if !self.stage(file, fetched).await? {
                continue;
            }
            if self.conn.delete_source_after_ingest {
                if file.remote_key == listed_names[idx] && !is_claimed(file) {
                    self.left_at_source(file, "its name is too long to delete it safely")?;
                } else {
                    staged.push(file.clone());
                }
            } else if recheck.is_some() {
                // A later rewrite gets a different time, so this version is now certain.
                self.mark_seen(file)?;
            } else {
                self.record(file, &provisional_version(&file.version, &sha256))?;
            }
        }
        Ok(staged)
    }

    /// Write a downloaded file to staging. Returns whether it is safely there.
    async fn stage(&mut self, file: &RemoteMftObject, fetched: Result<Vec<u8>>) -> Result<bool> {
        self.remember_download(file, fetched.is_ok());
        let stored = match fetched {
            Ok(bytes) => {
                let dir = self.staging.to_path_buf();
                let target = file.clone();
                tokio::task::spawn_blocking(move || write_durably(&dir, &target, &bytes)).await?
            }
            Err(err) => Err(err),
        };
        match stored {
            Ok(()) => Ok(true),
            Err(err) => {
                self.notes
                    .push(note(&file.filename, "error", format!("pull failed: {err}")));
                Ok(false)
            }
        }
    }

    /// Record a file that was ingested but is still on the server, so it is not ingested again.
    fn left_at_source(
        &mut self,
        file: &RemoteMftObject,
        reason: impl std::fmt::Display,
    ) -> Result<()> {
        self.mark_seen(file)?;
        self.notes.push(note(
            &file.filename,
            "source_not_deleted",
            format!("ingested, but still on the remote server: {reason}"),
        ));
        Ok(())
    }
}

/// Pick a staging name, keeping remote files apart when they share a leaf name or differ only in
/// characters that are not allowed locally.
fn staging_path(dir: &Path, file: &RemoteMftObject) -> PathBuf {
    let plain = dir.join(local_name_for_remote(file, false));
    if !plain.exists() {
        return plain;
    }
    let tagged = dir.join(local_name_for_remote(file, true));
    if !tagged.exists() {
        return tagged;
    }
    dir.join(format!("{}_{}", Uuid::new_v4().simple(), file.filename))
}

/// Write a file so that it survives a crash, never appearing under its final name half-written.
fn write_durably(dir: &Path, file: &RemoteMftObject, bytes: &[u8]) -> Result<()> {
    let temp = dir.join(format!("{TEMP_PREFIX}{}", Uuid::new_v4().simple()));
    let written = (|| {
        let mut out = std::fs::File::create_new(&temp)?;
        out.write_all(bytes)?;
        out.sync_all()?;
        std::fs::rename(&temp, staging_path(dir, file))?;
        #[cfg(unix)]
        std::fs::File::open(dir)?.sync_all()?;
        std::io::Result::Ok(())
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    written.context("could not store the file locally")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_leaf_name_from_two_folders_never_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        for (key, body) in [("a/report.pdf", b"first"), ("b/report.pdf", b"other")] {
            let file = RemoteMftObject {
                remote_key: key.to_string(),
                filename: "report.pdf".to_string(),
                size: Some(5),
                version: String::new(),
                etag: None,
            };
            write_durably(dir.path(), &file, body).unwrap();
        }
        let mut bodies: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| std::fs::read(e.unwrap().path()).unwrap())
            .collect();
        bodies.sort();
        assert_eq!(bodies, [b"first".to_vec(), b"other".to_vec()]);
    }

    #[tokio::test]
    async fn a_long_run_of_ingested_files_does_not_hide_the_ones_after_it() {
        let dir = tempfile::tempdir().unwrap();
        let storage = gantry_store::Storage::open(
            dir.path(),
            gantry_markings::ClassificationEngine::default(),
        )
        .unwrap();
        let engine = gantry_core::GantryEngine::with_defaults(storage);
        let state = AppState::new(engine, false, None, 500);
        let conn: TransferConnector = serde_json::from_value(json!({
            "id": "long-listing", "name": "x", "kind": "s3", "watch_subdir": "a",
            "output_subdir": "b", "quarantine_subdir": "c",
        }))
        .unwrap();
        let mft = MftEndpointConfig::default();
        let mut pull = Pull {
            state: &state,
            conn: &conn,
            mft: &mft,
            staging: dir.path(),
            source: source_id(conn.kind, &mft),
            skip_seen: true,
            rechecks: HashMap::new(),
            notes: Vec::new(),
        };
        let file = |page: usize| RemoteMftObject {
            remote_key: format!("{page}.csv"),
            filename: format!("{page}.csv"),
            size: Some(1),
            version: "1".to_string(),
            etag: None,
        };
        // One page more than a single sweep reads, with only the last file still to come.
        for page in 0..MAX_LISTING_PAGES {
            pull.mark_seen(&file(page)).unwrap();
        }
        let list = |token: Option<String>| async move {
            let page: usize = token.map_or(0, |t| t.parse().unwrap());
            let next = (page < MAX_LISTING_PAGES).then(|| (page + 1).to_string());
            Ok((vec![file(page)], next))
        };
        assert!(pull.list_wanted(list).await.unwrap().is_empty());
        let wanted = pull.list_wanted(list).await.unwrap();
        assert_eq!(wanted, [file(MAX_LISTING_PAGES)]);
    }

    #[test]
    fn coarse_versions_are_compared_once_more() {
        let version = "5;Dec 24 11:32";
        let recorded = format!("{version}?1000:abc");
        assert!(matches!(read_history(None, version, 0), History::New));
        assert!(matches!(
            read_history(Some(version), version, 0),
            History::Ingested
        ));
        assert!(matches!(
            read_history(Some(&recorded), version, 1030),
            History::Ingested
        ));
        assert!(matches!(
            read_history(Some(&recorded), version, 1061),
            History::Recheck(sha) if sha == "abc"
        ));
        assert!(matches!(
            read_history(Some(&recorded), "5;Dec 24 11:33", 1061),
            History::New
        ));
    }

    #[test]
    fn changing_the_server_or_folder_starts_a_new_history() {
        let mut mft = MftEndpointConfig {
            endpoint: "files.example.test".to_string(),
            remote_inbound_path: "in".to_string(),
            ..Default::default()
        };
        let before = source_id(ConnectorKind::Sftp, &mft);
        assert_eq!(before, source_id(ConnectorKind::Sftp, &mft));
        mft.remote_inbound_path = "other".to_string();
        assert_ne!(before, source_id(ConnectorKind::Sftp, &mft));
    }

    #[test]
    fn failed_local_write_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let file = RemoteMftObject {
            remote_key: "x".to_string(),
            filename: "x".to_string(),
            size: Some(1),
            version: String::new(),
            etag: None,
        };
        assert!(write_durably(&dir.path().join("missing"), &file, b"x").is_err());
    }
}
