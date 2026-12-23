//! Pulls files from remote servers into a connector's staging directory.
//!
//! The rule throughout: a remote file is deleted only after its bytes are safely on local disk.
//! Every failure leaves the remote copy in place, so the worst outcome is ingesting a file twice.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use gantry_core::{
    is_partial_upload_name, local_name_for_remote, remote_file_problem, resolve_mft_secret,
    RemoteMftObject,
};
use gantry_models::{ConnectorKind, MftEndpointConfig, TransferConnector};
use serde_json::{json, Value};
use uuid::Uuid;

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

fn note(name: &str, status: &str, reason: impl std::fmt::Display) -> Value {
    json!({ "filename": name, "status": status, "reason": reason.to_string() })
}

/// One connector's pull into its staging directory.
struct Pull<'a> {
    state: &'a AppState,
    conn: &'a TransferConnector,
    mft: &'a MftEndpointConfig,
    staging: &'a Path,
    /// Ignore files this connector has already ingested and left at the source.
    skip_seen: bool,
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
        skip_seen,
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

impl Pull<'_> {
    fn is_wanted(&self, file: &RemoteMftObject) -> Result<bool> {
        Ok(!self.skip_seen
            || !self.state.db().connector_object_seen(
                &self.conn.id,
                &file.remote_key,
                &file.version,
            )?)
    }

    fn mark_seen(&self, file: &RemoteMftObject) -> Result<()> {
        Ok(self.state.db().record_connector_object(
            &self.conn.id,
            &file.remote_key,
            &file.version,
        )?)
    }

    async fn pull_s3(&mut self) -> Result<()> {
        let http = &self.state.oidc_http;
        let secret = resolve_mft_secret(self.mft)?.unwrap_or_default();

        let mut wanted = Vec::new();
        let mut token: Option<String> = None;
        for _ in 0..MAX_LISTING_PAGES {
            let (page, next) =
                gantry_core::s3_list_page(http, self.mft, &secret, token.as_deref()).await?;
            for file in page {
                if self.is_wanted(&file)? {
                    wanted.push(file);
                }
            }
            token = next;
            if token.is_none() || wanted.len() >= MAX_CONNECTOR_SWEEP_FILES {
                break;
            }
        }
        wanted.truncate(MAX_CONNECTOR_SWEEP_FILES);

        for file in wanted {
            let fetched =
                gantry_core::s3_get_object(http, self.mft, &secret, &file.remote_key).await;
            if !self.stage(&file, fetched).await? {
                continue;
            }
            if self.conn.delete_source_after_ingest {
                let deleted =
                    gantry_core::s3_delete_object(http, self.mft, &secret, &file.remote_key).await;
                if let Err(err) = deleted {
                    self.left_at_source(&file, err)?;
                }
            } else {
                self.mark_seen(&file)?;
            }
        }
        Ok(())
    }

    async fn pull_azure(&mut self) -> Result<()> {
        let http = &self.state.oidc_http;
        let secret = resolve_mft_secret(self.mft)?;
        let auth = gantry_core::azure_blob_resolve_auth(http, self.mft, secret.as_deref()).await?;

        let mut wanted = Vec::new();
        let mut marker: Option<String> = None;
        for _ in 0..MAX_LISTING_PAGES {
            let (page, next) =
                gantry_core::azure_blob_list_page(http, self.mft, &auth, marker.as_deref()).await?;
            for file in page {
                if self.is_wanted(&file)? {
                    wanted.push(file);
                }
            }
            marker = next;
            if marker.is_none() || wanted.len() >= MAX_CONNECTOR_SWEEP_FILES {
                break;
            }
        }
        wanted.truncate(MAX_CONNECTOR_SWEEP_FILES);

        for file in wanted {
            let fetched =
                gantry_core::azure_blob_get_object(http, self.mft, &auth, &file.remote_key).await;
            if !self.stage(&file, fetched).await? {
                continue;
            }
            if self.conn.delete_source_after_ingest {
                let deleted =
                    gantry_core::azure_blob_delete_object(http, self.mft, &auth, &file.remote_key)
                        .await;
                if let Err(err) = deleted {
                    self.left_at_source(&file, err)?;
                }
            } else {
                self.mark_seen(&file)?;
            }
        }
        Ok(())
    }

    /// Gantry does not delete from SharePoint, so ingested files are always remembered.
    async fn pull_sharepoint(&mut self) -> Result<()> {
        let http = &self.state.oidc_http;
        let secret = resolve_mft_secret(self.mft)?.unwrap_or_default();
        let bearer = gantry_core::sharepoint_acquire_token(http, self.mft, &secret).await?;

        let mut wanted = Vec::new();
        let mut link: Option<String> = None;
        for _ in 0..MAX_LISTING_PAGES {
            let (page, next) =
                gantry_core::sharepoint_list_page(http, self.mft, &bearer, link.as_deref()).await?;
            for file in page {
                if self.is_wanted(&file)? {
                    wanted.push(file);
                }
            }
            link = next;
            if link.is_none() || wanted.len() >= MAX_CONNECTOR_SWEEP_FILES {
                break;
            }
        }
        wanted.truncate(MAX_CONNECTOR_SWEEP_FILES);

        for file in wanted {
            let fetched =
                gantry_core::sharepoint_download_item(http, self.mft, &bearer, &file.remote_key)
                    .await;
            if self.stage(&file, fetched).await? {
                self.mark_seen(&file)?;
            }
        }
        Ok(())
    }

    /// SFTP and SMB servers expose files while they are still being written, so each file must
    /// look the same before and after the download.
    async fn pull_file_server(&mut self) -> Result<()> {
        let password = match self.conn.kind {
            ConnectorKind::Smb => resolve_mft_secret(self.mft)?,
            _ => None,
        };
        let password = password.as_deref();
        let smb = self.conn.kind == ConnectorKind::Smb;

        let listed = if smb {
            gantry_core::smb_list_files(self.mft, password).await?
        } else {
            gantry_core::sftp_list_files(self.mft).await?
        };
        let mut wanted: Vec<RemoteMftObject> = Vec::new();
        let mut budget = MAX_SWEEP_BYTES;
        for file in listed {
            if is_partial_upload_name(&file.remote_key) || !self.is_wanted(&file)? {
                continue;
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

        // Only this connector uses this directory, and only one sweep per connector runs at once.
        let downloads = self
            .staging
            .join(format!("{TEMP_PREFIX}pull-{}", self.conn.id));
        if tokio::fs::try_exists(&downloads).await? {
            tokio::fs::remove_dir_all(&downloads).await?;
        }
        tokio::fs::create_dir(&downloads).await?;
        let result = self
            .download_and_stage(&wanted, &downloads, password, smb)
            .await;
        let _ = tokio::fs::remove_dir_all(&downloads).await;
        let staged = result?;

        if staged.is_empty() {
            return Ok(());
        }
        if !self.conn.delete_source_after_ingest {
            for file in &staged {
                self.mark_seen(file)?;
            }
            return Ok(());
        }
        let remaining = if smb {
            gantry_core::smb_delete_files(self.mft, password, &staged).await
        } else {
            gantry_core::sftp_delete_files(self.mft, &staged).await
        };
        match remaining {
            Ok(remaining) => {
                for file in &staged {
                    if remaining.contains(file) {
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

    async fn download_and_stage(
        &mut self,
        wanted: &[RemoteMftObject],
        downloads: &Path,
        password: Option<&str>,
        smb: bool,
    ) -> Result<Vec<RemoteMftObject>> {
        let after = if smb {
            gantry_core::smb_fetch_files(self.mft, password, wanted, downloads).await?
        } else {
            gantry_core::sftp_fetch_files(self.mft, wanted, downloads).await?
        };
        let mut staged = Vec::new();
        for (idx, file) in wanted.iter().enumerate() {
            let downloaded = tokio::fs::read(downloads.join(idx.to_string())).await;
            let fetched = match downloaded {
                Ok(bytes) => {
                    if !after.contains(file) || file.size != Some(bytes.len() as u64) {
                        // Still being written. The next sweep will try again.
                        self.notes
                            .push(note(&file.filename, "waiting", "file is still changing"));
                        continue;
                    }
                    Ok(bytes)
                }
                Err(_) => Err(anyhow::anyhow!("the server did not send the file")),
            };
            if self.stage(file, fetched).await? {
                staged.push(file.clone());
            }
        }
        Ok(staged)
    }

    /// Write a downloaded file to staging. Returns whether it is safely there.
    async fn stage(&mut self, file: &RemoteMftObject, fetched: Result<Vec<u8>>) -> Result<bool> {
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

    #[test]
    fn failed_local_write_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let file = RemoteMftObject {
            remote_key: "x".to_string(),
            filename: "x".to_string(),
            size: Some(1),
            version: String::new(),
        };
        assert!(write_durably(&dir.path().join("missing"), &file, b"x").is_err());
    }
}
