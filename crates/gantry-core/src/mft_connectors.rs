//! Native Managed File Transfer (MFT) connectors (Priority 2 Item 9):
//! - **SharePoint / OneDrive via Microsoft Graph** (OAuth2 client credentials + Graph DriveItem API)
//! - **SFTP pull/push** (OpenSSH `sftp` batch mode with strict host-key checking and zero shell interpolation)
//! - **SMB/CIFS pull/push** (`smbclient` with 0600 credentials file and strict path confinement)
//!
//! All secret credentials are loaded strictly from `GANTRY_MFT_*` environment variables so secrets
//! are never persisted in SQLite or leaked on command lines.

use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use gantry_models::{ConnectorKind, MftEndpointConfig};
use gantry_services::cdr::largest_file;
use gantry_services::net_guard::{is_metadata_host, is_never_a_server};
use gantry_services::with_plain_letters;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::sinks::is_official_entra_login_host;

/// The time to move files of this size: at least 30 seconds, and 1 MiB in a second.
pub(crate) fn time_to_move(bytes: usize) -> Duration {
    Duration::from_secs(30 + (bytes >> 20) as u64)
}

/// The time to fetch these files from a file server.
fn time_to_fetch(files: &[RemoteMftObject]) -> Duration {
    let sizes = files.iter().map(|file| file.size.unwrap_or(0));
    REMOTE_FETCH_TIMEOUT.max(time_to_move(sizes.sum::<u64>() as usize))
}
/// Maximum number of objects fetched in a single connector sweep.
pub const MAX_MFT_SWEEP_ITEMS: usize = 64;

/// A remote file discovered by an MFT connector ready for Gantry inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteMftObject {
    /// Remote identifier (S3 object key, Graph item ID, or relative filename).
    pub remote_key: String,
    /// Safe leaf filename for Gantry metadata & CDR.
    pub filename: String,
    /// Optional size reported by the remote store.
    pub size: Option<u64>,
    /// Opaque marker that changes when the remote file's content changes (ETag, or size and time).
    #[serde(default)]
    pub version: String,
    /// The store's own content tag, for deleting only the version that was downloaded.
    pub etag: Option<String>,
}

/// Validate that a secret environment variable name belongs strictly to the `GANTRY_MFT_*`
/// namespace (prevents exfiltrating `GANTRY_ADMIN_PASSWORD`, `GANTRY_SIGNING_KEY_PEM`, etc.).
pub fn is_allowed_mft_secret_env(var_name: &str) -> bool {
    let trimmed = var_name.trim();
    trimmed.starts_with("GANTRY_MFT_")
        && trimmed.len() > "GANTRY_MFT_".len()
        && trimmed.len() <= 128
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// Check an address that a connector sends requests to, and return its host.
///
/// With `private`, credentials travel in the request itself, so plain HTTP is only allowed to this
/// machine (Azurite, tests).
pub(crate) fn check_endpoint(label: &str, raw: &str, private: bool) -> Result<String> {
    let url = reqwest::Url::parse(raw.trim())
        .ok()
        .filter(|url| matches!(url.scheme(), "http" | "https"))
        .with_context(|| format!("{label} must be an http:// or https:// URL"))?;
    if !url.username().is_empty() || url.password().is_some() {
        bail!("{label} must not contain a user name or password");
    }
    let host = url
        .host_str()
        .unwrap_or_default()
        .trim_matches(['[', ']'])
        .to_ascii_lowercase();
    let ip = host.parse::<std::net::IpAddr>().ok();
    if is_metadata_host(&host) || ip.is_some_and(is_never_a_server) {
        bail!("{label} host '{host}' is not a file server");
    }
    if private && url.scheme() == "http" && !is_this_machine(&host) {
        bail!("{label} requires https:// for any host other than localhost");
    }
    Ok(host)
}

pub(crate) fn is_this_machine(host: &str) -> bool {
    host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Load a secret strictly from an allowlisted `GANTRY_MFT_*` environment variable.
pub fn resolve_mft_secret(cfg: &MftEndpointConfig) -> Result<Option<String>> {
    let Some(ref env_name) = cfg
        .secret_env
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    if !is_allowed_mft_secret_env(env_name) {
        bail!(
            "MFT secret_env '{env_name}' rejected: must start with 'GANTRY_MFT_' and contain only uppercase ASCII letters, digits, and underscores"
        );
    }
    match std::env::var(env_name) {
        Ok(val) if !val.is_empty() => Ok(Some(val)),
        _ => bail!("Required MFT secret environment variable '{env_name}' is not set"),
    }
}

/// Validate an MFT endpoint configuration before persisting or running a connector.
pub fn validate_mft_config(kind: ConnectorKind, cfg: &MftEndpointConfig) -> Result<()> {
    if let Some(env_name) = cfg
        .secret_env
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !is_allowed_mft_secret_env(env_name) {
            bail!(
                "MFT secret_env must start with 'GANTRY_MFT_' and contain only uppercase ASCII letters, digits, and underscores"
            );
        }
    }
    let endpoint = cfg.endpoint.trim();
    if endpoint.is_empty() {
        bail!("MFT endpoint must not be empty for connector kind '{kind}'");
    }
    if endpoint.chars().any(char::is_control) {
        bail!("MFT endpoint must not contain control characters");
    }
    for path_opt in [
        Some(cfg.remote_inbound_path.as_str()),
        cfg.remote_outbound_path.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if path_opt.contains("..") || path_opt.chars().any(char::is_control) {
            bail!("MFT remote path must not contain '..' traversal or control characters");
        }
        // `smbclient -c` splits on `;` and runs `!` as a local shell command.
        if kind == ConnectorKind::Smb && path_opt.contains(['"', ';', '!', '`', '|']) {
            bail!("SMB remote path must not contain any of: \" ; ! ` |");
        }
    }
    match kind {
        ConnectorKind::S3 => {
            check_endpoint("S3 endpoint", endpoint, false)?;
            if cfg
                .bucket_or_drive
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none()
            {
                bail!("S3 connector requires 'bucket_or_drive' (S3 bucket name)");
            }
        }
        ConnectorKind::AzureBlob => {
            check_endpoint("AzureBlob endpoint", endpoint, true)?;
            // This can name another storage account.
            if let Some(url) = cfg
                .remote_outbound_path
                .as_deref()
                .map(str::trim)
                .filter(|path| path.contains("://"))
            {
                check_endpoint("AzureBlob remote_outbound_path", url, true)?;
            }
            if cfg
                .bucket_or_drive
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none()
            {
                bail!("AzureBlob connector requires 'bucket_or_drive' (Azure Blob container name)");
            }
        }
        ConnectorKind::Sharepoint => {
            check_endpoint("SharePoint Graph endpoint", endpoint, true)?;
            if let Some(token_endpoint) = cfg
                .token_endpoint
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                // The client secret goes here.
                let host = check_endpoint("SharePoint token_endpoint", token_endpoint, true)?;
                if !is_this_machine(&host) && !is_official_entra_login_host(&host) {
                    bail!("SharePoint token_endpoint host '{host}' is not a Microsoft Entra ID sign-in host");
                }
            }
            if cfg
                .bucket_or_drive
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none()
            {
                bail!("SharePoint connector requires 'bucket_or_drive' (Microsoft Graph drive ID)");
            }
        }
        ConnectorKind::Sftp => {
            if endpoint.starts_with('-')
                || !endpoint
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
            {
                bail!("SFTP endpoint must be a valid hostname or IP address");
            }
        }
        ConnectorKind::Smb => {
            if endpoint.starts_with('-')
                || !endpoint.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'/' | b':')
                })
            {
                bail!("SMB endpoint must be a valid server/share host specification");
            }
        }
        ConnectorKind::WatchedFolder | ConnectorKind::ScheduledPull => {}
    }
    Ok(())
}

/// Returns `true` when a scheduled connector is due to run based on `last_run` and
/// `poll_interval_secs`.
pub fn is_connector_due(
    last_run: Option<DateTime<Utc>>,
    poll_interval_secs: u64,
    now: DateTime<Utc>,
) -> bool {
    let interval = poll_interval_secs.max(10) as i64;
    match last_run {
        None => true,
        Some(ts) => now.signed_duration_since(ts).num_seconds() >= interval,
    }
}

pub(crate) fn sanitize_leaf_filename(raw: &str) -> String {
    let leaf = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("object.bin")
        .trim();
    const MAX_CHARS: usize = 128;
    // `é` becomes `e`, because not every server takes other letters.
    let plain = with_plain_letters(leaf);
    let mut clean: String = plain
        .as_deref()
        .unwrap_or(leaf)
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if clean.len() > MAX_CHARS {
        // The extension decides how the file is checked and opened, so shorten what comes before it.
        let ext_at = clean.rfind('.').filter(|at| clean.len() - at <= 16);
        let ext = ext_at.map_or(String::new(), |at| clean[at..].to_string());
        clean.truncate(MAX_CHARS - ext.len());
        clean.push_str(&ext);
    }
    if clean.is_empty() || clean == "." || clean == ".." {
        "object.bin".to_string()
    } else {
        clean
    }
}

pub(crate) fn sha256_hex_bytes(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Pure-Rust RFC 2104 HMAC-SHA256 using `sha2::Sha256`.
pub(crate) fn hmac_sha256_raw(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_LEN: usize = 64;
    let mut k_block = [0u8; BLOCK_LEN];
    if key.len() > BLOCK_LEN {
        let h = Sha256::digest(key);
        k_block[..32].copy_from_slice(&h);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK_LEN];
    let mut opad = [0x5cu8; BLOCK_LEN];
    for i in 0..BLOCK_LEN {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

pub(crate) fn uri_encode_aws(input: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        let keep = b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'~')
            || (!encode_slash && b == b'/');
        if keep {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Local filename for a pulled object. Objects can share a leaf name (`a/r.pdf`, `b/r.pdf`) or
/// differ only in characters that sanitising removes, so those get a prefix derived from the key.
pub fn local_name_for_remote(obj: &RemoteMftObject, taken: bool) -> String {
    let leaf = original_name(obj.remote_key.rsplit('/').next().unwrap_or_default());
    if !taken && leaf == obj.filename {
        obj.filename.clone()
    } else {
        let digest = sha256_hex_bytes(obj.remote_key.as_bytes());
        format!("{}_{}", &digest[..12], obj.filename)
    }
}

// ============================================================================
// 1. Microsoft SharePoint / OneDrive via Microsoft Graph API
// ============================================================================

#[derive(Debug, Deserialize)]
struct GraphTokenResp {
    access_token: String,
}

#[derive(Debug, Deserialize)]
struct GraphChildrenResp {
    #[serde(default)]
    value: Vec<GraphDriveItem>,
    #[serde(default, rename = "@odata.nextLink")]
    next_link: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GraphDriveItem {
    id: String,
    name: String,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    file: Option<serde_json::Value>,
    #[serde(default, rename = "eTag")]
    etag: Option<String>,
    #[serde(default, rename = "lastModifiedDateTime")]
    last_modified: Option<String>,
}

/// Acquire a Microsoft Graph OAuth2 client-credentials bearer token.
pub async fn sharepoint_acquire_token(
    http: &reqwest::Client,
    cfg: &MftEndpointConfig,
    client_secret: &str,
) -> Result<String> {
    let client_id = cfg
        .username_or_client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("SharePoint client_id (username_or_client_id) required"))?;
    let token_url = match cfg
        .token_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(custom) => custom.to_string(),
        None => {
            let tenant = cfg
                .region_or_tenant
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    anyhow::anyhow!("SharePoint Entra tenant ID (region_or_tenant) required")
                })?;
            format!("https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token")
        }
    };

    let resp = http
        .post(&token_url)
        .timeout(Duration::from_secs(15))
        .form(&[
            ("grant_type", "client_credentials"),
            ("client_id", client_id),
            ("client_secret", client_secret),
            ("scope", "https://graph.microsoft.com/.default"),
        ])
        .send()
        .await
        .context("Microsoft Graph token request failed")?;
    if !resp.status().is_success() {
        bail!(
            "Microsoft Graph token endpoint returned HTTP {}",
            resp.status()
        );
    }
    let parsed: GraphTokenResp = resp
        .json()
        .await
        .context("invalid Microsoft Graph token JSON")?;
    Ok(parsed.access_token)
}

/// List the first page of files in a SharePoint Document Library folder via Microsoft Graph.
pub async fn sharepoint_list_files(
    http: &reqwest::Client,
    cfg: &MftEndpointConfig,
    bearer_token: &str,
) -> Result<Vec<RemoteMftObject>> {
    Ok(sharepoint_list_page(http, cfg, bearer_token, None).await?.0)
}

/// List one page of files, returning the link to the next page if there is one.
pub async fn sharepoint_list_page(
    http: &reqwest::Client,
    cfg: &MftEndpointConfig,
    bearer_token: &str,
    next_link: Option<&str>,
) -> Result<(Vec<RemoteMftObject>, Option<String>)> {
    let base = cfg.endpoint.trim().trim_end_matches('/');
    let drive_id = cfg
        .bucket_or_drive
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("SharePoint drive ID required"))?;
    let folder = cfg.remote_inbound_path.trim().trim_matches('/');
    let url = if let Some(link) = next_link {
        // The bearer token goes with this request, so never follow a link to another host.
        if !link.starts_with(&format!("{base}/")) {
            bail!("SharePoint next-page link points outside the configured endpoint");
        }
        link.to_string()
    } else if folder.is_empty() {
        format!("{base}/v1.0/drives/{drive_id}/root/children?$top={MAX_MFT_SWEEP_ITEMS}")
    } else {
        format!(
            "{base}/v1.0/drives/{drive_id}/root:/{}:/children?$top={MAX_MFT_SWEEP_ITEMS}",
            uri_encode_aws(folder, false)
        )
    };
    let resp = http
        .get(&url)
        .bearer_auth(bearer_token)
        .timeout(Duration::from_secs(20))
        .send()
        .await
        .context("SharePoint list children request failed")?;
    if !resp.status().is_success() {
        bail!("SharePoint Graph list returned HTTP {}", resp.status());
    }
    let parsed: GraphChildrenResp = resp
        .json()
        .await
        .context("invalid SharePoint children JSON")?;
    let files = parsed
        .value
        .into_iter()
        .filter(|item| item.file.is_some())
        .map(|item| RemoteMftObject {
            remote_key: item.id,
            filename: sanitize_leaf_filename(&item.name),
            size: item.size,
            version: item.etag.or(item.last_modified).unwrap_or_default(),
            etag: None,
        })
        .collect();
    Ok((files, parsed.next_link))
}

/// Download a SharePoint DriveItem by ID via Microsoft Graph `/content`.
pub async fn sharepoint_download_item(
    http: &reqwest::Client,
    cfg: &MftEndpointConfig,
    bearer_token: &str,
    item_id: &str,
) -> Result<Vec<u8>> {
    let base = cfg.endpoint.trim().trim_end_matches('/');
    let drive_id = cfg
        .bucket_or_drive
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("SharePoint drive ID required"))?;
    let url = format!("{base}/v1.0/drives/{drive_id}/items/{item_id}/content");
    let mut resp = http
        .get(&url)
        .bearer_auth(bearer_token)
        .timeout(time_to_move(largest_file()))
        .send()
        .await
        .context("SharePoint download request failed")?;
    // Graph answers `/content` with a redirect to a short-lived pre-authenticated URL. The shared
    // client never follows redirects, so follow this one hop here, without the bearer token.
    if resp.status().is_redirection() {
        let location = resp
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| anyhow::anyhow!("SharePoint redirect without a Location header"))?
            .to_string();
        if !location.starts_with("https://") && !location.starts_with(&format!("{base}/")) {
            bail!("SharePoint redirected the download to a non-HTTPS URL");
        }
        resp = http
            .get(&location)
            .timeout(time_to_move(largest_file()))
            .send()
            .await
            .context("SharePoint redirected download failed")?;
    }
    if !resp.status().is_success() {
        bail!("SharePoint Graph download returned HTTP {}", resp.status());
    }
    let mut data = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if data.len().saturating_add(chunk.len()) > largest_file() {
            bail!("SharePoint file exceeds {}-byte limit", largest_file());
        }
        data.extend_from_slice(&chunk);
    }
    Ok(data)
}

/// Upload a cleaned file to a SharePoint Document Library folder via Microsoft Graph.
pub async fn sharepoint_upload_item(
    http: &reqwest::Client,
    cfg: &MftEndpointConfig,
    bearer_token: &str,
    filename: &str,
    bytes: &[u8],
) -> Result<()> {
    let base = cfg.endpoint.trim().trim_end_matches('/');
    let drive_id = cfg
        .bucket_or_drive
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("SharePoint drive ID required"))?;
    let folder = cfg
        .remote_outbound_path
        .as_deref()
        .unwrap_or("released")
        .trim()
        .trim_matches('/');
    let safe_name = sanitize_leaf_filename(filename);
    let rel_path = if folder.is_empty() {
        safe_name
    } else {
        format!("{folder}/{safe_name}")
    };
    let url = format!(
        "{base}/v1.0/drives/{drive_id}/root:/{}:/content",
        uri_encode_aws(&rel_path, false)
    );
    let resp = http
        .put(&url)
        .bearer_auth(bearer_token)
        .header("content-type", "application/octet-stream")
        .timeout(time_to_move(bytes.len()))
        .body(bytes.to_vec())
        .send()
        .await
        .context("SharePoint upload request failed")?;
    if !resp.status().is_success() {
        bail!("SharePoint Graph upload returned HTTP {}", resp.status());
    }
    Ok(())
}

// ============================================================================
// 2. SFTP Batch Connector (OpenSSH `sftp`, zero shell interpolation)
// ============================================================================

/// Timeout for one SFTP or SMB session that only lists or deletes.
const REMOTE_COMMAND_TIMEOUT: Duration = Duration::from_secs(30);
/// The least time for one SFTP or SMB session that downloads a batch of files.
const REMOTE_FETCH_TIMEOUT: Duration = Duration::from_secs(300);

async fn run_sftp_batch(
    cfg: &MftEndpointConfig,
    batch_commands: &str,
    timeout: Duration,
) -> Result<String> {
    validate_mft_config(ConnectorKind::Sftp, cfg)?;
    let user = cfg
        .username_or_client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("SFTP username required"))?;
    if user.starts_with('-')
        || !user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        bail!("Invalid SFTP username");
    }
    let port = cfg.port.unwrap_or(22).to_string();
    let mut cmd = tokio::process::Command::new("sftp");
    cmd.arg("-o")
        .arg("BatchMode=yes")
        .arg("-o")
        .arg("ConnectTimeout=10")
        .arg("-o")
        .arg("StrictHostKeyChecking=yes")
        .arg("-P")
        .arg(&port);
    if let Some(ref key_path) = cfg
        .ssh_identity_file
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        cmd.arg("-i").arg(key_path);
    }
    if let Some(ref kh) = cfg
        .ssh_known_hosts_file
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        cmd.arg("-o").arg(format!("UserKnownHostsFile={kh}"));
    }
    cmd.arg("-b")
        .arg("-")
        .arg(format!("{user}@{}", cfg.endpoint.trim()))
        // Fixes the month names in listings and keeps UTF-8 file names readable.
        .env("LC_ALL", "C.UTF-8")
        // Keeps listed times, which mark file versions, the same across daylight saving.
        .env("TZ", "UTC")
        .kill_on_drop(true)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());

    let mut child = cmd
        .spawn()
        .context("failed spawning OpenSSH 'sftp' binary")?;
    if let Some(mut stdin) = child.stdin.take() {
        use tokio::io::AsyncWriteExt;
        stdin.write_all(batch_commands.as_bytes()).await?;
    }
    let output = tokio::time::timeout(timeout, child.wait_with_output())
        .await
        .context("SFTP operation timed out")??;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("SFTP command failed: {}", stderr.trim());
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Whether a remote name can be quoted safely in an `sftp` or `smbclient` command.
///
/// Rejects quoting, globbing, and command separators, so a file name chosen by the remote party
/// can only ever refer to that one file.
fn is_safe_remote_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name != "."
        && name != ".."
        && !name
            .chars()
            .any(|c| c.is_control() || matches!(c, '"' | '\\' | '/' | ';' | '*' | '?' | '[' | ']'))
}

const CLAIM_SUFFIX: &str = ".gantry-claim";
const CLAIM_TAG_LEN: usize = 12;

/// The file under the private name it is given before it is downloaded and deleted, so that a
/// replacement uploaded in the meantime keeps the original name and is never deleted unread.
///
/// A file that already has such a name, left by an interrupted sweep, keeps it. Returns `None`
/// when the new name would be too long.
pub fn claimed_file(file: &RemoteMftObject) -> Option<RemoteMftObject> {
    if is_claimed(file) {
        return Some(file.clone());
    }
    let tag = uuid::Uuid::new_v4().simple().to_string();
    let remote_key = format!(
        "{}.{}{CLAIM_SUFFIX}",
        file.remote_key,
        &tag[..CLAIM_TAG_LEN]
    );
    is_safe_remote_name(&remote_key).then(|| RemoteMftObject {
        remote_key,
        ..file.clone()
    })
}

/// Whether a file has the private name that [`claimed_file`] gives.
pub fn is_claimed(file: &RemoteMftObject) -> bool {
    original_name(&file.remote_key) != file.remote_key
}

/// The name a file had before [`claimed_file`] renamed it.
fn original_name(name: &str) -> &str {
    name.strip_suffix(CLAIM_SUFFIX)
        .and_then(|rest| rest.rsplit_once('.'))
        .filter(|(original, tag)| {
            !original.is_empty()
                && tag.len() == CLAIM_TAG_LEN
                && tag.bytes().all(|b| b.is_ascii_hexdigit())
        })
        .map_or(name, |(original, _)| original)
}

/// Run a download, stopping it once it has written more than the listing promised.
async fn within_listed_size<T>(
    download: impl std::future::Future<Output = Result<T>>,
    files: &[RemoteMftObject],
    dest_dir: &Path,
) -> Result<T> {
    const SLACK: u64 = 1024 * 1024;
    let limit = files.iter().filter_map(|f| f.size).sum::<u64>() + SLACK;
    let mut download = std::pin::pin!(download);
    let mut check = tokio::time::interval(Duration::from_millis(100));
    loop {
        tokio::select! {
            done = &mut download => return done,
            _ = check.tick() => {
                let mut written = 0u64;
                let mut entries = tokio::fs::read_dir(dest_dir).await?;
                while let Some(entry) = entries.next_entry().await? {
                    written += entry.metadata().await.map_or(0, |m| m.len());
                }
                if written > limit {
                    // Dropping the download ends its process.
                    bail!("the server sent more data than it listed");
                }
            }
        }
    }
}

fn quoted_local_path(path: &Path) -> Result<String> {
    let text = path.to_str().context("local path is not UTF-8")?;
    if text.contains(['"', '\\', ';', '\n', '\r']) {
        bail!("local path contains characters that cannot be quoted safely");
    }
    Ok(format!("\"{text}\""))
}

fn remote_inbound_dir(cfg: &MftEndpointConfig) -> Result<&str> {
    let dir = cfg.remote_inbound_path.trim();
    if dir.contains(['"', '\\', ';', '*', '?', '[', ']', '\n', '\r']) || dir.contains("..") {
        bail!("Unsafe remote inbound path");
    }
    Ok(dir)
}

/// Build an SFTP batch that runs `commands` in the inbound directory and then lists it.
fn sftp_inbound_batch(cfg: &MftEndpointConfig, commands: &str) -> Result<String> {
    let dir = remote_inbound_dir(cfg)?;
    let cd = if dir.is_empty() {
        String::new()
    } else {
        format!("cd -- \"{dir}\"\n")
    };
    Ok(format!("{cd}{commands}ls -ln\n"))
}

/// Parse `ls -ln` output from OpenSSH `sftp`, keeping regular files only.
fn parse_sftp_listing(output: &str) -> Vec<RemoteMftObject> {
    static LINE: OnceLock<Regex> = OnceLock::new();
    let line_re = LINE.get_or_init(|| {
        Regex::new(
            r"(?m)^-\S{9,10}\s+\S+\s+\S+\s+\S+\s+(\d+)\s+([A-Z][a-z]{2}\s+\d{1,2}\s+(?:\d{2}:\d{2}|\d{4}))\s([^\r\n]+)",
        )
        .expect("valid SFTP listing pattern")
    });
    line_re
        .captures_iter(output)
        .map(|c| RemoteMftObject {
            remote_key: c[3].to_string(),
            filename: sanitize_leaf_filename(original_name(&c[3])),
            size: c[1].parse().ok(),
            version: format!("{};{}", &c[1], &c[2]),
            etag: None,
        })
        .collect()
}

/// List regular files in the SFTP inbound directory.
pub async fn sftp_list_files(cfg: &MftEndpointConfig) -> Result<Vec<RemoteMftObject>> {
    let batch = sftp_inbound_batch(cfg, "")?;
    let output = run_sftp_batch(cfg, &batch, REMOTE_COMMAND_TIMEOUT).await?;
    Ok(parse_sftp_listing(&output))
}

/// Rename files as given in `renames`, download `files` into `dest_dir`, naming each by its index,
/// then list the inbound directory again so the caller can tell whether anything changed.
pub async fn sftp_fetch_files(
    cfg: &MftEndpointConfig,
    renames: &[(&str, &str)],
    files: &[RemoteMftObject],
    dest_dir: &Path,
) -> Result<Vec<RemoteMftObject>> {
    let mut commands = String::new();
    for (from, to) in renames {
        if !is_safe_remote_name(from) || !is_safe_remote_name(to) {
            bail!("Unsafe SFTP file name");
        }
        commands.push_str(&format!("-rename -- \"{from}\" \"{to}\"\n"));
    }
    for (idx, file) in files.iter().enumerate() {
        if !is_safe_remote_name(&file.remote_key) {
            bail!("Unsafe SFTP file name");
        }
        let dest = quoted_local_path(&dest_dir.join(idx.to_string()))?;
        // The leading '-' lets the batch continue when one file cannot be read.
        commands.push_str(&format!("-get -- \"{}\" {dest}\n", file.remote_key));
    }
    let batch = sftp_inbound_batch(cfg, &commands)?;
    let download = run_sftp_batch(cfg, &batch, time_to_fetch(files));
    let output = within_listed_size(download, files, dest_dir).await?;
    Ok(parse_sftp_listing(&output))
}

/// Delete `files` from the SFTP inbound directory and return what is left there.
pub async fn sftp_delete_files(
    cfg: &MftEndpointConfig,
    files: &[RemoteMftObject],
) -> Result<Vec<RemoteMftObject>> {
    let mut commands = String::new();
    for file in files {
        if !is_safe_remote_name(&file.remote_key) {
            bail!("Unsafe SFTP file name");
        }
        commands.push_str(&format!("-rm -- \"{}\"\n", file.remote_key));
    }
    let batch = sftp_inbound_batch(cfg, &commands)?;
    let output = run_sftp_batch(cfg, &batch, REMOTE_COMMAND_TIMEOUT).await?;
    Ok(parse_sftp_listing(&output))
}

/// Push a cleaned file from `local_src` to an SFTP server.
pub async fn sftp_push_file(
    cfg: &MftEndpointConfig,
    local_src: &Path,
    remote_dest: &str,
) -> Result<()> {
    if remote_dest.contains(['\n', '\r', '"']) || remote_dest.contains("..") {
        bail!("Unsafe SFTP destination path");
    }
    let batch = format!("put -- \"{}\" \"{remote_dest}\"\n", local_src.display());
    let size = tokio::fs::metadata(local_src).await?.len();
    run_sftp_batch(cfg, &batch, time_to_move(size as usize)).await?;
    Ok(())
}

// ============================================================================
// 3. SMB/CIFS Connector (`smbclient` with 0600 auth file)
// ============================================================================

/// Credentials file for `smbclient`, removed when dropped.
struct SmbAuthFile(std::path::PathBuf);

impl SmbAuthFile {
    /// Write a 0600 credentials file so passwords never appear in `/proc` argv.
    fn create(cfg: &MftEndpointConfig, password: Option<&str>) -> Result<Self> {
        use std::io::Write;
        let path =
            std::env::temp_dir().join(format!("gantry-smb-{}.auth", uuid::Uuid::new_v4().simple()));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&path)?;
        let guard = Self(path);
        writeln!(
            file,
            "username={}",
            cfg.username_or_client_id.as_deref().unwrap_or("guest")
        )?;
        writeln!(file, "password={}", password.unwrap_or(""))?;
        Ok(guard)
    }
}

// TRUSTED: best-effort removal of a temporary SMB auth file on scope exit; never touched by verified directional/SSRF predicates.
impl Drop for SmbAuthFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

async fn run_smbclient(
    cfg: &MftEndpointConfig,
    password: Option<&str>,
    directory: &str,
    commands: &str,
    timeout: Duration,
) -> Result<String> {
    validate_mft_config(ConnectorKind::Smb, cfg)?;
    let share = cfg
        .bucket_or_drive
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("SMB share name (bucket_or_drive) required"))?;
    let auth = SmbAuthFile::create(cfg, password)?;
    let mut cmd = tokio::process::Command::new("smbclient");
    cmd.arg(format!(
        "//{}/{}",
        cfg.endpoint.trim().trim_matches('/'),
        share
    ))
    .arg("-A")
    .arg(&auth.0)
    .env("LC_ALL", "C.UTF-8")
    .env("TZ", "UTC")
    .kill_on_drop(true);
    if let Some(port) = cfg.port {
        cmd.arg("-p").arg(port.to_string());
    }
    if !directory.is_empty() {
        cmd.arg("-D").arg(directory);
    }
    let output = tokio::time::timeout(timeout, cmd.arg("-c").arg(commands).output())
        .await
        .context("SMB operation timed out")?
        .context("failed spawning 'smbclient' binary")?;
    if !output.status.success() {
        // smbclient reports most failures on stdout.
        let detail = [&output.stderr, &output.stdout]
            .into_iter()
            .map(|b| String::from_utf8_lossy(b).trim().to_string())
            .find(|t| !t.is_empty())
            .unwrap_or_default();
        bail!("smbclient failed: {detail}");
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Parse `ls` output from `smbclient`, keeping files and dropping directories.
fn parse_smb_listing(output: &str) -> Vec<RemoteMftObject> {
    static LINE: OnceLock<Regex> = OnceLock::new();
    let line_re = LINE.get_or_init(|| {
        Regex::new(
            r"(?m)^  (\S.*?)\s+([A-Za-z]*)\s+(\d+)\s+([A-Z][a-z]{2} [A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2} \d{4})\s*$",
        )
        .expect("valid SMB listing pattern")
    });
    line_re
        .captures_iter(output)
        .filter(|c| !c[2].contains('D'))
        .map(|c| RemoteMftObject {
            remote_key: c[1].to_string(),
            filename: sanitize_leaf_filename(original_name(&c[1])),
            size: c[3].parse().ok(),
            version: format!("{};{}", &c[3], &c[4]),
            etag: None,
        })
        .collect()
}

async fn smb_inbound(
    cfg: &MftEndpointConfig,
    password: Option<&str>,
    commands: &str,
    timeout: Duration,
) -> Result<Vec<RemoteMftObject>> {
    let dir = remote_inbound_dir(cfg)?.trim_matches('/');
    let output = run_smbclient(cfg, password, dir, &format!("{commands}ls"), timeout).await?;
    Ok(parse_smb_listing(&output))
}

/// List files in the SMB inbound directory.
pub async fn smb_list_files(
    cfg: &MftEndpointConfig,
    password: Option<&str>,
) -> Result<Vec<RemoteMftObject>> {
    smb_inbound(cfg, password, "", REMOTE_COMMAND_TIMEOUT).await
}

/// Rename files as given in `renames`, download `files` into `dest_dir`, naming each by its index,
/// then list the inbound directory again so the caller can tell whether anything changed.
pub async fn smb_fetch_files(
    cfg: &MftEndpointConfig,
    password: Option<&str>,
    renames: &[(&str, &str)],
    files: &[RemoteMftObject],
    dest_dir: &Path,
) -> Result<Vec<RemoteMftObject>> {
    let mut commands = String::new();
    for (from, to) in renames {
        if !is_safe_remote_name(from) || !is_safe_remote_name(to) {
            bail!("Unsafe SMB file name");
        }
        commands.push_str(&format!("rename \"{from}\" \"{to}\"; "));
    }
    for (idx, file) in files.iter().enumerate() {
        if !is_safe_remote_name(&file.remote_key) {
            bail!("Unsafe SMB file name");
        }
        let dest = quoted_local_path(&dest_dir.join(idx.to_string()))?;
        commands.push_str(&format!("get \"{}\" {dest}; ", file.remote_key));
    }
    let download = smb_inbound(cfg, password, &commands, time_to_fetch(files));
    within_listed_size(download, files, dest_dir).await
}

/// Delete `files` from the SMB inbound directory and return what is left there.
pub async fn smb_delete_files(
    cfg: &MftEndpointConfig,
    password: Option<&str>,
    files: &[RemoteMftObject],
) -> Result<Vec<RemoteMftObject>> {
    let mut commands = String::new();
    for file in files {
        if !is_safe_remote_name(&file.remote_key) {
            bail!("Unsafe SMB file name");
        }
        commands.push_str(&format!("del \"{}\"; ", file.remote_key));
    }
    smb_inbound(cfg, password, &commands, REMOTE_COMMAND_TIMEOUT).await
}

/// Push a cleaned file to an SMB/CIFS share.
pub async fn smb_push_file(
    cfg: &MftEndpointConfig,
    password: Option<&str>,
    local_src: &Path,
    remote_filename: &str,
) -> Result<()> {
    let safe_name = sanitize_leaf_filename(remote_filename);
    let out_dir = cfg
        .remote_outbound_path
        .as_deref()
        .unwrap_or("")
        .trim()
        .trim_matches('/');
    let remote_rel = if out_dir.is_empty() {
        safe_name
    } else {
        format!("{out_dir}/{safe_name}")
    };
    let commands = format!("put \"{}\" \"{remote_rel}\"", local_src.display());
    let size = tokio::fs::metadata(local_src).await?.len();
    run_smbclient(cfg, password, "", &commands, time_to_move(size as usize)).await?;
    Ok(())
}

/// Why a remote file cannot be pulled, or `None` if it can.
pub fn remote_file_problem(file: &RemoteMftObject) -> Option<&'static str> {
    if !is_safe_remote_name(&file.remote_key) {
        return Some("file name contains unsupported characters");
    }
    is_too_large(file).then_some(TOO_LARGE_PROBLEM)
}

pub const TOO_LARGE_PROBLEM: &str = "file exceeds the connector size limit";

/// Whether the server lists a file as larger than a connector will download.
pub fn is_too_large(file: &RemoteMftObject) -> bool {
    file.size.is_some_and(|s| s > largest_file() as u64)
}

/// Whether a remote name follows a common convention for an upload still in progress.
pub fn is_partial_upload_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with('.')
        || [".part", ".partial", ".filepart", ".tmp", ".crdownload"]
            .iter()
            .any(|suffix| lower.ends_with(suffix))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn long_names_are_shortened_without_losing_their_extension() {
        let name = format!("{}.csv", "n".repeat(240));
        let short = sanitize_leaf_filename(&name);
        assert_eq!((short.len(), short.ends_with("n.csv")), (128, true));
        assert_eq!(sanitize_leaf_filename(&"n".repeat(240)).len(), 128);
        assert_eq!(sanitize_leaf_filename("a/b c.csv"), "b_c.csv");
        assert_eq!(sanitize_leaf_filename("Résumé.docx"), "Resume.docx");
    }

    #[test]
    fn validates_mft_secret_env_namespace_and_schedule_due() {
        assert!(is_allowed_mft_secret_env("GANTRY_MFT_S3_SECRET"));
        assert!(!is_allowed_mft_secret_env("GANTRY_ADMIN_PASSWORD"));
        assert!(!is_allowed_mft_secret_env("AWS_SECRET_ACCESS_KEY"));
        assert!(!is_allowed_mft_secret_env("GANTRY_MFT_"));
        assert!(!is_allowed_mft_secret_env("GANTRY_MFT_lower"));

        let now = Utc::now();
        assert!(is_connector_due(None, 60, now));
        assert!(!is_connector_due(
            Some(now - chrono::Duration::seconds(30)),
            60,
            now
        ));
        assert!(is_connector_due(
            Some(now - chrono::Duration::seconds(65)),
            60,
            now
        ));
    }

    #[test]
    fn parses_sftp_and_smb_listings_and_rejects_unsafe_names() {
        // Captured from OpenSSH `sftp -b -`; the uid column is blank-padded and links show `?`.
        let sftp = "sftp> cd \"/in\"\nsftp> ls -ln\n\
            -rw-r--r--    ? 501      0               5 Dec 23 19:39 a file (1).txt\n\
            lrwxr-xr-x    ? 501      0              10 Dec 23 19:39 link\n\
            -rw-r--r--    1 501      0            1234 Mar  4  2025 naïve.txt\n\
            drwxr-xr-x    ? 501      0              64 Dec 23 19:39 sub\n";
        let files = parse_sftp_listing(sftp);
        let names: Vec<_> = files.iter().map(|f| f.remote_key.as_str()).collect();
        assert_eq!(names, ["a file (1).txt", "naïve.txt"]);
        assert_eq!(files[1].size, Some(1234));
        assert_ne!(files[0].version, files[1].version);

        let smb = "  .                                   D        0  Wed Dec 23 10:11:12 2026\n\
            \x20 ..                                  D        0  Wed Dec 23 10:11:12 2026\n\
            \x20 Bob's report.pdf                    A     4096  Tue Dec  1 08:00:00 2026\n\
            \x20 plain.txt                           N       12  Tue Dec  1 08:00:00 2026\n\
            \x20 archive                            DA        0  Tue Dec  1 08:00:00 2026\n\
            \n\t\t41152812 blocks of size 1024. 30000000 blocks available\n";
        let files = parse_smb_listing(smb);
        let names: Vec<_> = files.iter().map(|f| f.remote_key.as_str()).collect();
        assert_eq!(names, ["Bob's report.pdf", "plain.txt"]);
        assert_eq!(files[0].size, Some(4096));

        for bad in [
            "a\"b",
            "x; del *",
            "a*",
            "..",
            "",
            "a/b",
            "a\\b",
            "new\nline",
        ] {
            assert!(!is_safe_remote_name(bad), "{bad:?}");
        }
        assert!(is_partial_upload_name("big.iso.filepart"));
        assert!(is_partial_upload_name(".report.pdf.Xy12"));
        assert!(!is_partial_upload_name("report.pdf"));
    }

    #[test]
    fn pulled_objects_never_share_a_local_name() {
        let obj = |k: &str| RemoteMftObject {
            remote_key: k.to_string(),
            filename: sanitize_leaf_filename(k),
            size: None,
            version: String::new(),
            etag: None,
        };
        assert_eq!(local_name_for_remote(&obj("a/r.pdf"), false), "r.pdf");
        assert_ne!(
            local_name_for_remote(&obj("a/r.pdf"), true),
            local_name_for_remote(&obj("b/r.pdf"), true)
        );
        assert_ne!(
            local_name_for_remote(&obj("é.pdf"), false),
            local_name_for_remote(&obj("ü.pdf"), false)
        );
    }

    #[test]
    fn refuses_cleartext_azure_and_smb_command_injection() {
        let mut cfg = MftEndpointConfig {
            endpoint: "http://acct.blob.core.windows.net".to_string(),
            bucket_or_drive: Some("inbound".to_string()),
            ..Default::default()
        };
        assert!(validate_mft_config(ConnectorKind::AzureBlob, &cfg).is_err());
        cfg.endpoint = "http://127.0.0.1:10000".to_string();
        assert!(validate_mft_config(ConnectorKind::AzureBlob, &cfg).is_ok());
        // This only looks local: "localhost" is a user name here.
        cfg.endpoint = "http://localhost:x@acct.example.org".to_string();
        assert!(validate_mft_config(ConnectorKind::AzureBlob, &cfg).is_err());
        cfg.endpoint = "https://acct.blob.core.windows.net".to_string();
        cfg.remote_outbound_path = Some("outbound/reports".to_string());
        assert!(validate_mft_config(ConnectorKind::AzureBlob, &cfg).is_ok());
        cfg.remote_outbound_path = Some("http://other.blob.core.windows.net/out".to_string());
        assert!(validate_mft_config(ConnectorKind::AzureBlob, &cfg).is_err());
        cfg.endpoint = "//fs/share".to_string();
        cfg.remote_outbound_path = Some("x\"; put /etc/passwd p; put \"y".to_string());
        assert!(validate_mft_config(ConnectorKind::Smb, &cfg).is_err());
    }

    #[test]
    fn credentials_only_go_where_they_should() {
        let mut cfg = MftEndpointConfig {
            endpoint: "https://graph.microsoft.com".to_string(),
            bucket_or_drive: Some("drive".to_string()),
            ..Default::default()
        };
        let sharepoint = |cfg: &MftEndpointConfig| {
            validate_mft_config(ConnectorKind::Sharepoint, cfg).map_err(|e| e.to_string())
        };
        assert_eq!(sharepoint(&cfg), Ok(()));
        for ok in [
            "https://login.microsoftonline.com/t/oauth2/v2.0/token",
            "http://127.0.0.1:9/token",
        ] {
            cfg.token_endpoint = Some(ok.to_string());
            assert_eq!(sharepoint(&cfg), Ok(()), "{ok}");
        }
        for bad in [
            "https://collector.example.org/token",
            "http://login.microsoftonline.com/t/oauth2/v2.0/token",
            "https://login.microsoftonline.com@collector.example.org/token",
        ] {
            cfg.token_endpoint = Some(bad.to_string());
            assert!(sharepoint(&cfg).is_err(), "{bad}");
        }
        cfg.token_endpoint = None;
        cfg.endpoint = "http://graph.microsoft.com".to_string();
        assert!(sharepoint(&cfg).is_err());

        for (endpoint, accepted) in [
            ("https://s3.ap-southeast-2.amazonaws.com", true),
            ("http://minio.example.org:9000", true),
            ("http://10.0.0.5:9000", true),
            ("http://169.254.169.254", false),
            ("http://[::ffff:169.254.169.254]", false),
            ("http://2852039166", false),
            ("http://metadata.google.internal", false),
            ("file:///etc/passwd", false),
        ] {
            cfg.endpoint = endpoint.to_string();
            assert_eq!(
                validate_mft_config(ConnectorKind::S3, &cfg).is_ok(),
                accepted,
                "{endpoint}"
            );
        }
    }

    #[tokio::test]
    async fn sharepoint_roundtrip() {
        // Answers the token, the listing, the download, and the upload.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let (status, ct, body) = if first_line.starts_with("POST /oauth2/token") {
                        (
                            "200 OK",
                            "application/json",
                            r#"{"access_token":"mock-graph-token"}"#,
                        )
                    } else if first_line.starts_with("GET /v1.0/drives/drv1/root") {
                        (
                            "200 OK",
                            "application/json",
                            r#"{"value":[{"id":"item-1","name":"brief.txt","size":9,"file":{}}]}"#,
                        )
                    } else if first_line.starts_with("GET /v1.0/drives/drv1/items/item-1/content") {
                        ("200 OK", "application/octet-stream", "sp-bytes!")
                    } else if first_line
                        .starts_with("PUT /v1.0/drives/drv1/root:/clean/brief.txt:/content")
                    {
                        ("201 Created", "application/json", r#"{"id":"item-2"}"#)
                    } else {
                        ("404 Not Found", "text/plain", "not found")
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let http = reqwest::Client::new();
        let sp_cfg = MftEndpointConfig {
            endpoint: format!("http://{addr}"),
            token_endpoint: Some(format!("http://{addr}/oauth2/token")),
            username_or_client_id: Some("client-1".to_string()),
            bucket_or_drive: Some("drv1".to_string()),
            remote_inbound_path: "inbox".to_string(),
            remote_outbound_path: Some("clean".to_string()),
            ..Default::default()
        };
        let token = sharepoint_acquire_token(&http, &sp_cfg, "client-sec")
            .await
            .unwrap();
        assert_eq!(token, "mock-graph-token");
        let sp_items = sharepoint_list_files(&http, &sp_cfg, &token).await.unwrap();
        assert_eq!(sp_items.len(), 1);
        assert_eq!(sp_items[0].filename, "brief.txt");
        let sp_bytes = sharepoint_download_item(&http, &sp_cfg, &token, &sp_items[0].remote_key)
            .await
            .unwrap();
        assert_eq!(sp_bytes, b"sp-bytes!");
        sharepoint_upload_item(&http, &sp_cfg, &token, "brief.txt", &sp_bytes)
            .await
            .unwrap();
    }
}
