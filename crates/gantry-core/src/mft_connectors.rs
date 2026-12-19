//! Native Managed File Transfer (MFT) connectors (Priority 2 Item 9):
//! - **S3 / S3-compatible object storage** (pure-Rust AWS SigV4 via `hmac`/`sha2`/`reqwest`)
//! - **SharePoint / OneDrive via Microsoft Graph** (OAuth2 client credentials + Graph DriveItem API)
//! - **SFTP pull/push** (OpenSSH `sftp` batch mode with strict host-key checking and zero shell interpolation)
//! - **SMB/CIFS pull/push** (`smbclient` with 0600 credentials file and strict path confinement)
//!
//! All secret credentials are loaded strictly from `GANTRY_MFT_*` environment variables so secrets
//! are never persisted in SQLite or leaked on command lines.

use std::path::Path;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use gantry_models::{ConnectorKind, MftEndpointConfig};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Maximum single file size pulled by an MFT connector (50 MiB).
pub const MAX_MFT_OBJECT_BYTES: usize = 50 * 1024 * 1024;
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
    }
    match kind {
        ConnectorKind::S3 => {
            if !(endpoint.starts_with("https://") || endpoint.starts_with("http://")) {
                bail!("S3 endpoint must be an http:// or https:// URL");
            }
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
        ConnectorKind::Sharepoint => {
            if !(endpoint.starts_with("https://") || endpoint.starts_with("http://")) {
                bail!("SharePoint Graph endpoint must be an http:// or https:// URL");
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

fn sanitize_leaf_filename(raw: &str) -> String {
    let leaf = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("object.bin")
        .trim();
    let clean: String = leaf
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .take(128)
        .collect();
    if clean.is_empty() || clean == "." || clean == ".." {
        "object.bin".to_string()
    } else {
        clean
    }
}

// ============================================================================
// 1. AWS S3 / S3-Compatible Pure-Rust SigV4 Client
// ============================================================================

fn sha256_hex_bytes(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Pure-Rust RFC 2104 HMAC-SHA256 using `sha2::Sha256`.
fn hmac_sha256_raw(key: &[u8], data: &[u8]) -> [u8; 32] {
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

fn uri_encode_aws(input: &str, encode_slash: bool) -> String {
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

/// Compute AWS Signature Version 4 headers (`Authorization`, `x-amz-date`, `x-amz-content-sha256`).
#[allow(clippy::too_many_arguments)]
pub fn build_s3_sigv4_headers(
    method: &str,
    host: &str,
    canonical_uri: &str,
    canonical_query: &str,
    payload: &[u8],
    region: &str,
    access_key: &str,
    secret_key: &str,
    now: DateTime<Utc>,
) -> Vec<(&'static str, String)> {
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let payload_hash = sha256_hex_bytes(payload);

    let canonical_headers =
        format!("host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n");
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let credential_scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
        sha256_hex_bytes(canonical_request.as_bytes())
    );

    let k_date = hmac_sha256_raw(
        format!("AWS4{secret_key}").as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256_raw(&k_date, region.as_bytes());
    let k_service = hmac_sha256_raw(&k_region, b"s3");
    let k_signing = hmac_sha256_raw(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256_raw(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );
    vec![
        ("x-amz-date", amz_date),
        ("x-amz-content-sha256", payload_hash),
        ("authorization", authorization),
    ]
}

fn s3_host_from_endpoint(endpoint: &str) -> Result<String> {
    let without_scheme = endpoint
        .trim()
        .strip_prefix("https://")
        .or_else(|| endpoint.trim().strip_prefix("http://"))
        .ok_or_else(|| anyhow::anyhow!("S3 endpoint must start with http:// or https://"))?;
    let host = without_scheme.split('/').next().unwrap_or("").trim();
    if host.is_empty() {
        bail!("S3 endpoint missing host");
    }
    Ok(host.to_string())
}

/// List objects in an S3 bucket under `remote_inbound_path` using ListObjectsV2 (`list-type=2`).
pub async fn s3_list_objects(
    http: &reqwest::Client,
    cfg: &MftEndpointConfig,
    secret_key: &str,
) -> Result<Vec<RemoteMftObject>> {
    let endpoint = cfg.endpoint.trim().trim_end_matches('/');
    let host = s3_host_from_endpoint(endpoint)?;
    let bucket = cfg
        .bucket_or_drive
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("S3 bucket_or_drive required"))?;
    let region = cfg
        .region_or_tenant
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("ap-southeast-2");
    let access_key = cfg
        .username_or_client_id
        .as_deref()
        .map(str::trim)
        .unwrap_or("");
    let prefix = cfg.remote_inbound_path.trim().trim_start_matches('/');
    let canonical_uri = format!("/{}", uri_encode_aws(bucket, true));
    let canonical_query = if prefix.is_empty() {
        format!("list-type=2&max-keys={MAX_MFT_SWEEP_ITEMS}")
    } else {
        format!(
            "list-type=2&max-keys={MAX_MFT_SWEEP_ITEMS}&prefix={}",
            uri_encode_aws(prefix, true)
        )
    };
    let url = format!("{endpoint}{canonical_uri}?{canonical_query}");
    let headers = build_s3_sigv4_headers(
        "GET",
        &host,
        &canonical_uri,
        &canonical_query,
        b"",
        region,
        access_key,
        secret_key,
        Utc::now(),
    );

    let mut req = http.get(&url).timeout(Duration::from_secs(20));
    for (k, v) in headers {
        req = req.header(k, v);
    }
    let resp = req
        .send()
        .await
        .context("S3 ListObjectsV2 request failed")?;
    if !resp.status().is_success() {
        bail!("S3 ListObjectsV2 returned HTTP {}", resp.status());
    }
    let xml = resp.text().await.context("failed reading S3 XML listing")?;
    Ok(parse_s3_list_xml(&xml))
}

/// Extract `<Contents><Key>...</Key><Size>...</Size></Contents>` entries from S3 ListObjectsV2 XML.
fn parse_s3_list_xml(xml: &str) -> Vec<RemoteMftObject> {
    let mut reader = quick_xml::Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let mut in_contents = false;
    let mut cur_tag = String::new();
    let mut cur_key: Option<String> = None;
    let mut cur_size: Option<u64> = None;
    let mut out = Vec::new();

    loop {
        match reader.read_event() {
            Ok(quick_xml::events::Event::Start(e)) => {
                let name = e.local_name().as_ref().to_string();
                if name == "Contents" {
                    in_contents = true;
                    cur_key = None;
                    cur_size = None;
                } else if in_contents {
                    cur_tag = name;
                }
            }
            Ok(quick_xml::events::Event::Text(e)) => {
                if in_contents {
                    let t = e.xml_content(quick_xml::XmlVersion::default());
                    if cur_tag == "Key" {
                        cur_key = Some(t.into_owned());
                    } else if cur_tag == "Size" {
                        cur_size = t.trim().parse::<u64>().ok();
                    }
                }
            }
            Ok(quick_xml::events::Event::End(e)) => {
                let name = e.local_name().as_ref().to_string();
                if name == "Contents" {
                    in_contents = false;
                    if let Some(key) = cur_key.take() {
                        if !key.ends_with('/') {
                            let filename = sanitize_leaf_filename(&key);
                            out.push(RemoteMftObject {
                                remote_key: key,
                                filename,
                                size: cur_size,
                            });
                        }
                    }
                } else {
                    cur_tag.clear();
                }
            }
            Ok(quick_xml::events::Event::Eof) | Err(_) => break,
            _ => {}
        }
    }
    out
}

/// Download a single S3 object with bounded size check (`MAX_MFT_OBJECT_BYTES`).
pub async fn s3_get_object(
    http: &reqwest::Client,
    cfg: &MftEndpointConfig,
    secret_key: &str,
    key: &str,
) -> Result<Vec<u8>> {
    let endpoint = cfg.endpoint.trim().trim_end_matches('/');
    let host = s3_host_from_endpoint(endpoint)?;
    let bucket = cfg
        .bucket_or_drive
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("S3 bucket_or_drive required"))?;
    let region = cfg
        .region_or_tenant
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("ap-southeast-2");
    let access_key = cfg.username_or_client_id.as_deref().unwrap_or("");
    let canonical_uri = format!(
        "/{}/{}",
        uri_encode_aws(bucket, true),
        uri_encode_aws(key.trim_start_matches('/'), false)
    );
    let url = format!("{endpoint}{canonical_uri}");
    let headers = build_s3_sigv4_headers(
        "GET",
        &host,
        &canonical_uri,
        "",
        b"",
        region,
        access_key,
        secret_key,
        Utc::now(),
    );
    let mut req = http.get(&url).timeout(Duration::from_secs(30));
    for (k, v) in headers {
        req = req.header(k, v);
    }
    let mut resp = req.send().await.context("S3 GetObject request failed")?;
    if !resp.status().is_success() {
        bail!("S3 GetObject returned HTTP {}", resp.status());
    }
    let mut data = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if data.len().saturating_add(chunk.len()) > MAX_MFT_OBJECT_BYTES {
            bail!("S3 object exceeds {MAX_MFT_OBJECT_BYTES}-byte limit");
        }
        data.extend_from_slice(&chunk);
    }
    Ok(data)
}

/// Upload a clean file to an S3 bucket using SigV4 `PUT`.
pub async fn s3_put_object(
    http: &reqwest::Client,
    cfg: &MftEndpointConfig,
    secret_key: &str,
    key: &str,
    bytes: &[u8],
) -> Result<()> {
    let endpoint = cfg.endpoint.trim().trim_end_matches('/');
    let host = s3_host_from_endpoint(endpoint)?;
    let bucket = cfg
        .bucket_or_drive
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("S3 bucket_or_drive required"))?;
    let region = cfg
        .region_or_tenant
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("ap-southeast-2");
    let access_key = cfg.username_or_client_id.as_deref().unwrap_or("");
    let canonical_uri = format!(
        "/{}/{}",
        uri_encode_aws(bucket, true),
        uri_encode_aws(key.trim_start_matches('/'), false)
    );
    let url = format!("{endpoint}{canonical_uri}");
    let headers = build_s3_sigv4_headers(
        "PUT",
        &host,
        &canonical_uri,
        "",
        bytes,
        region,
        access_key,
        secret_key,
        Utc::now(),
    );
    let mut req = http
        .put(&url)
        .timeout(Duration::from_secs(30))
        .body(bytes.to_vec());
    for (k, v) in headers {
        req = req.header(k, v);
    }
    let resp = req.send().await.context("S3 PutObject request failed")?;
    if !resp.status().is_success() {
        bail!("S3 PutObject returned HTTP {}", resp.status());
    }
    Ok(())
}

/// Delete a processed inbound S3 object (`delete_source_after_ingest`).
pub async fn s3_delete_object(
    http: &reqwest::Client,
    cfg: &MftEndpointConfig,
    secret_key: &str,
    key: &str,
) -> Result<()> {
    let endpoint = cfg.endpoint.trim().trim_end_matches('/');
    let host = s3_host_from_endpoint(endpoint)?;
    let bucket = cfg
        .bucket_or_drive
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("S3 bucket_or_drive required"))?;
    let region = cfg
        .region_or_tenant
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("ap-southeast-2");
    let access_key = cfg.username_or_client_id.as_deref().unwrap_or("");
    let canonical_uri = format!(
        "/{}/{}",
        uri_encode_aws(bucket, true),
        uri_encode_aws(key.trim_start_matches('/'), false)
    );
    let url = format!("{endpoint}{canonical_uri}");
    let headers = build_s3_sigv4_headers(
        "DELETE",
        &host,
        &canonical_uri,
        "",
        b"",
        region,
        access_key,
        secret_key,
        Utc::now(),
    );
    let mut req = http.delete(&url).timeout(Duration::from_secs(20));
    for (k, v) in headers {
        req = req.header(k, v);
    }
    let resp = req.send().await.context("S3 DeleteObject request failed")?;
    if !resp.status().is_success() && resp.status().as_u16() != 404 {
        bail!("S3 DeleteObject returned HTTP {}", resp.status());
    }
    Ok(())
}

// ============================================================================
// 2. Microsoft SharePoint / OneDrive via Microsoft Graph API
// ============================================================================

#[derive(Debug, Deserialize)]
struct GraphTokenResp {
    access_token: String,
}

#[derive(Debug, Deserialize)]
struct GraphChildrenResp {
    #[serde(default)]
    value: Vec<GraphDriveItem>,
}

#[derive(Debug, Deserialize)]
struct GraphDriveItem {
    id: String,
    name: String,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    file: Option<serde_json::Value>,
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

/// List files in a SharePoint Document Library folder via Microsoft Graph.
pub async fn sharepoint_list_files(
    http: &reqwest::Client,
    cfg: &MftEndpointConfig,
    bearer_token: &str,
) -> Result<Vec<RemoteMftObject>> {
    let base = cfg.endpoint.trim().trim_end_matches('/');
    let drive_id = cfg
        .bucket_or_drive
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("SharePoint drive ID required"))?;
    let folder = cfg.remote_inbound_path.trim().trim_matches('/');
    let url = if folder.is_empty() {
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
    Ok(parsed
        .value
        .into_iter()
        .filter(|item| item.file.is_some())
        .map(|item| RemoteMftObject {
            remote_key: item.id,
            filename: sanitize_leaf_filename(&item.name),
            size: item.size,
        })
        .collect())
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
        .timeout(Duration::from_secs(30))
        .send()
        .await
        .context("SharePoint download request failed")?;
    if !resp.status().is_success() {
        bail!("SharePoint Graph download returned HTTP {}", resp.status());
    }
    let mut data = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if data.len().saturating_add(chunk.len()) > MAX_MFT_OBJECT_BYTES {
            bail!("SharePoint file exceeds {MAX_MFT_OBJECT_BYTES}-byte limit");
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
        .timeout(Duration::from_secs(30))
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
// 3. SFTP Batch Connector (OpenSSH `sftp`, zero shell interpolation)
// ============================================================================

async fn run_sftp_batch(cfg: &MftEndpointConfig, batch_commands: &str) -> Result<String> {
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
    let output = tokio::time::timeout(Duration::from_secs(30), child.wait_with_output())
        .await
        .context("SFTP operation timed out")??;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("SFTP command failed: {}", stderr.trim());
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Pull a file from an SFTP server into `local_dest` (no shell interpolation).
pub async fn sftp_pull_file(
    cfg: &MftEndpointConfig,
    remote_path: &str,
    local_dest: &Path,
) -> Result<Vec<u8>> {
    if remote_path.contains(['\n', '\r', '"']) || remote_path.contains("..") {
        bail!("Unsafe SFTP remote path");
    }
    let batch = format!("get -- \"{remote_path}\" \"{}\"\n", local_dest.display());
    run_sftp_batch(cfg, &batch).await?;
    let bytes = tokio::fs::read(local_dest).await?;
    if bytes.len() > MAX_MFT_OBJECT_BYTES {
        bail!("SFTP file exceeds {MAX_MFT_OBJECT_BYTES}-byte limit");
    }
    Ok(bytes)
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
    run_sftp_batch(cfg, &batch).await?;
    Ok(())
}

// ============================================================================
// 4. SMB/CIFS Connector (`smbclient` with 0600 auth file)
// ============================================================================

/// Push a cleaned file to an SMB/CIFS share using `smbclient` with a 0600 credentials file so
/// passwords never appear in `/proc` argv.
pub async fn smb_push_file(
    cfg: &MftEndpointConfig,
    password: Option<&str>,
    local_src: &Path,
    remote_filename: &str,
) -> Result<()> {
    validate_mft_config(ConnectorKind::Smb, cfg)?;
    let safe_name = sanitize_leaf_filename(remote_filename);
    let share = cfg
        .bucket_or_drive
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("SMB share name (bucket_or_drive) required"))?;
    let service = format!("//{}/{}", cfg.endpoint.trim().trim_matches('/'), share);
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

    struct TempAuthFile(std::path::PathBuf);
    impl Drop for TempAuthFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let auth_guard = TempAuthFile(
        std::env::temp_dir().join(format!("gantry-smb-{}.auth", uuid::Uuid::new_v4().simple())),
    );
    let auth_path = &auth_guard.0;
    {
        use std::io::Write;
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(auth_path)?;
            writeln!(
                f,
                "username={}",
                cfg.username_or_client_id.as_deref().unwrap_or("guest")
            )?;
            writeln!(f, "password={}", password.unwrap_or(""))?;
        }
        #[cfg(not(unix))]
        {
            let mut f = std::fs::File::create(&auth_path)?;
            writeln!(
                f,
                "username={}",
                cfg.username_or_client_id.as_deref().unwrap_or("guest")
            )?;
            writeln!(f, "password={}", password.unwrap_or(""))?;
        }
    }

    let smb_cmd = format!("put \"{}\" \"{remote_rel}\"", local_src.display());
    let output = tokio::time::timeout(
        Duration::from_secs(30),
        tokio::process::Command::new("smbclient")
            .arg(&service)
            .arg("-A")
            .arg(auth_path)
            .arg("-c")
            .arg(&smb_cmd)
            .output(),
    )
    .await
    .context("SMB push timed out")?
    .context("failed spawning 'smbclient' binary")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("smbclient push failed: {}", stderr.trim());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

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
    fn parses_s3_list_objects_v2_xml_and_computes_sigv4() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
        <ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
          <Contents><Key>inbound/</Key><Size>0</Size></Contents>
          <Contents><Key>inbound/report.pdf</Key><Size>1234</Size></Contents>
          <Contents><Key>inbound/sub/data.csv</Key><Size>56</Size></Contents>
        </ListBucketResult>"#;
        let items = parse_s3_list_xml(xml);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].remote_key, "inbound/report.pdf");
        assert_eq!(items[0].filename, "report.pdf");
        assert_eq!(items[0].size, Some(1234));
        assert_eq!(items[1].filename, "data.csv");

        let fixed_dt = DateTime::parse_from_rfc3339("2026-12-19T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let hdrs = build_s3_sigv4_headers(
            "GET",
            "s3.ap-southeast-2.amazonaws.com",
            "/agency-drop",
            "list-type=2",
            b"",
            "ap-southeast-2",
            "AKIAEXAMPLE",
            "SecretExampleKey",
            fixed_dt,
        );
        let auth = hdrs
            .iter()
            .find(|(k, _)| *k == "authorization")
            .map(|(_, v)| v.as_str())
            .unwrap();
        assert!(auth.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20261219/ap-southeast-2/s3/aws4_request"
        ));
        assert!(auth.contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date"));
    }

    #[tokio::test]
    async fn live_mock_s3_and_sharepoint_roundtrip() {
        // Spin up a minimal HTTP mock answering S3 ListObjectsV2, GetObject, PutObject,
        // Graph OAuth2 token, SharePoint children, download, and upload.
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
                    let (status, ct, body) = if first_line.starts_with("GET /mybucket?list-type=2")
                    {
                        (
                            "200 OK",
                            "application/xml",
                            "<ListBucketResult><Contents><Key>in/hello.txt</Key><Size>11</Size></Contents></ListBucketResult>",
                        )
                    } else if first_line.starts_with("GET /mybucket/in/hello.txt") {
                        ("200 OK", "application/octet-stream", "hello world")
                    } else if first_line.starts_with("PUT /mybucket/out/hello.txt") {
                        ("200 OK", "text/plain", "")
                    } else if first_line.starts_with("POST /oauth2/token") {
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
        let s3_cfg = MftEndpointConfig {
            endpoint: format!("http://{addr}"),
            username_or_client_id: Some("AKIA_TEST".to_string()),
            bucket_or_drive: Some("mybucket".to_string()),
            region_or_tenant: Some("ap-southeast-2".to_string()),
            remote_inbound_path: "in/".to_string(),
            remote_outbound_path: Some("out/".to_string()),
            ..Default::default()
        };
        let objs = s3_list_objects(&http, &s3_cfg, "test-secret")
            .await
            .unwrap();
        assert_eq!(objs.len(), 1);
        assert_eq!(objs[0].filename, "hello.txt");
        let data = s3_get_object(&http, &s3_cfg, "test-secret", &objs[0].remote_key)
            .await
            .unwrap();
        assert_eq!(data, b"hello world");
        s3_put_object(&http, &s3_cfg, "test-secret", "out/hello.txt", &data)
            .await
            .unwrap();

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
