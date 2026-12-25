//! Native Managed File Transfer (MFT) connectors (Priority 2 Item 9):
//! - **S3 / S3-compatible object storage** (pure-Rust AWS SigV4 via `hmac`/`sha2`/`reqwest`)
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
use gantry_services::net_guard::{is_metadata_host, is_never_a_server};
use gantry_services::with_plain_letters;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::sinks::is_official_entra_login_host;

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
fn check_endpoint(label: &str, raw: &str, private: bool) -> Result<String> {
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

fn is_this_machine(host: &str) -> bool {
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

fn sanitize_leaf_filename(raw: &str) -> String {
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

/// List the first page of objects in an S3 bucket under `remote_inbound_path`.
pub async fn s3_list_objects(
    http: &reqwest::Client,
    cfg: &MftEndpointConfig,
    secret_key: &str,
) -> Result<Vec<RemoteMftObject>> {
    Ok(s3_list_page(http, cfg, secret_key, None).await?.0)
}

/// List one page of objects using ListObjectsV2 (`list-type=2`), returning the continuation token
/// for the next page if there is one.
pub async fn s3_list_page(
    http: &reqwest::Client,
    cfg: &MftEndpointConfig,
    secret_key: &str,
    continuation_token: Option<&str>,
) -> Result<(Vec<RemoteMftObject>, Option<String>)> {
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
    // SigV4 signs query parameters in alphabetical order.
    let mut canonical_query = String::new();
    if let Some(token) = continuation_token {
        canonical_query = format!("continuation-token={}&", uri_encode_aws(token, true));
    }
    canonical_query.push_str(&format!("list-type=2&max-keys={MAX_MFT_SWEEP_ITEMS}"));
    if !prefix.is_empty() {
        canonical_query.push_str(&format!("&prefix={}", uri_encode_aws(prefix, true)));
    }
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
    parse_s3_list_xml(&xml)
}

/// One page of an object-store listing, and the token for the next page if there is one.
pub type ObjectPage = (Vec<RemoteMftObject>, Option<String>);

/// Tag names that differ between S3 and Azure listings.
struct ListingTags {
    item: &'static str,
    key: &'static str,
    size: &'static str,
    next_page: &'static str,
}

/// Read an object-store listing.
///
/// Text and entity references arrive as separate events, so values are accumulated rather than
/// overwritten: `R&amp;D.pdf` must yield `R&D.pdf`, never `D.pdf`. A malformed listing is an
/// error, because a partial one could name the wrong object.
fn parse_object_listing(xml: &str, tags: &ListingTags) -> Result<ObjectPage> {
    use quick_xml::events::Event;
    let mut reader = quick_xml::Reader::from_str(xml);
    let mut in_item = false;
    let mut text = String::new();
    let mut key = String::new();
    let mut key_is_encoded = false;
    let mut size: Option<u64> = None;
    let mut version = String::new();
    let mut etag = None;
    let mut next_page = None;
    let mut out = Vec::new();
    loop {
        match reader
            .read_event()
            .context("malformed object listing XML")?
        {
            Event::Start(e) => {
                text.clear();
                let name = e.local_name();
                let name: &str = name.as_ref();
                if name == tags.item {
                    in_item = true;
                    key.clear();
                    key_is_encoded = false;
                    size = None;
                    version.clear();
                    etag = None;
                } else if in_item && name == tags.key {
                    key_is_encoded = e.attributes().flatten().any(|a| {
                        let k: &str = a.key.as_ref();
                        let v: &str = a.value.as_ref();
                        k == "Encoded" && v == "true"
                    });
                }
            }
            Event::Text(e) => text.push_str(&e.xml_content(quick_xml::XmlVersion::default())),
            Event::GeneralRef(r) => {
                let name: &str = r.as_ref();
                match r.resolve_char_ref().context("bad character reference")? {
                    Some(ch) => text.push(ch),
                    None => text.push_str(
                        quick_xml::escape::resolve_predefined_entity(name)
                            .ok_or_else(|| anyhow::anyhow!("unknown entity '&{name};'"))?,
                    ),
                }
            }
            Event::End(e) => {
                let name = e.local_name();
                let name: &str = name.as_ref();
                if name == tags.item {
                    in_item = false;
                    let mut remote_key = std::mem::take(&mut key);
                    if key_is_encoded {
                        remote_key = percent_decode_utf8(&remote_key)?;
                    }
                    if !remote_key.is_empty() && !remote_key.ends_with('/') {
                        out.push(RemoteMftObject {
                            filename: sanitize_leaf_filename(&remote_key),
                            remote_key,
                            size,
                            version: std::mem::take(&mut version),
                            etag: etag.take(),
                        });
                    }
                } else if in_item && name == tags.key {
                    key = std::mem::take(&mut text);
                } else if in_item && name == tags.size {
                    size = text.trim().parse().ok();
                } else if in_item
                    && matches!(name, "ETag" | "Etag" | "LastModified" | "Last-Modified")
                {
                    version.push_str(text.trim());
                    version.push(';');
                    if name.eq_ignore_ascii_case("etag") {
                        etag = Some(text.trim().to_string()).filter(|t| !t.is_empty());
                    }
                } else if !in_item && name == tags.next_page {
                    next_page = Some(std::mem::take(&mut text));
                }
            }
            Event::Eof => {
                if in_item {
                    bail!("object listing XML ended inside <{}>", tags.item);
                }
                break;
            }
            _ => {}
        }
    }
    Ok((out, next_page.filter(|t| !t.is_empty())))
}

fn percent_decode_utf8(raw: &str) -> Result<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = raw
                .get(i + 1..i + 3)
                .ok_or_else(|| anyhow::anyhow!("truncated percent-encoding in object name"))?;
            out.push(u8::from_str_radix(hex, 16).context("bad percent-encoding in object name")?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).context("object name is not valid UTF-8")
}

fn parse_s3_list_xml(xml: &str) -> Result<ObjectPage> {
    parse_object_listing(
        xml,
        &ListingTags {
            item: "Contents",
            key: "Key",
            size: "Size",
            next_page: "NextContinuationToken",
        },
    )
}

/// Refuse object keys with `.` or `..` segments. URL normalisation would resolve them, so a
/// request could address a different object or container than the one that was listed.
fn ensure_plain_object_key(key: &str) -> Result<()> {
    if key.split('/').any(|seg| seg == "." || seg == "..") {
        bail!("object key '{key}' contains a dot segment and cannot be addressed safely");
    }
    Ok(())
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

/// Download a single S3 object with bounded size check (`MAX_MFT_OBJECT_BYTES`).
pub async fn s3_get_object(
    http: &reqwest::Client,
    cfg: &MftEndpointConfig,
    secret_key: &str,
    key: &str,
) -> Result<Vec<u8>> {
    ensure_plain_object_key(key)?;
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
    ensure_plain_object_key(key)?;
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
///
/// Returns `false`, leaving the object alone, when it has been replaced since it was listed.
pub async fn s3_delete_object(
    http: &reqwest::Client,
    cfg: &MftEndpointConfig,
    secret_key: &str,
    file: &RemoteMftObject,
) -> Result<bool> {
    let key = file.remote_key.as_str();
    ensure_plain_object_key(key)?;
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
    if let Some(ref etag) = file.etag {
        req = req.header("if-match", etag);
    }
    let resp = req.send().await.context("S3 DeleteObject request failed")?;
    if resp.status() == reqwest::StatusCode::PRECONDITION_FAILED {
        return Ok(false);
    }
    if !resp.status().is_success() && resp.status().as_u16() != 404 {
        bail!("S3 DeleteObject returned HTTP {}", resp.status());
    }
    Ok(true)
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
        .timeout(Duration::from_secs(30))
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
            .timeout(Duration::from_secs(30))
            .send()
            .await
            .context("SharePoint redirected download failed")?;
    }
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

/// Timeout for one SFTP or SMB session that only lists, deletes, or uploads a single file.
const REMOTE_COMMAND_TIMEOUT: Duration = Duration::from_secs(30);
/// Timeout for one SFTP or SMB session that downloads a batch of files.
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
    let download = run_sftp_batch(cfg, &batch, REMOTE_FETCH_TIMEOUT);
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
    run_sftp_batch(cfg, &batch, REMOTE_COMMAND_TIMEOUT).await?;
    Ok(())
}

// ============================================================================
// 4. SMB/CIFS Connector (`smbclient` with 0600 auth file)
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
    let download = smb_inbound(cfg, password, &commands, REMOTE_FETCH_TIMEOUT);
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
    run_smbclient(cfg, password, "", &commands, REMOTE_COMMAND_TIMEOUT).await?;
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
    file.size.is_some_and(|s| s > MAX_MFT_OBJECT_BYTES as u64)
}

/// Whether a remote name follows a common convention for an upload still in progress.
pub fn is_partial_upload_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with('.')
        || [".part", ".partial", ".filepart", ".tmp", ".crdownload"]
            .iter()
            .any(|suffix| lower.ends_with(suffix))
}

// ============================================================================
// 5. Azure Blob Storage Pure-Rust Client (Managed Identity + SharedKey + SAS)
// ============================================================================

const AZURE_STORAGE_API_VERSION: &str = "2021-12-02";
const AZURE_IMDS_TOKEN_URL: &str =
    "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://storage.azure.com/";

/// Resolved authentication mechanism for Azure Blob Storage requests.
#[derive(Debug, Clone)]
pub enum AzureBlobAuth {
    /// OAuth2 Bearer token acquired from Azure VM Managed Identity (IMDS) or Entra ID.
    Bearer(String),
    /// Shared Access Signature query string (without leading `?`).
    Sas(String),
    /// Storage Account SharedKey (HMAC-SHA256 over canonicalized Azure REST headers/resource).
    SharedKey { account: String, key: Vec<u8> },
}

fn parse_http_endpoint(raw: &str) -> anyhow::Result<(String, String, String)> {
    let trimmed = raw.trim();
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http", r)
    } else {
        bail!("HTTP endpoint must start with http:// or https://");
    };
    let (host, path) = match rest.split_once('/') {
        Some((h, p)) => (h, format!("/{p}")),
        None => (rest, String::new()),
    };
    if host.trim().is_empty() {
        bail!("HTTP endpoint missing host");
    }
    Ok((scheme.to_string(), host.trim().to_string(), path))
}

fn extract_azure_account_name(endpoint: &str) -> String {
    let (_, host, _) = parse_http_endpoint(endpoint).unwrap_or_default();
    let bare = host.split(':').next().unwrap_or(&host);
    bare.split('.').next().unwrap_or(bare).to_string()
}

/// Resolve Azure Blob Storage authentication from `cfg` + optional `GANTRY_MFT_*` secret.
///
/// - When `secret_opt` is `None`/empty: acquires an OAuth2 Bearer token from Azure VM
///   Instance Metadata Service (IMDS) Managed Identity (zero stored storage keys!).
/// - When `secret_opt` starts with `Bearer `: uses the provided Bearer token.
/// - When `secret_opt` contains `sv=` and `sig=`: uses it as a SAS token.
/// - Otherwise: decodes base64 Storage Account SharedKey for HMAC-SHA256 signing.
pub async fn azure_blob_resolve_auth(
    http: &reqwest::Client,
    cfg: &MftEndpointConfig,
    secret_opt: Option<&str>,
) -> anyhow::Result<AzureBlobAuth> {
    if let Some(raw) = secret_opt.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(tok) = raw.strip_prefix("Bearer ").map(str::trim) {
            return Ok(AzureBlobAuth::Bearer(tok.to_string()));
        }
        if raw.contains("sv=") && raw.contains("sig=") {
            return Ok(AzureBlobAuth::Sas(raw.trim_start_matches('?').to_string()));
        }
        use base64::Engine as _;
        let key = base64::engine::general_purpose::STANDARD
            .decode(raw)
            .context("AzureBlob SharedKey secret must be valid base64")?;
        let account = cfg
            .username_or_client_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| extract_azure_account_name(&cfg.endpoint));
        return Ok(AzureBlobAuth::SharedKey { account, key });
    }

    // Zero-secret Azure Managed Identity via fixed IMDS endpoint (optional user-assigned client_id).
    let mut url = cfg
        .token_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(AZURE_IMDS_TOKEN_URL)
        .to_string();
    if let Some(cid) = cfg
        .username_or_client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let sep = if url.contains('?') { '&' } else { '?' };
        url.push_str(&format!("{sep}client_id={}", uri_encode_aws(cid, true)));
    }

    let resp = http
        .get(&url)
        .header("Metadata", "true")
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .context("Azure IMDS Managed Identity token request failed")?;
    if !resp.status().is_success() {
        bail!("Azure IMDS token endpoint returned HTTP {}", resp.status());
    }
    let body: serde_json::Value = resp
        .json()
        .await
        .context("invalid JSON from Azure IMDS token endpoint")?;
    let tok = body
        .get("access_token")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("Azure IMDS response missing access_token"))?;
    Ok(AzureBlobAuth::Bearer(tok.to_string()))
}

/// Compute Azure Storage REST `SharedKey` Authorization header (API `2021-12-02`).
#[allow(clippy::too_many_arguments)]
pub fn build_azure_shared_key_auth(
    method: &str,
    content_length: Option<usize>,
    content_type: &str,
    x_ms_headers: &[(&str, &str)],
    account: &str,
    key: &[u8],
    canonical_path: &str,
    canonical_query: &[(&str, &str)],
    if_match: &str,
) -> String {
    use base64::Engine as _;
    let cl_str = content_length
        .filter(|&n| n > 0)
        .map(|n| n.to_string())
        .unwrap_or_default();

    let mut hdrs: Vec<(String, String)> = x_ms_headers
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    hdrs.sort_by(|a, b| a.0.cmp(&b.0));
    let canon_hdrs: String = hdrs.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();

    let mut qparams: Vec<(String, String)> = canonical_query
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.to_string()))
        .collect();
    qparams.sort_by(|a, b| a.0.cmp(&b.0));
    let mut canon_res = format!("/{account}{canonical_path}");
    for (k, v) in &qparams {
        canon_res.push('\n');
        canon_res.push_str(k);
        canon_res.push(':');
        canon_res.push_str(v);
    }

    let string_to_sign = format!(
        "{method}\n\n\n{cl_str}\n\n{content_type}\n\n\n{if_match}\n\n\n\n{canon_hdrs}{canon_res}"
    );
    let mac = hmac_sha256_raw(key, string_to_sign.as_bytes());
    let sig = base64::engine::general_purpose::STANDARD.encode(mac);
    format!("SharedKey {account}:{sig}")
}

fn parse_azure_list_blobs_xml(xml: &str) -> Result<ObjectPage> {
    parse_object_listing(
        xml,
        &ListingTags {
            item: "Blob",
            key: "Name",
            size: "Content-Length",
            next_page: "NextMarker",
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn apply_azure_auth(
    mut req: reqwest::RequestBuilder,
    method: &str,
    auth: &AzureBlobAuth,
    content_length: Option<usize>,
    content_type: &str,
    extra_x_ms: &[(&str, &str)],
    canonical_path: &str,
    canonical_query: &[(&str, &str)],
    if_match: Option<&str>,
) -> reqwest::RequestBuilder {
    let x_ms_date = Utc::now().format("%a, %d %b %Y %H:%M:%S GMT").to_string();
    req = req
        .header("x-ms-version", AZURE_STORAGE_API_VERSION)
        .header("x-ms-date", &x_ms_date);
    for (k, v) in extra_x_ms {
        req = req.header(*k, *v);
    }
    if let Some(etag) = if_match {
        req = req.header("If-Match", etag);
    }
    match auth {
        AzureBlobAuth::Bearer(tok) => req.header("Authorization", format!("Bearer {tok}")),
        AzureBlobAuth::Sas(_) => req,
        AzureBlobAuth::SharedKey { account, key } => {
            let mut all_x_ms: Vec<(&str, &str)> = vec![
                ("x-ms-date", x_ms_date.as_str()),
                ("x-ms-version", AZURE_STORAGE_API_VERSION),
            ];
            all_x_ms.extend_from_slice(extra_x_ms);
            let auth_hdr = build_azure_shared_key_auth(
                method,
                content_length,
                content_type,
                &all_x_ms,
                account,
                key,
                canonical_path,
                canonical_query,
                if_match.unwrap_or_default(),
            );
            req.header("Authorization", auth_hdr)
        }
    }
}

/// List blobs in an Azure Storage container under `cfg.remote_inbound_path`.
pub async fn azure_blob_list_objects(
    http: &reqwest::Client,
    cfg: &MftEndpointConfig,
    auth: &AzureBlobAuth,
) -> anyhow::Result<Vec<RemoteMftObject>> {
    Ok(azure_blob_list_page(http, cfg, auth, None).await?.0)
}

/// List one page of blobs, returning the marker for the next page if there is one.
pub async fn azure_blob_list_page(
    http: &reqwest::Client,
    cfg: &MftEndpointConfig,
    auth: &AzureBlobAuth,
    marker: Option<&str>,
) -> anyhow::Result<ObjectPage> {
    validate_mft_config(ConnectorKind::AzureBlob, cfg)?;
    let container = cfg
        .bucket_or_drive
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("AzureBlob container name required"))?;
    let base = cfg.endpoint.trim().trim_end_matches('/');
    let prefix = cfg.remote_inbound_path.trim().trim_start_matches('/');

    let mut q_pairs: Vec<(&str, String)> = vec![
        ("comp", "list".to_string()),
        ("maxresults", MAX_MFT_SWEEP_ITEMS.to_string()),
        ("restype", "container".to_string()),
    ];
    if !prefix.is_empty() {
        q_pairs.push(("prefix", prefix.to_string()));
    }
    if let Some(marker) = marker {
        q_pairs.push(("marker", marker.to_string()));
    }
    let mut query_str = q_pairs
        .iter()
        .map(|(k, v)| format!("{k}={}", uri_encode_aws(v, true)))
        .collect::<Vec<_>>()
        .join("&");
    if let AzureBlobAuth::Sas(ref sas) = auth {
        query_str.push('&');
        query_str.push_str(sas);
    }

    let url = format!("{base}/{container}?{query_str}");
    let canon_path = format!("/{container}");
    let canon_q: Vec<(&str, &str)> = q_pairs.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let req = apply_azure_auth(
        http.get(&url).timeout(Duration::from_secs(20)),
        "GET",
        auth,
        None,
        "",
        &[],
        &canon_path,
        &canon_q,
        None,
    );
    let resp = req
        .send()
        .await
        .context("AzureBlob ListBlobs request failed")?;
    if !resp.status().is_success() {
        bail!("AzureBlob ListBlobs returned HTTP {}", resp.status());
    }
    let xml = resp
        .text()
        .await
        .context("failed reading AzureBlob ListBlobs XML")?;
    parse_azure_list_blobs_xml(&xml)
}

/// Download a single blob from Azure Blob Storage with `MAX_MFT_OBJECT_BYTES` bound.
pub async fn azure_blob_get_object(
    http: &reqwest::Client,
    cfg: &MftEndpointConfig,
    auth: &AzureBlobAuth,
    blob_name: &str,
) -> anyhow::Result<Vec<u8>> {
    ensure_plain_object_key(blob_name)?;
    validate_mft_config(ConnectorKind::AzureBlob, cfg)?;
    let container = cfg
        .bucket_or_drive
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("AzureBlob container name required"))?;
    let base = cfg.endpoint.trim().trim_end_matches('/');
    let encoded_blob = uri_encode_aws(blob_name.trim_start_matches('/'), false);
    let mut url = format!("{base}/{container}/{encoded_blob}");
    if let AzureBlobAuth::Sas(ref sas) = auth {
        url.push('?');
        url.push_str(sas);
    }
    let canon_path = format!("/{container}/{encoded_blob}");
    let req = apply_azure_auth(
        http.get(&url).timeout(Duration::from_secs(30)),
        "GET",
        auth,
        None,
        "",
        &[],
        &canon_path,
        &[],
        None,
    );
    let mut resp = req
        .send()
        .await
        .context("AzureBlob GetBlob request failed")?;
    if !resp.status().is_success() {
        bail!("AzureBlob GetBlob returned HTTP {}", resp.status());
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if out.len().saturating_add(chunk.len()) > MAX_MFT_OBJECT_BYTES {
            bail!("AzureBlob object exceeds {MAX_MFT_OBJECT_BYTES}-byte limit");
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// Resolve outbound Azure Blob `(base_url, container, blob_key)` supporting both:
/// - Cross-account HACE URL: `https://<high-account>.blob.core.windows.net/<container>[/<prefix>]`
/// - Same-account prefix: `<prefix>` (writes into `cfg.bucket_or_drive`)
pub fn resolve_azure_outbound_target(
    cfg: &MftEndpointConfig,
    out_target: &str,
    out_name: &str,
) -> anyhow::Result<(String, String, String)> {
    let trimmed = out_target.trim().trim_end_matches('/');
    if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        let (scheme, host, path) = parse_http_endpoint(trimmed)?;
        let path_clean = path.trim_matches('/');
        let (container, prefix) = match path_clean.split_once('/') {
            Some((c, p)) => (c.trim(), p.trim_matches('/')),
            None => (path_clean, ""),
        };
        if container.is_empty() {
            bail!("AzureBlob cross-account remote_outbound_path must include a container name");
        }
        let key = if prefix.is_empty() {
            out_name.to_string()
        } else {
            format!("{prefix}/{out_name}")
        };
        Ok((format!("{scheme}://{host}"), container.to_string(), key))
    } else {
        let container = cfg
            .bucket_or_drive
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("AzureBlob container name required"))?;
        let base = cfg.endpoint.trim().trim_end_matches('/').to_string();
        let prefix = trimmed.trim_matches('/');
        let key = if prefix.is_empty() {
            out_name.to_string()
        } else {
            format!("{prefix}/{out_name}")
        };
        Ok((base, container.to_string(), key))
    }
}

/// Upload a cleaned file to Azure Blob Storage (`PutBlob`, `x-ms-blob-type: BlockBlob`).
/// Supports cross-account HACE release targets when `out_target` is an `https://` Blob URL.
pub async fn azure_blob_put_object(
    http: &reqwest::Client,
    cfg: &MftEndpointConfig,
    auth: &AzureBlobAuth,
    out_target: &str,
    out_name: &str,
    data: &[u8],
) -> anyhow::Result<()> {
    validate_mft_config(ConnectorKind::AzureBlob, cfg)?;
    let (base, container, blob_key) = resolve_azure_outbound_target(cfg, out_target, out_name)?;
    ensure_plain_object_key(&blob_key)?;
    check_endpoint("AzureBlob destination", &base, true)?;
    if matches!(auth, AzureBlobAuth::Sas(_))
        && !base.eq_ignore_ascii_case(cfg.endpoint.trim().trim_end_matches('/'))
    {
        bail!("a SAS token for the source account cannot be sent to a different storage account");
    }
    let encoded_blob = uri_encode_aws(blob_key.trim_start_matches('/'), false);
    let mut url = format!("{base}/{container}/{encoded_blob}");
    if let AzureBlobAuth::Sas(ref sas) = auth {
        url.push('?');
        url.push_str(sas);
    }
    let canon_path = format!("/{container}/{encoded_blob}");
    let content_type = "application/octet-stream";
    let req = apply_azure_auth(
        http.put(&url)
            .header("Content-Type", content_type)
            .header("Content-Length", data.len().to_string())
            .body(data.to_vec())
            .timeout(Duration::from_secs(30)),
        "PUT",
        auth,
        Some(data.len()),
        content_type,
        &[("x-ms-blob-type", "BlockBlob")],
        &canon_path,
        &[],
        None,
    );
    let resp = req
        .send()
        .await
        .context("AzureBlob PutBlob request failed")?;
    if !resp.status().is_success() {
        bail!("AzureBlob PutBlob returned HTTP {}", resp.status());
    }
    Ok(())
}

/// Delete a processed inbound blob from Azure Blob Storage (`DeleteBlob`).
///
/// Returns `false`, leaving the blob alone, when it has been replaced since it was listed.
pub async fn azure_blob_delete_object(
    http: &reqwest::Client,
    cfg: &MftEndpointConfig,
    auth: &AzureBlobAuth,
    file: &RemoteMftObject,
) -> anyhow::Result<bool> {
    let blob_name = file.remote_key.as_str();
    ensure_plain_object_key(blob_name)?;
    validate_mft_config(ConnectorKind::AzureBlob, cfg)?;
    let container = cfg
        .bucket_or_drive
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("AzureBlob container name required"))?;
    let base = cfg.endpoint.trim().trim_end_matches('/');
    let encoded_blob = uri_encode_aws(blob_name.trim_start_matches('/'), false);
    let mut url = format!("{base}/{container}/{encoded_blob}");
    if let AzureBlobAuth::Sas(ref sas) = auth {
        url.push('?');
        url.push_str(sas);
    }
    let canon_path = format!("/{container}/{encoded_blob}");
    let req = apply_azure_auth(
        http.delete(&url).timeout(Duration::from_secs(20)),
        "DELETE",
        auth,
        None,
        "",
        &[],
        &canon_path,
        &[],
        file.etag.as_deref(),
    );
    let resp = req
        .send()
        .await
        .context("AzureBlob DeleteBlob request failed")?;
    if resp.status() == reqwest::StatusCode::PRECONDITION_FAILED {
        return Ok(false);
    }
    if !resp.status().is_success() {
        bail!("AzureBlob DeleteBlob returned HTTP {}", resp.status());
    }
    Ok(true)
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
    fn listing_keeps_entities_and_encoded_names_and_rejects_truncated_xml() {
        let s3 = "<R><Contents><Key>in/R&amp;D &#233;.pdf</Key><Size>5</Size></Contents></R>";
        let (got, _) = parse_s3_list_xml(s3).unwrap();
        assert_eq!(got[0].remote_key, "in/R&D é.pdf");
        assert_eq!(got[0].size, Some(5));
        let az = "<E><Blobs><Blob><Name Encoded=\"true\">a%26b.txt</Name></Blob></Blobs></E>";
        assert_eq!(
            parse_azure_list_blobs_xml(az).unwrap().0[0].remote_key,
            "a&b.txt"
        );
        assert!(parse_s3_list_xml("<R><Contents><Key>a").is_err());
        assert!(ensure_plain_object_key("a/../b").is_err());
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

    #[test]
    fn parses_s3_list_objects_v2_xml_and_computes_sigv4() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
        <ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
          <Contents><Key>inbound/</Key><Size>0</Size></Contents>
          <Contents><Key>inbound/report.pdf</Key><ETag>&quot;abc&quot;</ETag><Size>1234</Size></Contents>
          <Contents><Key>inbound/sub/data.csv</Key><Size>56</Size></Contents>
          <Contents><Key>inbound/R&amp;D plan.pdf</Key><Size>7</Size></Contents>
          <NextContinuationToken>tok/en==</NextContinuationToken>
        </ListBucketResult>"#;
        let (items, next) = parse_s3_list_xml(xml).unwrap();
        assert_eq!(next.as_deref(), Some("tok/en=="));
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].version, "\"abc\";");
        assert_eq!(items[2].remote_key, "inbound/R&D plan.pdf");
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

    #[tokio::test]
    async fn azure_blob_xml_imds_and_cross_account_roundtrip() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
        <EnumerationResults>
          <Blobs>
            <Blob><Name>drop/report.pdf</Name><Properties><Content-Length>2048</Content-Length></Properties></Blob>
            <Blob><Name>drop/</Name><Properties><Content-Length>0</Content-Length></Properties></Blob>
          </Blobs>
        </EnumerationResults>"#;
        let (parsed, _) = parse_azure_list_blobs_xml(xml).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].remote_key, "drop/report.pdf");
        assert_eq!(parsed[0].filename, "report.pdf");
        assert_eq!(parsed[0].size, Some(2048));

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
                    let first = req.lines().next().unwrap_or("");
                    let (status, ct, body) = if first.starts_with("GET /imds/token") {
                        (
                            "200 OK",
                            "application/json",
                            r#"{"access_token":"mock-azure-mi-jwt","expires_in":"3600"}"#,
                        )
                    } else if first.starts_with("GET /inbound?comp=list") {
                        (
                            "200 OK",
                            "application/xml",
                            "<EnumerationResults><Blobs><Blob><Name>hace.txt</Name><Properties><Content-Length>9</Content-Length></Properties></Blob></Blobs></EnumerationResults>",
                        )
                    } else if first.starts_with("GET /inbound/hace.txt") {
                        ("200 OK", "application/octet-stream", "hace-data")
                    } else if first.starts_with("PUT /released/clean_hace.txt") {
                        ("201 Created", "text/plain", "")
                    } else if first.starts_with("DELETE /inbound/hace.txt") {
                        ("202 Accepted", "text/plain", "")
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
        let az_cfg = MftEndpointConfig {
            endpoint: format!("http://{addr}"),
            token_endpoint: Some(format!("http://{addr}/imds/token")),
            bucket_or_drive: Some("inbound".to_string()),
            remote_inbound_path: String::new(),
            remote_outbound_path: Some(format!("http://{addr}/released")),
            ..Default::default()
        };
        let auth = azure_blob_resolve_auth(&http, &az_cfg, None).await.unwrap();
        let blobs = azure_blob_list_objects(&http, &az_cfg, &auth)
            .await
            .unwrap();
        assert_eq!(blobs.len(), 1);
        assert_eq!(blobs[0].filename, "hace.txt");
        let bytes = azure_blob_get_object(&http, &az_cfg, &auth, &blobs[0].remote_key)
            .await
            .unwrap();
        assert_eq!(bytes, b"hace-data");
        azure_blob_put_object(
            &http,
            &az_cfg,
            &auth,
            az_cfg.remote_outbound_path.as_deref().unwrap(),
            "clean_hace.txt",
            &bytes,
        )
        .await
        .unwrap();
        azure_blob_delete_object(&http, &az_cfg, &auth, &blobs[0])
            .await
            .unwrap();
    }
}
