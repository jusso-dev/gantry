//! RFC 3507 Outbound ICAP Multi-AV Client Service (`IcapMultiAv`).
//!
//! Fans files out in parallel across one or more customer-licensed commercial ICAP AV
//! appliances (Sophos SAVDI, ESET, Symantec/Broadcom Protection Engine, Trellix/McAfee MWG,
//! Trend Micro IWSVA, Kaspersky, C-ICAP/ClamAV) using RFC 3507 `OPTIONS` (health/ISTag) and
//! `RESPMOD` (file scan), with configurable multi-engine consensus quorum (`min_consensus`),
//! SSRF & TLP:RED egress guardrails, and strict fail-closed enforcement (`fail_closed`).

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail};
use async_trait::async_trait;
use futures::future::join_all;
use gantry_models::{ServiceParamType, ServiceSpec, ServiceStage};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::external_intel::is_tlp_red;
use crate::net_guard::{is_metadata_host, is_special_purpose};
use crate::sdk::{
    heuristic_def, param_def, section_heuristic, service_spec, GantryService, ResultBuilder,
    ScanEngineAvailability, SectionBuilder, ServiceOutput, ServiceRequest,
};

const SERVICE_NAME: &str = "IcapMultiAv";
const SERVICE_VERSION: &str = "0.1.0";
const ICAP_IO_TIMEOUT: Duration = Duration::from_secs(15);
const DNS_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_ICAP_HEADER_BYTES: usize = 64 * 1024;
const ICAP_CHUNK_SIZE: usize = 64 * 1024;
const REFUSED: &str = "Refusing to send";

/// Parsed configuration for a single outbound ICAP AV endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IcapAvEndpoint {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub service_path: String,
    pub raw_uri: String,
}

/// Outcome of scanning a file against a single ICAP AV engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IcapAvScanOutcome {
    Clean {
        istag: Option<String>,
        latency_ms: u64,
    },
    Infected {
        threat: String,
        istag: Option<String>,
        latency_ms: u64,
    },
}

/// Per-endpoint live health snapshot from an RFC 3507 `OPTIONS` probe.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IcapAvEngineHealth {
    pub name: String,
    pub endpoint: String,
    pub reachable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub istag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_banner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub methods: Option<String>,
    pub latency_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Unified health snapshot for all configured outbound ICAP Multi-AV engines.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IcapAvHealthSnapshot {
    pub configured: bool,
    pub fail_closed: bool,
    pub min_consensus: u32,
    pub total_engines: usize,
    pub reachable_engines: usize,
    pub unreachable_engines: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub engines: Vec<IcapAvEngineHealth>,
}

fn env_bool(key: &str) -> Option<bool> {
    std::env::var(key).ok().map(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

fn is_private_or_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

/// Parse `GANTRY_ICAP_AV_ENDPOINTS` comma-separated entries.
///
/// Accepted formats per entry:
/// - `sophos=icap://10.0.0.10:1344/avscan`
/// - `icap://127.0.0.1:1344/respmod`
/// - `127.0.0.1:1344/avscan`
pub fn parse_icap_av_endpoints(raw: &str) -> anyhow::Result<Vec<IcapAvEndpoint>> {
    let mut out = Vec::new();
    for (idx, part) in raw.split(',').enumerate() {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (explicit_name, uri_part) = if let Some((lhs, rhs)) = trimmed.split_once('=') {
            if !lhs.contains("://") && !lhs.contains('/') && !lhs.trim().is_empty() {
                (Some(lhs.trim().to_string()), rhs.trim())
            } else {
                (None, trimmed)
            }
        } else {
            (None, trimmed)
        };

        let no_scheme = uri_part
            .strip_prefix("icap://")
            .or_else(|| uri_part.strip_prefix("ICAP://"))
            .unwrap_or(uri_part);

        let (authority, path_rest) = match no_scheme.split_once('/') {
            Some((a, p)) => (a, format!("/{}", p.trim_start_matches('/'))),
            None => (no_scheme, "/avscan".to_string()),
        };

        if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
            bail!("Invalid ICAP AV endpoint authority in '{trimmed}'");
        }

        // Handle IPv6 `[::1]:1344` or IPv4/host `127.0.0.1:1344`
        let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
            let (h, p_str) = rest
                .split_once("]:")
                .ok_or_else(|| anyhow!("Invalid IPv6 ICAP endpoint '{trimmed}'"))?;
            let port = p_str
                .parse::<u16>()
                .map_err(|_| anyhow!("Invalid ICAP port in '{trimmed}'"))?;
            (h.to_string(), port)
        } else if let Some((h, p_str)) = authority.rsplit_once(':') {
            let port = p_str
                .parse::<u16>()
                .map_err(|_| anyhow!("Invalid ICAP port in '{trimmed}'"))?;
            (h.to_string(), port)
        } else {
            (authority.to_string(), 1344u16)
        };

        if host.is_empty() || port == 0 {
            bail!("Invalid ICAP AV host/port in '{trimmed}'");
        }
        if is_metadata_host(&host.to_ascii_lowercase()) {
            bail!("ICAP AV host '{host}' is blocked by SSRF metadata policy");
        }

        let name = explicit_name.unwrap_or_else(|| format!("icap-av-{}", idx + 1));
        let raw_uri = format!("icap://{host}:{port}{path_rest}");
        out.push(IcapAvEndpoint {
            name,
            host,
            port,
            service_path: path_rest,
            raw_uri,
        });
    }
    Ok(out)
}

async fn resolve_validated_icap_addr(ep: &IcapAvEndpoint) -> anyhow::Result<(SocketAddr, bool)> {
    let host_clean = ep.host.trim_end_matches('.').to_ascii_lowercase();
    if is_metadata_host(&host_clean) {
        bail!("ICAP AV host '{}' is blocked by SSRF policy", ep.host);
    }
    let addrs: Vec<SocketAddr> = tokio::time::timeout(
        DNS_TIMEOUT,
        tokio::net::lookup_host((ep.host.as_str(), ep.port)),
    )
    .await
    .map_err(|_| anyhow!("DNS lookup timed out for ICAP host '{}'", ep.host))?
    .map_err(|e| anyhow!("DNS lookup failed for ICAP host '{}': {e}", ep.host))?
    .collect();
    if addrs.is_empty() {
        bail!("ICAP host '{}' resolved to no addresses", ep.host);
    }
    for addr in &addrs {
        if is_special_purpose(addr.ip()) {
            bail!(
                "ICAP host '{}' resolved to blocked link-local/metadata IP {}",
                ep.host,
                addr.ip()
            );
        }
    }
    let all_private = addrs.iter().all(|a| is_private_or_loopback_ip(a.ip()));
    Ok((addrs[0], all_private))
}

async fn read_icap_header_block(stream: &mut TcpStream) -> anyhow::Result<String> {
    Ok(read_icap_header_and_rest(stream).await?.0)
}

/// Read the ICAP header block, plus whatever arrived after it.
async fn read_icap_header_and_rest(stream: &mut TcpStream) -> anyhow::Result<(String, Vec<u8>)> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    loop {
        if buf.len() >= MAX_ICAP_HEADER_BYTES {
            bail!("ICAP response header exceeded {MAX_ICAP_HEADER_BYTES} bytes");
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let header_bytes = &buf[..pos];
            return Ok((
                String::from_utf8_lossy(header_bytes).into_owned(),
                buf[pos + 4..].to_vec(),
            ));
        }
    }
    if buf.is_empty() {
        bail!("ICAP server closed connection with empty response");
    }
    // A cut-off header may be missing the very line that reports an infection.
    bail!("ICAP server closed the connection before the response header was complete");
}

/// Status of the HTTP response an ICAP server returned in place of the file. Appliances that send
/// no threat header still say "blocked" by swapping in a 403 page.
async fn read_encapsulated_status(stream: &mut TcpStream, mut buf: Vec<u8>) -> Option<u16> {
    let mut tmp = [0u8; 512];
    while !buf.contains(&b'\n') && buf.len() < 1024 {
        match stream.read(&mut tmp).await {
            Ok(n) if n > 0 => buf.extend_from_slice(&tmp[..n]),
            _ => break,
        }
    }
    let line_end = buf.iter().position(|&b| b == b'\n')?;
    let line = String::from_utf8_lossy(&buf[..line_end]);
    let mut words = line.split_whitespace();
    if !words.next()?.starts_with("HTTP/") {
        return None;
    }
    words.next()?.parse().ok()
}

fn parse_icap_headers(raw: &str) -> (u16, String, Vec<(String, String)>) {
    let mut lines = raw.lines();
    let status_line = lines.next().unwrap_or("").trim().to_string();
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    (status_code, status_line, headers)
}

fn get_header<'a>(headers: &'a [(String, String)], key_lower: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k == key_lower)
        .map(|(_, v)| v.as_str())
}

/// Extract normalized threat name from vendor-specific ICAP infection headers.
pub fn extract_icap_threat(headers: &[(String, String)]) -> Option<String> {
    // 1. Standard RFC / Sophos / Symantec / C-ICAP `X-Infection-Found: Type=0; Resolution=2; Threat=EICAR-Test-File;`
    if let Some(val) = get_header(headers, "x-infection-found") {
        for part in val.split(';') {
            let p = part.trim();
            if let Some(rest) = p
                .strip_prefix("Threat=")
                .or_else(|| p.strip_prefix("threat="))
            {
                let name = rest.trim().trim_matches('"');
                if !name.is_empty() {
                    return Some(name.to_string());
                }
            }
        }
        let cleaned = val.trim();
        if !cleaned.is_empty() {
            return Some(cleaned.to_string());
        }
    }
    // 2. C-ICAP / ESET / Trellix / Kaspersky `X-Virus-ID` / `X-Threat-Name` / `X-AV-Threat`
    for key in ["x-virus-id", "x-threat-name", "x-av-threat", "x-virus-name"] {
        if let Some(val) = get_header(headers, key) {
            let cleaned = val.trim();
            if !cleaned.is_empty() {
                return Some(cleaned.to_string());
            }
        }
    }
    // 3. Symantec Protection Engine `X-Violations-Found`
    if let Some(val) = get_header(headers, "x-violations-found") {
        let count = val
            .split_whitespace()
            .next()
            .and_then(|n| n.parse::<u32>().ok())
            .unwrap_or(0);
        if count > 0 {
            return Some(format!("ICAP-Violation({val})"));
        }
    }
    None
}

/// Probe a single ICAP AV endpoint with RFC 3507 `OPTIONS`.
pub async fn probe_icap_av_endpoint(ep: &IcapAvEndpoint) -> IcapAvEngineHealth {
    let started = Instant::now();
    let res: anyhow::Result<(Option<String>, Option<String>, Option<String>)> = async {
        let (addr, _all_priv) = resolve_validated_icap_addr(ep).await?;
        let mut stream = tokio::time::timeout(ICAP_IO_TIMEOUT, TcpStream::connect(addr))
            .await
            .map_err(|_| anyhow!("ICAP TCP connect timed out"))??;

        let req = format!(
            "OPTIONS {} ICAP/1.0\r\nHost: {}:{}\r\nUser-Agent: Gantry-ICAP-AV/0.1\r\nEncapsulated: null-body=0\r\n\r\n",
            ep.raw_uri, ep.host, ep.port
        );
        tokio::time::timeout(ICAP_IO_TIMEOUT, stream.write_all(req.as_bytes()))
            .await
            .map_err(|_| anyhow!("ICAP OPTIONS write timed out"))??;

        let raw_hdr = tokio::time::timeout(ICAP_IO_TIMEOUT, read_icap_header_block(&mut stream))
            .await
            .map_err(|_| anyhow!("ICAP OPTIONS read timed out"))??;
        let (code, status_line, headers) = parse_icap_headers(&raw_hdr);
        if code != 200 {
            bail!("ICAP OPTIONS returned non-200 status: {status_line}");
        }
        Ok((
            get_header(&headers, "istag").map(|s| s.trim_matches('"').to_string()),
            get_header(&headers, "service").map(str::to_string),
            get_header(&headers, "methods").map(str::to_string),
        ))
    }
    .await;

    let latency_ms = started.elapsed().as_millis() as u64;
    match res {
        Ok((istag, service_banner, methods)) => IcapAvEngineHealth {
            name: ep.name.clone(),
            endpoint: ep.raw_uri.clone(),
            reachable: true,
            istag,
            service_banner,
            methods,
            latency_ms,
            error: None,
        },
        Err(err) => IcapAvEngineHealth {
            name: ep.name.clone(),
            endpoint: ep.raw_uri.clone(),
            reachable: false,
            istag: None,
            service_banner: None,
            methods: None,
            latency_ms,
            error: Some(err.to_string()),
        },
    }
}

/// Probe all configured ICAP AV endpoints in parallel for `/api/v4/av/health`.
pub async fn check_icap_av_health(
    endpoints_raw: Option<&str>,
    fail_closed: bool,
    min_consensus: u32,
) -> IcapAvHealthSnapshot {
    let Some(raw) = endpoints_raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return IcapAvHealthSnapshot {
            configured: false,
            fail_closed,
            min_consensus,
            total_engines: 0,
            reachable_engines: 0,
            unreachable_engines: 0,
            engines: Vec::new(),
        };
    };

    let endpoints = match parse_icap_av_endpoints(raw) {
        Ok(list) if !list.is_empty() => list,
        Ok(_) => {
            return IcapAvHealthSnapshot {
                configured: false,
                fail_closed,
                min_consensus,
                total_engines: 0,
                reachable_engines: 0,
                unreachable_engines: 0,
                engines: Vec::new(),
            };
        }
        Err(err) => {
            return IcapAvHealthSnapshot {
                configured: true,
                fail_closed,
                min_consensus,
                total_engines: 1,
                reachable_engines: 0,
                unreachable_engines: 1,
                engines: vec![IcapAvEngineHealth {
                    name: "config".to_string(),
                    endpoint: raw.to_string(),
                    reachable: false,
                    istag: None,
                    service_banner: None,
                    methods: None,
                    latency_ms: 0,
                    error: Some(err.to_string()),
                }],
            };
        }
    };

    let engines = join_all(endpoints.iter().map(probe_icap_av_endpoint)).await;
    let reachable_engines = engines.iter().filter(|e| e.reachable).count();
    let total_engines = engines.len();
    let unreachable_engines = total_engines.saturating_sub(reachable_engines);

    IcapAvHealthSnapshot {
        configured: true,
        fail_closed,
        min_consensus,
        total_engines,
        reachable_engines,
        unreachable_engines,
        engines,
    }
}

/// Scan `bytes` against a single RFC 3507 ICAP AV server using `RESPMOD`.
pub async fn scan_icap_av_endpoint(
    ep: &IcapAvEndpoint,
    filename: &str,
    bytes: &[u8],
    classification: &str,
) -> anyhow::Result<IcapAvScanOutcome> {
    let started = Instant::now();
    let (addr, all_private) = resolve_validated_icap_addr(ep).await?;
    if is_tlp_red(classification) && !all_private {
        bail!(
            "{REFUSED} TLP:RED submission to non-private ICAP AV endpoint '{}'",
            ep.raw_uri
        );
    }

    let safe_fn: String = filename
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let safe_fn = if safe_fn.is_empty() {
        "sample.bin".to_string()
    } else {
        safe_fn
    };

    let http_req_hdr = format!("GET /gantry/{safe_fn} HTTP/1.1\r\nHost: gantry.local\r\n\r\n");
    let http_res_hdr = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
        bytes.len()
    );
    let res_hdr_off = http_req_hdr.len();
    let res_body_off = res_hdr_off + http_res_hdr.len();

    let icap_hdr = format!(
        "RESPMOD {} ICAP/1.0\r\n\
         Host: {}:{}\r\n\
         User-Agent: Gantry-ICAP-AV/0.1\r\n\
         Allow: 204\r\n\
         Encapsulated: req-hdr=0, res-hdr={res_hdr_off}, res-body={res_body_off}\r\n\
         \r\n",
        ep.raw_uri, ep.host, ep.port
    );

    let mut stream = tokio::time::timeout(ICAP_IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| anyhow!("ICAP TCP connect timed out for '{}'", ep.raw_uri))??;

    tokio::time::timeout(ICAP_IO_TIMEOUT, async {
        stream.write_all(icap_hdr.as_bytes()).await?;
        stream.write_all(http_req_hdr.as_bytes()).await?;
        stream.write_all(http_res_hdr.as_bytes()).await?;
        for chunk in bytes.chunks(ICAP_CHUNK_SIZE) {
            let chunk_hdr = format!("{:x}\r\n", chunk.len());
            stream.write_all(chunk_hdr.as_bytes()).await?;
            stream.write_all(chunk).await?;
            stream.write_all(b"\r\n").await?;
        }
        stream.write_all(b"0\r\n\r\n").await?;
        stream.flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| anyhow!("ICAP RESPMOD write timed out for '{}'", ep.raw_uri))??;

    let (raw_resp_hdr, after_header) =
        tokio::time::timeout(ICAP_IO_TIMEOUT, read_icap_header_and_rest(&mut stream))
            .await
            .map_err(|_| anyhow!("ICAP RESPMOD read timed out for '{}'", ep.raw_uri))??;

    let latency_ms = started.elapsed().as_millis() as u64;
    let (code, status_line, headers) = parse_icap_headers(&raw_resp_hdr);
    let istag = get_header(&headers, "istag").map(|s| s.trim_matches('"').to_string());

    if let Some(threat) = extract_icap_threat(&headers) {
        return Ok(IcapAvScanOutcome::Infected {
            threat,
            istag,
            latency_ms,
        });
    }

    match code {
        204 => Ok(IcapAvScanOutcome::Clean { istag, latency_ms }),
        200 => {
            // No threat header: either the file passed, or the reply carries a block page.
            let has_http_reply = get_header(&headers, "encapsulated")
                .is_some_and(|v| v.to_ascii_lowercase().contains("res-hdr"));
            if !has_http_reply {
                bail!(
                    "ICAP AV endpoint '{}' returned 200 without a response in it",
                    ep.raw_uri
                );
            }
            let status = tokio::time::timeout(
                ICAP_IO_TIMEOUT,
                read_encapsulated_status(&mut stream, after_header),
            )
            .await
            .ok()
            .flatten();
            match status {
                Some(s) if (200..300).contains(&s) => {
                    Ok(IcapAvScanOutcome::Clean { istag, latency_ms })
                }
                Some(s) => Ok(IcapAvScanOutcome::Infected {
                    threat: format!("ICAP-Block-Page-{s}"),
                    istag,
                    latency_ms,
                }),
                None => bail!(
                    "ICAP AV endpoint '{}' returned 200 without a readable encapsulated response",
                    ep.raw_uri
                ),
            }
        }
        403 => Ok(IcapAvScanOutcome::Infected {
            threat: format!("ICAP-Blocked-403 ({status_line})"),
            istag,
            latency_ms,
        }),
        _ => bail!(
            "ICAP AV endpoint '{}' returned error status: {status_line}",
            ep.raw_uri
        ),
    }
}

/// The dispatcher passes this service's settings as a flat map; other callers nest them.
fn service_setting<'a>(
    settings: &'a BTreeMap<String, serde_json::Value>,
    key: &str,
) -> Option<&'a serde_json::Value> {
    settings
        .get(SERVICE_NAME)
        .and_then(|m| m.get(key))
        .or_else(|| settings.get(key))
}

fn configured_endpoints(settings: &BTreeMap<String, serde_json::Value>) -> Option<String> {
    let non_empty = |s: &str| Some(s.trim().to_string()).filter(|s| !s.is_empty());
    service_setting(settings, "endpoints")
        .and_then(|v| v.as_str())
        .and_then(non_empty)
        .or_else(|| {
            std::env::var("GANTRY_ICAP_AV_ENDPOINTS")
                .ok()
                .and_then(|s| non_empty(&s))
        })
}

/// Built-in Gantry analysis service fanning files out to configured RFC 3507 ICAP AV appliances.
pub struct IcapMultiAvService;

impl IcapMultiAvService {
    pub fn new() -> Self {
        Self
    }
}

impl Default for IcapMultiAvService {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl GantryService for IcapMultiAvService {
    fn spec(&self) -> ServiceSpec {
        service_spec(
            SERVICE_NAME,
            SERVICE_VERSION,
            "Outbound RFC 3507 ICAP Multi-AV orchestrator connecting Gantry to customer-licensed commercial AV appliances (Sophos, ESET, Symantec/Broadcom, Trellix, Trend Micro, C-ICAP) with parallel consensus & fail-closed enforcement.",
            "Antivirus",
            ServiceStage::Core,
            ".*",
            Some("empty"),
            45,
            true,
            vec![
                param_def("endpoints", ServiceParamType::Str, serde_json::json!("")),
                param_def(
                    "fail_closed",
                    ServiceParamType::Bool,
                    serde_json::json!(false),
                ),
                param_def(
                    "min_consensus",
                    ServiceParamType::Int,
                    serde_json::json!(1),
                ),
            ],
            vec![
                heuristic_def(
                    SERVICE_NAME,
                    "ICAPAV-1",
                    "ICAP Multi-AV Consensus Detection",
                    "File flagged as malicious by >= min_consensus commercial ICAP AV engines.",
                    ".*",
                    1000,
                    Some(1000),
                    &["T1204"],
                ),
                heuristic_def(
                    SERVICE_NAME,
                    "ICAPAV-2",
                    "ICAP Multi-AV Sub-Quorum Hit",
                    "File flagged by an ICAP AV engine below consensus quorum threshold.",
                    ".*",
                    500,
                    Some(500),
                    &["T1204"],
                ),
                heuristic_def(
                    SERVICE_NAME,
                    "ICAPAV-3",
                    "ICAP Multi-AV Fail-Closed Outage",
                    "One or more configured commercial ICAP AV engines unreachable while fail_closed=true.",
                    ".*",
                    1000,
                    Some(1000),
                    &[],
                ),
            ],
        )
    }

    fn scan_engine(
        &self,
        classification: &str,
        settings: &BTreeMap<String, serde_json::Value>,
    ) -> Option<ScanEngineAvailability> {
        let Some(raw) = configured_endpoints(settings) else {
            return Some(ScanEngineAvailability::NotConfigured);
        };
        // Bad settings and host names are looked at when the scan runs, which reports them then.
        let is_public = parse_icap_av_endpoints(&raw).is_ok_and(|eps| {
            eps.iter().any(|ep| {
                ep.host
                    .parse::<IpAddr>()
                    .is_ok_and(|ip| !is_private_or_loopback_ip(ip))
            })
        });
        if is_public && is_tlp_red(classification) {
            return Some(ScanEngineAvailability::Withheld(
                "an appliance outside the private network may not receive files at this classification"
                    .to_string(),
            ));
        }
        Some(ScanEngineAvailability::Ready)
    }

    async fn execute(&self, req: &ServiceRequest) -> anyhow::Result<ServiceOutput> {
        if req.file_bytes.is_empty() {
            return Ok(ServiceOutput::default());
        }

        let mut rb = ResultBuilder::new();
        let setting = |key: &str| service_setting(&req.service_params, key);
        let Some(raw) = configured_endpoints(&req.service_params) else {
            return Ok(ServiceOutput::default());
        };

        // The flat map always holds the declared defaults, so an unchanged default must not hide
        // the environment variable.
        let fail_closed = setting("fail_closed")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
            || env_bool("GANTRY_ICAP_AV_FAIL_CLOSED").unwrap_or(false);

        let min_consensus = setting("min_consensus")
            .and_then(|v| v.as_u64())
            .map(|v| v as u32)
            .filter(|&v| v > 1)
            .or_else(|| {
                std::env::var("GANTRY_ICAP_AV_MIN_CONSENSUS")
                    .ok()
                    .and_then(|v| v.trim().parse::<u32>().ok())
            })
            .unwrap_or(1)
            .max(1);

        let endpoints = match parse_icap_av_endpoints(&raw) {
            Ok(list) if !list.is_empty() => list,
            Ok(_) => return Ok(ServiceOutput::default()),
            Err(err) => {
                if fail_closed {
                    let mut sigs = BTreeMap::new();
                    sigs.insert("icap_av.invalid_config".to_string(), 1);
                    rb.add_section(
                        SectionBuilder::new("ICAP Multi-AV Fail-Closed: Invalid Configuration")
                            .text(err.to_string())
                            .heuristic(section_heuristic(
                                "ICAPAV-3",
                                "ICAP Multi-AV Fail-Closed Outage",
                                1000,
                                &[],
                                sigs,
                                err.to_string(),
                            )),
                    );
                    return Ok(rb.build());
                }
                return Err(err);
            }
        };

        let file_bytes: &[u8] = &req.file_bytes;
        let classification = req.file_info.classification.as_str();
        let scan_futs = endpoints.iter().map(|ep| async move {
            let res = scan_icap_av_endpoint(ep, &req.file_name, file_bytes, classification).await;
            (ep.clone(), res)
        });
        let results = join_all(scan_futs).await;

        let mut infected: Vec<(String, String, u64)> = Vec::new();
        let mut clean_count = 0usize;
        let mut errors: Vec<(String, String)> = Vec::new();
        let mut rows: Vec<serde_json::Value> = Vec::new();
        let mut sigs: BTreeMap<String, u32> = BTreeMap::new();

        for (ep, res) in results {
            match res {
                Ok(IcapAvScanOutcome::Clean { istag, latency_ms }) => {
                    clean_count += 1;
                    rows.push(serde_json::json!({
                        "engine": ep.name,
                        "endpoint": ep.raw_uri,
                        "status": "clean",
                        "threat": "",
                        "istag": istag.unwrap_or_default(),
                        "latency_ms": latency_ms,
                    }));
                }
                Ok(IcapAvScanOutcome::Infected {
                    threat,
                    istag,
                    latency_ms,
                }) => {
                    infected.push((ep.name.clone(), threat.clone(), latency_ms));
                    *sigs.entry(format!("{}:{}", ep.name, threat)).or_insert(0) += 1;
                    rows.push(serde_json::json!({
                        "engine": ep.name,
                        "endpoint": ep.raw_uri,
                        "status": "infected",
                        "threat": threat,
                        "istag": istag.unwrap_or_default(),
                        "latency_ms": latency_ms,
                    }));
                }
                Err(err) => {
                    errors.push((ep.name.clone(), err.to_string()));
                    rows.push(serde_json::json!({
                        "engine": ep.name,
                        "endpoint": ep.raw_uri,
                        "status": "error",
                        "threat": err.to_string(),
                        "istag": "",
                        "latency_ms": 0,
                    }));
                }
            }
        }

        if !errors.is_empty() {
            // An appliance that gave no verdict has not passed the file.
            let silent = errors
                .iter()
                .map(|(name, _)| name.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            // Policy keeps the file from an appliance outside the private network however often it is
            // scanned. Anything else may work later.
            let refused = errors.iter().any(|(_, why)| why.starts_with(REFUSED));
            if !refused && infected.is_empty() && clean_count == 0 && !fail_closed {
                tracing::warn!(engines = %silent, "no ICAP antivirus appliance completed the scan");
                bail!("no ICAP antivirus appliance completed the scan ({silent})");
            }
            let key = if refused {
                crate::SCAN_INCOMPLETE_KEY
            } else {
                crate::SCAN_UNAVAILABLE_KEY
            };
            rb.add_temp_data(key, serde_json::json!(format!("no verdict from {silent}")));
        }

        let infected_count = infected.len() as u32;
        if infected_count >= min_consensus {
            let summary = infected
                .iter()
                .map(|(e, t, _)| format!("{e}:{t}"))
                .collect::<Vec<_>>()
                .join(", ");
            let mut sec = SectionBuilder::new(format!(
                "ICAP Multi-AV Detection ({infected_count}/{} engines): {summary}",
                endpoints.len()
            ))
            .table(&rows)
            .heuristic(section_heuristic(
                "ICAPAV-1",
                "ICAP Multi-AV Consensus Detection",
                1000,
                &["T1204"],
                sigs,
                summary,
            ));
            for (_, threat, _) in &infected {
                sec = sec.tag("av.virus_name", threat);
            }
            rb.add_section(sec);
        } else if infected_count > 0 && !(fail_closed && !errors.is_empty()) {
            let summary = infected
                .iter()
                .map(|(e, t, _)| format!("{e}:{t}"))
                .collect::<Vec<_>>()
                .join(", ");
            let mut sec = SectionBuilder::new(format!(
                "ICAP Multi-AV Sub-Quorum Hit ({infected_count}/{min_consensus}): {summary}"
            ))
            .table(&rows)
            .heuristic(section_heuristic(
                "ICAPAV-2",
                "ICAP Multi-AV Sub-Quorum Hit",
                500,
                &["T1204"],
                sigs,
                summary,
            ));
            for (_, threat, _) in &infected {
                sec = sec.tag("av.virus_name", threat);
            }
            rb.add_section(sec);
        } else if !errors.is_empty() && fail_closed {
            let err_summary = errors
                .iter()
                .map(|(e, m)| format!("{e}: {m}"))
                .collect::<Vec<_>>()
                .join("; ");
            let mut fail_sigs = BTreeMap::new();
            fail_sigs.insert(
                "icap_av.fail_closed_outage".to_string(),
                errors.len() as u32,
            );
            rb.add_section(
                SectionBuilder::new("ICAP Multi-AV Fail-Closed: Engine Unavailable")
                    .table(&rows)
                    .heuristic(section_heuristic(
                        "ICAPAV-3",
                        "ICAP Multi-AV Fail-Closed Outage",
                        1000,
                        &[],
                        fail_sigs,
                        err_summary,
                    )),
            );
        } else if clean_count > 0 || !errors.is_empty() {
            rb.add_section(
                SectionBuilder::new(format!(
                    "ICAP Multi-AV Clean ({clean_count}/{} engines clean)",
                    endpoints.len()
                ))
                .table(&rows),
            );
        }

        Ok(rb.build())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_an_answer_that_passes_the_file_counts_as_clean() {
        let block_page = "HTTP/1.1 403 Forbidden\r\n\r\n";
        let passed = "HTTP/1.1 200 OK\r\n\r\n";
        let end = passed.len();
        for (answer, expected) in [
            ("ICAP/1.0 204 No Content\r\n\r\n".to_string(), "clean"),
            (
                format!("ICAP/1.0 200 OK\r\nEncapsulated: res-hdr=0, res-body={end}\r\n\r\n{passed}0\r\n\r\n"),
                "clean",
            ),
            (
                format!("ICAP/1.0 200 OK\r\nEncapsulated: res-hdr=0, null-body=26\r\n\r\n{block_page}"),
                "infected",
            ),
            (
                "ICAP/1.0 200 OK\r\nX-Infection-Found: Type=0; Resolution=2; Threat=EICAR;\r\n\r\n".to_string(),
                "infected",
            ),
            // None of these say anything about the file.
            ("ICAP/1.0 200 OK\r\n\r\n".to_string(), "error"),
            ("ICAP/1.0 200 OK\r\nEncapsulated: null-body=0\r\n\r\n".to_string(), "error"),
            ("ICAP/1.0 500 Server Error\r\n\r\n".to_string(), "error"),
            ("ICAP/1.0 404 Not Found\r\n\r\n".to_string(), "error"),
            ("nonsense\r\n\r\n".to_string(), "error"),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let reply = answer.clone();
            tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"0\r\n\r\n") {
                    let mut part = [0; 1024];
                    let read = stream.read(&mut part).await.unwrap();
                    request.extend_from_slice(&part[..read]);
                }
                stream.write_all(reply.as_bytes()).await.unwrap();
            });
            let endpoint = &parse_icap_av_endpoints(&format!("icap://127.0.0.1:{port}/scan")).unwrap()[0];
            let outcome = scan_icap_av_endpoint(endpoint, "a.txt", b"text", "OFFICIAL").await;
            let found = match outcome {
                Ok(IcapAvScanOutcome::Clean { .. }) => "clean",
                Ok(IcapAvScanOutcome::Infected { .. }) => "infected",
                Err(_) => "error",
            };
            assert_eq!(found, expected, "{answer}");
        }
    }
}
