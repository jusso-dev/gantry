use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use anyhow::{anyhow, bail, Context};
use async_trait::async_trait;
use chrono::{DateTime, NaiveDateTime, Utc};
use gantry_models::{ServiceParamType, ServiceSpec, ServiceStage};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::external_intel::{
    is_blocked_metadata_hostname, is_blocked_metadata_or_link_local_ip, is_tlp_red,
};
use crate::sdk::{
    heuristic_def, param_def, section_heuristic, service_spec, GantryService, ResultBuilder,
    ScanEngineAvailability, SectionBuilder, ServiceOutput, ServiceRequest,
};

const SERVICE_NAME: &str = "ClamAV";
const SERVICE_VERSION: &str = "0.1.0";
const CHUNK_SIZE: usize = 65_536; // 64 KiB
const MAX_RESPONSE_BYTES: usize = 4096;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const IO_TIMEOUT: Duration = Duration::from_secs(15);

/// Result of scanning a byte buffer with `clamd` over `zINSTREAM\0`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClamScanOutcome {
    Clean,
    Found(String),
    Error(String),
}

fn normalize_tcp_addr(addr: &str) -> &str {
    let trimmed = addr.trim();
    trimmed
        .strip_prefix("tcp://")
        .or_else(|| trimmed.strip_prefix("clamd://"))
        .unwrap_or(trimmed)
}

fn extract_host_from_tcp_addr(addr: &str) -> &str {
    let normalized = normalize_tcp_addr(addr);
    if let Some(rest) = normalized.strip_prefix('[') {
        match rest.split_once(']') {
            Some((h, _)) => h,
            None => "",
        }
    } else if normalized.matches(':').count() == 1 {
        normalized.split_once(':').map(|(h, _)| h).unwrap_or("")
    } else {
        normalized
    }
}

/// True for addresses on this host or a private network (RFC 1918, IPv6 unique local). A restricted
/// file sent there stays inside the operator's network.
fn is_private_network_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.is_loopback() || v4.is_private(),
            None => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00,
        },
    }
}

fn validate_clamd_target_static(addr: &str) -> anyhow::Result<String> {
    let target = normalize_tcp_addr(addr);
    if target.is_empty() {
        bail!("clamd address is empty");
    }
    let host = extract_host_from_tcp_addr(target);
    let host_clean = host.trim_end_matches('.').to_ascii_lowercase();
    if host_clean.is_empty() {
        bail!("clamd address '{target}' is missing host");
    }
    if is_blocked_metadata_hostname(&host_clean) {
        bail!("clamd target host '{host}' is blocked by SSRF policy");
    }
    if let Ok(ip) = host_clean.parse::<IpAddr>() {
        if is_blocked_metadata_or_link_local_ip(ip) {
            bail!("clamd target IP '{ip}' is blocked by SSRF policy");
        }
    }
    Ok(target.to_string())
}

async fn resolve_validated_clamd_addrs(addr: &str) -> anyhow::Result<Vec<SocketAddr>> {
    let target = validate_clamd_target_static(addr)?;
    let addrs: Vec<SocketAddr> =
        tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::lookup_host(&target))
            .await
            .map_err(|_| anyhow!("timed out resolving clamd host '{target}'"))?
            .with_context(|| format!("failed to resolve clamd host '{target}'"))?
            .collect();
    if addrs.is_empty() {
        bail!("clamd host '{target}' resolved to no addresses");
    }
    for sa in &addrs {
        if is_blocked_metadata_or_link_local_ip(sa.ip()) {
            bail!(
                "clamd host '{target}' resolved to IP '{}' which is blocked by SSRF policy",
                sa.ip()
            );
        }
    }
    Ok(addrs)
}

async fn connect_clamd(addr: &str) -> anyhow::Result<TcpStream> {
    let addrs = resolve_validated_clamd_addrs(addr).await?;
    connect_first(&addrs).await
}

async fn connect_first(addrs: &[SocketAddr]) -> anyhow::Result<TcpStream> {
    let mut last_err: Option<anyhow::Error> = None;
    for sa in addrs {
        match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(sa)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(e)) => {
                last_err = Some(anyhow!("failed to connect to clamd at {sa}: {e}"));
            }
            Err(_) => {
                last_err = Some(anyhow!("timed out connecting to clamd at {sa}"));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("no clamd address to connect to")))
}

async fn read_nul_response(stream: &mut TcpStream) -> anyhow::Result<String> {
    let mut buf = Vec::with_capacity(128);
    let mut byte = [0u8; 1];

    tokio::time::timeout(IO_TIMEOUT, async {
        while buf.len() < MAX_RESPONSE_BYTES {
            let n = stream.read(&mut byte).await?;
            if n == 0 {
                break;
            }
            if byte[0] == 0 {
                break;
            }
            buf.push(byte[0]);
        }
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| anyhow!("timed out reading response from clamd"))??;

    Ok(String::from_utf8_lossy(&buf)
        .trim_matches(|c: char| c == '\0' || c == '\r' || c == '\n' || c.is_ascii_whitespace())
        .to_string())
}

/// Send `zPING\0` to a `clamd` TCP endpoint and verify `PONG` reply.
pub async fn ping_clamd_tcp(addr: &str) -> anyhow::Result<bool> {
    let mut stream = connect_clamd(addr).await?;
    tokio::time::timeout(IO_TIMEOUT, stream.write_all(b"zPING\0"))
        .await
        .map_err(|_| anyhow!("timed out sending zPING to clamd"))??;
    let resp = read_nul_response(&mut stream).await?;
    Ok(resp.eq_ignore_ascii_case("PONG"))
}

/// Parsed ClamAV daemon health and signature definition freshness snapshot from `zVERSION`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClamAvHealthSnapshot {
    pub configured: bool,
    pub endpoint: Option<String>,
    pub reachable: bool,
    pub fail_closed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_db_version: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_db_timestamp: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_age_hours: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Parse a `clamd` `zVERSION` banner (e.g. `ClamAV 1.4.1/27488/Thu Dec 18 09:20:00 2026`)
/// into structured version, signature DB build number, and UTC signature timestamp.
pub fn parse_clamd_version_banner(
    banner: &str,
) -> (Option<String>, Option<u64>, Option<DateTime<Utc>>) {
    let trimmed = banner.trim();
    if trimmed.is_empty() {
        return (None, None, None);
    }
    let mut parts = trimmed.splitn(3, '/');
    let engine = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let db_ver = parts.next().and_then(|s| s.trim().parse::<u64>().ok());
    let db_ts = parts.next().and_then(|raw_date| {
        let s = raw_date.trim();
        // Standard clamd ctime format: "Thu Dec 18 09:20:00 2026" or "Thu Dec  8 09:20:00 2026"
        let normalized: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
        NaiveDateTime::parse_from_str(&normalized, "%a %b %e %H:%M:%S %Y")
            .or_else(|_| NaiveDateTime::parse_from_str(&normalized, "%a %b %d %H:%M:%S %Y"))
            .or_else(|_| {
                let without_wday = normalized
                    .split_once(' ')
                    .map(|(_, rest)| rest)
                    .unwrap_or(&normalized);
                NaiveDateTime::parse_from_str(without_wday, "%b %e %H:%M:%S %Y")
                    .or_else(|_| NaiveDateTime::parse_from_str(without_wday, "%b %d %H:%M:%S %Y"))
            })
            .ok()
            .map(|ndt| ndt.and_utc())
    });
    (engine, db_ver, db_ts)
}

/// Probe live `clamd` health and signature definition freshness over TCP (`zPING` + `zVERSION`).
pub async fn check_clamd_health(addr: &str, fail_closed: bool) -> ClamAvHealthSnapshot {
    let normalized = normalize_tcp_addr(addr).to_string();
    if let Err(err) = validate_clamd_target_static(&normalized) {
        return ClamAvHealthSnapshot {
            configured: true,
            endpoint: Some(normalized),
            reachable: false,
            fail_closed,
            raw_version: None,
            engine_version: None,
            signature_db_version: None,
            signature_db_timestamp: None,
            signature_age_hours: None,
            error: Some(err.to_string()),
        };
    }

    match version_clamd_tcp(&normalized).await {
        Ok(banner) => {
            let (engine_version, signature_db_version, signature_db_timestamp) =
                parse_clamd_version_banner(&banner);
            let signature_age_hours =
                signature_db_timestamp.map(|ts| (Utc::now() - ts).num_hours().max(0));
            ClamAvHealthSnapshot {
                configured: true,
                endpoint: Some(normalized),
                reachable: true,
                fail_closed,
                raw_version: Some(banner),
                engine_version,
                signature_db_version,
                signature_db_timestamp,
                signature_age_hours,
                error: None,
            }
        }
        Err(err) => ClamAvHealthSnapshot {
            configured: true,
            endpoint: Some(normalized),
            reachable: false,
            fail_closed,
            raw_version: None,
            engine_version: None,
            signature_db_version: None,
            signature_db_timestamp: None,
            signature_age_hours: None,
            error: Some(err.to_string()),
        },
    }
}

/// Send `zVERSION\0` to a `clamd` TCP endpoint and return the daemon version banner.
pub async fn version_clamd_tcp(addr: &str) -> anyhow::Result<String> {
    let mut stream = connect_clamd(addr).await?;
    tokio::time::timeout(IO_TIMEOUT, stream.write_all(b"zVERSION\0"))
        .await
        .map_err(|_| anyhow!("timed out sending zVERSION to clamd"))??;
    read_nul_response(&mut stream).await
}

/// Parse a `clamd` `zINSTREAM\0` reply (`stream: OK`, `stream: <Sig> FOUND`, `stream: <Err> ERROR`).
pub fn parse_clamd_response(resp: &str) -> anyhow::Result<ClamScanOutcome> {
    let cleaned =
        resp.trim_matches(|c: char| c == '\0' || c == '\r' || c == '\n' || c.is_ascii_whitespace());

    // Strip optional `stream:` or `<id>: stream:` prefix
    let body = if let Some(idx) = cleaned.find("stream:") {
        cleaned[idx + "stream:".len()..].trim()
    } else {
        cleaned
    };

    if body == "OK" {
        return Ok(ClamScanOutcome::Clean);
    }
    if let Some(sig) = body.strip_suffix(" FOUND") {
        let name = sig.trim();
        if !name.is_empty() {
            return Ok(ClamScanOutcome::Found(name.to_string()));
        }
    }
    if let Some(err) = body.strip_suffix(" ERROR") {
        return Ok(ClamScanOutcome::Error(err.trim().to_string()));
    }

    Err(anyhow!("unexpected clamd response: '{cleaned}'"))
}

/// Stream a byte slice to a `clamd` TCP endpoint using the `zINSTREAM\0` protocol
/// (64 KiB big-endian `u32` length-prefixed chunks terminated by a `0u32` frame).
pub async fn scan_clamd_tcp(addr: &str, bytes: &[u8]) -> anyhow::Result<ClamScanOutcome> {
    let addrs = resolve_validated_clamd_addrs(addr).await?;
    scan_clamd_at(&addrs, bytes).await
}

async fn scan_clamd_at(addrs: &[SocketAddr], bytes: &[u8]) -> anyhow::Result<ClamScanOutcome> {
    let mut stream = connect_first(addrs).await?;

    let write_res: anyhow::Result<()> = tokio::time::timeout(IO_TIMEOUT, async {
        stream.write_all(b"zINSTREAM\0").await?;
        for chunk in bytes.chunks(CHUNK_SIZE) {
            let len_be = (chunk.len() as u32).to_be_bytes();
            stream.write_all(&len_be).await?;
            stream.write_all(chunk).await?;
        }
        stream.write_all(&0u32.to_be_bytes()).await?;
        stream.flush().await?;
        Ok(())
    })
    .await
    .map_err(|_| anyhow!("timed out streaming bytes to clamd"))?;

    // clamd may close the write half early after sending an error (e.g. StreamMaxLength exceeded),
    // so always attempt to read a final NUL-terminated response even if write failed.
    match read_nul_response(&mut stream).await {
        Ok(resp) if !resp.is_empty() => parse_clamd_response(&resp),
        Ok(_) => {
            write_res?;
            Err(anyhow!("empty response from clamd"))
        }
        Err(read_err) => {
            write_res?;
            Err(read_err)
        }
    }
}

/// Core Antivirus service speaking pure-Rust async `zINSTREAM\0` to a `clamd` daemon.
///
/// Returns an empty `ServiceOutput` when no address is configured (`GANTRY_CLAMD_ADDR` /
/// `CLAMD_ADDR`). Once configured, an unreachable daemon is an error: the file was not scanned,
/// so it must not be reported or cached as clean.
#[derive(Debug, Default, Clone)]
pub struct ClamAvService {
    addr: Option<String>,
    fail_closed: Option<bool>,
}

impl ClamAvService {
    pub fn new() -> Self {
        Self {
            addr: None,
            fail_closed: None,
        }
    }

    /// Create a `ClamAvService` pinned to a specific TCP endpoint (e.g. for tests or static config).
    pub fn with_addr(addr: impl Into<String>) -> Self {
        Self {
            addr: Some(addr.into()),
            fail_closed: None,
        }
    }

    /// Create a `ClamAvService` pinned to an endpoint with explicit fail-closed enforcement.
    /// When `fail_closed == true`, an unreachable or timed-out `clamd` emits a critical
    /// `CLAMAV-2` fail-closed block heuristic instead of silently passing the file as clean.
    pub fn with_addr_fail_closed(addr: impl Into<String>, fail_closed: bool) -> Self {
        Self {
            addr: Some(addr.into()),
            fail_closed: Some(fail_closed),
        }
    }

    fn resolve_addr(&self) -> Option<String> {
        if let Some(ref a) = self.addr {
            if !a.trim().is_empty() {
                return Some(a.trim().to_string());
            }
        }
        for key in ["GANTRY_CLAMD_ADDR", "CLAMD_ADDR"] {
            if let Ok(v) = std::env::var(key) {
                if !v.trim().is_empty() {
                    return Some(v.trim().to_string());
                }
            }
        }
        None
    }

    fn resolve_fail_closed(&self, req: &ServiceRequest) -> bool {
        if let Some(fc) = self.fail_closed {
            return fc;
        }
        if let Ok(v) = std::env::var("GANTRY_CLAMAV_FAIL_CLOSED") {
            if matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            ) {
                return true;
            }
        }
        req.param_bool("fail_closed", false)
    }
}

fn clamav_fail_closed_output(addr: &str, reason: &str) -> ServiceOutput {
    let mut kv = BTreeMap::new();
    kv.insert("engine", serde_json::json!("ClamAV"));
    kv.insert("endpoint", serde_json::json!(normalize_tcp_addr(addr)));
    kv.insert("verdict", serde_json::json!("UNAVAILABLE_FAIL_CLOSED"));
    kv.insert("error", serde_json::json!(reason));
    let mut sigs = BTreeMap::new();
    sigs.insert("clamd.unreachable".to_string(), 1);
    let mut out = ResultBuilder::new();
    out.add_section(
        SectionBuilder::new("ClamAV Fail-Closed: Scanner Unreachable")
            .key_value(&kv)
            .heuristic(section_heuristic(
                "CLAMAV-2",
                "ClamAV Scanner Unavailable (Fail-Closed)",
                1000,
                &[],
                sigs,
                format!(
                    "ClamAV clamd at '{}' did not scan the file while fail_closed mode is active: {reason}",
                    normalize_tcp_addr(addr)
                ),
            )),
    );
    out.build()
}

#[async_trait]
impl GantryService for ClamAvService {
    fn spec(&self) -> ServiceSpec {
        service_spec(
            SERVICE_NAME,
            SERVICE_VERSION,
            "Pure-Rust async ClamAV (clamd) scanner speaking the zINSTREAM protocol over TCP with optional fail-closed availability enforcement.",
            "Antivirus",
            ServiceStage::Core,
            ".*",
            Some("empty"),
            30,
            // A verdict depends on the signatures loaded now, and an outage is not a verdict.
            true,
            vec![param_def(
                "fail_closed",
                ServiceParamType::Bool,
                serde_json::json!(false),
            )],
            vec![
                heuristic_def(
                    SERVICE_NAME,
                    "CLAMAV-1",
                    "ClamAV Malware Signature Match",
                    "ClamAV clamd detected a known malware signature in the submitted file.",
                    ".*",
                    1000,
                    Some(1000),
                    &["T1204"],
                ),
                heuristic_def(
                    SERVICE_NAME,
                    "CLAMAV-2",
                    "ClamAV Scanner Unavailable (Fail-Closed)",
                    "ClamAV clamd was unreachable or timed out while fail_closed enforcement is enabled.",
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
        _settings: &BTreeMap<String, serde_json::Value>,
    ) -> Option<ScanEngineAvailability> {
        let Some(addr) = self.resolve_addr() else {
            return Some(ScanEngineAvailability::NotConfigured);
        };
        // A host name is resolved when the scan runs, which reports the same problem then.
        let is_public = normalize_tcp_addr(&addr)
            .parse::<std::net::SocketAddr>()
            .is_ok_and(|a| !is_private_network_ip(a.ip()));
        if is_public && is_tlp_red(classification) {
            return Some(ScanEngineAvailability::Withheld(
                "clamd outside the private network may not receive files at this classification"
                    .to_string(),
            ));
        }
        Some(ScanEngineAvailability::Ready)
    }

    async fn execute(&self, req: &ServiceRequest) -> anyhow::Result<ServiceOutput> {
        if req.file_bytes.is_empty() {
            return Ok(ServiceOutput::default());
        }

        let fail_closed = self.resolve_fail_closed(req);
        let Some(addr) = self.resolve_addr() else {
            return Ok(ServiceOutput::default());
        };

        // Enforce SSRF policy before attempting any TCP connection.
        validate_clamd_target_static(&addr)?;

        // Resolve once and connect to exactly these addresses. Checking a name and then resolving it
        // again would let its DNS answer change to a public host in between.
        let resolved = resolve_validated_clamd_addrs(&addr).await;
        let leaves_network = resolved
            .as_ref()
            .is_ok_and(|addrs| !addrs.iter().all(|a| is_private_network_ip(a.ip())));
        if leaves_network && is_tlp_red(&req.file_info.classification) {
            if fail_closed {
                return Ok(clamav_fail_closed_output(
                    &addr,
                    "file classification does not allow scanning by a clamd outside the private network",
                ));
            }
            let mut out = ResultBuilder::new();
            let sec = SectionBuilder::new(
                "ClamAV: Outbound Scan Blocked (TLP:RED / TLP:AMBER+STRICT Guardrail)",
            )
            .text(format!(
                "Skipped remote clamd scan at '{}' because file classification '{}' is restricted (>= TLP:AMBER+STRICT) or unparseable.",
                normalize_tcp_addr(&addr),
                req.file_info.classification
            ));
            out.add_section(sec);
            out.add_temp_data(
                crate::SCAN_INCOMPLETE_KEY,
                serde_json::json!("clamd outside the private network may not receive this file"),
            );
            return Ok(out.build());
        }

        let scanned = match resolved {
            Ok(addrs) => scan_clamd_at(&addrs, &req.file_bytes).await,
            Err(err) => Err(err),
        };
        let outcome = match scanned {
            // clamd answered but did not scan the file, for example because it is larger than
            // `StreamMaxLength`. An attacker controls that, so it is never a pass.
            Ok(ClamScanOutcome::Error(msg)) => {
                tracing::warn!(addr = %addr, error = %msg, "clamd returned scan error");
                if fail_closed {
                    return Ok(clamav_fail_closed_output(&addr, &msg));
                }
                return Err(anyhow!(
                    "ClamAV scan error from '{}': {msg}",
                    normalize_tcp_addr(&addr)
                ));
            }
            Ok(outcome) => outcome,
            Err(err) => {
                if err.to_string().contains("blocked by SSRF policy") {
                    return Err(err);
                }
                if fail_closed {
                    tracing::warn!(addr = %addr, error = %err, "clamd unreachable under fail_closed policy; blocking file");
                    return Ok(clamav_fail_closed_output(&addr, &err.to_string()));
                }
                tracing::warn!(addr = %addr, error = %err, "clamd unreachable or scan failed");
                return Err(anyhow!("clamd did not complete the scan"));
            }
        };

        let mut out = ResultBuilder::new();
        match outcome {
            ClamScanOutcome::Clean => {}
            ClamScanOutcome::Found(sig) => {
                let mut kv = BTreeMap::new();
                kv.insert("engine", serde_json::json!("ClamAV"));
                kv.insert("endpoint", serde_json::json!(normalize_tcp_addr(&addr)));
                kv.insert("verdict", serde_json::json!("FOUND"));
                kv.insert("signature", serde_json::json!(sig));

                let mut sigs = BTreeMap::new();
                sigs.insert(sig.clone(), 1);

                let sec = SectionBuilder::new(format!("ClamAV Detection: {sig}"))
                    .key_value(&kv)
                    .heuristic(section_heuristic(
                        "CLAMAV-1",
                        "ClamAV Malware Signature Match",
                        1000,
                        &["T1204"],
                        sigs,
                        format!("ClamAV matched signature '{sig}'."),
                    ))
                    .tag("av.virus_name", sig);

                out.add_section(sec);
            }
            ClamScanOutcome::Error(_) => unreachable!("handled above"),
        }

        Ok(out.build())
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    #[test]
    fn private_network_addresses_are_recognised() {
        for ip in [
            "127.0.0.1",
            "::1",
            "10.0.0.5",
            "172.18.0.3",
            "192.168.1.10",
            "fd12:3456::1",
            "::ffff:10.0.0.5",
        ] {
            assert!(is_private_network_ip(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "8.8.8.8",
            "172.32.0.1",
            "2001:4860:4860::8888",
            "::ffff:8.8.8.8",
        ] {
            assert!(!is_private_network_ip(ip.parse().unwrap()), "{ip}");
        }
    }

    #[tokio::test]
    async fn connect_clamd_blocks_metadata_and_link_local_ssrf() {
        for target in [
            "169.254.169.254:3310",
            "100.100.100.200:3310",
            "metadata.google.internal:3310",
            "metadata.goog:3310",
            "[fe80::1]:3310",
            "[fd00:ec2::254]:3310",
            "[::ffff:169.254.169.254]:3310",
        ] {
            let err = connect_clamd(target).await.unwrap_err();
            assert!(
                err.to_string().contains("SSRF"),
                "expected SSRF block for {target}, got: {err}"
            );
        }
    }

    #[tokio::test]
    async fn clamd_error_outcome_is_not_treated_as_clean() {
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 256];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(b"stream: INSTREAM size limit exceeded. ERROR\0")
                    .await;
            }
        });

        let ident = gantry_identify::identify_bytes_with_name(b"payload", Some("big.bin"));
        let now = chrono::Utc::now();
        let req = ServiceRequest {
            sid: "clam-err-test".to_string(),
            sha256: ident.sha256.clone(),
            file_name: "big.bin".to_string(),
            file_bytes: Arc::new(b"payload".to_vec()),
            file_info: gantry_models::FileInfo {
                sha256: ident.sha256,
                sha1: ident.sha1,
                md5: ident.md5,
                ssdeep: ident.ssdeep,
                tlsh: None,
                size: ident.size,
                file_type: ident.file_type,
                mime: Some(ident.mime),
                magic: ident.magic,
                entropy: ident.entropy,
                ascii: ident.ascii,
                hex: ident.hex,
                seen_first: now,
                seen_last: now,
                seen_count: 1,
                classification: gantry_models::DEFAULT_CLASSIFICATION.to_string(),
                expiry_ts: None,
                is_section_image: false,
                is_supplementary: false,
                labels: Vec::new(),
                uri_info: None,
            },
            depth: 0,
            max_depth: 3,
            deep_scan: false,
            service_params: BTreeMap::new(),
            temp_data: BTreeMap::new(),
            lists: Arc::new(crate::sdk::NoopListLookup),
            signatures: Arc::new(crate::sdk::StaticSignatureProvider::new(Vec::new())),
        };

        let svc = ClamAvService::with_addr(&addr);
        let res = svc.execute(&req).await;
        assert!(res.is_err(), "ClamScanOutcome::Error must return Err");
        srv.abort();
    }
}
