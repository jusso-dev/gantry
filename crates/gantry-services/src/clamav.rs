use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;

use anyhow::{anyhow, Context};
use async_trait::async_trait;
use gantry_models::{ServiceParamType, ServiceSpec, ServiceStage};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::sdk::{
    heuristic_def, param_def, section_heuristic, service_spec, GantryService, ResultBuilder,
    SectionBuilder, ServiceOutput, ServiceRequest,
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

/// Returns `true` only when `addr` targets a loopback host (`127.0.0.0/8`, `::1`, or `localhost`).
pub(crate) fn is_loopback_addr(addr: &str) -> bool {
    let normalized = normalize_tcp_addr(addr);
    let host = if let Some(rest) = normalized.strip_prefix('[') {
        match rest.split_once(']') {
            Some((h, _)) => h,
            None => return false,
        }
    } else if normalized.matches(':').count() == 1 {
        normalized.split_once(':').map(|(h, _)| h).unwrap_or("")
    } else {
        normalized
    };
    let host_clean = host.trim_end_matches('.');
    if host_clean.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host_clean
        .parse::<IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

async fn connect_clamd(addr: &str) -> anyhow::Result<TcpStream> {
    let target = normalize_tcp_addr(addr);
    let stream = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(target))
        .await
        .map_err(|_| anyhow!("timed out connecting to clamd at {target}"))?
        .with_context(|| format!("failed to connect to clamd at {target}"))?;
    Ok(stream)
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
    let mut stream = connect_clamd(addr).await?;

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
/// Gracefully returns an empty `ServiceOutput` with zero errors when `GANTRY_CLAMD_ADDR` /
/// `CLAMD_ADDR` / service param `addr` is unset or the daemon is unreachable.
#[derive(Debug, Default, Clone)]
pub struct ClamAvService {
    addr: Option<String>,
}

impl ClamAvService {
    pub fn new() -> Self {
        Self { addr: None }
    }

    /// Create a `ClamAvService` pinned to a specific TCP endpoint (e.g. for tests or static config).
    pub fn with_addr(addr: impl Into<String>) -> Self {
        Self {
            addr: Some(addr.into()),
        }
    }

    fn resolve_addr(&self, req: &ServiceRequest) -> Option<String> {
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
        if let Some(p) = req.param_str("addr") {
            if !p.trim().is_empty() {
                return Some(p.trim().to_string());
            }
        }
        None
    }
}

#[async_trait]
impl GantryService for ClamAvService {
    fn spec(&self) -> ServiceSpec {
        service_spec(
            SERVICE_NAME,
            SERVICE_VERSION,
            "Pure-Rust async ClamAV (clamd) scanner speaking the zINSTREAM protocol over TCP.",
            "Antivirus",
            ServiceStage::Core,
            ".*",
            Some("empty"),
            30,
            false,
            vec![param_def(
                "addr",
                ServiceParamType::Str,
                serde_json::json!(""),
            )],
            vec![heuristic_def(
                SERVICE_NAME,
                "CLAMAV-1",
                "ClamAV Malware Signature Match",
                "ClamAV clamd detected a known malware signature in the submitted file.",
                ".*",
                1000,
                Some(1000),
                &["T1204"],
            )],
        )
    }

    async fn execute(&self, req: &ServiceRequest) -> anyhow::Result<ServiceOutput> {
        if req.file_bytes.is_empty() {
            return Ok(ServiceOutput::default());
        }

        let Some(addr) = self.resolve_addr(req) else {
            return Ok(ServiceOutput::default());
        };

        if !is_loopback_addr(&addr)
            && crate::external_intel::is_tlp_red(&req.file_info.classification)
        {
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
            return Ok(out.build());
        }

        let outcome = match scan_clamd_tcp(&addr, &req.file_bytes).await {
            Ok(outcome) => outcome,
            Err(err) => {
                tracing::debug!(addr = %addr, error = %err, "clamd unreachable or scan failed; skipping offline");
                return Ok(ServiceOutput::default());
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
            ClamScanOutcome::Error(msg) => {
                tracing::debug!(addr = %addr, error = %msg, "clamd returned non-fatal scan error");
            }
        }

        Ok(out.build())
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    #[test]
    fn loopback_addr_detection_works() {
        assert!(is_loopback_addr("127.0.0.1:3310"));
        assert!(is_loopback_addr("tcp://127.0.0.1:3310"));
        assert!(is_loopback_addr("clamd://localhost:3310"));
        assert!(is_loopback_addr("[::1]:3310"));
        assert!(!is_loopback_addr("10.0.0.5:3310"));
        assert!(!is_loopback_addr("clamd.internal.corp:3310"));
        assert!(!is_loopback_addr("169.254.169.254:3310"));
    }
}
