use std::collections::BTreeMap;
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context};
use async_trait::async_trait;
use gantry_models::{ServiceSpec, ServiceStage};
use reqwest::header::{ACCEPT, AUTHORIZATION};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::Mutex;

use crate::external_intel::{build_pinned_http_client, is_tlp_red};
use crate::sdk::{
    heuristic_def, section_heuristic, service_spec, GantryService, ResultBuilder,
    ScanEngineAvailability, SectionBuilder, ServiceOutput, ServiceRequest,
};

const LOCAL_SERVICE_NAME: &str = "MicrosoftDefender";
const CLOUD_SERVICE_NAME: &str = "MicrosoftDefenderCloud";
const SERVICE_VERSION: &str = "0.1.0";

const DEFAULT_LOCAL_TIMEOUT_SECS: u64 = 30;
const MAX_SUBPROCESS_OUTPUT_BYTES: usize = 64 * 1024;
const MDE_HEALTH_CACHE_TTL: Duration = Duration::from_secs(30);
const HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_HTTP_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_MDE_API_URL: &str = "https://au.api.security.microsoft.com";
const DEFAULT_MDE_SCOPE: &str = "https://api.securitycenter.microsoft.com/.default";

struct BoundedCommandOutput {
    exit_code: Option<i32>,
    success: bool,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

/// Spawn `cmd` with piped stdout/stderr, strictly bounding buffered bytes per stream
/// (`MAX_SUBPROCESS_OUTPUT_BYTES`) and killing the child immediately if either stream
/// exceeds the cap or the timeout elapses.
async fn run_command_bounded(
    cmd: &mut Command,
    timeout: Duration,
    label: &str,
) -> anyhow::Result<BoundedCommandOutput> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn {label}"))?;
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    let run_fut = async {
        async fn read_opt<R: tokio::io::AsyncRead + Unpin>(
            pipe: &mut Option<R>,
            buf: &mut [u8],
        ) -> std::io::Result<usize> {
            match pipe.as_mut() {
                Some(p) => p.read(buf).await,
                None => std::future::pending().await,
            }
        }

        let mut stdout_buf = Vec::new();
        let mut stderr_buf = Vec::new();
        let mut out_chunk = [0u8; 4096];
        let mut err_chunk = [0u8; 4096];
        let mut truncated = false;

        while stdout_pipe.is_some() || stderr_pipe.is_some() {
            tokio::select! {
                res = read_opt(&mut stdout_pipe, &mut out_chunk) => {
                    match res {
                        Ok(0) | Err(_) => {
                            stdout_pipe = None;
                        }
                        Ok(n) => {
                            let rem = MAX_SUBPROCESS_OUTPUT_BYTES.saturating_sub(stdout_buf.len());
                            if rem == 0 {
                                truncated = true;
                                break;
                            }
                            let take = n.min(rem);
                            stdout_buf.extend_from_slice(&out_chunk[..take]);
                            if take < n {
                                truncated = true;
                                break;
                            }
                        }
                    }
                }
                res = read_opt(&mut stderr_pipe, &mut err_chunk) => {
                    match res {
                        Ok(0) | Err(_) => {
                            stderr_pipe = None;
                        }
                        Ok(n) => {
                            let rem = MAX_SUBPROCESS_OUTPUT_BYTES.saturating_sub(stderr_buf.len());
                            if rem == 0 {
                                truncated = true;
                                break;
                            }
                            let take = n.min(rem);
                            stderr_buf.extend_from_slice(&err_chunk[..take]);
                            if take < n {
                                truncated = true;
                                break;
                            }
                        }
                    }
                }
            }
        }

        drop(stdout_pipe);
        drop(stderr_pipe);

        if truncated {
            let _ = child.kill().await;
            let _ = child.wait().await;
            bail!(
                "{label} output exceeded {} byte safety cap",
                MAX_SUBPROCESS_OUTPUT_BYTES
            );
        }

        let status = child
            .wait()
            .await
            .with_context(|| format!("failed waiting for {label}"))?;
        Ok(BoundedCommandOutput {
            exit_code: status.code(),
            success: status.success(),
            stdout: stdout_buf,
            stderr: stderr_buf,
        })
    };

    tokio::time::timeout(timeout, run_fut)
        .await
        .map_err(|_| anyhow!("{label} timed out after {}s", timeout.as_secs()))?
}

// =============================================================================
// Layer 1: Local On-Prem Microsoft Defender (`mdatp` / `MpCmdRun`)
// =============================================================================

/// Parsed outcome of a local Microsoft Defender scan (`mdatp` or `MpCmdRun`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MdeLocalScanOutcome {
    Clean,
    Detected(Vec<String>),
    Error(String),
}

/// Health snapshot parsed from `mdatp health --output json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MdeLocalHealth {
    pub configured: bool,
    pub command: Option<String>,
    pub healthy: bool,
    pub licensed: Option<bool>,
    pub real_time_protection_enabled: Option<bool>,
    pub engine_version: Option<String>,
    pub definitions_version: Option<String>,
    pub definitions_status: Option<String>,
    pub definitions_updated: Option<String>,
    pub error: Option<String>,
}

/// Parse stdout/stderr and exit code from `mdatp scan custom` or `MpCmdRun -Scan -ScanType 3`.
///
/// Crucially, `mdatp scan` returns exit code `0` even when threats are discovered, so
/// detection MUST inspect stdout/stderr rather than relying on exit status alone.
pub fn parse_mdatp_scan_output(
    stdout: &str,
    stderr: &str,
    exit_code: Option<i32>,
) -> MdeLocalScanOutcome {
    let combined = if stderr.trim().is_empty() {
        stdout.to_string()
    } else {
        format!("{stdout}\n{stderr}")
    };

    let mut threats: Vec<String> = Vec::new();
    let mut declared_threat_count: Option<usize> = None;

    for raw_line in combined.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();

        // Format 1: `mdatp`: "1 threat(s) detected" or "2 threats detected"
        if let Some(pos) = lower
            .find("threat(s) detected")
            .or_else(|| lower.find("threats detected"))
            .or_else(|| lower.find("threat detected"))
        {
            let prefix = line[..pos].trim();
            if let Some(num_tok) = prefix.split_whitespace().last() {
                if let Ok(n) = num_tok.parse::<usize>() {
                    declared_threat_count = Some(declared_threat_count.unwrap_or(0).max(n));
                }
            }
        }

        // Format 2: `mdatp`: "Threat name: Trojan:Win32/Eicar" or "Threat : EICAR_Test_File"
        for prefix in [
            "threat name:",
            "threat detected:",
            "threat:",
            "threat :",
            "malware detected:",
        ] {
            if lower.starts_with(prefix) {
                let name = line[prefix.len()..].trim().trim_matches('"').trim();
                if !name.is_empty() && !threats.iter().any(|t| t == name) {
                    threats.push(name.to_string());
                }
            }
        }

        // Format 3: `MpCmdRun.exe`: "Threat   : Virus:DOS/EICAR_Test_File" or "List of found threats:"
        if let Some(rest) = line.strip_prefix("Threat") {
            if let Some((_, rhs)) = rest.split_once(':') {
                let name = rhs.trim();
                if !name.is_empty()
                    && !name.eq_ignore_ascii_case("none")
                    && !threats.iter().any(|t| t == name)
                {
                    threats.push(name.to_string());
                }
            }
        }

        // Format 4: `MpCmdRun.exe`: "found 1 threats"
        if lower.contains("found ") && lower.contains(" threat") {
            for tok in lower.split_whitespace() {
                if let Ok(n) = tok.parse::<usize>() {
                    if n > 0 {
                        declared_threat_count = Some(declared_threat_count.unwrap_or(0).max(n));
                    }
                }
            }
        }
    }

    if !threats.is_empty() {
        return MdeLocalScanOutcome::Detected(threats);
    }

    if declared_threat_count.unwrap_or(0) > 0 {
        return MdeLocalScanOutcome::Detected(vec!["MicrosoftDefender.Malware".to_string()]);
    }

    // MpCmdRun returns exit code 2 specifically for detected threats.
    if exit_code == Some(2) {
        return MdeLocalScanOutcome::Detected(vec!["MicrosoftDefender.Malware".to_string()]);
    }

    if exit_code.unwrap_or(1) != 0 {
        let msg = combined.trim();
        return MdeLocalScanOutcome::Error(if msg.is_empty() {
            format!("scanner exited with code {:?}", exit_code)
        } else {
            msg.chars().take(400).collect()
        });
    }

    // `mdatp` exits 0 with "0 file(s) scanned" when it skipped the file.
    let scanned_nothing = combined.to_ascii_lowercase().lines().any(|l| {
        l.split_once("file(s) scanned")
            .and_then(|(before, _)| before.split_whitespace().last())
            .is_some_and(|n| n == "0")
    });
    if scanned_nothing {
        return MdeLocalScanOutcome::Error("scanner reported 0 files scanned".to_string());
    }

    // A command that does something else also exits with 0. `mdatp` counts what it scanned, and
    // `MpCmdRun` names the file.
    let lower = combined.to_ascii_lowercase();
    let says_it_scanned = [
        "file(s) scanned",
        "threat(s) detected",
        "found no threats",
        "scan finished",
    ];
    if !says_it_scanned.iter().any(|text| lower.contains(text)) {
        return MdeLocalScanOutcome::Error(
            "the scanner did not say that it scanned the file".to_string(),
        );
    }

    MdeLocalScanOutcome::Clean
}

fn is_mpcmdrun_binary(cmd: &str) -> bool {
    let base = Path::new(cmd)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(cmd)
        .to_ascii_lowercase();
    base.contains("mpcmdrun")
}

/// Scan raw bytes locally using `mdatp` (Linux/macOS) or `MpCmdRun.exe` (Windows).
pub async fn scan_bytes_mde_local(
    cmd_path: &str,
    bytes: &[u8],
    timeout: Duration,
) -> anyhow::Result<MdeLocalScanOutcome> {
    let cmd_trimmed = cmd_path.trim();
    if cmd_trimmed.is_empty() {
        bail!("MDE local command path is empty");
    }

    // Write sample to an isolated temporary file with restrictive permissions.
    let mut tmp = tempfile::Builder::new()
        .prefix("gantry-mde-")
        .tempfile()
        .context("failed to create temporary scan file for Microsoft Defender")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o600));
    }
    let tmp_path = tmp.path().to_path_buf();
    {
        let mut f = tokio::fs::File::from_std(tmp.as_file().try_clone()?);
        f.write_all(bytes).await?;
        f.flush().await?;
    }
    let _ = tmp.as_file_mut().sync_all();

    let mut cmd = Command::new(cmd_trimmed);
    cmd.kill_on_drop(true);
    if is_mpcmdrun_binary(cmd_trimmed) {
        cmd.arg("-Scan")
            .arg("-ScanType")
            .arg("3")
            .arg("-File")
            .arg(&tmp_path)
            .arg("-DisableRemediation");
    } else {
        cmd.arg("scan")
            .arg("custom")
            .arg("--path")
            .arg(&tmp_path)
            .arg("--ignore-exclusions");
    }

    let output = run_command_bounded(
        &mut cmd,
        timeout,
        &format!("Microsoft Defender CLI '{cmd_trimmed}'"),
    )
    .await?;

    // Explicitly drop tmp after scan completes so file is removed.
    drop(tmp);

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    Ok(parse_mdatp_scan_output(&stdout, &stderr, output.exit_code))
}

/// Parse `mdatp health --output json` output into a structured `MdeLocalHealth`.
pub fn parse_mdatp_health_json(raw: &str, command: String) -> MdeLocalHealth {
    let mut health = MdeLocalHealth {
        configured: true,
        command: Some(command),
        ..Default::default()
    };

    let Ok(val) = serde_json::from_str::<Value>(raw) else {
        health.error = Some("unable to parse mdatp health JSON".to_string());
        return health;
    };

    health.healthy = val
        .get("healthy")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    health.licensed = val.get("licensed").and_then(|v| v.as_bool());
    health.real_time_protection_enabled = val
        .get("realTimeProtectionEnabled")
        .or_else(|| val.get("real_time_protection_enabled"))
        .and_then(|v| {
            v.as_bool()
                .or_else(|| v.get("value").and_then(|inner| inner.as_bool()))
        });
    health.engine_version = val
        .get("engineVersion")
        .or_else(|| val.get("engine_version"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    health.definitions_version = val
        .get("definitionsVersion")
        .or_else(|| val.get("definitions_version"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    health.definitions_status = val
        .get("definitionsStatus")
        .or_else(|| val.get("definitions_status"))
        .and_then(|v| {
            v.as_str().map(|s| s.to_string()).or_else(|| {
                v.get("$type")
                    .and_then(|t| t.as_str())
                    .map(|s| s.to_string())
            })
        });
    health.definitions_updated = val
        .get("definitionsUpdated")
        .or_else(|| val.get("definitions_updated"))
        .and_then(|v| {
            v.as_str()
                .map(|s| s.to_string())
                .or_else(|| v.as_i64().map(|n| n.to_string()))
        });
    health
}

/// Probe local `mdatp health --output json` with a 30-second TTL cache
/// (returns `configured: false` when `GANTRY_MDE_LOCAL_CMD` is unset).
pub async fn check_mde_local_health() -> MdeLocalHealth {
    static HEALTH_CACHE: OnceLock<std::sync::Mutex<Option<(String, Instant, MdeLocalHealth)>>> =
        OnceLock::new();

    let cmd_path = match std::env::var("GANTRY_MDE_LOCAL_CMD") {
        Ok(v) if !v.trim().is_empty() => v.trim().to_string(),
        _ => return MdeLocalHealth::default(),
    };

    let cache = HEALTH_CACHE.get_or_init(|| std::sync::Mutex::new(None));
    {
        let guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((cached_cmd, ts, cached_health)) = guard.as_ref() {
            if cached_cmd == &cmd_path && ts.elapsed() < MDE_HEALTH_CACHE_TTL {
                return cached_health.clone();
            }
        }
    }

    let health = if is_mpcmdrun_binary(&cmd_path) {
        let exists = Path::new(&cmd_path).exists();
        MdeLocalHealth {
            configured: true,
            command: Some(cmd_path.clone()),
            healthy: exists,
            error: if exists {
                None
            } else {
                Some("MpCmdRun binary not found on disk".to_string())
            },
            ..Default::default()
        }
    } else {
        let mut cmd = Command::new(&cmd_path);
        cmd.arg("health").arg("--output").arg("json");

        match run_command_bounded(&mut cmd, Duration::from_secs(5), "mdatp health probe").await {
            Ok(out) if out.success => {
                parse_mdatp_health_json(&String::from_utf8_lossy(&out.stdout), cmd_path.clone())
            }
            Ok(out) => MdeLocalHealth {
                configured: true,
                command: Some(cmd_path.clone()),
                healthy: false,
                error: Some(
                    String::from_utf8_lossy(&out.stderr)
                        .trim()
                        .chars()
                        .take(200)
                        .collect(),
                ),
                ..Default::default()
            },
            Err(err) => MdeLocalHealth {
                configured: true,
                command: Some(cmd_path.clone()),
                healthy: false,
                error: Some(err.to_string().chars().take(200).collect()),
                ..Default::default()
            },
        }
    };

    {
        let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some((cmd_path, Instant::now(), health.clone()));
    }
    health
}

/// Local on-prem Microsoft Defender for Endpoint AV service (`mdatp` / `MpCmdRun`).
///
/// Runs in `CORE` stage alongside `ClamAV` and `YaraScanner` for air-gap-safe multi-engine
/// AV scanning using the customer's existing MDE license. Safely no-ops when unconfigured.
/// Configuration is sourced strictly from server struct fields or `GANTRY_MDE_LOCAL_*`
/// environment variables — never from per-submission `req.service_params`.
#[derive(Debug, Default, Clone)]
pub struct MicrosoftDefenderService {
    command: Option<String>,
    fail_closed: Option<bool>,
    timeout_secs: Option<u64>,
}

impl MicrosoftDefenderService {
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct a `MicrosoftDefenderService` pinned to explicit server-managed settings.
    pub fn with_config(
        command: impl Into<String>,
        fail_closed: bool,
        timeout_secs: Option<u64>,
    ) -> Self {
        Self {
            command: Some(command.into()),
            fail_closed: Some(fail_closed),
            timeout_secs,
        }
    }

    fn resolve_command(&self) -> Option<String> {
        if let Some(ref val) = self.command {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        std::env::var("GANTRY_MDE_LOCAL_CMD")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    fn resolve_fail_closed(&self) -> bool {
        if let Some(b) = self.fail_closed {
            return b;
        }
        mde_local_fail_closed()
    }

    fn resolve_timeout(&self) -> Duration {
        let secs = self
            .timeout_secs
            .or_else(|| {
                std::env::var("GANTRY_MDE_LOCAL_TIMEOUT_SECS")
                    .ok()
                    .and_then(|v| v.trim().parse::<u64>().ok())
            })
            .unwrap_or(DEFAULT_LOCAL_TIMEOUT_SECS)
            // Stay below the 45 s service limit. If the dispatcher stopped the scan first, a hung
            // daemon would never reach the fail-closed branch.
            .clamp(5, 40);
        Duration::from_secs(secs)
    }
}

#[async_trait]
impl GantryService for MicrosoftDefenderService {
    fn spec(&self) -> ServiceSpec {
        service_spec(
            LOCAL_SERVICE_NAME,
            SERVICE_VERSION,
            "On-prem Microsoft Defender for Endpoint local AV scanner (mdatp on Linux/macOS or MpCmdRun on Windows). Air-gap safe; gracefully no-ops when GANTRY_MDE_LOCAL_CMD is unset.",
            "Antivirus",
            ServiceStage::Core,
            ".*",
            Some("empty"),
            45,
            true,
            Vec::new(),
            vec![
                heuristic_def(
                    LOCAL_SERVICE_NAME,
                    "MDE-1",
                    "Microsoft Defender Local Malware Detection",
                    "Local Microsoft Defender for Endpoint engine detected malware in the file.",
                    "*",
                    1000,
                    Some(1000),
                    &["T1204"],
                ),
                heuristic_def(
                    LOCAL_SERVICE_NAME,
                    "MDE-2",
                    "Microsoft Defender Local Scan Error (Fail-Closed)",
                    "Local Microsoft Defender daemon failed or timed out while fail_closed mode was enabled.",
                    "*",
                    500,
                    Some(500),
                    &[],
                ),
            ],
        )
    }

    fn scan_engine(
        &self,
        _classification: &str,
        _settings: &BTreeMap<String, serde_json::Value>,
    ) -> Option<ScanEngineAvailability> {
        Some(match self.resolve_command() {
            Some(_) => ScanEngineAvailability::Ready,
            None => ScanEngineAvailability::NotConfigured,
        })
    }

    async fn execute(&self, req: &ServiceRequest) -> anyhow::Result<ServiceOutput> {
        let Some(cmd_path) = self.resolve_command() else {
            return Ok(ServiceOutput::default());
        };
        let fail_closed = self.resolve_fail_closed();
        let timeout = self.resolve_timeout();

        match scan_bytes_mde_local(&cmd_path, &req.file_bytes, timeout).await {
            Ok(MdeLocalScanOutcome::Clean) => Ok(ServiceOutput::default()),
            Ok(MdeLocalScanOutcome::Detected(threats)) => {
                let mut out = ResultBuilder::new();
                let mut kv = BTreeMap::new();
                kv.insert(
                    "engine".to_string(),
                    json!("Microsoft Defender for Endpoint (Local)"),
                );
                kv.insert("threats".to_string(), json!(threats));
                kv.insert("threat_count".to_string(), json!(threats.len()));
                kv.insert("sha256".to_string(), json!(req.sha256));

                let mut sigs = BTreeMap::new();
                for t in &threats {
                    sigs.insert(t.clone(), 1);
                }

                let mut sec = SectionBuilder::new(format!(
                    "Microsoft Defender Detected: {}",
                    threats.join(", ")
                ))
                .key_value(&kv)
                .heuristic(section_heuristic(
                    "MDE-1",
                    "Microsoft Defender Local Malware Detection",
                    1000,
                    &["T1204"],
                    sigs,
                    format!("Local Microsoft Defender detected {}", threats.join(", ")),
                ));

                for threat in &threats {
                    sec = sec.tag("av.virus_name", threat.clone());
                }
                out.add_section(sec);
                Ok(out.build())
            }
            Ok(MdeLocalScanOutcome::Error(err_msg)) => {
                if fail_closed {
                    let mut out = ResultBuilder::new();
                    let mut kv = BTreeMap::new();
                    kv.insert("error".to_string(), json!(err_msg));
                    kv.insert("fail_closed".to_string(), json!(true));
                    let sec =
                        SectionBuilder::new("Microsoft Defender Local Scan Failed (Fail-Closed)")
                            .key_value(&kv)
                            .heuristic(section_heuristic(
                                "MDE-2",
                                "Microsoft Defender Local Scan Error (Fail-Closed)",
                                500,
                                &[],
                                BTreeMap::new(),
                                err_msg,
                            ));
                    out.add_section(sec);
                    Ok(out.build())
                } else {
                    tracing::warn!(error = %err_msg, "Microsoft Defender local scan failed");
                    Err(anyhow::anyhow!(
                        "Microsoft Defender did not complete the scan"
                    ))
                }
            }
            Err(err) => {
                if fail_closed {
                    let msg = err.to_string();
                    let mut out = ResultBuilder::new();
                    let mut kv = BTreeMap::new();
                    kv.insert("error".to_string(), json!(msg));
                    kv.insert("fail_closed".to_string(), json!(true));
                    let sec = SectionBuilder::new(
                        "Microsoft Defender Local Daemon Unavailable (Fail-Closed)",
                    )
                    .key_value(&kv)
                    .heuristic(section_heuristic(
                        "MDE-2",
                        "Microsoft Defender Local Scan Error (Fail-Closed)",
                        500,
                        &[],
                        BTreeMap::new(),
                        msg,
                    ));
                    out.add_section(sec);
                    Ok(out.build())
                } else {
                    tracing::warn!(error = %err, "Microsoft Defender local scan unavailable");
                    Err(anyhow::anyhow!(
                        "Microsoft Defender did not complete the scan"
                    ))
                }
            }
        }
    }
}

// =============================================================================
// Layer 2: MDE Cloud File Reputation & Fleet Prevalence (Entra ID OAuth2)
// =============================================================================

#[derive(Debug, Clone)]
struct CachedToken {
    access_token: String,
    expires_at: Instant,
}

#[derive(Debug, Clone)]
struct MdeCloudConfig {
    tenant_id: String,
    client_id: String,
    client_secret: String,
    api_url: String,
    token_url: String,
}

/// Return whether `GANTRY_MDE_LOCAL_FAIL_CLOSED` is enabled in the environment.
pub fn mde_local_fail_closed() -> bool {
    std::env::var("GANTRY_MDE_LOCAL_FAIL_CLOSED")
        .ok()
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

/// Summary of Microsoft Defender Cloud configuration status (secrets never exposed).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MdeCloudStatus {
    pub configured: bool,
    pub api_url: String,
    pub tenant_id_hint: Option<String>,
}

/// Live connectivity & OAuth2 probe result for Microsoft Defender for Endpoint Cloud API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MdeCloudTestResult {
    pub configured: bool,
    pub reachable: bool,
    pub token_acquired: bool,
    pub api_status: Option<u16>,
    pub api_url: String,
    pub tenant_id_hint: Option<String>,
    pub determination: Option<String>,
    pub latency_ms: u64,
    pub message: String,
}

pub fn mde_cloud_status() -> MdeCloudStatus {
    let tenant = std::env::var("GANTRY_MDE_TENANT_ID")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let client = std::env::var("GANTRY_MDE_CLIENT_ID")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let secret = std::env::var("GANTRY_MDE_CLIENT_SECRET")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let api_url = std::env::var("GANTRY_MDE_API_URL")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_MDE_API_URL.to_string());

    let configured = tenant.is_some() && client.is_some() && secret.is_some();
    let tenant_id_hint = tenant.map(|t| {
        if t.len() > 8 {
            format!("{}…{}", &t[..4], &t[t.len() - 4..])
        } else {
            "configured".to_string()
        }
    });

    MdeCloudStatus {
        configured,
        api_url,
        tenant_id_hint,
    }
}

async fn build_mde_http_client(base_url: &str) -> anyhow::Result<reqwest::Client> {
    build_pinned_http_client(base_url, HTTP_TIMEOUT, true).await
}

async fn read_json_bounded(mut resp: reqwest::Response) -> Option<Value> {
    if let Some(cl) = resp.content_length() {
        if cl > MAX_HTTP_RESPONSE_BYTES as u64 {
            return None;
        }
    }
    let mut buf = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        if buf.len().saturating_add(chunk.len()) > MAX_HTTP_RESPONSE_BYTES {
            return None;
        }
        buf.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&buf).ok()
}

/// Microsoft Defender for Endpoint Cloud File Reputation & Fleet Prevalence service.
///
/// Queries `GET /api/files/{sha256}` and `GET /api/files/{sha256}/stats` against the
/// customer's geo-pinned MDE endpoint (defaults to `https://au.api.security.microsoft.com`).
/// Strictly enforces Gantry's `TLP:RED` / `PROTECTED+` outbound guardrail and sources
/// credentials/endpoints solely from server-managed config or `GANTRY_MDE_*` env vars.
#[derive(Debug, Default, Clone)]
pub struct MicrosoftDefenderCloudService {
    config: Option<MdeCloudConfig>,
    token_cache: Arc<Mutex<Option<(String, CachedToken)>>>,
    #[cfg(test)]
    allow_insecure_test_endpoints: bool,
}

impl MicrosoftDefenderCloudService {
    pub fn new() -> Self {
        Self {
            config: None,
            token_cache: Arc::new(Mutex::new(None)),
            #[cfg(test)]
            allow_insecure_test_endpoints: false,
        }
    }

    /// Construct a `MicrosoftDefenderCloudService` with explicit server-managed config.
    pub fn with_config(
        tenant_id: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        api_url: Option<String>,
        token_url: Option<String>,
    ) -> Self {
        let tenant = tenant_id.into().trim().to_string();
        let api = api_url
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| DEFAULT_MDE_API_URL.to_string());
        let token = token_url
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| {
                format!("https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token")
            });
        Self {
            config: Some(MdeCloudConfig {
                tenant_id: tenant,
                client_id: client_id.into().trim().to_string(),
                client_secret: client_secret.into().trim().to_string(),
                api_url: api,
                token_url: token,
            }),
            token_cache: Arc::new(Mutex::new(None)),
            #[cfg(test)]
            allow_insecure_test_endpoints: false,
        }
    }

    #[cfg(test)]
    fn with_test_config(
        tenant_id: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        api_url: impl Into<String>,
        token_url: impl Into<String>,
    ) -> Self {
        let mut svc = Self::with_config(
            tenant_id,
            client_id,
            client_secret,
            Some(api_url.into()),
            Some(token_url.into()),
        );
        svc.allow_insecure_test_endpoints = true;
        svc
    }

    fn resolve_config(&self) -> Option<MdeCloudConfig> {
        if let Some(ref cfg) = self.config {
            if !cfg.tenant_id.is_empty()
                && !cfg.client_id.is_empty()
                && !cfg.client_secret.is_empty()
            {
                return Some(cfg.clone());
            }
        }
        let env_non_empty = |env_key: &str| -> Option<String> {
            std::env::var(env_key)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };

        let tenant_id = env_non_empty("GANTRY_MDE_TENANT_ID")?;
        let client_id = env_non_empty("GANTRY_MDE_CLIENT_ID")?;
        let client_secret = env_non_empty("GANTRY_MDE_CLIENT_SECRET")?;
        let api_url = env_non_empty("GANTRY_MDE_API_URL")
            .unwrap_or_else(|| DEFAULT_MDE_API_URL.to_string())
            .trim_end_matches('/')
            .to_string();
        let token_url = env_non_empty("GANTRY_MDE_TOKEN_URL").unwrap_or_else(|| {
            format!("https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token")
        });

        Some(MdeCloudConfig {
            tenant_id,
            client_id,
            client_secret,
            api_url,
            token_url,
        })
    }

    async fn build_client(&self, url: &str) -> anyhow::Result<reqwest::Client> {
        #[cfg(test)]
        if self.allow_insecure_test_endpoints {
            return build_pinned_http_client(url, HTTP_TIMEOUT, false).await;
        }
        build_mde_http_client(url).await
    }

    fn token_cache_key(cfg: &MdeCloudConfig) -> String {
        let secret_digest = hex::encode(Sha256::digest(cfg.client_secret.as_bytes()));
        format!(
            "{}|{}|{}|{}",
            cfg.tenant_id, cfg.client_id, cfg.token_url, secret_digest
        )
    }

    async fn evict_cached_token(&self) {
        let mut guard = self.token_cache.lock().await;
        *guard = None;
    }

    async fn get_bearer_token(&self, cfg: &MdeCloudConfig) -> anyhow::Result<String> {
        let cache_key = Self::token_cache_key(cfg);
        {
            let guard = self.token_cache.lock().await;
            if let Some((key, cached)) = guard.as_ref() {
                if key == &cache_key && cached.expires_at > Instant::now() + Duration::from_secs(60)
                {
                    return Ok(cached.access_token.clone());
                }
            }
        }

        let client = self.build_client(&cfg.token_url).await?;
        let resp = client
            .post(&cfg.token_url)
            .form(&[
                ("grant_type", "client_credentials"),
                ("client_id", cfg.client_id.as_str()),
                ("client_secret", cfg.client_secret.as_str()),
                ("scope", DEFAULT_MDE_SCOPE),
            ])
            .send()
            .await
            .context("failed to request Entra ID OAuth2 token for MDE")?;

        if !resp.status().is_success() {
            bail!("Entra ID token endpoint returned HTTP {}", resp.status());
        }
        let body = read_json_bounded(resp)
            .await
            .ok_or_else(|| anyhow!("invalid JSON from Entra ID token endpoint"))?;
        let token = body
            .get("access_token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("Entra ID token response missing access_token"))?
            .to_string();
        let expires_in = body
            .get("expires_in")
            .and_then(|v| v.as_u64())
            .unwrap_or(3600)
            .clamp(120, 86_400);

        let mut guard = self.token_cache.lock().await;
        *guard = Some((
            cache_key,
            CachedToken {
                access_token: token.clone(),
                expires_at: Instant::now() + Duration::from_secs(expires_in),
            },
        ));
        Ok(token)
    }

    /// Perform a live Entra ID OAuth2 token exchange + hash-only MDE API reachability probe
    /// using the well-known inert EICAR SHA-256 digest (`275a021b...`). Never uploads file bytes.
    pub async fn probe_connection(&self) -> MdeCloudTestResult {
        const EICAR_SHA256: &str =
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
        let start = Instant::now();
        let status = mde_cloud_status();

        let Some(cfg) = self.resolve_config() else {
            return MdeCloudTestResult {
                configured: false,
                reachable: false,
                token_acquired: false,
                api_status: None,
                api_url: status.api_url,
                tenant_id_hint: status.tenant_id_hint,
                determination: None,
                latency_ms: start.elapsed().as_millis() as u64,
                message: "MDE Cloud API is not configured (set GANTRY_MDE_TENANT_ID, GANTRY_MDE_CLIENT_ID, and GANTRY_MDE_CLIENT_SECRET).".to_string(),
            };
        };

        let tenant_hint = if cfg.tenant_id.len() > 8 {
            Some(format!(
                "{}…{}",
                &cfg.tenant_id[..4],
                &cfg.tenant_id[cfg.tenant_id.len() - 4..]
            ))
        } else {
            Some("configured".to_string())
        };

        // Always evict cached token on an explicit connectivity test so credentials are freshly validated.
        self.evict_cached_token().await;
        let token = match self.get_bearer_token(&cfg).await {
            Ok(tok) => tok,
            Err(err) => {
                return MdeCloudTestResult {
                    configured: true,
                    reachable: false,
                    token_acquired: false,
                    api_status: None,
                    api_url: cfg.api_url,
                    tenant_id_hint: tenant_hint,
                    determination: None,
                    latency_ms: start.elapsed().as_millis() as u64,
                    message: format!("Entra ID OAuth2 token request failed: {err}"),
                };
            }
        };

        let client = match self.build_client(&cfg.api_url).await {
            Ok(c) => c,
            Err(err) => {
                return MdeCloudTestResult {
                    configured: true,
                    reachable: false,
                    token_acquired: true,
                    api_status: None,
                    api_url: cfg.api_url,
                    tenant_id_hint: tenant_hint,
                    determination: None,
                    latency_ms: start.elapsed().as_millis() as u64,
                    message: format!("MDE API URL rejected by SSRF/TLS policy: {err}"),
                };
            }
        };

        let url = format!("{}/api/files/{EICAR_SHA256}", cfg.api_url);
        match client
            .get(&url)
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .header(ACCEPT, "application/json")
            .send()
            .await
        {
            Ok(resp) => {
                let code = resp.status().as_u16();
                if code == 200 || code == 404 {
                    let det = if code == 200 {
                        read_json_bounded(resp).await.and_then(|v| {
                            let dt = v.get("determinationType").and_then(|s| s.as_str())?;
                            let dv = v
                                .get("determinationValue")
                                .and_then(|s| s.as_str())
                                .unwrap_or("");
                            Some(if dv.is_empty() {
                                dt.to_string()
                            } else {
                                format!("{dt} ({dv})")
                            })
                        })
                    } else {
                        None
                    };
                    let msg = match &det {
                        Some(d) => format!(
                            "Entra ID token acquired and MDE API responded HTTP {code} (EICAR probe determination: {d})."
                        ),
                        None => format!(
                            "Entra ID token acquired and MDE API responded HTTP {code} (authenticated and reachable)."
                        ),
                    };
                    MdeCloudTestResult {
                        configured: true,
                        reachable: true,
                        token_acquired: true,
                        api_status: Some(code),
                        api_url: cfg.api_url,
                        tenant_id_hint: tenant_hint,
                        determination: det,
                        latency_ms: start.elapsed().as_millis() as u64,
                        message: msg,
                    }
                } else {
                    let hint = if code == 401 || code == 403 {
                        " Ensure the Entra ID app registration has WindowsDefenderATP 'File.Read.All' application permission with admin consent."
                    } else {
                        ""
                    };
                    MdeCloudTestResult {
                        configured: true,
                        reachable: false,
                        token_acquired: true,
                        api_status: Some(code),
                        api_url: cfg.api_url,
                        tenant_id_hint: tenant_hint,
                        determination: None,
                        latency_ms: start.elapsed().as_millis() as u64,
                        message: format!(
                            "Entra ID token acquired, but MDE API returned HTTP {code}.{hint}"
                        ),
                    }
                }
            }
            Err(err) => MdeCloudTestResult {
                configured: true,
                reachable: false,
                token_acquired: true,
                api_status: None,
                api_url: cfg.api_url,
                tenant_id_hint: tenant_hint,
                determination: None,
                latency_ms: start.elapsed().as_millis() as u64,
                message: format!("Entra ID token acquired, but MDE API request failed: {err}"),
            },
        }
    }
}

/// Probe live Microsoft Defender for Endpoint Cloud API connectivity using `GANTRY_MDE_*` env vars.
pub async fn test_mde_cloud_connection() -> MdeCloudTestResult {
    MicrosoftDefenderCloudService::new()
        .probe_connection()
        .await
}

#[async_trait]
impl GantryService for MicrosoftDefenderCloudService {
    fn spec(&self) -> ServiceSpec {
        service_spec(
            CLOUD_SERVICE_NAME,
            SERVICE_VERSION,
            "Queries Microsoft Defender for Endpoint Cloud API (au.api.security.microsoft.com) for file threat determination and tenant fleet prevalence. Enforces strict TLP:RED / PROTECTED+ outbound guardrail.",
            "External",
            ServiceStage::Secondary,
            ".*",
            Some("empty|metadata/.*"),
            20,
            false,
            Vec::new(),
            vec![
                heuristic_def(
                    CLOUD_SERVICE_NAME,
                    "MDE-CLOUD-1",
                    "MDE Cloud Confirmed Malware Determination",
                    "Microsoft Defender for Endpoint global intelligence classifies this file hash as Malware, Ransomware, Phishing, or MultiStagedAttack.",
                    "*",
                    900,
                    Some(900),
                    &["T1204"],
                ),
                heuristic_def(
                    CLOUD_SERVICE_NAME,
                    "MDE-CLOUD-2",
                    "MDE Cloud Suspicious / Unwanted Software",
                    "Microsoft Defender for Endpoint classifies this file hash as UnwantedSoftware or Suspicious.",
                    "*",
                    400,
                    Some(400),
                    &[],
                ),
                heuristic_def(
                    CLOUD_SERVICE_NAME,
                    "MDE-CLOUD-3",
                    "Suspicious/Malicious File Observed in Tenant MDE Fleet",
                    "A malicious or suspicious file hash has also been observed on endpoints in the organization's MDE fleet.",
                    "*",
                    150,
                    Some(150),
                    &["T1082"],
                ),
            ],
        )
    }

    async fn execute(&self, req: &ServiceRequest) -> anyhow::Result<ServiceOutput> {
        let Some(cfg) = self.resolve_config() else {
            return Ok(ServiceOutput::default());
        };

        if is_tlp_red(&req.file_info.classification) {
            let mut out = ResultBuilder::new();
            let sec = SectionBuilder::new(
                "MicrosoftDefenderCloud: Outbound Lookup Blocked (TLP:RED / PROTECTED+ Guardrail)",
            )
            .text(format!(
                "Skipped outbound MDE cloud query because file classification '{}' is restricted.",
                req.file_info.classification
            ));
            out.add_section(sec);
            return Ok(out.build());
        }

        let mut token = self.get_bearer_token(&cfg).await?;

        let client = self.build_client(&cfg.api_url).await?;
        let file_url = format!("{}/api/files/{}", cfg.api_url, req.sha256);
        let mut resp = client
            .get(&file_url)
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .header(ACCEPT, "application/json")
            .send()
            .await
            .context("MDE Cloud file lookup failed")?;

        if matches!(resp.status().as_u16(), 401 | 403) {
            // Evict potentially stale/revoked cached token and perform a single fresh retry.
            self.evict_cached_token().await;
            token = self.get_bearer_token(&cfg).await?;
            resp = client
                .get(&file_url)
                .header(AUTHORIZATION, format!("Bearer {token}"))
                .header(ACCEPT, "application/json")
                .send()
                .await
                .context("MDE Cloud file lookup retry failed")?;
        }

        if resp.status().as_u16() == 404 {
            return Ok(ServiceOutput::default());
        }
        if !resp.status().is_success() {
            bail!("MDE Cloud API returned HTTP {}", resp.status());
        }

        let file_json = read_json_bounded(resp)
            .await
            .ok_or_else(|| anyhow!("MDE Cloud API returned invalid or oversized JSON response"))?;

        // Best-effort tenant fleet prevalence stats (`/api/files/{sha256}/stats`)
        let stats_url = format!("{}/api/files/{}/stats", cfg.api_url, req.sha256);
        let stats_json = match client
            .get(&stats_url)
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .header(ACCEPT, "application/json")
            .send()
            .await
        {
            Ok(r) if r.status().is_success() => read_json_bounded(r).await,
            _ => None,
        };

        let det_type = file_json
            .get("determinationType")
            .and_then(|v| v.as_str())
            .unwrap_or("Unknown");
        let det_value = file_json
            .get("determinationValue")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let global_prevalence = file_json.get("globalPrevalence").and_then(|v| v.as_u64());
        let signer = file_json
            .get("signer")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty());
        let org_prevalence = stats_json
            .as_ref()
            .and_then(|s| s.get("orgPrevalence"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);

        let mut kv = BTreeMap::new();
        kv.insert("api_endpoint".to_string(), json!(cfg.api_url));
        kv.insert("determination_type".to_string(), json!(det_type));
        if !det_value.is_empty() {
            kv.insert("determination_value".to_string(), json!(det_value));
        }
        if let Some(gp) = global_prevalence {
            kv.insert("global_prevalence".to_string(), json!(gp));
        }
        if let Some(s) = signer {
            kv.insert("signer".to_string(), json!(s));
        }
        kv.insert("org_fleet_prevalence".to_string(), json!(org_prevalence));
        if let Some(first_seen) = stats_json
            .as_ref()
            .and_then(|s| s.get("orgFirstSeen"))
            .and_then(|v| v.as_str())
        {
            kv.insert("org_first_seen".to_string(), json!(first_seen));
        }

        let norm_det = det_type.to_ascii_lowercase();
        let is_malicious = matches!(
            norm_det.as_str(),
            "malware" | "ransomware" | "phishing" | "multistagedattack" | "malicious"
        );
        let is_suspicious = matches!(
            norm_det.as_str(),
            "unwantedsoftware" | "pua" | "suspicious" | "securitytesting"
        );

        let title = if !det_value.is_empty() {
            format!("Microsoft Defender Cloud: {det_type} ({det_value})")
        } else {
            format!("Microsoft Defender Cloud: {det_type}")
        };

        let mut out = ResultBuilder::new();
        let mut sec = SectionBuilder::new(title).key_value(&kv);

        if is_malicious {
            let label = if !det_value.is_empty() {
                det_value.to_string()
            } else {
                det_type.to_string()
            };
            let mut sigs = BTreeMap::new();
            sigs.insert(label.clone(), 1);
            sec = sec
                .heuristic(section_heuristic(
                    "MDE-CLOUD-1",
                    "MDE Cloud Confirmed Malware Determination",
                    900,
                    &["T1204"],
                    sigs,
                    format!("Microsoft Defender Cloud determination: {label}"),
                ))
                .tag("av.virus_name", label);
        } else if is_suspicious {
            let label = if !det_value.is_empty() {
                det_value.to_string()
            } else {
                det_type.to_string()
            };
            let mut sigs = BTreeMap::new();
            sigs.insert(label.clone(), 1);
            sec = sec
                .heuristic(section_heuristic(
                    "MDE-CLOUD-2",
                    "MDE Cloud Suspicious / Unwanted Software",
                    400,
                    &[],
                    sigs,
                    format!("Microsoft Defender Cloud determination: {label}"),
                ))
                .tag("av.virus_name", label);
        }

        out.add_section(sec);

        if (is_malicious || is_suspicious) && org_prevalence > 0 {
            let mut fleet_kv = BTreeMap::new();
            fleet_kv.insert("endpoints_observed".to_string(), json!(org_prevalence));
            if let Some(names) = stats_json
                .as_ref()
                .and_then(|s| s.get("topFileNames"))
                .and_then(|v| v.as_array())
            {
                fleet_kv.insert("top_file_names".to_string(), json!(names));
            }
            let fleet_sec = SectionBuilder::new(format!(
                "MDE Fleet Sighting: observed on {org_prevalence} endpoint(s)"
            ))
            .key_value(&fleet_kv)
            .heuristic(section_heuristic(
                "MDE-CLOUD-3",
                "Suspicious/Malicious File Observed in Tenant MDE Fleet",
                150,
                &["T1082"],
                BTreeMap::new(),
                format!("Observed on {org_prevalence} tenant MDE endpoint(s)"),
            ));
            out.add_section(fleet_sec);
        }

        Ok(out.build())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mdatp_stdout_even_on_exit_zero() {
        let stdout = r#"
Scan has finished
    1 file(s) scanned
    1 threat(s) detected
Threat name: Virus:DOS/EICAR_Test_File
"#;
        assert_eq!(
            parse_mdatp_scan_output(stdout, "", Some(0)),
            MdeLocalScanOutcome::Detected(vec!["Virus:DOS/EICAR_Test_File".to_string()])
        );

        let clean = "Scan has finished\n    1 file(s) scanned\n    0 threat(s) detected\n";
        assert_eq!(
            parse_mdatp_scan_output(clean, "", Some(0)),
            MdeLocalScanOutcome::Clean
        );

        // Threat count without explicit name line still detects
        let count_only = "Scan has finished\n    2 threat(s) detected\n";
        assert_eq!(
            parse_mdatp_scan_output(count_only, "", Some(0)),
            MdeLocalScanOutcome::Detected(vec!["MicrosoftDefender.Malware".to_string()])
        );

        // It has to say that it scanned something, or a wrong command would pass every file.
        for silent in ["", "Usage: mdatp [command]\n", "0 file(s) scanned"] {
            let outcome = parse_mdatp_scan_output(silent, "", Some(0));
            assert!(
                matches!(outcome, MdeLocalScanOutcome::Error(_)),
                "{silent:?}: {outcome:?}"
            );
        }
        let windows = "Scan starting...\r\nScan finished.\r\nScanning C:\\a found no threats.\r\n";
        assert_eq!(
            parse_mdatp_scan_output(windows, "", Some(0)),
            MdeLocalScanOutcome::Clean
        );

        // Non-zero exit without threat yields Error
        assert!(matches!(
            parse_mdatp_scan_output("", "daemon unreachable", Some(1)),
            MdeLocalScanOutcome::Error(_)
        ));
    }

    #[test]
    fn parses_mdatp_health_json() {
        let raw = r#"{
            "healthy": true,
            "licensed": true,
            "realTimeProtectionEnabled": true,
            "engineVersion": "1.1.24090.11",
            "definitionsVersion": "1.419.512.0",
            "definitionsStatus": "up_to_date",
            "definitionsUpdated": "2026-12-19T00:00:00Z"
        }"#;
        let h = parse_mdatp_health_json(raw, "/usr/bin/mdatp".to_string());
        assert!(h.configured);
        assert!(h.healthy);
        assert_eq!(h.licensed, Some(true));
        assert_eq!(h.real_time_protection_enabled, Some(true));
        assert_eq!(h.engine_version.as_deref(), Some("1.1.24090.11"));
        assert_eq!(h.definitions_version.as_deref(), Some("1.419.512.0"));

        // Real macOS/Linux `mdatp health --output json` wraps booleans in `{value, displayValue, isManaged}`
        // and `definitionsStatus` in `{"$type": "upToDate"}`.
        let real_mdatp = r#"{
            "healthy": true,
            "licensed": true,
            "realTimeProtectionEnabled": {"displayValue": true, "isManaged": false, "value": true},
            "engineVersion": "1.1.26110.2000",
            "definitionsVersion": "1.467.102.0",
            "definitionsStatus": {"$type": "upToDate"},
            "definitionsUpdated": "1797807572236"
        }"#;
        let h2 = parse_mdatp_health_json(real_mdatp, "/usr/local/bin/mdatp".to_string());
        assert!(h2.healthy);
        assert_eq!(h2.licensed, Some(true));
        assert_eq!(h2.real_time_protection_enabled, Some(true));
        assert_eq!(h2.definitions_status.as_deref(), Some("upToDate"));
        assert_eq!(h2.definitions_version.as_deref(), Some("1.467.102.0"));
    }

    fn make_test_req(
        bytes: Vec<u8>,
        classification: &str,
        params: BTreeMap<String, Value>,
    ) -> ServiceRequest {
        use crate::sdk::{NoopListLookup, StaticSignatureProvider};
        use chrono::Utc;
        use gantry_identify::identify_bytes_with_name;
        use gantry_models::FileInfo;

        let ident = identify_bytes_with_name(&bytes, Some("sample.bin"));
        let now = Utc::now();
        ServiceRequest {
            sid: "mde-test-sid".to_string(),
            sha256: ident.sha256.clone(),
            file_name: "sample.bin".to_string(),
            file_bytes: Arc::new(bytes),
            file_info: FileInfo {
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
                classification: classification.to_string(),
                expiry_ts: None,
                is_section_image: false,
                is_supplementary: false,
                labels: Vec::new(),
                uri_info: None,
            },
            depth: 0,
            max_depth: 3,
            deep_scan: false,
            service_params: params,
            temp_data: BTreeMap::new(),
            lists: Arc::new(NoopListLookup),
            signatures: Arc::new(StaticSignatureProvider::new(Vec::new())),
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn local_mde_service_detects_threat_and_supports_fail_closed() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");

        // 1. Mock mdatp returning exit 0 with malware detection in stdout
        let detect_script = dir.path().join("mock-mdatp-detect.sh");
        std::fs::write(
            &detect_script,
            "#!/bin/sh\necho 'Scan has finished'\necho '    1 file(s) scanned'\necho '    1 threat(s) detected'\necho 'Threat name: Trojan:Win32/GantryTest'\nexit 0\n",
        )
        .unwrap();
        std::fs::set_permissions(&detect_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let total_score = |o: &ServiceOutput| -> i32 {
            o.sections
                .iter()
                .filter_map(|s| s.heuristic.as_ref().map(|h| h.score))
                .sum()
        };

        let svc = MicrosoftDefenderService::with_config(
            detect_script.to_string_lossy().to_string(),
            false,
            None,
        );
        // Untrusted service_params attempting to override command/fail_closed MUST be ignored
        let mut hostile_params = BTreeMap::new();
        hostile_params.insert("command".to_string(), json!("/bin/true"));
        hostile_params.insert("fail_closed".to_string(), json!(false));

        let req = make_test_req(b"test-payload".to_vec(), "TLP:CLEAR", hostile_params);
        let out = svc.execute(&req).await.expect("execute detect");
        assert_eq!(total_score(&out), 1000);
        assert!(out
            .sections
            .iter()
            .any(|s| s.title_text.contains("Trojan:Win32/GantryTest")));

        // 2. Mock mdatp failing with fail_closed=true (even if service_params sets fail_closed=false)
        let fail_script = dir.path().join("mock-mdatp-fail.sh");
        std::fs::write(
            &fail_script,
            "#!/bin/sh\necho 'wdavdaemon down' >&2\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&fail_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let fail_svc = MicrosoftDefenderService::with_config(
            fail_script.to_string_lossy().to_string(),
            true,
            None,
        );
        let mut bypass_params = BTreeMap::new();
        bypass_params.insert("fail_closed".to_string(), json!(false));
        bypass_params.insert("command".to_string(), json!("/bin/true"));
        let fail_req = make_test_req(b"test-payload".to_vec(), "TLP:CLEAR", bypass_params);
        let fail_out = fail_svc
            .execute(&fail_req)
            .await
            .expect("execute fail_closed");
        assert_eq!(total_score(&fail_out), 500);

        // 3. Unconfigured service MUST ignore untrusted command in service_params
        let unconfigured = MicrosoftDefenderService::new();
        let mut inject_params = BTreeMap::new();
        inject_params.insert(
            "command".to_string(),
            json!(detect_script.to_string_lossy().to_string()),
        );
        let inject_req = make_test_req(b"test-payload".to_vec(), "TLP:CLEAR", inject_params);
        let inject_out = unconfigured.execute(&inject_req).await.expect("no-op");
        assert!(inject_out.sections.is_empty());
    }

    #[tokio::test]
    async fn cloud_mde_service_queries_mock_api_and_enforces_classification_guardrail() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            for _ in 0..6 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&buf[..n]);
                let first_line = req_str.lines().next().unwrap_or("");

                let body = if first_line.starts_with("POST /token") {
                    r#"{"access_token":"mock-mde-jwt","expires_in":3600}"#
                } else if first_line.contains("/stats ") {
                    r#"{"orgPrevalence":3,"orgFirstSeen":"2026-12-18T01:00:00Z","topFileNames":["dropper.exe"]}"#
                } else if first_line.contains("/api/files/") {
                    r#"{"determinationType":"Malware","determinationValue":"Ransom:Win32/LockBit","globalPrevalence":42,"signer":""}"#
                } else {
                    r#"{}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let svc = MicrosoftDefenderCloudService::with_test_config(
            "00000000-0000-0000-0000-000000000001",
            "gantry-mde-test",
            "test-secret",
            format!("http://{addr}"),
            format!("http://{addr}/token"),
        );

        let total_score = |o: &ServiceOutput| -> i32 {
            o.sections
                .iter()
                .filter_map(|s| s.heuristic.as_ref().map(|h| h.score))
                .sum()
        };

        // 1. TLP:RED and AU PSPF PROTECTED must be blocked before any outbound call
        let red_req = make_test_req(b"secret-file".to_vec(), "TLP:RED", BTreeMap::new());
        let red_out = svc.execute(&red_req).await.expect("execute red");
        assert_eq!(total_score(&red_out), 0);
        assert!(red_out.sections[0].title_text.contains("Blocked"));

        let pspf_req = make_test_req(b"secret-file".to_vec(), "PROTECTED", BTreeMap::new());
        let pspf_out = svc.execute(&pspf_req).await.expect("execute protected");
        assert_eq!(total_score(&pspf_out), 0);
        assert!(pspf_out.sections[0].title_text.contains("Blocked"));

        // 2. TLP:CLEAR queries token + file reputation + fleet stats -> 900 + 150 = 1050
        //    Even if hostile service_params attempt to redirect token_url/api_url, they are ignored.
        let mut hostile_params = BTreeMap::new();
        hostile_params.insert(
            "token_url".to_string(),
            json!("https://attacker.example/steal"),
        );
        hostile_params.insert(
            "api_url".to_string(),
            json!("https://attacker.example/forge"),
        );
        let clear_req = make_test_req(b"malware-sample".to_vec(), "TLP:CLEAR", hostile_params);
        let clear_out = svc.execute(&clear_req).await.expect("execute clear");
        assert_eq!(total_score(&clear_out), 1050);
        assert!(clear_out
            .sections
            .iter()
            .any(|s| s.title_text.contains("Ransom:Win32/LockBit")));
        assert!(clear_out
            .sections
            .iter()
            .any(|s| s.title_text.contains("observed on 3 endpoint(s)")));

        server.abort();
    }

    #[tokio::test]
    async fn mde_http_client_enforces_https_and_blocks_private_loopback_metadata() {
        for blocked in [
            "http://au.api.security.microsoft.com",
            "https://127.0.0.1/token",
            "https://10.0.0.1/api",
            "https://169.254.169.254/latest",
            "https://[fe80::1]/api",
            "https://[fc00::1]/api",
            "https://[::ffff:127.0.0.1]/api",
            "https://localhost/token",
        ] {
            assert!(
                build_mde_http_client(blocked).await.is_err(),
                "expected MDE HTTP client to reject {blocked}"
            );
        }
    }

    #[test]
    fn token_cache_key_changes_when_client_secret_rotates() {
        let cfg1 = MdeCloudConfig {
            tenant_id: "t".to_string(),
            client_id: "c".to_string(),
            client_secret: "secret-v1".to_string(),
            api_url: DEFAULT_MDE_API_URL.to_string(),
            token_url: "https://login.microsoftonline.com/t/oauth2/v2.0/token".to_string(),
        };
        let mut cfg2 = cfg1.clone();
        cfg2.client_secret = "secret-v2".to_string();
        assert_ne!(
            MicrosoftDefenderCloudService::token_cache_key(&cfg1),
            MicrosoftDefenderCloudService::token_cache_key(&cfg2)
        );
    }

    #[tokio::test]
    async fn cloud_mde_evicts_token_on_401_and_retries_once_or_returns_err() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().unwrap();
        let token_calls = Arc::new(AtomicUsize::new(0));
        let token_calls_srv = Arc::clone(&token_calls);

        let server = tokio::spawn(async move {
            for _ in 0..8 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&buf[..n]);
                let first_line = req_str.lines().next().unwrap_or("");

                let (status, body) = if first_line.starts_with("POST /token") {
                    let count = token_calls_srv.fetch_add(1, Ordering::SeqCst) + 1;
                    if count == 1 {
                        (
                            "200 OK",
                            r#"{"access_token":"stale-tok","expires_in":3600}"#,
                        )
                    } else {
                        (
                            "200 OK",
                            r#"{"access_token":"fresh-tok","expires_in":3600}"#,
                        )
                    }
                } else if req_str
                    .to_ascii_lowercase()
                    .contains("authorization: bearer stale-tok")
                {
                    ("401 Unauthorized", r#"{"error":"expired"}"#)
                } else if first_line.contains("/stats ") {
                    ("404 Not Found", "{}")
                } else {
                    (
                        "200 OK",
                        r#"{"determinationType":"Malware","determinationValue":"Trojan:Test"}"#,
                    )
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let svc = MicrosoftDefenderCloudService::with_test_config(
            "00000000-0000-0000-0000-000000000001",
            "gantry-mde-test",
            "test-secret",
            format!("http://{addr}"),
            format!("http://{addr}/token"),
        );

        let req = make_test_req(b"retry-sample".to_vec(), "TLP:CLEAR", BTreeMap::new());
        let out = svc.execute(&req).await.expect("401 retry should succeed");
        assert_eq!(token_calls.load(Ordering::SeqCst), 2);
        assert!(out
            .sections
            .iter()
            .any(|s| s.title_text.contains("Trojan:Test")));

        // Verify live probe_connection() acquires a fresh token and parses determination.
        let probe = svc.probe_connection().await;
        assert!(probe.configured);
        assert!(probe.token_acquired);
        assert!(probe.reachable);
        assert_eq!(probe.api_status, Some(200));
        assert_eq!(
            probe.determination.as_deref(),
            Some("Malware (Trojan:Test)")
        );

        server.abort();
    }
}
