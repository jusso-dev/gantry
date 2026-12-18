use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context};
use async_trait::async_trait;
use gantry_models::{ServiceParamType, ServiceSpec, ServiceStage};
use reqwest::header::{ACCEPT, AUTHORIZATION};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::Mutex;

use crate::external_intel::{is_tlp_red, validate_external_url};
use crate::sdk::{
    heuristic_def, param_def, section_heuristic, service_spec, GantryService, ResultBuilder,
    SectionBuilder, ServiceOutput, ServiceRequest,
};

const LOCAL_SERVICE_NAME: &str = "MicrosoftDefender";
const CLOUD_SERVICE_NAME: &str = "MicrosoftDefenderCloud";
const SERVICE_VERSION: &str = "0.1.0";

const DEFAULT_LOCAL_TIMEOUT_SECS: u64 = 30;
const HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_HTTP_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_MDE_API_URL: &str = "https://au.api.security.microsoft.com";
const DEFAULT_MDE_SCOPE: &str = "https://api.securitycenter.microsoft.com/.default";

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

    let output = tokio::time::timeout(timeout, cmd.output())
        .await
        .map_err(|_| {
            anyhow!(
                "Microsoft Defender local scan timed out after {}s",
                timeout.as_secs()
            )
        })?
        .with_context(|| format!("failed to execute Microsoft Defender CLI '{cmd_trimmed}'"))?;

    // Explicitly drop tmp after scan completes so file is removed.
    drop(tmp);

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    Ok(parse_mdatp_scan_output(
        &stdout,
        &stderr,
        output.status.code(),
    ))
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
        .and_then(|v| v.as_bool());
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

/// Probe local `mdatp health --output json` (returns `configured: false` when `GANTRY_MDE_LOCAL_CMD` is unset).
pub async fn check_mde_local_health() -> MdeLocalHealth {
    let cmd_path = match std::env::var("GANTRY_MDE_LOCAL_CMD") {
        Ok(v) if !v.trim().is_empty() => v.trim().to_string(),
        _ => return MdeLocalHealth::default(),
    };

    if is_mpcmdrun_binary(&cmd_path) {
        let exists = Path::new(&cmd_path).exists();
        return MdeLocalHealth {
            configured: true,
            command: Some(cmd_path),
            healthy: exists,
            error: if exists {
                None
            } else {
                Some("MpCmdRun binary not found on disk".to_string())
            },
            ..Default::default()
        };
    }

    let mut cmd = Command::new(&cmd_path);
    cmd.arg("health")
        .arg("--output")
        .arg("json")
        .kill_on_drop(true);

    match tokio::time::timeout(Duration::from_secs(5), cmd.output()).await {
        Ok(Ok(out)) if out.status.success() => {
            parse_mdatp_health_json(&String::from_utf8_lossy(&out.stdout), cmd_path)
        }
        Ok(Ok(out)) => MdeLocalHealth {
            configured: true,
            command: Some(cmd_path),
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
        Ok(Err(err)) => MdeLocalHealth {
            configured: true,
            command: Some(cmd_path),
            healthy: false,
            error: Some(err.to_string()),
            ..Default::default()
        },
        Err(_) => MdeLocalHealth {
            configured: true,
            command: Some(cmd_path),
            healthy: false,
            error: Some("mdatp health probe timed out".to_string()),
            ..Default::default()
        },
    }
}

/// Local on-prem Microsoft Defender for Endpoint AV service (`mdatp` / `MpCmdRun`).
///
/// Runs in `CORE` stage alongside `ClamAV` and `YaraScanner` for air-gap-safe multi-engine
/// AV scanning using the customer's existing MDE license. Safely no-ops when unconfigured.
#[derive(Debug, Default)]
pub struct MicrosoftDefenderService;

impl MicrosoftDefenderService {
    pub fn new() -> Self {
        Self
    }

    fn resolve_command(req: &ServiceRequest) -> Option<String> {
        if let Some(val) = req.service_params.get("command").and_then(|v| v.as_str()) {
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

    fn resolve_fail_closed(req: &ServiceRequest) -> bool {
        if let Some(b) = req
            .service_params
            .get("fail_closed")
            .and_then(|v| v.as_bool())
        {
            return b;
        }
        std::env::var("GANTRY_MDE_LOCAL_FAIL_CLOSED")
            .ok()
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false)
    }

    fn resolve_timeout(req: &ServiceRequest) -> Duration {
        let secs = req
            .service_params
            .get("timeout_secs")
            .and_then(|v| v.as_u64())
            .or_else(|| {
                std::env::var("GANTRY_MDE_LOCAL_TIMEOUT_SECS")
                    .ok()
                    .and_then(|v| v.trim().parse::<u64>().ok())
            })
            .unwrap_or(DEFAULT_LOCAL_TIMEOUT_SECS)
            .clamp(5, 300);
        Duration::from_secs(secs)
    }
}

#[async_trait]
impl GantryService for MicrosoftDefenderService {
    fn spec(&self) -> ServiceSpec {
        let mut spec = service_spec(
            LOCAL_SERVICE_NAME,
            SERVICE_VERSION,
            "On-prem Microsoft Defender for Endpoint local AV scanner (mdatp on Linux/macOS or MpCmdRun on Windows). Air-gap safe; gracefully no-ops when GANTRY_MDE_LOCAL_CMD is unset.",
            "Antivirus",
            ServiceStage::Core,
            ".*",
            Some("empty"),
            45,
            false,
            vec![
                param_def("command", ServiceParamType::Str, json!("")),
                param_def("fail_closed", ServiceParamType::Bool, json!(false)),
                param_def(
                    "timeout_secs",
                    ServiceParamType::Int,
                    json!(DEFAULT_LOCAL_TIMEOUT_SECS),
                ),
            ],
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
        );
        spec.config.insert("command".to_string(), json!(""));
        spec.config.insert("fail_closed".to_string(), json!(false));
        spec.config.insert(
            "timeout_secs".to_string(),
            json!(DEFAULT_LOCAL_TIMEOUT_SECS),
        );
        spec
    }

    async fn execute(&self, req: &ServiceRequest) -> anyhow::Result<ServiceOutput> {
        let Some(cmd_path) = Self::resolve_command(req) else {
            return Ok(ServiceOutput::default());
        };
        let fail_closed = Self::resolve_fail_closed(req);
        let timeout = Self::resolve_timeout(req);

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
                    tracing::warn!(
                        error = %err_msg,
                        "Microsoft Defender local scan returned an error; fail_closed is false"
                    );
                    Ok(ServiceOutput::default())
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
                    tracing::debug!(error = %err, "Microsoft Defender local scan skipped/unavailable");
                    Ok(ServiceOutput::default())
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

/// Summary of Microsoft Defender Cloud configuration status (secrets never exposed).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MdeCloudStatus {
    pub configured: bool,
    pub api_url: String,
    pub tenant_id_hint: Option<String>,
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

fn build_mde_http_client(base_url: &str) -> anyhow::Result<reqwest::Client> {
    let parsed = validate_external_url(base_url)?;
    let mut builder = reqwest::Client::builder()
        .timeout(HTTP_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none());
    let is_loopback = parsed
        .host_str()
        .map(|h| {
            let clean = h.trim_start_matches('[').trim_end_matches(']');
            clean.eq_ignore_ascii_case("localhost")
                || clean
                    .parse::<std::net::IpAddr>()
                    .map(|ip| ip.is_loopback())
                    .unwrap_or(false)
        })
        .unwrap_or(false);
    if is_loopback {
        builder = builder.no_proxy();
    }
    Ok(builder.build()?)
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
/// Strictly enforces Gantry's `TLP:RED` / `PROTECTED+` outbound guardrail.
#[derive(Debug, Default)]
pub struct MicrosoftDefenderCloudService {
    token_cache: Arc<Mutex<Option<(String, CachedToken)>>>,
}

impl MicrosoftDefenderCloudService {
    pub fn new() -> Self {
        Self {
            token_cache: Arc::new(Mutex::new(None)),
        }
    }

    fn resolve_config(req: &ServiceRequest) -> Option<MdeCloudConfig> {
        let pick = |param_key: &str, env_key: &str| -> Option<String> {
            req.service_params
                .get(param_key)
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    std::env::var(env_key)
                        .ok()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                })
        };

        let tenant_id = pick("tenant_id", "GANTRY_MDE_TENANT_ID")?;
        let client_id = pick("client_id", "GANTRY_MDE_CLIENT_ID")?;
        let client_secret = pick("client_secret", "GANTRY_MDE_CLIENT_SECRET")?;
        let api_url = pick("api_url", "GANTRY_MDE_API_URL")
            .unwrap_or_else(|| DEFAULT_MDE_API_URL.to_string())
            .trim_end_matches('/')
            .to_string();
        let token_url = pick("token_url", "GANTRY_MDE_TOKEN_URL").unwrap_or_else(|| {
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

    async fn get_bearer_token(&self, cfg: &MdeCloudConfig) -> anyhow::Result<String> {
        let cache_key = format!("{}|{}|{}", cfg.tenant_id, cfg.client_id, cfg.token_url);
        {
            let guard = self.token_cache.lock().await;
            if let Some((key, cached)) = guard.as_ref() {
                if key == &cache_key && cached.expires_at > Instant::now() + Duration::from_secs(60)
                {
                    return Ok(cached.access_token.clone());
                }
            }
        }

        let client = build_mde_http_client(&cfg.token_url)?;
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
}

#[async_trait]
impl GantryService for MicrosoftDefenderCloudService {
    fn spec(&self) -> ServiceSpec {
        let mut spec = service_spec(
            CLOUD_SERVICE_NAME,
            SERVICE_VERSION,
            "Queries Microsoft Defender for Endpoint Cloud API (au.api.security.microsoft.com) for file threat determination and tenant fleet prevalence. Enforces strict TLP:RED / PROTECTED+ outbound guardrail.",
            "External",
            ServiceStage::Secondary,
            ".*",
            Some("empty|metadata/.*"),
            20,
            false,
            vec![
                param_def("api_url", ServiceParamType::Str, json!(DEFAULT_MDE_API_URL)),
                param_def("tenant_id", ServiceParamType::Str, json!("")),
                param_def("client_id", ServiceParamType::Str, json!("")),
            ],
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
        );
        spec.config
            .insert("api_url".to_string(), json!(DEFAULT_MDE_API_URL));
        spec.config.insert("tenant_id".to_string(), json!(""));
        spec.config.insert("client_id".to_string(), json!(""));
        spec
    }

    async fn execute(&self, req: &ServiceRequest) -> anyhow::Result<ServiceOutput> {
        let Some(cfg) = Self::resolve_config(req) else {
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

        let token = match self.get_bearer_token(&cfg).await {
            Ok(t) => t,
            Err(err) => {
                tracing::warn!(error = %err, "MDE Cloud OAuth2 token acquisition failed");
                return Ok(ServiceOutput::default());
            }
        };

        let client = build_mde_http_client(&cfg.api_url)?;
        let file_url = format!("{}/api/files/{}", cfg.api_url, req.sha256);
        let resp = match client
            .get(&file_url)
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .header(ACCEPT, "application/json")
            .send()
            .await
        {
            Ok(r) => r,
            Err(err) => {
                tracing::warn!(error = %err, "MDE Cloud file lookup failed");
                return Ok(ServiceOutput::default());
            }
        };

        if resp.status().as_u16() == 404 || !resp.status().is_success() {
            return Ok(ServiceOutput::default());
        }

        let Some(file_json) = read_json_bounded(resp).await else {
            return Ok(ServiceOutput::default());
        };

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
        assert_eq!(h.engine_version.as_deref(), Some("1.1.24090.11"));
        assert_eq!(h.definitions_version.as_deref(), Some("1.419.512.0"));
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

        let svc = MicrosoftDefenderService::new();
        let mut params = BTreeMap::new();
        params.insert(
            "command".to_string(),
            json!(detect_script.to_string_lossy().to_string()),
        );
        let total_score = |o: &ServiceOutput| -> i32 {
            o.sections
                .iter()
                .filter_map(|s| s.heuristic.as_ref().map(|h| h.score))
                .sum()
        };

        let req = make_test_req(b"test-payload".to_vec(), "TLP:CLEAR", params);
        let out = svc.execute(&req).await.expect("execute detect");
        assert_eq!(total_score(&out), 1000);
        assert!(out
            .sections
            .iter()
            .any(|s| s.title_text.contains("Trojan:Win32/GantryTest")));

        // 2. Mock mdatp failing with fail_closed=true
        let fail_script = dir.path().join("mock-mdatp-fail.sh");
        std::fs::write(
            &fail_script,
            "#!/bin/sh\necho 'wdavdaemon down' >&2\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&fail_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut fail_params = BTreeMap::new();
        fail_params.insert(
            "command".to_string(),
            json!(fail_script.to_string_lossy().to_string()),
        );
        fail_params.insert("fail_closed".to_string(), json!(true));
        let fail_req = make_test_req(b"test-payload".to_vec(), "TLP:CLEAR", fail_params);
        let fail_out = svc.execute(&fail_req).await.expect("execute fail_closed");
        assert_eq!(total_score(&fail_out), 500);
    }

    #[tokio::test]
    async fn cloud_mde_service_queries_mock_api_and_enforces_classification_guardrail() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            for _ in 0..4 {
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

        let svc = MicrosoftDefenderCloudService::new();
        let mut params = BTreeMap::new();
        params.insert(
            "tenant_id".to_string(),
            json!("00000000-0000-0000-0000-000000000001"),
        );
        params.insert("client_id".to_string(), json!("gantry-mde-test"));
        params.insert("client_secret".to_string(), json!("test-secret"));
        params.insert("api_url".to_string(), json!(format!("http://{addr}")));
        params.insert(
            "token_url".to_string(),
            json!(format!("http://{addr}/token")),
        );

        let total_score = |o: &ServiceOutput| -> i32 {
            o.sections
                .iter()
                .filter_map(|s| s.heuristic.as_ref().map(|h| h.score))
                .sum()
        };

        // 1. TLP:RED and AU PSPF PROTECTED must be blocked before any outbound call
        let red_req = make_test_req(b"secret-file".to_vec(), "TLP:RED", params.clone());
        let red_out = svc.execute(&red_req).await.expect("execute red");
        assert_eq!(total_score(&red_out), 0);
        assert!(red_out.sections[0].title_text.contains("Blocked"));

        let pspf_req = make_test_req(b"secret-file".to_vec(), "PROTECTED", params.clone());
        let pspf_out = svc.execute(&pspf_req).await.expect("execute protected");
        assert_eq!(total_score(&pspf_out), 0);
        assert!(pspf_out.sections[0].title_text.contains("Blocked"));

        // 2. TLP:CLEAR queries token + file reputation + fleet stats -> 900 + 150 = 1050
        let clear_req = make_test_req(b"malware-sample".to_vec(), "TLP:CLEAR", params);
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
}
