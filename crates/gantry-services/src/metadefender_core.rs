//! On-Premises OPSWAT MetaDefender Core v4 Multi-AV Orchestration Service.
//!
//! Speaks the real OPSWAT MetaDefender Core REST v4 API (`POST /file`, `GET /file/{data_id}`,
//! and `GET /stat/engines`) so air-gapped or defence/government deployments can pair Gantry's
//! sovereign CDR/DLP/Classification control plane with 10–30+ commercial offline AV engines,
//! configurable multi-engine consensus quorum (`min_consensus`), and strict fail-closed
//! availability enforcement (`fail_closed`).

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use anyhow::{anyhow, bail};
use async_trait::async_trait;
use gantry_models::{ServiceParamType, ServiceSpec, ServiceStage};
use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::external_intel::{
    is_blocked_metadata_hostname, is_blocked_metadata_or_link_local_ip, is_tlp_red,
};
use crate::sdk::{
    heuristic_def, param_def, section_heuristic, service_spec, GantryService, ResultBuilder,
    SectionBuilder, ServiceOutput, ServiceRequest,
};

const SERVICE_NAME: &str = "MetaDefenderCore";
const SERVICE_VERSION: &str = "0.1.0";
const HTTP_TIMEOUT: Duration = Duration::from_secs(20);
const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HTTP_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_POLL_ATTEMPTS: usize = 30;
const POLL_INTERVAL: Duration = Duration::from_millis(250);
const MAX_ENGINE_ROWS: usize = 128;

/// Single AV engine detection entry reported by MetaDefender Core.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetaDefenderCoreEngineHit {
    pub engine: String,
    pub threat_found: String,
    pub scan_result_i: i64,
    pub def_time: String,
}

/// Summary of an individual AV engine from `GET /stat/engines`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetaDefenderCoreEngineInfo {
    pub engine_name: String,
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub def_time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
}

/// Live health and definition-freshness snapshot of an on-premises MetaDefender Core appliance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetaDefenderCoreHealthSnapshot {
    pub configured: bool,
    pub endpoint: Option<String>,
    pub reachable: bool,
    pub fail_closed: bool,
    pub min_consensus: u32,
    pub total_engines: usize,
    pub active_engines: usize,
    pub inactive_engines: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oldest_def_time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub newest_def_time: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub engines: Vec<MetaDefenderCoreEngineInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

fn non_empty_env(keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Ok(v) = std::env::var(k) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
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

async fn build_validated_client(base_url: &str) -> anyhow::Result<(reqwest::Client, bool)> {
    let parsed = reqwest::Url::parse(base_url)
        .map_err(|e| anyhow!("invalid MetaDefender Core URL '{base_url}': {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        bail!(
            "MetaDefender Core URL scheme '{}' is not allowed",
            parsed.scheme()
        );
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("MetaDefender Core URL missing host"))?;
    let host_clean = host.trim_end_matches('.').to_ascii_lowercase();
    if is_blocked_metadata_hostname(&host_clean) {
        bail!("MetaDefender Core host '{host}' is blocked by SSRF policy");
    }
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| anyhow!("MetaDefender Core URL missing port"))?;

    let addrs: Vec<SocketAddr> = tokio::time::timeout(
        DNS_LOOKUP_TIMEOUT,
        tokio::net::lookup_host((host_clean.as_str(), port)),
    )
    .await
    .map_err(|_| anyhow!("timed out resolving MetaDefender Core host '{host}'"))?
    .map_err(|e| anyhow!("failed resolving MetaDefender Core host '{host}': {e}"))?
    .collect();
    if addrs.is_empty() {
        bail!("MetaDefender Core host '{host}' resolved to no addresses");
    }

    let mut all_local_or_private = true;
    for sa in &addrs {
        if is_blocked_metadata_or_link_local_ip(sa.ip()) {
            bail!(
                "MetaDefender Core IP '{}' is blocked by SSRF policy",
                sa.ip()
            );
        }
        if !is_private_or_loopback_ip(sa.ip()) {
            all_local_or_private = false;
        }
    }

    let mut builder = reqwest::Client::builder()
        .timeout(HTTP_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("Gantry/0.1 MetaDefenderCore-Orchestrator");
    builder = builder.resolve_to_addrs(host, &addrs);
    let client = builder.build()?;
    Ok((client, all_local_or_private))
}

async fn read_json_bounded(resp: reqwest::Response) -> anyhow::Result<Value> {
    if let Some(cl) = resp.content_length() {
        if cl > MAX_HTTP_RESPONSE_BYTES as u64 {
            bail!("MetaDefender Core response exceeded {MAX_HTTP_RESPONSE_BYTES} byte limit");
        }
    }
    let bytes = resp.bytes().await?;
    if bytes.len() > MAX_HTTP_RESPONSE_BYTES {
        bail!("MetaDefender Core response body exceeded {MAX_HTTP_RESPONSE_BYTES} byte limit");
    }
    let val: Value = serde_json::from_slice(&bytes)?;
    Ok(val)
}

/// Probe on-premises MetaDefender Core `/stat/engines` to report engine pool availability and
/// definition freshness across all configured commercial AV engines.
pub async fn check_metadefender_core_health(
    base_url: &str,
    api_key: Option<&str>,
    fail_closed: bool,
    min_consensus: u32,
) -> MetaDefenderCoreHealthSnapshot {
    let trimmed = base_url.trim().trim_end_matches('/').to_string();
    let (client, _) = match build_validated_client(&trimmed).await {
        Ok(res) => res,
        Err(err) => {
            return MetaDefenderCoreHealthSnapshot {
                configured: true,
                endpoint: Some(trimmed),
                reachable: false,
                fail_closed,
                min_consensus,
                total_engines: 0,
                active_engines: 0,
                inactive_engines: 0,
                oldest_def_time: None,
                newest_def_time: None,
                engines: Vec::new(),
                error: Some(err.to_string()),
            };
        }
    };

    let url = format!("{trimmed}/stat/engines");
    let mut req_builder = client.get(&url).header(ACCEPT, "application/json");
    if let Some(k) = api_key.map(str::trim).filter(|s| !s.is_empty()) {
        req_builder = req_builder.header("apikey", k);
    }

    let resp = match req_builder.send().await {
        Ok(r) => r,
        Err(err) => {
            return MetaDefenderCoreHealthSnapshot {
                configured: true,
                endpoint: Some(trimmed),
                reachable: false,
                fail_closed,
                min_consensus,
                total_engines: 0,
                active_engines: 0,
                inactive_engines: 0,
                oldest_def_time: None,
                newest_def_time: None,
                engines: Vec::new(),
                error: Some(err.to_string()),
            };
        }
    };

    if !resp.status().is_success() {
        return MetaDefenderCoreHealthSnapshot {
            configured: true,
            endpoint: Some(trimmed),
            reachable: false,
            fail_closed,
            min_consensus,
            total_engines: 0,
            active_engines: 0,
            inactive_engines: 0,
            oldest_def_time: None,
            newest_def_time: None,
            engines: Vec::new(),
            error: Some(format!("HTTP {}", resp.status().as_u16())),
        };
    }

    let body = match read_json_bounded(resp).await {
        Ok(v) => v,
        Err(err) => {
            return MetaDefenderCoreHealthSnapshot {
                configured: true,
                endpoint: Some(trimmed),
                reachable: false,
                fail_closed,
                min_consensus,
                total_engines: 0,
                active_engines: 0,
                inactive_engines: 0,
                oldest_def_time: None,
                newest_def_time: None,
                engines: Vec::new(),
                error: Some(err.to_string()),
            };
        }
    };

    let arr = body
        .as_array()
        .or_else(|| body.get("engines").and_then(Value::as_array));

    let mut engines = Vec::new();
    let mut def_times: Vec<String> = Vec::new();
    if let Some(items) = arr {
        for item in items.iter().take(MAX_ENGINE_ROWS) {
            let name = item
                .get("eng_name")
                .or_else(|| item.get("engine_name"))
                .or_else(|| item.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_string();
            let active = item
                .get("active")
                .and_then(Value::as_bool)
                .unwrap_or_else(|| {
                    item.get("state")
                        .and_then(Value::as_str)
                        .map(|s| s.eq_ignore_ascii_case("active") || s.eq_ignore_ascii_case("ok"))
                        .unwrap_or(true)
                });
            let def_time = item
                .get("def_time")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            if let Some(ref dt) = def_time {
                def_times.push(dt.clone());
            }
            let state = item
                .get("state")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            engines.push(MetaDefenderCoreEngineInfo {
                engine_name: name,
                active,
                def_time,
                state,
            });
        }
    }

    def_times.sort();
    let total_engines = engines.len();
    let active_engines = engines.iter().filter(|e| e.active).count();
    let inactive_engines = total_engines.saturating_sub(active_engines);

    MetaDefenderCoreHealthSnapshot {
        configured: true,
        endpoint: Some(trimmed),
        reachable: true,
        fail_closed,
        min_consensus,
        total_engines,
        active_engines,
        inactive_engines,
        oldest_def_time: def_times.first().cloned(),
        newest_def_time: def_times.last().cloned(),
        engines,
        error: None,
    }
}

/// Core Antivirus service orchestrating an on-premises OPSWAT MetaDefender Core v4 appliance
/// (`POST /file` + `GET /file/{data_id}`) with multi-engine consensus quorum and fail-closed mode.
#[derive(Debug, Default, Clone)]
pub struct MetaDefenderCoreService {
    base_url: Option<String>,
    api_key: Option<String>,
    workflow_rule: Option<String>,
    min_consensus: Option<u32>,
    fail_closed: Option<bool>,
}

impl MetaDefenderCoreService {
    pub fn new() -> Self {
        Self::default()
    }

    /// Create an explicitly configured `MetaDefenderCoreService` (useful for static config & tests).
    pub fn with_config(
        base_url: impl Into<String>,
        api_key: Option<String>,
        workflow_rule: Option<String>,
        min_consensus: u32,
        fail_closed: bool,
    ) -> Self {
        Self {
            base_url: Some(base_url.into()),
            api_key,
            workflow_rule,
            min_consensus: Some(min_consensus.max(1)),
            fail_closed: Some(fail_closed),
        }
    }

    fn resolve_base_url(&self) -> Option<String> {
        if let Some(ref u) = self.base_url {
            let trimmed = u.trim().trim_end_matches('/');
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        non_empty_env(&["GANTRY_METADEFENDER_CORE_URL"])
            .map(|u| u.trim_end_matches('/').to_string())
    }

    fn resolve_api_key(&self) -> Option<String> {
        if let Some(ref k) = self.api_key {
            let trimmed = k.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        non_empty_env(&["GANTRY_METADEFENDER_CORE_API_KEY"])
    }

    fn resolve_rule(&self, req: &ServiceRequest) -> Option<String> {
        if let Some(ref r) = self.workflow_rule {
            if !r.trim().is_empty() {
                return Some(r.trim().to_string());
            }
        }
        if let Some(r) = non_empty_env(&["GANTRY_METADEFENDER_CORE_RULE"]) {
            return Some(r);
        }
        req.param_str("rule")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    }

    fn resolve_min_consensus(&self, req: &ServiceRequest) -> u32 {
        if let Some(m) = self.min_consensus {
            return m.max(1);
        }
        if let Some(raw) = non_empty_env(&["GANTRY_METADEFENDER_CORE_MIN_CONSENSUS"]) {
            if let Ok(parsed) = raw.parse::<u32>() {
                return parsed.max(1);
            }
        }
        req.service_params
            .get("min_consensus")
            .and_then(|v| {
                v.as_u64()
                    .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
            })
            .map(|n| (n.min(u32::MAX as u64) as u32).max(1))
            .unwrap_or(1)
    }

    fn resolve_fail_closed(&self, req: &ServiceRequest) -> bool {
        if let Some(fc) = self.fail_closed {
            return fc;
        }
        if let Some(fc) = env_bool("GANTRY_METADEFENDER_CORE_FAIL_CLOSED") {
            return fc;
        }
        req.param_bool("fail_closed", false)
    }
}

fn fail_closed_output(endpoint: &str, reason: &str) -> ServiceOutput {
    let mut out = ResultBuilder::new();
    let mut kv = BTreeMap::new();
    kv.insert("engine", serde_json::json!("MetaDefenderCore"));
    kv.insert("endpoint", serde_json::json!(endpoint));
    kv.insert("verdict", serde_json::json!("UNAVAILABLE_FAIL_CLOSED"));
    kv.insert("error", serde_json::json!(reason));

    let mut sigs = BTreeMap::new();
    sigs.insert("metadefender_core.unavailable".to_string(), 1);

    let sec = SectionBuilder::new("MetaDefender Core Fail-Closed: Multi-AV Unavailable")
        .key_value(&kv)
        .heuristic(section_heuristic(
            "MDCORE-3",
            "MetaDefender Core Multi-AV Unavailable (Fail-Closed)",
            1000,
            &[],
            sigs,
            format!("MetaDefender Core at '{endpoint}' failed while fail_closed mode is enabled: {reason}"),
        ));
    out.add_section(sec);
    out.build()
}

#[async_trait]
impl GantryService for MetaDefenderCoreService {
    fn spec(&self) -> ServiceSpec {
        service_spec(
            SERVICE_NAME,
            SERVICE_VERSION,
            "On-premises OPSWAT MetaDefender Core v4 multi-AV orchestrator with configurable consensus quorum and fail-closed enforcement.",
            "Antivirus",
            ServiceStage::Core,
            ".*",
            Some("empty"),
            45,
            true,
            vec![
                param_def("rule", ServiceParamType::Str, serde_json::json!("")),
                param_def("min_consensus", ServiceParamType::Int, serde_json::json!(1)),
                param_def(
                    "fail_closed",
                    ServiceParamType::Bool,
                    serde_json::json!(false),
                ),
            ],
            vec![
                heuristic_def(
                    SERVICE_NAME,
                    "MDCORE-1",
                    "MetaDefender Core Multi-AV Consensus Detection",
                    "On-premises MetaDefender Core met or exceeded the configured multi-AV detection quorum.",
                    ".*",
                    1000,
                    Some(1000),
                    &["T1204"],
                ),
                heuristic_def(
                    SERVICE_NAME,
                    "MDCORE-2",
                    "MetaDefender Core Sub-Quorum AV Detection",
                    "One or more MetaDefender Core AV engines flagged the file below the blocking quorum threshold.",
                    ".*",
                    350,
                    Some(350),
                    &["T1204"],
                ),
                heuristic_def(
                    SERVICE_NAME,
                    "MDCORE-3",
                    "MetaDefender Core Multi-AV Unavailable (Fail-Closed)",
                    "On-premises MetaDefender Core was unreachable, timed out, or returned a scan error while fail_closed enforcement is active.",
                    ".*",
                    1000,
                    Some(1000),
                    &[],
                ),
            ],
        )
    }

    async fn execute(&self, req: &ServiceRequest) -> anyhow::Result<ServiceOutput> {
        if req.file_bytes.is_empty() {
            return Ok(ServiceOutput::default());
        }
        let Some(base_url) = self.resolve_base_url() else {
            return Ok(ServiceOutput::default());
        };
        let fail_closed = self.resolve_fail_closed(req);
        let min_consensus = self.resolve_min_consensus(req);

        let (client, is_local_or_private) = match build_validated_client(&base_url).await {
            Ok(res) => res,
            Err(err) => {
                if err.to_string().contains("SSRF") {
                    return Err(err);
                }
                if fail_closed {
                    return Ok(fail_closed_output(&base_url, &err.to_string()));
                }
                tracing::debug!(endpoint = %base_url, error = %err, "MetaDefender Core unreachable; skipping");
                return Ok(ServiceOutput::default());
            }
        };

        // Never send TLP:RED / PROTECTED+ files to a public non-private MetaDefender endpoint.
        if !is_local_or_private && is_tlp_red(&req.file_info.classification) {
            let mut out = ResultBuilder::new();
            let sec = SectionBuilder::new(
                "MetaDefender Core: Outbound Scan Blocked (TLP:RED / PROTECTED+ Guardrail)",
            )
            .text(format!(
                "Skipped non-private MetaDefender Core endpoint '{base_url}' because classification '{}' is restricted.",
                req.file_info.classification
            ));
            out.add_section(sec);
            return Ok(out.build());
        }

        let api_key = self.resolve_api_key();
        let rule = self.resolve_rule(req);

        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        if let Some(ref k) = api_key {
            if let Ok(hv) = HeaderValue::from_str(k) {
                headers.insert("apikey", hv);
            }
        }
        if let Some(ref r) = rule {
            if let Ok(hv) = HeaderValue::from_str(r) {
                headers.insert("rule", hv);
            }
        }
        let safe_fname: String = req
            .file_name
            .chars()
            .filter(|c| c.is_ascii_graphic() && !matches!(c, '\r' | '\n' | '"'))
            .take(128)
            .collect();
        if !safe_fname.is_empty() {
            if let Ok(hv) = HeaderValue::from_str(&safe_fname) {
                headers.insert("filename", hv);
            }
        }

        // Step 1: Submit file bytes via POST /file
        let submit_url = format!("{base_url}/file");
        let submit_resp = match client
            .post(&submit_url)
            .headers(headers.clone())
            .body(req.file_bytes.as_ref().clone())
            .send()
            .await
        {
            Ok(r) => r,
            Err(err) => {
                if fail_closed {
                    return Ok(fail_closed_output(&base_url, &err.to_string()));
                }
                tracing::debug!(endpoint = %base_url, error = %err, "MetaDefender Core POST /file failed");
                return Ok(ServiceOutput::default());
            }
        };

        if !submit_resp.status().is_success() {
            let status_code = submit_resp.status().as_u16();
            if fail_closed {
                return Ok(fail_closed_output(
                    &base_url,
                    &format!("POST /file returned HTTP {status_code}"),
                ));
            }
            return Ok(ServiceOutput::default());
        }

        let submit_json = match read_json_bounded(submit_resp).await {
            Ok(v) => v,
            Err(err) => {
                if fail_closed {
                    return Ok(fail_closed_output(&base_url, &err.to_string()));
                }
                return Ok(ServiceOutput::default());
            }
        };

        let Some(data_id) = submit_json
            .get("data_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| {
                !s.is_empty()
                    && s.len() <= 128
                    && s.chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
            })
        else {
            if fail_closed {
                return Ok(fail_closed_output(
                    &base_url,
                    "MetaDefender Core POST /file response missing valid data_id",
                ));
            }
            return Ok(ServiceOutput::default());
        };

        // Step 2: Poll GET /file/{data_id} until progress_percentage == 100
        let poll_url = format!("{base_url}/file/{data_id}");
        let mut final_body: Option<Value> = None;
        for attempt in 0..MAX_POLL_ATTEMPTS {
            let mut poll_req = client.get(&poll_url).header(ACCEPT, "application/json");
            if let Some(ref k) = api_key {
                poll_req = poll_req.header("apikey", k);
            }
            let poll_resp = match poll_req.send().await {
                Ok(r) => r,
                Err(err) => {
                    if fail_closed {
                        return Ok(fail_closed_output(&base_url, &err.to_string()));
                    }
                    return Ok(ServiceOutput::default());
                }
            };
            if !poll_resp.status().is_success() {
                if fail_closed {
                    return Ok(fail_closed_output(
                        &base_url,
                        &format!(
                            "GET /file/{data_id} returned HTTP {}",
                            poll_resp.status().as_u16()
                        ),
                    ));
                }
                return Ok(ServiceOutput::default());
            }
            let body = match read_json_bounded(poll_resp).await {
                Ok(v) => v,
                Err(err) => {
                    if fail_closed {
                        return Ok(fail_closed_output(&base_url, &err.to_string()));
                    }
                    return Ok(ServiceOutput::default());
                }
            };
            let pct = body
                .get("scan_results")
                .and_then(|sr| sr.get("progress_percentage"))
                .and_then(Value::as_u64)
                .unwrap_or(100);
            if pct >= 100 {
                final_body = Some(body);
                break;
            }
            if attempt + 1 < MAX_POLL_ATTEMPTS {
                tokio::time::sleep(POLL_INTERVAL).await;
            }
        }

        let Some(body) = final_body else {
            if fail_closed {
                return Ok(fail_closed_output(
                    &base_url,
                    "Timed out waiting for MetaDefender Core scan completion",
                ));
            }
            return Ok(ServiceOutput::default());
        };

        let Some(scan_results) = body.get("scan_results") else {
            if fail_closed {
                return Ok(fail_closed_output(
                    &base_url,
                    "MetaDefender Core response missing scan_results",
                ));
            }
            return Ok(ServiceOutput::default());
        };

        let total_avs = scan_results
            .get("total_avs")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let mut detected_count = scan_results
            .get("total_detected_avs")
            .and_then(Value::as_u64)
            .unwrap_or(0);

        let mut hits: Vec<MetaDefenderCoreEngineHit> = Vec::new();
        let mut sigs: BTreeMap<String, u32> = BTreeMap::new();
        let mut virus_tags: Vec<String> = Vec::new();

        if let Some(details) = scan_results.get("scan_details").and_then(Value::as_object) {
            for (engine, info) in details {
                if hits.len() >= MAX_ENGINE_ROWS {
                    break;
                }
                let code = info
                    .get("scan_result_i")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                // MetaDefender Core scan_result_i: 1 = Infected, 2 = Suspicious
                if code == 1 || code == 2 {
                    let threat = info
                        .get("threat_found")
                        .and_then(Value::as_str)
                        .unwrap_or("Detected")
                        .trim()
                        .to_string();
                    let def_time = info
                        .get("def_time")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let tag = format!("{engine}.{threat}");
                    sigs.insert(tag.clone(), 1);
                    virus_tags.push(tag);
                    hits.push(MetaDefenderCoreEngineHit {
                        engine: engine.clone(),
                        threat_found: threat,
                        scan_result_i: code,
                        def_time,
                    });
                }
            }
        }

        if detected_count == 0 && !hits.is_empty() {
            detected_count = hits.len() as u64;
        }

        // 0 is "no threat found" and 7 "skipped, allowlisted". Every other result with no detection
        // (failed, not scanned, unknown, archive limits exceeded) means there is no verdict.
        let overall = scan_results
            .get("scan_all_result_i")
            .and_then(Value::as_i64);
        if detected_count == 0 && matches!(overall, Some(1 | 2 | 4 | 6 | 8)) {
            detected_count = 1;
        }
        if detected_count == 0 && (total_avs == 0 || !matches!(overall, None | Some(0 | 7))) {
            let label = scan_results
                .get("scan_all_result_a")
                .and_then(Value::as_str)
                .unwrap_or("no engine results");
            let reason = format!("scan gave no verdict: {label} ({total_avs} engines)");
            if fail_closed {
                return Ok(fail_closed_output(&base_url, &reason));
            }
            return Err(anyhow::anyhow!("MetaDefender Core {reason}"));
        }

        let mut out = ResultBuilder::new();
        if detected_count == 0 {
            let mut kv = BTreeMap::new();
            kv.insert("engine", serde_json::json!("MetaDefenderCore"));
            kv.insert("data_id", serde_json::json!(data_id));
            kv.insert("total_avs", serde_json::json!(total_avs));
            kv.insert("total_detected_avs", serde_json::json!(0));
            kv.insert("min_consensus", serde_json::json!(min_consensus));
            kv.insert("verdict", serde_json::json!("CLEAN"));
            let sec = SectionBuilder::new(format!(
                "MetaDefender Core Multi-AV: Clean (0 / {total_avs} engines)"
            ))
            .key_value(&kv);
            out.add_section(sec);
            return Ok(out.build());
        }

        let mut sec = SectionBuilder::new(format!(
            "MetaDefender Core Multi-AV Detections ({detected_count} / {total_avs} engines; quorum >= {min_consensus})"
        ))
        .table(&hits);
        for t in virus_tags {
            sec = sec.tag("av.virus_name", t);
        }

        if detected_count >= min_consensus as u64 {
            sec = sec.heuristic(section_heuristic(
                "MDCORE-1",
                "MetaDefender Core Multi-AV Consensus Detection",
                1000,
                &["T1204"],
                sigs,
                format!(
                    "MetaDefender Core flagged this file across {detected_count}/{total_avs} AV engines (quorum >= {min_consensus})."
                ),
            ));
        } else {
            sec = sec.heuristic(section_heuristic(
                "MDCORE-2",
                "MetaDefender Core Sub-Quorum AV Detection",
                350,
                &["T1204"],
                sigs,
                format!(
                    "MetaDefender Core flagged this file across {detected_count}/{total_avs} AV engines (below blocking quorum {min_consensus})."
                ),
            ));
        }

        out.add_section(sec);
        Ok(out.build())
    }
}
