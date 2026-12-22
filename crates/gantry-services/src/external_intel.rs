use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{anyhow, bail};
use async_trait::async_trait;
use gantry_markings::ClassificationEngine;
use gantry_models::{ServiceParamType, ServiceSpec, ServiceStage};
use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, AUTHORIZATION};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::sdk::{
    heuristic_def, param_def, section_heuristic, service_spec, GantryService, ResultBuilder,
    SectionBuilder, ServiceOutput, ServiceRequest,
};

const HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HTTP_RESPONSE_BYTES: usize = 10 * 1024 * 1024;
const MAX_PROCESS_TREE_DEPTH: usize = 64;
const MAX_PROCESS_TREE_NODES: usize = 512;
const MAX_PROCESS_TAGS: usize = 200;
const MAX_CAPE_SIGNATURES: usize = 500;
const MAX_CAPE_ATTACK_IDS: usize = 200;
const MAX_CAPE_CONFIGS: usize = 100;
const MAX_AV_HIT_ROWS: usize = 256;
/// Classification level threshold (`TLP:AMBER+STRICT` = 125, `TLP:RED` = 130) at or above
/// which outbound transmission to external services is forbidden under FIRST TLP 2.0.
const OUTBOUND_BLOCK_LEVEL: i32 = 125;
/// Classification level threshold (`PROTECTED` = 120, `SECRET` = 130, `TOP SECRET` = 140) at or
/// above which outbound transmission to external services is forbidden under AU PSPF/ISM.
const PSPF_OUTBOUND_BLOCK_LEVEL: i32 = 120;

fn is_pspf_engine(engine: &ClassificationEngine) -> bool {
    engine.unrestricted().eq_ignore_ascii_case("OFFICIAL") || engine.parts("PROTECTED").is_ok()
}

fn is_pspf_preset_active() -> bool {
    std::env::var("GANTRY_CLASSIFICATION_PRESET")
        .ok()
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "au_pspf_ism" | "au-pspf-ism" | "pspf" | "ism" | "au"
            )
        })
        .unwrap_or(false)
}

/// Evaluate whether `classification` is restricted for outbound egress under the provided
/// [`ClassificationEngine`].
///
/// - Under AU PSPF/ISM engines: blocks `PROTECTED` (`>= 120`, including unnormalized `TLP:AMBER`),
///   `SECRET`, `TOP SECRET`, and any marking with required caveats or dissemination groups.
/// - Under FIRST TLP 2.0 engines: blocks `TLP:AMBER+STRICT` (`>= 125`), `TLP:RED`, and any marking
///   with required caveats or dissemination groups.
/// - Empty or unparseable classifications always fail closed (`true`).
pub fn is_restricted_for_egress(classification: &str, engine: &ClassificationEngine) -> bool {
    if classification.trim().is_empty() {
        return true;
    }
    let threshold = if is_pspf_engine(engine) {
        PSPF_OUTBOUND_BLOCK_LEVEL
    } else {
        OUTBOUND_BLOCK_LEVEL
    };
    match engine.parts(classification) {
        Ok(parts) => gantry_markings::parts_restricted_for_egress(&parts, threshold),
        Err(_) => true,
    }
}

/// The built-in TLP 2.0 and AU PSPF/ISM engines, in that order.
pub(crate) fn builtin_marking_engines(
) -> (&'static ClassificationEngine, &'static ClassificationEngine) {
    static TLP_ENGINE: OnceLock<ClassificationEngine> = OnceLock::new();
    static PSPF_ENGINE: OnceLock<ClassificationEngine> = OnceLock::new();
    let tlp = TLP_ENGINE.get_or_init(ClassificationEngine::default);
    let pspf = PSPF_ENGINE.get_or_init(|| {
        ClassificationEngine::new(gantry_markings::au_pspf_ism_config())
            .expect("built-in AU PSPF/ISM config must be valid")
    });
    (tlp, pspf)
}

/// Returns `true` when the classification is restricted for outbound transmission:
/// - Evaluates against AU PSPF/ISM first when `GANTRY_CLASSIFICATION_PRESET` selects AU PSPF/ISM
///   (so unnormalized `TLP:AMBER` maps to `PROTECTED` level 120 and is blocked).
/// - Under TLP 2.0: blocks `TLP:AMBER+STRICT` (`>= 125`), `TLP:RED`, and any caveat/group.
/// - Under AU PSPF/ISM (including fallback when TLP preset is active): blocks `PROTECTED`
///   (`>= 120`), `SECRET`, `TOP SECRET`, or any marking with required caveats (`CABINET`,
///   `LEGAL PRIVILEGE`, `PERSONAL PRIVACY`) or dissemination groups (`AUSTEO`, `AGAO`, `REL FVEY`).
/// - Empty or unparseable classifications always fail closed (`true`).
pub fn is_tlp_red(classification: &str) -> bool {
    if classification.trim().is_empty() {
        return true;
    }
    let (tlp, pspf) = builtin_marking_engines();

    if is_pspf_preset_active() {
        if pspf.parts(classification).is_ok() {
            return is_restricted_for_egress(classification, pspf);
        }
        if tlp.parts(classification).is_ok() {
            return is_restricted_for_egress(classification, tlp);
        }
        return true;
    }

    if tlp.parts(classification).is_ok() {
        return is_restricted_for_egress(classification, tlp);
    }
    if pspf.parts(classification).is_ok() {
        return is_restricted_for_egress(classification, pspf);
    }
    true
}

fn tlp_red_blocked_output(service_name: &str, classification: &str) -> ServiceOutput {
    let mut out = ResultBuilder::new();
    let sec = SectionBuilder::new(format!(
        "{service_name}: Outbound Lookup Blocked (TLP:RED / TLP:AMBER+STRICT Guardrail)"
    ))
    .text(format!(
        "Skipped outbound request because file classification '{classification}' is restricted (>= TLP:AMBER+STRICT) or unparseable."
    ));
    out.add_section(sec);
    out.build()
}

pub(crate) fn is_blocked_metadata_hostname(host_clean: &str) -> bool {
    matches!(
        host_clean,
        "metadata"
            | "instance-data"
            | "169.254.169.254"
            | "metadata.google.internal"
            | "metadata.goog"
            | "100.100.100.200"
            | "fd00:ec2::254"
    ) || host_clean.ends_with(".metadata.google.internal")
        || host_clean.ends_with(".metadata.goog")
}

/// Returns `true` if `ip` belongs to cloud metadata, link-local, CGNAT, ULA, IPv4-mapped IPv6,
/// multicast, documentation, unspecified, broadcast, or other RFC 6890 special-purpose ranges
/// (excluding loopback and RFC 1918 private LAN addresses).
pub(crate) fn is_blocked_metadata_or_link_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _d] = v4.octets();
            // 0.0.0.0/8 ("This host on this network")
            if a == 0 {
                return true;
            }
            // 100.64.0.0/10 (CGNAT / Shared Address Space, includes Alibaba metadata 100.100.100.200)
            if a == 100 && (b & 0xC0) == 64 {
                return true;
            }
            // 169.254.0.0/16 (Link-local, includes AWS/GCP/Azure metadata 169.254.169.254)
            if v4.is_link_local() || v4 == Ipv4Addr::new(169, 254, 169, 254) {
                return true;
            }
            // 192.0.0.0/24 (IETF Protocol Assignments), 192.0.2.0/24 (TEST-NET-1), 192.88.99.0/24 (6to4 relay)
            if a == 192 && ((b == 0 && (c == 0 || c == 2)) || (b == 88 && c == 99)) {
                return true;
            }
            // 198.18.0.0/15 (Benchmarking), 198.51.100.0/24 (TEST-NET-2)
            if a == 198 && ((b == 18 || b == 19) || (b == 51 && c == 100)) {
                return true;
            }
            // 203.0.113.0/24 (TEST-NET-3)
            if a == 203 && b == 0 && c == 113 {
                return true;
            }
            // 224.0.0.0/4 (Multicast), 240.0.0.0/4 (Reserved), 255.255.255.255 (Broadcast)
            if a >= 224 || v4.is_broadcast() || v4.is_multicast() {
                return true;
            }
            false
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            // Unspecified ::
            if v6.is_unspecified() {
                return true;
            }
            // IPv4-mapped IPv6 ::ffff:0:0/96 — always block to prevent IPv4 filter bypasses
            if v6.to_ipv4_mapped().is_some() {
                return true;
            }
            // Deprecated IPv4-compatible ::/96 (excluding ::1 loopback)
            if !v6.is_loopback() && segs[0..6] == [0, 0, 0, 0, 0, 0] {
                return true;
            }
            // IPv4-translated ::ffff:0:0:0/96
            if segs[0..5] == [0, 0, 0, 0, 0xffff] && segs[5] == 0 {
                return true;
            }
            // NAT64 well-known 64:ff9b::/96 and local-use 64:ff9b:1::/48
            if segs[0] == 0x0064
                && segs[1] == 0xff9b
                && (segs[2] == 0x0001 || segs[2..6] == [0, 0, 0, 0])
            {
                return true;
            }
            // Discard-Only 100::/64
            if segs[0] == 0x0100 && segs[1..4] == [0, 0, 0] {
                return true;
            }
            // Teredo 2001::/32, Benchmarking 2001:2::/48, Documentation 2001:db8::/32
            if segs[0] == 0x2001
                && (segs[1] == 0x0000 || segs[1] == 0x0db8 || (segs[1] == 0x0002 && segs[2] == 0))
            {
                return true;
            }
            // Unique Local Address fc00::/7 (includes AWS IPv6 metadata fd00:ec2::254)
            if (segs[0] & 0xfe00) == 0xfc00
                || v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
            {
                return true;
            }
            // Link-Local Unicast fe80::/10
            if (segs[0] & 0xffc0) == 0xfe80 {
                return true;
            }
            // Multicast ff00::/8
            if v6.is_multicast() || (segs[0] & 0xff00) == 0xff00 {
                return true;
            }
            false
        }
    }
}

/// Returns `true` if `ip` is NOT a globally routable public unicast IP (blocks all RFC 6890
/// special-purpose ranges, loopback, RFC 1918 private, link-local, ULA, CGNAT, metadata,
/// multicast, documentation, and IPv4-mapped IPv6).
pub(crate) fn is_non_global_ip(ip: IpAddr) -> bool {
    if is_blocked_metadata_or_link_local_ip(ip) {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

/// Validate that an external service base URL uses `http://` or `https://` and does not
/// target cloud instance metadata, link-local, RFC 1918 private, ULA, CGNAT, IPv4-mapped IPv6,
/// multicast, documentation, or reserved IP ranges.
pub(crate) fn validate_external_url(raw_url: &str) -> anyhow::Result<reqwest::Url> {
    let parsed = reqwest::Url::parse(raw_url)
        .map_err(|e| anyhow!("invalid external service URL '{raw_url}': {e}"))?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => bail!("unsupported URL scheme '{other}' for external service"),
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("external service URL is missing a host"))?;
    let host_clean = host
        .trim_end_matches('.')
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if host_clean.is_empty() {
        bail!("external service URL host is empty");
    }
    if is_blocked_metadata_hostname(&host_clean) {
        bail!("external service URL targets blocked cloud metadata host '{host}'");
    }
    if let Ok(ip) = host_clean.parse::<IpAddr>() {
        if is_blocked_metadata_or_link_local_ip(ip) || (is_non_global_ip(ip) && !ip.is_loopback()) {
            bail!("external service URL targets blocked non-public IP '{ip}'");
        }
    }
    Ok(parsed)
}

/// Build an SSRF-hardened, DNS-pinned `reqwest::Client` with `.no_proxy()` and disabled redirects.
///
/// - When `require_https_and_public` is `true`, requires `https://` and blocks ALL non-global IPs
///   (including loopback literals and `localhost`).
/// - When `require_https_and_public` is `false`, allows explicit loopback IP literals (e.g., local
///   mock servers/proxies) while strictly rejecting any DNS hostname that resolves to a non-global
///   IP (preventing DNS rebinding to loopback, private, link-local, metadata, ULA, CGNAT, or
///   IPv4-mapped IPv6 addresses) and pinning all validated resolved addresses via `resolve_to_addrs`.
pub(crate) async fn build_pinned_http_client(
    base_url: &str,
    timeout: Duration,
    require_https_and_public: bool,
) -> anyhow::Result<reqwest::Client> {
    let parsed = validate_external_url(base_url)?;
    if require_https_and_public && parsed.scheme() != "https" {
        bail!(
            "external endpoint '{}' must use https:// scheme",
            parsed.as_str()
        );
    }

    let raw_host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("external service URL is missing a host"))?;
    let host_clean = raw_host
        .trim_end_matches('.')
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    let port = parsed
        .port_or_known_default()
        .unwrap_or(if parsed.scheme() == "https" { 443 } else { 80 });

    if require_https_and_public && (host_clean == "localhost" || host_clean.ends_with(".localhost"))
    {
        bail!("external endpoint host '{raw_host}' is not permitted");
    }

    let mut builder = reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy();

    if let Ok(ip) = host_clean.parse::<IpAddr>() {
        if require_https_and_public && is_non_global_ip(ip) {
            bail!("external endpoint IP '{ip}' is not a globally routable public address");
        }
        if !require_https_and_public
            && (is_blocked_metadata_or_link_local_ip(ip)
                || (is_non_global_ip(ip) && !ip.is_loopback()))
        {
            bail!("external endpoint IP '{ip}' is blocked by SSRF policy");
        }
    } else {
        let resolved: Vec<SocketAddr> = tokio::time::timeout(
            DNS_LOOKUP_TIMEOUT,
            tokio::net::lookup_host((host_clean.as_str(), port)),
        )
        .await
        .map_err(|_| anyhow!("DNS lookup timed out for external host '{raw_host}'"))?
        .map_err(|e| anyhow!("DNS lookup failed for external host '{raw_host}': {e}"))?
        .collect();

        if resolved.is_empty() {
            bail!("DNS lookup returned no addresses for external host '{raw_host}'");
        }
        for sa in &resolved {
            if is_non_global_ip(sa.ip()) {
                bail!(
                    "external host '{raw_host}' resolved to blocked non-global IP '{}'",
                    sa.ip()
                );
            }
        }
        builder = builder.resolve_to_addrs(raw_host, &resolved);
        if raw_host != host_clean {
            builder = builder.resolve_to_addrs(&host_clean, &resolved);
        }
    }

    Ok(builder.build()?)
}

async fn build_http_client(base_url: &str) -> anyhow::Result<reqwest::Client> {
    build_pinned_http_client(base_url, HTTP_TIMEOUT, false).await
}

async fn read_json_bounded(mut resp: reqwest::Response) -> Option<Value> {
    if let Some(cl) = resp.content_length() {
        if cl > MAX_HTTP_RESPONSE_BYTES as u64 {
            tracing::warn!(
                content_length = cl,
                limit = MAX_HTTP_RESPONSE_BYTES,
                "External intel HTTP response exceeded size cap"
            );
            return None;
        }
    }
    let mut buf = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                if buf.len().saturating_add(chunk.len()) > MAX_HTTP_RESPONSE_BYTES {
                    tracing::warn!(
                        limit = MAX_HTTP_RESPONSE_BYTES,
                        "External intel HTTP response body exceeded size cap while streaming"
                    );
                    return None;
                }
                buf.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(_) => return None,
        }
    }
    serde_json::from_slice(&buf).ok()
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

// ============================================================================
// 1. OPSWAT MetaDefender Cloud v4 Hash Lookup Service
// ============================================================================

const MD_SERVICE_NAME: &str = "MetaDefender";
const MD_SERVICE_VERSION: &str = "0.1.0";
const MD_DEFAULT_BASE_URL: &str = "https://api.metadefender.com";

#[derive(Debug, Serialize)]
struct AvHitRow {
    engine: String,
    threat: String,
    status: String,
    def_time: String,
}

/// Secondary External service querying OPSWAT MetaDefender Cloud v4 by SHA-256 hash.
///
/// Never transmits outbound requests when the file classification contains `TLP:RED`, and
/// returns empty output with zero errors when no API key is configured.
#[derive(Debug, Default, Clone)]
pub struct MetaDefenderService {
    api_key: Option<String>,
    base_url: Option<String>,
}

impl MetaDefenderService {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_config(api_key: impl Into<String>, base_url: impl Into<String>) -> Self {
        Self {
            api_key: Some(api_key.into()),
            base_url: Some(base_url.into()),
        }
    }

    fn resolve_api_key(&self, req: &ServiceRequest) -> Option<String> {
        if let Some(ref k) = self.api_key {
            if !k.trim().is_empty() {
                return Some(k.trim().to_string());
            }
        }
        if let Some(k) =
            non_empty_env(&["GANTRY_METADEFENDER_API_KEY", "GANTRY_METADEFENDER_APIKEY"])
        {
            return Some(k);
        }
        if let Some(k) = req.param_str("api_key") {
            if !k.trim().is_empty() {
                return Some(k.trim().to_string());
            }
        }
        None
    }

    fn has_server_api_key(&self) -> bool {
        self.api_key
            .as_deref()
            .is_some_and(|k| !k.trim().is_empty())
            || non_empty_env(&["GANTRY_METADEFENDER_API_KEY", "GANTRY_METADEFENDER_APIKEY"])
                .is_some()
    }

    fn resolve_base_url(&self, req: &ServiceRequest) -> String {
        if let Some(ref u) = self.base_url {
            if !u.trim().is_empty() {
                return u.trim().trim_end_matches('/').to_string();
            }
        }
        if let Some(u) = non_empty_env(&["GANTRY_METADEFENDER_URL"]) {
            return u.trim_end_matches('/').to_string();
        }
        if !self.has_server_api_key() {
            if let Some(u) = req.param_str("base_url") {
                if !u.trim().is_empty() {
                    return u.trim().trim_end_matches('/').to_string();
                }
            }
        }
        MD_DEFAULT_BASE_URL.to_string()
    }
}

#[async_trait]
impl GantryService for MetaDefenderService {
    fn spec(&self) -> ServiceSpec {
        service_spec(
            MD_SERVICE_NAME,
            MD_SERVICE_VERSION,
            "Queries OPSWAT MetaDefender Cloud v4 for multi-AV hash reputation with TLP:RED export protection.",
            "External",
            ServiceStage::Secondary,
            ".*",
            Some("empty"),
            20,
            false,
            vec![
                param_def("api_key", ServiceParamType::Str, serde_json::json!("")),
                param_def(
                    "base_url",
                    ServiceParamType::Str,
                    serde_json::json!(MD_DEFAULT_BASE_URL),
                ),
            ],
            vec![
                heuristic_def(
                    MD_SERVICE_NAME,
                    "MD-1",
                    "MetaDefender Multi-AV High Consensus (>= 3 engines)",
                    "Three or more antivirus engines in OPSWAT MetaDefender flagged this hash.",
                    ".*",
                    750,
                    Some(750),
                    &["T1204"],
                ),
                heuristic_def(
                    MD_SERVICE_NAME,
                    "MD-2",
                    "MetaDefender Multi-AV Low Consensus (1-2 engines)",
                    "One or two antivirus engines in OPSWAT MetaDefender flagged this hash.",
                    ".*",
                    300,
                    Some(300),
                    &["T1204"],
                ),
            ],
        )
    }

    async fn execute(&self, req: &ServiceRequest) -> anyhow::Result<ServiceOutput> {
        let Some(api_key) = self.resolve_api_key(req) else {
            return Ok(ServiceOutput::default());
        };

        if is_tlp_red(&req.file_info.classification) {
            return Ok(tlp_red_blocked_output(
                MD_SERVICE_NAME,
                &req.file_info.classification,
            ));
        }

        let base_url = self.resolve_base_url(req);
        let client = build_http_client(&base_url).await?;
        let url = format!("{base_url}/v4/hash/{}", req.sha256);

        let resp = match client
            .get(&url)
            .header("apikey", &api_key)
            .header(ACCEPT, "application/json")
            .send()
            .await
        {
            Ok(r) => r,
            Err(err) => {
                tracing::debug!(error = %err, "MetaDefender lookup failed; skipping gracefully");
                return Ok(ServiceOutput::default());
            }
        };

        if !resp.status().is_success() {
            return Ok(ServiceOutput::default());
        }

        let Some(body) = read_json_bounded(resp).await else {
            return Ok(ServiceOutput::default());
        };

        let Some(scan_results) = body.get("scan_results") else {
            return Ok(ServiceOutput::default());
        };

        let total_detected = scan_results
            .get("total_detected_avs")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let total_avs = scan_results
            .get("total_avs")
            .and_then(Value::as_u64)
            .unwrap_or(0);

        let mut rows = Vec::new();
        let mut sigs = BTreeMap::new();
        let mut virus_tags = Vec::new();

        if let Some(details) = scan_results.get("scan_details").and_then(Value::as_object) {
            for (engine, info) in details {
                if rows.len() >= MAX_AV_HIT_ROWS {
                    break;
                }
                let code = info
                    .get("scan_result_i")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                let threat = info
                    .get("threat_found")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                if code == 1 || code == 2 || !threat.is_empty() {
                    let threat_label = if threat.is_empty() {
                        if code == 2 {
                            "Suspicious"
                        } else {
                            "Infected"
                        }
                    } else {
                        threat
                    };
                    let def_time = info
                        .get("def_time")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let status = if code == 2 { "suspicious" } else { "infected" };
                    rows.push(AvHitRow {
                        engine: engine.clone(),
                        threat: threat_label.to_string(),
                        status: status.to_string(),
                        def_time,
                    });
                    let tag_val = format!("{engine}.{threat_label}");
                    sigs.insert(tag_val.clone(), 1);
                    virus_tags.push(tag_val);
                }
            }
        }

        let effective_detected = total_detected.max(rows.len() as u64);
        if effective_detected == 0 && rows.is_empty() {
            return Ok(ServiceOutput::default());
        }

        let mut out = ResultBuilder::new();
        let mut table_sec = SectionBuilder::new(format!(
            "MetaDefender Multi-AV Results ({effective_detected}/{total_avs} detected)"
        ))
        .table(&rows);

        for t in virus_tags {
            table_sec = table_sec.tag("av.virus_name", t);
        }

        if effective_detected >= 3 {
            table_sec = table_sec.heuristic(section_heuristic(
                "MD-1",
                "MetaDefender Multi-AV High Consensus (>= 3 engines)",
                750,
                &["T1204"],
                sigs,
                format!(
                    "MetaDefender reported {effective_detected} of {total_avs} AV engines flagging this hash."
                ),
            ));
        } else if effective_detected >= 1 {
            table_sec = table_sec.heuristic(section_heuristic(
                "MD-2",
                "MetaDefender Multi-AV Low Consensus (1-2 engines)",
                300,
                &["T1204"],
                sigs,
                format!(
                    "MetaDefender reported {effective_detected} of {total_avs} AV engines flagging this hash."
                ),
            ));
        }

        out.add_section(table_sec);
        Ok(out.build())
    }
}

// ============================================================================
// 2. VirusTotal v3 Hash Lookup Service
// ============================================================================

const VT_SERVICE_NAME: &str = "VirusTotal";
const VT_SERVICE_VERSION: &str = "0.1.0";
const VT_DEFAULT_BASE_URL: &str = "https://www.virustotal.com";

/// Secondary External service querying VirusTotal v3 by SHA-256 hash.
///
/// Enforces the TLP:RED guardrail and returns empty output with zero errors when unconfigured.
#[derive(Debug, Default, Clone)]
pub struct VirusTotalService {
    api_key: Option<String>,
    base_url: Option<String>,
}

impl VirusTotalService {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_config(api_key: impl Into<String>, base_url: impl Into<String>) -> Self {
        Self {
            api_key: Some(api_key.into()),
            base_url: Some(base_url.into()),
        }
    }

    fn resolve_api_key(&self, req: &ServiceRequest) -> Option<String> {
        if let Some(ref k) = self.api_key {
            if !k.trim().is_empty() {
                return Some(k.trim().to_string());
            }
        }
        if let Some(k) = non_empty_env(&["GANTRY_VT_API_KEY", "GANTRY_VT_APIKEY"]) {
            return Some(k);
        }
        if let Some(k) = req.param_str("api_key") {
            if !k.trim().is_empty() {
                return Some(k.trim().to_string());
            }
        }
        None
    }

    fn has_server_api_key(&self) -> bool {
        self.api_key
            .as_deref()
            .is_some_and(|k| !k.trim().is_empty())
            || non_empty_env(&["GANTRY_VT_API_KEY", "GANTRY_VT_APIKEY"]).is_some()
    }

    fn resolve_base_url(&self, req: &ServiceRequest) -> String {
        if let Some(ref u) = self.base_url {
            if !u.trim().is_empty() {
                return u.trim().trim_end_matches('/').to_string();
            }
        }
        if let Some(u) = non_empty_env(&["GANTRY_VT_URL"]) {
            return u.trim_end_matches('/').to_string();
        }
        if !self.has_server_api_key() {
            if let Some(u) = req.param_str("base_url") {
                if !u.trim().is_empty() {
                    return u.trim().trim_end_matches('/').to_string();
                }
            }
        }
        VT_DEFAULT_BASE_URL.to_string()
    }
}

#[async_trait]
impl GantryService for VirusTotalService {
    fn spec(&self) -> ServiceSpec {
        service_spec(
            VT_SERVICE_NAME,
            VT_SERVICE_VERSION,
            "Queries VirusTotal v3 for file hash reputation and multi-engine detections with TLP:RED protection.",
            "External",
            ServiceStage::Secondary,
            ".*",
            Some("empty"),
            20,
            false,
            vec![
                param_def("api_key", ServiceParamType::Str, serde_json::json!("")),
                param_def(
                    "base_url",
                    ServiceParamType::Str,
                    serde_json::json!(VT_DEFAULT_BASE_URL),
                ),
            ],
            vec![
                heuristic_def(
                    VT_SERVICE_NAME,
                    "VT-1",
                    "VirusTotal High Malicious Consensus (>= 3 engines)",
                    "Three or more VirusTotal engines classified this hash as malicious.",
                    ".*",
                    750,
                    Some(750),
                    &["T1204"],
                ),
                heuristic_def(
                    VT_SERVICE_NAME,
                    "VT-2",
                    "VirusTotal Low Malicious Consensus (1-2 engines)",
                    "One or two VirusTotal engines classified this hash as malicious.",
                    ".*",
                    300,
                    Some(300),
                    &["T1204"],
                ),
            ],
        )
    }

    async fn execute(&self, req: &ServiceRequest) -> anyhow::Result<ServiceOutput> {
        let Some(api_key) = self.resolve_api_key(req) else {
            return Ok(ServiceOutput::default());
        };

        if is_tlp_red(&req.file_info.classification) {
            return Ok(tlp_red_blocked_output(
                VT_SERVICE_NAME,
                &req.file_info.classification,
            ));
        }

        let base_url = self.resolve_base_url(req);
        let client = build_http_client(&base_url).await?;
        let url = format!("{base_url}/api/v3/files/{}", req.sha256);

        let resp = match client
            .get(&url)
            .header("x-apikey", &api_key)
            .header(ACCEPT, "application/json")
            .send()
            .await
        {
            Ok(r) => r,
            Err(err) => {
                tracing::debug!(error = %err, "VirusTotal lookup failed; skipping gracefully");
                return Ok(ServiceOutput::default());
            }
        };

        if !resp.status().is_success() {
            return Ok(ServiceOutput::default());
        }

        let Some(body) = read_json_bounded(resp).await else {
            return Ok(ServiceOutput::default());
        };

        let Some(attrs) = body.get("data").and_then(|d| d.get("attributes")) else {
            return Ok(ServiceOutput::default());
        };

        let stats = attrs.get("last_analysis_stats");
        let malicious = stats
            .and_then(|s| s.get("malicious"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let suspicious = stats
            .and_then(|s| s.get("suspicious"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let undetected = stats
            .and_then(|s| s.get("undetected"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let harmless = stats
            .and_then(|s| s.get("harmless"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let total = malicious + suspicious + undetected + harmless;

        let mut rows = Vec::new();
        let mut sigs = BTreeMap::new();
        let mut virus_tags = Vec::new();

        if let Some(results) = attrs
            .get("last_analysis_results")
            .and_then(Value::as_object)
        {
            for (engine_key, info) in results {
                if rows.len() >= MAX_AV_HIT_ROWS {
                    break;
                }
                let category = info.get("category").and_then(Value::as_str).unwrap_or("");
                if category == "malicious" || category == "suspicious" {
                    let engine_name = info
                        .get("engine_name")
                        .and_then(Value::as_str)
                        .unwrap_or(engine_key);
                    let result = info
                        .get("result")
                        .and_then(Value::as_str)
                        .unwrap_or(category)
                        .trim();
                    let engine_update = info
                        .get("engine_update")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    rows.push(AvHitRow {
                        engine: engine_name.to_string(),
                        threat: result.to_string(),
                        status: category.to_string(),
                        def_time: engine_update,
                    });
                    let tag_val = format!("{engine_name}.{result}");
                    sigs.insert(tag_val.clone(), 1);
                    virus_tags.push(tag_val);
                }
            }
        }

        if malicious == 0 && rows.is_empty() {
            return Ok(ServiceOutput::default());
        }

        let mut out = ResultBuilder::new();
        let mut sec = SectionBuilder::new(format!(
            "VirusTotal Multi-AV Results ({malicious} malicious, {suspicious} suspicious / {total} total)"
        ))
        .table(&rows);

        for t in virus_tags {
            sec = sec.tag("av.virus_name", t);
        }

        if let Some(label) = attrs
            .get("popular_threat_classification")
            .and_then(|p| p.get("suggested_threat_label"))
            .and_then(Value::as_str)
        {
            if !label.trim().is_empty() {
                sec = sec.tag("attribution.family", label.trim().to_string());
            }
        }

        if malicious >= 3 {
            sec = sec.heuristic(section_heuristic(
                "VT-1",
                "VirusTotal High Malicious Consensus (>= 3 engines)",
                750,
                &["T1204"],
                sigs,
                format!("VirusTotal reported {malicious} malicious engine detections."),
            ));
        } else if malicious >= 1 {
            sec = sec.heuristic(section_heuristic(
                "VT-2",
                "VirusTotal Low Malicious Consensus (1-2 engines)",
                300,
                &["T1204"],
                sigs,
                format!("VirusTotal reported {malicious} malicious engine detection(s)."),
            ));
        }

        out.add_section(sec);
        Ok(out.build())
    }
}

// ============================================================================
// 3. CAPEv2 REST API Dynamic Analysis Connector
// ============================================================================

const CAPE_SERVICE_NAME: &str = "CapeSandbox";
const CAPE_SERVICE_VERSION: &str = "0.1.0";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProcessTreeNode {
    process_pid: i64,
    process_name: String,
    command_line: String,
    signatures: BTreeMap<String, i32>,
    children: Vec<ProcessTreeNode>,
}

#[derive(Debug, Serialize)]
struct CapeSignatureRow {
    name: String,
    severity: i64,
    ttps: String,
    description: String,
}

/// Secondary Dynamic Analysis service integrating with a CAPEv2 sandbox via `/apiv2/`.
///
/// Queries existing reports by SHA-256 (and optionally submits files when `submit_on_miss == true`),
/// mapping `malscore`, `signatures` (with MITRE TTPs), `behavior.processes`/`processtree`
/// (`PROCESS_TREE`), and `CAPE.configs` into Gantry sections and heuristics.
#[derive(Debug, Default, Clone)]
pub struct CapeSandboxService {
    url: Option<String>,
    token: Option<String>,
    submit_on_miss: Option<bool>,
}

impl CapeSandboxService {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_config(
        url: impl Into<String>,
        token: Option<String>,
        submit_on_miss: bool,
    ) -> Self {
        Self {
            url: Some(url.into()),
            token,
            submit_on_miss: Some(submit_on_miss),
        }
    }

    fn has_server_token(&self) -> bool {
        self.token.as_deref().is_some_and(|t| !t.trim().is_empty())
            || non_empty_env(&["GANTRY_CAPE_TOKEN"]).is_some()
    }

    fn resolve_url(&self, req: &ServiceRequest) -> Option<String> {
        if let Some(ref u) = self.url {
            if !u.trim().is_empty() {
                return Some(u.trim().trim_end_matches('/').to_string());
            }
        }
        if let Some(u) = non_empty_env(&["GANTRY_CAPE_URL"]) {
            return Some(u.trim_end_matches('/').to_string());
        }
        if !self.has_server_token() {
            if let Some(u) = req.param_str("url") {
                if !u.trim().is_empty() {
                    return Some(u.trim().trim_end_matches('/').to_string());
                }
            }
        }
        None
    }

    fn resolve_token(&self, req: &ServiceRequest) -> Option<String> {
        if let Some(ref t) = self.token {
            if !t.trim().is_empty() {
                return Some(t.trim().to_string());
            }
        }
        if let Some(t) = non_empty_env(&["GANTRY_CAPE_TOKEN"]) {
            return Some(t);
        }
        if let Some(t) = req.param_str("token") {
            if !t.trim().is_empty() {
                return Some(t.trim().to_string());
            }
        }
        None
    }

    fn resolve_submit_on_miss(&self, req: &ServiceRequest) -> bool {
        if let Some(b) = self.submit_on_miss {
            return b;
        }
        req.param_bool("submit_on_miss", false)
    }

    fn auth_headers(token: Option<&str>) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        if let Some(tok) = token {
            if let Ok(val) = HeaderValue::from_str(&format!("Token {tok}")) {
                headers.insert(AUTHORIZATION, val);
            }
        }
        headers
    }
}

fn extract_cape_task_id_from_search(val: &Value) -> Option<u64> {
    let candidates = val
        .get("data")
        .and_then(Value::as_array)
        .or_else(|| val.get("tasks").and_then(Value::as_array))
        .or_else(|| val.as_array())?;

    // Prefer a task with status == "reported"
    for item in candidates {
        let status = item.get("status").and_then(Value::as_str).unwrap_or("");
        if status.eq_ignore_ascii_case("reported") {
            if let Some(id) = item.get("id").and_then(Value::as_u64) {
                return Some(id);
            }
        }
    }
    candidates
        .first()
        .and_then(|item| item.get("id").and_then(Value::as_u64))
}

fn extract_cape_task_id_from_create(val: &Value) -> Option<u64> {
    val.get("data")
        .and_then(|d| d.get("task_ids"))
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(Value::as_u64)
        .or_else(|| {
            val.get("data")
                .and_then(|d| d.get("task_id"))
                .and_then(Value::as_u64)
        })
        .or_else(|| val.get("task_id").and_then(Value::as_u64))
}

fn parse_nested_processtree(items: &[Value]) -> Vec<ProcessTreeNode> {
    let mut nodes: Vec<Option<ProcessTreeNode>> = Vec::new();
    let mut parents: Vec<Option<usize>> = Vec::new();
    let mut stack: Vec<(&Value, Option<usize>, usize)> = Vec::new();

    for item in items.iter().rev() {
        stack.push((item, None, 0));
    }

    while let Some((node, parent_slot, depth)) = stack.pop() {
        if depth > MAX_PROCESS_TREE_DEPTH || nodes.len() >= MAX_PROCESS_TREE_NODES {
            continue;
        }
        let pid = node
            .get("pid")
            .or_else(|| node.get("process_id"))
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let name = node
            .get("name")
            .or_else(|| node.get("process_name"))
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let cmd = node
            .get("command_line")
            .or_else(|| node.get("environ").and_then(|e| e.get("CommandLine")))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        let slot = nodes.len();
        nodes.push(Some(ProcessTreeNode {
            process_pid: pid,
            process_name: name,
            command_line: cmd,
            signatures: BTreeMap::new(),
            children: Vec::new(),
        }));
        parents.push(parent_slot);

        if depth < MAX_PROCESS_TREE_DEPTH {
            if let Some(children) = node.get("children").and_then(Value::as_array) {
                for child in children.iter().rev() {
                    stack.push((child, Some(slot), depth + 1));
                }
            }
        }
    }

    let mut roots = Vec::new();
    for slot in (0..nodes.len()).rev() {
        let Some(mut built) = nodes[slot].take() else {
            continue;
        };
        built.children.reverse();
        if let Some(p_slot) = parents[slot] {
            if let Some(parent) = nodes[p_slot].as_mut() {
                parent.children.push(built);
            }
        } else {
            roots.push(built);
        }
    }
    roots.reverse();
    roots
}

fn build_processtree_from_flat_processes(processes: &[Value]) -> Vec<ProcessTreeNode> {
    #[derive(Clone)]
    struct FlatProc {
        pid: i64,
        ppid: i64,
        name: String,
        cmd: String,
    }

    let flat: Vec<FlatProc> = processes
        .iter()
        .take(MAX_PROCESS_TREE_NODES * 4)
        .map(|p| FlatProc {
            pid: p
                .get("process_id")
                .or_else(|| p.get("pid"))
                .and_then(Value::as_i64)
                .unwrap_or(0),
            ppid: p
                .get("parent_id")
                .or_else(|| p.get("ppid"))
                .and_then(Value::as_i64)
                .unwrap_or(0),
            name: p
                .get("process_name")
                .or_else(|| p.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_string(),
            cmd: p
                .get("command_line")
                .or_else(|| p.get("environ").and_then(|e| e.get("CommandLine")))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        })
        .collect();

    let all_pids: HashSet<i64> = flat.iter().map(|p| p.pid).collect();
    let mut children_map: BTreeMap<i64, Vec<usize>> = BTreeMap::new();
    let mut root_indices = Vec::new();

    for (idx, p) in flat.iter().enumerate() {
        if p.ppid != p.pid && all_pids.contains(&p.ppid) {
            children_map.entry(p.ppid).or_default().push(idx);
        } else {
            root_indices.push(idx);
        }
    }

    let mut nodes: Vec<Option<ProcessTreeNode>> = Vec::new();
    let mut parents: Vec<Option<usize>> = Vec::new();
    let mut visited: HashSet<usize> = HashSet::new();
    let mut stack: Vec<(usize, Option<usize>, usize)> = Vec::new();

    for &r in root_indices.iter().rev() {
        stack.push((r, None, 0));
    }

    while let Some((idx, parent_slot, depth)) = stack.pop() {
        if depth > MAX_PROCESS_TREE_DEPTH || nodes.len() >= MAX_PROCESS_TREE_NODES {
            continue;
        }
        if !visited.insert(idx) {
            continue;
        }
        let p = &flat[idx];
        let slot = nodes.len();
        nodes.push(Some(ProcessTreeNode {
            process_pid: p.pid,
            process_name: p.name.clone(),
            command_line: p.cmd.clone(),
            signatures: BTreeMap::new(),
            children: Vec::new(),
        }));
        parents.push(parent_slot);

        if depth < MAX_PROCESS_TREE_DEPTH {
            if let Some(child_indices) = children_map.get(&p.pid) {
                for &ci in child_indices.iter().rev() {
                    if !visited.contains(&ci) {
                        stack.push((ci, Some(slot), depth + 1));
                    }
                }
            }
        }
    }

    let mut roots = Vec::new();
    for slot in (0..nodes.len()).rev() {
        let Some(mut built) = nodes[slot].take() else {
            continue;
        };
        built.children.reverse();
        if let Some(p_slot) = parents[slot] {
            if let Some(parent) = nodes[p_slot].as_mut() {
                parent.children.push(built);
            }
        } else {
            roots.push(built);
        }
    }
    roots.reverse();
    roots
}

fn collect_process_tags(
    nodes: &[ProcessTreeNode],
    names: &mut Vec<String>,
    cmds: &mut Vec<String>,
) {
    let mut seen_names: HashSet<&str> = HashSet::new();
    let mut seen_cmds: HashSet<&str> = HashSet::new();
    let mut stack: Vec<&ProcessTreeNode> = Vec::new();
    for n in nodes.iter().rev() {
        stack.push(n);
    }

    let mut visited = 0usize;
    while let Some(n) = stack.pop() {
        if visited >= MAX_PROCESS_TREE_NODES {
            break;
        }
        visited += 1;
        if !n.process_name.is_empty()
            && names.len() < MAX_PROCESS_TAGS
            && seen_names.insert(n.process_name.as_str())
        {
            names.push(n.process_name.clone());
        }
        if !n.command_line.is_empty()
            && cmds.len() < MAX_PROCESS_TAGS
            && seen_cmds.insert(n.command_line.as_str())
        {
            cmds.push(n.command_line.clone());
        }
        for child in n.children.iter().rev() {
            stack.push(child);
        }
    }
}

#[async_trait]
impl GantryService for CapeSandboxService {
    fn spec(&self) -> ServiceSpec {
        service_spec(
            CAPE_SERVICE_NAME,
            CAPE_SERVICE_VERSION,
            "Queries or submits files to a CAPEv2 sandbox via REST API v2, mapping malscore, behavioral signatures, process trees, and extracted configs.",
            "Dynamic Analysis",
            ServiceStage::Secondary,
            ".*",
            Some("empty"),
            120,
            false,
            vec![
                param_def("url", ServiceParamType::Str, serde_json::json!("")),
                param_def("token", ServiceParamType::Str, serde_json::json!("")),
                param_def(
                    "submit_on_miss",
                    ServiceParamType::Bool,
                    serde_json::json!(false),
                ),
            ],
            vec![
                heuristic_def(
                    CAPE_SERVICE_NAME,
                    "CAPE-1",
                    "CAPEv2 High Malscore (>= 6.0)",
                    "CAPEv2 dynamic detonation assigned a high malicious score (>= 6.0).",
                    ".*",
                    800,
                    Some(800),
                    &["T1204"],
                ),
                heuristic_def(
                    CAPE_SERVICE_NAME,
                    "CAPE-2",
                    "CAPEv2 Moderate Malscore (>= 3.0)",
                    "CAPEv2 dynamic detonation assigned a suspicious malicious score (>= 3.0).",
                    ".*",
                    350,
                    Some(350),
                    &["T1204"],
                ),
            ],
        )
    }

    async fn execute(&self, req: &ServiceRequest) -> anyhow::Result<ServiceOutput> {
        let Some(base_url) = self.resolve_url(req) else {
            return Ok(ServiceOutput::default());
        };

        if is_tlp_red(&req.file_info.classification) {
            return Ok(tlp_red_blocked_output(
                CAPE_SERVICE_NAME,
                &req.file_info.classification,
            ));
        }

        let token = self.resolve_token(req);
        let submit_on_miss = self.resolve_submit_on_miss(req);
        let client = build_http_client(&base_url).await?;
        let headers = Self::auth_headers(token.as_deref());

        // Step 1: Search existing tasks by SHA-256
        let search_url = format!("{base_url}/apiv2/tasks/search/sha256/{}/", req.sha256);
        let search_resp = match client
            .get(&search_url)
            .headers(headers.clone())
            .send()
            .await
        {
            Ok(r) => r,
            Err(err) => {
                tracing::debug!(error = %err, "CAPEv2 search failed; skipping gracefully");
                return Ok(ServiceOutput::default());
            }
        };

        let task_id = if search_resp.status().is_success() {
            read_json_bounded(search_resp)
                .await
                .and_then(|v| extract_cape_task_id_from_search(&v))
        } else {
            None
        };

        let Some(task_id) = task_id else {
            // Optional submission on miss
            if submit_on_miss {
                let create_url = format!("{base_url}/apiv2/tasks/create/file/");
                let part = reqwest::multipart::Part::bytes(req.file_bytes.as_ref().clone())
                    .file_name(req.file_name.clone());
                let form = reqwest::multipart::Form::new().part("file", part);
                if let Ok(r) = client
                    .post(&create_url)
                    .headers(headers)
                    .multipart(form)
                    .send()
                    .await
                {
                    if r.status().is_success() {
                        if let Some(v) = read_json_bounded(r).await {
                            if let Some(new_id) = extract_cape_task_id_from_create(&v) {
                                let mut kv = BTreeMap::new();
                                kv.insert("status", serde_json::json!("submitted"));
                                kv.insert("task_id", serde_json::json!(new_id));
                                kv.insert("sha256", serde_json::json!(req.sha256));
                                let mut out = ResultBuilder::new();
                                out.add_section(
                                    SectionBuilder::new(format!(
                                        "CAPEv2 Sandbox Task Submitted (#{new_id})"
                                    ))
                                    .key_value(&kv),
                                );
                                return Ok(out.build());
                            }
                        }
                    }
                }
            }
            return Ok(ServiceOutput::default());
        };

        // Step 2: Fetch full JSON report
        let report_url = format!("{base_url}/apiv2/tasks/get/report/{task_id}/json/");
        let mut report_resp = match client
            .get(&report_url)
            .headers(headers.clone())
            .send()
            .await
        {
            Ok(r) => r,
            Err(_) => return Ok(ServiceOutput::default()),
        };

        if report_resp.status().as_u16() == 404 {
            let fallback_url = format!("{base_url}/apiv2/tasks/get/report/{task_id}/");
            report_resp = match client.get(&fallback_url).headers(headers).send().await {
                Ok(r) => r,
                Err(_) => return Ok(ServiceOutput::default()),
            };
        }

        if !report_resp.status().is_success() {
            return Ok(ServiceOutput::default());
        }

        let Some(report) = read_json_bounded(report_resp).await else {
            return Ok(ServiceOutput::default());
        };

        let malscore = report
            .get("malscore")
            .and_then(Value::as_f64)
            .or_else(|| {
                report
                    .get("info")
                    .and_then(|i| i.get("score"))
                    .and_then(Value::as_f64)
            })
            .unwrap_or(0.0);

        let mut sig_rows = Vec::new();
        let mut sig_map = BTreeMap::new();
        let mut attack_ids: Vec<String> = Vec::new();
        let mut seen_attack_ids: HashSet<String> = HashSet::new();

        if let Some(sigs) = report.get("signatures").and_then(Value::as_array) {
            for s in sigs.iter().take(MAX_CAPE_SIGNATURES) {
                let name = s
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
                    .to_string();
                let severity = s.get("severity").and_then(Value::as_i64).unwrap_or(1);
                let description = s
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();

                let mut ttps_list = Vec::new();
                if let Some(ttps) = s.get("ttps").and_then(Value::as_array) {
                    for t in ttps {
                        if let Some(tid) = t.as_str() {
                            let tid_s = tid.trim().to_string();
                            if !tid_s.is_empty() {
                                ttps_list.push(tid_s.clone());
                                if attack_ids.len() < MAX_CAPE_ATTACK_IDS
                                    && seen_attack_ids.insert(tid_s.clone())
                                {
                                    attack_ids.push(tid_s);
                                }
                            }
                        }
                    }
                }

                sig_map.insert(name.clone(), severity.max(1) as u32);
                sig_rows.push(CapeSignatureRow {
                    name,
                    severity,
                    ttps: ttps_list.join(", "),
                    description,
                });
            }
        }

        // Process tree (supports both behavior.processtree[] and flat behavior.processes[])
        let process_nodes = report
            .get("behavior")
            .and_then(|b| {
                if let Some(tree) = b.get("processtree").and_then(Value::as_array) {
                    if !tree.is_empty() {
                        return Some(parse_nested_processtree(tree));
                    }
                }
                if let Some(procs) = b.get("processes").and_then(Value::as_array) {
                    if !procs.is_empty() {
                        return Some(build_processtree_from_flat_processes(procs));
                    }
                }
                None
            })
            .unwrap_or_default();

        // Extracted malware configs (`CAPE.configs` or `cape.configs`)
        let cape_configs: Vec<Value> = report
            .get("CAPE")
            .or_else(|| report.get("cape"))
            .and_then(|c| c.get("configs"))
            .and_then(Value::as_array)
            .map(|arr| arr.iter().take(MAX_CAPE_CONFIGS).cloned().collect())
            .unwrap_or_default();

        let mut out = ResultBuilder::new();

        // 1. Summary KeyValue section + malscore heuristic
        let mut summary_kv = BTreeMap::new();
        summary_kv.insert("task_id", serde_json::json!(task_id));
        summary_kv.insert("malscore", serde_json::json!(malscore));
        summary_kv.insert("signatures_count", serde_json::json!(sig_rows.len()));
        summary_kv.insert("configs_count", serde_json::json!(cape_configs.len()));
        if let Some(pkg) = report
            .get("info")
            .and_then(|i| i.get("package"))
            .and_then(Value::as_str)
        {
            summary_kv.insert("package", serde_json::json!(pkg));
        }

        let mut summary_sec = SectionBuilder::new(format!(
            "CAPEv2 Dynamic Analysis Summary (Task #{task_id}, malscore {malscore:.1})"
        ))
        .key_value(&summary_kv);

        let attack_refs: Vec<&str> = if attack_ids.is_empty() {
            vec!["T1204"]
        } else {
            attack_ids.iter().map(String::as_str).collect()
        };

        if malscore >= 6.0 {
            summary_sec = summary_sec.heuristic(section_heuristic(
                "CAPE-1",
                "CAPEv2 High Malscore (>= 6.0)",
                800,
                &attack_refs,
                sig_map,
                format!("CAPEv2 dynamic analysis scored {malscore:.1}/10.0 for task #{task_id}."),
            ));
        } else if malscore >= 3.0 {
            summary_sec = summary_sec.heuristic(section_heuristic(
                "CAPE-2",
                "CAPEv2 Moderate Malscore (>= 3.0)",
                350,
                &attack_refs,
                sig_map,
                format!("CAPEv2 dynamic analysis scored {malscore:.1}/10.0 for task #{task_id}."),
            ));
        }
        out.add_section(summary_sec);

        // 2. Signatures TABLE section
        if !sig_rows.is_empty() {
            out.add_section(
                SectionBuilder::new(format!("CAPEv2 Behavioral Signatures ({})", sig_rows.len()))
                    .table(&sig_rows),
            );
        }

        // 3. Process Tree PROCESS_TREE section
        if !process_nodes.is_empty() {
            let mut proc_names = Vec::new();
            let mut proc_cmds = Vec::new();
            collect_process_tags(&process_nodes, &mut proc_names, &mut proc_cmds);
            let proc_sec = SectionBuilder::new("CAPEv2 Process Tree")
                .process_tree(&process_nodes)
                .tags("dynamic.process.file_name", proc_names)
                .tags("dynamic.process.command_line", proc_cmds);
            out.add_section(proc_sec);
        }

        // 4. Extracted CAPE.configs section
        if !cape_configs.is_empty() {
            let mut cfg_sec = SectionBuilder::new(format!(
                "CAPEv2 Extracted Malware Configurations ({})",
                cape_configs.len()
            ))
            .json(&cape_configs);

            for cfg in &cape_configs {
                if let Some(obj) = cfg.as_object() {
                    for family in obj.keys() {
                        cfg_sec = cfg_sec.tag("attribution.family", family.clone());
                    }
                }
            }
            out.add_section(cfg_sec);
        }

        Ok(out.build())
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    #[test]
    fn tlp_classification_blocks_amber_strict_red_aliases_and_invalid_fail_closed() {
        // Allowed (< level 125)
        assert!(!is_tlp_red("TLP:CLEAR"));
        assert!(!is_tlp_red("TLP:C"));
        assert!(!is_tlp_red("UNRESTRICTED"));
        assert!(!is_tlp_red("TLP:GREEN"));
        assert!(!is_tlp_red("TLP:G"));
        assert!(!is_tlp_red("TLP:AMBER"));
        assert!(!is_tlp_red("TLP:A"));

        // Blocked (>= level 125)
        assert!(is_tlp_red("TLP:AMBER+STRICT"));
        assert!(is_tlp_red("TLP:A+S"));
        assert!(is_tlp_red("TLP:AMBER_STRICT"));
        assert!(is_tlp_red("TLP:RED"));
        assert!(is_tlp_red("TLP:R"));
        assert!(is_tlp_red("RESTRICTED"));
        assert!(is_tlp_red("tlp:r"));

        // Fail-closed on unparseable / empty / spoofed classification
        assert!(is_tlp_red(""));
        assert!(is_tlp_red("UNKNOWN_CLASSIFICATION"));
        assert!(is_tlp_red("INVALID"));
    }

    #[test]
    fn external_url_validation_blocks_bad_schemes_and_cloud_metadata_hosts() {
        assert!(validate_external_url("https://api.metadefender.com").is_ok());
        assert!(validate_external_url("http://127.0.0.1:8080").is_ok());

        // Bad schemes
        assert!(validate_external_url("file:///etc/passwd").is_err());
        assert!(validate_external_url("ftp://example.com/a").is_err());
        assert!(validate_external_url("gopher://127.0.0.1:6379/_INFO").is_err());

        // Cloud metadata, link-local, ULA, CGNAT, private, IPv4-mapped IPv6 endpoints
        assert!(validate_external_url("http://169.254.169.254/latest/meta-data/").is_err());
        assert!(validate_external_url("http://metadata/computeMetadata/v1/").is_err());
        assert!(
            validate_external_url("http://metadata.google.internal/computeMetadata/v1/").is_err()
        );
        assert!(
            validate_external_url("http://metadata.google.internal./computeMetadata/v1/").is_err()
        );
        assert!(validate_external_url("http://100.100.100.200/latest/meta-data/").is_err());
        assert!(validate_external_url("http://100.64.0.1/").is_err());
        assert!(validate_external_url("http://[::ffff:169.254.169.254]/").is_err());
        assert!(validate_external_url("http://[::ffff:127.0.0.1]/").is_err());
        assert!(validate_external_url("http://[fd00:ec2::254]/").is_err());
        assert!(validate_external_url("http://[fe80::1]/").is_err());
        assert!(validate_external_url("http://[fc00::1]/").is_err());
        assert!(validate_external_url("http://10.0.0.1/").is_err());
        assert!(validate_external_url("http://192.168.1.1/").is_err());
        assert!(validate_external_url("http://0.0.0.0/").is_err());
    }

    #[test]
    fn restricted_for_egress_respects_active_classification_engine() {
        let tlp = ClassificationEngine::default();
        let pspf = ClassificationEngine::new(gantry_markings::au_pspf_ism_config()).unwrap();

        // Under TLP 2.0: TLP:AMBER (120) is allowed, TLP:AMBER+STRICT (125) and TLP:RED (130) blocked
        assert!(!is_restricted_for_egress("TLP:CLEAR", &tlp));
        assert!(!is_restricted_for_egress("TLP:AMBER", &tlp));
        assert!(is_restricted_for_egress("TLP:AMBER+STRICT", &tlp));
        assert!(is_restricted_for_egress("TLP:RED", &tlp));
        assert!(is_restricted_for_egress("", &tlp));

        // Under AU PSPF/ISM: TLP:AMBER aliases PROTECTED (120) -> MUST be blocked
        assert!(!is_restricted_for_egress("OFFICIAL", &pspf));
        assert!(!is_restricted_for_egress("OFFICIAL: Sensitive", &pspf));
        assert!(is_restricted_for_egress("TLP:AMBER", &pspf));
        assert!(is_restricted_for_egress("PROTECTED", &pspf));
        assert!(is_restricted_for_egress("SECRET", &pspf));
        assert!(is_restricted_for_egress("OFFICIAL//CABINET", &pspf));
        assert!(is_restricted_for_egress("", &pspf));
    }

    #[test]
    fn deep_flat_process_chain_builds_iteratively_without_stack_overflow() {
        let mut procs = Vec::new();
        for i in 1..=2_000i64 {
            procs.push(serde_json::json!({
                "process_id": i,
                "parent_id": i - 1,
                "process_name": format!("proc_{i}.exe"),
                "command_line": format!("proc_{i}.exe --step {i}")
            }));
        }
        let tree = build_processtree_from_flat_processes(&procs);
        assert_eq!(tree.len(), 1);
        let mut names = Vec::new();
        let mut cmds = Vec::new();
        collect_process_tags(&tree, &mut names, &mut cmds);
        assert!(names.len() <= MAX_PROCESS_TREE_DEPTH + 1);
        assert!(cmds.len() <= MAX_PROCESS_TREE_DEPTH + 1);
    }
}
