//! Bi-directional Threat Intelligence Platform (TIP) integrations:
//! - **STIX 2.1 / TAXII 2.1** (ASD/ACSC CTIS & Five Eyes standard): inbound collection sync,
//!   offline STIX 2.1 bundle import, and deterministic STIX 2.1 bundle export for submissions & alerts.
//! - **OpenCTI** (GraphQL API): inbound indicator sync, live IOC enrichment lookup, and outbound
//!   STIX 2.1 bundle push.
//! - **MISP** (REST API): inbound attribute sync (`to_ids=1`), live IOC enrichment lookup, and
//!   outbound MISP Event publication.
//!
//! Security guardrails:
//! - DNS-pinned SSRF protection blocking cloud metadata and link-local addresses while allowing
//!   on-prem RFC1918 TIP deployments (OpenCTI / MISP / TAXII).
//! - TLS verification is NEVER disabled.
//! - Strict `TLP:RED` / AU PSPF `PROTECTED+` fail-closed egress block on outbound lookups & pushes.
//! - API tokens are redacted on read views and encrypted at rest in SQLite via `AtRestCipher`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use anyhow::{anyhow, bail};
use base64::Engine as _;
use chrono::{DateTime, Utc};
use gantry_models::{
    list_entry_id, Alert, AnalysisResult, BadlistEntry, IocReputationResult, ListEntryType,
    ListFileInfo, ListHashes, ListSource, Submission, TagEntry, DEFAULT_CLASSIFICATION,
};
use regex::Regex;
use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::external_intel::is_tlp_red;

const TIP_HTTP_TIMEOUT: Duration = Duration::from_secs(20);
const TIP_DNS_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_TIP_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_STIX_OBJECTS_HARD_CAP: usize = 50_000;
const MAX_TIP_ERRORS: usize = 50;

// Official FIRST TLP 2.0 STIX 2.1 marking-definition UUIDs.
pub const STIX_TLP_CLEAR_ID: &str = "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487";
pub const STIX_TLP_GREEN_ID: &str = "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb";
pub const STIX_TLP_AMBER_ID: &str = "marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421";
pub const STIX_TLP_AMBER_STRICT_ID: &str =
    "marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003";
pub const STIX_TLP_RED_ID: &str = "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1";
// Legacy TLP 1.0 marking-definition UUIDs still emitted by many MISP/TAXII feeds.
const STIX_TLP1_WHITE_ID: &str = "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9";
const STIX_TLP1_GREEN_ID: &str = "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da";
const STIX_TLP1_AMBER_ID: &str = "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82";
const STIX_TLP1_RED_ID: &str = "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed";

/// Supported Threat Intelligence Platform connector kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipKind {
    Opencti,
    Misp,
    Taxii2,
}

impl TipKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            TipKind::Opencti => "opencti",
            TipKind::Misp => "misp",
            TipKind::Taxii2 => "taxii2",
        }
    }

    pub fn parse_str(raw: &str) -> anyhow::Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "opencti" | "open_cti" => Ok(TipKind::Opencti),
            "misp" => Ok(TipKind::Misp),
            "taxii" | "taxii2" | "taxii_2" | "stix_taxii" => Ok(TipKind::Taxii2),
            other => {
                bail!("Unsupported TIP connector kind '{other}'; expected opencti, misp, or taxii2")
            }
        }
    }
}

/// Full Threat Intelligence Platform connector configuration (persisted encrypted in SQLite).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TipConnectorConfig {
    pub id: String,
    pub name: String,
    pub kind: TipKind,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Base URL:
    /// - OpenCTI: e.g. `https://opencti.internal:8081` (appends `/graphql` if omitted)
    /// - MISP: e.g. `https://misp.internal`
    /// - TAXII 2.1: API root URL e.g. `https://taxii.ctis.gov.au/taxii2/default`
    pub url: String,
    /// Bearer token (OpenCTI / TAXII 2.1) or MISP API auth key.
    #[serde(default)]
    pub api_token: Option<String>,
    /// Optional HTTP Basic Auth username for TAXII 2.1 servers.
    #[serde(default)]
    pub username: Option<String>,
    /// Optional HTTP Basic Auth password for TAXII 2.1 servers.
    #[serde(default)]
    pub password: Option<String>,
    /// TAXII 2.1 collection ID (required for `taxii2` sync).
    #[serde(default)]
    pub collection_id: Option<String>,
    /// Optional OpenCTI connector ID for `stixBundlePush` (defaults to deterministic Gantry UUID).
    #[serde(default)]
    pub opencti_connector_id: Option<String>,
    /// Optional MISP tag filter when syncing inbound attributes (e.g. `tlp:green`).
    #[serde(default)]
    pub filter_tags: Vec<String>,
    /// Default classification applied when inbound IOCs have no explicit TLP marking.
    #[serde(default = "default_tip_classification")]
    pub default_classification: String,
    /// Enable live enrichment lookup against this connector during `/api/v4/intel/ioc`.
    #[serde(default = "default_true")]
    pub enable_live_lookup: bool,
    /// Enable outbound push of malicious Gantry findings to this connector (OpenCTI / MISP).
    #[serde(default = "default_true")]
    pub enable_outbound_push: bool,
    /// Optional ISO-8601 cursor for incremental TAXII 2.1 / MISP polling.
    #[serde(default)]
    pub last_sync_at: Option<DateTime<Utc>>,
}

fn default_true() -> bool {
    true
}

fn default_tip_classification() -> String {
    DEFAULT_CLASSIFICATION.to_string()
}

/// Safe public view of a TIP connector with all secrets redacted.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TipConnectorPublic {
    pub id: String,
    pub name: String,
    pub kind: TipKind,
    pub enabled: bool,
    pub url: String,
    pub has_api_token: bool,
    pub has_basic_auth: bool,
    pub collection_id: Option<String>,
    pub opencti_connector_id: Option<String>,
    pub filter_tags: Vec<String>,
    pub default_classification: String,
    pub enable_live_lookup: bool,
    pub enable_outbound_push: bool,
    pub last_sync_at: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
}

impl TipConnectorConfig {
    pub fn to_public(&self, updated_at: DateTime<Utc>) -> TipConnectorPublic {
        TipConnectorPublic {
            id: self.id.clone(),
            name: self.name.clone(),
            kind: self.kind,
            enabled: self.enabled,
            url: self.url.clone(),
            has_api_token: self
                .api_token
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty()),
            has_basic_auth: self
                .username
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
                && self
                    .password
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty()),
            collection_id: self.collection_id.clone(),
            opencti_connector_id: self.opencti_connector_id.clone(),
            filter_tags: self.filter_tags.clone(),
            default_classification: self.default_classification.clone(),
            enable_live_lookup: self.enable_live_lookup,
            enable_outbound_push: self.enable_outbound_push,
            last_sync_at: self.last_sync_at,
            updated_at,
        }
    }
}

/// Result returned by `POST /api/v4/intel/tip/{id}/test`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TipTestResult {
    pub connector_id: String,
    pub kind: TipKind,
    pub reachable: bool,
    pub server_version: Option<String>,
    pub detail: String,
    pub latency_ms: u64,
}

/// Result returned by `sync_tip_connector` before persisting into `Datastore`.
#[derive(Debug, Clone)]
pub struct TipSyncBatch {
    pub entries: Vec<BadlistEntry>,
    pub raw_objects_seen: usize,
    pub skipped: usize,
    pub errors: Vec<String>,
}

/// Summary returned by `POST /api/v4/intel/tip/{id}/sync`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TipSyncSummary {
    pub connector_id: String,
    pub kind: TipKind,
    pub raw_objects_seen: usize,
    pub imported: usize,
    pub skipped: usize,
    pub errors: Vec<String>,
    pub synced_at: DateTime<Utc>,
}

/// Summary returned by `POST /api/v4/intel/tip/{id}/push/{sid}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TipPushResult {
    pub connector_id: String,
    pub kind: TipKind,
    pub submission_id: String,
    pub pushed: bool,
    pub remote_id: Option<String>,
    pub indicators_exported: usize,
    pub detail: String,
    pub pushed_at: DateTime<Utc>,
}

// ============================================================================
// 1. SSRF-Hardened HTTP Client (On-Prem RFC1918 Allowed, Metadata Blocked)
// ============================================================================

fn is_blocked_metadata_hostname(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    matches!(
        h.as_str(),
        "metadata.google.internal"
            | "metadata.goog"
            | "metadata"
            | "instance-data"
            | "instance-data.ec2.internal"
            | "metadata.azure.internal"
            | "169.254.169.254"
            | "169.254.170.2"
            | "fd00:ec2::254"
    )
}

fn is_blocked_metadata_or_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4 == Ipv4Addr::new(169, 254, 169, 254)
                || v4 == Ipv4Addr::new(169, 254, 170, 2)
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_blocked_metadata_or_link_local(IpAddr::V4(mapped));
            }
            v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
                || v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
        }
    }
}

/// Validate a TIP URL and build a DNS-pinned `reqwest::Client` that blocks cloud metadata and
/// link-local addresses, disables redirects, and always enforces TLS verification.
pub async fn build_tip_http_client(base_url: &str) -> anyhow::Result<reqwest::Client> {
    let parsed = reqwest::Url::parse(base_url.trim())
        .map_err(|e| anyhow!("Invalid TIP URL '{base_url}': {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        bail!("TIP URL scheme '{}' is not allowed", parsed.scheme());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("TIP URL missing host"))?;
    let host_clean = host.trim_end_matches('.').to_ascii_lowercase();
    if is_blocked_metadata_hostname(&host_clean) {
        bail!("TIP host '{host}' is blocked by SSRF policy");
    }
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| anyhow!("TIP URL missing port"))?;

    let addrs: Vec<SocketAddr> = tokio::time::timeout(
        TIP_DNS_TIMEOUT,
        tokio::net::lookup_host((host_clean.as_str(), port)),
    )
    .await
    .map_err(|_| anyhow!("Timed out resolving TIP host '{host}'"))?
    .map_err(|e| anyhow!("Failed resolving TIP host '{host}': {e}"))?
    .collect();
    if addrs.is_empty() {
        bail!("TIP host '{host}' resolved to no IP addresses");
    }
    for sa in &addrs {
        if is_blocked_metadata_or_link_local(sa.ip()) {
            bail!("TIP resolved IP '{}' is blocked by SSRF policy", sa.ip());
        }
    }

    reqwest::Client::builder()
        .timeout(TIP_HTTP_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .resolve_to_addrs(host, &addrs)
        .build()
        .map_err(|e| anyhow!("Failed building TIP HTTP client: {e}"))
}

async fn read_bounded_json(resp: reqwest::Response) -> anyhow::Result<Value> {
    let status = resp.status();
    let mut bytes = Vec::new();
    let mut stream = resp;
    while let Some(chunk) = stream
        .chunk()
        .await
        .map_err(|e| anyhow!("Failed reading TIP response body: {e}"))?
    {
        if bytes.len().saturating_add(chunk.len()) > MAX_TIP_RESPONSE_BYTES {
            bail!("TIP response exceeded {} byte cap", MAX_TIP_RESPONSE_BYTES);
        }
        bytes.extend_from_slice(&chunk);
    }
    if !status.is_success() {
        let preview = String::from_utf8_lossy(&bytes[..bytes.len().min(300)]);
        bail!("TIP HTTP {status}: {preview}");
    }
    serde_json::from_slice(&bytes).map_err(|e| anyhow!("Invalid TIP JSON response: {e}"))
}

// ============================================================================
// 2. Deterministic STIX 2.1 Helpers (UUIDv5-style IDs & TLP 2.0 Markings)
// ============================================================================

/// Generate a deterministic RFC 4122 version-5-formatted UUID string from `(namespace, seed)`
/// using SHA-256 so repeated STIX 2.1 exports are 100% idempotent.
fn deterministic_stix_uuid(namespace: &str, seed: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"gantry-stix21:");
    h.update(namespace.as_bytes());
    h.update(b":");
    h.update(seed.as_bytes());
    let digest = h.finalize();
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest[..16]);
    b[6] = (b[6] & 0x0f) | 0x50; // version 5
    b[8] = (b[8] & 0x3f) | 0x80; // RFC 4122 variant
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

/// TLP 2.0 marking for data that leaves in a STIX bundle or MISP event.
///
/// The classification is parsed, not searched for words, so every spelling of a level
/// (`OFFICIAL: Sensitive`, `O:S`, `OS`) gets the same marking. One that cannot be parsed is marked
/// RED: TLP:CLEAR tells the recipient the data may be published.
fn stix_tlp_marking_for_classification(classification: &str) -> (&'static str, &'static str) {
    const CLEAR: (&str, &str) = (STIX_TLP_CLEAR_ID, "clear");
    const GREEN: (&str, &str) = (STIX_TLP_GREEN_ID, "green");
    const AMBER: (&str, &str) = (STIX_TLP_AMBER_ID, "amber");
    const AMBER_STRICT: (&str, &str) = (STIX_TLP_AMBER_STRICT_ID, "amber+strict");
    const RED: (&str, &str) = (STIX_TLP_RED_ID, "red");

    let trimmed = classification.trim();
    if trimmed.is_empty() {
        return RED;
    }
    let (tlp, pspf) = crate::external_intel::builtin_marking_engines();
    // PSPF lists TLP names as aliases of its own levels, so TLP markings go to the TLP engine first.
    let is_tlp = trimmed
        .get(..4)
        .is_some_and(|p| p.eq_ignore_ascii_case("TLP:"));
    let as_tlp = || {
        tlp.parts(trimmed).ok().map(|p| {
            let marking = match p.level {
                ..=100 => CLEAR,
                101..=110 => GREEN,
                111..=120 => AMBER,
                121..=125 => AMBER_STRICT,
                _ => RED,
            };
            (p, marking)
        })
    };
    let as_pspf = || {
        pspf.parts(trimmed).ok().map(|p| {
            let marking = match p.level {
                // Not CLEAR: OFFICIAL information is not approved for publication by default.
                ..=100 => GREEN,
                101..=110 => AMBER,
                111..=120 => AMBER_STRICT,
                _ => RED,
            };
            (p, marking)
        })
    };
    let parsed = if is_tlp {
        as_tlp().or_else(as_pspf)
    } else {
        as_pspf().or_else(as_tlp)
    };
    let Some((parts, marking)) = parsed else {
        return RED;
    };
    // TLP has no equivalent of CABINET, AUSTEO and other caveats. Do not let one drop out silently.
    let has_caveat =
        !(parts.required.is_empty() && parts.groups.is_empty() && parts.subgroups.is_empty());
    if has_caveat && marking != RED {
        AMBER_STRICT
    } else {
        marking
    }
}

/// Markings that carry no classification: copyright statements, and the Permissible Actions
/// Protocol, which limits what may be done with an indicator rather than who may see it.
fn is_unclassified_marking(definition_type: &str, label: &str) -> bool {
    let kind = definition_type.trim().to_ascii_lowercase();
    matches!(kind.as_str(), "statement" | "pap")
        || label.trim().to_ascii_uppercase().starts_with("PAP:")
}

/// Whether `label` is a TLP or PSPF classification.
fn is_known_classification(label: &str) -> bool {
    let (tlp, pspf) = crate::external_intel::builtin_marking_engines();
    !label.trim().is_empty() && (tlp.parts(label).is_ok() || pspf.parts(label).is_ok())
}

/// TLP label for a classification written in any supported scheme, or `TLP:RED` if it cannot be
/// read. Used to store imported data when the active scheme has no such level.
pub fn tlp_label_for_classification(classification: &str) -> String {
    let (_, name) = stix_tlp_marking_for_classification(classification);
    format!("TLP:{}", name.to_ascii_uppercase())
}

/// Classification of an imported object, from every marking it carries.
struct ImportedMarking {
    classification: String,
    /// The object was marked, but with something Gantry does not understand.
    unreadable: bool,
}

/// The strictest of `labels`. One that cannot be read counts as `TLP:RED`, because the sender marked
/// the object for a reason. `fallback` applies only to objects with no marking at all.
fn strictest_marking<'a>(
    labels: impl IntoIterator<Item = &'a str>,
    fallback: &str,
) -> ImportedMarking {
    let rank = |label: &str| match stix_tlp_marking_for_classification(label).1 {
        "clear" => 0,
        "green" => 1,
        "amber" => 2,
        "amber+strict" => 3,
        _ => 4,
    };
    let mut best: Option<(i32, String)> = None;
    let mut unreadable = false;
    for label in labels {
        let label = if is_known_classification(label) {
            label.trim().to_ascii_uppercase()
        } else {
            unreadable = true;
            "TLP:RED".to_string()
        };
        let level = rank(&label);
        if best.as_ref().is_none_or(|(top, _)| level > *top) {
            best = Some((level, label));
        }
    }
    ImportedMarking {
        classification: best.map_or_else(|| fallback.to_string(), |(_, label)| label),
        unreadable,
    }
}

/// Add `entry`, or, if the batch already has it, raise the stored one to the stricter of the two
/// classifications. Returns whether it was new.
fn add_or_raise(
    entries: &mut Vec<BadlistEntry>,
    seen: &mut BTreeSet<String>,
    entry: BadlistEntry,
) -> bool {
    if seen.insert(entry.id.clone()) {
        entries.push(entry);
        return true;
    }
    if let Some(have) = entries.iter_mut().find(|e| e.id == entry.id) {
        let both = [have.classification.as_str(), entry.classification.as_str()];
        let strictest = strictest_marking(both, &have.classification).classification;
        for source in &mut have.sources {
            source.classification.clone_from(&strictest);
        }
        have.classification = strictest;
    }
    false
}

fn unreadable_marking_note(count: usize) -> String {
    format!("{count} item(s) carried a marking Gantry could not read and were stored as TLP:RED")
}

/// What a `marking-definition` in the same bundle says.
enum StixMarkingDef {
    Label(String),
    /// Says nothing about who may see the object.
    Unclassified,
}

fn read_stix_marking_def(obj: &Value) -> StixMarkingDef {
    let text = |v: Option<&Value>| v.and_then(Value::as_str).unwrap_or("").trim().to_string();
    let kind = text(obj.get("definition_type"));
    let name = text(obj.get("name"));
    // TLP 2.0 definitions put the level in an extension, TLP 1.0 ones in `definition.tlp`.
    let tlp = obj
        .get("extensions")
        .and_then(Value::as_object)
        .and_then(|exts| exts.values().find_map(|e| e.get("tlp_2_0")))
        .or_else(|| obj.pointer("/definition/tlp"))
        .and_then(Value::as_str);
    if let Some(level) = tlp {
        let level = level.trim().to_ascii_uppercase();
        let level = level.strip_prefix("TLP:").unwrap_or(&level);
        return StixMarkingDef::Label(format!("TLP:{level}"));
    }
    if is_unclassified_marking(&kind, &name) || obj.pointer("/definition/statement").is_some() {
        return StixMarkingDef::Unclassified;
    }
    StixMarkingDef::Label(name)
}

fn classification_from_stix_markings(
    marking_refs: &[String],
    marking_defs: &HashMap<String, StixMarkingDef>,
    fallback: &str,
) -> ImportedMarking {
    let mut labels: Vec<&str> = Vec::new();
    let mut has_unknown_ref = false;
    for r in marking_refs {
        match r.trim().to_ascii_lowercase().as_str() {
            STIX_TLP_RED_ID | STIX_TLP1_RED_ID => labels.push("TLP:RED"),
            STIX_TLP_AMBER_STRICT_ID => labels.push("TLP:AMBER+STRICT"),
            STIX_TLP_AMBER_ID | STIX_TLP1_AMBER_ID => labels.push("TLP:AMBER"),
            STIX_TLP_GREEN_ID | STIX_TLP1_GREEN_ID => labels.push("TLP:GREEN"),
            STIX_TLP_CLEAR_ID | STIX_TLP1_WHITE_ID => labels.push("TLP:CLEAR"),
            _ => match marking_defs.get(r) {
                Some(StixMarkingDef::Label(label)) => labels.push(label),
                Some(StixMarkingDef::Unclassified) => {}
                None => has_unknown_ref = true,
            },
        }
    }
    // Senders often leave the definition of a copyright statement out of the bundle. That is only a
    // problem when nothing else says how the object is classified.
    if has_unknown_ref && labels.is_empty() {
        labels.push("");
    }
    strictest_marking(labels, fallback)
}

fn is_valid_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn make_hash_badlist_entry(
    sha256: Option<String>,
    sha1: Option<String>,
    md5: Option<String>,
    source_name: &str,
    reason: String,
    classification: String,
) -> Option<BadlistEntry> {
    let sha256 = sha256
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| is_valid_hex(s, 64));
    let sha1 = sha1
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| is_valid_hex(s, 40));
    let md5 = md5
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| is_valid_hex(s, 32));
    if sha256.is_none() && sha1.is_none() && md5.is_none() {
        return None;
    }
    let hashes = ListHashes {
        sha256,
        sha1,
        md5,
        ssdeep: None,
        tlsh: None,
    };
    let id = list_entry_id("file", Some(&hashes), None, None);
    let now = Utc::now();
    Some(BadlistEntry {
        id,
        entry_type: ListEntryType::File,
        enabled: true,
        classification: classification.clone(),
        hashes,
        file: Some(ListFileInfo {
            name: Vec::new(),
            size: None,
            file_type: None,
        }),
        tag: None,
        signature: None,
        sources: vec![ListSource {
            name: source_name.to_string(),
            source_type: "external".to_string(),
            classification,
            reason: vec![reason],
        }],
        added: now,
        updated: now,
        expiry_ts: None,
    })
}

fn make_tag_badlist_entry(
    tag_type: &str,
    tag_value: &str,
    source_name: &str,
    reason: String,
    classification: String,
) -> Option<BadlistEntry> {
    let v = tag_value.trim();
    if v.is_empty() || v.len() > 2048 {
        return None;
    }
    let now = Utc::now();
    let tag = TagEntry {
        tag_type: tag_type.to_string(),
        value: v.to_string(),
    };
    let id = list_entry_id("tag", None, Some(&tag), None);
    Some(BadlistEntry {
        id,
        entry_type: ListEntryType::Tag,
        enabled: true,
        classification: classification.clone(),
        hashes: ListHashes::default(),
        file: None,
        tag: Some(tag),
        signature: None,
        sources: vec![ListSource {
            name: source_name.to_string(),
            source_type: "external".to_string(),
            classification,
            reason: vec![reason],
        }],
        added: now,
        updated: now,
        expiry_ts: None,
    })
}

// ============================================================================
// 3. STIX 2.1 Bundle & Pattern Parser (Inbound TAXII / OpenCTI / Offline Feed)
// ============================================================================

/// Extract IOCs from a STIX 2.1 indicator pattern string such as:
/// `[file:hashes.'SHA-256' = 'abcd...']` or `[domain-name:value = 'evil.example']`.
pub fn parse_stix_pattern_to_badlist(
    pattern: &str,
    source_name: &str,
    reason: &str,
    classification: &str,
) -> Vec<BadlistEntry> {
    let mut out = Vec::new();
    let re = Regex::new(
        r#"(?i)(file:hashes\.'?(SHA-256|SHA256|SHA-1|SHA1|MD5)'?|domain-name:value|ipv4-addr:value|ipv6-addr:value|url:value)\s*=\s*['"]([^'"]+)['"]"#,
    )
    .expect("valid STIX pattern regex");

    for cap in re.captures_iter(pattern) {
        let lhs = cap[1].to_ascii_lowercase();
        let val = cap[3].trim();
        let entry = if lhs.contains("sha-256") || lhs.contains("sha256") {
            make_hash_badlist_entry(
                Some(val.to_string()),
                None,
                None,
                source_name,
                reason.to_string(),
                classification.to_string(),
            )
        } else if lhs.contains("sha-1") || lhs.contains("sha1") {
            make_hash_badlist_entry(
                None,
                Some(val.to_string()),
                None,
                source_name,
                reason.to_string(),
                classification.to_string(),
            )
        } else if lhs.contains("md5") {
            make_hash_badlist_entry(
                None,
                None,
                Some(val.to_string()),
                source_name,
                reason.to_string(),
                classification.to_string(),
            )
        } else if lhs.starts_with("domain-name") {
            make_tag_badlist_entry(
                "network.static.domain",
                &val.to_ascii_lowercase(),
                source_name,
                reason.to_string(),
                classification.to_string(),
            )
        } else if lhs.starts_with("ipv4-addr") || lhs.starts_with("ipv6-addr") {
            make_tag_badlist_entry(
                "network.static.ip",
                val,
                source_name,
                reason.to_string(),
                classification.to_string(),
            )
        } else if lhs.starts_with("url") {
            make_tag_badlist_entry(
                "network.static.uri",
                val,
                source_name,
                reason.to_string(),
                classification.to_string(),
            )
        } else {
            None
        };
        if let Some(e) = entry {
            out.push(e);
        }
    }
    out
}

/// Parse a STIX 2.1 Bundle JSON (`{"type":"bundle","objects":[...]}`) or TAXII 2.1 Envelope
/// (`{"objects":[...]}`) into deduplicated Gantry `BadlistEntry` rows.
pub fn parse_stix_bundle_to_badlist(
    raw_json: &str,
    source_name: &str,
    default_classification: &str,
    max_entries: usize,
) -> (Vec<BadlistEntry>, usize, Vec<String>) {
    let cap = max_entries.clamp(1, MAX_STIX_OBJECTS_HARD_CAP);
    let parsed: Value = match serde_json::from_str(raw_json) {
        Ok(v) => v,
        Err(e) => return (Vec::new(), 0, vec![format!("Invalid STIX 2.1 JSON: {e}")]),
    };

    let objects: Vec<&Value> = if let Some(arr) = parsed.get("objects").and_then(Value::as_array) {
        arr.iter().collect()
    } else if let Some(arr) = parsed.as_array() {
        arr.iter().collect()
    } else {
        return (
            Vec::new(),
            0,
            vec!["STIX 2.1 payload must contain an 'objects' array".to_string()],
        );
    };

    // Pass 1: collect custom marking-definition objects so TLP references resolve accurately.
    let mut marking_defs: HashMap<String, StixMarkingDef> = HashMap::new();
    for obj in &objects {
        if obj.get("type").and_then(Value::as_str) == Some("marking-definition") {
            if let Some(id) = obj.get("id").and_then(Value::as_str) {
                marking_defs.insert(id.to_string(), read_stix_marking_def(obj));
            }
        }
    }

    let mut entries: Vec<BadlistEntry> = Vec::new();
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();
    let mut skipped = 0usize;
    let mut errors: Vec<String> = Vec::new();
    let mut unreadable = 0usize;

    for obj in &objects {
        if entries.len() >= cap {
            skipped += 1;
            continue;
        }
        let obj_type = obj.get("type").and_then(Value::as_str).unwrap_or("");
        let marking_refs: Vec<String> = obj
            .get("object_marking_refs")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let marking =
            classification_from_stix_markings(&marking_refs, &marking_defs, default_classification);
        let cls = marking.classification;

        let mut extracted: Vec<BadlistEntry> = Vec::new();
        match obj_type {
            "indicator" => {
                let pattern = obj.get("pattern").and_then(Value::as_str).unwrap_or("");
                let name = obj
                    .get("name")
                    .and_then(Value::as_str)
                    .or_else(|| obj.get("description").and_then(Value::as_str))
                    .unwrap_or("STIX 2.1 Indicator");
                let reason = format!("STIX 2.1: {name}");
                extracted = parse_stix_pattern_to_badlist(pattern, source_name, &reason, &cls);
                if extracted.is_empty() {
                    skipped += 1;
                }
            }
            "file" => {
                if let Some(hashes) = obj.get("hashes").and_then(Value::as_object) {
                    let sha256 = hashes
                        .get("SHA-256")
                        .or_else(|| hashes.get("SHA256"))
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    let sha1 = hashes
                        .get("SHA-1")
                        .or_else(|| hashes.get("SHA1"))
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    let md5 = hashes
                        .get("MD5")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    let fname = obj
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("STIX 2.1 File Observable");
                    if let Some(e) = make_hash_badlist_entry(
                        sha256,
                        sha1,
                        md5,
                        source_name,
                        format!("STIX 2.1 File: {fname}"),
                        cls,
                    ) {
                        extracted.push(e);
                    } else {
                        skipped += 1;
                    }
                }
            }
            "domain-name" => {
                if let Some(val) = obj.get("value").and_then(Value::as_str) {
                    if let Some(e) = make_tag_badlist_entry(
                        "network.static.domain",
                        &val.to_ascii_lowercase(),
                        source_name,
                        "STIX 2.1 Domain Observable".to_string(),
                        cls,
                    ) {
                        extracted.push(e);
                    }
                }
            }
            "ipv4-addr" | "ipv6-addr" => {
                if let Some(val) = obj.get("value").and_then(Value::as_str) {
                    if let Some(e) = make_tag_badlist_entry(
                        "network.static.ip",
                        val,
                        source_name,
                        "STIX 2.1 IP Observable".to_string(),
                        cls,
                    ) {
                        extracted.push(e);
                    }
                }
            }
            "url" => {
                if let Some(val) = obj.get("value").and_then(Value::as_str) {
                    if let Some(e) = make_tag_badlist_entry(
                        "network.static.uri",
                        val,
                        source_name,
                        "STIX 2.1 URL Observable".to_string(),
                        cls,
                    ) {
                        extracted.push(e);
                    }
                }
            }
            _ => {
                // Non-IOC SDOs (`identity`, `marking-definition`, `relationship`, `malware`, etc.)
                skipped += 1;
            }
        }

        for entry in extracted {
            if entries.len() >= cap {
                skipped += 1;
                break;
            }
            unreadable += usize::from(marking.unreadable);
            if !add_or_raise(&mut entries, &mut seen_ids, entry) {
                skipped += 1;
            }
        }
    }
    if unreadable > 0 {
        errors.push(unreadable_marking_note(unreadable));
    }

    (entries, skipped, errors)
}

// ============================================================================
// 4. Outbound STIX 2.1 Bundle Builder (Submissions & Alerts)
// ============================================================================

/// IOC sets extracted from a submission: (domains, ips, uris, signatures, attacks).
type SubmissionIocs = (
    BTreeSet<String>,
    BTreeSet<String>,
    BTreeSet<String>,
    BTreeSet<String>,
    BTreeSet<String>,
);

/// Collect extracted IOCs and MITRE ATT&CK techniques from a submission's `AnalysisResult` set.
fn collect_submission_iocs(results: &BTreeMap<String, AnalysisResult>) -> SubmissionIocs {
    let mut domains = BTreeSet::new();
    let mut ips = BTreeSet::new();
    let mut uris = BTreeSet::new();
    let mut signatures = BTreeSet::new();
    let mut attacks = BTreeSet::new();

    for res in results.values() {
        for sec in &res.sections {
            for (tag_type, vals) in &sec.tags {
                let tt = tag_type.to_ascii_lowercase();
                for v in vals {
                    let trimmed = v.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if tt.contains("domain") {
                        domains.insert(trimmed.to_ascii_lowercase());
                    } else if tt.contains(".ip") {
                        ips.insert(trimmed.to_string());
                    } else if tt.contains("uri") || tt.contains("url") {
                        uris.insert(trimmed.to_string());
                    } else if tt.contains("signature") || tt.contains("av.virus_name") {
                        signatures.insert(trimmed.to_string());
                    }
                }
            }
            if let Some(ref h) = sec.heuristic {
                for aid in &h.attack_ids {
                    if !aid.trim().is_empty() {
                        attacks.insert(aid.trim().to_string());
                    }
                }
                for sig in h.signatures.keys() {
                    if !sig.trim().is_empty() {
                        signatures.insert(sig.trim().to_string());
                    }
                }
            }
        }
    }
    (domains, ips, uris, signatures, attacks)
}

/// Build a standards-compliant **STIX 2.1 Bundle** for a Gantry `Submission` and its `AnalysisResult`s.
pub fn build_stix_bundle_for_submission(
    submission: &Submission,
    results: &BTreeMap<String, AnalysisResult>,
) -> (Value, usize) {
    let now_iso = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let created_iso = submission
        .times
        .submitted
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let (marking_id, tlp_name) = stix_tlp_marking_for_classification(&submission.classification);
    let identity_id = format!(
        "identity--{}",
        deterministic_stix_uuid("identity", "gantry-cds")
    );

    let mut objects: Vec<Value> = vec![
        json!({
            "type": "identity",
            "spec_version": "2.1",
            "id": identity_id,
            "created": "2026-01-01T00:00:00.000Z",
            "modified": "2026-01-01T00:00:00.000Z",
            "name": "Gantry Cross-Domain Security Gateway",
            "identity_class": "system",
        }),
        json!({
            "type": "marking-definition",
            "spec_version": "2.1",
            "id": marking_id,
            "created": "2022-10-01T00:00:00.000Z",
            "definition_type": "tlp",
            "name": format!("TLP:{}", tlp_name.to_ascii_uppercase()),
            "definition": { "tlp": tlp_name },
        }),
    ];

    let (domains, ips, uris, signatures, attacks) = collect_submission_iocs(results);
    let mut indicator_count = 0usize;
    let mut indicator_ids: Vec<String> = Vec::new();
    let confidence =
        ((submission.max_score.clamp(0, 1000) as f64 / 10.0).round() as u32).clamp(15, 100);
    let mut labels: Vec<String> = vec![
        format!("verdict:{}", submission.verdict.as_str()),
        "source:gantry-cds".to_string(),
    ];
    for sig in signatures.iter().take(12) {
        labels.push(format!("sig:{sig}"));
    }

    // Root file SCO + hash Indicator SDOs
    for f in &submission.files {
        let sha = f.sha256.to_ascii_lowercase();
        let file_id = format!("file--{}", deterministic_stix_uuid("file", &sha));
        objects.push(json!({
            "type": "file",
            "spec_version": "2.1",
            "id": file_id,
            "name": f.name,
            "size": f.size,
            "hashes": { "SHA-256": sha },
            "object_marking_refs": [marking_id],
        }));

        let ind_id = format!(
            "indicator--{}",
            deterministic_stix_uuid("indicator:sha256", &format!("{}:{}", submission.sid, sha))
        );
        objects.push(json!({
            "type": "indicator",
            "spec_version": "2.1",
            "id": ind_id,
            "created_by_ref": identity_id,
            "created": created_iso,
            "modified": now_iso,
            "name": format!("Gantry {} file: {}", submission.verdict.as_str(), f.name),
            "description": format!(
                "Gantry submission {} (verdict={}, score={})",
                submission.sid,
                submission.verdict.as_str(),
                submission.max_score
            ),
            "indicator_types": [if submission.max_score >= 500 { "malicious-activity" } else { "anomalous-activity" }],
            "pattern": format!("[file:hashes.'SHA-256' = '{}']", sha),
            "pattern_type": "stix",
            "valid_from": created_iso,
            "confidence": confidence,
            "labels": labels,
            "object_marking_refs": [marking_id],
        }));
        indicator_ids.push(ind_id);
        indicator_count += 1;
    }

    // Extracted network indicators (bounded to 50 each)
    for dom in domains.iter().take(50) {
        let ind_id = format!(
            "indicator--{}",
            deterministic_stix_uuid("indicator:domain", &format!("{}:{}", submission.sid, dom))
        );
        objects.push(json!({
            "type": "indicator",
            "spec_version": "2.1",
            "id": ind_id,
            "created_by_ref": identity_id,
            "created": created_iso,
            "modified": now_iso,
            "name": format!("Extracted domain: {dom}"),
            "indicator_types": ["malicious-activity"],
            "pattern": format!("[domain-name:value = '{}']", dom.replace('\'', "")),
            "pattern_type": "stix",
            "valid_from": created_iso,
            "confidence": confidence,
            "labels": labels,
            "object_marking_refs": [marking_id],
        }));
        indicator_ids.push(ind_id);
        indicator_count += 1;
    }

    for ip in ips.iter().take(50) {
        let stix_type = if ip.contains(':') {
            "ipv6-addr"
        } else {
            "ipv4-addr"
        };
        let ind_id = format!(
            "indicator--{}",
            deterministic_stix_uuid("indicator:ip", &format!("{}:{}", submission.sid, ip))
        );
        objects.push(json!({
            "type": "indicator",
            "spec_version": "2.1",
            "id": ind_id,
            "created_by_ref": identity_id,
            "created": created_iso,
            "modified": now_iso,
            "name": format!("Extracted IP: {ip}"),
            "indicator_types": ["malicious-activity"],
            "pattern": format!("[{stix_type}:value = '{}']", ip.replace('\'', "")),
            "pattern_type": "stix",
            "valid_from": created_iso,
            "confidence": confidence,
            "labels": labels,
            "object_marking_refs": [marking_id],
        }));
        indicator_ids.push(ind_id);
        indicator_count += 1;
    }

    for uri in uris.iter().take(50) {
        let ind_id = format!(
            "indicator--{}",
            deterministic_stix_uuid("indicator:url", &format!("{}:{}", submission.sid, uri))
        );
        objects.push(json!({
            "type": "indicator",
            "spec_version": "2.1",
            "id": ind_id,
            "created_by_ref": identity_id,
            "created": created_iso,
            "modified": now_iso,
            "name": format!("Extracted URL: {uri}"),
            "indicator_types": ["malicious-activity"],
            "pattern": format!("[url:value = '{}']", uri.replace('\'', "")),
            "pattern_type": "stix",
            "valid_from": created_iso,
            "confidence": confidence,
            "labels": labels,
            "object_marking_refs": [marking_id],
        }));
        indicator_ids.push(ind_id);
        indicator_count += 1;
    }

    // MITRE ATT&CK attack-pattern SDOs + relationships
    for aid in attacks.iter().take(25) {
        let ap_id = format!(
            "attack-pattern--{}",
            deterministic_stix_uuid("attack-pattern", aid)
        );
        objects.push(json!({
            "type": "attack-pattern",
            "spec_version": "2.1",
            "id": ap_id,
            "created_by_ref": identity_id,
            "created": created_iso,
            "modified": now_iso,
            "name": aid,
            "external_references": [{
                "source_name": "mitre-attack",
                "external_id": aid,
            }],
            "object_marking_refs": [marking_id],
        }));
        if let Some(first_ind) = indicator_ids.first() {
            let rel_id = format!(
                "relationship--{}",
                deterministic_stix_uuid("rel", &format!("{first_ind}:indicates:{ap_id}"))
            );
            objects.push(json!({
                "type": "relationship",
                "spec_version": "2.1",
                "id": rel_id,
                "created_by_ref": identity_id,
                "created": created_iso,
                "modified": now_iso,
                "relationship_type": "indicates",
                "source_ref": first_ind,
                "target_ref": ap_id,
                "object_marking_refs": [marking_id],
            }));
        }
    }

    let bundle_id = format!(
        "bundle--{}",
        deterministic_stix_uuid("bundle:submission", &submission.sid)
    );
    (
        json!({
            "type": "bundle",
            "id": bundle_id,
            "objects": objects,
        }),
        indicator_count,
    )
}

/// Build a standards-compliant **STIX 2.1 Bundle** for a Gantry `Alert`.
pub fn build_stix_bundle_for_alert(alert: &Alert) -> (Value, usize) {
    let now_iso = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let created_iso = alert
        .reporting_ts
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let (marking_id, tlp_name) = stix_tlp_marking_for_classification(&alert.classification);
    let identity_id = format!(
        "identity--{}",
        deterministic_stix_uuid("identity", "gantry-cds")
    );
    let sha = alert.file.sha256.to_ascii_lowercase();
    let file_id = format!("file--{}", deterministic_stix_uuid("file", &sha));
    let ind_id = format!(
        "indicator--{}",
        deterministic_stix_uuid("indicator:alert", &alert.alert_id)
    );

    let mut objects = vec![
        json!({
            "type": "identity",
            "spec_version": "2.1",
            "id": identity_id,
            "created": "2026-01-01T00:00:00.000Z",
            "modified": "2026-01-01T00:00:00.000Z",
            "name": "Gantry Cross-Domain Security Gateway",
            "identity_class": "system",
        }),
        json!({
            "type": "marking-definition",
            "spec_version": "2.1",
            "id": marking_id,
            "created": "2022-10-01T00:00:00.000Z",
            "definition_type": "tlp",
            "name": format!("TLP:{}", tlp_name.to_ascii_uppercase()),
            "definition": { "tlp": tlp_name },
        }),
        json!({
            "type": "file",
            "spec_version": "2.1",
            "id": file_id,
            "name": alert.file.name,
            "size": alert.file.size,
            "hashes": { "SHA-256": sha },
            "object_marking_refs": [marking_id],
        }),
        json!({
            "type": "indicator",
            "spec_version": "2.1",
            "id": ind_id,
            "created_by_ref": identity_id,
            "created": created_iso,
            "modified": now_iso,
            "name": format!("Gantry Alert {}: {}", alert.alert_id, alert.file.name),
            "indicator_types": ["malicious-activity"],
            "pattern": format!("[file:hashes.'SHA-256' = '{}']", sha),
            "pattern_type": "stix",
            "valid_from": created_iso,
            "confidence": ((alert.al.score.clamp(0, 1000) as f64 / 10.0).round() as u32).clamp(25, 100),
            "labels": alert.labels,
            "object_marking_refs": [marking_id],
        }),
    ];

    let mut count = 1usize;
    for dom in alert.al.domain.iter().take(25) {
        let did = format!(
            "indicator--{}",
            deterministic_stix_uuid("indicator:alert:dom", &format!("{}:{dom}", alert.alert_id))
        );
        objects.push(json!({
            "type": "indicator",
            "spec_version": "2.1",
            "id": did,
            "created_by_ref": identity_id,
            "created": created_iso,
            "modified": now_iso,
            "name": format!("Alert {} domain: {dom}", alert.alert_id),
            "indicator_types": ["malicious-activity"],
            "pattern": format!("[domain-name:value = '{}']", dom.replace('\'', "")),
            "pattern_type": "stix",
            "valid_from": created_iso,
            "object_marking_refs": [marking_id],
        }));
        count += 1;
    }

    let bundle_id = format!(
        "bundle--{}",
        deterministic_stix_uuid("bundle:alert", &alert.alert_id)
    );
    (
        json!({
            "type": "bundle",
            "id": bundle_id,
            "objects": objects,
        }),
        count,
    )
}

// ============================================================================
// 5. Auth Header Helpers & Connector Operations (OpenCTI / MISP / TAXII 2.1)
// ============================================================================

fn build_auth_headers(cfg: &TipConnectorConfig) -> anyhow::Result<HeaderMap> {
    let mut headers = HeaderMap::new();
    match cfg.kind {
        TipKind::Opencti => {
            headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            if let Some(tok) = cfg
                .api_token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                headers.insert(
                    AUTHORIZATION,
                    HeaderValue::from_str(&format!("Bearer {tok}"))
                        .map_err(|e| anyhow!("Invalid OpenCTI bearer token header: {e}"))?,
                );
            }
        }
        TipKind::Misp => {
            headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            if let Some(tok) = cfg
                .api_token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                headers.insert(
                    AUTHORIZATION,
                    HeaderValue::from_str(tok)
                        .map_err(|e| anyhow!("Invalid MISP API key header: {e}"))?,
                );
            }
        }
        TipKind::Taxii2 => {
            headers.insert(
                ACCEPT,
                HeaderValue::from_static("application/taxii+json;version=2.1"),
            );
            if let Some(tok) = cfg
                .api_token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                headers.insert(
                    AUTHORIZATION,
                    HeaderValue::from_str(&format!("Bearer {tok}"))
                        .map_err(|e| anyhow!("Invalid TAXII bearer token header: {e}"))?,
                );
            } else if let (Some(u), Some(p)) = (
                cfg.username.as_deref().filter(|s| !s.trim().is_empty()),
                cfg.password.as_deref().filter(|s| !s.trim().is_empty()),
            ) {
                let b64 = base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}"));
                headers.insert(
                    AUTHORIZATION,
                    HeaderValue::from_str(&format!("Basic {b64}"))
                        .map_err(|e| anyhow!("Invalid TAXII Basic Auth header: {e}"))?,
                );
            }
        }
    }
    Ok(headers)
}

fn opencti_graphql_url(base_url: &str) -> String {
    let trimmed = base_url.trim_end_matches('/');
    if trimmed.ends_with("/graphql") {
        trimmed.to_string()
    } else {
        format!("{trimmed}/graphql")
    }
}

/// Test connectivity and authentication against an OpenCTI, MISP, or TAXII 2.1 endpoint.
pub async fn test_tip_connector(cfg: &TipConnectorConfig) -> TipTestResult {
    let started = std::time::Instant::now();
    let res = test_tip_connector_inner(cfg).await;
    let latency_ms = started.elapsed().as_millis() as u64;
    match res {
        Ok((version, detail)) => TipTestResult {
            connector_id: cfg.id.clone(),
            kind: cfg.kind,
            reachable: true,
            server_version: version,
            detail,
            latency_ms,
        },
        Err(err) => TipTestResult {
            connector_id: cfg.id.clone(),
            kind: cfg.kind,
            reachable: false,
            server_version: None,
            detail: err.to_string(),
            latency_ms,
        },
    }
}

async fn test_tip_connector_inner(
    cfg: &TipConnectorConfig,
) -> anyhow::Result<(Option<String>, String)> {
    let client = build_tip_http_client(&cfg.url).await?;
    let headers = build_auth_headers(cfg)?;
    match cfg.kind {
        TipKind::Opencti => {
            let url = opencti_graphql_url(&cfg.url);
            let resp = client
                .post(&url)
                .headers(headers)
                .json(&json!({ "query": "{ about { version } }" }))
                .send()
                .await
                .map_err(|e| anyhow!("OpenCTI connection failed: {e}"))?;
            let body = read_bounded_json(resp).await?;
            if let Some(errs) = body.get("errors").and_then(Value::as_array) {
                if !errs.is_empty() {
                    bail!("OpenCTI GraphQL error: {}", errs[0]);
                }
            }
            let ver = body
                .pointer("/data/about/version")
                .and_then(Value::as_str)
                .map(str::to_string);
            Ok((ver, "OpenCTI GraphQL endpoint reachable".to_string()))
        }
        TipKind::Misp => {
            let url = format!("{}/servers/getVersion", cfg.url.trim_end_matches('/'));
            let resp = client
                .get(&url)
                .headers(headers)
                .send()
                .await
                .map_err(|e| anyhow!("MISP connection failed: {e}"))?;
            let body = read_bounded_json(resp).await?;
            let ver = body
                .get("version")
                .and_then(Value::as_str)
                .map(str::to_string);
            Ok((ver, "MISP REST API reachable".to_string()))
        }
        TipKind::Taxii2 => {
            let col = cfg
                .collection_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow!("TAXII 2.1 connector requires 'collection_id'"))?;
            let url = format!("{}/collections/{col}/", cfg.url.trim_end_matches('/'));
            let resp = client
                .get(&url)
                .headers(headers)
                .send()
                .await
                .map_err(|e| anyhow!("TAXII 2.1 connection failed: {e}"))?;
            let body = read_bounded_json(resp).await?;
            let title = body
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or(col)
                .to_string();
            Ok((
                Some("TAXII 2.1".to_string()),
                format!("TAXII 2.1 collection '{title}' reachable"),
            ))
        }
    }
}

/// Pull inbound IOCs from OpenCTI, MISP, or TAXII 2.1 into a batch of Gantry `BadlistEntry` items.
pub async fn sync_tip_connector(
    cfg: &TipConnectorConfig,
    max_entries: usize,
) -> anyhow::Result<TipSyncBatch> {
    let cap = max_entries.clamp(1, MAX_STIX_OBJECTS_HARD_CAP);
    let client = build_tip_http_client(&cfg.url).await?;
    let headers = build_auth_headers(cfg)?;
    let source_name = format!("tip:{}:{}", cfg.kind.as_str(), cfg.id);

    match cfg.kind {
        TipKind::Taxii2 => {
            let col = cfg
                .collection_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow!("TAXII 2.1 connector requires 'collection_id'"))?;
            let mut url = format!(
                "{}/collections/{col}/objects/?limit={cap}",
                cfg.url.trim_end_matches('/')
            );
            if let Some(since) = cfg.last_sync_at {
                url.push_str(&format!(
                    "&added_after={}",
                    since.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
                ));
            }
            let resp = client
                .get(&url)
                .headers(headers)
                .send()
                .await
                .map_err(|e| anyhow!("TAXII 2.1 objects fetch failed: {e}"))?;
            let body = read_bounded_json(resp).await?;
            let raw_objects_seen = body
                .get("objects")
                .and_then(Value::as_array)
                .map(|a| a.len())
                .unwrap_or(0);
            let serialized = serde_json::to_string(&body)?;
            let (entries, skipped, errors) = parse_stix_bundle_to_badlist(
                &serialized,
                &source_name,
                &cfg.default_classification,
                cap,
            );
            Ok(TipSyncBatch {
                entries,
                raw_objects_seen,
                skipped,
                errors,
            })
        }
        TipKind::Opencti => {
            let url = opencti_graphql_url(&cfg.url);
            let query = r#"
                query GantrySyncIndicators($first: Int!) {
                    indicators(first: $first, orderBy: created_at, orderMode: desc) {
                        edges {
                            node {
                                id
                                name
                                pattern
                                pattern_type
                                x_opencti_score
                                confidence
                                objectMarking { definition_type definition }
                            }
                        }
                    }
                }
            "#;
            let resp = client
                .post(&url)
                .headers(headers)
                .json(&json!({
                    "query": query,
                    "variables": { "first": cap.min(500) }
                }))
                .send()
                .await
                .map_err(|e| anyhow!("OpenCTI GraphQL sync failed: {e}"))?;
            let body = read_bounded_json(resp).await?;
            if let Some(errs) = body.get("errors").and_then(Value::as_array) {
                if !errs.is_empty() {
                    bail!("OpenCTI GraphQL sync error: {}", errs[0]);
                }
            }
            let edges = body
                .pointer("/data/indicators/edges")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let raw_objects_seen = edges.len();
            let mut entries = Vec::new();
            let mut seen = BTreeSet::new();
            let mut skipped = 0usize;
            let mut unreadable = 0usize;

            for edge in &edges {
                let Some(node) = edge.get("node") else {
                    skipped += 1;
                    continue;
                };
                let pattern = node.get("pattern").and_then(Value::as_str).unwrap_or("");
                let name = node
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("OpenCTI Indicator");
                let score = node
                    .get("x_opencti_score")
                    .and_then(Value::as_i64)
                    .unwrap_or(50);
                let text = |m: &Value, key: &str| {
                    m.get(key).and_then(Value::as_str).unwrap_or("").to_string()
                };
                let labels: Vec<String> = node
                    .get("objectMarking")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .map(|m| (text(m, "definition_type"), text(m, "definition")))
                    .filter(|(kind, label)| !is_unclassified_marking(kind, label))
                    .map(|(_, label)| label)
                    .collect();
                let marking = strictest_marking(
                    labels.iter().map(String::as_str),
                    &cfg.default_classification,
                );
                let cls = marking.classification;
                let reason = format!("OpenCTI (score={score}): {name}");
                let parsed = parse_stix_pattern_to_badlist(pattern, &source_name, &reason, &cls);
                if parsed.is_empty() {
                    skipped += 1;
                } else {
                    unreadable += usize::from(marking.unreadable);
                    for e in parsed {
                        if entries.len() >= cap {
                            skipped += 1;
                            break;
                        }
                        if !add_or_raise(&mut entries, &mut seen, e) {
                            skipped += 1;
                        }
                    }
                }
            }

            Ok(TipSyncBatch {
                entries,
                raw_objects_seen,
                skipped,
                errors: (unreadable > 0)
                    .then(|| unreadable_marking_note(unreadable))
                    .into_iter()
                    .collect(),
            })
        }
        TipKind::Misp => {
            let url = format!("{}/attributes/restSearch", cfg.url.trim_end_matches('/'));
            let mut payload = json!({
                "returnFormat": "json",
                "to_ids": 1,
                "type": ["sha256", "md5", "sha1", "domain", "ip-dst", "ip-src", "url"],
                "limit": cap.min(10_000),
                // Off by default in MISP. Without it a `tlp:red` set on the event is not returned.
                "includeEventTags": true,
            });
            if !cfg.filter_tags.is_empty() {
                payload["tags"] = json!(cfg.filter_tags);
            }
            let resp = client
                .post(&url)
                .headers(headers)
                .json(&payload)
                .send()
                .await
                .map_err(|e| anyhow!("MISP attributes restSearch failed: {e}"))?;
            let body = read_bounded_json(resp).await?;
            parse_misp_attributes_response(&body, &source_name, &cfg.default_classification, cap)
        }
    }
}

/// Parse a MISP `/attributes/restSearch` JSON response into a `TipSyncBatch`.
pub fn parse_misp_attributes_response(
    body: &Value,
    source_name: &str,
    default_classification: &str,
    max_entries: usize,
) -> anyhow::Result<TipSyncBatch> {
    let attrs = body
        .pointer("/response/Attribute")
        .or_else(|| body.get("Attribute"))
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("MISP response missing 'response.Attribute' array"))?;

    let mut entries = Vec::new();
    let mut seen = BTreeSet::new();
    let mut skipped = 0usize;
    let mut errors = Vec::new();
    let mut unreadable = 0usize;

    for attr in attrs {
        if entries.len() >= max_entries {
            skipped += 1;
            continue;
        }
        let attr_type = attr
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let value = attr
            .get("value")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if value.is_empty() {
            skipped += 1;
            continue;
        }
        let event_info = attr
            .pointer("/Event/info")
            .and_then(Value::as_str)
            .or_else(|| attr.get("comment").and_then(Value::as_str))
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("MISP IOC");
        let tag_names = [attr.get("Tag"), attr.pointer("/Event/Tag")]
            .into_iter()
            .flatten()
            .filter_map(Value::as_array)
            .flatten()
            .filter_map(|t| t.get("name").and_then(Value::as_str))
            .filter(|n| n.trim().to_ascii_lowercase().starts_with("tlp:"));
        let marking = strictest_marking(tag_names, default_classification);
        let cls = marking.classification;
        let reason = format!("MISP ({attr_type}): {event_info}");

        let entry = match attr_type.as_str() {
            "sha256" => make_hash_badlist_entry(
                Some(value.to_string()),
                None,
                None,
                source_name,
                reason,
                cls,
            ),
            "sha1" => make_hash_badlist_entry(
                None,
                Some(value.to_string()),
                None,
                source_name,
                reason,
                cls,
            ),
            "md5" => make_hash_badlist_entry(
                None,
                None,
                Some(value.to_string()),
                source_name,
                reason,
                cls,
            ),
            "domain" | "hostname" => make_tag_badlist_entry(
                "network.static.domain",
                &value.to_ascii_lowercase(),
                source_name,
                reason,
                cls,
            ),
            "ip-dst" | "ip-src" => {
                make_tag_badlist_entry("network.static.ip", value, source_name, reason, cls)
            }
            "url" | "uri" => {
                make_tag_badlist_entry("network.static.uri", value, source_name, reason, cls)
            }
            _ => None,
        };

        match entry {
            Some(e) => {
                unreadable += usize::from(marking.unreadable);
                if !add_or_raise(&mut entries, &mut seen, e) {
                    skipped += 1;
                }
            }
            None => {
                skipped += 1;
                if errors.len() < MAX_TIP_ERRORS
                    && matches!(attr_type.as_str(), "sha256" | "sha1" | "md5")
                {
                    errors.push(format!("Invalid MISP {attr_type} hash value skipped"));
                }
            }
        }
    }

    if unreadable > 0 {
        errors.push(unreadable_marking_note(unreadable));
    }
    Ok(TipSyncBatch {
        entries,
        raw_objects_seen: attrs.len(),
        skipped,
        errors,
    })
}

/// Live IOC reputation lookup against an enabled OpenCTI or MISP connector, enforcing `TLP:RED` /
/// AU PSPF `PROTECTED+` outbound protection.
pub async fn lookup_tip_ioc(
    cfg: &TipConnectorConfig,
    ioc_type: &str,
    value: &str,
    classification: &str,
) -> anyhow::Result<Option<IocReputationResult>> {
    if !cfg.enabled || !cfg.enable_live_lookup {
        return Ok(None);
    }
    if is_tlp_red(classification) {
        bail!(
            "Outbound TIP lookup to '{}' blocked: classification '{}' is restricted for external transmission",
            cfg.name,
            classification
        );
    }

    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let client = build_tip_http_client(&cfg.url).await?;
    let headers = build_auth_headers(cfg)?;

    match cfg.kind {
        TipKind::Opencti => {
            let url = opencti_graphql_url(&cfg.url);
            let query = r#"
                query GantryLookupIoc($search: String!) {
                    indicators(search: $search, first: 5) {
                        edges {
                            node {
                                id
                                name
                                pattern
                                x_opencti_score
                                confidence
                                objectLabel { value }
                            }
                        }
                    }
                }
            "#;
            let resp = client
                .post(&url)
                .headers(headers)
                .json(&json!({ "query": query, "variables": { "search": trimmed } }))
                .send()
                .await
                .map_err(|e| anyhow!("OpenCTI IOC lookup failed: {e}"))?;
            let body = read_bounded_json(resp).await?;
            let edges = body
                .pointer("/data/indicators/edges")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if edges.is_empty() {
                return Ok(None);
            }
            let mut max_score = 0i64;
            let mut sources = Vec::new();
            let mut categories = Vec::new();
            for edge in &edges {
                if let Some(node) = edge.get("node") {
                    let score = node
                        .get("x_opencti_score")
                        .and_then(Value::as_i64)
                        .unwrap_or(50);
                    max_score = max_score.max(score);
                    if let Some(name) = node.get("name").and_then(Value::as_str) {
                        sources.push(format!("OpenCTI: {name} (score={score})"));
                    }
                    if let Some(lbls) = node.get("objectLabel").and_then(Value::as_array) {
                        for l in lbls {
                            if let Some(v) = l.get("value").and_then(Value::as_str) {
                                categories.push(v.to_string());
                            }
                        }
                    }
                }
            }
            let verdict = if max_score >= 70 {
                "malicious"
            } else if max_score >= 35 {
                "suspicious"
            } else {
                "info"
            };
            Ok(Some(IocReputationResult {
                ioc_type: ioc_type.to_string(),
                value: trimmed.to_string(),
                provider: format!("opencti:{}", cfg.id),
                detected_by: edges.len() as u64,
                total_sources: edges.len() as u64,
                verdict: verdict.to_string(),
                categories,
                cached: false,
                raw_summary: json!({
                    "max_opencti_score": max_score,
                    "sources": sources,
                }),
            }))
        }
        TipKind::Misp => {
            let url = format!("{}/attributes/restSearch", cfg.url.trim_end_matches('/'));
            let resp = client
                .post(&url)
                .headers(headers)
                .json(&json!({
                    "returnFormat": "json",
                    "value": trimmed,
                    "limit": 10,
                }))
                .send()
                .await
                .map_err(|e| anyhow!("MISP IOC lookup failed: {e}"))?;
            let body = read_bounded_json(resp).await?;
            let attrs = body
                .pointer("/response/Attribute")
                .or_else(|| body.get("Attribute"))
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if attrs.is_empty() {
                return Ok(None);
            }
            let mut to_ids_hits = 0u32;
            let mut sources = Vec::new();
            let mut categories = Vec::new();
            for a in &attrs {
                let to_ids = a.get("to_ids").and_then(Value::as_bool).unwrap_or(false)
                    || a.get("to_ids").and_then(Value::as_i64) == Some(1);
                if to_ids {
                    to_ids_hits += 1;
                }
                let info = a
                    .pointer("/Event/info")
                    .and_then(Value::as_str)
                    .or_else(|| a.get("category").and_then(Value::as_str))
                    .unwrap_or("MISP Event");
                sources.push(format!("MISP: {info}"));
                if let Some(cat) = a.get("category").and_then(Value::as_str) {
                    categories.push(cat.to_string());
                }
            }
            let verdict = if to_ids_hits > 0 {
                "malicious"
            } else {
                "suspicious"
            };
            Ok(Some(IocReputationResult {
                ioc_type: ioc_type.to_string(),
                value: trimmed.to_string(),
                provider: format!("misp:{}", cfg.id),
                detected_by: attrs.len() as u64,
                total_sources: attrs.len() as u64,
                verdict: verdict.to_string(),
                categories,
                cached: false,
                raw_summary: json!({
                    "to_ids_hits": to_ids_hits,
                    "sources": sources,
                }),
            }))
        }
        TipKind::Taxii2 => Ok(None),
    }
}

/// Push a confirmed Gantry `Submission` and its extracted indicators outbound to OpenCTI
/// (as a STIX 2.1 Bundle via `stixBundlePush`) or MISP (as a MISP Event via `/events/add`).
///
/// Strictly enforces `is_tlp_red(&submission.classification)` fail-closed so `TLP:RED`,
/// `TLP:AMBER+STRICT`, and AU PSPF `PROTECTED`/`SECRET`/`TOP SECRET` intelligence is never
/// exported out of band.
pub async fn push_submission_to_tip(
    cfg: &TipConnectorConfig,
    submission: &Submission,
    results: &BTreeMap<String, AnalysisResult>,
) -> anyhow::Result<TipPushResult> {
    if !cfg.enabled || !cfg.enable_outbound_push {
        bail!("Outbound push is disabled on TIP connector '{}'", cfg.id);
    }
    if is_tlp_red(&submission.classification) {
        bail!(
            "Blocked outbound TIP push for submission '{}': classification '{}' is restricted for external transmission",
            submission.sid,
            submission.classification
        );
    }

    let client = build_tip_http_client(&cfg.url).await?;
    let headers = build_auth_headers(cfg)?;

    match cfg.kind {
        TipKind::Opencti => {
            let (bundle, indicator_count) = build_stix_bundle_for_submission(submission, results);
            let bundle_str = serde_json::to_string(&bundle)?;
            let connector_id = cfg
                .opencti_connector_id
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| deterministic_stix_uuid("opencti-connector", &cfg.id));

            let url = opencti_graphql_url(&cfg.url);
            let mutation = r#"
                mutation GantryPushStixBundle($connectorId: String!, $bundle: String!) {
                    stixBundlePush(connectorId: $connectorId, bundle: $bundle)
                }
            "#;
            let resp = client
                .post(&url)
                .headers(headers)
                .json(&json!({
                    "query": mutation,
                    "variables": {
                        "connectorId": connector_id,
                        "bundle": bundle_str,
                    }
                }))
                .send()
                .await
                .map_err(|e| anyhow!("OpenCTI stixBundlePush failed: {e}"))?;
            let body = read_bounded_json(resp).await?;
            if let Some(errs) = body.get("errors").and_then(Value::as_array) {
                if !errs.is_empty() {
                    bail!("OpenCTI GraphQL push error: {}", errs[0]);
                }
            }
            let remote_id = bundle.get("id").and_then(Value::as_str).map(str::to_string);
            Ok(TipPushResult {
                connector_id: cfg.id.clone(),
                kind: cfg.kind,
                submission_id: submission.sid.clone(),
                pushed: true,
                remote_id,
                indicators_exported: indicator_count,
                detail: format!("Pushed STIX 2.1 bundle ({indicator_count} indicators) to OpenCTI"),
                pushed_at: Utc::now(),
            })
        }
        TipKind::Misp => {
            let (domains, ips, uris, signatures, attacks) = collect_submission_iocs(results);
            let (_, tlp_name) = stix_tlp_marking_for_classification(&submission.classification);
            let mut attributes = Vec::new();
            for f in &submission.files {
                attributes.push(json!({
                    "category": "Payload delivery",
                    "type": "sha256",
                    "value": f.sha256.to_ascii_lowercase(),
                    "to_ids": submission.max_score >= 500,
                    "comment": format!("Gantry file: {}", f.name),
                }));
            }
            for dom in domains.iter().take(50) {
                attributes.push(json!({
                    "category": "Network activity",
                    "type": "domain",
                    "value": dom,
                    "to_ids": submission.max_score >= 500,
                    "comment": "Extracted by Gantry CDS",
                }));
            }
            for ip in ips.iter().take(50) {
                attributes.push(json!({
                    "category": "Network activity",
                    "type": "ip-dst",
                    "value": ip,
                    "to_ids": submission.max_score >= 500,
                    "comment": "Extracted by Gantry CDS",
                }));
            }
            for uri in uris.iter().take(50) {
                attributes.push(json!({
                    "category": "Network activity",
                    "type": "url",
                    "value": uri,
                    "to_ids": submission.max_score >= 500,
                    "comment": "Extracted by Gantry CDS",
                }));
            }

            let mut tags = vec![
                json!({ "name": format!("tlp:{tlp_name}") }),
                json!({ "name": "source:gantry-cds" }),
                json!({ "name": format!("gantry:verdict=\"{}\"", submission.verdict.as_str()) }),
            ];
            for aid in attacks.iter().take(20) {
                tags.push(json!({ "name": format!("mitre-attack:{aid}") }));
            }
            for sig in signatures.iter().take(10) {
                tags.push(json!({ "name": format!("gantry:sig=\"{sig}\"") }));
            }

            let event_payload = json!({
                "Event": {
                    "info": format!(
                        "Gantry CDS {} submission {} (score={})",
                        submission.verdict.as_str(),
                        submission.sid,
                        submission.max_score
                    ),
                    "distribution": 0, // Your organisation only (safe default)
                    "threat_level_id": if submission.max_score >= 500 { 1 } else if submission.max_score >= 100 { 2 } else { 3 },
                    "analysis": 2, // Completed
                    "Attribute": attributes,
                    "Tag": tags,
                }
            });

            let url = format!("{}/events/add", cfg.url.trim_end_matches('/'));
            let resp = client
                .post(&url)
                .headers(headers)
                .json(&event_payload)
                .send()
                .await
                .map_err(|e| anyhow!("MISP /events/add failed: {e}"))?;
            let body = read_bounded_json(resp).await?;
            let remote_id = body
                .pointer("/Event/uuid")
                .or_else(|| body.pointer("/Event/id"))
                .and_then(|v| {
                    v.as_str()
                        .map(str::to_string)
                        .or_else(|| v.as_i64().map(|n| n.to_string()))
                });
            let count = attributes.len();
            Ok(TipPushResult {
                connector_id: cfg.id.clone(),
                kind: cfg.kind,
                submission_id: submission.sid.clone(),
                pushed: true,
                remote_id,
                indicators_exported: count,
                detail: format!("Published MISP Event with {count} attributes"),
                pushed_at: Utc::now(),
            })
        }
        TipKind::Taxii2 => {
            bail!("TAXII 2.1 connector is pull-only; use OpenCTI or MISP for outbound push (or GET /api/v4/intel/stix/submission/{{sid}} to export a STIX 2.1 bundle)")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gantry_models::{
        SubmissionFile, SubmissionParams, SubmissionState, SubmissionTimes, Verdict,
    };

    #[test]
    fn parses_stix21_bundle_patterns_and_tlp_markings() {
        let sha = "a".repeat(64);
        let bundle = json!({
            "type": "bundle",
            "id": "bundle--11111111-1111-4111-8111-111111111111",
            "objects": [
                {
                    "type": "indicator",
                    "spec_version": "2.1",
                    "id": "indicator--1",
                    "name": "APT Dropper",
                    "pattern": format!("[file:hashes.'SHA-256' = '{sha}' OR domain-name:value = 'c2.evil.example']"),
                    "pattern_type": "stix",
                    "object_marking_refs": [STIX_TLP_GREEN_ID]
                },
                {
                    "type": "ipv4-addr",
                    "spec_version": "2.1",
                    "id": "ipv4-addr--1",
                    "value": "198.51.100.42",
                    "object_marking_refs": [STIX_TLP_AMBER_ID]
                }
            ]
        })
        .to_string();

        let (entries, _skipped, errors) =
            parse_stix_bundle_to_badlist(&bundle, "ctis-taxii", "TLP:CLEAR", 100);
        assert!(errors.is_empty());
        assert_eq!(entries.len(), 3);
        assert!(entries
            .iter()
            .any(|e| e.hashes.sha256.as_deref() == Some(sha.as_str())
                && e.classification == "TLP:GREEN"));
        assert!(entries.iter().any(|e| e
            .tag
            .as_ref()
            .is_some_and(|t| t.value == "c2.evil.example")
            && e.classification == "TLP:GREEN"));
        assert!(entries.iter().any(
            |e| e.tag.as_ref().is_some_and(|t| t.value == "198.51.100.42")
                && e.classification == "TLP:AMBER"
        ));
    }

    #[test]
    fn builds_deterministic_stix21_bundle_for_submission() {
        let sub = Submission {
            sid: "sid-stix-001".to_string(),
            state: SubmissionState::Completed,
            classification: "TLP:GREEN".to_string(),
            times: SubmissionTimes {
                submitted: Utc::now(),
                completed: Some(Utc::now()),
            },
            params: SubmissionParams::default(),
            files: vec![SubmissionFile {
                name: "dropper.exe".to_string(),
                sha256: "b".repeat(64),
                size: 4096,
            }],
            max_score: 900,
            file_count: 1,
            error_count: 0,
            results: Vec::new(),
            errors: Vec::new(),
            metadata: BTreeMap::new(),
            verdict: Verdict::Malicious,
            verdict_votes: Default::default(),
            per_file_scores: BTreeMap::new(),
            expiry_ts: None,
            archived: false,
        };
        let (bundle, count) = build_stix_bundle_for_submission(&sub, &BTreeMap::new());
        assert_eq!(count, 1);
        assert_eq!(bundle["type"], "bundle");
        let objs = bundle["objects"].as_array().unwrap();
        assert!(objs.iter().any(|o| o["type"] == "identity"));
        assert!(objs
            .iter()
            .any(|o| o["type"] == "marking-definition" && o["id"] == STIX_TLP_GREEN_ID));
        assert!(objs.iter().any(|o| o["type"] == "file"));
        assert!(objs
            .iter()
            .any(|o| o["type"] == "indicator" && o["pattern_type"] == "stix"));
    }

    #[test]
    fn parses_misp_rest_search_attributes() {
        let sha = "c".repeat(64);
        let body = json!({
            "response": {
                "Attribute": [
                    {
                        "type": "sha256",
                        "value": sha,
                        "to_ids": true,
                        "Event": { "info": "APT29 Beacon" },
                        "Tag": [{ "name": "tlp:amber" }]
                    },
                    {
                        "type": "domain",
                        "value": "beacon.evil.example",
                        "to_ids": true,
                        "Event": { "info": "APT29 Beacon" }
                    }
                ]
            }
        });
        let batch =
            parse_misp_attributes_response(&body, "tip:misp:corp", "TLP:CLEAR", 100).unwrap();
        assert_eq!(batch.entries.len(), 2);
        assert_eq!(batch.entries[0].classification, "TLP:AMBER");
        assert_eq!(batch.entries[1].classification, "TLP:CLEAR");
    }

    #[tokio::test]
    async fn blocks_ssrf_metadata_hosts_for_tip_clients() {
        assert!(
            build_tip_http_client("http://169.254.169.254/latest/meta-data")
                .await
                .is_err()
        );
        assert!(
            build_tip_http_client("http://metadata.google.internal/computeMetadata/v1")
                .await
                .is_err()
        );
    }

    #[test]
    fn exported_tlp_marking_never_understates_the_classification() {
        for (classification, want) in [
            ("TLP:CLEAR", "clear"),
            ("TLP:GREEN", "green"),
            ("TLP:AMBER", "amber"),
            ("TLP:AMBER+STRICT", "amber+strict"),
            ("TLP:RED", "red"),
            ("OFFICIAL", "green"),
            ("O", "green"),
            // Every spelling, including the canonical one, which used to be exported as CLEAR.
            ("OFFICIAL: Sensitive", "amber"),
            ("OFFICIAL:SENSITIVE", "amber"),
            ("O:S", "amber"),
            ("OS", "amber"),
            ("PROTECTED", "amber+strict"),
            ("P", "amber+strict"),
            ("SECRET", "red"),
            ("TOP SECRET", "red"),
            ("TS", "red"),
            ("OFFICIAL: Sensitive//PERSONAL PRIVACY", "amber+strict"),
            ("OFFICIAL: Sensitive//AUSTEO", "amber+strict"),
            ("SECRET//AUSTEO", "red"),
            ("", "red"),
            ("SOMETHING ELSE", "red"),
        ] {
            let got = stix_tlp_marking_for_classification(classification).1;
            assert_eq!(got, want, "{classification:?}");
        }
    }

    #[test]
    fn imported_stix_marking_is_never_understated() {
        let red2 = "marking-definition--00000000-0000-4000-8000-000000000001";
        let copyright = "marking-definition--00000000-0000-4000-8000-000000000002";
        let national = "marking-definition--00000000-0000-4000-8000-000000000003";
        let foreign = "marking-definition--00000000-0000-4000-8000-000000000004";
        let missing = "marking-definition--00000000-0000-4000-8000-000000000005";
        let import = |refs: Vec<&str>| {
            let bundle = json!({ "type": "bundle", "objects": [
                { "type": "marking-definition", "id": red2, "name": "TLP:RED",
                  "extensions": { "extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d":
                      { "extension_type": "property-extension", "tlp_2_0": "red" } } },
                { "type": "marking-definition", "id": copyright, "definition_type": "statement",
                  "definition": { "statement": "Copyright 2026" } },
                { "type": "marking-definition", "id": national, "name": "OFFICIAL: Sensitive" },
                { "type": "marking-definition", "id": foreign, "name": "COSMIC EYES" },
                { "type": "ipv4-addr", "id": "ipv4-addr--1", "value": "198.51.100.42",
                  "object_marking_refs": refs },
            ]});
            let (entries, _, notes) =
                parse_stix_bundle_to_badlist(&bundle.to_string(), "t", "TLP:CLEAR", 10);
            (entries[0].classification.clone(), !notes.is_empty())
        };
        let ok = |c: &str| (c.to_string(), false);
        let unreadable = ("TLP:RED".to_string(), true);
        assert_eq!(import(vec![]), ok("TLP:CLEAR"));
        assert_eq!(import(vec![red2]), ok("TLP:RED"));
        assert_eq!(import(vec![copyright]), ok("TLP:CLEAR"));
        assert_eq!(import(vec![national]), ok("OFFICIAL: SENSITIVE"));
        assert_eq!(
            import(vec![STIX_TLP_GREEN_ID, STIX_TLP_AMBER_ID]),
            ok("TLP:AMBER")
        );
        assert_eq!(import(vec![STIX_TLP_GREEN_ID, missing]), ok("TLP:GREEN"));
        assert_eq!(import(vec![foreign]), unreadable);
        assert_eq!(import(vec![STIX_TLP_GREEN_ID, foreign]), unreadable);
        assert_eq!(import(vec![missing]), unreadable);
    }

    #[test]
    fn imported_misp_marking_uses_the_strictest_tag_on_attribute_or_event() {
        let attr = |value: &str, tags: &[&str], event_tags: &[&str]| {
            let names = |t: &[&str]| t.iter().map(|n| json!({ "name": n })).collect::<Vec<_>>();
            json!({ "type": "domain", "value": value, "Tag": names(tags),
                    "Event": { "info": "e", "Tag": names(event_tags) } })
        };
        let import = |attrs: Vec<Value>| {
            let body = json!({ "response": { "Attribute": attrs } });
            parse_misp_attributes_response(&body, "t", "TLP:CLEAR", 10).unwrap()
        };
        for (tags, event_tags, want) in [
            (&[][..], &[][..], "TLP:CLEAR"),
            (&["tlp:white"], &[], "TLP:WHITE"),
            (&["tlp:green", "tlp:red"], &[], "TLP:RED"),
            (&[], &["tlp:amber"], "TLP:AMBER"),
            (&["tlp:clear"], &["tlp:amber+strict"], "TLP:AMBER+STRICT"),
            (&["tlp:unclear"], &[], "TLP:RED"),
            (&["osint:source"], &[], "TLP:CLEAR"),
        ] {
            let batch = import(vec![attr("a.example", tags, event_tags)]);
            assert_eq!(
                batch.entries[0].classification, want,
                "{tags:?} {event_tags:?}"
            );
            assert_eq!(batch.errors.is_empty(), tags != ["tlp:unclear"]);
        }
        // The same indicator in two events keeps the stricter marking, in either order.
        for order in [["tlp:green", "tlp:red"], ["tlp:red", "tlp:green"]] {
            let batch = import(
                order
                    .iter()
                    .map(|t| attr("a.example", &[*t], &[]))
                    .collect(),
            );
            assert_eq!(batch.entries.len(), 1);
            assert_eq!(batch.entries[0].classification, "TLP:RED");
            assert_eq!(batch.entries[0].sources[0].classification, "TLP:RED");
        }
    }
}
