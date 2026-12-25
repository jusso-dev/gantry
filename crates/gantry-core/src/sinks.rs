use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use chrono::{DateTime, SecondsFormat, Utc};
use futures::future::join_all;
use gantry_markings::ClassificationEngine;
use gantry_models::{
    Alert, AlertStatus, CdrAnalysisReport, CdrOutcome, FileInfo, LiveEvent, ResultSection,
    Submission, TransferQuarantineItem, Verdict,
};
use gantry_services::external_intel::{is_restricted_for_egress, is_tlp_red};
use gantry_services::net_guard::{is_metadata_host, is_special_purpose};
use gantry_store::{AuditLogEntry, Datastore, EventHub, SiemSinkRow};
use parking_lot::{Mutex, RwLock};
use reqwest::header::{HeaderName, HeaderValue};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{broadcast, mpsc, watch};
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::directional::is_forbidden_callback_ip;
use crate::error::{CoreError, CoreResult};
use crate::ingress::StrelkaScanEvent;

const REDACTED_SECRET: &str = "[REDACTED]";
const DEFAULT_ELASTIC_INDEX: &str = "logs-gantry.triage-default";
const DEFAULT_SINK_HTTP_TIMEOUT_SECS: u64 = 15;
const SINK_DNS_LOOKUP_TIMEOUT_SECS: u64 = 5;
const MAX_UDP_DATAGRAM_BYTES: usize = 60 * 1024;
const MAX_SINK_ERROR_BODY_BYTES: usize = 4 * 1024;
const MAX_MDE_TOKEN_RESPONSE_BYTES: usize = 64 * 1024;
const SINK_QUEUE_CAPACITY: usize = 256;
const SINK_MAX_RETRIES: u32 = 2;
/// How often to look for undelivered events, and the longest wait after a sink fails again.
const REDELIVERY_INTERVAL: Duration = Duration::from_secs(30);
const MAX_REDELIVERY_WAIT: Duration = Duration::from_secs(15 * 60);
const REDELIVERY_BATCH: usize = 200;
/// How long queued events may still take to go out when Gantry stops. The rest is kept.
const STOP_GRACE: Duration = Duration::from_secs(2);
/// Deliveries that fail in a row before the receiver counts as down.
const MAX_FAILURES_IN_A_ROW: usize = 3;
const DEFAULT_SPLUNK_SOURCETYPE: &str = "gantry:security";
const DEFAULT_SPLUNK_SOURCE: &str = "gantry";
const DEFAULT_MDE_API_URL: &str = "https://au.api.security.microsoft.com";
const DEFAULT_MDE_SCOPE: &str = "https://api.securitycenter.microsoft.com/.default";
const DEFAULT_MDE_CLIENT_SECRET_ENV: &str = "GANTRY_MDE_CLIENT_SECRET";
const DEFAULT_MDE_EXPIRATION_DAYS: u32 = 90;
pub const DEFAULT_MDE_MIN_SCORE: i32 = 500;
const ALERT_STATUS_META_KEY: &str = "gantry_alert_status";

fn default_true() -> bool {
    true
}

fn default_elastic_index() -> String {
    DEFAULT_ELASTIC_INDEX.to_string()
}

fn default_mde_api_url() -> String {
    DEFAULT_MDE_API_URL.to_string()
}

fn default_mde_expiration_days() -> u32 {
    DEFAULT_MDE_EXPIRATION_DAYS
}

fn default_mde_min_score() -> i32 {
    DEFAULT_MDE_MIN_SCORE
}

fn generate_sink_id() -> String {
    format!("sink-{}", &Uuid::new_v4().simple().to_string()[..12])
}

fn default_source_host() -> String {
    for var in ["GANTRY_SINK_HOSTNAME", "HOSTNAME"] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return sanitize_syslog_token(trimmed, 255);
            }
        }
    }
    "gantry".to_string()
}

fn sanitize_syslog_token(raw: &str, max_len: usize) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_graphic())
        .take(max_len)
        .collect();
    if cleaned.is_empty() {
        "-".to_string()
    } else {
        cleaned
    }
}

/// Transport protocol for `SinkKind::CefSyslog`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SyslogProtocol {
    #[default]
    Udp,
    Tcp,
    /// RFC 5425 Syslog over TLS (octet-counting framed RFC 5424 CEF).
    Tls,
}

impl SyslogProtocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            SyslogProtocol::Udp => "udp",
            SyslogProtocol::Tcp => "tcp",
            SyslogProtocol::Tls => "tls",
        }
    }
}

/// Enforcement action for Microsoft Defender for Endpoint Threat Indicators (`POST /api/indicators`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub enum MdeIndicatorAction {
    Audit,
    Warn,
    #[default]
    Block,
    BlockAndRemediate,
}

impl MdeIndicatorAction {
    /// Return the exact Microsoft Defender for Endpoint API string for this action.
    pub fn as_mde_str(&self) -> &'static str {
        match self {
            MdeIndicatorAction::Audit => "Audit",
            MdeIndicatorAction::Warn => "Warn",
            MdeIndicatorAction::Block => "Block",
            MdeIndicatorAction::BlockAndRemediate => "BlockAndRemediate",
        }
    }
}

impl fmt::Display for MdeIndicatorAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_mde_str())
    }
}

impl FromStr for MdeIndicatorAction {
    type Err = CoreError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let normalized: String = raw
            .trim()
            .chars()
            .filter(|c| *c != '_' && *c != '-' && !c.is_whitespace())
            .map(|c| c.to_ascii_lowercase())
            .collect();
        match normalized.as_str() {
            "audit" => Ok(MdeIndicatorAction::Audit),
            "warn" => Ok(MdeIndicatorAction::Warn),
            "block" => Ok(MdeIndicatorAction::Block),
            "blockandremediate" => Ok(MdeIndicatorAction::BlockAndRemediate),
            _ => Err(CoreError::InvalidInput(format!(
                "invalid MDE indicator action '{raw}'; expected Audit, Warn, Block, or BlockAndRemediate"
            ))),
        }
    }
}

impl<'de> Deserialize<'de> for MdeIndicatorAction {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

/// Output sink backend configuration variants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SinkKind {
    /// RFC 5424 Syslog carrying ArcSight CEF v0 mapped to Microsoft Sentinel `CommonSecurityLog`
    /// (UDP, TCP, or RFC 5425 TLS).
    CefSyslog {
        host: String,
        port: u16,
        #[serde(default)]
        protocol: SyslogProtocol,
        #[serde(default)]
        min_score: i32,
        /// Optional PEM-encoded CA certificate bundle for verifying internal/SOC RFC 5425 TLS syslog servers.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ca_cert_pem: Option<String>,
        /// Optional TLS SNI server name override (defaults to `host`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tls_server_name: Option<String>,
    },
    /// Splunk HTTP Event Collector (HEC) JSON event sink (`POST {url}/services/collector/event`).
    SplunkHec {
        url: String,
        #[serde(default)]
        hec_token: Option<String>,
        #[serde(default)]
        index: Option<String>,
        #[serde(default)]
        sourcetype: Option<String>,
        #[serde(default)]
        source: Option<String>,
        #[serde(default)]
        min_score: i32,
    },
    /// Microsoft Sentinel / Azure Monitor DCE/DCR-compatible HTTPS JSON array webhook.
    SentinelWebhook {
        url: String,
        #[serde(default)]
        bearer_token: Option<String>,
        #[serde(default)]
        min_score: i32,
    },
    /// Elastic Common Schema (ECS 8.11) NDJSON file and/or Elasticsearch/OpenSearch `_bulk` HTTP sink.
    ElasticEcs {
        #[serde(default)]
        url: Option<String>,
        #[serde(default = "default_elastic_index")]
        index: String,
        #[serde(default)]
        ndjson_path: Option<PathBuf>,
        #[serde(default)]
        api_key: Option<String>,
        #[serde(default)]
        min_score: i32,
    },
    /// Generic JSON webhook for SOAR, Slack, Teams, or Sentinel Logic Apps.
    GenericWebhook {
        url: String,
        #[serde(default)]
        secret_header: Option<String>,
        #[serde(default)]
        min_score: i32,
    },
    /// Closed-loop Microsoft Defender for Endpoint Threat Indicator push (`POST /api/indicators`).
    MdeIndicators {
        tenant_id: String,
        client_id: String,
        /// Preferred: env var holding the Entra ID client secret (defaults to `GANTRY_MDE_CLIENT_SECRET`).
        #[serde(default)]
        client_secret_env: Option<String>,
        /// Optional inline secret (always redacted in API responses).
        #[serde(default)]
        client_secret: Option<String>,
        /// Geo-pinned MDE API base URL (default: `https://au.api.security.microsoft.com`).
        #[serde(default = "default_mde_api_url")]
        api_url: String,
        /// Optional OAuth2 token URL override (defaults to `https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token`).
        #[serde(default)]
        token_url: Option<String>,
        #[serde(default)]
        action: MdeIndicatorAction,
        /// Indicator TTL in days (default: 90, clamped 1..=3650).
        #[serde(default = "default_mde_expiration_days")]
        expiration_days: u32,
        #[serde(default = "default_mde_min_score")]
        min_score: i32,
    },
}

impl SinkKind {
    pub fn kind_str(&self) -> &'static str {
        match self {
            SinkKind::CefSyslog { .. } => "cef_syslog",
            SinkKind::SplunkHec { .. } => "splunk_hec",
            SinkKind::SentinelWebhook { .. } => "sentinel_webhook",
            SinkKind::ElasticEcs { .. } => "elastic_ecs",
            SinkKind::GenericWebhook { .. } => "generic_webhook",
            SinkKind::MdeIndicators { .. } => "mde_indicators",
        }
    }

    pub fn min_score(&self) -> i32 {
        match self {
            SinkKind::CefSyslog { min_score, .. }
            | SinkKind::SplunkHec { min_score, .. }
            | SinkKind::SentinelWebhook { min_score, .. }
            | SinkKind::ElasticEcs { min_score, .. }
            | SinkKind::GenericWebhook { min_score, .. }
            | SinkKind::MdeIndicators { min_score, .. } => *min_score,
        }
    }

    /// Safe human-readable target summary with zero embedded secrets.
    pub fn target_display(&self) -> String {
        match self {
            SinkKind::CefSyslog {
                host,
                port,
                protocol,
                ..
            } => format!("{}://{}:{}", protocol.as_str(), host, port),
            SinkKind::SplunkHec { url, index, .. } => {
                let clean = strip_url_query_for_display(url);
                match index.as_deref().filter(|s| !s.trim().is_empty()) {
                    Some(idx) => format!("{clean} (index={idx})"),
                    None => clean,
                }
            }
            SinkKind::SentinelWebhook { url, .. } | SinkKind::GenericWebhook { url, .. } => {
                strip_url_query_for_display(url)
            }
            SinkKind::ElasticEcs {
                url,
                index,
                ndjson_path,
                ..
            } => match (url.as_deref(), ndjson_path.as_deref()) {
                (Some(u), Some(p)) if !u.trim().is_empty() => {
                    format!(
                        "{}/{index} + {}",
                        strip_url_query_for_display(u),
                        p.display()
                    )
                }
                (Some(u), _) if !u.trim().is_empty() => {
                    format!("{}/{index}", strip_url_query_for_display(u))
                }
                (_, Some(p)) => p.display().to_string(),
                _ => format!("unconfigured/{index}"),
            },
            SinkKind::MdeIndicators {
                api_url, action, ..
            } => format!(
                "{} ({})",
                strip_url_query_for_display(api_url),
                action.as_mde_str()
            ),
        }
    }

    /// Clone with any sensitive credentials (`bearer_token`, `api_key`, `secret_header`,
    /// `client_secret`) AND URL userinfo/query secrets redacted (`F-a68c378bf4`).
    pub fn redacted(&self) -> Self {
        match self {
            SinkKind::CefSyslog { .. } => self.clone(),
            SinkKind::SplunkHec {
                url,
                hec_token,
                index,
                sourcetype,
                source,
                min_score,
            } => SinkKind::SplunkHec {
                url: strip_url_query_for_display(url),
                hec_token: redact_opt(hec_token.as_ref()),
                index: index.clone(),
                sourcetype: sourcetype.clone(),
                source: source.clone(),
                min_score: *min_score,
            },
            SinkKind::SentinelWebhook {
                url,
                bearer_token,
                min_score,
            } => SinkKind::SentinelWebhook {
                url: strip_url_query_for_display(url),
                bearer_token: redact_opt(bearer_token.as_ref()),
                min_score: *min_score,
            },
            SinkKind::ElasticEcs {
                url,
                index,
                ndjson_path,
                api_key,
                min_score,
            } => SinkKind::ElasticEcs {
                url: url.as_deref().map(strip_url_query_for_display),
                index: index.clone(),
                ndjson_path: ndjson_path.clone(),
                api_key: redact_opt(api_key.as_ref()),
                min_score: *min_score,
            },
            SinkKind::GenericWebhook {
                url,
                secret_header,
                min_score,
            } => SinkKind::GenericWebhook {
                url: strip_url_query_for_display(url),
                secret_header: redact_opt(secret_header.as_ref()),
                min_score: *min_score,
            },
            SinkKind::MdeIndicators {
                tenant_id,
                client_id,
                client_secret_env,
                client_secret,
                api_url,
                token_url,
                action,
                expiration_days,
                min_score,
            } => SinkKind::MdeIndicators {
                tenant_id: tenant_id.clone(),
                client_id: client_id.clone(),
                client_secret_env: client_secret_env.clone(),
                client_secret: redact_opt(client_secret.as_ref()),
                api_url: strip_url_query_for_display(api_url),
                token_url: token_url.as_deref().map(strip_url_query_for_display),
                action: *action,
                expiration_days: *expiration_days,
                min_score: *min_score,
            },
        }
    }
}

fn redact_opt(secret: Option<&String>) -> Option<String> {
    secret
        .filter(|s| !s.is_empty())
        .map(|_| REDACTED_SECRET.to_string())
}

/// Complete configuration for an output sink registered with `SinkManager`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SinkConfig {
    #[serde(default = "generate_sink_id")]
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Also send what is written to the audit log. `min_score` does not apply to it.
    #[serde(default)]
    pub audit_events: bool,
    pub kind: SinkKind,
}

impl SinkConfig {
    /// Return a redacted clone safe for API responses and logging.
    pub fn redacted(&self) -> Self {
        Self {
            id: self.id.clone(),
            name: self.name.clone(),
            enabled: self.enabled,
            audit_events: self.audit_events,
            kind: self.kind.redacted(),
        }
    }
}

/// Outcome returned by replaying persisted SQLite SIEM dead-letter queue entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiemDlqReplaySummary {
    pub sink_id: String,
    pub attempted: usize,
    pub succeeded: usize,
    pub failed: usize,
    /// Defender indicators taken off the list because they no longer apply.
    #[serde(default)]
    pub withdrawn: usize,
    pub remaining: u64,
}

/// Runtime status and delivery counters for a configured sink (safe for API/UI serialization).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SinkStatus {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub target: String,
    pub min_score: i32,
    pub enabled: bool,
    #[serde(default)]
    pub audit_events: bool,
    pub sent_count: u64,
    pub error_count: u64,
    #[serde(default)]
    pub dropped_count: u64,
    #[serde(default)]
    pub retried_count: u64,
    #[serde(default)]
    pub dead_letter_count: u64,
    /// Events that were not sent because their marking may not leave Gantry.
    #[serde(default)]
    pub withheld_count: u64,
    /// Events that wait in the datastore to be delivered again.
    #[serde(default)]
    pub waiting_count: u64,
    pub last_sent: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
}

/// Normalized SIEM event emitted by `SinkManager` to all configured output backends.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SinkEvent {
    pub event_id: String,
    pub event_type: String,
    pub timestamp: DateTime<Utc>,
    pub submission_id: String,
    pub alert_id: Option<String>,
    pub verdict: String,
    pub score: i32,
    pub classification: String,
    pub priority: Option<String>,
    pub file_name: String,
    pub file_size: u64,
    pub file_type: String,
    pub mime_type: Option<String>,
    pub sha256: String,
    pub sha1: String,
    pub md5: String,
    pub signatures: Vec<String>,
    pub heuristics: Vec<String>,
    pub indicators: Vec<String>,
    pub ips: Vec<String>,
    pub domains: Vec<String>,
    pub uris: Vec<String>,
    pub mitre_attack: Vec<String>,
    pub attack_categories: Vec<String>,
    pub labels: Vec<String>,
    pub source_host: String,
    pub metadata: BTreeMap<String, String>,
}

impl SinkEvent {
    /// Build a `SinkEvent` from a Gantry `Alert`.
    pub fn from_alert(alert: &Alert, event_type: impl Into<String>) -> Self {
        let mut signatures = Vec::new();
        for av in &alert.al.av {
            if !signatures.contains(av) {
                signatures.push(av.clone());
            }
        }
        for yara in &alert.al.yara {
            if !signatures.contains(yara) {
                signatures.push(yara.clone());
            }
        }

        let mut indicators = Vec::new();
        for item in alert
            .al
            .ip
            .iter()
            .chain(alert.al.domain.iter())
            .chain(alert.al.uri.iter())
        {
            if !indicators.contains(item) {
                indicators.push(item.clone());
            }
        }

        let mut metadata = alert.metadata.clone();
        if alert.status == Some(AlertStatus::NonMalicious) {
            metadata.insert(
                ALERT_STATUS_META_KEY.to_string(),
                "NON-MALICIOUS".to_string(),
            );
        }

        Self {
            event_id: alert.alert_id.clone(),
            event_type: event_type.into(),
            timestamp: alert.reporting_ts,
            submission_id: alert.sid.clone(),
            alert_id: Some(alert.alert_id.clone()),
            verdict: alert.verdict.as_str().to_string(),
            score: alert.score,
            classification: alert.classification.clone(),
            priority: alert.priority.map(|p| format!("{p:?}").to_uppercase()),
            file_name: alert.file.name.clone(),
            file_size: alert.file.size,
            file_type: alert.file.file_type.clone(),
            mime_type: None,
            sha256: alert.file.sha256.clone(),
            sha1: alert.file.sha1.clone(),
            md5: alert.file.md5.clone(),
            signatures,
            heuristics: alert.heuristics.clone(),
            indicators,
            ips: alert.al.ip.clone(),
            domains: alert.al.domain.clone(),
            uris: alert.al.uri.clone(),
            mitre_attack: alert.attack_patterns.clone(),
            attack_categories: alert.attack_categories.clone(),
            labels: alert.labels.clone(),
            source_host: default_source_host(),
            metadata,
        }
    }

    /// Build a `SinkEvent` from a completed `Submission` (optionally enriched with root `FileInfo`).
    ///
    /// Uses `submission.per_file_scores` so multi-file submissions attribute scores ONLY to the
    /// specific file SHA-256 that earned them (`X-c29be6c25a`).
    pub fn from_submission(submission: &Submission, root_file_info: Option<&FileInfo>) -> Self {
        let root = submission.files.first();
        let file_name = root
            .map(|f| f.name.clone())
            .unwrap_or_else(|| "unknown".to_string());
        let sha256 = root.map(|f| f.sha256.clone()).unwrap_or_default();
        let file_size = root_file_info
            .map(|f| f.size)
            .or_else(|| root.map(|f| f.size))
            .unwrap_or(0);
        let file_type = root_file_info
            .map(|f| f.file_type.clone())
            .unwrap_or_else(|| "unknown".to_string());
        let mime_type = root_file_info.and_then(|f| f.mime.clone());
        let sha1 = root_file_info.map(|f| f.sha1.clone()).unwrap_or_default();
        let md5 = root_file_info.map(|f| f.md5.clone()).unwrap_or_default();

        let direct_score = direct_score_for_submission_file(submission, &sha256);
        let verdict = Verdict::from_score(direct_score).as_str().to_string();

        Self {
            event_id: submission.sid.clone(),
            event_type: "submission_completed".to_string(),
            timestamp: submission.times.completed.unwrap_or_else(Utc::now),
            submission_id: submission.sid.clone(),
            alert_id: None,
            verdict,
            score: direct_score,
            classification: submission.classification.clone(),
            priority: None,
            file_name,
            file_size,
            file_type,
            mime_type,
            sha256,
            sha1,
            md5,
            signatures: Vec::new(),
            heuristics: Vec::new(),
            indicators: Vec::new(),
            ips: Vec::new(),
            domains: Vec::new(),
            uris: Vec::new(),
            mitre_attack: Vec::new(),
            attack_categories: Vec::new(),
            labels: Vec::new(),
            source_host: default_source_host(),
            metadata: submission.metadata.clone(),
        }
    }

    /// Build a `SinkEvent` from a Strelka fast-path scan event.
    pub fn from_strelka(ev: &StrelkaScanEvent) -> Self {
        let mut ips = Vec::new();
        let mut domains = Vec::new();
        let mut uris = Vec::new();
        for (tag_type, vals) in &ev.scan.tags {
            match tag_type.as_str() {
                "network.static.ip" | "network.dynamic.ip" => ips.extend(vals.iter().cloned()),
                "network.static.domain" | "network.dynamic.domain" => {
                    domains.extend(vals.iter().cloned())
                }
                "network.static.uri" | "network.dynamic.uri" => uris.extend(vals.iter().cloned()),
                _ => {}
            }
        }
        let mut indicators = Vec::new();
        for item in ips.iter().chain(domains.iter()).chain(uris.iter()) {
            if !indicators.contains(item) {
                indicators.push(item.clone());
            }
        }

        Self {
            event_id: ev.event_id.clone(),
            event_type: "fast_scan".to_string(),
            timestamp: ev.timestamp,
            submission_id: ev
                .submission_id
                .clone()
                .unwrap_or_else(|| ev.event_id.clone()),
            alert_id: if ev.alert_created {
                ev.submission_id.clone()
            } else {
                None
            },
            verdict: ev.scan.verdict.as_str().to_string(),
            score: ev.scan.score,
            classification: if ev.classification.trim().is_empty() {
                "TLP:CLEAR".to_string()
            } else {
                ev.classification.clone()
            },
            priority: None,
            file_name: ev.file.name.clone(),
            file_size: ev.file.size,
            file_type: ev.file.file_type.clone(),
            mime_type: if ev.file.mime.is_empty() {
                None
            } else {
                Some(ev.file.mime.clone())
            },
            sha256: ev.file.sha256.clone(),
            sha1: ev.file.sha1.clone(),
            md5: ev.file.md5.clone(),
            signatures: ev.scan.signatures.clone(),
            heuristics: ev.scan.heuristics.clone(),
            indicators,
            ips,
            domains,
            uris,
            mitre_attack: ev.scan.attack_ids.clone(),
            attack_categories: Vec::new(),
            labels: Vec::new(),
            source_host: ev.source.clone().unwrap_or_else(default_source_host),
            metadata: ev.metadata.clone(),
        }
    }

    /// Build a rich SIEM `SinkEvent` from a Deep CDR file rebuild (`POST /api/v4/cdr/protect`,
    /// RFC 3507 ICAP, or Gatekeeper). Captures original & rebuilt SHA-256 digests, CDR engine,
    /// outcome, policy, and every disarmed/issue code so SOC analysts can trace every file rebuild.
    pub fn from_cdr_report(
        report: &CdrAnalysisReport,
        actor: &str,
        channel: &str,
        classification: &str,
    ) -> Self {
        let mut disarmed_codes: Vec<String> = Vec::new();
        for item in &report.sanitisation_items {
            if !disarmed_codes.contains(&item.code) {
                disarmed_codes.push(item.code.clone());
            }
        }
        for item in &report.issue_items {
            if !disarmed_codes.contains(&item.code) {
                disarmed_codes.push(item.code.clone());
            }
        }

        let (score, verdict) = match report.outcome {
            CdrOutcome::Clean => (0, "cdr_clean"),
            CdrOutcome::Sanitised => (250, "cdr_sanitised"),
            CdrOutcome::Disallowed => (900, "cdr_disallowed"),
            CdrOutcome::Unsupported => (100, "cdr_unsupported"),
        };

        let mut metadata = BTreeMap::new();
        metadata.insert("actor".to_string(), actor.to_string());
        metadata.insert("channel".to_string(), channel.to_string());
        metadata.insert("cdr_engine".to_string(), report.engine.clone());
        metadata.insert(
            "cdr_outcome".to_string(),
            report.outcome.as_str().to_string(),
        );
        metadata.insert("cdr_policy".to_string(), report.policy_name.clone());
        metadata.insert(
            "original_sha256".to_string(),
            report.original_sha256.clone(),
        );
        if !report.sanitized_sha256.is_empty() {
            metadata.insert(
                "sanitized_sha256".to_string(),
                report.sanitized_sha256.clone(),
            );
        }
        metadata.insert(
            "sanitized_size".to_string(),
            report.sanitized_size.to_string(),
        );
        metadata.insert(
            "sanitised_count".to_string(),
            report.sanitisation_items.len().to_string(),
        );
        metadata.insert(
            "issue_count".to_string(),
            report.issue_items.len().to_string(),
        );
        metadata.insert("processing_ms".to_string(), report.elapsed_ms.to_string());
        if !disarmed_codes.is_empty() {
            metadata.insert("disarmed_codes".to_string(), disarmed_codes.join(","));
        }

        let event_type = if channel.eq_ignore_ascii_case("icap") {
            "icap_cdr".to_string()
        } else {
            "cdr_rebuild".to_string()
        };

        Self {
            event_id: format!("cdr-{}", &Uuid::new_v4().simple().to_string()[..12]),
            event_type,
            timestamp: Utc::now(),
            submission_id: report.original_sha256.clone(),
            alert_id: None,
            verdict: verdict.to_string(),
            score,
            classification: if classification.trim().is_empty() {
                "TLP:CLEAR".to_string()
            } else {
                classification.to_string()
            },
            priority: if report.outcome == CdrOutcome::Disallowed {
                Some("HIGH".to_string())
            } else {
                None
            },
            file_name: report.original_filename.clone(),
            file_size: report.original_size as u64,
            file_type: report.file_type.clone(),
            mime_type: Some(report.mime.clone()),
            sha256: report.original_sha256.clone(),
            sha1: String::new(),
            md5: String::new(),
            signatures: disarmed_codes.clone(),
            heuristics: disarmed_codes,
            indicators: Vec::new(),
            ips: Vec::new(),
            domains: Vec::new(),
            uris: Vec::new(),
            mitre_attack: Vec::new(),
            attack_categories: Vec::new(),
            labels: vec![
                format!("cdr:{}", report.outcome.as_str()),
                format!("engine:{}", report.engine),
            ],
            source_host: default_source_host(),
            metadata,
        }
    }

    /// Build a SIEM `SinkEvent` for cross-domain transfer submissions, quarantine holds,
    /// multi-approver quorum votes, rejections, and releases.
    pub fn from_transfer(
        event_type: impl Into<String>,
        item: &TransferQuarantineItem,
        actor: &str,
        extra: BTreeMap<String, String>,
    ) -> Self {
        let mut metadata = extra;
        metadata.insert("actor".to_string(), actor.to_string());
        metadata.insert("transfer_id".to_string(), item.id.clone());
        metadata.insert("submitter".to_string(), item.submitter.clone());
        metadata.insert("source_domain".to_string(), item.source_domain.clone());
        metadata.insert("target_domain".to_string(), item.target_domain.clone());
        metadata.insert("direction".to_string(), item.direction.as_str().to_string());
        metadata.insert("policy_name".to_string(), item.policy_name.clone());
        metadata.insert("profile_name".to_string(), item.profile_name.clone());
        metadata.insert(
            "transfer_status".to_string(),
            item.status.as_str().to_string(),
        );
        metadata.insert(
            "required_approvals".to_string(),
            item.effective_required_approvals().to_string(),
        );
        metadata.insert(
            "approvals_collected".to_string(),
            item.approvals_collected().to_string(),
        );
        if let Some(ref clean_sha) = item.clean_sha256 {
            metadata.insert("sanitized_sha256".to_string(), clean_sha.clone());
        }

        let reasons: Vec<String> = item
            .reasons
            .iter()
            .map(|r| r.as_str().to_string())
            .collect();
        let score = match item.status {
            gantry_models::QuarantineStatus::Rejected => 850,
            gantry_models::QuarantineStatus::PendingReview => 400,
            gantry_models::QuarantineStatus::ApprovedReleased => 100,
            _ => 200,
        };

        Self {
            event_id: format!("tx-{}", &Uuid::new_v4().simple().to_string()[..12]),
            event_type: event_type.into(),
            timestamp: Utc::now(),
            submission_id: item.id.clone(),
            alert_id: None,
            verdict: item.status.as_str().to_string(),
            score,
            classification: item.classification.clone(),
            priority: None,
            file_name: item.filename.clone(),
            file_size: item.size,
            file_type: item.file_type.clone(),
            mime_type: None,
            sha256: item.sha256.clone(),
            sha1: String::new(),
            md5: String::new(),
            signatures: reasons.clone(),
            heuristics: reasons,
            indicators: Vec::new(),
            ips: Vec::new(),
            domains: Vec::new(),
            uris: Vec::new(),
            mitre_attack: Vec::new(),
            attack_categories: Vec::new(),
            labels: vec![
                format!("direction:{}", item.direction.as_str()),
                format!("status:{}", item.status.as_str()),
            ],
            source_host: default_source_host(),
            metadata,
        }
    }

    /// Build a SIEM `SinkEvent` for a security audit log entry (RBAC/SoD denials, policy changes,
    /// authentication events).
    pub fn from_audit(
        actor: &str,
        action: &str,
        target: &str,
        outcome: &str,
        details: &serde_json::Value,
    ) -> Self {
        let mut metadata = BTreeMap::new();
        metadata.insert("actor".to_string(), actor.to_string());
        metadata.insert("audit_action".to_string(), action.to_string());
        metadata.insert("audit_target".to_string(), target.to_string());
        metadata.insert("audit_outcome".to_string(), outcome.to_string());
        if let Ok(compact) = serde_json::to_string(details) {
            let truncated: String = compact.chars().take(1024).collect();
            metadata.insert("audit_details".to_string(), truncated);
        }
        let score = if is_audited_failure(outcome) {
            600
        } else {
            100
        };
        Self {
            event_id: format!("aud-{}", &Uuid::new_v4().simple().to_string()[..12]),
            event_type: "audit_event".to_string(),
            timestamp: Utc::now(),
            submission_id: target.to_string(),
            alert_id: None,
            verdict: outcome.to_string(),
            score,
            classification: "TLP:CLEAR".to_string(),
            priority: None,
            file_name: target.to_string(),
            file_size: 0,
            file_type: "audit/event".to_string(),
            mime_type: None,
            sha256: String::new(),
            sha1: String::new(),
            md5: String::new(),
            signatures: vec![action.to_string()],
            heuristics: vec![action.to_string()],
            indicators: Vec::new(),
            ips: Vec::new(),
            domains: Vec::new(),
            uris: Vec::new(),
            mitre_attack: Vec::new(),
            attack_categories: Vec::new(),
            labels: vec![format!("audit:{action}")],
            source_host: default_source_host(),
            metadata,
        }
    }

    /// What to send of an audit log entry: who did what, when, and how it went.
    ///
    /// The rest can name files of any classification, so it stays in Gantry. The entry's number and
    /// hash go along, so that a copy elsewhere shows if the log here is altered or cut short.
    pub fn from_audit_entry(entry: &AuditLogEntry) -> Self {
        /// Actions whose target is an account, a setting, or a share, and not a file.
        const NAMES_NO_FILE: &[&str] = &[
            "alert.",
            "auth.",
            "badlist.",
            "cdr.policy.",
            "connector.delete",
            "connector.save",
            "directional_policy.",
            "dlp_policy.",
            "gatekeeper_profile.",
            "intel.",
            "safelist.",
            "service.",
            "share.",
            "siem.",
            "signature.",
            "sso.",
            "submission.",
            "system.",
            "user.",
            "workflow.",
        ];
        let names_no_file = NAMES_NO_FILE.iter().any(|a| entry.action.starts_with(a))
            || entry.target.starts_with("tx-");
        let target = if names_no_file { &entry.target } else { "" };
        let mut event = Self::from_audit(
            &entry.actor,
            &entry.action,
            target,
            &entry.outcome,
            &serde_json::Value::Null,
        );
        event.event_id = format!("aud-{}", entry.id);
        event.timestamp = entry.ts;
        event.metadata.remove("audit_details");
        let mut add = |key: &str, value: &str| {
            event.metadata.insert(key.to_string(), value.to_string());
        };
        add("audit_id", &entry.id.to_string());
        add("audit_hash", &entry.entry_hash);
        if entry.action.starts_with("auth.") {
            for key in ["client_ip", "reason"] {
                if let Some(value) = entry.detail.get(key).and_then(|v| v.as_str()) {
                    add(key, value);
                }
            }
        }
        event
    }

    /// Convert an `EventHub` `LiveEvent` into a single `SinkEvent` if applicable.
    pub fn from_live_event(live: &LiveEvent, db: Option<&Datastore>) -> Option<Self> {
        Self::from_live_event_all(live, db, None).into_iter().next()
    }

    /// Convert an `EventHub` `LiveEvent` into one or more per-file `SinkEvent`s, enforcing:
    /// - Per-file score attribution via `submission.per_file_scores` so multi-file submissions
    ///   never pair a benign `files[0]` hash with a sibling file's malicious score (`X-c29be6c25a`).
    /// - Effective maximum classification across the submission and all of its analysis results /
    ///   sections so restricted (`TLP:RED` / `PROTECTED+`) detections never leak via a lower-marked
    ///   `submission_completed` or alert event.
    pub fn from_live_event_all(
        live: &LiveEvent,
        db: Option<&Datastore>,
        markings: Option<&ClassificationEngine>,
    ) -> Vec<Self> {
        match live {
            LiveEvent::AlertCreated(alert) => {
                Self::events_for_alert(alert, "alert_created", db, markings)
            }
            LiveEvent::AlertUpdated(alert) => {
                Self::events_for_alert(alert, "alert_updated", db, markings)
            }
            LiveEvent::SubmissionCompleted(sub) => Self::events_for_submission(sub, db, markings),
            LiveEvent::SubmissionCreated(_) | LiveEvent::Heartbeat(_) => Vec::new(),
        }
    }

    fn events_for_alert(
        alert: &Alert,
        event_type: &str,
        db: Option<&Datastore>,
        markings: Option<&ClassificationEngine>,
    ) -> Vec<Self> {
        let mut base = Self::from_alert(alert, event_type);
        let Some(db) = db else {
            return vec![base];
        };
        let Ok(Some(sub)) = db.get_submission(&alert.sid) else {
            return vec![base];
        };

        let eff_cls = effective_submission_classification(&sub, Some(db), markings);
        if is_restricted_for_siem_export(&eff_cls, markings) {
            base.classification = eff_cls;
        } else if let Some(engine) = markings {
            if let Ok(lifted) = engine.max_classification(&base.classification, &eff_cls) {
                base.classification = lifted;
            }
        }

        // Verify direct score for `alert.file.sha256` on multi-file submissions or when
        // `per_file_scores` is populated so benign files[0] cannot inherit a sibling's score.
        let per_file = resolve_per_file_scores(&sub, Some(db));
        if !per_file.is_empty() {
            let alert_sha_lower = alert.file.sha256.trim().to_ascii_lowercase();
            let direct_score = per_file.get(&alert_sha_lower).copied().unwrap_or(0);
            if sub.files.len() > 1 || direct_score < base.score {
                base.score = direct_score;
                base.verdict = Verdict::from_score(direct_score).as_str().to_string();
            }
        } else if sub.files.len() > 1 {
            base.score = 0;
            base.verdict = Verdict::from_score(0).as_str().to_string();
        }

        vec![base]
    }

    fn events_for_submission(
        sub: &Submission,
        db: Option<&Datastore>,
        markings: Option<&ClassificationEngine>,
    ) -> Vec<Self> {
        let eff_cls = effective_submission_classification(sub, db, markings);
        let per_file = resolve_per_file_scores(sub, db);

        if sub.files.is_empty() {
            let mut ev = Self::from_submission(sub, None);
            ev.classification = eff_cls;
            return vec![ev];
        }

        let mut events = Vec::new();
        let mut seen_shas = std::collections::HashSet::new();

        for (idx, file) in sub.files.iter().enumerate() {
            let sha_lower = file.sha256.trim().to_ascii_lowercase();
            seen_shas.insert(sha_lower.clone());
            let file_info = db.and_then(|d| d.get_file(&sha_lower).ok().flatten());
            let direct_score = if !per_file.is_empty() {
                per_file.get(&sha_lower).copied().unwrap_or(0)
            } else if sub.files.len() == 1 {
                sub.max_score
            } else {
                0
            };
            let event_id = if sub.files.len() == 1 && idx == 0 {
                sub.sid.clone()
            } else {
                let short = &sha_lower[..sha_lower.len().min(12)];
                format!("{}:{short}", sub.sid)
            };
            events.push(Self {
                event_id,
                event_type: "submission_completed".to_string(),
                timestamp: sub.times.completed.unwrap_or_else(Utc::now),
                submission_id: sub.sid.clone(),
                alert_id: None,
                verdict: Verdict::from_score(direct_score).as_str().to_string(),
                score: direct_score,
                classification: eff_cls.clone(),
                priority: None,
                file_name: file.name.clone(),
                file_size: file_info.as_ref().map(|f| f.size).unwrap_or(file.size),
                file_type: file_info
                    .as_ref()
                    .map(|f| f.file_type.clone())
                    .unwrap_or_else(|| "unknown".to_string()),
                mime_type: file_info.as_ref().and_then(|f| f.mime.clone()),
                sha256: file.sha256.clone(),
                sha1: file_info
                    .as_ref()
                    .map(|f| f.sha1.clone())
                    .unwrap_or_default(),
                md5: file_info
                    .as_ref()
                    .map(|f| f.md5.clone())
                    .unwrap_or_default(),
                signatures: Vec::new(),
                heuristics: Vec::new(),
                indicators: Vec::new(),
                ips: Vec::new(),
                domains: Vec::new(),
                uris: Vec::new(),
                mitre_attack: Vec::new(),
                attack_categories: Vec::new(),
                labels: Vec::new(),
                source_host: default_source_host(),
                metadata: sub.metadata.clone(),
            });
        }

        // Emit separate per-file events for any scored extracted child files so their scores are
        // attributed exclusively to their own SHA-256 hashes (never to an innocuous parent/sibling).
        for (child_sha, child_score) in &per_file {
            if *child_score <= 0 || seen_shas.contains(child_sha) {
                continue;
            }
            let file_info = db.and_then(|d| d.get_file(child_sha).ok().flatten());
            let short = &child_sha[..child_sha.len().min(12)];
            events.push(Self {
                event_id: format!("{}:{short}", sub.sid),
                event_type: "submission_completed".to_string(),
                timestamp: sub.times.completed.unwrap_or_else(Utc::now),
                submission_id: sub.sid.clone(),
                alert_id: None,
                verdict: Verdict::from_score(*child_score).as_str().to_string(),
                score: *child_score,
                classification: eff_cls.clone(),
                priority: None,
                file_name: format!("extracted-{short}"),
                file_size: file_info.as_ref().map(|f| f.size).unwrap_or(0),
                file_type: file_info
                    .as_ref()
                    .map(|f| f.file_type.clone())
                    .unwrap_or_else(|| "unknown".to_string()),
                mime_type: file_info.as_ref().and_then(|f| f.mime.clone()),
                sha256: child_sha.clone(),
                sha1: file_info
                    .as_ref()
                    .map(|f| f.sha1.clone())
                    .unwrap_or_default(),
                md5: file_info
                    .as_ref()
                    .map(|f| f.md5.clone())
                    .unwrap_or_default(),
                signatures: Vec::new(),
                heuristics: Vec::new(),
                indicators: Vec::new(),
                ips: Vec::new(),
                domains: Vec::new(),
                uris: Vec::new(),
                mitre_attack: Vec::new(),
                attack_categories: Vec::new(),
                labels: Vec::new(),
                source_host: default_source_host(),
                metadata: sub.metadata.clone(),
            });
        }

        events
    }

    /// Construct a deterministic synthetic test event for on-demand sink testing.
    pub fn synthetic_test() -> Self {
        let mut metadata = BTreeMap::new();
        metadata.insert("test".to_string(), "true".to_string());
        Self {
            event_id: format!("test-{}", &Uuid::new_v4().simple().to_string()[..12]),
            event_type: "sink_test".to_string(),
            timestamp: Utc::now(),
            submission_id: "gantry-sink-test".to_string(),
            alert_id: Some("gantry-sink-test".to_string()),
            verdict: "info".to_string(),
            score: 100,
            classification: "TLP:CLEAR".to_string(),
            priority: Some("MEDIUM".to_string()),
            file_name: "gantry-connectivity-test.txt".to_string(),
            file_size: 42,
            file_type: "text/plain".to_string(),
            mime_type: Some("text/plain".to_string()),
            sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
            sha1: "da39a3ee5e6b4b0d3255bfef95601890afd80709".to_string(),
            md5: "d41d8cd98f00b204e9800998ecf8427e".to_string(),
            signatures: vec!["Gantry_Connectivity_Test".to_string()],
            heuristics: vec!["GANTRY_TEST".to_string()],
            indicators: Vec::new(),
            ips: Vec::new(),
            domains: Vec::new(),
            uris: Vec::new(),
            mitre_attack: Vec::new(),
            attack_categories: Vec::new(),
            labels: vec!["test".to_string()],
            source_host: default_source_host(),
            metadata,
        }
    }
}

// =============================================================================
// Public Formatters (CEF/RFC 5424, Microsoft Sentinel DCR, Elastic ECS 8.11)
// =============================================================================

/// Escape a CEF v0 header field (`\`, `|`, CR, LF).
pub fn escape_cef_header(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\|"),
            '\r' | '\n' => out.push(' '),
            other if other.is_control() => out.push(' '),
            other => out.push(other),
        }
    }
    out
}

/// Escape a CEF v0 extension value (`\`, `=`, `\n`, `\r`).
pub fn escape_cef_extension(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '=' => out.push_str("\\="),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            other if other.is_control() => out.push(' '),
            other => out.push(other),
        }
    }
    out
}

fn syslog_severity_for_score(score: i32) -> u8 {
    if score >= 1000 {
        2 // Critical
    } else if score >= 500 {
        3 // Error
    } else if score >= 100 {
        4 // Warning
    } else {
        6 // Informational
    }
}

fn cef_severity_for_score(score: i32) -> u8 {
    if score >= 1000 {
        10
    } else if score >= 500 {
        8
    } else if score >= 100 {
        5
    } else if score > 0 {
        3
    } else {
        1
    }
}

/// Format a `SinkEvent` as an RFC 5424 Syslog message carrying an ArcSight CEF v0 payload
/// mapped directly to Microsoft Sentinel `CommonSecurityLog` columns.
pub fn format_cef_line(event: &SinkEvent) -> String {
    const FACILITY_LOCAL4: u8 = 20;
    let pri = FACILITY_LOCAL4 * 8 + syslog_severity_for_score(event.score);
    let ts = event.timestamp.to_rfc3339_opts(SecondsFormat::Millis, true);
    let host = sanitize_syslog_token(&event.source_host, 255);
    let pid = std::process::id();
    let msg_id = match event.event_type.as_str() {
        "alert_created" => "ALERT_CREATED",
        "alert_updated" => "ALERT_UPDATED",
        "submission_completed" => "SUBMISSION_DONE",
        "fast_scan" => "FAST_SCAN",
        "cdr_rebuild" => "CDR_REBUILD",
        "icap_cdr" => "ICAP_CDR",
        "gatekeeper_decision" => "GATEKEEPER",
        "transfer_submit" | "transfer_review" | "transfer_event" => "TRANSFER_EVENT",
        "audit_event" => "AUDIT_EVENT",
        "sink_test" => "SINK_TEST",
        _ => "GANTRY_EVENT",
    };

    let sig_id = event
        .heuristics
        .first()
        .or_else(|| event.signatures.first())
        .map(String::as_str)
        .unwrap_or(if event.alert_id.is_some() {
            "GANTRY_ALERT"
        } else {
            "GANTRY_SUBMISSION"
        });
    let cef_sev = cef_severity_for_score(event.score);
    let line = |name: &str, ext: &[String]| {
        format!(
            "<{pri}>1 {ts} {host} Gantry {pid} {msg_id} - CEF:0|Gantry|FileTriage|{}|{}|{}|{cef_sev}|{}",
            escape_cef_header(env!("CARGO_PKG_VERSION")),
            escape_cef_header(sig_id),
            escape_cef_header(name),
            ext.join(" ")
        )
    };
    if event.event_type == "audit_event" {
        let (name, ext) = cef_audit_fields(event);
        return line(&name, &ext);
    }
    let name = format!("{} file detected: {}", event.verdict, event.file_name);

    let category = if event.alert_id.is_some() || event.event_type.starts_with("alert") {
        "alert"
    } else {
        "submission"
    };
    let act = if category == "alert" {
        "alert"
    } else {
        "triage"
    };

    let mut ext = Vec::with_capacity(24);
    ext.push(format!(
        "externalId={}",
        escape_cef_extension(&event.event_id)
    ));
    ext.push(format!("rt={}", event.timestamp.timestamp_millis()));
    ext.push(format!(
        "shost={}",
        escape_cef_extension(&event.source_host)
    ));
    ext.push(format!("fileHash={}", escape_cef_extension(&event.sha256)));
    ext.push(format!("fname={}", escape_cef_extension(&event.file_name)));
    ext.push(format!("fsize={}", event.file_size));
    ext.push(format!(
        "fileType={}",
        escape_cef_extension(&event.file_type)
    ));
    ext.push(format!("cat={}", escape_cef_extension(category)));
    ext.push(format!("act={}", escape_cef_extension(act)));
    ext.push(format!("outcome={}", escape_cef_extension(&event.verdict)));
    ext.push(format!("cs1={}", escape_cef_extension(&event.verdict)));
    ext.push("cs1Label=Verdict".to_string());
    ext.push(format!("cn1={}", event.score));
    ext.push("cn1Label=GantryScore".to_string());
    ext.push(format!(
        "cs2={}",
        escape_cef_extension(&event.classification)
    ));
    ext.push("cs2Label=Classification".to_string());
    ext.push(format!(
        "cs3={}",
        escape_cef_extension(&event.submission_id)
    ));
    ext.push("cs3Label=SubmissionId".to_string());

    if !event.signatures.is_empty() {
        let joined = event
            .signatures
            .iter()
            .take(10)
            .cloned()
            .collect::<Vec<_>>()
            .join(",");
        ext.push(format!("cs4={}", escape_cef_extension(&joined)));
        ext.push("cs4Label=Signatures".to_string());
    }
    if !event.mitre_attack.is_empty() {
        let joined = event
            .mitre_attack
            .iter()
            .take(10)
            .cloned()
            .collect::<Vec<_>>()
            .join(",");
        ext.push(format!("cs5={}", escape_cef_extension(&joined)));
        ext.push("cs5Label=MitreAttack".to_string());
    }
    if !event.indicators.is_empty() {
        let joined = event
            .indicators
            .iter()
            .take(10)
            .cloned()
            .collect::<Vec<_>>()
            .join(",");
        ext.push(format!("cs6={}", escape_cef_extension(&joined)));
        ext.push("cs6Label=Indicators".to_string());
    }

    line(&name, &ext)
}

/// Whether the outcome of an audited action is one that somebody may need to look into.
fn is_audited_failure(outcome: &str) -> bool {
    let outcome = outcome.to_ascii_lowercase();
    [
        "blocked", "denied", "fail", "invalid", "limited", "rejected",
    ]
    .iter()
    .any(|word| outcome.contains(word))
}

/// The CEF name and fields of an audited action.
fn cef_audit_fields(event: &SinkEvent) -> (String, Vec<String>) {
    let get = |key: &str| event.metadata.get(key).map_or("", String::as_str);
    let mut ext = vec![
        format!("externalId={}", escape_cef_extension(&event.event_id)),
        format!("rt={}", event.timestamp.timestamp_millis()),
        format!("shost={}", escape_cef_extension(&event.source_host)),
        "cat=audit".to_string(),
        format!("act={}", escape_cef_extension(get("audit_action"))),
        format!("outcome={}", escape_cef_extension(&event.verdict)),
        format!("suser={}", escape_cef_extension(get("actor"))),
    ];
    let mut add = |field: &str, value: &str| {
        if !value.is_empty() {
            ext.push(format!("{field}={}", escape_cef_extension(value)));
        }
    };
    add("duser", &event.submission_id);
    match get("client_ip").parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => add("src", &ip.to_string()),
        Ok(std::net::IpAddr::V6(ip)) => {
            add("c6a2", &ip.to_string());
            add("c6a2Label", "Source IPv6 Address");
        }
        Err(_) => {}
    }
    add("reason", get("reason"));
    if !get("audit_hash").is_empty() {
        add("cn1", get("audit_id"));
        add("cn1Label", "AuditId");
        add("cs1", get("audit_hash"));
        add("cs1Label", "AuditHash");
    }
    let name = format!("{} {}", get("audit_action"), event.verdict);
    (name, ext)
}

/// Format a `SinkEvent` as a Microsoft Sentinel / Azure Monitor DCE/DCR JSON record.
/// When sent to `SentinelWebhook`, records are wrapped in a JSON array (`[record]`).
pub fn format_sentinel_record(event: &SinkEvent) -> serde_json::Value {
    serde_json::json!({
        "TimeGenerated": event.timestamp.to_rfc3339_opts(SecondsFormat::Millis, true),
        "EventType": event.event_type,
        "AlertId": event.alert_id,
        "SubmissionId": event.submission_id,
        "Sha256": event.sha256,
        "Sha1": event.sha1,
        "Md5": event.md5,
        "FileName": event.file_name,
        "FileSize": event.file_size,
        "FileType": event.file_type,
        "Score": event.score,
        "Verdict": event.verdict,
        "Classification": event.classification,
        "Priority": event.priority,
        "Signatures": event.signatures,
        "Heuristics": event.heuristics,
        "Indicators": event.indicators,
        "MitreAttack": event.mitre_attack,
        "Labels": event.labels,
        "Metadata": event.metadata,
    })
}

/// Format a `SinkEvent` as an Elastic Common Schema (ECS 8.11.0) JSON document.
pub fn format_ecs_document(event: &SinkEvent) -> serde_json::Value {
    if event.event_type == "audit_event" {
        return format_ecs_audit_document(event);
    }
    let event_kind = if event.alert_id.is_some() || event.event_type.starts_with("alert") {
        "alert"
    } else {
        "event"
    };
    let action = match event.event_type.as_str() {
        "alert_created" | "alert_updated" => "file-triage-alert",
        "fast_scan" => "file-triage-fast-scan",
        "cdr_rebuild" => "file-cdr-rebuild",
        "icap_cdr" => "file-icap-cdr",
        "gatekeeper_decision" => "file-gatekeeper-decision",
        "transfer_submit" | "transfer_review" | "transfer_event" => "cross-domain-transfer",
        "audit_event" => "security-audit",
        "sink_test" => "file-triage-sink-test",
        _ => "file-triage-submission",
    };
    let risk_score = (event.score.clamp(0, 1000) as f64) / 10.0;
    let severity = if event.score >= 1000 {
        90
    } else if event.score >= 500 {
        73
    } else if event.score >= 100 {
        47
    } else {
        21
    };

    let mut related_hashes = Vec::new();
    for h in [&event.sha256, &event.sha1, &event.md5] {
        if !h.is_empty() {
            related_hashes.push(h.clone());
        }
    }

    let mut file_hash = serde_json::Map::new();
    if !event.sha256.is_empty() {
        file_hash.insert("sha256".to_string(), serde_json::json!(event.sha256));
    }
    if !event.sha1.is_empty() {
        file_hash.insert("sha1".to_string(), serde_json::json!(event.sha1));
    }
    if !event.md5.is_empty() {
        file_hash.insert("md5".to_string(), serde_json::json!(event.md5));
    }

    let mut file_obj = serde_json::Map::new();
    file_obj.insert("name".to_string(), serde_json::json!(event.file_name));
    file_obj.insert("size".to_string(), serde_json::json!(event.file_size));
    file_obj.insert("type".to_string(), serde_json::json!("file"));
    file_obj.insert("hash".to_string(), serde_json::Value::Object(file_hash));
    if let Some(ref mime) = event.mime_type {
        file_obj.insert("mime_type".to_string(), serde_json::json!(mime));
    } else {
        file_obj.insert("mime_type".to_string(), serde_json::json!(event.file_type));
    }

    serde_json::json!({
        "@timestamp": event.timestamp.to_rfc3339_opts(SecondsFormat::Millis, true),
        "ecs": {
            "version": "8.11.0"
        },
        "event": {
            "kind": event_kind,
            "category": ["malware", "file"],
            "type": ["indicator", "info"],
            "action": action,
            "outcome": "success",
            "id": event.event_id,
            "severity": severity,
            "risk_score": risk_score,
            "risk_score_norm": risk_score,
            "module": "gantry",
            "dataset": "gantry.triage"
        },
        "observer": {
            "vendor": "Gantry",
            "product": "FileTriage",
            "version": env!("CARGO_PKG_VERSION"),
            "type": "file-triage",
            "hostname": event.source_host
        },
        "file": serde_json::Value::Object(file_obj),
        "threat": {
            "framework": "MITRE ATT&CK",
            "tactic": {
                "name": event.attack_categories
            },
            "technique": {
                "id": event.mitre_attack
            },
            "indicator": {
                "type": "file",
                "file": {
                    "name": event.file_name,
                    "hash": {
                        "sha256": event.sha256
                    }
                },
                "marking": {
                    "tlp": event.classification
                }
            }
        },
        "related": {
            "hash": related_hashes,
            "ip": event.ips,
            "hosts": event.domains
        },
        "labels": {
            "tlp": event.classification,
            "verdict": event.verdict
        },
        "gantry": {
            "sid": event.submission_id,
            "alert_id": event.alert_id,
            "verdict": event.verdict,
            "score": event.score,
            "classification": event.classification,
            "file_type": event.file_type,
            "signatures": event.signatures,
            "heuristics": event.heuristics,
            "indicators": event.indicators,
            "metadata": event.metadata
        }
    })
}

/// Format an audited action as an Elastic Common Schema document.
fn format_ecs_audit_document(event: &SinkEvent) -> serde_json::Value {
    let get = |key: &str| event.metadata.get(key).map_or("", String::as_str);
    let action = get("audit_action");
    let is_failure = is_audited_failure(&event.verdict);
    let mut document = serde_json::json!({
        "@timestamp": event.timestamp.to_rfc3339_opts(SecondsFormat::Millis, true),
        "ecs": { "version": "8.11.0" },
        "event": {
            "kind": "event",
            "category": [if action.starts_with("auth.") { "authentication" } else { "configuration" }],
            "type": ["info"],
            "action": action,
            "outcome": if is_failure { "failure" } else { "success" },
            "id": event.event_id,
            "module": "gantry",
            "dataset": "gantry.audit",
        },
        "observer": {
            "vendor": "Gantry",
            "product": "FileTriage",
            "version": env!("CARGO_PKG_VERSION"),
            "hostname": event.source_host,
        },
        "user": { "name": get("actor") },
        "gantry": { "audit": event.metadata },
    });
    if !get("client_ip").is_empty() {
        document["source"] = serde_json::json!({ "ip": get("client_ip") });
    }
    if !get("reason").is_empty() {
        document["event"]["reason"] = serde_json::json!(get("reason"));
    }
    document
}

/// Check whether a string is a valid 64-character hexadecimal SHA-256 digest.
fn is_valid_sha256(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Truncate a string cleanly at a UTF-8 character boundary, replacing newlines with spaces.
fn truncate_chars(input: &str, max_chars: usize) -> String {
    let sanitized: String = input
        .chars()
        .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
        .collect();
    if sanitized.chars().count() <= max_chars {
        return sanitized;
    }
    let keep = max_chars.saturating_sub(3);
    let prefix: String = sanitized.chars().take(keep).collect();
    format!("{prefix}...")
}

/// Format a `SinkEvent` as a Splunk HTTP Event Collector (HEC) JSON envelope
/// (`POST /services/collector/event`).
pub fn format_splunk_hec_event(
    event: &SinkEvent,
    index: Option<&str>,
    sourcetype: Option<&str>,
    source: Option<&str>,
) -> serde_json::Value {
    let time_secs = event.timestamp.timestamp() as f64
        + (event.timestamp.timestamp_subsec_millis() as f64) / 1000.0;
    let st = sourcetype
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_SPLUNK_SOURCETYPE);
    let src = source
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_SPLUNK_SOURCE);
    let mut obj = serde_json::Map::new();
    obj.insert("time".to_string(), serde_json::json!(time_secs));
    obj.insert("host".to_string(), serde_json::json!(event.source_host));
    obj.insert("source".to_string(), serde_json::json!(src));
    obj.insert("sourcetype".to_string(), serde_json::json!(st));
    if let Some(idx) = index.map(str::trim).filter(|s| !s.is_empty()) {
        obj.insert("index".to_string(), serde_json::json!(idx));
    }
    obj.insert(
        "event".to_string(),
        serde_json::to_value(event).unwrap_or_else(|_| serde_json::json!({})),
    );
    serde_json::Value::Object(obj)
}

/// Format a `SinkEvent` as a Microsoft Defender for Endpoint Threat Indicator payload
/// for `POST /api/indicators` (`FileSha256`).
pub fn build_mde_indicator_payload(
    event: &SinkEvent,
    action: MdeIndicatorAction,
    expiration_days: u32,
) -> serde_json::Value {
    let severity = if event.score >= 1000 {
        "High"
    } else if event.score >= 500 {
        "Medium"
    } else {
        "Low"
    };
    let ttl_days = expiration_days.clamp(1, 3650) as i64;
    let expiration_time =
        (Utc::now() + chrono::Duration::days(ttl_days)).to_rfc3339_opts(SecondsFormat::Secs, true);

    let title = truncate_chars(
        &format!("Gantry: {} ({})", event.verdict, event.file_name),
        200,
    );

    let mut desc_parts = vec![
        format!(
            "Gantry triage verdict: {} (score {})",
            event.verdict, event.score
        ),
        format!("SID: {}", event.submission_id),
        format!("Classification: {}", event.classification),
    ];
    if !event.signatures.is_empty() {
        let sigs = event
            .signatures
            .iter()
            .take(10)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        desc_parts.push(format!("YARA/Signatures: {sigs}"));
    }
    if !event.heuristics.is_empty() {
        let heurs = event
            .heuristics
            .iter()
            .take(5)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        desc_parts.push(format!("Heuristics: {heurs}"));
    }
    let description = truncate_chars(&desc_parts.join(" | "), 1000);

    let recommended_actions = format!(
        "Investigate affected endpoints and review full Gantry triage report for submission {}.",
        event.submission_id
    );

    serde_json::json!({
        "indicatorValue": event.sha256.trim().to_ascii_lowercase(),
        "indicatorType": "FileSha256",
        "action": action.as_mde_str(),
        "title": title,
        "description": description,
        "severity": severity,
        "expirationTime": expiration_time,
        "generateAlert": true,
        "recommendedActions": recommended_actions,
    })
}

// =============================================================================
// SinkManager & Background EventHub Listener
// =============================================================================

/// When to send undelivered events again.
#[derive(Default)]
struct Redelivery {
    wait: Duration,
    not_before: Option<tokio::time::Instant>,
}

struct SinkEntry {
    config: SinkConfig,
    sent_count: AtomicU64,
    error_count: AtomicU64,
    dropped_count: AtomicU64,
    retried_count: AtomicU64,
    dead_letter_count: AtomicU64,
    withheld_count: AtomicU64,
    redelivery: tokio::sync::Mutex<Redelivery>,
    /// Set when Gantry stops: until when events may be delivered.
    stop_at: watch::Sender<Option<tokio::time::Instant>>,
    cancelled: AtomicBool,
    last_sent: Mutex<Option<DateTime<Utc>>>,
    last_error: Mutex<Option<String>>,
    worker_tx: Mutex<Option<mpsc::Sender<SinkEvent>>>,
    worker_handle: Mutex<Option<JoinHandle<()>>>,
}

impl SinkEntry {
    fn new(config: SinkConfig) -> Self {
        Self {
            config,
            sent_count: AtomicU64::new(0),
            error_count: AtomicU64::new(0),
            dropped_count: AtomicU64::new(0),
            retried_count: AtomicU64::new(0),
            dead_letter_count: AtomicU64::new(0),
            withheld_count: AtomicU64::new(0),
            redelivery: tokio::sync::Mutex::default(),
            stop_at: watch::Sender::new(None),
            cancelled: AtomicBool::new(false),
            last_sent: Mutex::new(None),
            last_error: Mutex::new(None),
            worker_tx: Mutex::new(None),
            worker_handle: Mutex::new(None),
        }
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    /// X-77ee55f3da: Immediately cancel queued deliveries, close the channel, and abort the
    /// background worker task so deleted, disabled, or replaced sinks stop delivering events
    /// and never leak tasks or credentials.
    fn cancel_and_stop(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        *self.worker_tx.lock() = None;
        if let Some(handle) = self.worker_handle.lock().take() {
            handle.abort();
        }
    }

    /// Let the worker finish, and wait until it has delivered or kept every queued event.
    async fn stop(&self) {
        self.stop_at
            .send_replace(Some(tokio::time::Instant::now() + STOP_GRACE));
        *self.worker_tx.lock() = None;
        let worker = self.worker_handle.lock().take();
        if let Some(worker) = worker {
            let _ = worker.await;
        }
    }

    fn is_stopping(&self) -> bool {
        self.stop_at.borrow().is_some()
    }

    /// Resolves when Gantry stops and the time to deliver events is over.
    async fn out_of_time(&self) {
        let mut stop_at = self.stop_at.subscribe();
        let at = match stop_at.wait_for(Option::is_some).await {
            Ok(at) => *at,
            Err(_) => None,
        };
        match at {
            Some(at) => tokio::time::sleep_until(at).await,
            None => std::future::pending().await,
        }
    }

    /// Store an event that did not arrive, to send it again later.
    fn keep(&self, db: Option<&Datastore>, event: &SinkEvent, reason: &str) {
        if let Some(store) = db {
            if let Ok(event_json) = serde_json::to_string(event) {
                let _ = store.enqueue_siem_dlq(
                    &self.config.id,
                    &event.event_id,
                    &event.event_type,
                    &event_json,
                    reason,
                );
            }
        }
    }

    /// Deliver an event, and try again a few times if that fails.
    async fn deliver(
        &self,
        event: &SinkEvent,
        allow_mde_test_loopback: bool,
    ) -> Result<(), String> {
        const BACKOFF_MS: [u64; SINK_MAX_RETRIES as usize] = [100, 300];
        let mut attempt = 0;
        loop {
            let err = match deliver_to_sink_with_opts(&self.config, event, allow_mde_test_loopback)
                .await
            {
                Ok(()) => return Ok(()),
                Err(err) => err,
            };
            // Settings that are wrong will be wrong the next time too.
            let is_final = matches!(err, CoreError::InvalidInput(_));
            let Some(backoff) = BACKOFF_MS.get(attempt).filter(|_| !is_final) else {
                return Err(err.to_string());
            };
            attempt += 1;
            self.record_retry();
            tokio::time::sleep(Duration::from_millis(*backoff)).await;
        }
    }

    fn status(&self) -> SinkStatus {
        SinkStatus {
            id: self.config.id.clone(),
            name: self.config.name.clone(),
            kind: self.config.kind.kind_str().to_string(),
            target: self.config.kind.target_display(),
            min_score: self.config.kind.min_score(),
            enabled: self.config.enabled,
            audit_events: self.config.audit_events,
            sent_count: self.sent_count.load(Ordering::Relaxed),
            error_count: self.error_count.load(Ordering::Relaxed),
            dropped_count: self.dropped_count.load(Ordering::Relaxed),
            retried_count: self.retried_count.load(Ordering::Relaxed),
            dead_letter_count: self.dead_letter_count.load(Ordering::Relaxed),
            withheld_count: self.withheld_count.load(Ordering::Relaxed),
            waiting_count: 0,
            last_sent: *self.last_sent.lock(),
            last_error: self.last_error.lock().clone(),
        }
    }

    fn record_success(&self) {
        self.sent_count.fetch_add(1, Ordering::Relaxed);
        *self.last_sent.lock() = Some(Utc::now());
        *self.last_error.lock() = None;
    }

    fn record_retry(&self) {
        self.retried_count.fetch_add(1, Ordering::Relaxed);
    }

    fn record_dead_letter(&self) {
        self.dead_letter_count.fetch_add(1, Ordering::Relaxed);
    }

    fn record_error(&self, err: String) {
        self.error_count.fetch_add(1, Ordering::Relaxed);
        *self.last_error.lock() = Some(err);
    }

    fn record_dropped(&self) {
        self.dropped_count.fetch_add(1, Ordering::Relaxed);
    }

    fn ensure_worker(
        self: &Arc<Self>,
        allow_mde_test_loopback: bool,
        db: Option<Arc<Datastore>>,
    ) -> Option<mpsc::Sender<SinkEvent>> {
        if self.is_cancelled() || !self.config.enabled {
            return None;
        }
        let mut slot = self.worker_tx.lock();
        if self.is_cancelled() || !self.config.enabled {
            return None;
        }
        if let Some(ref tx) = *slot {
            if !tx.is_closed() {
                return Some(tx.clone());
            }
        }
        let handle = tokio::runtime::Handle::try_current().ok()?;
        let (tx, mut rx) = mpsc::channel::<SinkEvent>(SINK_QUEUE_CAPACITY);
        // X-77ee55f3da: Hold only a `Weak<SinkEntry>` inside the worker task to break the
        // `Arc<SinkEntry> <-> worker_tx` reference cycle.
        let weak_entry: Weak<SinkEntry> = Arc::downgrade(self);
        let worker_join = handle.spawn(async move {
            while let Some(event) = rx.recv().await {
                let Some(entry) = weak_entry.upgrade() else {
                    break;
                };
                if entry.is_cancelled() || !entry.config.enabled {
                    break;
                }
                let delivered = tokio::select! {
                    biased;
                    () = entry.out_of_time() => {
                        entry.keep(db.as_deref(), &event, "Gantry stopped before the event was delivered");
                        continue;
                    }
                    delivered = entry.deliver(&event, allow_mde_test_loopback) => delivered,
                };
                match delivered {
                    Ok(()) => {
                        entry.record_success();
                        debug!(
                            sink_id = %entry.config.id,
                            sink_kind = %entry.config.kind.kind_str(),
                            event_id = %event.event_id,
                            "delivered queued SIEM sink event"
                        );
                    }
                    Err(_) if entry.is_cancelled() => {}
                    Err(err) => {
                        entry.record_error(err.clone());
                        entry.record_dead_letter();
                        entry.keep(db.as_deref(), &event, &err);
                        warn!(
                            sink_id = %entry.config.id,
                            sink_kind = %entry.config.kind.kind_str(),
                            event_id = %event.event_id,
                            error = %err,
                            "failed to deliver SIEM sink event; kept to be sent again"
                        );
                    }
                }
            }
        });
        if let Some(prev) = self.worker_handle.lock().replace(worker_join) {
            prev.abort();
        }
        *slot = Some(tx.clone());
        Some(tx)
    }
}

// TRUSTED: cancels and stops a SIEM sink's background delivery task on drop; never touched by verified directional/SSRF predicates.
impl Drop for SinkEntry {
    fn drop(&mut self) {
        self.cancel_and_stop();
    }
}

/// Handle controlling the background SIEM sink `EventHub` listener task.
pub struct SinkHandle {
    shutdown_tx: watch::Sender<bool>,
    join_handle: Option<JoinHandle<()>>,
}

impl SinkHandle {
    /// Signal graceful cancellation and wait for the listener task to finish.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.await;
        }
    }

    /// Trigger cancellation without awaiting task completion.
    pub fn cancel(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

// TRUSTED: signals shutdown and aborts the SIEM listener Tokio task on drop; never touched by verified directional/SSRF predicates.
impl Drop for SinkHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.join_handle.take() {
            handle.abort();
        }
    }
}

/// Manages configured SIEM / Sentinel / Elastic / Webhook output sinks,
/// dispatches live events concurrently, tracks per-sink metrics, and redacts secrets.
pub struct SinkManager {
    sinks: RwLock<Vec<Arc<SinkEntry>>>,
    db: Option<Arc<Datastore>>,
    markings: RwLock<Option<Arc<ClassificationEngine>>>,
    #[cfg(test)]
    allow_insecure_mde_loopback: bool,
}

impl Default for SinkManager {
    fn default() -> Self {
        Self::new()
    }
}

// TRUSTED: shuts down all background SIEM sink worker tasks on drop; never touched by verified directional/SSRF predicates.
impl Drop for SinkManager {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl SinkManager {
    /// Construct an empty `SinkManager` with no sinks configured.
    pub fn new() -> Self {
        Self::with_datastore(None)
    }

    /// Construct a `SinkManager` with optional `Datastore` enrichment and SQLite persistence,
    /// automatically reloading any persisted sinks from `siem_sinks`.
    pub fn with_datastore(db: Option<Arc<Datastore>>) -> Self {
        Self::with_datastore_and_markings(db, None)
    }

    /// Construct a `SinkManager` with optional `Datastore` and active `ClassificationEngine`
    /// (`X-d75fa8dad5`).
    pub fn with_datastore_and_markings(
        db: Option<Arc<Datastore>>,
        markings: Option<Arc<ClassificationEngine>>,
    ) -> Self {
        let mgr = Self {
            sinks: RwLock::new(Vec::new()),
            db,
            markings: RwLock::new(markings),
            #[cfg(test)]
            allow_insecure_mde_loopback: false,
        };
        mgr.load_persisted_sinks();
        mgr
    }

    /// Attach or update the active `ClassificationEngine` used for SIEM egress guardrails.
    pub fn set_markings(&self, markings: Arc<ClassificationEngine>) {
        *self.markings.write() = Some(markings);
    }

    fn active_markings(&self) -> Option<Arc<ClassificationEngine>> {
        self.markings.read().clone()
    }

    fn allow_mde_test_loopback(&self) -> bool {
        #[cfg(test)]
        {
            self.allow_insecure_mde_loopback
        }
        #[cfg(not(test))]
        {
            false
        }
    }

    /// Cancel and stop all per-sink background worker tasks (`X-77ee55f3da`).
    pub fn shutdown(&self) {
        let entries: Vec<Arc<SinkEntry>> = self.sinks.read().clone();
        for entry in entries {
            entry.cancel_and_stop();
        }
    }

    /// Stop the delivery workers, and keep what they cannot deliver in time.
    async fn stop(&self) {
        let entries = self.sinks.read().clone();
        join_all(entries.iter().map(|entry| entry.stop())).await;
    }

    fn load_persisted_sinks(&self) {
        let Some(ref db) = self.db else {
            return;
        };
        match db.list_siem_sinks() {
            Ok(rows) => {
                for row in rows {
                    match serde_json::from_str::<SinkConfig>(&row.config_json) {
                        Ok(cfg) => {
                            self.register_sink_in_memory(cfg);
                        }
                        Err(err) => {
                            warn!(
                                sink_id = %row.id,
                                error = %err,
                                "skipping corrupt persisted SIEM sink config"
                            );
                        }
                    }
                }
            }
            Err(err) => {
                warn!(error = %err, "failed to load persisted SIEM sinks from datastore");
            }
        }
    }

    fn register_sink_in_memory(&self, mut config: SinkConfig) -> SinkStatus {
        if config.id.trim().is_empty() {
            config.id = generate_sink_id();
        }
        if config.name.trim().is_empty() {
            config.name = format!("{} sink", config.kind.kind_str());
        }
        let entry = Arc::new(SinkEntry::new(config));
        let status = entry.status();

        let replaced = {
            let mut guard = self.sinks.write();
            if let Some(existing) = guard.iter_mut().find(|e| e.config.id == entry.config.id) {
                Some(std::mem::replace(existing, entry))
            } else {
                guard.push(entry);
                None
            }
        };
        // X-77ee55f3da: Immediately cancel/abort the replaced sink's worker task & channel.
        if let Some(old) = replaced {
            old.cancel_and_stop();
        }
        status
    }

    /// Construct a `SinkManager` automatically populated from environment variables:
    /// - `GANTRY_SYSLOG_ADDR` (e.g. `udp://127.0.0.1:514` or `tcp://siem.local:6514`)
    /// - `GANTRY_SENTINEL_WEBHOOK_URL` (+ optional `GANTRY_SENTINEL_TOKEN`)
    /// - `GANTRY_ELASTIC_URL` / `GANTRY_ELASTIC_NDJSON_PATH` (+ `GANTRY_ELASTIC_INDEX`, `GANTRY_ELASTIC_API_KEY`)
    /// - `GANTRY_WEBHOOK_URL` (+ optional `GANTRY_WEBHOOK_SECRET`)
    /// - `GANTRY_MDE_INDICATOR_PUSH=true` (+ `GANTRY_MDE_TENANT_ID`, `GANTRY_MDE_CLIENT_ID`,
    ///   `GANTRY_MDE_CLIENT_SECRET`, optional `GANTRY_MDE_API_URL`, `GANTRY_MDE_TOKEN_URL`,
    ///   `GANTRY_MDE_INDICATOR_ACTION`, `GANTRY_MDE_INDICATOR_MIN_SCORE`,
    ///   `GANTRY_MDE_INDICATOR_EXPIRATION_DAYS`)
    /// - Optional `GANTRY_SIEM_MIN_SCORE` (default `0`; MDE indicators default to `500`)
    /// - Optional `GANTRY_SIEM_AUDIT_EVENTS` (default `false`), for all of these but MDE
    pub fn from_env(db: Option<Arc<Datastore>>) -> Self {
        let mgr = Self::with_datastore(db);
        let default_min_score = std::env::var("GANTRY_SIEM_MIN_SCORE")
            .ok()
            .and_then(|v| v.trim().parse::<i32>().ok())
            .unwrap_or(0);
        let audit_events = std::env::var("GANTRY_SIEM_AUDIT_EVENTS")
            .is_ok_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));

        // 1. CEF Syslog sink (environment-provisioned; does not overwrite persisted SQLite sinks)
        if let Ok(addr) = std::env::var("GANTRY_SYSLOG_ADDR") {
            let trimmed = addr.trim();
            if !trimmed.is_empty() {
                if let Some((protocol, host, port)) = parse_syslog_addr(trimmed) {
                    if mgr.get_status("env-cef-syslog").is_none() {
                        mgr.register_sink_in_memory(SinkConfig {
                            id: "env-cef-syslog".to_string(),
                            name: "CEF Syslog (env)".to_string(),
                            enabled: true,
                            audit_events,
                            kind: SinkKind::CefSyslog {
                                host,
                                port,
                                protocol,
                                min_score: default_min_score,
                                ca_cert_pem: std::env::var("GANTRY_SYSLOG_CA_PEM")
                                    .ok()
                                    .filter(|s| !s.trim().is_empty()),
                                tls_server_name: std::env::var("GANTRY_SYSLOG_TLS_SERVER_NAME")
                                    .ok()
                                    .filter(|s| !s.trim().is_empty()),
                            },
                        });
                    }
                } else {
                    warn!(addr = %trimmed, "invalid GANTRY_SYSLOG_ADDR format; expected [udp|tcp|tls]://host:port");
                }
            }
        }

        // 1b. Splunk HEC sink (environment-provisioned)
        if let Ok(url) = std::env::var("GANTRY_SPLUNK_HEC_URL") {
            let trimmed = url.trim();
            if !trimmed.is_empty() && mgr.get_status("env-splunk-hec").is_none() {
                let hec_token = std::env::var("GANTRY_SPLUNK_HEC_TOKEN")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let index = std::env::var("GANTRY_SPLUNK_HEC_INDEX")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let sourcetype = std::env::var("GANTRY_SPLUNK_HEC_SOURCETYPE")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                mgr.register_sink_in_memory(SinkConfig {
                    id: "env-splunk-hec".to_string(),
                    name: "Splunk HEC (env)".to_string(),
                    enabled: true,
                    audit_events,
                    kind: SinkKind::SplunkHec {
                        url: trimmed.to_string(),
                        hec_token,
                        index,
                        sourcetype,
                        source: Some(DEFAULT_SPLUNK_SOURCE.to_string()),
                        min_score: default_min_score,
                    },
                });
            }
        }

        // 2. Microsoft Sentinel / Azure Monitor DCR Webhook sink
        if let Ok(url) = std::env::var("GANTRY_SENTINEL_WEBHOOK_URL") {
            let trimmed = url.trim();
            if !trimmed.is_empty() && mgr.get_status("env-sentinel-webhook").is_none() {
                let bearer_token = std::env::var("GANTRY_SENTINEL_TOKEN")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                mgr.register_sink_in_memory(SinkConfig {
                    id: "env-sentinel-webhook".to_string(),
                    name: "Microsoft Sentinel Webhook (env)".to_string(),
                    enabled: true,
                    audit_events,
                    kind: SinkKind::SentinelWebhook {
                        url: trimmed.to_string(),
                        bearer_token,
                        min_score: default_min_score,
                    },
                });
            }
        }

        // 3. Elastic ECS sink (HTTP _bulk and/or NDJSON file)
        let elastic_url = std::env::var("GANTRY_ELASTIC_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let elastic_ndjson = std::env::var("GANTRY_ELASTIC_NDJSON_PATH")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        if (elastic_url.is_some() || elastic_ndjson.is_some())
            && mgr.get_status("env-elastic-ecs").is_none()
        {
            let index = std::env::var("GANTRY_ELASTIC_INDEX")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(default_elastic_index);
            let api_key = std::env::var("GANTRY_ELASTIC_API_KEY")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            mgr.register_sink_in_memory(SinkConfig {
                id: "env-elastic-ecs".to_string(),
                name: "Elastic ECS (env)".to_string(),
                enabled: true,
                audit_events,
                kind: SinkKind::ElasticEcs {
                    url: elastic_url,
                    index,
                    ndjson_path: elastic_ndjson,
                    api_key,
                    min_score: default_min_score,
                },
            });
        }

        // 4. Generic Webhook sink
        if let Ok(url) = std::env::var("GANTRY_WEBHOOK_URL") {
            let trimmed = url.trim();
            if !trimmed.is_empty() && mgr.get_status("env-generic-webhook").is_none() {
                let secret_header = std::env::var("GANTRY_WEBHOOK_SECRET")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                mgr.register_sink_in_memory(SinkConfig {
                    id: "env-generic-webhook".to_string(),
                    name: "Generic Webhook (env)".to_string(),
                    enabled: true,
                    audit_events,
                    kind: SinkKind::GenericWebhook {
                        url: trimmed.to_string(),
                        secret_header,
                        min_score: default_min_score,
                    },
                });
            }
        }

        // 5. Microsoft Defender for Endpoint Threat Indicators sink (closed-loop hash push)
        let mde_push_enabled = std::env::var("GANTRY_MDE_INDICATOR_PUSH")
            .ok()
            .is_some_and(|v| {
                matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
            });
        if mde_push_enabled && mgr.get_status("env-mde-indicators").is_none() {
            let tenant_id = std::env::var("GANTRY_MDE_TENANT_ID")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let client_id = std::env::var("GANTRY_MDE_CLIENT_ID")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            if let (Some(tenant_id), Some(client_id)) = (tenant_id, client_id) {
                let api_url = std::env::var("GANTRY_MDE_API_URL")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(default_mde_api_url);
                let token_url = std::env::var("GANTRY_MDE_TOKEN_URL")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let action = std::env::var("GANTRY_MDE_INDICATOR_ACTION")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .map(|raw| match raw.parse::<MdeIndicatorAction>() {
                        Ok(parsed) => parsed,
                        Err(err) => {
                            warn!(
                                raw = %raw,
                                error = %err,
                                "invalid GANTRY_MDE_INDICATOR_ACTION; defaulting to Block"
                            );
                            MdeIndicatorAction::Block
                        }
                    })
                    .unwrap_or(MdeIndicatorAction::Block);
                let expiration_days = std::env::var("GANTRY_MDE_INDICATOR_EXPIRATION_DAYS")
                    .ok()
                    .and_then(|v| v.trim().parse::<u32>().ok())
                    .unwrap_or_else(default_mde_expiration_days);
                let mde_min_score = std::env::var("GANTRY_MDE_INDICATOR_MIN_SCORE")
                    .ok()
                    .and_then(|v| v.trim().parse::<i32>().ok())
                    .or_else(|| {
                        std::env::var("GANTRY_SIEM_MIN_SCORE")
                            .ok()
                            .and_then(|v| v.trim().parse::<i32>().ok())
                    })
                    .unwrap_or_else(default_mde_min_score);
                mgr.register_sink_in_memory(SinkConfig {
                    id: "env-mde-indicators".to_string(),
                    name: "Microsoft Defender Indicators (env)".to_string(),
                    enabled: true,
                    audit_events: false,
                    kind: SinkKind::MdeIndicators {
                        tenant_id,
                        client_id,
                        client_secret_env: Some(DEFAULT_MDE_CLIENT_SECRET_ENV.to_string()),
                        client_secret: None,
                        api_url,
                        token_url,
                        action,
                        expiration_days,
                        min_score: mde_min_score,
                    },
                });
            } else {
                warn!(
                    "GANTRY_MDE_INDICATOR_PUSH is enabled but GANTRY_MDE_TENANT_ID or GANTRY_MDE_CLIENT_ID is missing"
                );
            }
        }

        mgr
    }

    /// List all configured sinks with sensitive secrets/tokens redacted.
    pub fn list_sinks(&self) -> Vec<SinkConfig> {
        self.sinks
            .read()
            .iter()
            .map(|entry| entry.config.redacted())
            .collect()
    }

    /// Register (or replace by `id`) a sink at runtime, persisting to SQLite `siem_sinks`
    /// when backed by a `Datastore`, and return its initial `SinkStatus`.
    pub fn add_sink(&self, mut config: SinkConfig) -> SinkStatus {
        if config.id.trim().is_empty() {
            config.id = generate_sink_id();
        }
        if config.name.trim().is_empty() {
            config.name = format!("{} sink", config.kind.kind_str());
        }
        if let Some(ref db) = self.db {
            if let Ok(config_json) = serde_json::to_string(&config) {
                let row = SiemSinkRow {
                    id: config.id.clone(),
                    name: config.name.clone(),
                    kind: config.kind.kind_str().to_string(),
                    enabled: config.enabled,
                    config_json,
                    updated_at: Utc::now(),
                };
                if let Err(err) = db.put_siem_sink(&row) {
                    warn!(sink_id = %config.id, error = %err, "failed to persist SIEM sink to datastore");
                }
            }
        }
        self.register_sink_in_memory(config)
    }

    /// Remove a sink by `id` (from memory and persisted SQLite `siem_sinks`), immediately
    /// cancelling and aborting any queued worker task (`X-77ee55f3da`).
    /// Returns `true` if a sink was removed.
    pub fn remove_sink(&self, id: &str) -> bool {
        let removed_entries: Vec<Arc<SinkEntry>> = {
            let mut guard = self.sinks.write();
            let mut removed = Vec::new();
            guard.retain(|e| {
                if e.config.id == id {
                    removed.push(Arc::clone(e));
                    false
                } else {
                    true
                }
            });
            removed
        };
        let removed_mem = !removed_entries.is_empty();
        for old in removed_entries {
            old.cancel_and_stop();
        }

        let removed_db = self
            .db
            .as_ref()
            .and_then(|db| db.delete_siem_sink(id).ok())
            .unwrap_or(false);
        removed_mem || removed_db
    }

    /// Return delivery metrics and status for every configured sink.
    pub fn status(&self) -> Vec<SinkStatus> {
        let entries = self.sinks.read().clone();
        entries.iter().map(|e| self.status_of(e)).collect()
    }

    fn status_of(&self, entry: &SinkEntry) -> SinkStatus {
        let mut status = entry.status();
        if let Some(ref db) = self.db {
            status.waiting_count = db.count_siem_dlq(&status.id).unwrap_or(0);
        }
        status
    }

    /// Return delivery metrics and status for a single sink by `id`.
    pub fn get_status(&self, id: &str) -> Option<SinkStatus> {
        let entry = self
            .sinks
            .read()
            .iter()
            .find(|e| e.config.id == id)
            .cloned();
        entry.map(|e| self.status_of(&e))
    }

    /// Verify per-sink eligibility for `event`, enforcing `min_score`, MDE `NonMalicious` alert
    /// filtering, safelist suppression, and direct per-file score verification (`X-c29be6c25a`).
    fn should_deliver_to_sink(&self, config: &SinkConfig, event: &SinkEvent) -> bool {
        if !config.enabled || event.score < config.kind.min_score() {
            return false;
        }
        // These sinks get it from `forward_audit`.
        if config.audit_events && event.event_type == "audit_event" {
            return false;
        }
        self.may_block_in_defender(config, event)
    }

    /// Whether Defender may be told to block the file of `event`: only if analysis found it to be
    /// malicious, and nobody has cleared it since. True for sinks that are not Defender.
    fn may_block_in_defender(&self, config: &SinkConfig, event: &SinkEvent) -> bool {
        if let SinkKind::MdeIndicators { min_score, .. } = &config.kind {
            if is_connectivity_test_event(event) {
                return true;
            }
            // A transfer that a reviewer turns down, or a file that a rebuild policy does not
            // allow, also has a high score, but that does not make the file malicious.
            if !matches!(
                event.event_type.as_str(),
                "alert_created" | "alert_updated" | "submission_completed" | "fast_scan"
            ) {
                return false;
            }
            // Ignore AlertUpdated events whose status is NonMalicious.
            if event.event_type == "alert_updated" {
                if event
                    .metadata
                    .get(ALERT_STATUS_META_KEY)
                    .is_some_and(|v| v.eq_ignore_ascii_case("NON-MALICIOUS"))
                {
                    return false;
                }
                if let (Some(ref db), Some(ref alert_id)) = (&self.db, &event.alert_id) {
                    if let Ok(Some(alert)) = db.get_alert(alert_id) {
                        if alert.status == Some(AlertStatus::NonMalicious) {
                            return false;
                        }
                    }
                }
            }

            if let Some(ref db) = self.db {
                // Never push a safelisted file hash to MDE Block/BlockAndRemediate.
                let sha256_opt = non_empty_str(&event.sha256);
                let sha1_opt = non_empty_str(&event.sha1);
                let md5_opt = non_empty_str(&event.md5);
                if (sha256_opt.is_some() || sha1_opt.is_some() || md5_opt.is_some())
                    && db
                        .find_safelist_by_hash(sha256_opt, sha1_opt, md5_opt)
                        .ok()
                        .flatten()
                        .is_some()
                {
                    debug!(
                        sink_id = %config.id,
                        sha256 = %event.sha256,
                        "skipping MDE indicator push: file hash is safelisted"
                    );
                    return false;
                }

                // Verify the specific SHA-256 directly scored >= min_score (never inheriting a
                // sibling root file's or extracted child's score).
                if let Ok(Some(sub)) = db.get_submission(&event.submission_id) {
                    let markings = self.active_markings();
                    let eff_cls =
                        effective_submission_classification(&sub, Some(db), markings.as_deref());
                    if is_restricted_for_siem_export(&eff_cls, markings.as_deref()) {
                        return false;
                    }
                    let per_file = resolve_per_file_scores(&sub, Some(db));
                    if !per_file.is_empty() {
                        let sha_lower = event.sha256.trim().to_ascii_lowercase();
                        let direct_score = per_file.get(&sha_lower).copied().unwrap_or(0);
                        if direct_score < *min_score {
                            debug!(
                                sink_id = %config.id,
                                sha256 = %event.sha256,
                                direct_score,
                                min_score,
                                "skipping MDE indicator push: file direct score below min_score"
                            );
                            return false;
                        }
                    } else if sub.files.len() > 1 {
                        return false;
                    }
                }
            }
        }
        true
    }

    /// Dispatch a `SinkEvent` concurrently to every enabled sink whose `min_score` threshold is met.
    ///
    /// Enforces the outbound classification guardrail using the active `ClassificationEngine`
    /// (`X-6fb7048b4d`, `X-d75fa8dad5`): empty/unparseable markings, `TLP:RED`/`TLP:AMBER+STRICT`
    /// under TLP, and `PROTECTED+` (including unnormalized `TLP:AMBER`) under AU PSPF/ISM are
    /// never transmitted to external SIEM sinks unless `GANTRY_SIEM_ALLOW_RESTRICTED=true`.
    pub async fn dispatch_event(&self, event: &SinkEvent) {
        let markings = self.active_markings();
        if is_restricted_for_siem_export(&event.classification, markings.as_deref()) {
            debug!(
                event_id = %event.event_id,
                classification = %event.classification,
                "blocked restricted classification event from outbound SIEM sink export"
            );
            return;
        }
        let snapshot: Vec<Arc<SinkEntry>> = self
            .sinks
            .read()
            .iter()
            .filter(|e| !e.is_cancelled() && self.should_deliver_to_sink(&e.config, event))
            .cloned()
            .collect();

        if snapshot.is_empty() {
            return;
        }

        let allow_loopback = self.allow_mde_test_loopback();
        let futs = snapshot.into_iter().map(|entry| async move {
            if entry.is_cancelled() || !entry.config.enabled {
                return;
            }
            match deliver_to_sink_with_opts(&entry.config, event, allow_loopback).await {
                Ok(()) => {
                    entry.record_success();
                    debug!(
                        sink_id = %entry.config.id,
                        sink_kind = %entry.config.kind.kind_str(),
                        event_id = %event.event_id,
                        "delivered SIEM sink event"
                    );
                }
                Err(err) => {
                    let msg = err.to_string();
                    entry.record_error(msg.clone());
                    warn!(
                        sink_id = %entry.config.id,
                        sink_kind = %entry.config.kind.kind_str(),
                        error = %msg,
                        "failed to deliver SIEM sink event"
                    );
                }
            }
        });

        join_all(futs).await;
    }

    /// Deliver a synthetic connectivity test event directly to an ad-hoc `SinkConfig`
    /// (bypassing `min_score`).
    pub async fn test_sink(&self, config: &SinkConfig) -> CoreResult<()> {
        let event = SinkEvent::synthetic_test();
        deliver_to_sink_with_opts(config, &event, self.allow_mde_test_loopback()).await
    }

    /// Deliver a synthetic connectivity test event to an already-registered sink by `id`,
    /// updating its runtime metrics and returning a human-readable confirmation string.
    pub async fn test_sink_by_id(&self, id: &str) -> CoreResult<String> {
        let entry = self
            .sinks
            .read()
            .iter()
            .find(|e| e.config.id == id)
            .cloned()
            .ok_or_else(|| CoreError::NotFound(format!("sink '{id}' not found")))?;

        let event = SinkEvent::synthetic_test();
        match deliver_to_sink_with_opts(&entry.config, &event, self.allow_mde_test_loopback()).await
        {
            Ok(()) => {
                entry.record_success();
                Ok(format!(
                    "Successfully delivered test event to {} ({})",
                    entry.config.name,
                    entry.config.kind.target_display()
                ))
            }
            Err(err) => {
                entry.record_error(err.to_string());
                Err(err)
            }
        }
    }

    /// Non-blocking fan-out of a `SinkEvent` to each matching sink's dedicated bounded
    /// worker queue (`mpsc::channel(256)`). Slow or unreachable sinks cannot stall other sinks
    /// or the `EventHub` listener; full queues increment `dropped_count`.
    pub fn enqueue_event(&self, event: &SinkEvent) {
        let snapshot: Vec<Arc<SinkEntry>> = self
            .sinks
            .read()
            .iter()
            .filter(|e| !e.is_cancelled() && self.should_deliver_to_sink(&e.config, event))
            .cloned()
            .collect();
        let markings = self.active_markings();
        if is_restricted_for_siem_export(&event.classification, markings.as_deref()) {
            debug!(
                event_id = %event.event_id,
                classification = %event.classification,
                "blocked restricted classification event from outbound SIEM sink export"
            );
            for entry in snapshot {
                entry.withheld_count.fetch_add(1, Ordering::Relaxed);
            }
            return;
        }
        self.enqueue_to(snapshot, event);
    }

    /// Send an audit log entry to the sinks that are set to take them.
    pub fn forward_audit(&self, entry: &AuditLogEntry) {
        let sinks = self.sinks.read();
        let takes_audit_events = |e: &&Arc<SinkEntry>| {
            e.config.audit_events
                && e.config.enabled
                && !e.is_cancelled()
                && !matches!(e.config.kind, SinkKind::MdeIndicators { .. })
        };
        let snapshot: Vec<_> = sinks.iter().filter(takes_audit_events).cloned().collect();
        drop(sinks);
        if !snapshot.is_empty() {
            self.enqueue_to(snapshot, &SinkEvent::from_audit_entry(entry));
        }
    }

    fn enqueue_to(&self, sinks: Vec<Arc<SinkEntry>>, event: &SinkEvent) {
        let allow_loopback = self.allow_mde_test_loopback();
        for entry in sinks {
            if entry.is_stopping() {
                entry.keep(self.db.as_deref(), event, "Gantry was stopping");
                continue;
            }
            let Some(tx) = entry.ensure_worker(allow_loopback, self.db.clone()) else {
                continue;
            };
            if let Err(err) = tx.try_send(event.clone()) {
                entry.record_dropped();
                entry.keep(
                    self.db.as_deref(),
                    event,
                    &format!("queue saturated: {err}"),
                );
                warn!(
                    sink_id = %entry.config.id,
                    sink_kind = %entry.config.kind.kind_str(),
                    error = %err,
                    "SIEM sink queue is full; kept the event to be sent again"
                );
            }
        }
    }

    /// Send undelivered events of `sink_id` again, and forget those that arrive.
    ///
    /// Stops when the receiver appears to be down. `failed` counts the attempts that failed.
    pub async fn replay_dlq(
        &self,
        sink_id: &str,
        limit: usize,
    ) -> CoreResult<SiemDlqReplaySummary> {
        let Some(ref store) = self.db else {
            return Err(CoreError::InvalidInput(
                "SIEM DLQ replay requires a persistent datastore".to_string(),
            ));
        };
        let entry = self
            .sinks
            .read()
            .iter()
            .find(|e| e.config.id == sink_id)
            .cloned()
            .ok_or_else(|| CoreError::NotFound(format!("SIEM sink '{sink_id}' not found")))?;

        // One at a time, so that no event is sent twice.
        let _redelivery = entry.redelivery.lock().await;
        self.redeliver(store, &entry, limit).await
    }

    async fn redeliver(
        &self,
        store: &Datastore,
        entry: &SinkEntry,
        limit: usize,
    ) -> CoreResult<SiemDlqReplaySummary> {
        let sink_id = entry.config.id.as_str();
        let rows = store.list_siem_dlq(sink_id, limit)?;
        let allow_loopback = self.allow_mde_test_loopback();
        let mut attempted = 0usize;
        let mut succeeded = 0usize;
        let mut failed = 0usize;
        let mut withdrawn = 0usize;
        let mut failures_in_a_row = 0usize;

        for row in rows {
            if entry.is_cancelled() || failures_in_a_row >= MAX_FAILURES_IN_A_ROW {
                break;
            }
            let event: SinkEvent = match serde_json::from_str(&row.event_json) {
                Ok(ev) => ev,
                Err(err) => {
                    let _ = store
                        .record_siem_dlq_failure(row.id, &format!("corrupt DLQ event_json: {err}"));
                    attempted += 1;
                    failed += 1;
                    continue;
                }
            };
            if !self.may_block_in_defender(&entry.config, &event) {
                let _ = store.delete_siem_dlq(row.id);
                withdrawn += 1;
                continue;
            }
            attempted += 1;
            match deliver_to_sink_with_opts(&entry.config, &event, allow_loopback).await {
                Ok(()) => {
                    let _ = store.delete_siem_dlq(row.id);
                    entry.record_success();
                    succeeded += 1;
                    failures_in_a_row = 0;
                }
                Err(err) => {
                    let msg = err.to_string();
                    let _ = store.record_siem_dlq_failure(row.id, &msg);
                    entry.record_error(msg);
                    failed += 1;
                    failures_in_a_row += 1;
                }
            }
        }

        let remaining = store.count_siem_dlq(sink_id)?;
        Ok(SiemDlqReplaySummary {
            sink_id: sink_id.to_string(),
            attempted,
            succeeded,
            failed,
            withdrawn,
            remaining,
        })
    }

    /// Send the undelivered events of every sink again until all have arrived, less and less often
    /// to a receiver that stays down.
    async fn redeliver_forever(&self) {
        let Some(ref store) = self.db else {
            return std::future::pending().await;
        };
        loop {
            tokio::time::sleep(REDELIVERY_INTERVAL).await;
            let sinks = self.sinks.read().clone();
            join_all(
                sinks
                    .iter()
                    .map(|entry| self.redeliver_if_due(store, entry)),
            )
            .await;
        }
    }

    async fn redeliver_if_due(&self, store: &Datastore, entry: &SinkEntry) {
        // Somebody may be doing this by hand.
        let Ok(mut redelivery) = entry.redelivery.try_lock() else {
            return;
        };
        let is_due = redelivery
            .not_before
            .is_none_or(|at| tokio::time::Instant::now() >= at);
        while entry.config.enabled && !entry.is_cancelled() && is_due {
            if store.count_siem_dlq(&entry.config.id).unwrap_or(0) == 0 {
                break;
            }
            let summary = match self.redeliver(store, entry, REDELIVERY_BATCH).await {
                Ok(summary) => summary,
                Err(err) => {
                    warn!(sink_id = %entry.config.id, error = %err, "failed to read undelivered SIEM events");
                    break;
                }
            };
            if summary.succeeded > 0 {
                info!(
                    sink_id = %entry.config.id,
                    delivered = summary.succeeded,
                    remaining = summary.remaining,
                    "delivered SIEM events that had failed before"
                );
            }
            if summary.failed > 0 {
                redelivery.wait =
                    (redelivery.wait * 2).clamp(REDELIVERY_INTERVAL, MAX_REDELIVERY_WAIT);
                redelivery.not_before = Some(tokio::time::Instant::now() + redelivery.wait);
                return;
            }
        }
        if is_due {
            *redelivery = Redelivery::default();
        }
    }

    fn forward_live_event(&self, event: &LiveEvent) {
        let markings = self.active_markings();
        let events = SinkEvent::from_live_event_all(event, self.db.as_deref(), markings.as_deref());
        for event in events {
            self.enqueue_event(&event);
        }
    }

    /// Spawn a background Tokio task subscribing to `EventHub::subscribe_live()` and forwarding
    /// `AlertCreated`, `AlertUpdated`, and `SubmissionCompleted` events to per-sink bounded workers.
    pub fn spawn_listener(self: &Arc<Self>, events: Arc<EventHub>) -> SinkHandle {
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let manager = Arc::clone(self);
        let mut live_rx = events.subscribe_live();

        let redeliverer = Arc::clone(self);
        let listen = async move {
            info!("Gantry SIEM sink listener started");
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            debug!("SIEM sink listener shutting down");
                            while let Ok(event) = live_rx.try_recv() {
                                manager.forward_live_event(&event);
                            }
                            manager.stop().await;
                            break;
                        }
                    }
                    recv = live_rx.recv() => {
                        match recv {
                            Ok(live_ev) => manager.forward_live_event(&live_ev),
                            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                                warn!(skipped, "SIEM sink listener lagged behind EventHub; continuing");
                            }
                            Err(broadcast::error::RecvError::Closed) => {
                                debug!("EventHub closed; SIEM sink listener exiting");
                                manager.stop().await;
                                break;
                            }
                        }
                    }
                }
            }
        };
        let join_handle = tokio::spawn(async move {
            tokio::select! {
                () = listen => {}
                () = redeliverer.redeliver_forever() => {}
            }
        });

        SinkHandle {
            shutdown_tx,
            join_handle: Some(join_handle),
        }
    }
}

// =============================================================================
// Internal Delivery Transports & Security Guardrails
// =============================================================================

fn non_empty_str(raw: &str) -> Option<&str> {
    let t = raw.trim();
    if t.is_empty() {
        None
    } else {
        Some(t)
    }
}

fn is_connectivity_test_event(event: &SinkEvent) -> bool {
    event.event_type == "sink_test"
        || event.submission_id == "gantry-sink-test"
        || event.submission_id == "test-sink-connectivity"
}

fn direct_score_for_submission_file(submission: &Submission, sha256: &str) -> i32 {
    if !submission.per_file_scores.is_empty() {
        let sha_lower = sha256.trim().to_ascii_lowercase();
        if let Some(score) = submission
            .per_file_scores
            .get(&sha_lower)
            .or_else(|| submission.per_file_scores.get(sha256))
        {
            return *score;
        }
        return 0;
    }
    if submission.files.len() <= 1 {
        submission.max_score
    } else {
        0
    }
}

fn resolve_per_file_scores(sub: &Submission, db: Option<&Datastore>) -> HashMap<String, i32> {
    let mut map: HashMap<String, i32> = HashMap::new();
    if !sub.per_file_scores.is_empty() {
        for (sha, score) in &sub.per_file_scores {
            let key = sha.trim().to_ascii_lowercase();
            let entry = map.entry(key).or_insert(0);
            *entry = (*entry).max(*score);
        }
        return map;
    }
    if let Some(db) = db {
        if !sub.results.is_empty() {
            if let Ok(results) = db.get_results_batch(&sub.results) {
                for res in results.values() {
                    let key = res.sha256.trim().to_ascii_lowercase();
                    let entry = map.entry(key).or_insert(0);
                    *entry = entry.saturating_add(res.score);
                }
            }
        }
    }
    map
}

fn section_tree_has_restricted_classification(
    sections: &[ResultSection],
    markings: Option<&ClassificationEngine>,
    depth: usize,
) -> Option<String> {
    if depth > 32 {
        return None;
    }
    for sec in sections {
        let cls = sec.classification.trim();
        if !cls.is_empty() && is_restricted_for_siem_export(cls, markings) {
            return Some(cls.to_string());
        }
        if let Some(found) =
            section_tree_has_restricted_classification(&sec.subsections, markings, depth + 1)
        {
            return Some(found);
        }
    }
    None
}

/// Compute the effective classification across a submission and all of its persisted analysis
/// results and result sections so a restricted detection (`TLP:RED` / `PROTECTED+`) can never
/// leak through a lower-marked `submission_completed` or alert event (`X-c29be6c25a`).
fn effective_submission_classification(
    sub: &Submission,
    db: Option<&Datastore>,
    markings: Option<&ClassificationEngine>,
) -> String {
    let mut effective = sub.classification.clone();
    if is_restricted_for_siem_export(&effective, markings) {
        return effective;
    }
    let Some(db) = db else {
        return effective;
    };
    if sub.results.is_empty() {
        return effective;
    }
    let results = match db.get_results_batch(&sub.results) {
        Ok(r) => r,
        Err(_) => return "TLP:RED".to_string(),
    };
    for res in results.values() {
        let r_cls = res.classification.trim();
        if !r_cls.is_empty() {
            if is_restricted_for_siem_export(r_cls, markings) {
                return r_cls.to_string();
            }
            if let Some(engine) = markings {
                if let Ok(lifted) = engine.max_classification(&effective, r_cls) {
                    effective = lifted;
                }
            }
        }
        if let Some(sec_restricted) =
            section_tree_has_restricted_classification(&res.sections, markings, 0)
        {
            return sec_restricted;
        }
    }
    effective
}

/// Read an HTTP response body with a strict byte cap (`F-f2562c9767`).
async fn read_response_bytes_bounded(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> CoreResult<Vec<u8>> {
    if let Some(cl) = resp.content_length() {
        if cl > max_bytes as u64 {
            return Err(CoreError::Internal(format!(
                "remote sink response exceeded maximum allowed size ({max_bytes} bytes)"
            )));
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        CoreError::Internal(format!(
            "failed reading sink response body: {}",
            e.without_url()
        ))
    })? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(CoreError::Internal(format!(
                "remote sink response exceeded maximum allowed size ({max_bytes} bytes)"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Stream up to `MAX_SINK_ERROR_BODY_BYTES` from a non-2xx HTTP error response and truncate safely
/// for display (`F-f2562c9767`).
async fn read_error_body_bounded(mut resp: reqwest::Response) -> String {
    let mut buf = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        let remaining = MAX_SINK_ERROR_BODY_BYTES.saturating_sub(buf.len());
        if remaining == 0 {
            break;
        }
        let take = chunk.len().min(remaining);
        buf.extend_from_slice(&chunk[..take]);
        if buf.len() >= MAX_SINK_ERROR_BODY_BYTES {
            break;
        }
    }
    let text = String::from_utf8_lossy(&buf);
    truncate_err_body(&text)
}

async fn deliver_to_sink_with_opts(
    config: &SinkConfig,
    event: &SinkEvent,
    allow_mde_test_loopback: bool,
) -> CoreResult<()> {
    match &config.kind {
        SinkKind::CefSyslog {
            host,
            port,
            protocol,
            ca_cert_pem,
            tls_server_name,
            ..
        } => {
            if host.trim().is_empty() || *port == 0 {
                return Err(CoreError::InvalidInput(
                    "cef_syslog sink requires non-empty host and non-zero port".to_string(),
                ));
            }
            let line = format_cef_line(event);
            send_cef_syslog(
                host.trim(),
                *port,
                *protocol,
                &line,
                ca_cert_pem.as_deref(),
                tls_server_name.as_deref(),
            )
            .await
        }
        SinkKind::SplunkHec {
            url,
            hec_token,
            index,
            sourcetype,
            source,
            ..
        } => {
            if url.trim().is_empty() {
                return Err(CoreError::InvalidInput(
                    "splunk_hec sink requires non-empty url".to_string(),
                ));
            }
            let endpoint = if url
                .trim_end_matches('/')
                .ends_with("/services/collector/event")
                || url.trim_end_matches('/').ends_with("/services/collector")
            {
                url.trim().to_string()
            } else {
                format!(
                    "{}/services/collector/event",
                    url.trim().trim_end_matches('/')
                )
            };
            let (client, parsed) = build_pinned_sink_http_client(&endpoint, false).await?;
            let payload = format_splunk_hec_event(
                event,
                index.as_deref(),
                sourcetype.as_deref(),
                source.as_deref(),
            );
            let mut req = client.post(parsed.as_str()).json(&payload);
            if let Some(tok) = hec_token.as_deref().filter(|s| !s.is_empty()) {
                req = req.header("Authorization", format!("Splunk {tok}"));
            }
            let resp = req.send().await.map_err(|e| {
                CoreError::Internal(format!("Splunk HEC POST failed: {}", e.without_url()))
            })?;
            if !resp.status().is_success() {
                let status = resp.status();
                let body = read_error_body_bounded(resp).await;
                return Err(CoreError::Internal(format!(
                    "Splunk HEC returned HTTP {status}: {body}"
                )));
            }
            Ok(())
        }
        SinkKind::SentinelWebhook {
            url, bearer_token, ..
        } => {
            if url.trim().is_empty() {
                return Err(CoreError::InvalidInput(
                    "sentinel_webhook sink requires non-empty url".to_string(),
                ));
            }
            let (client, parsed) = build_pinned_sink_http_client(url, false).await?;
            let payload = serde_json::Value::Array(vec![format_sentinel_record(event)]);
            let mut req = client.post(parsed.as_str()).json(&payload);
            if let Some(tok) = bearer_token.as_deref().filter(|s| !s.is_empty()) {
                req = req.bearer_auth(tok);
            }
            let resp = req.send().await.map_err(|e| {
                CoreError::Internal(format!("sentinel webhook POST failed: {}", e.without_url()))
            })?;
            if !resp.status().is_success() {
                let status = resp.status();
                let body = read_error_body_bounded(resp).await;
                return Err(CoreError::Internal(format!(
                    "sentinel webhook returned HTTP {status}: {body}"
                )));
            }
            Ok(())
        }
        SinkKind::ElasticEcs {
            url,
            index,
            ndjson_path,
            api_key,
            ..
        } => {
            let has_url = url.as_deref().is_some_and(|u| !u.trim().is_empty());
            let has_file = ndjson_path.is_some();
            if !has_url && !has_file {
                return Err(CoreError::InvalidInput(
                    "elastic_ecs sink requires at least one of 'url' or 'ndjson_path'".to_string(),
                ));
            }

            let doc = format_ecs_document(event);
            let compact = serde_json::to_string(&doc)
                .map_err(|e| CoreError::Internal(format!("ECS serialization failed: {e}")))?;

            if let Some(path) = ndjson_path {
                append_ndjson_line(path, &compact).await?;
            }

            if let Some(base_url) = url.as_deref().filter(|u| !u.trim().is_empty()) {
                let endpoint = format!("{}/_bulk", base_url.trim().trim_end_matches('/'));
                let (client, parsed) = build_pinned_sink_http_client(&endpoint, false).await?;
                let idx = if index.trim().is_empty() {
                    DEFAULT_ELASTIC_INDEX
                } else {
                    index.trim()
                };
                let action = serde_json::json!({ "create": { "_index": idx } });
                let bulk_body = format!("{action}\n{compact}\n");
                let mut req = client
                    .post(parsed.as_str())
                    .header("Content-Type", "application/x-ndjson")
                    .body(bulk_body);
                if let Some(key) = api_key.as_deref().filter(|s| !s.is_empty()) {
                    req = req.header("Authorization", format!("ApiKey {key}"));
                }
                let resp = req.send().await.map_err(|e| {
                    CoreError::Internal(format!("elastic _bulk POST failed: {}", e.without_url()))
                })?;
                if !resp.status().is_success() {
                    let status = resp.status();
                    let body = read_error_body_bounded(resp).await;
                    return Err(CoreError::Internal(format!(
                        "elastic _bulk returned HTTP {status}: {body}"
                    )));
                }
                // `_bulk` answers 200 even when it rejects the document, and says so in the body.
                let body = read_error_body_bounded(resp).await;
                let compact_body: String = body.chars().filter(|c| !c.is_whitespace()).collect();
                if compact_body.contains("\"errors\":true") {
                    return Err(CoreError::Internal(format!(
                        "elastic _bulk rejected the event: {body}"
                    )));
                }
            }
            Ok(())
        }
        SinkKind::GenericWebhook {
            url, secret_header, ..
        } => {
            if url.trim().is_empty() {
                return Err(CoreError::InvalidInput(
                    "generic_webhook sink requires non-empty url".to_string(),
                ));
            }
            let (client, parsed) = build_pinned_sink_http_client(url, false).await?;
            let mut req = client.post(parsed.as_str()).json(event);
            if let Some(secret) = secret_header.as_deref().filter(|s| !s.is_empty()) {
                if let Some((raw_name, raw_val)) = secret.split_once(':') {
                    let name = HeaderName::from_bytes(raw_name.trim().as_bytes()).map_err(|e| {
                        CoreError::InvalidInput(format!("invalid secret_header name: {e}"))
                    })?;
                    let val = HeaderValue::from_str(raw_val.trim()).map_err(|e| {
                        CoreError::InvalidInput(format!("invalid secret_header value: {e}"))
                    })?;
                    req = req.header(name, val);
                } else {
                    let val = HeaderValue::from_str(secret).map_err(|e| {
                        CoreError::InvalidInput(format!("invalid secret_header value: {e}"))
                    })?;
                    req = req.header("X-Gantry-Secret", val);
                }
            }
            let resp = req.send().await.map_err(|e| {
                CoreError::Internal(format!("generic webhook POST failed: {}", e.without_url()))
            })?;
            if !resp.status().is_success() {
                let status = resp.status();
                let body = read_error_body_bounded(resp).await;
                return Err(CoreError::Internal(format!(
                    "generic webhook returned HTTP {status}: {body}"
                )));
            }
            Ok(())
        }
        SinkKind::MdeIndicators {
            tenant_id,
            client_id,
            client_secret_env,
            client_secret,
            api_url,
            token_url,
            action,
            expiration_days,
            ..
        } => {
            let is_connectivity_test = is_connectivity_test_event(event);

            if !is_connectivity_test && !is_valid_sha256(&event.sha256) {
                debug!(
                    sink_id = %config.id,
                    event_id = %event.event_id,
                    sha256 = %event.sha256,
                    "skipping MDE indicator push: missing or invalid 64-hex SHA-256"
                );
                return Ok(());
            }

            let tenant = tenant_id.trim();
            let client_id_trimmed = client_id.trim();
            let api_base = api_url.trim().trim_end_matches('/');
            if tenant.is_empty() || client_id_trimmed.is_empty() {
                return Err(CoreError::InvalidInput(
                    "mde_indicators sink requires non-empty tenant_id and client_id".to_string(),
                ));
            }
            if tenant.contains('/')
                || tenant.contains('\\')
                || tenant.contains('?')
                || tenant.contains('#')
                || tenant.contains('@')
                || tenant.contains("..")
                || tenant.chars().any(char::is_whitespace)
            {
                return Err(CoreError::InvalidInput(
                    "mde_indicators tenant_id contains forbidden URL characters".to_string(),
                ));
            }
            if api_base.is_empty() {
                return Err(CoreError::InvalidInput(
                    "mde_indicators sink requires non-empty api_url".to_string(),
                ));
            }
            validate_mde_api_url(api_base, allow_mde_test_loopback)?;

            let effective_token_url = token_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .unwrap_or_else(|| {
                    format!("https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token")
                });
            validate_mde_token_url(&effective_token_url, allow_mde_test_loopback)?;

            let secret =
                resolve_mde_client_secret(client_secret.as_deref(), client_secret_env.as_deref())?;
            let require_public = !allow_mde_test_loopback;
            let bearer = acquire_mde_token(
                &effective_token_url,
                client_id_trimmed,
                &secret,
                require_public,
            )
            .await?;
            let (api_client, parsed_api) =
                build_pinned_sink_http_client(api_base, require_public).await?;
            let clean_api_base = parsed_api.as_str().trim_end_matches('/');

            if is_connectivity_test {
                let endpoint = format!("{clean_api_base}/api/indicators?$top=1");
                let resp = api_client
                    .get(&endpoint)
                    .bearer_auth(&bearer)
                    .send()
                    .await
                    .map_err(|e| {
                        CoreError::Internal(format!(
                            "MDE indicators connectivity check GET failed: {}",
                            e.without_url()
                        ))
                    })?;
                if !resp.status().is_success() {
                    let status = resp.status();
                    let body = read_error_body_bounded(resp).await;
                    return Err(CoreError::Internal(format!(
                        "MDE indicators connectivity check returned HTTP {status}: {body}"
                    )));
                }
                return Ok(());
            }

            let payload = build_mde_indicator_payload(event, *action, *expiration_days);
            let endpoint = format!("{clean_api_base}/api/indicators");
            let resp = api_client
                .post(&endpoint)
                .bearer_auth(&bearer)
                .json(&payload)
                .send()
                .await
                .map_err(|e| {
                    CoreError::Internal(format!("MDE indicators POST failed: {}", e.without_url()))
                })?;
            if !resp.status().is_success() {
                let status = resp.status();
                let body = read_error_body_bounded(resp).await;
                return Err(CoreError::Internal(format!(
                    "MDE indicators API returned HTTP {status}: {body}"
                )));
            }
            Ok(())
        }
    }
}

pub(crate) fn is_official_entra_login_host(host: &str) -> bool {
    matches!(
        host,
        "login.microsoftonline.com"
            | "login.microsoftonline.us"
            | "login.chinacloudapi.cn"
            | "login.microsoftonline.de"
    )
}

fn is_official_mde_api_host(host: &str) -> bool {
    host == "api.security.microsoft.com"
        || host.ends_with(".api.security.microsoft.com")
        || host == "api.securitycenter.microsoft.com"
        || host.ends_with(".api.securitycenter.microsoft.com")
        || host == "api.security.microsoft.us"
        || host.ends_with(".security.microsoft.us")
        || host == "api.securitycenter.microsoft.us"
        || host.ends_with(".securitycenter.microsoft.us")
        || host == "api.security.microsoft.scloud"
}

#[cfg(test)]
fn is_test_loopback_host(host: &str) -> bool {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    bare.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn validate_mde_token_url(raw: &str, allow_test_loopback: bool) -> CoreResult<()> {
    validate_sink_url(raw)?;
    let parsed = reqwest::Url::parse(raw.trim())
        .map_err(|e| CoreError::InvalidInput(format!("invalid MDE token_url: {e}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CoreError::InvalidInput(
            "MDE token_url must not embed credentials".to_string(),
        ));
    }
    if parsed.fragment().is_some() {
        return Err(CoreError::InvalidInput(
            "MDE token_url must not contain a URL fragment".to_string(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| CoreError::InvalidInput("MDE token_url missing host".to_string()))?
        .to_ascii_lowercase();
    #[cfg(test)]
    if allow_test_loopback && is_test_loopback_host(&host) {
        return Ok(());
    }
    let _ = allow_test_loopback;
    if parsed.scheme() != "https" {
        return Err(CoreError::InvalidInput(
            "MDE token_url must use https:// scheme".to_string(),
        ));
    }
    if !is_official_entra_login_host(&host) {
        return Err(CoreError::InvalidInput(format!(
            "MDE token_url host '{host}' is blocked; must be an official Microsoft Entra ID login host"
        )));
    }
    Ok(())
}

fn validate_mde_api_url(raw: &str, allow_test_loopback: bool) -> CoreResult<()> {
    validate_sink_url(raw)?;
    let parsed = reqwest::Url::parse(raw.trim())
        .map_err(|e| CoreError::InvalidInput(format!("invalid MDE api_url: {e}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CoreError::InvalidInput(
            "MDE api_url must not embed credentials".to_string(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(CoreError::InvalidInput(
            "MDE api_url base must not contain query parameters or fragments".to_string(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| CoreError::InvalidInput("MDE api_url missing host".to_string()))?
        .to_ascii_lowercase();
    #[cfg(test)]
    if allow_test_loopback && is_test_loopback_host(&host) {
        return Ok(());
    }
    let _ = allow_test_loopback;
    if parsed.scheme() != "https" {
        return Err(CoreError::InvalidInput(
            "MDE api_url must use https:// scheme".to_string(),
        ));
    }
    if !is_official_mde_api_host(&host) {
        return Err(CoreError::InvalidInput(format!(
            "MDE api_url host '{host}' is blocked; must be an official Microsoft Defender for Endpoint host"
        )));
    }
    Ok(())
}

/// Build an SSRF-hardened, DNS-pinned outbound HTTP client for a validated sink URL with
/// `.no_proxy()`, disabled redirects, full RFC 6890 IP filtering, and `resolve_to_addrs`
/// (`F-a8ad450e8b`).
async fn build_pinned_sink_http_client(
    target_url: &str,
    require_public: bool,
) -> CoreResult<(reqwest::Client, reqwest::Url)> {
    validate_sink_url(target_url)?;
    let parsed = reqwest::Url::parse(target_url.trim())
        .map_err(|e| CoreError::InvalidInput(format!("invalid SIEM sink URL: {e}")))?;
    let raw_host = parsed
        .host_str()
        .ok_or_else(|| CoreError::InvalidInput("SIEM sink URL missing host".to_string()))?;
    let host_lower = raw_host.to_ascii_lowercase();
    let bare_host = host_lower.trim_start_matches('[').trim_end_matches(']');
    let port = parsed
        .port_or_known_default()
        .unwrap_or(if parsed.scheme() == "https" { 443 } else { 80 });

    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(DEFAULT_SINK_HTTP_TIMEOUT_SECS))
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(format!("Gantry/{}", env!("CARGO_PKG_VERSION")));

    if let Ok(ip) = bare_host.parse::<IpAddr>() {
        if (require_public && is_forbidden_callback_ip(ip)) || is_special_purpose(ip) {
            return Err(CoreError::InvalidInput(format!(
                "SIEM sink IP '{ip}' is blocked (non-global / special-purpose address)"
            )));
        }
    } else {
        let resolved: Vec<SocketAddr> = tokio::time::timeout(
            Duration::from_secs(SINK_DNS_LOOKUP_TIMEOUT_SECS),
            tokio::net::lookup_host((host_lower.as_str(), port)),
        )
        .await
        .map_err(|_| {
            CoreError::Internal(format!(
                "DNS lookup timed out for SIEM sink host '{host_lower}'"
            ))
        })?
        .map_err(|e| {
            CoreError::Internal(format!(
                "failed resolving SIEM sink host '{host_lower}': {e}"
            ))
        })?
        .collect();
        if resolved.is_empty() {
            return Err(CoreError::Internal(format!(
                "SIEM sink host '{host_lower}' resolved to no IP addresses"
            )));
        }
        for addr in &resolved {
            let ip = addr.ip();
            if (require_public && is_forbidden_callback_ip(ip))
                || is_special_purpose(ip)
                || (!host_lower.eq_ignore_ascii_case("localhost") && ip.is_loopback())
            {
                return Err(CoreError::InvalidInput(format!(
                    "SIEM sink host '{host_lower}' resolved to blocked IP '{ip}'"
                )));
            }
        }
        builder = builder.resolve_to_addrs(&host_lower, &resolved);
    }

    let client = builder
        .build()
        .map_err(|e| CoreError::Internal(format!("failed to build sink HTTP client: {e}")))?;
    Ok((client, parsed))
}

fn validate_mde_secret_env_name(raw: &str) -> CoreResult<&str> {
    let name = raw.trim();
    if name.is_empty() {
        return Ok(DEFAULT_MDE_CLIENT_SECRET_ENV);
    }
    if !name.starts_with("GANTRY_MDE_")
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(CoreError::InvalidInput(format!(
            "mde_indicators client_secret_env '{name}' is not allowed; must be prefixed with 'GANTRY_MDE_'"
        )));
    }
    Ok(name)
}

fn resolve_mde_client_secret(
    client_secret: Option<&str>,
    client_secret_env: Option<&str>,
) -> CoreResult<String> {
    if let Some(inline) = client_secret.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(inline.to_string());
    }
    let env_name = match client_secret_env {
        Some(raw) => validate_mde_secret_env_name(raw)?,
        None => DEFAULT_MDE_CLIENT_SECRET_ENV,
    };
    std::env::var(env_name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            CoreError::InvalidInput(format!(
                "mde_indicators sink missing client secret (set inline client_secret or env var '{env_name}')"
            ))
        })
}

async fn acquire_mde_token(
    token_url: &str,
    client_id: &str,
    client_secret: &str,
    require_public: bool,
) -> CoreResult<String> {
    let (client, parsed) = build_pinned_sink_http_client(token_url, require_public).await?;
    let resp = client
        .post(parsed.as_str())
        .form(&[
            ("grant_type", "client_credentials"),
            ("client_id", client_id),
            ("client_secret", client_secret),
            ("scope", DEFAULT_MDE_SCOPE),
        ])
        .send()
        .await
        .map_err(|e| {
            CoreError::Internal(format!(
                "MDE Entra ID OAuth2 token request failed: {}",
                e.without_url()
            ))
        })?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = read_error_body_bounded(resp).await;
        return Err(CoreError::Internal(format!(
            "MDE Entra ID token endpoint returned HTTP {status}: {body}"
        )));
    }
    let raw = read_response_bytes_bounded(resp, MAX_MDE_TOKEN_RESPONSE_BYTES).await?;
    let body: serde_json::Value = serde_json::from_slice(&raw).map_err(|e| {
        CoreError::Internal(format!("MDE Entra ID token response invalid JSON: {e}"))
    })?;
    body.get("access_token")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .ok_or_else(|| {
            CoreError::Internal(
                "MDE Entra ID token response missing non-empty access_token".to_string(),
            )
        })
}

/// Look up a syslog collector, without the addresses that its name has no business leading to, such
/// as that of a cloud metadata service.
async fn resolve_syslog_host(host: &str, port: u16) -> CoreResult<Vec<SocketAddr>> {
    let lookup = tokio::time::timeout(
        Duration::from_secs(SINK_DNS_LOOKUP_TIMEOUT_SECS),
        tokio::net::lookup_host((host, port)),
    );
    let (blocked, allowed): (Vec<SocketAddr>, Vec<SocketAddr>) = lookup
        .await
        .map_err(|_| CoreError::Internal(format!("looking up syslog host '{host}' timed out")))?
        .map_err(|e| CoreError::Internal(format!("looking up syslog host '{host}' failed: {e}")))?
        .partition(|address| is_special_purpose(address.ip()));
    match (allowed.is_empty(), blocked.first()) {
        (false, _) => Ok(allowed),
        (true, Some(address)) => Err(CoreError::InvalidInput(format!(
            "cef_syslog host '{host}' is blocked: it leads to the special-purpose address {}",
            address.ip()
        ))),
        (true, None) => Err(CoreError::Internal(format!(
            "syslog host '{host}' has no address"
        ))),
    }
}

async fn send_cef_syslog(
    host: &str,
    port: u16,
    protocol: SyslogProtocol,
    line: &str,
    ca_cert_pem: Option<&str>,
    tls_server_name: Option<&str>,
) -> CoreResult<()> {
    let host_clean = host
        .trim()
        .trim_end_matches('.')
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if host_clean.is_empty() || is_metadata_host(&host_clean) {
        return Err(CoreError::InvalidInput(format!(
            "cef_syslog host '{host}' is blocked"
        )));
    }
    if let Ok(ip) = host_clean.parse::<IpAddr>() {
        if is_special_purpose(ip) {
            return Err(CoreError::InvalidInput(format!(
                "cef_syslog IP '{ip}' is blocked (special-purpose / metadata address)"
            )));
        }
    }
    let target = format!("{host}:{port}");
    let addresses = resolve_syslog_host(&host_clean, port).await?;
    match protocol {
        SyslogProtocol::Udp => {
            let address = addresses[0];
            let bind_addr = if address.is_ipv6() {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            let socket = UdpSocket::bind(bind_addr)
                .await
                .map_err(|e| CoreError::Internal(format!("UDP bind failed: {e}")))?;
            let mut end = line.len().min(MAX_UDP_DATAGRAM_BYTES);
            while !line.is_char_boundary(end) {
                end -= 1;
            }
            let datagram = &line.as_bytes()[..end];
            socket.send_to(datagram, address).await.map_err(|e| {
                CoreError::Internal(format!("UDP syslog send to {target} failed: {e}"))
            })?;
            Ok(())
        }
        SyslogProtocol::Tcp => {
            let io_timeout = Duration::from_secs(DEFAULT_SINK_HTTP_TIMEOUT_SECS);
            let mut stream =
                tokio::time::timeout(io_timeout, TcpStream::connect(addresses.as_slice()))
                    .await
                    .map_err(|_| {
                        CoreError::Internal(format!("TCP syslog connect to {target} timed out"))
                    })?
                    .map_err(|e| {
                        CoreError::Internal(format!("TCP syslog connect to {target} failed: {e}"))
                    })?;
            let framed = format!("{line}\n");
            tokio::time::timeout(io_timeout, stream.write_all(framed.as_bytes()))
                .await
                .map_err(|_| CoreError::Internal("TCP syslog write timed out".to_string()))?
                .map_err(|e| CoreError::Internal(format!("TCP syslog write failed: {e}")))?;
            tokio::time::timeout(io_timeout, stream.flush())
                .await
                .map_err(|_| CoreError::Internal("TCP syslog flush timed out".to_string()))?
                .map_err(|e| CoreError::Internal(format!("TCP syslog flush failed: {e}")))?;
            Ok(())
        }
        SyslogProtocol::Tls => {
            let io_timeout = Duration::from_secs(DEFAULT_SINK_HTTP_TIMEOUT_SECS);
            let mut root_store = tokio_rustls::rustls::RootCertStore::empty();
            if let Some(pem) = ca_cert_pem.map(str::trim).filter(|s| !s.is_empty()) {
                let mut loaded = 0usize;
                for cert_res in CertificateDer::pem_slice_iter(pem.as_bytes()) {
                    let cert = cert_res.map_err(|e| {
                        CoreError::InvalidInput(format!("invalid syslog TLS ca_cert_pem: {e}"))
                    })?;
                    root_store.add(cert).map_err(|e| {
                        CoreError::InvalidInput(format!("failed adding syslog CA cert: {e}"))
                    })?;
                    loaded += 1;
                }
                if loaded == 0 {
                    return Err(CoreError::InvalidInput(
                        "syslog TLS ca_cert_pem contained no valid X.509 certificates".to_string(),
                    ));
                }
            }
            if root_store.is_empty() {
                return Err(CoreError::InvalidInput(
                    "cef_syslog TLS protocol requires 'ca_cert_pem' to verify the syslog collector certificate"
                        .to_string(),
                ));
            }

            let provider = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider();
            let tls_cfg =
                tokio_rustls::rustls::ClientConfig::builder_with_provider(Arc::new(provider))
                    .with_safe_default_protocol_versions()
                    .map_err(|e| {
                        CoreError::Internal(format!(
                            "failed configuring TLS protocol versions for syslog: {e}"
                        ))
                    })?
                    .with_root_certificates(root_store)
                    .with_no_client_auth();
            let connector = TlsConnector::from(Arc::new(tls_cfg));
            let sni_raw = tls_server_name
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&host_clean);
            let server_name = ServerName::try_from(sni_raw.to_string()).map_err(|e| {
                CoreError::InvalidInput(format!("invalid syslog TLS server name '{sni_raw}': {e}"))
            })?;

            let tcp = tokio::time::timeout(io_timeout, TcpStream::connect(addresses.as_slice()))
                .await
                .map_err(|_| {
                    CoreError::Internal(format!("TLS syslog connect to {target} timed out"))
                })?
                .map_err(|e| {
                    CoreError::Internal(format!("TLS syslog connect to {target} failed: {e}"))
                })?;

            let mut tls_stream =
                tokio::time::timeout(io_timeout, connector.connect(server_name, tcp))
                    .await
                    .map_err(|_| {
                        CoreError::Internal(format!("TLS syslog handshake to {target} timed out"))
                    })?
                    .map_err(|e| {
                        CoreError::Internal(format!("TLS syslog handshake to {target} failed: {e}"))
                    })?;

            // RFC 5425 octet-counting framing: `<MSG-LEN> <RFC5424-MSG>`
            let framed = format!("{} {line}", line.len());
            tokio::time::timeout(io_timeout, tls_stream.write_all(framed.as_bytes()))
                .await
                .map_err(|_| CoreError::Internal("TLS syslog write timed out".to_string()))?
                .map_err(|e| CoreError::Internal(format!("TLS syslog write failed: {e}")))?;
            tokio::time::timeout(io_timeout, tls_stream.flush())
                .await
                .map_err(|_| CoreError::Internal("TLS syslog flush timed out".to_string()))?
                .map_err(|e| CoreError::Internal(format!("TLS syslog flush failed: {e}")))?;
            let _ = tls_stream.shutdown().await;
            Ok(())
        }
    }
}

async fn append_ndjson_line(path: &PathBuf, compact_json: &str) -> CoreResult<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            tokio::fs::create_dir_all(parent).await.map_err(|e| {
                CoreError::Internal(format!(
                    "failed to create NDJSON parent directory '{}': {e}",
                    parent.display()
                ))
            })?;
        }
    }
    let mut file = tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .await
        .map_err(|e| {
            CoreError::Internal(format!(
                "failed to open NDJSON sink file '{}': {e}",
                path.display()
            ))
        })?;
    let mut line = String::with_capacity(compact_json.len() + 1);
    line.push_str(compact_json);
    line.push('\n');
    file.write_all(line.as_bytes()).await.map_err(|e| {
        CoreError::Internal(format!(
            "failed to write NDJSON sink file '{}': {e}",
            path.display()
        ))
    })?;
    file.flush().await.map_err(|e| {
        CoreError::Internal(format!(
            "failed to flush NDJSON sink file '{}': {e}",
            path.display()
        ))
    })?;
    Ok(())
}

fn parse_syslog_addr(raw: &str) -> Option<(SyslogProtocol, String, u16)> {
    let (proto, rest) = if let Some(r) = raw.strip_prefix("udp://") {
        (SyslogProtocol::Udp, r)
    } else if let Some(r) = raw.strip_prefix("tcp://") {
        (SyslogProtocol::Tcp, r)
    } else if let Some(r) = raw.strip_prefix("tls://") {
        (SyslogProtocol::Tls, r)
    } else if raw.contains("://") {
        return None;
    } else {
        (SyslogProtocol::Udp, raw)
    };

    let (host, port_str) = rest.rsplit_once(':')?;
    let host = host.trim().trim_matches(|c| c == '[' || c == ']');
    let port: u16 = port_str.trim().parse().ok()?;
    if host.is_empty() || port == 0 {
        return None;
    }
    Some((proto, host.to_string(), port))
}

/// Redact URL userinfo credentials (`user:pass@`), query string parameters (`?sig=...`), and
/// URL fragments (`#...`) for safe display, status reporting, and `SinkKind::redacted` (`F-a68c378bf4`).
fn strip_url_query_for_display(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Ok(mut parsed) = reqwest::Url::parse(trimmed) {
        let had_query = parsed.query().is_some();
        let _ = parsed.set_username("");
        let _ = parsed.set_password(None);
        parsed.set_query(None);
        parsed.set_fragment(None);
        let mut base = parsed.to_string();
        // Preserve compact root display without synthetic trailing '/' when the input omitted it
        // (e.g. `https://au.api.security.microsoft.com?foo=bar` -> `https://au.api.security.microsoft.com?<redacted>`).
        let after_scheme = trimmed.split_once("://").map(|(_, r)| r).unwrap_or("");
        let before_q = after_scheme.split(['?', '#']).next().unwrap_or("");
        if base.ends_with('/') && !before_q.contains('/') {
            base.pop();
        }
        return if had_query {
            format!("{base}?<redacted>")
        } else {
            base
        };
    }
    // Fallback for malformed URL strings: strip userinfo and query/fragment defensively.
    let without_frag = trimmed.split('#').next().unwrap_or(trimmed);
    let (base_part, had_query) = match without_frag.split_once('?') {
        Some((b, _)) => (b, true),
        None => (without_frag, false),
    };
    let sanitized = if let Some((scheme, rest)) = base_part.split_once("://") {
        if let Some((auth, tail)) = rest.split_once('/') {
            let host_only = auth.rsplit('@').next().unwrap_or(auth);
            format!("{scheme}://{host_only}/{tail}")
        } else {
            let host_only = rest.rsplit('@').next().unwrap_or(rest);
            format!("{scheme}://{host_only}")
        }
    } else {
        base_part.to_string()
    };
    if had_query {
        format!("{sanitized}?<redacted>")
    } else {
        sanitized
    }
}

/// Validate an outbound SIEM sink URL against SSRF to cloud metadata services, non-HTTP schemes,
/// URL parser differentials (control chars, whitespace, backslashes in authority, trailing dots),
/// alternate IP encodings, and full RFC 6890 special-purpose IP ranges (`F-a8ad450e8b`).
pub fn validate_sink_url(raw: &str) -> CoreResult<()> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b < 0x20 || b == 0x7f || b.is_ascii_whitespace())
    {
        return Err(CoreError::InvalidInput(
            "SIEM sink URL must not be empty or contain control/whitespace characters".to_string(),
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    if !(lower.starts_with("https://") || lower.starts_with("http://")) {
        return Err(CoreError::InvalidInput(
            "SIEM sink URL must use 'https://' or 'http://' scheme".to_string(),
        ));
    }
    // Reject backslashes in authority before WHATWG URL parsing to block `169.254.169.254\@host`.
    let after_scheme = trimmed.split_once("://").map(|(_, r)| r).unwrap_or("");
    let raw_authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if raw_authority.contains('\\') {
        return Err(CoreError::InvalidInput(
            "SIEM sink URL authority must not contain backslashes".to_string(),
        ));
    }

    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|e| CoreError::InvalidInput(format!("invalid SIEM sink URL: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(CoreError::InvalidInput(
            "SIEM sink URL must use 'https://' or 'http://' scheme".to_string(),
        ));
    }
    let raw_host = parsed.host_str().ok_or_else(|| {
        CoreError::InvalidInput("SIEM sink URL is missing a valid host".to_string())
    })?;
    if raw_host.ends_with('.') {
        return Err(CoreError::InvalidInput(format!(
            "SIEM sink host '{raw_host}' is blocked (trailing dot not permitted)"
        )));
    }
    let host_clean = raw_host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if host_clean.is_empty() {
        return Err(CoreError::InvalidInput(
            "SIEM sink URL is missing a valid host".to_string(),
        ));
    }
    if is_metadata_host(&host_clean) {
        return Err(CoreError::InvalidInput(format!(
            "SIEM sink host '{raw_host}' is blocked (cloud metadata / link-local address)"
        )));
    }
    if let Ok(ip) = host_clean.parse::<IpAddr>() {
        if is_special_purpose(ip) {
            return Err(CoreError::InvalidInput(format!(
                "SIEM sink host '{raw_host}' is blocked (cloud metadata / non-global special-purpose IP)"
            )));
        }
    }
    Ok(())
}

/// Evaluate whether `classification` is restricted from outbound SIEM export (`X-6fb7048b4d`,
/// `X-d75fa8dad5`).
///
/// - Fails closed (`true`) on empty or unparseable markings.
/// - When an active `ClassificationEngine` is supplied (or `GANTRY_CLASSIFICATION_PRESET`
///   selects AU PSPF/ISM), evaluates against the active engine/preset first so unnormalized
///   `TLP:AMBER` is blocked as `PROTECTED` (`>= 120`) under AU PSPF/ISM while `TLP:RED` and
///   `TLP:AMBER+STRICT` (`>= 125`) are blocked under FIRST TLP 2.0.
fn is_restricted_for_siem_export(
    classification: &str,
    markings: Option<&ClassificationEngine>,
) -> bool {
    if std::env::var("GANTRY_SIEM_ALLOW_RESTRICTED")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
    {
        return false;
    }
    let trimmed = classification.trim();
    if trimmed.is_empty() {
        return true;
    }
    if let Some(engine) = markings {
        if engine.parts(trimmed).is_ok() {
            return is_restricted_for_egress(trimmed, engine);
        }
    }
    is_tlp_red(trimmed)
}

fn truncate_err_body(body: &str) -> String {
    const MAX: usize = 256;
    if body.len() <= MAX {
        body.to_string()
    } else {
        let end = body
            .char_indices()
            .take_while(|(idx, _)| *idx <= MAX)
            .last()
            .map(|(idx, _)| idx)
            .unwrap_or(0);
        format!("{}...", &body[..end])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn sample_event() -> SinkEvent {
        let mut metadata = BTreeMap::new();
        metadata.insert("source".to_string(), "mde-unit-test".to_string());
        SinkEvent {
            event_id: "evt-mde-001".to_string(),
            event_type: "alert_created".to_string(),
            timestamp: Utc::now(),
            submission_id: "sid-mde-999".to_string(),
            alert_id: Some("alert-mde-001".to_string()),
            verdict: "highly_malicious".to_string(),
            score: 1200,
            classification: "TLP:AMBER".to_string(),
            priority: Some("CRITICAL".to_string()),
            file_name: "dropper_payload.exe".to_string(),
            file_size: 65536,
            file_type: "executable/windows/pe32".to_string(),
            mime_type: Some("application/x-dosexec".to_string()),
            sha256: "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f".to_string(),
            sha1: "3395856ce81f2b7382dee72602f798b642f14140".to_string(),
            md5: "44d88612fea8a8f36de82e1278abb02f".to_string(),
            signatures: vec![
                "YARA_CobaltStrike".to_string(),
                "Trojan.Win32.Dropper".to_string(),
            ],
            heuristics: vec!["PE_PACKED_UPX".to_string()],
            indicators: vec!["198.51.100.77".to_string()],
            ips: vec!["198.51.100.77".to_string()],
            domains: vec![],
            uris: vec![],
            mitre_attack: vec!["T1059.001".to_string()],
            attack_categories: vec!["Execution".to_string()],
            labels: vec!["endpoint".to_string()],
            source_host: "gantry-test-01".to_string(),
            metadata,
        }
    }

    #[test]
    fn mde_indicator_action_parsing_and_serialization() {
        assert_eq!(MdeIndicatorAction::default(), MdeIndicatorAction::Block);
        assert_eq!(MdeIndicatorAction::Audit.as_mde_str(), "Audit");
        assert_eq!(MdeIndicatorAction::Warn.as_mde_str(), "Warn");
        assert_eq!(MdeIndicatorAction::Block.as_mde_str(), "Block");
        assert_eq!(
            MdeIndicatorAction::BlockAndRemediate.as_mde_str(),
            "BlockAndRemediate"
        );

        let cases = [
            ("audit", MdeIndicatorAction::Audit),
            ("Audit", MdeIndicatorAction::Audit),
            ("warn", MdeIndicatorAction::Warn),
            ("Warn", MdeIndicatorAction::Warn),
            ("block", MdeIndicatorAction::Block),
            ("Block", MdeIndicatorAction::Block),
            ("block_and_remediate", MdeIndicatorAction::BlockAndRemediate),
            ("BlockAndRemediate", MdeIndicatorAction::BlockAndRemediate),
            ("block-and-remediate", MdeIndicatorAction::BlockAndRemediate),
        ];
        for (input, expected) in cases {
            assert_eq!(
                input.parse::<MdeIndicatorAction>().expect(input),
                expected,
                "FromStr failed for {input}"
            );
            let json_str = format!("\"{input}\"");
            let deser: MdeIndicatorAction =
                serde_json::from_str(&json_str).expect("serde deserialize");
            assert_eq!(deser, expected, "serde failed for {input}");
        }

        assert_eq!(
            serde_json::to_string(&MdeIndicatorAction::BlockAndRemediate).unwrap(),
            "\"BlockAndRemediate\""
        );
        assert!("quarantine".parse::<MdeIndicatorAction>().is_err());
    }

    #[test]
    fn mde_indicator_payload_builder_and_redaction() {
        let mut ev = sample_event();
        ev.file_name = format!("very_long_{}.exe", "a".repeat(250));

        let high = build_mde_indicator_payload(&ev, MdeIndicatorAction::BlockAndRemediate, 90);
        assert_eq!(high["indicatorValue"], ev.sha256);
        assert_eq!(high["indicatorType"], "FileSha256");
        assert_eq!(high["action"], "BlockAndRemediate");
        assert_eq!(high["severity"], "High");
        assert_eq!(high["generateAlert"], true);

        let title = high["title"].as_str().expect("title string");
        assert!(title.starts_with("Gantry: highly_malicious ("));
        assert!(title.chars().count() <= 200);
        assert!(title.ends_with("..."));

        let desc = high["description"].as_str().expect("description string");
        assert!(desc.contains("1200"));
        assert!(desc.contains("highly_malicious"));
        assert!(desc.contains("sid-mde-999"));
        assert!(desc.contains("YARA_CobaltStrike"));
        assert!(desc.contains("TLP:AMBER"));

        let rec = high["recommendedActions"]
            .as_str()
            .expect("recommendedActions string");
        assert!(rec.contains("sid-mde-999"));

        let exp_str = high["expirationTime"].as_str().expect("expirationTime");
        let exp_dt = DateTime::parse_from_rfc3339(exp_str)
            .expect("valid RFC3339 expirationTime")
            .with_timezone(&Utc);
        let delta_days = (exp_dt - Utc::now()).num_days();
        assert!((89..=90).contains(&delta_days), "delta_days={delta_days}");

        // Medium & Low severity mapping + TTL clamping (0 -> 1, 9999 -> 3650)
        ev.score = 500;
        let med = build_mde_indicator_payload(&ev, MdeIndicatorAction::Warn, 0);
        assert_eq!(med["severity"], "Medium");
        assert_eq!(med["action"], "Warn");
        let min_exp = DateTime::parse_from_rfc3339(med["expirationTime"].as_str().unwrap())
            .unwrap()
            .with_timezone(&Utc);
        assert!((0..=1).contains(&(min_exp - Utc::now()).num_days()));

        ev.score = 200;
        let low = build_mde_indicator_payload(&ev, MdeIndicatorAction::Audit, 9999);
        assert_eq!(low["severity"], "Low");
        let max_exp = DateTime::parse_from_rfc3339(low["expirationTime"].as_str().unwrap())
            .unwrap()
            .with_timezone(&Utc);
        let max_delta = (max_exp - Utc::now()).num_days();
        assert!((3649..=3650).contains(&max_delta), "max_delta={max_delta}");

        // Redaction & metadata helpers on SinkKind::MdeIndicators
        let cfg = SinkConfig {
            id: "mde-redaction-test".to_string(),
            name: "MDE AU".to_string(),
            enabled: true,
            audit_events: false,
            kind: SinkKind::MdeIndicators {
                tenant_id: "tenant-123".to_string(),
                client_id: "client-456".to_string(),
                client_secret_env: Some("GANTRY_MDE_CLIENT_SECRET".to_string()),
                client_secret: Some("super-secret-entra-value".to_string()),
                api_url: "https://au.api.security.microsoft.com?foo=bar".to_string(),
                token_url: None,
                action: MdeIndicatorAction::BlockAndRemediate,
                expiration_days: 90,
                min_score: 500,
            },
        };
        assert_eq!(cfg.kind.kind_str(), "mde_indicators");
        assert_eq!(cfg.kind.min_score(), 500);
        assert_eq!(
            cfg.kind.target_display(),
            "https://au.api.security.microsoft.com?<redacted> (BlockAndRemediate)"
        );

        let redacted = cfg.redacted();
        match &redacted.kind {
            SinkKind::MdeIndicators {
                client_secret_env,
                client_secret,
                ..
            } => {
                assert_eq!(
                    client_secret_env.as_deref(),
                    Some("GANTRY_MDE_CLIENT_SECRET")
                );
                assert_eq!(client_secret.as_deref(), Some(REDACTED_SECRET));
            }
            other => panic!("unexpected variant: {other:?}"),
        }
        let serialized = serde_json::to_string(&redacted).unwrap();
        assert!(!serialized.contains("super-secret-entra-value"));
    }

    #[derive(Default)]
    struct MockMdeState {
        token_requests: Vec<String>,
        indicator_posts: Vec<(String, serde_json::Value)>,
        indicator_gets: Vec<String>,
    }

    async fn spawn_mock_mde_server() -> (String, Arc<Mutex<MockMdeState>>, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock MDE listener");
        let addr = listener.local_addr().expect("local addr");
        let base_url = format!("http://{addr}");
        let state = Arc::new(Mutex::new(MockMdeState::default()));
        let state_clone = Arc::clone(&state);

        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let state = Arc::clone(&state_clone);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let mut expected_total: Option<usize> = None;

                    loop {
                        let Ok(n) = socket.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if expected_total.is_none() {
                            if let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                let hdr_str = String::from_utf8_lossy(&buf[..hdr_end]);
                                let content_len = hdr_str
                                    .lines()
                                    .find_map(|line| {
                                        let (k, v) = line.split_once(':')?;
                                        if k.eq_ignore_ascii_case("content-length") {
                                            v.trim().parse::<usize>().ok()
                                        } else {
                                            None
                                        }
                                    })
                                    .unwrap_or(0);
                                expected_total = Some(hdr_end + 4 + content_len);
                            }
                        }
                        if let Some(total) = expected_total {
                            if buf.len() >= total {
                                break;
                            }
                        }
                    }

                    let raw = String::from_utf8_lossy(&buf).into_owned();
                    let (headers_raw, body_raw) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
                    let request_line = headers_raw.lines().next().unwrap_or("");
                    let auth_header = headers_raw
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            if k.eq_ignore_ascii_case("authorization") {
                                Some(v.trim().to_string())
                            } else {
                                None
                            }
                        })
                        .unwrap_or_default();

                    let (status, resp_body) = if request_line
                        .starts_with("POST /oauth2/v2.0/token ")
                    {
                        state.lock().token_requests.push(body_raw.to_string());
                        (
                            "200 OK",
                            r#"{"token_type":"Bearer","expires_in":3600,"access_token":"mock-mde-access-token"}"#.to_string(),
                        )
                    } else if request_line.starts_with("POST /api/indicators ") {
                        let parsed: serde_json::Value =
                            serde_json::from_str(body_raw).unwrap_or(serde_json::Value::Null);
                        state.lock().indicator_posts.push((auth_header, parsed));
                        ("200 OK", r#"{"id":"mde-ind-1"}"#.to_string())
                    } else if request_line.starts_with("GET /api/indicators?$top=1 ") {
                        state.lock().indicator_gets.push(auth_header);
                        ("200 OK", r#"{"value":[]}"#.to_string())
                    } else {
                        (
                            "404 Not Found",
                            r#"{"error":"unexpected path"}"#.to_string(),
                        )
                    };

                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    let _ = socket.write_all(resp.as_bytes()).await;
                    let _ = socket.shutdown().await;
                });
            }
        });

        (base_url, state, handle)
    }

    #[tokio::test]
    async fn mde_indicators_oauth2_push_test_connectivity_and_classification_guardrail() {
        let (base_url, state, server_handle) = spawn_mock_mde_server().await;

        let mut manager = SinkManager::new();
        manager.allow_insecure_mde_loopback = true;
        manager.add_sink(SinkConfig {
            id: "mde-1".to_string(),
            name: "MDE AU Indicators".to_string(),
            enabled: true,
            audit_events: false,
            kind: SinkKind::MdeIndicators {
                tenant_id: "00000000-0000-0000-0000-000000000001".to_string(),
                client_id: "test-client-id".to_string(),
                client_secret_env: Some("GANTRY_MDE_CLIENT_SECRET".to_string()),
                client_secret: Some("test-client-secret".to_string()),
                api_url: base_url.clone(),
                token_url: Some(format!("{base_url}/oauth2/v2.0/token")),
                action: MdeIndicatorAction::BlockAndRemediate,
                expiration_days: 90,
                min_score: 500,
            },
        });

        // 1. Dispatch a malicious TLP:AMBER event -> OAuth2 exchange + POST /api/indicators
        let malicious = sample_event();
        manager.dispatch_event(&malicious).await;

        {
            let st = state.lock();
            assert_eq!(st.token_requests.len(), 1, "expected 1 OAuth2 token call");
            let token_body = &st.token_requests[0];
            assert!(token_body.contains("grant_type=client_credentials"));
            assert!(token_body.contains("client_id=test-client-id"));
            assert!(token_body.contains("client_secret=test-client-secret"));
            assert!(
                token_body
                    .contains("scope=https%3A%2F%2Fapi.securitycenter.microsoft.com%2F.default"),
                "unexpected scope encoding: {token_body}"
            );

            assert_eq!(
                st.indicator_posts.len(),
                1,
                "expected 1 POST /api/indicators"
            );
            let (auth, payload) = &st.indicator_posts[0];
            assert_eq!(auth, "Bearer mock-mde-access-token");
            assert_eq!(payload["indicatorValue"], malicious.sha256);
            assert_eq!(payload["indicatorType"], "FileSha256");
            assert_eq!(payload["action"], "BlockAndRemediate");
            assert_eq!(payload["severity"], "High");
            assert_eq!(payload["generateAlert"], true);
            assert!(st.indicator_gets.is_empty());
        }
        let status = manager.get_status("mde-1").unwrap();
        assert_eq!(status.sent_count, 1);
        assert_eq!(status.error_count, 0);

        // 2. Invalid/empty SHA-256 -> skipped gracefully without HTTP calls or errors
        let mut bad_hash = sample_event();
        bad_hash.sha256 = "not-a-valid-sha256".to_string();
        manager.dispatch_event(&bad_hash).await;
        assert_eq!(state.lock().indicator_posts.len(), 1);
        assert_eq!(state.lock().token_requests.len(), 1);
        assert_eq!(manager.get_status("mde-1").unwrap().error_count, 0);

        // 3. test_sink_by_id -> OAuth2 exchange + GET /api/indicators?$top=1 (no fake POST!)
        let test_msg = manager
            .test_sink_by_id("mde-1")
            .await
            .expect("connectivity test should succeed");
        assert!(test_msg.contains("MDE AU Indicators"));
        {
            let st = state.lock();
            assert_eq!(st.token_requests.len(), 2);
            assert_eq!(
                st.indicator_posts.len(),
                1,
                "test must NOT push a fake indicator"
            );
            assert_eq!(
                st.indicator_gets.len(),
                1,
                "test must hit GET /api/indicators?$top=1"
            );
            assert_eq!(st.indicator_gets[0], "Bearer mock-mde-access-token");
        }

        // 4. TLP:RED and AU PSPF PROTECTED events must be blocked from MDE export
        let mut tlp_red = sample_event();
        tlp_red.classification = "TLP:RED".to_string();
        tlp_red.score = 1500;
        manager.dispatch_event(&tlp_red).await;

        let mut pspf_protected = sample_event();
        pspf_protected.classification = "PROTECTED".to_string();
        pspf_protected.score = 1500;
        manager.dispatch_event(&pspf_protected).await;

        {
            let st = state.lock();
            assert_eq!(
                st.token_requests.len(),
                2,
                "TLP:RED / PROTECTED must not trigger OAuth2 calls"
            );
            assert_eq!(
                st.indicator_posts.len(),
                1,
                "TLP:RED / PROTECTED must not push indicators to MDE"
            );
        }

        // 5. SSRF guardrail blocks cloud metadata URLs
        let ssrf_cfg = SinkConfig {
            id: "mde-ssrf".to_string(),
            name: "SSRF Test".to_string(),
            enabled: true,
            audit_events: false,
            kind: SinkKind::MdeIndicators {
                tenant_id: "tenant".to_string(),
                client_id: "client".to_string(),
                client_secret_env: None,
                client_secret: Some("secret".to_string()),
                api_url: "http://169.254.169.254".to_string(),
                token_url: Some(format!("{base_url}/oauth2/v2.0/token")),
                action: MdeIndicatorAction::Block,
                expiration_days: 30,
                min_score: 0,
            },
        };
        let err = manager
            .test_sink(&ssrf_cfg)
            .await
            .expect_err("metadata SSRF URL must be rejected");
        assert!(err.to_string().contains("blocked"));

        server_handle.abort();
    }

    fn mde_sink(base_url: &str) -> SinkConfig {
        SinkConfig {
            id: "mde".to_string(),
            name: "Defender".to_string(),
            enabled: true,
            audit_events: false,
            kind: SinkKind::MdeIndicators {
                tenant_id: "00000000-0000-0000-0000-000000000001".to_string(),
                client_id: "test-client-id".to_string(),
                client_secret_env: None,
                client_secret: Some("test-client-secret".to_string()),
                api_url: base_url.to_string(),
                token_url: Some(format!("{base_url}/oauth2/v2.0/token")),
                action: MdeIndicatorAction::Block,
                expiration_days: 90,
                min_score: 500,
            },
        }
    }

    fn webhook(url: &str) -> SinkConfig {
        SinkConfig {
            id: "hook".to_string(),
            name: "Webhook".to_string(),
            enabled: true,
            audit_events: false,
            kind: SinkKind::GenericWebhook {
                url: url.to_string(),
                secret_header: None,
                min_score: 0,
            },
        }
    }

    fn keep(db: &Datastore, sink: &str, event: &SinkEvent) {
        let json = serde_json::to_string(event).unwrap();
        db.enqueue_siem_dlq(sink, &event.event_id, &event.event_type, &json, "down")
            .unwrap();
    }

    #[test]
    fn defender_only_blocks_what_analysis_found() {
        let manager = SinkManager::new();
        let config = mde_sink("https://au.api.security.microsoft.com");
        let mut event = sample_event();
        event.score = 1000;
        for (event_type, is_detection) in [
            ("alert_created", true),
            ("alert_updated", true),
            ("submission_completed", true),
            ("fast_scan", true),
            // Turned down by a reviewer, or not allowed by a policy.
            ("transfer_review", false),
            ("transfer_submit", false),
            ("cdr_rebuild", false),
            ("icap_cdr", false),
            ("audit_event", false),
        ] {
            event.event_type = event_type.to_string();
            assert_eq!(
                manager.should_deliver_to_sink(&config, &event),
                is_detection,
                "{event_type}"
            );
            assert!(manager.should_deliver_to_sink(&webhook("https://soar.example/"), &event));
        }
    }

    #[tokio::test]
    async fn an_indicator_is_withdrawn_if_the_file_is_cleared_before_it_arrives() {
        let (base_url, state, server) = spawn_mock_mde_server().await;
        let db = Arc::new(Datastore::in_memory().unwrap());
        let mut manager = SinkManager::with_datastore(Some(db.clone()));
        manager.allow_insecure_mde_loopback = true;
        manager.add_sink(mde_sink(&base_url));

        let mut event = sample_event();
        event.event_type = "submission_completed".to_string();
        event.alert_id = None;
        event.score = 1000;
        let mut cleared = event.clone();
        cleared.sha256 = "ab".repeat(32);
        keep(&db, "mde", &event);
        keep(&db, "mde", &cleared);
        db.put_safelist(
            &serde_json::from_value(serde_json::json!({
                "id": "s1", "type": "file", "hashes": { "sha256": cleared.sha256 },
                "added": Utc::now(), "updated": Utc::now(),
            }))
            .unwrap(),
        )
        .unwrap();

        let summary = manager.replay_dlq("mde", 200).await.unwrap();
        assert_eq!((summary.succeeded, summary.withdrawn), (1, 1));
        assert_eq!(summary.remaining, 0);
        let posts = state.lock().indicator_posts.clone();
        assert_eq!(posts.len(), 1);
        assert_eq!(posts[0].1["indicatorValue"], event.sha256.as_str());
        server.abort();
    }

    #[tokio::test]
    async fn undelivered_events_arrive_once_the_receiver_is_back() {
        let db = Arc::new(Datastore::in_memory().unwrap());
        let manager = SinkManager::with_datastore(Some(db.clone()));
        let port = {
            let unused = TcpListener::bind("127.0.0.1:0").await.unwrap();
            unused.local_addr().unwrap().port()
        };
        manager.add_sink(webhook(&format!("http://127.0.0.1:{port}/events")));
        for n in 0..250 {
            let mut event = sample_event();
            event.event_id = format!("event-{n}");
            keep(&db, "hook", &event);
        }
        let entry = manager.sinks.read()[0].clone();

        // Three attempts are enough to see that nobody is there.
        manager.redeliver_if_due(&db, &entry).await;
        let status = manager.get_status("hook").unwrap();
        assert_eq!((status.waiting_count, status.error_count), (250, 3));
        manager.redeliver_if_due(&db, &entry).await;
        assert_eq!(manager.get_status("hook").unwrap().error_count, 3);

        let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
        let received = Arc::new(Mutex::new(0));
        let count = received.clone();
        let server = tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut buffer = vec![0; 16 * 1024];
                let _ = socket.read(&mut buffer).await;
                *count.lock() += 1;
                let _ = socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            }
        });
        entry.redelivery.lock().await.not_before = None;
        manager.redeliver_if_due(&db, &entry).await;
        assert_eq!(manager.get_status("hook").unwrap().waiting_count, 0);
        assert_eq!(*received.lock(), 250);
        server.abort();
    }

    #[tokio::test]
    async fn events_in_the_queue_survive_a_restart() {
        // Accepts connections, and never answers.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/events", listener.local_addr().unwrap());
        let db = Arc::new(Datastore::in_memory().unwrap());
        let manager = Arc::new(SinkManager::with_datastore(Some(db.clone())));
        manager.add_sink(webhook(&url));
        let handle = manager.spawn_listener(Arc::new(EventHub::new()));
        for n in 0..5 {
            let mut event = sample_event();
            event.event_id = format!("event-{n}");
            manager.enqueue_event(&event);
        }
        handle.shutdown().await;
        assert_eq!(db.count_siem_dlq("hook").unwrap(), 5);
        // What happens until the process ends is kept too.
        manager.enqueue_event(&sample_event());
        assert_eq!(db.count_siem_dlq("hook").unwrap(), 6);
    }

    #[test]
    fn a_withheld_event_is_counted() {
        let manager = SinkManager::new();
        manager.add_sink(webhook("https://soar.example/events"));
        let mut event = sample_event();
        event.classification = "TLP:RED".to_string();
        manager.enqueue_event(&event);
        assert_eq!(manager.get_status("hook").unwrap().withheld_count, 1);
    }

    #[tokio::test]
    async fn syslog_goes_to_ipv6_and_not_to_metadata_services() {
        let collector = UdpSocket::bind("[::1]:0").await.unwrap();
        let port = collector.local_addr().unwrap().port();
        for host in ["::1", "[::1]"] {
            send_cef_syslog(host, port, SyslogProtocol::Udp, "short", None, None)
                .await
                .unwrap();
            let mut buffer = [0; 16];
            let (n, _) = collector.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..n], b"short");
        }
        let refused = resolve_syslog_host("169.254.169.254", 514).await;
        assert!(matches!(refused, Err(CoreError::InvalidInput(_))));
    }

    #[test]
    fn sink_security_guardrails_ssrf_redaction_mde_allowlists_and_siem_egress() {
        // F-a8ad450e8b: alternate IP encodings, IPv4-mapped IPv6, ULA, link-local, backslashes,
        // embedded whitespace, and trailing-dot metadata hosts must all be rejected
        for bad_url in [
            "http://2852039166/",
            "http://[::ffff:169.254.169.254]/",
            "http://[fd00:0ec2::254]/",
            "http://[febf::1]/",
            "http://169.254.169.254\\@example.com/",
            "http://169.\t254.169.254/",
            "http://metadata.google.internal./",
            "http://metadata.goog/computeMetadata/v1/",
            "http://[64:ff9b::169.254.169.254]/",
            "http://100.100.100.200/latest/",
        ] {
            assert!(
                validate_sink_url(bad_url).is_err(),
                "expected SSRF URL to be rejected: {bad_url}"
            );
        }

        // F-a68c378bf4: userinfo and query secrets stripped in display and SinkKind::redacted
        let secret_sink = SinkKind::GenericWebhook {
            url: "https://user:s3cr3t@hooks.example.com/notify?sig=topsecret".to_string(),
            secret_header: Some("X-Auth: header-secret".to_string()),
            min_score: 0,
        };
        let disp = secret_sink.target_display();
        assert!(!disp.contains("s3cr3t") && !disp.contains("topsecret"));
        let red = secret_sink.redacted();
        let red_json = serde_json::to_string(&red).unwrap();
        assert!(!red_json.contains("s3cr3t"));
        assert!(!red_json.contains("topsecret"));
        assert!(!red_json.contains("header-secret"));

        // F-d00bc67712: MDE client_secret_env restricted to GANTRY_MDE_* and hosts restricted to MS
        assert!(validate_mde_secret_env_name("GANTRY_MDE_CLIENT_SECRET").is_ok());
        assert!(validate_mde_secret_env_name("GANTRY_MDE_PROD_SECRET").is_ok());
        assert!(validate_mde_secret_env_name("GANTRY_SERVICE_API_KEY").is_err());
        assert!(validate_mde_secret_env_name("AWS_SECRET_ACCESS_KEY").is_err());
        assert!(validate_mde_token_url("https://evil.example/oauth2/token", false).is_err());
        assert!(validate_mde_api_url("https://evil.example", false).is_err());
        assert!(validate_mde_api_url("http://au.api.security.microsoft.com", false).is_err());
        assert!(validate_mde_api_url("https://au.api.security.microsoft.com#frag", false).is_err());
        assert!(validate_mde_api_url("https://au.api.security.microsoft.com", false).is_ok());
        assert!(validate_mde_token_url(
            "https://login.microsoftonline.com/tenant/oauth2/v2.0/token",
            false
        )
        .is_ok());

        // X-6fb7048b4d & X-d75fa8dad5: empty fails closed; PSPF blocks TLP:AMBER as PROTECTED
        let pspf = ClassificationEngine::new(gantry_markings::au_pspf_ism_config()).unwrap();
        assert!(is_restricted_for_siem_export("", None));
        assert!(is_restricted_for_siem_export("   ", Some(&pspf)));
        assert!(is_restricted_for_siem_export("TLP:AMBER", Some(&pspf)));
        assert!(!is_restricted_for_siem_export("OFFICIAL", Some(&pspf)));

        // X-c29be6c25a: multi-file submission attributes score only to the malicious file
        let mut per_file_scores = BTreeMap::new();
        let benign_sha = "1".repeat(64);
        let mal_sha = "2".repeat(64);
        per_file_scores.insert(benign_sha.clone(), 0);
        per_file_scores.insert(mal_sha.clone(), 900);
        let sub = Submission {
            sid: "sid-multi".to_string(),
            classification: "TLP:CLEAR".to_string(),
            state: gantry_models::SubmissionState::Completed,
            files: vec![
                gantry_models::SubmissionFile {
                    name: "explorer.exe".to_string(),
                    sha256: benign_sha.clone(),
                    size: 1024,
                },
                gantry_models::SubmissionFile {
                    name: "mimikatz.exe".to_string(),
                    sha256: mal_sha.clone(),
                    size: 512,
                },
            ],
            file_count: 2,
            max_score: 900,
            per_file_scores,
            verdict: Verdict::Malicious,
            verdict_votes: Default::default(),
            error_count: 0,
            errors: Vec::new(),
            results: Vec::new(),
            metadata: BTreeMap::new(),
            params: Default::default(),
            times: Default::default(),
            expiry_ts: None,
            archived: false,
        };
        let events = SinkEvent::from_live_event_all(
            &LiveEvent::SubmissionCompleted(Box::new(sub)),
            None,
            None,
        );
        assert_eq!(events.len(), 2);
        let ev_benign = events.iter().find(|e| e.sha256 == benign_sha).unwrap();
        let ev_mal = events.iter().find(|e| e.sha256 == mal_sha).unwrap();
        assert_eq!(ev_benign.score, 0);
        assert_eq!(ev_mal.score, 900);
    }
}
