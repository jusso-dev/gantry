use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, SecondsFormat, Utc};
use futures::future::join_all;
use gantry_models::{Alert, FileInfo, LiveEvent, Submission};
use gantry_store::{Datastore, EventHub, SiemSinkRow};
use parking_lot::{Mutex, RwLock};
use reqwest::header::{HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{broadcast, mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::error::{CoreError, CoreResult};
use crate::ingress::StrelkaScanEvent;

const REDACTED_SECRET: &str = "[REDACTED]";
const DEFAULT_ELASTIC_INDEX: &str = "logs-gantry.triage-default";
const DEFAULT_SINK_HTTP_TIMEOUT_SECS: u64 = 15;
const MAX_UDP_DATAGRAM_BYTES: usize = 60 * 1024;
const SINK_QUEUE_CAPACITY: usize = 256;

fn default_true() -> bool {
    true
}

fn default_elastic_index() -> String {
    DEFAULT_ELASTIC_INDEX.to_string()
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
}

impl SyslogProtocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            SyslogProtocol::Udp => "udp",
            SyslogProtocol::Tcp => "tcp",
        }
    }
}

/// Output sink backend configuration variants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SinkKind {
    /// RFC 5424 Syslog carrying ArcSight CEF v0 mapped to Microsoft Sentinel `CommonSecurityLog`.
    CefSyslog {
        host: String,
        port: u16,
        #[serde(default)]
        protocol: SyslogProtocol,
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
}

impl SinkKind {
    pub fn kind_str(&self) -> &'static str {
        match self {
            SinkKind::CefSyslog { .. } => "cef_syslog",
            SinkKind::SentinelWebhook { .. } => "sentinel_webhook",
            SinkKind::ElasticEcs { .. } => "elastic_ecs",
            SinkKind::GenericWebhook { .. } => "generic_webhook",
        }
    }

    pub fn min_score(&self) -> i32 {
        match self {
            SinkKind::CefSyslog { min_score, .. }
            | SinkKind::SentinelWebhook { min_score, .. }
            | SinkKind::ElasticEcs { min_score, .. }
            | SinkKind::GenericWebhook { min_score, .. } => *min_score,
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
        }
    }

    /// Clone with any sensitive credentials (`bearer_token`, `api_key`, `secret_header`) redacted.
    pub fn redacted(&self) -> Self {
        match self {
            SinkKind::CefSyslog { .. } => self.clone(),
            SinkKind::SentinelWebhook {
                url,
                bearer_token,
                min_score,
            } => SinkKind::SentinelWebhook {
                url: url.clone(),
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
                url: url.clone(),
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
                url: url.clone(),
                secret_header: redact_opt(secret_header.as_ref()),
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
    pub kind: SinkKind,
}

impl SinkConfig {
    /// Return a redacted clone safe for API responses and logging.
    pub fn redacted(&self) -> Self {
        Self {
            id: self.id.clone(),
            name: self.name.clone(),
            enabled: self.enabled,
            kind: self.kind.redacted(),
        }
    }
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
    pub sent_count: u64,
    pub error_count: u64,
    #[serde(default)]
    pub dropped_count: u64,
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
            metadata: alert.metadata.clone(),
        }
    }

    /// Build a `SinkEvent` from a completed `Submission` (optionally enriched with root `FileInfo`).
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

        Self {
            event_id: submission.sid.clone(),
            event_type: "submission_completed".to_string(),
            timestamp: submission.times.completed.unwrap_or_else(Utc::now),
            submission_id: submission.sid.clone(),
            alert_id: None,
            verdict: submission.verdict.as_str().to_string(),
            score: submission.max_score,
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

    /// Convert an `EventHub` `LiveEvent` into a `SinkEvent` if applicable.
    pub fn from_live_event(live: &LiveEvent, db: Option<&Datastore>) -> Option<Self> {
        match live {
            LiveEvent::AlertCreated(alert) => Some(Self::from_alert(alert, "alert_created")),
            LiveEvent::AlertUpdated(alert) => Some(Self::from_alert(alert, "alert_updated")),
            LiveEvent::SubmissionCompleted(sub) => {
                let root_info = sub
                    .files
                    .first()
                    .and_then(|f| db.and_then(|d| d.get_file(&f.sha256).ok().flatten()));
                Some(Self::from_submission(sub, root_info.as_ref()))
            }
            LiveEvent::SubmissionCreated(_) | LiveEvent::Heartbeat(_) => None,
        }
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
    let name = format!("{} file detected: {}", event.verdict, event.file_name);
    let cef_sev = cef_severity_for_score(event.score);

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

    format!(
        "<{pri}>1 {ts} {host} Gantry {pid} {msg_id} - CEF:0|Gantry|FileTriage|{}|{}|{}|{cef_sev}|{}",
        escape_cef_header(env!("CARGO_PKG_VERSION")),
        escape_cef_header(sig_id),
        escape_cef_header(&name),
        ext.join(" ")
    )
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
    let event_kind = if event.alert_id.is_some() || event.event_type.starts_with("alert") {
        "alert"
    } else {
        "event"
    };
    let action = match event.event_type.as_str() {
        "alert_created" | "alert_updated" => "file-triage-alert",
        "fast_scan" => "file-triage-fast-scan",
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

// =============================================================================
// SinkManager & Background EventHub Listener
// =============================================================================

struct SinkEntry {
    config: SinkConfig,
    sent_count: AtomicU64,
    error_count: AtomicU64,
    dropped_count: AtomicU64,
    last_sent: Mutex<Option<DateTime<Utc>>>,
    last_error: Mutex<Option<String>>,
    worker_tx: Mutex<Option<mpsc::Sender<SinkEvent>>>,
}

impl SinkEntry {
    fn new(config: SinkConfig) -> Self {
        Self {
            config,
            sent_count: AtomicU64::new(0),
            error_count: AtomicU64::new(0),
            dropped_count: AtomicU64::new(0),
            last_sent: Mutex::new(None),
            last_error: Mutex::new(None),
            worker_tx: Mutex::new(None),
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
            sent_count: self.sent_count.load(Ordering::Relaxed),
            error_count: self.error_count.load(Ordering::Relaxed),
            dropped_count: self.dropped_count.load(Ordering::Relaxed),
            last_sent: *self.last_sent.lock(),
            last_error: self.last_error.lock().clone(),
        }
    }

    fn record_success(&self) {
        self.sent_count.fetch_add(1, Ordering::Relaxed);
        *self.last_sent.lock() = Some(Utc::now());
        *self.last_error.lock() = None;
    }

    fn record_error(&self, err: String) {
        self.error_count.fetch_add(1, Ordering::Relaxed);
        *self.last_error.lock() = Some(err);
    }

    fn record_dropped(&self) {
        self.dropped_count.fetch_add(1, Ordering::Relaxed);
    }

    fn ensure_worker(self: &Arc<Self>, http: &reqwest::Client) -> Option<mpsc::Sender<SinkEvent>> {
        let mut slot = self.worker_tx.lock();
        if let Some(ref tx) = *slot {
            if !tx.is_closed() {
                return Some(tx.clone());
            }
        }
        let handle = tokio::runtime::Handle::try_current().ok()?;
        let (tx, mut rx) = mpsc::channel::<SinkEvent>(SINK_QUEUE_CAPACITY);
        let entry = Arc::clone(self);
        let http = http.clone();
        handle.spawn(async move {
            while let Some(event) = rx.recv().await {
                match deliver_to_sink(&http, &entry.config, &event).await {
                    Ok(()) => {
                        entry.record_success();
                        debug!(
                            sink_id = %entry.config.id,
                            sink_kind = %entry.config.kind.kind_str(),
                            event_id = %event.event_id,
                            "delivered queued SIEM sink event"
                        );
                    }
                    Err(err) => {
                        let msg = err.to_string();
                        entry.record_error(msg.clone());
                        warn!(
                            sink_id = %entry.config.id,
                            sink_kind = %entry.config.kind.kind_str(),
                            error = %msg,
                            "failed to deliver queued SIEM sink event"
                        );
                    }
                }
            }
        });
        *slot = Some(tx.clone());
        Some(tx)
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
    http: reqwest::Client,
    db: Option<Arc<Datastore>>,
}

impl Default for SinkManager {
    fn default() -> Self {
        Self::new()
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
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(DEFAULT_SINK_HTTP_TIMEOUT_SECS))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(format!("Gantry/{}", env!("CARGO_PKG_VERSION")))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        let mgr = Self {
            sinks: RwLock::new(Vec::new()),
            http,
            db,
        };
        mgr.load_persisted_sinks();
        mgr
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

        let mut guard = self.sinks.write();
        if let Some(existing) = guard.iter_mut().find(|e| e.config.id == entry.config.id) {
            *existing = entry;
        } else {
            guard.push(entry);
        }
        status
    }

    /// Construct a `SinkManager` automatically populated from environment variables:
    /// - `GANTRY_SYSLOG_ADDR` (e.g. `udp://127.0.0.1:514` or `tcp://siem.local:6514`)
    /// - `GANTRY_SENTINEL_WEBHOOK_URL` (+ optional `GANTRY_SENTINEL_TOKEN`)
    /// - `GANTRY_ELASTIC_URL` / `GANTRY_ELASTIC_NDJSON_PATH` (+ `GANTRY_ELASTIC_INDEX`, `GANTRY_ELASTIC_API_KEY`)
    /// - `GANTRY_WEBHOOK_URL` (+ optional `GANTRY_WEBHOOK_SECRET`)
    /// - Optional `GANTRY_SIEM_MIN_SCORE` (default `0`)
    pub fn from_env(db: Option<Arc<Datastore>>) -> Self {
        let mgr = Self::with_datastore(db);
        let default_min_score = std::env::var("GANTRY_SIEM_MIN_SCORE")
            .ok()
            .and_then(|v| v.trim().parse::<i32>().ok())
            .unwrap_or(0);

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
                            kind: SinkKind::CefSyslog {
                                host,
                                port,
                                protocol,
                                min_score: default_min_score,
                            },
                        });
                    }
                } else {
                    warn!(addr = %trimmed, "invalid GANTRY_SYSLOG_ADDR format; expected [udp|tcp]://host:port");
                }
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
                    kind: SinkKind::GenericWebhook {
                        url: trimmed.to_string(),
                        secret_header,
                        min_score: default_min_score,
                    },
                });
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

    /// Remove a sink by `id` (from memory and persisted SQLite `siem_sinks`).
    /// Returns `true` if a sink was removed.
    pub fn remove_sink(&self, id: &str) -> bool {
        let mut guard = self.sinks.write();
        let before = guard.len();
        guard.retain(|e| e.config.id != id);
        let removed_mem = guard.len() < before;
        drop(guard);

        let removed_db = self
            .db
            .as_ref()
            .and_then(|db| db.delete_siem_sink(id).ok())
            .unwrap_or(false);
        removed_mem || removed_db
    }

    /// Return delivery metrics and status for every configured sink.
    pub fn status(&self) -> Vec<SinkStatus> {
        self.sinks.read().iter().map(|e| e.status()).collect()
    }

    /// Return delivery metrics and status for a single sink by `id`.
    pub fn get_status(&self, id: &str) -> Option<SinkStatus> {
        self.sinks
            .read()
            .iter()
            .find(|e| e.config.id == id)
            .map(|e| e.status())
    }

    /// Dispatch a `SinkEvent` concurrently to every enabled sink whose `min_score` threshold is met.
    ///
    /// Enforces an outbound TLP guardrail: `TLP:RED` and `TLP:AMBER+STRICT` events are never
    /// transmitted to external SIEM sinks unless `GANTRY_SIEM_ALLOW_RESTRICTED=true` is explicitly set.
    pub async fn dispatch_event(&self, event: &SinkEvent) {
        if is_restricted_for_siem_export(&event.classification) {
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
            .filter(|e| e.config.enabled && event.score >= e.config.kind.min_score())
            .cloned()
            .collect();

        if snapshot.is_empty() {
            return;
        }

        let futs = snapshot.into_iter().map(|entry| {
            let http = self.http.clone();
            async move {
                match deliver_to_sink(&http, &entry.config, event).await {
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
            }
        });

        join_all(futs).await;
    }

    /// Deliver a synthetic connectivity test event directly to an ad-hoc `SinkConfig`
    /// (bypassing `min_score`).
    pub async fn test_sink(&self, config: &SinkConfig) -> CoreResult<()> {
        let event = SinkEvent::synthetic_test();
        deliver_to_sink(&self.http, config, &event).await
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
        match deliver_to_sink(&self.http, &entry.config, &event).await {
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
        if is_restricted_for_siem_export(&event.classification) {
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
            .filter(|e| e.config.enabled && event.score >= e.config.kind.min_score())
            .cloned()
            .collect();

        for entry in snapshot {
            if let Some(tx) = entry.ensure_worker(&self.http) {
                if let Err(err) = tx.try_send(event.clone()) {
                    entry.record_dropped();
                    warn!(
                        sink_id = %entry.config.id,
                        sink_kind = %entry.config.kind.kind_str(),
                        error = %err,
                        "SIEM sink queue saturated; dropping event to protect pipeline latency"
                    );
                }
            }
        }
    }

    /// Spawn a background Tokio task subscribing to `EventHub::subscribe_live()` and forwarding
    /// `AlertCreated`, `AlertUpdated`, and `SubmissionCompleted` events to per-sink bounded workers.
    pub fn spawn_listener(self: &Arc<Self>, events: Arc<EventHub>) -> SinkHandle {
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let manager = Arc::clone(self);
        let mut live_rx = events.subscribe_live();

        let join_handle = tokio::spawn(async move {
            info!("Gantry SIEM sink listener started");
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            debug!("SIEM sink listener shutting down");
                            break;
                        }
                    }
                    recv = live_rx.recv() => {
                        match recv {
                            Ok(live_ev) => {
                                if let Some(sink_ev) = SinkEvent::from_live_event(&live_ev, manager.db.as_deref()) {
                                    manager.enqueue_event(&sink_ev);
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                                warn!(skipped, "SIEM sink listener lagged behind EventHub; continuing");
                            }
                            Err(broadcast::error::RecvError::Closed) => {
                                debug!("EventHub closed; SIEM sink listener exiting");
                                break;
                            }
                        }
                    }
                }
            }
        });

        SinkHandle {
            shutdown_tx,
            join_handle: Some(join_handle),
        }
    }
}

// =============================================================================
// Internal Delivery Transports
// =============================================================================

async fn deliver_to_sink(
    http: &reqwest::Client,
    config: &SinkConfig,
    event: &SinkEvent,
) -> CoreResult<()> {
    match &config.kind {
        SinkKind::CefSyslog {
            host,
            port,
            protocol,
            ..
        } => {
            if host.trim().is_empty() || *port == 0 {
                return Err(CoreError::InvalidInput(
                    "cef_syslog sink requires non-empty host and non-zero port".to_string(),
                ));
            }
            let line = format_cef_line(event);
            send_cef_syslog(host.trim(), *port, *protocol, &line).await
        }
        SinkKind::SentinelWebhook {
            url, bearer_token, ..
        } => {
            if url.trim().is_empty() {
                return Err(CoreError::InvalidInput(
                    "sentinel_webhook sink requires non-empty url".to_string(),
                ));
            }
            validate_sink_url(url)?;
            let payload = serde_json::Value::Array(vec![format_sentinel_record(event)]);
            let mut req = http.post(url.trim()).json(&payload);
            if let Some(tok) = bearer_token.as_deref().filter(|s| !s.is_empty()) {
                req = req.bearer_auth(tok);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| CoreError::Internal(format!("sentinel webhook POST failed: {e}")))?;
            if !resp.status().is_success() {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                return Err(CoreError::Internal(format!(
                    "sentinel webhook returned HTTP {status}: {}",
                    truncate_err_body(&body)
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
                validate_sink_url(base_url)?;
                let idx = if index.trim().is_empty() {
                    DEFAULT_ELASTIC_INDEX
                } else {
                    index.trim()
                };
                let action = serde_json::json!({ "create": { "_index": idx } });
                let bulk_body = format!("{action}\n{compact}\n");
                let endpoint = format!("{}/_bulk", base_url.trim_end_matches('/'));
                let mut req = http
                    .post(&endpoint)
                    .header("Content-Type", "application/x-ndjson")
                    .body(bulk_body);
                if let Some(key) = api_key.as_deref().filter(|s| !s.is_empty()) {
                    req = req.header("Authorization", format!("ApiKey {key}"));
                }
                let resp = req
                    .send()
                    .await
                    .map_err(|e| CoreError::Internal(format!("elastic _bulk POST failed: {e}")))?;
                if !resp.status().is_success() {
                    let status = resp.status();
                    let body = resp.text().await.unwrap_or_default();
                    return Err(CoreError::Internal(format!(
                        "elastic _bulk returned HTTP {status}: {}",
                        truncate_err_body(&body)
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
            validate_sink_url(url)?;
            let mut req = http.post(url.trim()).json(event);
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
            let resp = req
                .send()
                .await
                .map_err(|e| CoreError::Internal(format!("generic webhook POST failed: {e}")))?;
            if !resp.status().is_success() {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                return Err(CoreError::Internal(format!(
                    "generic webhook returned HTTP {status}: {}",
                    truncate_err_body(&body)
                )));
            }
            Ok(())
        }
    }
}

async fn send_cef_syslog(
    host: &str,
    port: u16,
    protocol: SyslogProtocol,
    line: &str,
) -> CoreResult<()> {
    let target = format!("{host}:{port}");
    match protocol {
        SyslogProtocol::Udp => {
            let bind_addr = if host.contains(':') && !host.starts_with('[') {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            let socket = UdpSocket::bind(bind_addr)
                .await
                .map_err(|e| CoreError::Internal(format!("UDP bind failed: {e}")))?;
            let bytes = line.as_bytes();
            let slice = if bytes.len() > MAX_UDP_DATAGRAM_BYTES {
                &bytes[..MAX_UDP_DATAGRAM_BYTES]
            } else {
                bytes
            };
            socket.send_to(slice, &target).await.map_err(|e| {
                CoreError::Internal(format!("UDP syslog send to {target} failed: {e}"))
            })?;
            Ok(())
        }
        SyslogProtocol::Tcp => {
            let io_timeout = Duration::from_secs(DEFAULT_SINK_HTTP_TIMEOUT_SECS);
            let mut stream = tokio::time::timeout(io_timeout, TcpStream::connect(&target))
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

fn strip_url_query_for_display(raw: &str) -> String {
    let trimmed = raw.trim();
    match trimmed.split_once('?') {
        Some((base, _)) => format!("{base}?<redacted>"),
        None => trimmed.to_string(),
    }
}

/// Validate an outbound SIEM sink URL against SSRF to cloud metadata services and non-HTTP schemes.
pub fn validate_sink_url(raw: &str) -> CoreResult<()> {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    if !(lower.starts_with("https://") || lower.starts_with("http://")) {
        return Err(CoreError::InvalidInput(
            "SIEM sink URL must use 'https://' or 'http://' scheme".to_string(),
        ));
    }
    let after_scheme = trimmed.split_once("://").map(|(_, r)| r).unwrap_or("");
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = if host_port.starts_with('[') {
        host_port
            .trim_start_matches('[')
            .split(']')
            .next()
            .unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    let host_lower = host.trim().to_ascii_lowercase();
    if host_lower.is_empty() {
        return Err(CoreError::InvalidInput(
            "SIEM sink URL is missing a valid host".to_string(),
        ));
    }
    // Always block cloud metadata hosts & link-local addresses (169.254.0.0/16, fe80::/10, fd00:ec2::254).
    if matches!(
        host_lower.as_str(),
        "169.254.169.254"
            | "169.254.170.2"
            | "100.100.100.200"
            | "metadata.google.internal"
            | "metadata"
            | "fd00:ec2::254"
    ) || host_lower.starts_with("169.254.")
        || host_lower.starts_with("fe80:")
    {
        return Err(CoreError::InvalidInput(format!(
            "SIEM sink host '{host}' is blocked (cloud metadata / link-local address)"
        )));
    }
    Ok(())
}

fn is_restricted_for_siem_export(classification: &str) -> bool {
    if std::env::var("GANTRY_SIEM_ALLOW_RESTRICTED")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
    {
        return false;
    }
    let trimmed = classification.trim();
    if trimmed.is_empty() {
        return false;
    }
    let tlp_engine = gantry_markings::ClassificationEngine::default();
    if let Ok(def) = tlp_engine.level_info(trimmed) {
        // Block TLP:AMBER+STRICT (125) and TLP:RED (150) by default.
        return def.lvl >= 125;
    }
    if let Ok(pspf_engine) =
        gantry_markings::ClassificationEngine::new(gantry_markings::au_pspf_ism_config())
    {
        if let Ok(parts) = pspf_engine.parts(trimmed) {
            // Under AU PSPF/ISM, block PROTECTED (120) and above, or any caveat/group markings.
            return parts.level >= 120 || !parts.required.is_empty() || !parts.groups.is_empty();
        }
    }
    // Fail closed on unrecognized classifications.
    true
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
