use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::common::{default_classification, Verdict};

/// Alert triage priority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AlertPriority {
    Low,
    Medium,
    High,
    Critical,
}

/// Alert triage status matching `docs/api-contract.md` (`MALICIOUS`, `NON-MALICIOUS`, `ASSESS`, `TRIAGED`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AlertStatus {
    #[serde(rename = "MALICIOUS")]
    Malicious,
    #[serde(rename = "NON-MALICIOUS")]
    NonMalicious,
    #[serde(rename = "ASSESS")]
    Assess,
    #[serde(rename = "TRIAGED", alias = "TRIAGE")]
    Triaged,
}

/// Extended scan status on an alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ExtendedScanStatus {
    Submitted,
    #[default]
    Skipped,
    Incomplete,
    #[serde(alias = "complete")]
    Completed,
}

/// Primary file metadata snapshot attached to an alert.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertFile {
    pub name: String,
    pub sha256: String,
    #[serde(default)]
    pub sha1: String,
    #[serde(default)]
    pub md5: String,
    #[serde(default)]
    pub size: u64,
    #[serde(rename = "type", alias = "file_type", default)]
    pub file_type: String,
}

/// Detailed scored IOC/attribution item inside `AlertAlMetadata.detailed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetailedItem {
    #[serde(rename = "type", alias = "item_type")]
    pub item_type: String,
    pub value: String,
    #[serde(default)]
    pub verdict: Verdict,
    #[serde(default)]
    pub subtype: Option<String>,
}

/// Extracted Assemblyline/Gantry intelligence summary embedded in an alert (`alert.al`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertAlMetadata {
    #[serde(default)]
    pub attrib: Vec<String>,
    #[serde(default)]
    pub av: Vec<String>,
    #[serde(default)]
    pub behavior: Vec<String>,
    #[serde(default)]
    pub domain: Vec<String>,
    #[serde(default)]
    pub ip: Vec<String>,
    #[serde(default)]
    pub uri: Vec<String>,
    #[serde(default)]
    pub yara: Vec<String>,
    pub request_end_time: DateTime<Utc>,
    #[serde(default)]
    pub score: i32,
    #[serde(default)]
    pub detailed: BTreeMap<String, Vec<DetailedItem>>,
}

impl Default for AlertAlMetadata {
    fn default() -> Self {
        Self {
            attrib: Vec::new(),
            av: Vec::new(),
            behavior: Vec::new(),
            domain: Vec::new(),
            ip: Vec::new(),
            uri: Vec::new(),
            yara: Vec::new(),
            request_end_time: Utc::now(),
            score: 0,
            detailed: BTreeMap::new(),
        }
    }
}

/// Audit event recording an analyst or workflow mutation on an alert.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertEvent {
    pub entity_type: String,
    pub entity_id: String,
    pub entity_name: String,
    pub ts: DateTime<Utc>,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub labels_removed: Vec<String>,
    #[serde(default)]
    pub status: Option<AlertStatus>,
    #[serde(default)]
    pub priority: Option<AlertPriority>,
}

/// Core alert document generated from a completed submission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alert {
    pub alert_id: String,
    pub sid: String,
    pub ts: DateTime<Utc>,
    pub reporting_ts: DateTime<Utc>,
    #[serde(default)]
    pub expiry_ts: Option<DateTime<Utc>>,
    #[serde(default = "default_classification")]
    pub classification: String,
    pub file: AlertFile,
    #[serde(default)]
    pub score: i32,
    #[serde(default)]
    pub verdict: Verdict,
    #[serde(default)]
    pub priority: Option<AlertPriority>,
    #[serde(default)]
    pub status: Option<AlertStatus>,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default, alias = "label")]
    pub labels: Vec<String>,
    #[serde(default)]
    pub al: AlertAlMetadata,
    #[serde(default)]
    pub attack_patterns: Vec<String>,
    #[serde(default)]
    pub attack_categories: Vec<String>,
    #[serde(default)]
    pub heuristics: Vec<String>,
    #[serde(default)]
    pub verdict_malicious: Vec<String>,
    #[serde(default)]
    pub verdict_non_malicious: Vec<String>,
    #[serde(default)]
    pub extended_scan: ExtendedScanStatus,
    #[serde(default)]
    pub workflows_completed: bool,
    #[serde(default)]
    pub events: Vec<AlertEvent>,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

/// Automated alert triage workflow rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Workflow {
    pub workflow_id: String,
    pub name: String,
    pub query: String,
    #[serde(default = "default_classification")]
    pub classification: String,
    pub creator: String,
    pub creation_date: DateTime<Utc>,
    pub last_edit: DateTime<Utc>,
    pub edited_by: String,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub priority: Option<AlertPriority>,
    #[serde(default)]
    pub status: Option<AlertStatus>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub hit_count: u64,
    #[serde(default)]
    pub first_seen: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_seen: Option<DateTime<Utc>>,
    #[serde(default)]
    pub origin: Option<String>,
}

fn default_true() -> bool {
    true
}
