use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::common::{default_classification, Stats};

/// Heuristic definition registered by a service.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Heuristic {
    pub heur_id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_wildcard")]
    pub filetype: String,
    #[serde(default)]
    pub score: i32,
    #[serde(default)]
    pub max_score: Option<i32>,
    #[serde(default)]
    pub signature_score_map: BTreeMap<String, i32>,
    #[serde(default)]
    pub attack_id: Vec<String>,
    #[serde(default = "default_classification")]
    pub classification: String,
    #[serde(default)]
    pub service_name: String,
    #[serde(default)]
    pub stats: Stats,
}

fn default_wildcard() -> String {
    "*".to_string()
}

/// Deployment status of a detection signature (YARA, Suricata, etc.).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SignatureStatus {
    #[default]
    Deployed,
    Noisy,
    Disabled,
}

/// Detection signature document (e.g. YARA rule).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Signature {
    pub id: String,
    #[serde(default)]
    pub signature_id: String,
    pub name: String,
    #[serde(default = "default_source")]
    pub source: String,
    #[serde(rename = "type", alias = "sig_type", default = "default_sig_type")]
    pub sig_type: String,
    pub data: String,
    #[serde(default)]
    pub status: SignatureStatus,
    #[serde(default = "default_classification")]
    pub classification: String,
    #[serde(default)]
    pub author: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    pub last_modified: DateTime<Utc>,
    #[serde(default = "default_order")]
    pub order: i32,
    #[serde(default)]
    pub stats: Stats,
}

fn default_source() -> String {
    "local".to_string()
}

fn default_sig_type() -> String {
    "yara".to_string()
}

fn default_order() -> i32 {
    1
}
