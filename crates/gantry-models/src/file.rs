use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::common::default_classification;

/// Parsed URI components for URI submissions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct UriInfo {
    pub uri: String,
    #[serde(default)]
    pub scheme: Option<String>,
    #[serde(default)]
    pub netloc: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub fragment: Option<String>,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
}

/// Canonical metadata document for an analyzed file, keyed by `sha256`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileInfo {
    pub sha256: String,
    pub sha1: String,
    pub md5: String,
    #[serde(default)]
    pub ssdeep: String,
    #[serde(default)]
    pub tlsh: Option<String>,
    #[serde(default)]
    pub size: u64,
    #[serde(rename = "type", alias = "file_type")]
    pub file_type: String,
    #[serde(default)]
    pub mime: Option<String>,
    #[serde(default)]
    pub magic: String,
    #[serde(default)]
    pub entropy: f64,
    #[serde(default)]
    pub ascii: String,
    #[serde(default)]
    pub hex: String,
    pub seen_first: DateTime<Utc>,
    pub seen_last: DateTime<Utc>,
    #[serde(default = "default_one")]
    pub seen_count: u64,
    #[serde(default = "default_classification")]
    pub classification: String,
    #[serde(default)]
    pub expiry_ts: Option<DateTime<Utc>>,
    #[serde(default)]
    pub is_section_image: bool,
    #[serde(default)]
    pub is_supplementary: bool,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub uri_info: Option<UriInfo>,
}

fn default_one() -> u64 {
    1
}
