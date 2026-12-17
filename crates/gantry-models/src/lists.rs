use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::common::default_classification;

/// Kind of badlist / safelist entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ListEntryType {
    #[default]
    File,
    Tag,
    Signature,
}

/// Hash set associated with a badlist or safelist entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ListHashes {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub md5: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha1: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssdeep: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tlsh: Option<String>,
}

/// Tag descriptor for tag-typed badlist / safelist entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TagEntry {
    #[serde(rename = "type", alias = "tag_type")]
    pub tag_type: String,
    pub value: String,
}

/// Signature descriptor for signature-typed safelist / badlist entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureEntry {
    pub name: String,
}

/// Optional file context for file-typed badlist / safelist entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ListFileInfo {
    #[serde(default)]
    pub name: Vec<String>,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(rename = "type", alias = "file_type", default)]
    pub file_type: Option<String>,
}

/// Provenance source recording why a badlist/safelist entry was added.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListSource {
    pub name: String,
    #[serde(
        rename = "type",
        alias = "source_type",
        default = "default_user_source"
    )]
    pub source_type: String,
    #[serde(default)]
    pub reason: Vec<String>,
    #[serde(default = "default_classification")]
    pub classification: String,
}

fn default_user_source() -> String {
    "user".to_string()
}

fn default_true() -> bool {
    true
}

/// Known-malicious file, tag, or signature indicator entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BadlistEntry {
    pub id: String,
    #[serde(rename = "type", alias = "entry_type", default)]
    pub entry_type: ListEntryType,
    #[serde(default)]
    pub hashes: ListHashes,
    #[serde(default)]
    pub tag: Option<TagEntry>,
    #[serde(default)]
    pub signature: Option<SignatureEntry>,
    #[serde(default)]
    pub file: Option<ListFileInfo>,
    #[serde(default = "default_classification")]
    pub classification: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub added: DateTime<Utc>,
    pub updated: DateTime<Utc>,
    #[serde(default)]
    pub expiry_ts: Option<DateTime<Utc>>,
    #[serde(default)]
    pub sources: Vec<ListSource>,
}

/// Known-benign file, tag, or signature safelist entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafelistEntry {
    pub id: String,
    #[serde(rename = "type", alias = "entry_type", default)]
    pub entry_type: ListEntryType,
    #[serde(default)]
    pub hashes: ListHashes,
    #[serde(default)]
    pub tag: Option<TagEntry>,
    #[serde(default)]
    pub signature: Option<SignatureEntry>,
    #[serde(default)]
    pub file: Option<ListFileInfo>,
    #[serde(default = "default_classification")]
    pub classification: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub added: DateTime<Utc>,
    pub updated: DateTime<Utc>,
    #[serde(default)]
    pub expiry_ts: Option<DateTime<Utc>>,
    #[serde(default)]
    pub sources: Vec<ListSource>,
}
