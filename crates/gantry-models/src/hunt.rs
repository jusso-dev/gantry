//! Searches with YARA rules through the files that Gantry still has.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// A search through stored files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hunt {
    pub id: String,
    /// The names of the rules.
    pub name: String,
    /// The source of the rules.
    pub rule: String,
    /// Only files that came in the last days.
    pub days: u32,
    pub by: String,
    pub started_at: DateTime<Utc>,
    #[serde(default)]
    pub finished_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub is_stopped: bool,
    #[serde(default)]
    pub error: Option<String>,
    /// Files to look at, and those that were looked at.
    #[serde(default)]
    pub files: u64,
    #[serde(default)]
    pub seen: u64,
    /// Whether there were more files than one hunt looks at. The latest are looked at.
    #[serde(default)]
    pub is_capped: bool,
    /// Files whose contents are not stored any more.
    #[serde(default)]
    pub gone: u64,
    /// Files that may match although they were not found, because they are large or took too long.
    #[serde(default)]
    pub unsure: u64,
    #[serde(default)]
    pub bytes: u64,
    /// Files that match. Only the first are kept in `matches`.
    #[serde(default)]
    pub found: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matches: Vec<HuntMatch>,
}

/// A file that a hunt found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HuntMatch {
    pub sha256: String,
    pub name: String,
    pub size: u64,
    pub classification: String,
    pub at: DateTime<Utc>,
    pub rules: Vec<HuntRule>,
    /// Where the file came from: a submission, or a transfer.
    #[serde(default)]
    pub sid: Option<String>,
    #[serde(default)]
    pub transfer_id: Option<String>,
}

/// A rule that matched, and some of what it matched on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HuntRule {
    pub name: String,
    pub strings: Vec<HuntString>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HuntString {
    pub id: String,
    pub offset: u64,
    pub snippet: String,
}
