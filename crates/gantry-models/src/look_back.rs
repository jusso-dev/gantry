//! Files that went out through Gantry, and turned out to be malicious later.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// The hashes of a file, on its own or in another one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainedFile {
    pub sha256: String,
    pub sha1: String,
    pub md5: String,
    pub name: String,
}

/// One time that a file went out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Passage {
    pub at: DateTime<Utc>,
    /// `transfer`, `mail`, `web`, or `share`.
    pub channel: String,
    pub sha256: String,
    /// What went out instead, if cleaning changed the file.
    #[serde(default)]
    pub clean_sha256: Option<String>,
    pub name: String,
    pub sender: String,
    pub receiver: String,
    pub classification: String,
    #[serde(default)]
    pub transfer_id: Option<String>,
}

/// What says that a file is malicious.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LookBackReason {
    /// `badlist`, with the ID of the entry, or `result`, with the key of a result that says so.
    pub kind: String,
    pub reference: String,
}

/// A file that went out and is known as malicious now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LookBackFinding {
    pub id: String,
    /// The file that went out.
    pub outer_sha256: String,
    pub outer_name: String,
    /// It, or the file in it that is malicious.
    pub sha256: String,
    pub name: String,
    pub reason: LookBackReason,
    /// The reason in words, such as the name of the malware and who says so.
    pub why: String,
    pub found_at: DateTime<Utc>,
    pub classification: String,
    /// When somebody dealt with it, who that was, and what they did.
    #[serde(default)]
    pub closed_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub closed_by: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
}
