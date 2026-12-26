use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::common::{default_classification, Verdict};
use crate::file::FileInfo;
use crate::result::{AnalysisError, AnalysisResult};

/// Lifecycle state of a submission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SubmissionState {
    #[default]
    Submitted,
    Completed,
    #[serde(alias = "failed")]
    Error,
}

/// Root file reference attached to a submission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmissionFile {
    pub name: String,
    pub sha256: String,
    #[serde(default)]
    pub size: u64,
}

/// Submission start and completion timestamps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmissionTimes {
    pub submitted: DateTime<Utc>,
    #[serde(default)]
    pub completed: Option<DateTime<Utc>>,
}

impl Default for SubmissionTimes {
    fn default() -> Self {
        Self {
            submitted: Utc::now(),
            completed: None,
        }
    }
}

/// Service selection controls for a submission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ServiceSelection {
    #[serde(default)]
    pub selected: Vec<String>,
    #[serde(default)]
    pub excluded: Vec<String>,
    #[serde(default)]
    pub resubmit: Vec<String>,
    #[serde(default)]
    pub rescan: Vec<String>,
}

/// The most files that are taken out of one submission, whatever it asks for.
pub const MOST_EXTRACTED: u32 = 2000;

fn default_max_extracted() -> u32 {
    100
}
fn default_max_supplementary() -> u32 {
    100
}
fn default_max_depth() -> u32 {
    5
}
fn default_priority() -> u16 {
    1000
}
fn default_ttl() -> u32 {
    30
}
fn default_submitter() -> String {
    "admin".to_string()
}
fn default_submission_type() -> String {
    "USER".to_string()
}

/// User- and system-supplied parameters governing how a submission is analyzed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SubmissionParams {
    #[serde(default = "default_classification")]
    pub classification: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub deep_scan: bool,
    #[serde(default)]
    pub ignore_cache: bool,
    #[serde(default)]
    pub ignore_filtering: bool,
    #[serde(default, alias = "ignore_dynamic_recursion_prevention")]
    pub ignore_recursion_prevention: bool,
    #[serde(default)]
    pub ignore_size: bool,
    #[serde(default)]
    pub generate_alert: bool,
    #[serde(default)]
    pub malicious: bool,
    #[serde(default = "default_max_extracted")]
    pub max_extracted: u32,
    #[serde(default = "default_max_supplementary")]
    pub max_supplementary: u32,
    #[serde(default = "default_max_depth")]
    pub max_depth: u32,
    #[serde(default = "default_priority")]
    pub priority: u16,
    #[serde(default = "default_ttl")]
    pub ttl: u32,
    #[serde(default = "default_submitter")]
    pub submitter: String,
    #[serde(
        rename = "type",
        alias = "submission_type",
        default = "default_submission_type"
    )]
    pub submission_type: String,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub services: ServiceSelection,
    #[serde(default)]
    pub service_spec: BTreeMap<String, BTreeMap<String, serde_json::Value>>,
    #[serde(default)]
    pub psid: Option<String>,
    #[serde(default)]
    pub filetype_override: Option<String>,
    #[serde(default)]
    pub initial_data: Option<String>,
    /// Ephemeral caller-supplied file decryption passwords kept strictly in RAM during
    /// pipeline execution (`Extract` + `CdrSanitizer`) and never persisted to SQLite.
    #[serde(skip)]
    pub file_passwords: Vec<String>,
}

impl Default for SubmissionParams {
    fn default() -> Self {
        Self {
            classification: default_classification(),
            description: String::new(),
            deep_scan: false,
            ignore_cache: false,
            ignore_filtering: false,
            ignore_recursion_prevention: false,
            ignore_size: false,
            generate_alert: false,
            malicious: false,
            max_extracted: default_max_extracted(),
            max_supplementary: default_max_supplementary(),
            max_depth: default_max_depth(),
            priority: default_priority(),
            ttl: default_ttl(),
            submitter: default_submitter(),
            submission_type: default_submission_type(),
            groups: Vec::new(),
            services: ServiceSelection::default(),
            service_spec: BTreeMap::new(),
            psid: None,
            filetype_override: None,
            initial_data: None,
            file_passwords: Vec::new(),
        }
    }
}

/// Analyst verdict votes attached to a submission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SubmissionVerdictVotes {
    #[serde(default)]
    pub malicious: Vec<String>,
    #[serde(default)]
    pub non_malicious: Vec<String>,
}

/// Core submission document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Submission {
    pub sid: String,
    #[serde(default = "default_classification")]
    pub classification: String,
    #[serde(default)]
    pub state: SubmissionState,
    #[serde(default)]
    pub files: Vec<SubmissionFile>,
    #[serde(default)]
    pub file_count: u32,
    #[serde(default)]
    pub max_score: i32,
    #[serde(default)]
    pub per_file_scores: BTreeMap<String, i32>,
    #[serde(default)]
    pub verdict: Verdict,
    #[serde(default)]
    pub verdict_votes: SubmissionVerdictVotes,
    #[serde(default)]
    pub error_count: u32,
    #[serde(default)]
    pub errors: Vec<String>,
    #[serde(default)]
    pub results: Vec<String>,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
    #[serde(default)]
    pub params: SubmissionParams,
    #[serde(default)]
    pub times: SubmissionTimes,
    #[serde(default)]
    pub expiry_ts: Option<DateTime<Utc>>,
    #[serde(default)]
    pub archived: bool,
}

/// Recursive file-tree node returned by `/api/v4/submission/tree/{sid}/` and `SubmissionFull`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileTreeNode {
    pub sha256: String,
    #[serde(default)]
    pub name: Vec<String>,
    #[serde(rename = "type", alias = "file_type", default)]
    pub file_type: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub score: i32,
    #[serde(default)]
    pub verdict: Verdict,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub is_supplementary: bool,
    #[serde(default)]
    pub children: Vec<FileTreeNode>,
}

/// Aggregated heuristic item inside `SubmissionSummary`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SummaryHeuristic {
    pub heur_id: String,
    pub name: String,
    pub score: i32,
    pub verdict: Verdict,
    #[serde(default)]
    pub times: u32,
}

/// Aggregated MITRE ATT&CK technique entry inside `SubmissionSummary`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SummaryAttack {
    pub attack_id: String,
    pub name: String,
    #[serde(default)]
    pub tactics: Vec<String>,
    pub verdict: Verdict,
}

/// Flattened tag entry inside `SubmissionSummary`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SummaryTag {
    #[serde(rename = "type", alias = "tag_type")]
    pub tag_type: String,
    pub short_type: String,
    pub value: String,
    pub verdict: Verdict,
    #[serde(default)]
    pub safelisted: bool,
}

/// Executive summary of a submission's heuristics, ATT&CK techniques, and tags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmissionSummary {
    #[serde(default = "default_classification")]
    pub classification: String,
    #[serde(default)]
    pub filtered: bool,
    /// Map of verdict bucket (`safe` | `info` | `suspicious` | `malicious` | `highly_malicious`) -> heuristics.
    #[serde(default)]
    pub heuristics: BTreeMap<String, Vec<SummaryHeuristic>>,
    /// Map of ATT&CK tactic -> matched techniques.
    #[serde(default)]
    pub attack_matrix: BTreeMap<String, Vec<SummaryAttack>>,
    #[serde(default)]
    pub tags: Vec<SummaryTag>,
}

impl Default for SubmissionSummary {
    fn default() -> Self {
        Self {
            classification: default_classification(),
            filtered: false,
            heuristics: BTreeMap::new(),
            attack_matrix: BTreeMap::new(),
            tags: Vec::new(),
        }
    }
}

/// Full hydrated submission payload returned by `GET /api/v4/submission/full/{sid}/`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SubmissionFull {
    pub submission: Submission,
    #[serde(default)]
    pub files: BTreeMap<String, FileInfo>,
    #[serde(default)]
    pub results: BTreeMap<String, AnalysisResult>,
    #[serde(default)]
    pub errors: BTreeMap<String, AnalysisError>,
    #[serde(default)]
    pub file_tree: Vec<FileTreeNode>,
    #[serde(default)]
    pub summary: SubmissionSummary,
}
