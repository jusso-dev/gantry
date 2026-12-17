use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::common::default_classification;

/// All supported Assemblyline / Gantry result section body formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BodyFormat {
    #[default]
    Text,
    MemoryDump,
    GraphData,
    Url,
    Json,
    KeyValue,
    ProcessTree,
    Table,
    Image,
    Multi,
    OrderedKeyValue,
    Timeline,
    Divider,
    Hex,
    Sandbox,
}

/// Heuristic finding attached to a `ResultSection`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectionHeuristic {
    pub heur_id: String,
    pub name: String,
    pub score: i32,
    #[serde(default)]
    pub signatures: BTreeMap<String, u32>,
    #[serde(default)]
    pub attack_ids: Vec<String>,
    #[serde(default)]
    pub description: Option<String>,
}

/// Structured analysis section emitted by a service.
/// Supports both nested `subsections` (tree form) and flat pre-order `depth` representation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResultSection {
    pub title_text: String,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub body_format: BodyFormat,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_config: Option<serde_json::Value>,
    #[serde(default = "default_classification")]
    pub classification: String,
    #[serde(default)]
    pub depth: u32,
    #[serde(default)]
    pub heuristic: Option<SectionHeuristic>,
    #[serde(default)]
    pub tags: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub safelisted_tags: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub auto_collapse: bool,
    #[serde(default)]
    pub promote_to: Option<String>,
    #[serde(default)]
    pub subsections: Vec<ResultSection>,
}

impl ResultSection {
    /// Create a new text section with default classification.
    pub fn new(title_text: impl Into<String>) -> Self {
        Self {
            title_text: title_text.into(),
            body: None,
            body_format: BodyFormat::Text,
            body_config: None,
            classification: default_classification(),
            depth: 0,
            heuristic: None,
            tags: BTreeMap::new(),
            safelisted_tags: BTreeMap::new(),
            auto_collapse: false,
            promote_to: None,
            subsections: Vec::new(),
        }
    }

    /// Add a tag value under `tag_type`, deduplicating values.
    pub fn add_tag(&mut self, tag_type: impl Into<String>, value: impl Into<String>) {
        let vals = self.tags.entry(tag_type.into()).or_default();
        let v = value.into();
        if !vals.contains(&v) {
            vals.push(v);
        }
    }

    /// Recursively sum heuristic scores across this section and all subsections.
    pub fn total_score(&self) -> i32 {
        let own = self.heuristic.as_ref().map(|h| h.score).unwrap_or(0);
        let sub: i32 = self
            .subsections
            .iter()
            .map(ResultSection::total_score)
            .sum();
        own.saturating_add(sub)
    }

    /// Flatten this section and its subsections into pre-order DFS entries with updated `depth`.
    pub fn flatten_into(&self, depth: u32, out: &mut Vec<ResultSection>) {
        let mut flat = self.clone();
        flat.depth = depth;
        flat.subsections = Vec::new();
        out.push(flat);
        for sub in &self.subsections {
            sub.flatten_into(depth + 1, out);
        }
    }
}

/// Extracted or supplementary file emitted by a service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedFile {
    pub name: String,
    pub sha256: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_classification")]
    pub classification: String,
    #[serde(default)]
    pub is_section_image: bool,
    #[serde(default = "default_parent_relation")]
    pub parent_relation: String,
}

fn default_parent_relation() -> String {
    "EXTRACTED".to_string()
}

/// Complete analysis result produced by a service for a single file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnalysisResult {
    pub key: String,
    pub sha256: String,
    pub service_name: String,
    pub service_version: String,
    #[serde(default)]
    pub service_tool_version: Option<String>,
    #[serde(default = "default_classification")]
    pub classification: String,
    pub created: DateTime<Utc>,
    #[serde(default)]
    pub expiry_ts: Option<DateTime<Utc>>,
    #[serde(default)]
    pub score: i32,
    #[serde(default)]
    pub sections: Vec<ResultSection>,
    #[serde(default)]
    pub extracted: Vec<ExtractedFile>,
    #[serde(default)]
    pub supplementary: Vec<ExtractedFile>,
    #[serde(default)]
    pub drop_file: bool,
    #[serde(default)]
    pub temp_submission_data: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub partial: bool,
    #[serde(default)]
    pub service_context: Option<String>,
}

impl AnalysisResult {
    /// Returns true if the result contains no findings, no files, zero score, and is not partial.
    pub fn is_empty(&self) -> bool {
        self.sections.is_empty()
            && self.extracted.is_empty()
            && self.supplementary.is_empty()
            && self.score == 0
            && !self.partial
    }
}

/// Assemblyline-compatible service error categories with canonical numeric codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorType {
    Unknown,
    #[default]
    Exception,
    MaxDepthReached,
    MaxFilesReached,
    MaxRetryReached,
    ServiceBusy,
    ServiceDown,
    TaskPreempted,
}

impl ErrorType {
    /// Canonical Assemblyline numeric error code used in error cache keys.
    pub fn code(&self) -> u32 {
        match self {
            ErrorType::Unknown => 0,
            ErrorType::Exception => 1,
            ErrorType::MaxDepthReached => 10,
            ErrorType::MaxFilesReached => 11,
            ErrorType::MaxRetryReached => 12,
            ErrorType::ServiceBusy => 20,
            ErrorType::ServiceDown => 21,
            ErrorType::TaskPreempted => 30,
        }
    }
}

/// Service execution error document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisError {
    pub key: String,
    pub sha256: String,
    pub service_name: String,
    pub service_version: String,
    pub created: DateTime<Utc>,
    #[serde(default)]
    pub error_type: ErrorType,
    pub message: String,
    #[serde(default)]
    pub recoverable: bool,
    #[serde(default = "default_classification")]
    pub classification: String,
}
