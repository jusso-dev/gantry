use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::common::default_classification;

/// Maximum number of distinct tag values retained per `(section, tag_type)`.
pub const MAX_TAGS_PER_TYPE: usize = 256;
/// Maximum number of distinct tag types retained per section.
pub const MAX_TAG_TYPES_PER_SECTION: usize = 128;
/// Maximum byte length of a tag key.
pub const MAX_TAG_KEY_LEN: usize = 256;
/// Maximum byte length of a tag value.
pub const MAX_TAG_VALUE_LEN: usize = 4096;
/// Maximum relative nesting depth traversed by `ResultSection::flatten_into`.
pub const MAX_SECTION_FLATTEN_DEPTH: u32 = 32;
/// Maximum total flattened sections emitted into `out` by `ResultSection::flatten_into`.
pub const MAX_FLATTENED_SECTIONS: usize = 4096;

fn truncate_utf8(s: &mut String, max_bytes: usize) {
    if s.len() <= max_bytes {
        return;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
}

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
    /// The ID of the signature that matched, if it was one of Gantry's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_id: Option<String>,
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

    /// Add a tag value under `tag_type`, bounding tag counts/lengths and deduplicating in O(log N).
    pub fn add_tag(&mut self, tag_type: impl Into<String>, value: impl Into<String>) {
        let mut key = tag_type.into();
        truncate_utf8(&mut key, MAX_TAG_KEY_LEN);
        if !self.tags.contains_key(&key) && self.tags.len() >= MAX_TAG_TYPES_PER_SECTION {
            return;
        }
        let vals = self.tags.entry(key).or_default();
        if vals.len() >= MAX_TAGS_PER_TYPE {
            return;
        }
        let mut v = value.into();
        truncate_utf8(&mut v, MAX_TAG_VALUE_LEN);
        if let Err(idx) = vals.binary_search(&v) {
            vals.insert(idx, v);
        }
    }

    /// Iteratively sum heuristic scores across this section and all subsections using saturating arithmetic.
    pub fn total_score(&self) -> i32 {
        let mut total: i32 = 0;
        let mut stack: Vec<&ResultSection> = vec![self];
        while let Some(sec) = stack.pop() {
            if let Some(h) = &sec.heuristic {
                total = total.saturating_add(h.score);
            }
            for sub in sec.subsections.iter().rev() {
                stack.push(sub);
            }
        }
        total
    }

    /// Iteratively flatten this section and its subsections into pre-order DFS entries with
    /// updated `depth`, cloning only non-recursive fields and enforcing depth/count caps.
    pub fn flatten_into(&self, depth: u32, out: &mut Vec<ResultSection>) {
        let max_depth = depth.saturating_add(MAX_SECTION_FLATTEN_DEPTH);
        let mut stack: Vec<(&ResultSection, u32)> = vec![(self, depth)];
        while let Some((sec, cur_depth)) = stack.pop() {
            if out.len() >= MAX_FLATTENED_SECTIONS {
                break;
            }
            out.push(ResultSection {
                title_text: sec.title_text.clone(),
                body: sec.body.clone(),
                body_format: sec.body_format,
                body_config: sec.body_config.clone(),
                classification: sec.classification.clone(),
                depth: cur_depth,
                heuristic: sec.heuristic.clone(),
                tags: sec.tags.clone(),
                safelisted_tags: sec.safelisted_tags.clone(),
                auto_collapse: sec.auto_collapse,
                promote_to: sec.promote_to.clone(),
                subsections: Vec::new(),
            });
            if cur_depth < max_depth {
                let next_depth = cur_depth.saturating_add(1);
                for sub in sec.subsections.iter().rev() {
                    stack.push((sub, next_depth));
                }
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn make_heuristic(score: i32) -> SectionHeuristic {
        SectionHeuristic {
            heur_id: "TEST-1".to_string(),
            name: "test".to_string(),
            score,
            signatures: BTreeMap::new(),
            attack_ids: Vec::new(),
            description: None,
            signature_id: None,
        }
    }

    #[test]
    fn total_score_saturates_and_handles_deep_trees() {
        let mut root = ResultSection::new("root");
        let mut c1 = ResultSection::new("c1");
        c1.heuristic = Some(make_heuristic(1_500_000_000));
        let mut c2 = ResultSection::new("c2");
        c2.heuristic = Some(make_heuristic(1_500_000_000));
        root.subsections.push(c1);
        root.subsections.push(c2);
        assert_eq!(root.total_score(), i32::MAX);

        // Deep chain (256 levels) must not overflow stack
        let mut deep = ResultSection::new("leaf");
        deep.heuristic = Some(make_heuristic(1));
        for i in 0..256 {
            let mut parent = ResultSection::new(format!("lvl-{i}"));
            parent.heuristic = Some(make_heuristic(1));
            parent.subsections.push(deep);
            deep = parent;
        }
        assert_eq!(deep.total_score(), 257);
    }

    #[test]
    fn flatten_into_preserves_preorder_and_enforces_depth_cap() {
        let mut leaf = ResultSection::new("deep-leaf");
        for i in (0..64).rev() {
            let mut node = ResultSection::new(format!("node-{i}"));
            node.subsections.push(leaf);
            leaf = node;
        }

        let mut flat = Vec::new();
        leaf.flatten_into(0, &mut flat);
        assert_eq!(flat.len(), (MAX_SECTION_FLATTEN_DEPTH + 1) as usize);
        assert_eq!(flat[0].title_text, "node-0");
        assert_eq!(flat[0].depth, 0);
        assert!(flat.iter().all(|s| s.subsections.is_empty()));
        assert_eq!(flat.last().unwrap().depth, MAX_SECTION_FLATTEN_DEPTH);
    }

    #[test]
    fn add_tag_deduplicates_bounds_count_and_truncates_values() {
        let mut sec = ResultSection::new("tags");
        for i in 0..(MAX_TAGS_PER_TYPE + 100) {
            sec.add_tag("network.static.ip", format!("10.0.{}.{}", i / 256, i % 256));
        }
        // Duplicate insertion is ignored
        sec.add_tag("network.static.ip", "10.0.0.0");
        let vals = sec.tags.get("network.static.ip").unwrap();
        assert_eq!(vals.len(), MAX_TAGS_PER_TYPE);

        // Oversized value is truncated cleanly at UTF-8 boundary
        let big = "é".repeat(MAX_TAG_VALUE_LEN);
        sec.add_tag("file.string", big);
        let trunc = &sec.tags.get("file.string").unwrap()[0];
        assert!(trunc.len() <= MAX_TAG_VALUE_LEN);
        assert!(!trunc.is_empty());
    }
}
