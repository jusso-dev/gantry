use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::common::{default_classification, Verdict};

/// File identity metadata in an Assemblyline Result Ontology record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OntologyFile {
    pub sha256: String,
    #[serde(default)]
    pub sha1: String,
    #[serde(default)]
    pub md5: String,
    #[serde(default)]
    pub size: u64,
    #[serde(rename = "type", alias = "file_type", default)]
    pub file_type: String,
    #[serde(default)]
    pub names: Vec<String>,
}

/// Submission metadata in an Ontology record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OntologySubmission {
    pub sid: String,
    #[serde(default)]
    pub date: Option<DateTime<Utc>>,
    #[serde(default)]
    pub source_system: Option<String>,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

/// Service metadata in an Ontology record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OntologyService {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub tool_version: Option<String>,
}

/// Process observation inside an Ontology record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OntologyProcess {
    pub pid: u32,
    #[serde(default)]
    pub ppid: Option<u32>,
    pub image: String,
    #[serde(default)]
    pub command_line: Option<String>,
    #[serde(default)]
    pub timestamp: Option<DateTime<Utc>>,
    #[serde(default)]
    pub guid: Option<String>,
}

/// Network observation inside an Ontology record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OntologyNetwork {
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub src_ip: Option<String>,
    #[serde(default)]
    pub src_port: Option<u16>,
    #[serde(default)]
    pub dest_ip: Option<String>,
    #[serde(default)]
    pub dest_port: Option<u16>,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub uri: Option<String>,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub timestamp: Option<DateTime<Utc>>,
}

/// Heuristic entry inside an Ontology record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OntologyHeuristic {
    pub heur_id: String,
    pub name: String,
    pub score: i32,
    #[serde(default)]
    pub attack_ids: Vec<String>,
    #[serde(default)]
    pub signatures: BTreeMap<String, u32>,
}

/// Summary score/verdict block inside an Ontology record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct OntologyResults {
    #[serde(default)]
    pub score: i32,
    #[serde(default)]
    pub verdict: Verdict,
    #[serde(default)]
    pub sections_count: usize,
}

/// Structured Assemblyline Result Ontology record (`GET /api/v4/ontology/submission/{sid}/`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OntologyRecord {
    #[serde(default = "default_odm_type")]
    pub odm_type: String,
    #[serde(default = "default_odm_version")]
    pub odm_version: String,
    #[serde(default = "default_classification")]
    pub classification: String,
    pub file: OntologyFile,
    pub submission: OntologySubmission,
    pub service: OntologyService,
    #[serde(default)]
    pub results: OntologyResults,
    #[serde(default)]
    pub heuristics: Vec<OntologyHeuristic>,
    #[serde(default)]
    pub tags: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub processes: Vec<OntologyProcess>,
    #[serde(default)]
    pub network: Vec<OntologyNetwork>,
}

fn default_odm_type() -> String {
    "Assemblyline Result Ontology".to_string()
}

fn default_odm_version() -> String {
    "1.14".to_string()
}
