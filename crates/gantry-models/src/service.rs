use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::common::default_classification;
use crate::detection::Heuristic;

/// Ordered pipeline execution stages for analysis services.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ServiceStage {
    Filter,
    Extract,
    #[default]
    Core,
    Secondary,
    Post,
}

impl ServiceStage {
    /// All stages in execution order.
    pub const ALL: [ServiceStage; 5] = [
        ServiceStage::Filter,
        ServiceStage::Extract,
        ServiceStage::Core,
        ServiceStage::Secondary,
        ServiceStage::Post,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            ServiceStage::Filter => "FILTER",
            ServiceStage::Extract => "EXTRACT",
            ServiceStage::Core => "CORE",
            ServiceStage::Secondary => "SECONDARY",
            ServiceStage::Post => "POST",
        }
    }
}

/// Allowed parameter types for per-submission service parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ServiceParamType {
    #[default]
    Str,
    Int,
    Bool,
    List,
}

/// User-overridable submission parameter declared by a service.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServiceParam {
    pub name: String,
    #[serde(rename = "type", alias = "param_type", default)]
    pub param_type: ServiceParamType,
    #[serde(default)]
    pub default: serde_json::Value,
    #[serde(default)]
    pub value: serde_json::Value,
    #[serde(default)]
    pub list: Vec<serde_json::Value>,
    #[serde(default)]
    pub hide: bool,
}

/// Runtime execution metrics for a service.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct ServiceStats {
    #[serde(default)]
    pub runs: u64,
    #[serde(default)]
    pub errors: u64,
    #[serde(default)]
    pub avg_ms: f64,
    #[serde(default)]
    pub last_run: Option<DateTime<Utc>>,
}

/// Service specification and runtime configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServiceSpec {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_category")]
    pub category: String,
    #[serde(default)]
    pub stage: ServiceStage,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub is_external: bool,
    #[serde(default = "default_accepts")]
    pub accepts: String,
    #[serde(default)]
    pub rejects: Option<String>,
    #[serde(default = "default_timeout")]
    pub timeout: u64,
    #[serde(default)]
    pub disable_cache: bool,
    #[serde(default = "default_classification")]
    pub default_result_classification: String,
    #[serde(default)]
    pub submission_params: Vec<ServiceParam>,
    #[serde(default)]
    pub config: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub heuristics: Vec<Heuristic>,
    #[serde(default)]
    pub stats: ServiceStats,
}

/// Alias for `ServiceSpec` when referenced as runtime service configuration.
pub type ServiceConfig = ServiceSpec;

fn default_category() -> String {
    "Static Analysis".to_string()
}

fn default_true() -> bool {
    true
}

fn default_accepts() -> String {
    ".*".to_string()
}

fn default_timeout() -> u64 {
    60
}
