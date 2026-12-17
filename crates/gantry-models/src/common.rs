use std::collections::BTreeMap;
use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::lists::{ListHashes, TagEntry};

/// Default server version reported in API envelopes.
pub const API_SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Default classification string used when unspecified.
pub const DEFAULT_CLASSIFICATION: &str = "TLP:CLEAR";

pub(crate) fn default_classification() -> String {
    DEFAULT_CLASSIFICATION.to_string()
}

/// 5-tier malware analysis verdict derived from numeric score.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Safe,
    #[default]
    Info,
    Suspicious,
    Malicious,
    HighlyMalicious,
}

impl Verdict {
    /// Compute verdict from numeric score matching `docs/api-contract.md`:
    /// - `score < 0`: `Safe`
    /// - `0 <= score < 100`: `Info`
    /// - `100 <= score < 500`: `Suspicious`
    /// - `500 <= score < 1000`: `Malicious`
    /// - `score >= 1000`: `HighlyMalicious`
    pub fn from_score(score: i32) -> Self {
        match score {
            ..0 => Verdict::Safe,
            0..100 => Verdict::Info,
            100..500 => Verdict::Suspicious,
            500..1000 => Verdict::Malicious,
            1000.. => Verdict::HighlyMalicious,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Verdict::Safe => "safe",
            Verdict::Info => "info",
            Verdict::Suspicious => "suspicious",
            Verdict::Malicious => "malicious",
            Verdict::HighlyMalicious => "highly_malicious",
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Standard Assemblyline v4 REST API response envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiEnvelope<T> {
    pub api_response: T,
    pub api_error_message: String,
    pub api_server_version: String,
    pub api_status_code: u16,
}

impl<T> ApiEnvelope<T> {
    /// Create a successful 200 OK envelope wrapping `data`.
    pub fn ok(data: T) -> Self {
        Self {
            api_response: data,
            api_error_message: String::new(),
            api_server_version: API_SERVER_VERSION.to_string(),
            api_status_code: 200,
        }
    }

    /// Create an envelope with a custom status code and payload.
    pub fn with_status(status_code: u16, data: T, error_message: impl Into<String>) -> Self {
        Self {
            api_response: data,
            api_error_message: error_message.into(),
            api_server_version: API_SERVER_VERSION.to_string(),
            api_status_code: status_code,
        }
    }
}

impl ApiEnvelope<serde_json::Value> {
    /// Create a standard error envelope with `null` `api_response`.
    pub fn error(status_code: u16, message: impl Into<String>) -> Self {
        Self {
            api_response: serde_json::Value::Null,
            api_error_message: message.into(),
            api_server_version: API_SERVER_VERSION.to_string(),
            api_status_code: status_code,
        }
    }
}

/// Paginated search/list response with optional facet counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchResult<T> {
    pub items: Vec<T>,
    pub total: u64,
    pub offset: u64,
    pub rows: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub facets: BTreeMap<String, BTreeMap<String, u64>>,
}

impl<T> Default for SearchResult<T> {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            total: 0,
            offset: 0,
            rows: 0,
            facets: BTreeMap::new(),
        }
    }
}

/// Aggregated hit/score statistics for heuristics and signatures.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct Stats {
    #[serde(default)]
    pub count: u64,
    #[serde(default)]
    pub min: i32,
    #[serde(default)]
    pub max: i32,
    #[serde(default)]
    pub avg: f64,
    #[serde(default)]
    pub sum: i64,
    #[serde(default)]
    pub first_hit: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_hit: Option<DateTime<Utc>>,
}

impl Stats {
    /// Record a new hit with `score` at `ts`.
    pub fn record_hit(&mut self, score: i32, ts: DateTime<Utc>) {
        if self.count == 0 {
            self.min = score;
            self.max = score;
            self.first_hit = Some(ts);
        } else {
            self.min = self.min.min(score);
            self.max = self.max.max(score);
        }
        self.count += 1;
        self.sum += i64::from(score);
        self.avg = self.sum as f64 / self.count as f64;
        self.last_hit = Some(ts);
    }
}

/// Deterministic Assemblyline-compatible result cache key:
/// `{sha256}.{service_name_sanitized}.v{service_version_sanitized}.c{params_hash}`
pub fn result_cache_key(
    sha256: &str,
    service_name: &str,
    service_version: &str,
    params_hash: &str,
) -> String {
    let sha = sha256.trim().to_ascii_lowercase();
    let svc = service_name.trim().replace('.', "_");
    let ver = service_version.trim().replace('.', "_");
    let ph = if params_hash.is_empty() {
        "0"
    } else {
        params_hash
    };
    format!("{sha}.{svc}.v{ver}.c{ph}")
}

/// Deterministic error key matching Assemblyline format:
/// `{sha256}.{service_name_sanitized}.v{service_version_sanitized}.c{params_hash}.e{error_code}`
pub fn error_cache_key(
    sha256: &str,
    service_name: &str,
    service_version: &str,
    params_hash: &str,
    error_code: u32,
) -> String {
    format!(
        "{}.e{}",
        result_cache_key(sha256, service_name, service_version, params_hash),
        error_code
    )
}

/// Compute a deterministic short hash of service parameters / tool version for `params_hash`.
pub fn hash_params(
    tool_version: Option<&str>,
    params: &BTreeMap<String, serde_json::Value>,
) -> String {
    let mut hasher = Sha256::new();
    if let Some(tv) = tool_version {
        hasher.update(tv.as_bytes());
    }
    hasher.update(b"|");
    // BTreeMap keys are deterministically sorted
    if let Ok(json) = serde_json::to_string(params) {
        hasher.update(json.as_bytes());
    }
    let digest = hasher.finalize();
    hex::encode(&digest[..8])
}

/// Deterministic Badlist / Safelist document ID matching Assemblyline rules:
/// - `entry_type == "file"`: first non-empty hash in precedence `sha256 > sha1 > md5 > tlsh > ssdeep`
/// - `entry_type == "tag"`: `sha256("{tag.type}: {tag.value}")`
/// - `entry_type == "signature"`: `sha256("signature: {sig_name}")`
pub fn list_entry_id(
    entry_type: &str,
    hashes: Option<&ListHashes>,
    tag: Option<&TagEntry>,
    signature: Option<&str>,
) -> String {
    match entry_type.to_ascii_lowercase().as_str() {
        "tag" => {
            if let Some(t) = tag {
                return sha256_hex(format!("{}: {}", t.tag_type, t.value).as_bytes());
            }
        }
        "signature" => {
            if let Some(sig) = signature {
                return sha256_hex(format!("signature: {}", sig).as_bytes());
            }
        }
        _ => {}
    }

    if let Some(h) = hashes {
        for candidate in [
            h.sha256.as_deref(),
            h.sha1.as_deref(),
            h.md5.as_deref(),
            h.tlsh.as_deref(),
            h.ssdeep.as_deref(),
        ] {
            if let Some(val) = candidate.filter(|s| !s.trim().is_empty()) {
                return val.trim().to_ascii_lowercase();
            }
        }
    }

    // Fallback: hash whatever was provided so ID is always deterministic
    let mut hasher = Sha256::new();
    hasher.update(entry_type.as_bytes());
    if let Some(t) = tag {
        hasher.update(t.tag_type.as_bytes());
        hasher.update(b": ");
        hasher.update(t.value.as_bytes());
    }
    if let Some(sig) = signature {
        hasher.update(b"signature: ");
        hasher.update(sig.as_bytes());
    }
    hex::encode(hasher.finalize())
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Generate a compact Base62 submission ID (Assemblyline `Sid` convention) from a UUIDv4.
pub fn generate_sid() -> String {
    const ALPHABET: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut n = Uuid::new_v4().as_u128();
    if n == 0 {
        return "0".to_string();
    }
    let mut buf = Vec::with_capacity(22);
    while n > 0 {
        buf.push(ALPHABET[(n % 62) as usize]);
        n /= 62;
    }
    buf.reverse();
    String::from_utf8(buf).expect("base62 alphabet is valid ASCII")
}
