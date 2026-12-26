use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::RwLock;
use std::time::Duration;

use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::Argon2;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use gantry_markings::{ClassificationEngine, Preset};
use gantry_models::{
    Alert, AlertPriority, AlertStatus, AnalysisError, AnalysisResult, ApiKeyRecord, BadlistEntry,
    CdrPolicy, DirectionalPolicy, DirectoryConfig, ErrorType, ExternalShare, FileInfo,
    GatekeeperProfile, Heuristic, ListEntryType, ListSource, OntologyRecord, ResultSection,
    SafelistEntry, SearchResult, ServiceSpec, Signature, SignatureStatus, SsoProviderConfig,
    Submission, SubmissionState, TransferConnector, TransferQuarantineItem, User, UserSettings,
    Workflow,
};
use r2d2::{Pool, PooledConnection};
use r2d2_sqlite::SqliteConnectionManager;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use rand::Rng;
use rusqlite::{params, OptionalExtension, ToSql};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::crypto::{encrypted_string_key_id, is_encrypted_string, AtRestCipher};
use crate::error::{StoreError, StoreResult};
use crate::query::{
    compile_ast, compile_sort, parse_query, FieldDef, FieldType, QueryAst, SqlValue, TableSchema,
};

/// Where a page of quarantined transfers ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantinePosition {
    created_at: String,
    id: String,
}

/// What became of a first sign-in through an identity provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SsoAccount {
    Created,
    /// The same person signed in at the same moment, or before.
    AlreadyLinked(String),
    /// Somebody else has, or had, the name.
    NameTaken,
}

/// Authenticated browser/API session record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    pub token: String,
    pub username: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    /// Whether a second factor was used to sign in, here or at the identity provider.
    pub second_factor: bool,
    /// The password was chosen by somebody else, and must be changed before anything else is done.
    /// Set when a session is read.
    pub password_change_due: bool,
}

/// Parent-child file relationship edge within a submission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmissionFileEdge {
    pub sid: String,
    pub sha256: String,
    pub parent_sha256: Option<String>,
    pub name: String,
    pub depth: u32,
    #[serde(default)]
    pub is_supplementary: bool,
    #[serde(default)]
    pub result_keys: Vec<String>,
}

/// Cross-collection hash lookup result (`GET /api/v4/hash_search/{hash}/`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HashSearchResult {
    pub hash: String,
    pub sha256: Option<String>,
    pub files: Vec<FileInfo>,
    pub badlist: Vec<BadlistEntry>,
    pub safelist: Vec<SafelistEntry>,
    pub submissions: Vec<Submission>,
}

/// Ranked label/signature counter item used in `AlertStatistics`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabelCount {
    pub label: String,
    pub count: u64,
}

/// Aggregated alert dashboard statistics (`GET /api/v4/alert/statistics/`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AlertStatistics {
    pub total: u64,
    pub by_status: BTreeMap<String, u64>,
    pub by_priority: BTreeMap<String, u64>,
    pub by_verdict: BTreeMap<String, u64>,
    pub top_labels: Vec<LabelCount>,
    pub top_signatures: Vec<LabelCount>,
}

/// Row counts per datastore table (`GET /api/v4/system/status/`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SystemCounts {
    pub submissions: u64,
    pub files: u64,
    pub results: u64,
    pub errors: u64,
    pub alerts: u64,
    pub workflows: u64,
    pub services: u64,
    pub heuristics: u64,
    pub signatures: u64,
    pub badlist: u64,
    pub safelist: u64,
    pub users: u64,
    pub sessions: u64,
    pub ontologies: u64,
}

/// Summary of expired rows purged by `Datastore::delete_expired`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ExpiryReport {
    pub submissions: u64,
    pub files: u64,
    pub results: u64,
    pub alerts: u64,
    pub badlist: u64,
    pub safelist: u64,
    pub sessions: u64,
    pub expired_file_sha256s: Vec<String>,
}

/// What went with a deleted submission.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeletedSubmission {
    /// Whether there was such a submission.
    pub existed: bool,
    /// Files, also unpacked ones, that nothing else uses. Their records are gone.
    pub deleted_files: Vec<String>,
    /// Files that another submission, a transfer, or a share still uses, or that are evidence.
    pub kept_files: Vec<String>,
}

/// Genesis `prev_hash` for the first entry in the tamper-evident `audit_log` hash chain.
pub const AUDIT_GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Compute the canonical SHA-256 hash chain digest for a single `audit_log` row.
/// Uses explicit length-prefixed framing so field contents cannot collide across boundaries.
pub fn compute_audit_entry_hash(
    prev_hash: &str,
    ts_rfc3339: &str,
    actor: &str,
    action: &str,
    target: &str,
    outcome: &str,
    detail_json: &str,
) -> String {
    let mut hasher = Sha256::new();
    for field in [
        prev_hash,
        ts_rfc3339,
        actor,
        action,
        target,
        outcome,
        detail_json,
    ] {
        hasher.update((field.len() as u64).to_be_bytes());
        hasher.update(field.as_bytes());
    }
    hex::encode(hasher.finalize())
}

/// Result returned by `Datastore::verify_audit_chain`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditChainVerification {
    pub valid: bool,
    pub total_entries: u64,
    pub verified_entries: u64,
    pub head_hash: String,
    #[serde(default)]
    pub first_broken_id: Option<i64>,
    #[serde(default)]
    pub error: Option<String>,
}

/// Persisted monotonic sequence state for a one-way data diode channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiodeChannelState {
    pub channel_id: String,
    pub direction: String,
    pub last_sequence: u64,
    pub duplicate_count: u64,
    pub missing_sequences: Vec<u64>,
    pub updated_at: DateTime<Utc>,
}

/// Outcome of recording an incoming high-side diode bundle sequence number.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiodeSequenceCheck {
    pub channel_id: String,
    pub sequence_number: u64,
    pub accepted: bool,
    pub duplicate: bool,
    pub previous_highest: u64,
    pub new_missing_sequences: Vec<u64>,
    pub outstanding_missing_sequences: Vec<u64>,
}

/// Append-only, hash-chained security audit log entry (`GET /api/v4/system/audit/`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditLogEntry {
    pub id: i64,
    pub ts: DateTime<Utc>,
    #[serde(default)]
    pub ts_raw: String,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub outcome: String,
    pub detail: serde_json::Value,
    #[serde(default)]
    pub detail_json_raw: String,
    #[serde(default)]
    pub prev_hash: String,
    #[serde(default)]
    pub entry_hash: String,
}

/// Persisted SIEM sink configuration record stored in `siem_sinks`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiemSinkRow {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub enabled: bool,
    pub config_json: String,
    pub updated_at: DateTime<Utc>,
}

/// Persisted Threat Intelligence Platform (OpenCTI / MISP / TAXII 2.1) connector record
/// stored in `tip_connectors` with `config_json` encrypted at rest when `AtRestCipher` is enabled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TipConnectorRow {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub enabled: bool,
    pub config_json: String,
    pub updated_at: DateTime<Utc>,
}

/// Stored Idempotency-Key response record (`idempotency_keys`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IdempotencyRecord {
    pub key: String,
    pub request_hash: String,
    pub status_code: u16,
    pub response_json: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// Stored TOTP MFA enrollment record (`user_mfa`). Never serialized directly to API clients.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserMfaRecord {
    pub username: String,
    pub secret_b32: String,
    pub enabled: bool,
    pub enrolled_at: Option<DateTime<Utc>>,
    pub last_used_step: Option<u64>,
    pub recovery_hashes: Vec<String>,
}

/// Single-use OIDC PKCE authorization state (`oidc_states`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcStateRecord {
    pub state_token: String,
    pub provider_id: String,
    pub code_verifier: String,
    pub expires_at: DateTime<Utc>,
}

/// Extended single-use OIDC PKCE authorization state including provider binding,
/// browser cookie binding, OIDC nonce, and redirect URI (`oidc_states`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcStateFull {
    pub state_token: String,
    pub provider_id: String,
    pub code_verifier: String,
    pub expires_at: DateTime<Utc>,
    pub provider_updated_at: Option<DateTime<Utc>>,
    pub browser_binding_hash: Option<String>,
    pub nonce: Option<String>,
    pub redirect_uri: Option<String>,
}

// ============================================================================
// Table Schemas for Lucene Query & Sort Compilation
// ============================================================================

pub static SUBMISSIONS_SCHEMA: TableSchema = TableSchema {
    index_name: "submission",
    table: "submissions",
    default_sort: "created DESC",
    fulltext_column: "data",
    fields: &[
        FieldDef {
            aliases: &["sid", "id"],
            column: "sid",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["state"],
            column: "state",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["max_score", "score"],
            column: "max_score",
            field_type: FieldType::Integer,
            sortable: true,
        },
        FieldDef {
            aliases: &["verdict"],
            column: "verdict",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["classification"],
            column: "classification",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["owner", "submitter", "params.submitter"],
            column: "owner",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["description", "params.description"],
            column: "description",
            field_type: FieldType::Substring,
            sortable: false,
        },
        FieldDef {
            aliases: &["created", "submitted", "times.submitted"],
            column: "created",
            field_type: FieldType::Date,
            sortable: true,
        },
        FieldDef {
            aliases: &["completed", "times.completed"],
            column: "completed",
            field_type: FieldType::Date,
            sortable: true,
        },
        FieldDef {
            aliases: &["expiry_ts"],
            column: "expiry_ts",
            field_type: FieldType::Date,
            sortable: true,
        },
        FieldDef {
            aliases: &["file_count"],
            column: "file_count",
            field_type: FieldType::Integer,
            sortable: true,
        },
    ],
};

pub static FILES_SCHEMA: TableSchema = TableSchema {
    index_name: "file",
    table: "files",
    default_sort: "seen_last DESC",
    fulltext_column: "data",
    fields: &[
        FieldDef {
            aliases: &["sha256", "id"],
            column: "sha256",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["sha1"],
            column: "sha1",
            field_type: FieldType::Keyword,
            sortable: false,
        },
        FieldDef {
            aliases: &["md5"],
            column: "md5",
            field_type: FieldType::Keyword,
            sortable: false,
        },
        FieldDef {
            aliases: &["ssdeep"],
            column: "ssdeep",
            field_type: FieldType::Substring,
            sortable: false,
        },
        FieldDef {
            aliases: &["type", "file_type"],
            column: "file_type",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["size"],
            column: "size",
            field_type: FieldType::Integer,
            sortable: true,
        },
        FieldDef {
            aliases: &["entropy"],
            column: "entropy",
            field_type: FieldType::Float,
            sortable: true,
        },
        FieldDef {
            aliases: &["classification"],
            column: "classification",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["seen_first", "seen.first"],
            column: "seen_first",
            field_type: FieldType::Date,
            sortable: true,
        },
        FieldDef {
            aliases: &["seen_last", "seen.last"],
            column: "seen_last",
            field_type: FieldType::Date,
            sortable: true,
        },
        FieldDef {
            aliases: &["seen_count", "seen.count"],
            column: "seen_count",
            field_type: FieldType::Integer,
            sortable: true,
        },
        FieldDef {
            aliases: &["expiry_ts"],
            column: "expiry_ts",
            field_type: FieldType::Date,
            sortable: true,
        },
    ],
};

pub static RESULTS_SCHEMA: TableSchema = TableSchema {
    index_name: "result",
    table: "results",
    default_sort: "created DESC",
    fulltext_column: "data",
    fields: &[
        FieldDef {
            aliases: &["key", "id"],
            column: "key",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["sha256"],
            column: "sha256",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["service_name", "service", "response.service_name"],
            column: "service_name",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["service_version", "version", "response.service_version"],
            column: "service_version",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["score", "result.score"],
            column: "score",
            field_type: FieldType::Integer,
            sortable: true,
        },
        FieldDef {
            aliases: &["classification"],
            column: "classification",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["created"],
            column: "created",
            field_type: FieldType::Date,
            sortable: true,
        },
        FieldDef {
            aliases: &["expiry_ts"],
            column: "expiry_ts",
            field_type: FieldType::Date,
            sortable: true,
        },
    ],
};

pub static ERRORS_SCHEMA: TableSchema = TableSchema {
    index_name: "error",
    table: "errors",
    default_sort: "created DESC",
    fulltext_column: "data",
    fields: &[
        FieldDef {
            aliases: &["key", "id"],
            column: "key",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["sha256"],
            column: "sha256",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["service_name", "service"],
            column: "service_name",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["error_type", "type"],
            column: "error_type",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["classification"],
            column: "classification",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["created"],
            column: "created",
            field_type: FieldType::Date,
            sortable: true,
        },
    ],
};

pub static ALERTS_SCHEMA: TableSchema = TableSchema {
    index_name: "alert",
    table: "alerts",
    default_sort: "reporting_ts DESC",
    fulltext_column: "data",
    fields: &[
        FieldDef {
            aliases: &["alert_id", "id"],
            column: "alert_id",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["sid"],
            column: "sid",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["sha256", "file.sha256"],
            column: "sha256",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["score", "al.score"],
            column: "score",
            field_type: FieldType::Integer,
            sortable: true,
        },
        FieldDef {
            aliases: &["verdict"],
            column: "verdict",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["priority"],
            column: "priority",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["status"],
            column: "status",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["owner"],
            column: "owner",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["classification"],
            column: "classification",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["reporting_ts"],
            column: "reporting_ts",
            field_type: FieldType::Date,
            sortable: true,
        },
        FieldDef {
            aliases: &["ts"],
            column: "ts",
            field_type: FieldType::Date,
            sortable: true,
        },
        FieldDef {
            aliases: &["expiry_ts"],
            column: "expiry_ts",
            field_type: FieldType::Date,
            sortable: true,
        },
        FieldDef {
            aliases: &["labels", "label", "labels_text"],
            column: "labels_text",
            field_type: FieldType::TokenList,
            sortable: false,
        },
    ],
};

pub static WORKFLOWS_SCHEMA: TableSchema = TableSchema {
    index_name: "workflow",
    table: "workflows",
    default_sort: "last_edit DESC",
    fulltext_column: "data",
    fields: &[
        FieldDef {
            aliases: &["workflow_id", "id"],
            column: "workflow_id",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["name"],
            column: "name",
            field_type: FieldType::Substring,
            sortable: true,
        },
        FieldDef {
            aliases: &["enabled"],
            column: "enabled",
            field_type: FieldType::Boolean,
            sortable: true,
        },
        FieldDef {
            aliases: &["priority"],
            column: "priority",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["status"],
            column: "status",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["classification"],
            column: "classification",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["hit_count"],
            column: "hit_count",
            field_type: FieldType::Integer,
            sortable: true,
        },
        FieldDef {
            aliases: &["last_edit"],
            column: "last_edit",
            field_type: FieldType::Date,
            sortable: true,
        },
    ],
};

pub static HEURISTICS_SCHEMA: TableSchema = TableSchema {
    index_name: "heuristic",
    table: "heuristics",
    default_sort: "heur_id ASC",
    fulltext_column: "data",
    fields: &[
        FieldDef {
            aliases: &["heur_id", "id"],
            column: "heur_id",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["service_name", "service"],
            column: "service_name",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["name"],
            column: "name",
            field_type: FieldType::Substring,
            sortable: true,
        },
        FieldDef {
            aliases: &["score"],
            column: "score",
            field_type: FieldType::Integer,
            sortable: true,
        },
        FieldDef {
            aliases: &["classification"],
            column: "classification",
            field_type: FieldType::Keyword,
            sortable: true,
        },
    ],
};

pub static SIGNATURES_SCHEMA: TableSchema = TableSchema {
    index_name: "signature",
    table: "signatures",
    default_sort: "last_modified DESC",
    fulltext_column: "data",
    fields: &[
        FieldDef {
            aliases: &["id"],
            column: "id",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["signature_id"],
            column: "signature_id",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["name"],
            column: "name",
            field_type: FieldType::Substring,
            sortable: true,
        },
        FieldDef {
            aliases: &["source"],
            column: "source",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["sig_type", "type"],
            column: "sig_type",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["status"],
            column: "status",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["classification"],
            column: "classification",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["last_modified"],
            column: "last_modified",
            field_type: FieldType::Date,
            sortable: true,
        },
    ],
};

pub static BADLIST_SCHEMA: TableSchema = TableSchema {
    index_name: "badlist",
    table: "badlist",
    default_sort: "updated DESC",
    fulltext_column: "data",
    fields: &[
        FieldDef {
            aliases: &["id"],
            column: "id",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["entry_type", "type"],
            column: "entry_type",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["hash_sha256", "sha256", "hashes.sha256"],
            column: "hash_sha256",
            field_type: FieldType::Keyword,
            sortable: false,
        },
        FieldDef {
            aliases: &["hash_sha1", "sha1", "hashes.sha1"],
            column: "hash_sha1",
            field_type: FieldType::Keyword,
            sortable: false,
        },
        FieldDef {
            aliases: &["hash_md5", "md5", "hashes.md5"],
            column: "hash_md5",
            field_type: FieldType::Keyword,
            sortable: false,
        },
        FieldDef {
            aliases: &["tag_type", "tag.type"],
            column: "tag_type",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["tag_value", "tag.value"],
            column: "tag_value",
            field_type: FieldType::Substring,
            sortable: false,
        },
        FieldDef {
            aliases: &["enabled"],
            column: "enabled",
            field_type: FieldType::Boolean,
            sortable: true,
        },
        FieldDef {
            aliases: &["classification"],
            column: "classification",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["updated"],
            column: "updated",
            field_type: FieldType::Date,
            sortable: true,
        },
        FieldDef {
            aliases: &["expiry_ts"],
            column: "expiry_ts",
            field_type: FieldType::Date,
            sortable: true,
        },
    ],
};

pub static SAFELIST_SCHEMA: TableSchema = TableSchema {
    index_name: "safelist",
    table: "safelist",
    default_sort: "updated DESC",
    fulltext_column: "data",
    fields: &[
        FieldDef {
            aliases: &["id"],
            column: "id",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["entry_type", "type"],
            column: "entry_type",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["hash_sha256", "sha256", "hashes.sha256"],
            column: "hash_sha256",
            field_type: FieldType::Keyword,
            sortable: false,
        },
        FieldDef {
            aliases: &["hash_sha1", "sha1", "hashes.sha1"],
            column: "hash_sha1",
            field_type: FieldType::Keyword,
            sortable: false,
        },
        FieldDef {
            aliases: &["hash_md5", "md5", "hashes.md5"],
            column: "hash_md5",
            field_type: FieldType::Keyword,
            sortable: false,
        },
        FieldDef {
            aliases: &["tag_type", "tag.type"],
            column: "tag_type",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["tag_value", "tag.value"],
            column: "tag_value",
            field_type: FieldType::Substring,
            sortable: false,
        },
        FieldDef {
            aliases: &["sig_name", "signature.name"],
            column: "sig_name",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["enabled"],
            column: "enabled",
            field_type: FieldType::Boolean,
            sortable: true,
        },
        FieldDef {
            aliases: &["classification"],
            column: "classification",
            field_type: FieldType::Keyword,
            sortable: true,
        },
        FieldDef {
            aliases: &["updated"],
            column: "updated",
            field_type: FieldType::Date,
            sortable: true,
        },
        FieldDef {
            aliases: &["expiry_ts"],
            column: "expiry_ts",
            field_type: FieldType::Date,
            sortable: true,
        },
    ],
};

static ALL_SCHEMAS: [&TableSchema; 10] = [
    &SUBMISSIONS_SCHEMA,
    &FILES_SCHEMA,
    &RESULTS_SCHEMA,
    &ERRORS_SCHEMA,
    &ALERTS_SCHEMA,
    &WORKFLOWS_SCHEMA,
    &HEURISTICS_SCHEMA,
    &SIGNATURES_SCHEMA,
    &BADLIST_SCHEMA,
    &SAFELIST_SCHEMA,
];

/// All searchable index schemas keyed by canonical index name.
pub fn all_schemas() -> &'static [&'static TableSchema] {
    &ALL_SCHEMAS
}

/// Resolve an index name (singular or plural) to its `TableSchema`.
pub fn schema_for_index(index: &str) -> Option<&'static TableSchema> {
    match index.trim().to_ascii_lowercase().as_str() {
        "submission" | "submissions" => Some(&SUBMISSIONS_SCHEMA),
        "file" | "files" => Some(&FILES_SCHEMA),
        "result" | "results" => Some(&RESULTS_SCHEMA),
        "error" | "errors" => Some(&ERRORS_SCHEMA),
        "alert" | "alerts" => Some(&ALERTS_SCHEMA),
        "workflow" | "workflows" => Some(&WORKFLOWS_SCHEMA),
        "heuristic" | "heuristics" => Some(&HEURISTICS_SCHEMA),
        "signature" | "signatures" => Some(&SIGNATURES_SCHEMA),
        "badlist" => Some(&BADLIST_SCHEMA),
        "safelist" => Some(&SAFELIST_SCHEMA),
        _ => None,
    }
}

/// Export searchable field schemas for `GET /api/v4/search/fields/`.
pub fn search_fields_metadata() -> BTreeMap<String, Vec<serde_json::Value>> {
    let mut map = BTreeMap::new();
    for schema in all_schemas() {
        let fields = schema
            .fields
            .iter()
            .map(|f| {
                let kind = match f.field_type {
                    FieldType::Keyword => "keyword",
                    FieldType::Substring => "text",
                    FieldType::TokenList => "list",
                    FieldType::Integer => "integer",
                    FieldType::Float => "float",
                    FieldType::Boolean => "boolean",
                    FieldType::Date => "date",
                };
                serde_json::json!({
                    "name": f.aliases.first().copied().unwrap_or(f.column),
                    "column": f.column,
                    "aliases": f.aliases,
                    "type": kind,
                    "sortable": f.sortable,
                })
            })
            .collect();
        map.insert(schema.index_name.to_string(), fields);
    }
    map
}

// ============================================================================
// Password & API Key Cryptography Helpers
// ============================================================================

/// Hash a plaintext password using Argon2id with a random cryptographic salt.
pub fn hash_password(password: &str) -> StoreResult<String> {
    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|h| h.to_string())
        .map_err(|e| StoreError::Crypto(format!("argon2 hash failed: {e}")))
}

/// Verify a plaintext password against a stored Argon2 PHC hash string.
pub fn verify_password(password: &str, phc_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// Compute a deterministic SHA-256 hex digest for API key storage & lookup.
pub fn hash_api_key(raw_key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw_key.as_bytes());
    hex::encode(hasher.finalize())
}

fn verify_api_key(raw_key: &str, stored_hash: &str) -> bool {
    if stored_hash.is_empty() {
        return false;
    }
    if stored_hash.starts_with("$argon2") {
        return verify_password(raw_key, stored_hash);
    }
    let candidate = hash_api_key(raw_key);
    constant_time_eq(
        candidate.as_bytes(),
        stored_hash.to_ascii_lowercase().as_bytes(),
    )
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn generate_session_token() -> String {
    let mut bytes = [0u8; 32];
    UnwrapErr(SysRng).fill_bytes(&mut bytes);
    hex::encode(bytes)
}

// ============================================================================
// Datastore Implementation
// ============================================================================

/// Persisted SIEM dead-letter queue entry for zero-data-loss replay after collector outages.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiemDlqEntry {
    pub id: i64,
    pub sink_id: String,
    pub event_id: String,
    pub event_type: String,
    pub event_json: String,
    pub attempts: u32,
    pub last_error: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Pooled SQLite datastore for all Gantry collections, tree edges, sessions, and search.
pub struct Datastore {
    pool: Pool<SqliteConnectionManager>,
    cipher: Option<AtRestCipher>,
    audit_listener: RwLock<Option<AuditListener>>,
    audit_write_failures: AtomicU64,
    /// The newest audit entry could not be written.
    audit_broken: AtomicBool,
}

type AuditListener = Box<dyn Fn(&AuditLogEntry) + Send + Sync>;

/// People who use single sign-on have no password of their own to change.
const PASSWORD_CHANGE_DUE: &str =
    "(EXISTS (SELECT 1 FROM password_changes_due due WHERE due.username = account.username)
      AND NOT EXISTS (SELECT 1 FROM oidc_identities sso WHERE sso.username = account.username))";

impl Datastore {
    /// Open (or create) a file-backed SQLite database in WAL mode with `busy_timeout = 5000ms`
    /// and `foreign_keys = ON`, running idempotent schema migrations.
    pub fn open(path: impl AsRef<Path>) -> StoreResult<Self> {
        Self::open_with_cipher(path, None)
    }

    /// Open (or create) a file-backed SQLite database with optional AES-256-GCM at-rest
    /// encryption for sensitive credential columns (`user_mfa`, `siem_sinks`, `sso_providers`).
    pub fn open_with_cipher(
        path: impl AsRef<Path>,
        cipher: Option<AtRestCipher>,
    ) -> StoreResult<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
                restrict_dir_mode_0700(parent);
            }
        }
        // Switch a new database to WAL on one connection first. The change needs an exclusive lock
        // and ignores `busy_timeout`, so pool connections doing it together fail with "locked".
        rusqlite::Connection::open(path)?.pragma_update_and_check(
            None,
            "journal_mode",
            "WAL",
            |_| Ok(()),
        )?;
        let manager = SqliteConnectionManager::file(path).with_init(|conn| {
            conn.execute_batch(
                "PRAGMA busy_timeout = 5000;
                 PRAGMA journal_mode = WAL;
                 PRAGMA synchronous = NORMAL;
                 -- Overwrite what is deleted, so that it is not left in the free parts of the file.
                 PRAGMA secure_delete = ON;
                 PRAGMA foreign_keys = ON;
                 PRAGMA temp_store = MEMORY;",
            )
        });
        let pool = Pool::builder()
            .max_size(16)
            // The others are opened when they are needed. All at once they wait for each other to
            // set up a new file, which took too long on a busy machine.
            .min_idle(Some(1))
            .connection_timeout(Duration::from_secs(10))
            .build(manager)?;
        restrict_sqlite_files_0600(path);
        let store = Self {
            pool,
            cipher,
            audit_listener: RwLock::default(),
            audit_write_failures: AtomicU64::new(0),
            audit_broken: AtomicBool::new(false),
        };
        store.run_migrations()?;
        restrict_sqlite_files_0600(path);
        Ok(store)
    }

    /// Returns `true` when application-level AES-256-GCM encryption at rest is enabled.
    pub fn is_encrypted(&self) -> bool {
        self.cipher.is_some()
    }

    /// Returns the active at-rest encryption key fingerprint if enabled.
    pub fn encryption_key_id(&self) -> Option<&str> {
        self.cipher.as_ref().map(AtRestCipher::key_id)
    }

    fn encrypt_secret_col(&self, aad: &str, plaintext: &str) -> StoreResult<String> {
        if let Some(ref cipher) = self.cipher {
            cipher.encrypt_string(aad, plaintext)
        } else {
            Ok(plaintext.to_string())
        }
    }

    fn decrypt_secret_col(&self, aad: &str, stored: &str) -> StoreResult<String> {
        if is_encrypted_string(stored) {
            let Some(ref cipher) = self.cipher else {
                return Err(StoreError::Crypto(format!(
                    "encrypted secret column ({aad}) cannot be read without master key"
                )));
            };
            cipher.decrypt_string(aad, stored)
        } else {
            Ok(stored.to_string())
        }
    }

    /// `document` as it is stored in `table`, with its secrets encrypted.
    fn seal_document(
        &self,
        table: &str,
        id: &str,
        document: &impl serde::Serialize,
    ) -> StoreResult<String> {
        let mut document = serde_json::to_value(document)?;
        if let Some(cipher) = &self.cipher {
            seal_secrets(cipher, table, id, &mut document)?;
        }
        Ok(document.to_string())
    }

    /// Read a document that `seal_document` made. A secret that cannot be read is left empty,
    /// because the rest of the document is still of use.
    fn open_document<T: serde::de::DeserializeOwned>(
        &self,
        table: &str,
        id: &str,
        stored: &str,
    ) -> StoreResult<T> {
        let mut document = serde_json::from_str(stored)?;
        for secret in secrets_in(table, &mut document) {
            let text = secret.as_str().unwrap_or_default();
            if is_encrypted_string(text) {
                let context = format!("{table}:{id}");
                let opened = self.decrypt_secret_col(&context, text);
                *secret = opened
                    .inspect_err(|err| tracing::warn!("a secret of {context} is lost: {err}"))
                    .unwrap_or_default()
                    .into();
            }
        }
        Ok(serde_json::from_value(document)?)
    }

    /// Encrypt secrets that were stored before encryption was turned on, or by an older version.
    fn seal_all_documents(&self) -> StoreResult<()> {
        let Some(cipher) = &self.cipher else {
            return Ok(());
        };
        let changed = self.in_transaction(|tx| {
            change_documents(tx, |table, id, document| {
                seal_secrets(cipher, table, id, document)
            })
        })?;
        if changed > 0 {
            self.empty_write_ahead_log();
        }
        Ok(())
    }

    /// Open an in-memory SQLite database (pool size 1 so all queries share the same DB).
    pub fn in_memory() -> StoreResult<Self> {
        let manager = SqliteConnectionManager::memory().with_init(|conn| {
            conn.execute_batch(
                "PRAGMA foreign_keys = ON;
                 PRAGMA busy_timeout = 5000;",
            )
        });
        let pool = Pool::builder()
            .max_size(1)
            .connection_timeout(Duration::from_secs(10))
            .build(manager)?;
        let store = Self {
            pool,
            cipher: None,
            audit_listener: RwLock::default(),
            audit_write_failures: AtomicU64::new(0),
            audit_broken: AtomicBool::new(false),
        };
        store.run_migrations()?;
        Ok(store)
    }

    /// Copy the database at `from` to a new file, as it is at one moment, while it is in use.
    pub fn snapshot(from: impl AsRef<Path>, to: impl AsRef<Path>) -> StoreResult<()> {
        let conn = rusqlite::Connection::open_with_flags(
            from,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.busy_timeout(Duration::from_secs(30))?;
        let to = to.as_ref();
        conn.execute("VACUUM INTO ?1", params![to.to_string_lossy()])?;
        #[cfg(unix)]
        restrict_file_mode_0600(to);
        Ok(())
    }

    /// What SQLite finds wrong with the database file.
    pub fn integrity_problems(&self) -> StoreResult<Vec<String>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare("PRAGMA integrity_check(20)")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut problems = rows.collect::<Result<Vec<_>, _>>()?;
        problems.retain(|row| row != "ok");
        Ok(problems)
    }

    /// The digests of all files whose content should be stored, in order.
    pub fn stored_file_digests(&self) -> StoreResult<Vec<String>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare("SELECT sha256 FROM files ORDER BY sha256")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// A setting that the store keeps about itself.
    pub(crate) fn meta(&self, key: &str) -> StoreResult<Option<String>> {
        let query = "SELECT value FROM system_meta WHERE key = ?1";
        let conn = self.conn()?;
        Ok(conn.query_row(query, [key], |r| r.get(0)).optional()?)
    }

    pub(crate) fn set_meta(&self, key: &str, value: Option<&str>) -> StoreResult<()> {
        Self::write_meta(&*self.conn()?, key, value)
    }

    pub(crate) fn write_meta(
        conn: &rusqlite::Connection,
        key: &str,
        value: Option<&str>,
    ) -> StoreResult<()> {
        match value {
            Some(value) => conn.execute(
                "INSERT INTO system_meta (key, value, updated_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
                params![key, value, fmt_dt(Utc::now())],
            )?,
            None => conn.execute("DELETE FROM system_meta WHERE key = ?1", [key])?,
        };
        Ok(())
    }

    /// Make all changes of `work`, or none.
    pub(crate) fn in_transaction<T>(
        &self,
        work: impl FnOnce(&rusqlite::Transaction<'_>) -> StoreResult<T>,
    ) -> StoreResult<T> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let result = work(&tx)?;
        tx.commit()?;
        Ok(result)
    }

    /// The master key that encrypts the secrets and files, if they are encrypted.
    pub fn master_key_id(&self) -> StoreResult<Option<String>> {
        master_key_used(&*self.conn()?)
    }

    /// Open an existing SQLite database strictly read-only without running migrations
    /// (used by `--verify-audit-log` so verification can never alter or launder the chain).
    pub fn open_read_only(path: impl AsRef<Path>) -> StoreResult<Self> {
        let path = path.as_ref();
        if !path.exists() {
            return Err(StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("SQLite database not found at {}", path.display()),
            )));
        }
        let manager = SqliteConnectionManager::file(path)
            .with_flags(
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                    | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .with_init(|conn| {
                conn.execute_batch("PRAGMA busy_timeout = 5000; PRAGMA query_only = ON;")
            });
        let pool = Pool::builder()
            .max_size(4)
            .connection_timeout(std::time::Duration::from_secs(10))
            .build(manager)?;
        Ok(Self {
            pool,
            cipher: None,
            audit_listener: RwLock::default(),
            audit_write_failures: AtomicU64::new(0),
            audit_broken: AtomicBool::new(false),
        })
    }

    pub(crate) fn conn(&self) -> StoreResult<PooledConnection<SqliteConnectionManager>> {
        Ok(self.pool.get()?)
    }

    /// Execute idempotent schema migrations for all Gantry collections and indexes,
    /// backfill indexed `access_lvl` and `api_keys`, and seed built-in CDR policies.
    pub fn run_migrations(&self) -> StoreResult<()> {
        let mut conn = self.conn()?;
        conn.execute_batch(SCHEMA_SQL)?;
        conn.execute_batch(crate::storage_scans::TABLES)?;
        conn.execute_batch(crate::hunts::TABLES)?;
        conn.execute_batch(crate::looks::TABLES)?;
        conn.execute_batch(crate::drives::TABLES)?;
        migrate_access_lvl_columns(&mut conn)?;
        migrate_oidc_states_columns(&mut conn)?;
        migrate_sessions_last_active(&mut conn)?;
        migrate_sessions_second_factor(&mut conn)?;
        migrate_quarantine_cleaned_up(&conn)?;
        migrate_audit_log_hash_chain(&mut conn)?;
        migrate_diode_channel_directions(&mut conn)?;
        crate::look_back::prepare(&mut conn)?;
        // Invalidate any legacy unhashed session tokens that are not 64-char SHA-256 hex digests.
        conn.execute("DELETE FROM sessions WHERE length(token) != 64", [])?;
        backfill_api_keys_table(&mut conn)?;
        seed_default_cdr_policies_on_conn(&conn)?;
        seed_default_gatekeeper_profiles_on_conn(&conn)?;
        seed_default_directional_policies_on_conn(&conn)?;
        Ok(())
    }

    /// Lightweight database liveness probe executing `SELECT 1`.
    pub fn ping(&self) -> StoreResult<()> {
        let conn = self.conn()?;
        let _: i64 = conn.query_row("SELECT 1", [], |r| r.get(0))?;
        Ok(())
    }

    /// Return the persisted classification preset name recorded in `system_meta`, if any.
    pub fn get_classification_preset(&self) -> StoreResult<Option<String>> {
        let conn = self.conn()?;
        let val: Option<String> = conn
            .query_row(
                "SELECT value FROM system_meta WHERE key = 'classification_preset'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        Ok(val)
    }

    /// Remember which master key this data is encrypted with, and refuse to go on with another one
    /// or none. Going on would leave the old data unreadable and encrypt new data with a second key.
    ///
    /// `accept_new_key` is for when the old key is lost for good.
    pub fn verify_or_store_master_key(&self, accept_new_key: bool) -> StoreResult<()> {
        if let Some(new) = self.meta(crate::rekey::UNFINISHED)? {
            return Err(StoreError::Crypto(format!(
                "the change to master key '{new}' was interrupted. Run `gantry --change-master-key` \
                 again, with the file that has the new key"
            )));
        }
        let conn = self.conn()?;
        let used = master_key_used(&conn)?;
        let active = self.encryption_key_id();
        match (used.as_deref(), active) {
            (Some(used), Some(active)) if used == active => {}
            (Some(used), active) if !accept_new_key => {
                let given = match active {
                    Some(active) => format!("the key given now is '{active}'"),
                    None => "no key is given now".to_string(),
                };
                return Err(StoreError::Crypto(format!(
                    "this data is encrypted with master key '{used}', and {given}. {RESTORE_MASTER_KEY}"
                )));
            }
            _ => {}
        }
        if used.as_deref() != active {
            Self::write_meta(&conn, "master_key_id", Some(active.unwrap_or("")))?;
        }
        drop(conn);
        self.seal_all_documents()
    }

    /// Persist the active classification preset in `system_meta` on first initialization and
    /// refuse opening an existing datastore under a mismatched preset when classified rows exist.
    pub fn verify_or_store_classification_preset(&self, preset: &str) -> StoreResult<()> {
        // The same scheme can be written in several ways.
        let canonical = |name: &str| match Preset::from_name(name) {
            Some(preset) => preset.name().to_string(),
            None => name.trim().to_ascii_lowercase(),
        };
        let normalized = canonical(preset);
        if normalized.is_empty() {
            return Err(StoreError::InvalidKey(
                "classification preset name must not be empty".to_string(),
            ));
        }
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let existing: Option<String> = tx
            .query_row(
                "SELECT value FROM system_meta WHERE key = 'classification_preset'",
                [],
                |r| r.get(0),
            )
            .optional()?;

        if let Some(stored) = existing {
            if canonical(&stored) == normalized {
                tx.commit()?;
                return Ok(());
            }
            if has_any_classified_rows(&tx)? {
                return Err(StoreError::InvalidKey(format!(
                    "classification preset mismatch: datastore was initialized under '{stored}' and contains classified rows; refusing to open under '{normalized}'"
                )));
            }
            tx.execute(
                "UPDATE system_meta SET value = ?1, updated_at = ?2 WHERE key = 'classification_preset'",
                params![&normalized, fmt_dt(Utc::now())],
            )?;
            tx.commit()?;
            return Ok(());
        }

        // First initialization (or pre-metadata upgrade): if classified rows already exist
        // under a built-in preset, verify existing markings are valid under the requested preset.
        if matches!(normalized.as_str(), "tlp" | "au_pspf_ism") && has_any_classified_rows(&tx)? {
            let validator: &ClassificationEngine = if normalized == "au_pspf_ism" {
                Preset::AuPspfIsm.engine()
            } else {
                Preset::Tlp.engine()
            };
            for &table in CLASSIFIED_TABLES {
                let mut stmt =
                    tx.prepare(&format!("SELECT DISTINCT classification FROM {table}"))?;
                let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
                for c in rows {
                    let c12n = c?;
                    if !validator.is_valid(&c12n) {
                        return Err(StoreError::InvalidKey(format!(
                            "classification preset mismatch: table '{table}' contains marking '{c12n}' incompatible with preset '{normalized}'"
                        )));
                    }
                }
            }
        }

        tx.execute(
            "INSERT INTO system_meta (key, value, updated_at)
             VALUES ('classification_preset', ?1, ?2)",
            params![&normalized, fmt_dt(Utc::now())],
        )?;
        tx.commit()?;
        Ok(())
    }

    // ------------------------------------------------------------------------
    // Submissions
    // ------------------------------------------------------------------------

    pub fn put_submission(&self, submission: &Submission) -> StoreResult<()> {
        let conn = self.conn()?;
        let data = serde_json::to_string(submission)?;
        let access_lvl = default_access_lvl(&submission.classification);
        conn.execute(
            "INSERT INTO submissions (
                sid, state, max_score, verdict, classification, access_lvl, owner,
                description, created, completed, expiry_ts, file_count, data
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(sid) DO UPDATE SET
                state = excluded.state,
                max_score = excluded.max_score,
                verdict = excluded.verdict,
                classification = excluded.classification,
                access_lvl = excluded.access_lvl,
                owner = excluded.owner,
                description = excluded.description,
                created = excluded.created,
                completed = excluded.completed,
                expiry_ts = excluded.expiry_ts,
                file_count = excluded.file_count,
                data = excluded.data",
            params![
                submission.sid,
                submission_state_str(submission.state),
                submission.max_score,
                submission.verdict.as_str(),
                submission.classification,
                access_lvl,
                submission.params.submitter,
                submission.params.description,
                fmt_dt(submission.times.submitted),
                submission.times.completed.map(fmt_dt),
                submission.expiry_ts.map(fmt_dt),
                i64::from(submission.file_count),
                data,
            ],
        )?;
        Ok(())
    }

    /// Atomically update an existing submission row without resurrecting a deleted submission.
    /// Returns `Ok(true)` if the row existed and was updated, `Ok(false)` if missing.
    pub fn update_submission_if_exists(&self, submission: &Submission) -> StoreResult<bool> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let data = serde_json::to_string(submission)?;
        let access_lvl = default_access_lvl(&submission.classification);
        let changed = tx.execute(
            "UPDATE submissions SET
                state = ?1,
                max_score = ?2,
                verdict = ?3,
                classification = ?4,
                access_lvl = ?5,
                owner = ?6,
                description = ?7,
                created = ?8,
                completed = ?9,
                expiry_ts = ?10,
                file_count = ?11,
                data = ?12
             WHERE sid = ?13",
            params![
                submission_state_str(submission.state),
                submission.max_score,
                submission.verdict.as_str(),
                submission.classification,
                access_lvl,
                submission.params.submitter,
                submission.params.description,
                fmt_dt(submission.times.submitted),
                submission.times.completed.map(fmt_dt),
                submission.expiry_ts.map(fmt_dt),
                i64::from(submission.file_count),
                data,
                submission.sid,
            ],
        )?;
        tx.commit()?;
        Ok(changed > 0)
    }

    pub fn get_submission(&self, sid: &str) -> StoreResult<Option<Submission>> {
        let conn = self.conn()?;
        let data: Option<String> = conn
            .query_row(
                "SELECT data FROM submissions WHERE sid = ?1",
                params![sid],
                |row| row.get(0),
            )
            .optional()?;
        data.map(|d| Ok(serde_json::from_str(&d)?)).transpose()
    }

    /// Submissions accepted but never finished, oldest first.
    pub fn list_unfinished_submission_ids(&self) -> StoreResult<Vec<String>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT sid FROM submissions WHERE state = 'submitted' ORDER BY created ASC",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Delete a submission, its alerts, and all records of its files that nothing else uses.
    ///
    /// `root_files` are looked at as well as the files that the submission is known to have. With
    /// `keep_evidence`, all files are kept if the submission raised an alert. The caller deletes the
    /// content of `deleted_files`: see `Storage::delete_submission`.
    pub fn delete_submission(
        &self,
        sid: &str,
        root_files: &[String],
        keep_evidence: bool,
    ) -> StoreResult<DeletedSubmission> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let mut files: BTreeSet<String> = root_files
            .iter()
            .map(|sha256| sha256.trim().to_ascii_lowercase())
            .collect();
        {
            let mut stmt = tx.prepare("SELECT sha256 FROM submission_files WHERE sid = ?1")?;
            for sha256 in stmt.query_map(params![sid], |r| r.get::<_, String>(0))? {
                files.insert(sha256?);
            }
        }
        let is_evidence = keep_evidence
            && tx.query_row(
                "SELECT EXISTS (SELECT 1 FROM alerts WHERE sid = ?1)",
                params![sid],
                |r| r.get(0),
            )?;
        for table in ["submission_files", "ontologies", "alerts"] {
            tx.execute(&format!("DELETE FROM {table} WHERE sid = ?1"), params![sid])?;
        }
        let mut deleted = DeletedSubmission {
            existed: tx.execute("DELETE FROM submissions WHERE sid = ?1", params![sid])? > 0,
            ..Default::default()
        };
        let now = fmt_dt(Utc::now());
        for sha256 in files {
            let is_in_a_submission: bool = tx.query_row(
                "SELECT EXISTS (
                    SELECT 1 FROM submission_files f JOIN submissions s ON s.sid = f.sid
                    WHERE f.sha256 = ?1
                 )",
                params![&sha256],
                |r| r.get(0),
            )?;
            if is_evidence || is_in_a_submission || is_blob_handed_over_on_conn(&tx, &sha256, &now)?
            {
                deleted.kept_files.push(sha256);
                continue;
            }
            for table in ["files", "results", "errors"] {
                tx.execute(
                    &format!("DELETE FROM {table} WHERE sha256 = ?1"),
                    params![&sha256],
                )?;
            }
            deleted.deleted_files.push(sha256);
        }
        tx.commit()?;
        Ok(deleted)
    }

    /// Empty the write-ahead log, which still has what was deleted. Gives up if the database is busy,
    /// because the next clean-up tries again.
    pub fn empty_write_ahead_log(&self) {
        let Ok(conn) = self.conn() else {
            return;
        };
        let _ = conn.busy_timeout(Duration::from_millis(500));
        let _ = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
        let _ = conn.busy_timeout(Duration::from_secs(5));
    }

    pub fn search_submissions(
        &self,
        query: &str,
        offset: u64,
        rows: u64,
        sort: Option<&str>,
        user_classification: Option<&str>,
        markings: Option<&ClassificationEngine>,
    ) -> StoreResult<SearchResult<Submission>> {
        self.search_typed(
            &SUBMISSIONS_SCHEMA,
            query,
            offset,
            rows,
            sort,
            user_classification,
            markings,
        )
    }

    // ------------------------------------------------------------------------
    // Submission File Tree Edges
    // ------------------------------------------------------------------------

    pub fn upsert_submission_file_edge(&self, edge: &SubmissionFileEdge) -> StoreResult<()> {
        let conn = self.conn()?;
        let parent = edge
            .parent_sha256
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase();
        let sha256 = edge.sha256.to_ascii_lowercase();
        let result_keys_json = serde_json::to_string(&edge.result_keys)?;
        conn.execute(
            "INSERT INTO submission_files (
                sid, sha256, parent_sha256, name, depth, is_supplementary, result_keys_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(sid, sha256, parent_sha256, name) DO UPDATE SET
                depth = MIN(submission_files.depth, excluded.depth),
                is_supplementary = submission_files.is_supplementary AND excluded.is_supplementary,
                result_keys_json = excluded.result_keys_json",
            params![
                edge.sid,
                sha256,
                parent,
                edge.name,
                i64::from(edge.depth),
                if edge.is_supplementary { 1i64 } else { 0i64 },
                result_keys_json,
            ],
        )?;
        Ok(())
    }

    /// Append a result key to all edges matching `(sid, sha256)` (deduplicated).
    pub fn append_result_key_to_edge(
        &self,
        sid: &str,
        sha256: &str,
        result_key: &str,
    ) -> StoreResult<usize> {
        let mut conn = self.conn()?;
        let tx = conn.transaction()?;
        let sha_lower = sha256.to_ascii_lowercase();
        let existing: Vec<(String, String, String)> = {
            let mut stmt = tx.prepare(
                "SELECT parent_sha256, name, result_keys_json
                 FROM submission_files
                 WHERE sid = ?1 AND sha256 = ?2",
            )?;
            let rows = stmt.query_map(params![sid, sha_lower], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };

        let mut updated = 0;
        for (parent, name, keys_json) in existing {
            let mut keys: Vec<String> = serde_json::from_str(&keys_json).unwrap_or_default();
            if !keys.iter().any(|k| k == result_key) {
                keys.push(result_key.to_string());
                let new_json = serde_json::to_string(&keys)?;
                tx.execute(
                    "UPDATE submission_files
                     SET result_keys_json = ?1
                     WHERE sid = ?2 AND sha256 = ?3 AND parent_sha256 = ?4 AND name = ?5",
                    params![new_json, sid, sha_lower, parent, name],
                )?;
                updated += 1;
            }
        }
        tx.commit()?;
        Ok(updated)
    }

    pub fn get_submission_tree_edges(&self, sid: &str) -> StoreResult<Vec<SubmissionFileEdge>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT sid, sha256, parent_sha256, name, depth, is_supplementary, result_keys_json
             FROM submission_files
             WHERE sid = ?1
             ORDER BY depth ASC, name ASC",
        )?;
        let rows = stmt.query_map(params![sid], row_to_edge)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn get_file_parents(&self, sha256: &str) -> StoreResult<Vec<SubmissionFileEdge>> {
        let conn = self.conn()?;
        let sha_lower = sha256.to_ascii_lowercase();
        let mut stmt = conn.prepare(
            "SELECT sid, sha256, parent_sha256, name, depth, is_supplementary, result_keys_json
             FROM submission_files
             WHERE sha256 = ?1 AND parent_sha256 != ''
             ORDER BY sid DESC",
        )?;
        let rows = stmt.query_map(params![sha_lower], row_to_edge)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Fetch parent edges filtered by caller classification against both the submission and parent file.
    /// Fails closed when the joined submission or parent file row or classification is missing/empty.
    pub fn get_file_parents_accessible(
        &self,
        sha256: &str,
        user_classification: &str,
        markings: &ClassificationEngine,
    ) -> StoreResult<Vec<SubmissionFileEdge>> {
        let conn = self.conn()?;
        let sha_lower = sha256.to_ascii_lowercase();
        let mut stmt = conn.prepare(
            "SELECT sf.sid, sf.sha256, sf.parent_sha256, sf.name, sf.depth,
                    sf.is_supplementary, sf.result_keys_json,
                    s.classification, pf.classification
             FROM submission_files sf
             INNER JOIN submissions s ON s.sid = sf.sid
             INNER JOIN files pf ON pf.sha256 = sf.parent_sha256
             WHERE sf.sha256 = ?1 AND sf.parent_sha256 != ''
             ORDER BY sf.sid DESC",
        )?;
        let rows = stmt.query_map(params![sha_lower], |r| {
            Ok((
                row_to_edge(r)?,
                r.get::<_, String>(7)?,
                r.get::<_, String>(8)?,
            ))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (edge, sub_c12n, parent_c12n) = r?;
            let sub_ok = !sub_c12n.trim().is_empty()
                && markings
                    .is_accessible(user_classification, &sub_c12n)
                    .unwrap_or(false);
            let parent_ok = !parent_c12n.trim().is_empty()
                && markings
                    .is_accessible(user_classification, &parent_c12n)
                    .unwrap_or(false);
            if sub_ok && parent_ok {
                out.push(edge);
            }
        }
        Ok(out)
    }

    pub fn get_file_children(&self, sha256: &str) -> StoreResult<Vec<SubmissionFileEdge>> {
        let conn = self.conn()?;
        let sha_lower = sha256.to_ascii_lowercase();
        let mut stmt = conn.prepare(
            "SELECT sid, sha256, parent_sha256, name, depth, is_supplementary, result_keys_json
             FROM submission_files
             WHERE parent_sha256 = ?1
             ORDER BY sid DESC, name ASC",
        )?;
        let rows = stmt.query_map(params![sha_lower], row_to_edge)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Fetch child edges filtered by caller classification against both the submission and child file.
    /// Fails closed when the joined submission or child file row or classification is missing/empty.
    pub fn get_file_children_accessible(
        &self,
        sha256: &str,
        user_classification: &str,
        markings: &ClassificationEngine,
    ) -> StoreResult<Vec<SubmissionFileEdge>> {
        let conn = self.conn()?;
        let sha_lower = sha256.to_ascii_lowercase();
        let mut stmt = conn.prepare(
            "SELECT sf.sid, sf.sha256, sf.parent_sha256, sf.name, sf.depth,
                    sf.is_supplementary, sf.result_keys_json,
                    s.classification, cf.classification
             FROM submission_files sf
             INNER JOIN submissions s ON s.sid = sf.sid
             INNER JOIN files cf ON cf.sha256 = sf.sha256
             WHERE sf.parent_sha256 = ?1
             ORDER BY sf.sid DESC, sf.name ASC",
        )?;
        let rows = stmt.query_map(params![sha_lower], |r| {
            Ok((
                row_to_edge(r)?,
                r.get::<_, String>(7)?,
                r.get::<_, String>(8)?,
            ))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (edge, sub_c12n, child_c12n) = r?;
            let sub_ok = !sub_c12n.trim().is_empty()
                && markings
                    .is_accessible(user_classification, &sub_c12n)
                    .unwrap_or(false);
            let child_ok = !child_c12n.trim().is_empty()
                && markings
                    .is_accessible(user_classification, &child_c12n)
                    .unwrap_or(false);
            if sub_ok && child_ok {
                out.push(edge);
            }
        }
        Ok(out)
    }

    // ------------------------------------------------------------------------
    // Files
    // ------------------------------------------------------------------------

    pub fn put_file(&self, file: &FileInfo) -> StoreResult<()> {
        let conn = self.conn()?;
        let data = serde_json::to_string(file)?;
        let access_lvl = default_access_lvl(&file.classification);
        conn.execute(
            "INSERT INTO files (
                sha256, sha1, md5, ssdeep, file_type, size, entropy,
                classification, access_lvl, seen_first, seen_last, seen_count, expiry_ts, data
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
             ON CONFLICT(sha256) DO UPDATE SET
                sha1 = excluded.sha1,
                md5 = excluded.md5,
                ssdeep = excluded.ssdeep,
                file_type = excluded.file_type,
                size = excluded.size,
                entropy = excluded.entropy,
                classification = excluded.classification,
                access_lvl = excluded.access_lvl,
                seen_first = excluded.seen_first,
                seen_last = excluded.seen_last,
                seen_count = excluded.seen_count,
                expiry_ts = excluded.expiry_ts,
                data = excluded.data",
            params![
                file.sha256.to_ascii_lowercase(),
                file.sha1.to_ascii_lowercase(),
                file.md5.to_ascii_lowercase(),
                file.ssdeep,
                file.file_type,
                file.size as i64,
                file.entropy,
                file.classification,
                access_lvl,
                fmt_dt(file.seen_first),
                fmt_dt(file.seen_last),
                file.seen_count as i64,
                file.expiry_ts.map(fmt_dt),
                data,
            ],
        )?;
        Ok(())
    }

    /// Save a new `FileInfo` or freshen an existing record atomically (incrementing `seen_count`,
    /// extending `expiry_ts`, updating `seen_last`, and monotonically maintaining the high-water
    /// mark classification via `max_classification` — never downgrading `files.classification`,
    /// failing closed on `DisjointGroups` or invalid markings).
    pub fn save_or_freshen_file(
        &self,
        incoming: &FileInfo,
        markings: Option<&ClassificationEngine>,
    ) -> StoreResult<FileInfo> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let sha_lower = incoming.sha256.to_ascii_lowercase();
        let existing_raw: Option<String> = tx
            .query_row(
                "SELECT data FROM files WHERE sha256 = ?1",
                params![&sha_lower],
                |row| row.get(0),
            )
            .optional()?;

        let merged = if let Some(raw) = existing_raw {
            let mut existing: FileInfo = serde_json::from_str(&raw)?;
            existing.seen_count = existing.seen_count.saturating_add(1);
            if incoming.seen_first < existing.seen_first {
                existing.seen_first = incoming.seen_first;
            }
            if incoming.seen_last > existing.seen_last {
                existing.seen_last = incoming.seen_last;
            }
            existing.expiry_ts = match (existing.expiry_ts, incoming.expiry_ts) {
                (None, _) | (_, None) => None,
                (Some(a), Some(b)) => Some(a.max(b)),
            };
            existing.is_supplementary = existing.is_supplementary && incoming.is_supplementary;
            // The type can depend on the name, and newer versions know more types. One that says
            // more is kept.
            let says_nothing = matches!(
                incoming.file_type.as_str(),
                "" | "unknown" | "text/plain" | "empty"
            );
            if !says_nothing || existing.file_type.is_empty() {
                existing.file_type.clone_from(&incoming.file_type);
                existing.mime.clone_from(&incoming.mime);
                existing.magic.clone_from(&incoming.magic);
            }
            if !incoming.ssdeep.is_empty() {
                existing.ssdeep.clone_from(&incoming.ssdeep);
            }
            if let Some(engine) = markings {
                if engine.enforce() {
                    existing.classification = engine
                        .max_classification(&existing.classification, &incoming.classification)?;
                }
            }
            for label in &incoming.labels {
                if !existing.labels.contains(label) {
                    existing.labels.push(label.clone());
                }
            }
            existing
        } else {
            let mut copy = incoming.clone();
            copy.sha256 = sha_lower;
            copy.sha1 = copy.sha1.to_ascii_lowercase();
            copy.md5 = copy.md5.to_ascii_lowercase();
            if let Some(engine) = markings {
                if engine.enforce() {
                    copy.classification =
                        engine.normalize_classification(&copy.classification, true)?;
                }
            }
            copy
        };

        let data = serde_json::to_string(&merged)?;
        let access_lvl = default_access_lvl(&merged.classification);
        tx.execute(
            "INSERT INTO files (
                sha256, sha1, md5, ssdeep, file_type, size, entropy,
                classification, access_lvl, seen_first, seen_last, seen_count, expiry_ts, data
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
             ON CONFLICT(sha256) DO UPDATE SET
                sha1 = excluded.sha1,
                md5 = excluded.md5,
                ssdeep = excluded.ssdeep,
                file_type = excluded.file_type,
                size = excluded.size,
                entropy = excluded.entropy,
                classification = excluded.classification,
                access_lvl = excluded.access_lvl,
                seen_first = excluded.seen_first,
                seen_last = excluded.seen_last,
                seen_count = excluded.seen_count,
                expiry_ts = excluded.expiry_ts,
                data = excluded.data",
            params![
                merged.sha256.to_ascii_lowercase(),
                merged.sha1.to_ascii_lowercase(),
                merged.md5.to_ascii_lowercase(),
                merged.ssdeep,
                merged.file_type,
                merged.size as i64,
                merged.entropy,
                merged.classification,
                access_lvl,
                fmt_dt(merged.seen_first),
                fmt_dt(merged.seen_last),
                merged.seen_count as i64,
                merged.expiry_ts.map(fmt_dt),
                data,
            ],
        )?;
        tx.commit()?;
        Ok(merged)
    }

    pub fn get_file(&self, sha256: &str) -> StoreResult<Option<FileInfo>> {
        let conn = self.conn()?;
        let data: Option<String> = conn
            .query_row(
                "SELECT data FROM files WHERE sha256 = ?1",
                params![sha256.to_ascii_lowercase()],
                |row| row.get(0),
            )
            .optional()?;
        data.map(|d| Ok(serde_json::from_str(&d)?)).transpose()
    }

    pub fn get_files_batch(&self, sha256s: &[String]) -> StoreResult<BTreeMap<String, FileInfo>> {
        let mut out = BTreeMap::new();
        if sha256s.is_empty() {
            return Ok(out);
        }
        let conn = self.conn()?;
        let mut stmt = conn.prepare("SELECT data FROM files WHERE sha256 = ?1")?;
        for sha in sha256s {
            let key = sha.to_ascii_lowercase();
            if let Some(data) = stmt
                .query_row(params![&key], |row| row.get::<_, String>(0))
                .optional()?
            {
                let file: FileInfo = serde_json::from_str(&data)?;
                out.insert(file.sha256.clone(), file);
            }
        }
        Ok(out)
    }

    pub fn delete_file(&self, sha256: &str) -> StoreResult<bool> {
        let conn = self.conn()?;
        let deleted = conn.execute(
            "DELETE FROM files WHERE sha256 = ?1",
            params![sha256.to_ascii_lowercase()],
        )?;
        Ok(deleted > 0)
    }

    pub fn search_files(
        &self,
        query: &str,
        offset: u64,
        rows: u64,
        sort: Option<&str>,
        user_classification: Option<&str>,
        markings: Option<&ClassificationEngine>,
    ) -> StoreResult<SearchResult<FileInfo>> {
        self.search_typed(
            &FILES_SCHEMA,
            query,
            offset,
            rows,
            sort,
            user_classification,
            markings,
        )
    }

    // ------------------------------------------------------------------------
    // Results
    // ------------------------------------------------------------------------

    pub fn put_result(&self, result: &AnalysisResult) -> StoreResult<()> {
        let conn = self.conn()?;
        let data = serde_json::to_string(result)?;
        let access_lvl = default_access_lvl(&result.classification);
        conn.execute(
            "INSERT INTO results (
                key, sha256, service_name, service_version, score,
                classification, access_lvl, created, expiry_ts, data
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(key) DO UPDATE SET
                sha256 = excluded.sha256,
                service_name = excluded.service_name,
                service_version = excluded.service_version,
                score = excluded.score,
                classification = excluded.classification,
                access_lvl = excluded.access_lvl,
                created = excluded.created,
                expiry_ts = excluded.expiry_ts,
                data = excluded.data",
            params![
                result.key,
                result.sha256.to_ascii_lowercase(),
                result.service_name,
                result.service_version,
                result.score,
                result.classification,
                access_lvl,
                fmt_dt(result.created),
                result.expiry_ts.map(fmt_dt),
                data,
            ],
        )?;
        Ok(())
    }

    pub fn get_result(&self, key: &str) -> StoreResult<Option<AnalysisResult>> {
        let conn = self.conn()?;
        let data: Option<String> = conn
            .query_row(
                "SELECT data FROM results WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()?;
        data.map(|d| Ok(serde_json::from_str(&d)?)).transpose()
    }

    pub fn get_results_batch(
        &self,
        keys: &[String],
    ) -> StoreResult<BTreeMap<String, AnalysisResult>> {
        let mut out = BTreeMap::new();
        if keys.is_empty() {
            return Ok(out);
        }
        let conn = self.conn()?;
        let mut stmt = conn.prepare("SELECT data FROM results WHERE key = ?1")?;
        for k in keys {
            if let Some(data) = stmt
                .query_row(params![k], |row| row.get::<_, String>(0))
                .optional()?
            {
                let res: AnalysisResult = serde_json::from_str(&data)?;
                out.insert(res.key.clone(), res);
            }
        }
        Ok(out)
    }

    pub fn get_results_for_sha256(&self, sha256: &str) -> StoreResult<Vec<AnalysisResult>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT data FROM results WHERE sha256 = ?1 ORDER BY score DESC, created DESC",
        )?;
        let rows = stmt.query_map(params![sha256.to_ascii_lowercase()], |row| {
            row.get::<_, String>(0)
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }

    pub fn delete_result(&self, key: &str) -> StoreResult<bool> {
        let conn = self.conn()?;
        let deleted = conn.execute("DELETE FROM results WHERE key = ?1", params![key])?;
        Ok(deleted > 0)
    }

    pub fn search_results(
        &self,
        query: &str,
        offset: u64,
        rows: u64,
        sort: Option<&str>,
        user_classification: Option<&str>,
        markings: Option<&ClassificationEngine>,
    ) -> StoreResult<SearchResult<AnalysisResult>> {
        self.search_typed(
            &RESULTS_SCHEMA,
            query,
            offset,
            rows,
            sort,
            user_classification,
            markings,
        )
    }

    // ------------------------------------------------------------------------
    // Errors
    // ------------------------------------------------------------------------

    pub fn put_error(&self, error: &AnalysisError) -> StoreResult<()> {
        let conn = self.conn()?;
        let data = serde_json::to_string(error)?;
        let access_lvl = default_access_lvl(&error.classification);
        conn.execute(
            "INSERT INTO errors (
                key, sha256, service_name, error_type, classification, access_lvl, created, data
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(key) DO UPDATE SET
                sha256 = excluded.sha256,
                service_name = excluded.service_name,
                error_type = excluded.error_type,
                classification = excluded.classification,
                access_lvl = excluded.access_lvl,
                created = excluded.created,
                data = excluded.data",
            params![
                error.key,
                error.sha256.to_ascii_lowercase(),
                error.service_name,
                error_type_str(error.error_type),
                error.classification,
                access_lvl,
                fmt_dt(error.created),
                data,
            ],
        )?;
        Ok(())
    }

    pub fn get_error(&self, key: &str) -> StoreResult<Option<AnalysisError>> {
        let conn = self.conn()?;
        let data: Option<String> = conn
            .query_row(
                "SELECT data FROM errors WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()?;
        data.map(|d| Ok(serde_json::from_str(&d)?)).transpose()
    }

    pub fn get_errors_batch(
        &self,
        keys: &[String],
    ) -> StoreResult<BTreeMap<String, AnalysisError>> {
        let mut out = BTreeMap::new();
        if keys.is_empty() {
            return Ok(out);
        }
        let conn = self.conn()?;
        let mut stmt = conn.prepare("SELECT data FROM errors WHERE key = ?1")?;
        for k in keys {
            if let Some(data) = stmt
                .query_row(params![k], |row| row.get::<_, String>(0))
                .optional()?
            {
                let err: AnalysisError = serde_json::from_str(&data)?;
                out.insert(err.key.clone(), err);
            }
        }
        Ok(out)
    }

    pub fn get_errors_for_sha256(&self, sha256: &str) -> StoreResult<Vec<AnalysisError>> {
        let conn = self.conn()?;
        let mut stmt =
            conn.prepare("SELECT data FROM errors WHERE sha256 = ?1 ORDER BY created DESC")?;
        let rows = stmt.query_map(params![sha256.to_ascii_lowercase()], |row| {
            row.get::<_, String>(0)
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }

    pub fn delete_error(&self, key: &str) -> StoreResult<bool> {
        let conn = self.conn()?;
        let deleted = conn.execute("DELETE FROM errors WHERE key = ?1", params![key])?;
        Ok(deleted > 0)
    }

    pub fn search_errors(
        &self,
        query: &str,
        offset: u64,
        rows: u64,
        sort: Option<&str>,
        user_classification: Option<&str>,
        markings: Option<&ClassificationEngine>,
    ) -> StoreResult<SearchResult<AnalysisError>> {
        self.search_typed(
            &ERRORS_SCHEMA,
            query,
            offset,
            rows,
            sort,
            user_classification,
            markings,
        )
    }

    // ------------------------------------------------------------------------
    // Alerts
    // ------------------------------------------------------------------------

    pub fn put_alert(&self, alert: &Alert) -> StoreResult<()> {
        let conn = self.conn()?;
        let data = serde_json::to_string(alert)?;
        let labels_text = format_labels_text(&alert.labels);
        let access_lvl = default_access_lvl(&alert.classification);
        conn.execute(
            "INSERT INTO alerts (
                alert_id, sid, sha256, score, verdict, priority, status, owner,
                classification, access_lvl, reporting_ts, ts, expiry_ts, labels_text, data
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
             ON CONFLICT(alert_id) DO UPDATE SET
                sid = excluded.sid,
                sha256 = excluded.sha256,
                score = excluded.score,
                verdict = excluded.verdict,
                priority = excluded.priority,
                status = excluded.status,
                owner = excluded.owner,
                classification = excluded.classification,
                access_lvl = excluded.access_lvl,
                reporting_ts = excluded.reporting_ts,
                ts = excluded.ts,
                expiry_ts = excluded.expiry_ts,
                labels_text = excluded.labels_text,
                data = excluded.data",
            params![
                alert.alert_id,
                alert.sid,
                alert.file.sha256.to_ascii_lowercase(),
                alert.score,
                alert.verdict.as_str(),
                alert.priority.map(alert_priority_str),
                alert.status.map(alert_status_str),
                alert.owner,
                alert.classification,
                access_lvl,
                fmt_dt(alert.reporting_ts),
                fmt_dt(alert.ts),
                alert.expiry_ts.map(fmt_dt),
                labels_text,
                data,
            ],
        )?;
        Ok(())
    }

    pub fn get_alert(&self, alert_id: &str) -> StoreResult<Option<Alert>> {
        let conn = self.conn()?;
        let data: Option<String> = conn
            .query_row(
                "SELECT data FROM alerts WHERE alert_id = ?1",
                params![alert_id],
                |row| row.get(0),
            )
            .optional()?;
        data.map(|d| Ok(serde_json::from_str(&d)?)).transpose()
    }

    pub fn delete_alert(&self, alert_id: &str) -> StoreResult<bool> {
        let conn = self.conn()?;
        let deleted = conn.execute("DELETE FROM alerts WHERE alert_id = ?1", params![alert_id])?;
        Ok(deleted > 0)
    }

    /// Atomically reload, mutate, and persist an existing alert inside an IMMEDIATE transaction
    /// without resurrecting a concurrently deleted alert.
    ///
    /// Returns `Ok(None)` if the alert does not exist. If `mutate` returns `Ok(false)`, the row
    /// is left unmodified and `Ok(Some(alert))` is returned.
    pub fn update_alert_atomic<F>(&self, alert_id: &str, mutate: F) -> StoreResult<Option<Alert>>
    where
        F: FnOnce(&mut Alert) -> StoreResult<bool>,
    {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let raw: Option<String> = tx
            .query_row(
                "SELECT data FROM alerts WHERE alert_id = ?1",
                params![alert_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(d) = raw else {
            return Ok(None);
        };
        let mut alert: Alert = serde_json::from_str(&d)?;
        let should_save = mutate(&mut alert)?;
        if should_save {
            let data = serde_json::to_string(&alert)?;
            let labels_text = format_labels_text(&alert.labels);
            let access_lvl = default_access_lvl(&alert.classification);
            tx.execute(
                "UPDATE alerts SET
                    sid = ?1,
                    sha256 = ?2,
                    score = ?3,
                    verdict = ?4,
                    priority = ?5,
                    status = ?6,
                    owner = ?7,
                    classification = ?8,
                    access_lvl = ?9,
                    reporting_ts = ?10,
                    ts = ?11,
                    expiry_ts = ?12,
                    labels_text = ?13,
                    data = ?14
                 WHERE alert_id = ?15",
                params![
                    alert.sid,
                    alert.file.sha256.to_ascii_lowercase(),
                    alert.score,
                    alert.verdict.as_str(),
                    alert.priority.map(alert_priority_str),
                    alert.status.map(alert_status_str),
                    alert.owner,
                    alert.classification,
                    access_lvl,
                    fmt_dt(alert.reporting_ts),
                    fmt_dt(alert.ts),
                    alert.expiry_ts.map(fmt_dt),
                    labels_text,
                    data,
                    alert_id,
                ],
            )?;
        }
        tx.commit()?;
        Ok(Some(alert))
    }

    pub fn search_alerts(
        &self,
        query: &str,
        offset: u64,
        rows: u64,
        sort: Option<&str>,
        user_classification: Option<&str>,
        markings: Option<&ClassificationEngine>,
    ) -> StoreResult<SearchResult<Alert>> {
        self.search_typed(
            &ALERTS_SCHEMA,
            query,
            offset,
            rows,
            sort,
            user_classification,
            markings,
        )
    }

    /// Compute dashboard alert statistics (counts by status, priority, verdict, top labels,
    /// and top signatures/YARA hits), honoring classification clearance if enforced.
    pub fn alert_statistics(
        &self,
        user_classification: Option<&str>,
        markings: Option<&ClassificationEngine>,
    ) -> StoreResult<AlertStatistics> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare("SELECT classification, data FROM alerts")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;

        let mut stats = AlertStatistics::default();
        let mut label_counts: HashMap<String, u64> = HashMap::new();
        let mut sig_counts: HashMap<String, u64> = HashMap::new();

        for row in rows {
            let (c12n, data) = row?;
            if !is_accessible_row(&c12n, user_classification, markings) {
                continue;
            }
            let alert: Alert = serde_json::from_str(&data)?;
            stats.total += 1;

            let status_key = alert
                .status
                .map(alert_status_str)
                .unwrap_or("UNASSIGNED")
                .to_string();
            *stats.by_status.entry(status_key).or_insert(0) += 1;

            let prio_key = alert
                .priority
                .map(alert_priority_str)
                .unwrap_or("UNASSIGNED")
                .to_string();
            *stats.by_priority.entry(prio_key).or_insert(0) += 1;

            *stats
                .by_verdict
                .entry(alert.verdict.as_str().to_string())
                .or_insert(0) += 1;

            for lbl in &alert.labels {
                *label_counts.entry(lbl.clone()).or_insert(0) += 1;
            }
            for sig in alert
                .al
                .yara
                .iter()
                .chain(alert.al.av.iter())
                .chain(alert.heuristics.iter())
            {
                *sig_counts.entry(sig.clone()).or_insert(0) += 1;
            }
        }

        stats.top_labels = top_k_counts(label_counts, 20);
        stats.top_signatures = top_k_counts(sig_counts, 20);
        Ok(stats)
    }

    // ------------------------------------------------------------------------
    // Workflows
    // ------------------------------------------------------------------------

    pub fn put_workflow(&self, workflow: &Workflow) -> StoreResult<()> {
        let conn = self.conn()?;
        let data = serde_json::to_string(workflow)?;
        let access_lvl = default_access_lvl(&workflow.classification);
        conn.execute(
            "INSERT INTO workflows (
                workflow_id, name, enabled, priority, status,
                classification, access_lvl, hit_count, last_edit, data
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(workflow_id) DO UPDATE SET
                name = excluded.name,
                enabled = excluded.enabled,
                priority = excluded.priority,
                status = excluded.status,
                classification = excluded.classification,
                access_lvl = excluded.access_lvl,
                hit_count = excluded.hit_count,
                last_edit = excluded.last_edit,
                data = excluded.data",
            params![
                workflow.workflow_id,
                workflow.name,
                if workflow.enabled { 1i64 } else { 0i64 },
                workflow.priority.map(alert_priority_str),
                workflow.status.map(alert_status_str),
                workflow.classification,
                access_lvl,
                workflow.hit_count as i64,
                fmt_dt(workflow.last_edit),
                data,
            ],
        )?;
        Ok(())
    }

    pub fn get_workflow(&self, workflow_id: &str) -> StoreResult<Option<Workflow>> {
        let conn = self.conn()?;
        let data: Option<String> = conn
            .query_row(
                "SELECT data FROM workflows WHERE workflow_id = ?1",
                params![workflow_id],
                |row| row.get(0),
            )
            .optional()?;
        data.map(|d| Ok(serde_json::from_str(&d)?)).transpose()
    }

    pub fn delete_workflow(&self, workflow_id: &str) -> StoreResult<bool> {
        let conn = self.conn()?;
        let deleted = conn.execute(
            "DELETE FROM workflows WHERE workflow_id = ?1",
            params![workflow_id],
        )?;
        Ok(deleted > 0)
    }

    /// Atomically increment a workflow's hit counter and `first_seen`/`last_seen` timestamps
    /// inside an IMMEDIATE transaction without resurrecting a deleted (or disabled, when
    /// `require_enabled` is true) workflow.
    pub fn record_workflow_hits(
        &self,
        workflow_id: &str,
        delta: u64,
        now: DateTime<Utc>,
        require_enabled: bool,
    ) -> StoreResult<bool> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let select_sql = if require_enabled {
            "SELECT data FROM workflows WHERE workflow_id = ?1 AND enabled = 1"
        } else {
            "SELECT data FROM workflows WHERE workflow_id = ?1"
        };
        let raw: Option<String> = tx
            .query_row(select_sql, params![workflow_id], |r| r.get(0))
            .optional()?;
        let Some(d) = raw else {
            return Ok(false);
        };
        let mut wf: Workflow = serde_json::from_str(&d)?;
        if require_enabled && !wf.enabled {
            return Ok(false);
        }
        wf.hit_count = wf.hit_count.saturating_add(delta);
        if wf.first_seen.is_none() {
            wf.first_seen = Some(now);
        }
        wf.last_seen = Some(now);
        let data = serde_json::to_string(&wf)?;
        let update_sql = if require_enabled {
            "UPDATE workflows SET hit_count = ?1, data = ?2 WHERE workflow_id = ?3 AND enabled = 1"
        } else {
            "UPDATE workflows SET hit_count = ?1, data = ?2 WHERE workflow_id = ?3"
        };
        let changed = tx.execute(update_sql, params![wf.hit_count as i64, data, workflow_id])?;
        tx.commit()?;
        Ok(changed == 1)
    }

    pub fn list_enabled_workflows(&self) -> StoreResult<Vec<Workflow>> {
        let conn = self.conn()?;
        let mut stmt =
            conn.prepare("SELECT data FROM workflows WHERE enabled = 1 ORDER BY name ASC")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }

    pub fn search_workflows(
        &self,
        query: &str,
        offset: u64,
        rows: u64,
        sort: Option<&str>,
        user_classification: Option<&str>,
        markings: Option<&ClassificationEngine>,
    ) -> StoreResult<SearchResult<Workflow>> {
        self.search_typed(
            &WORKFLOWS_SCHEMA,
            query,
            offset,
            rows,
            sort,
            user_classification,
            markings,
        )
    }

    // ------------------------------------------------------------------------
    // Services
    // ------------------------------------------------------------------------

    pub fn put_service(&self, service: &ServiceSpec) -> StoreResult<()> {
        let conn = self.conn()?;
        let data = self.seal_document("services", &service.name, service)?;
        conn.execute(
            "INSERT INTO services (
                name, stage, category, enabled, is_external, version, data
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(name) DO UPDATE SET
                stage = excluded.stage,
                category = excluded.category,
                enabled = excluded.enabled,
                is_external = excluded.is_external,
                version = excluded.version,
                data = excluded.data",
            params![
                service.name,
                service.stage.as_str(),
                service.category,
                if service.enabled { 1i64 } else { 0i64 },
                if service.is_external { 1i64 } else { 0i64 },
                service.version,
                data,
            ],
        )?;
        Ok(())
    }

    pub fn get_service(&self, name: &str) -> StoreResult<Option<ServiceSpec>> {
        let conn = self.conn()?;
        let data: Option<String> = conn
            .query_row(
                "SELECT data FROM services WHERE name = ?1",
                params![name],
                |row| row.get(0),
            )
            .optional()?;
        data.map(|d| self.open_document("services", name, &d))
            .transpose()
    }

    pub fn list_services(&self) -> StoreResult<Vec<ServiceSpec>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare("SELECT name, data FROM services ORDER BY name ASC")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        rows.map(|row| {
            let (name, data) = row?;
            self.open_document("services", &name, &data)
        })
        .collect()
    }

    pub fn delete_service(&self, name: &str) -> StoreResult<bool> {
        let conn = self.conn()?;
        let deleted = conn.execute("DELETE FROM services WHERE name = ?1", params![name])?;
        Ok(deleted > 0)
    }

    /// Atomically update only runtime stats fields (`runs`, `errors`, `avg_ms`, `last_run`)
    /// inside an IMMEDIATE transaction without clobbering concurrent configuration edits or
    /// resurrecting deleted services.
    pub fn update_service_stats_atomic(
        &self,
        name: &str,
        runs_delta: u64,
        errors_delta: u64,
        total_ms_delta: u64,
    ) -> StoreResult<bool> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let raw: Option<String> = tx
            .query_row(
                "SELECT data FROM services WHERE name = ?1",
                params![name],
                |r| r.get(0),
            )
            .optional()?;
        let Some(d) = raw else {
            return Ok(false);
        };
        let mut svc: ServiceSpec = serde_json::from_str(&d)?;
        let prev_runs = svc.stats.runs;
        let prev_total_ms = svc.stats.avg_ms * (prev_runs as f64);
        let new_runs = prev_runs.saturating_add(runs_delta);
        svc.stats.runs = new_runs;
        svc.stats.errors = svc.stats.errors.saturating_add(errors_delta);
        if new_runs > 0 {
            svc.stats.avg_ms = (prev_total_ms + (total_ms_delta as f64)) / (new_runs as f64);
        }
        svc.stats.last_run = Some(Utc::now());
        let data = serde_json::to_string(&svc)?;
        let changed = tx.execute(
            "UPDATE services SET data = ?1 WHERE name = ?2",
            params![data, name],
        )?;
        tx.commit()?;
        Ok(changed == 1)
    }

    // ------------------------------------------------------------------------
    // Heuristics
    // ------------------------------------------------------------------------

    pub fn put_heuristic(&self, heuristic: &Heuristic) -> StoreResult<()> {
        let conn = self.conn()?;
        let data = serde_json::to_string(heuristic)?;
        let access_lvl = default_access_lvl(&heuristic.classification);
        conn.execute(
            "INSERT INTO heuristics (
                heur_id, service_name, name, score, classification, access_lvl, data
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(heur_id) DO UPDATE SET
                service_name = excluded.service_name,
                name = excluded.name,
                score = excluded.score,
                classification = excluded.classification,
                access_lvl = excluded.access_lvl,
                data = excluded.data",
            params![
                heuristic.heur_id,
                heuristic.service_name,
                heuristic.name,
                heuristic.score,
                heuristic.classification,
                access_lvl,
                data,
            ],
        )?;
        Ok(())
    }

    pub fn get_heuristic(&self, heur_id: &str) -> StoreResult<Option<Heuristic>> {
        let conn = self.conn()?;
        let data: Option<String> = conn
            .query_row(
                "SELECT data FROM heuristics WHERE heur_id = ?1",
                params![heur_id],
                |row| row.get(0),
            )
            .optional()?;
        data.map(|d| Ok(serde_json::from_str(&d)?)).transpose()
    }

    pub fn delete_heuristic(&self, heur_id: &str) -> StoreResult<bool> {
        let conn = self.conn()?;
        let deleted = conn.execute(
            "DELETE FROM heuristics WHERE heur_id = ?1",
            params![heur_id],
        )?;
        Ok(deleted > 0)
    }

    pub fn search_heuristics(
        &self,
        query: &str,
        offset: u64,
        rows: u64,
        sort: Option<&str>,
        user_classification: Option<&str>,
        markings: Option<&ClassificationEngine>,
    ) -> StoreResult<SearchResult<Heuristic>> {
        self.search_typed(
            &HEURISTICS_SCHEMA,
            query,
            offset,
            rows,
            sort,
            user_classification,
            markings,
        )
    }

    // ------------------------------------------------------------------------
    // Signatures
    // ------------------------------------------------------------------------

    pub fn put_signature(&self, sig: &Signature) -> StoreResult<()> {
        let conn = self.conn()?;
        let data = serde_json::to_string(sig)?;
        let access_lvl = default_access_lvl(&sig.classification);
        conn.execute(
            "INSERT INTO signatures (
                id, signature_id, name, source, sig_type, status,
                classification, access_lvl, last_modified, data
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(id) DO UPDATE SET
                signature_id = excluded.signature_id,
                name = excluded.name,
                source = excluded.source,
                sig_type = excluded.sig_type,
                status = excluded.status,
                classification = excluded.classification,
                access_lvl = excluded.access_lvl,
                last_modified = excluded.last_modified,
                data = excluded.data",
            params![
                sig.id,
                sig.signature_id,
                sig.name,
                sig.source,
                sig.sig_type,
                signature_status_str(sig.status),
                sig.classification,
                access_lvl,
                fmt_dt(sig.last_modified),
                data,
            ],
        )?;
        Ok(())
    }

    pub fn get_signature(&self, id: &str) -> StoreResult<Option<Signature>> {
        let conn = self.conn()?;
        let data: Option<String> = conn
            .query_row(
                "SELECT data FROM signatures WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .optional()?;
        data.map(|d| Ok(serde_json::from_str(&d)?)).transpose()
    }

    pub fn delete_signature(&self, id: &str) -> StoreResult<bool> {
        let conn = self.conn()?;
        let deleted = conn.execute("DELETE FROM signatures WHERE id = ?1", params![id])?;
        Ok(deleted > 0)
    }

    /// Return all `DEPLOYED` signatures (optionally filtered by `sig_type`, e.g. `Some("yara")`).
    /// Count a match of a signature, if it is there and `may_count` for its marking.
    pub fn record_signature_hit(
        &self,
        id: &str,
        score: i32,
        at: DateTime<Utc>,
        may_count: impl Fn(&str) -> bool,
    ) -> StoreResult<()> {
        let mut conn = self.conn()?;
        // Several files can match at the same time, and somebody may be editing the signature.
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let sql = "SELECT data FROM signatures WHERE id = ?1";
        let data: Option<String> = tx.query_row(sql, [id], |r| r.get(0)).optional()?;
        let Some(data) = data else {
            return Ok(());
        };
        let mut signature: Signature = serde_json::from_str(&data)?;
        if !may_count(&signature.classification) {
            return Ok(());
        }
        signature.stats.record_hit(score, at);
        let data = serde_json::to_string(&signature)?;
        tx.execute(
            "UPDATE signatures SET data = ?2 WHERE id = ?1",
            params![id, data],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn get_deployed_signatures(&self, sig_type: Option<&str>) -> StoreResult<Vec<Signature>> {
        let conn = self.conn()?;
        let mut out = Vec::new();
        if let Some(st) = sig_type {
            let mut stmt = conn.prepare(
                "SELECT data FROM signatures
                 WHERE status = 'DEPLOYED' AND LOWER(sig_type) = LOWER(?1)
                 ORDER BY name ASC",
            )?;
            let rows = stmt.query_map(params![st], |row| row.get::<_, String>(0))?;
            for r in rows {
                out.push(serde_json::from_str(&r?)?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT data FROM signatures WHERE status = 'DEPLOYED' ORDER BY name ASC",
            )?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
            for r in rows {
                out.push(serde_json::from_str(&r?)?);
            }
        }
        Ok(out)
    }

    pub fn search_signatures(
        &self,
        query: &str,
        offset: u64,
        rows: u64,
        sort: Option<&str>,
        user_classification: Option<&str>,
        markings: Option<&ClassificationEngine>,
    ) -> StoreResult<SearchResult<Signature>> {
        self.search_typed(
            &SIGNATURES_SCHEMA,
            query,
            offset,
            rows,
            sort,
            user_classification,
            markings,
        )
    }

    // ------------------------------------------------------------------------
    // Badlist
    // ------------------------------------------------------------------------

    pub fn put_badlist(&self, entry: &BadlistEntry) -> StoreResult<()> {
        let conn = self.conn()?;
        let data = serde_json::to_string(entry)?;
        let access_lvl = default_access_lvl(&entry.classification);
        conn.execute(
            "INSERT INTO badlist (
                id, entry_type, hash_sha256, hash_sha1, hash_md5,
                tag_type, tag_value, enabled, classification, access_lvl, updated, expiry_ts, data
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(id) DO UPDATE SET
                entry_type = excluded.entry_type,
                hash_sha256 = excluded.hash_sha256,
                hash_sha1 = excluded.hash_sha1,
                hash_md5 = excluded.hash_md5,
                tag_type = excluded.tag_type,
                tag_value = excluded.tag_value,
                enabled = excluded.enabled,
                classification = excluded.classification,
                access_lvl = excluded.access_lvl,
                updated = excluded.updated,
                expiry_ts = excluded.expiry_ts,
                data = excluded.data",
            params![
                entry.id,
                list_entry_type_str(entry.entry_type),
                entry.hashes.sha256.as_deref().map(str::to_ascii_lowercase),
                entry.hashes.sha1.as_deref().map(str::to_ascii_lowercase),
                entry.hashes.md5.as_deref().map(str::to_ascii_lowercase),
                entry.tag.as_ref().map(|t| t.tag_type.as_str()),
                entry.tag.as_ref().map(|t| t.value.as_str()),
                if entry.enabled { 1i64 } else { 0i64 },
                entry.classification,
                access_lvl,
                fmt_dt(entry.updated),
                entry.expiry_ts.map(fmt_dt),
                data,
            ],
        )?;
        Ok(())
    }

    pub fn get_badlist(&self, id: &str) -> StoreResult<Option<BadlistEntry>> {
        let conn = self.conn()?;
        let data: Option<String> = conn
            .query_row("SELECT data FROM badlist WHERE id = ?1", params![id], |r| {
                r.get(0)
            })
            .optional()?;
        data.map(|d| Ok(serde_json::from_str(&d)?)).transpose()
    }

    pub fn set_badlist_enabled(&self, id: &str, enabled: bool) -> StoreResult<bool> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let raw: Option<String> = tx
            .query_row("SELECT data FROM badlist WHERE id = ?1", params![id], |r| {
                r.get(0)
            })
            .optional()?;
        let Some(d) = raw else {
            return Ok(false);
        };
        let mut entry: BadlistEntry = serde_json::from_str(&d)?;
        entry.enabled = enabled;
        entry.updated = Utc::now();
        let data = serde_json::to_string(&entry)?;
        let changed = tx.execute(
            "UPDATE badlist SET enabled = ?1, updated = ?2, data = ?3 WHERE id = ?4",
            params![
                if enabled { 1i64 } else { 0i64 },
                fmt_dt(entry.updated),
                data,
                id
            ],
        )?;
        tx.commit()?;
        Ok(changed == 1)
    }

    /// Atomically toggle `badlist.enabled` while verifying caller clearance inside the same
    /// IMMEDIATE transaction. Returns `Ok(None)` if missing, `Ok(Some(false))` if inaccessible,
    /// or `Ok(Some(true))` if updated.
    pub fn set_badlist_enabled_with_clearance(
        &self,
        id: &str,
        enabled: bool,
        user_classification: &str,
        markings: &ClassificationEngine,
    ) -> StoreResult<Option<bool>> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let raw: Option<String> = tx
            .query_row("SELECT data FROM badlist WHERE id = ?1", params![id], |r| {
                r.get(0)
            })
            .optional()?;
        let Some(d) = raw else {
            return Ok(None);
        };
        let mut entry: BadlistEntry = serde_json::from_str(&d)?;
        if !is_accessible_row(
            &entry.classification,
            Some(user_classification),
            Some(markings),
        ) {
            return Ok(Some(false));
        }
        entry.enabled = enabled;
        entry.updated = Utc::now();
        let data = serde_json::to_string(&entry)?;
        let changed = tx.execute(
            "UPDATE badlist SET enabled = ?1, updated = ?2, data = ?3 WHERE id = ?4",
            params![
                if enabled { 1i64 } else { 0i64 },
                fmt_dt(entry.updated),
                data,
                id
            ],
        )?;
        tx.commit()?;
        Ok(if changed == 1 { Some(true) } else { None })
    }

    /// Atomically read-modify-write a badlist entry inside an IMMEDIATE transaction.
    pub fn upsert_badlist_atomic<F>(&self, id: &str, build: F) -> StoreResult<BadlistEntry>
    where
        F: FnOnce(Option<BadlistEntry>) -> StoreResult<BadlistEntry>,
    {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let existing: Option<BadlistEntry> = tx
            .query_row("SELECT data FROM badlist WHERE id = ?1", params![id], |r| {
                r.get::<_, String>(0)
            })
            .optional()?
            .map(|d| Ok::<_, StoreError>(serde_json::from_str(&d)?))
            .transpose()?;
        let existed = existing.is_some();
        let entry = build(existing)?;
        let data = serde_json::to_string(&entry)?;
        let access_lvl = default_access_lvl(&entry.classification);
        if existed {
            tx.execute(
                "UPDATE badlist SET
                    entry_type = ?1,
                    hash_sha256 = ?2,
                    hash_sha1 = ?3,
                    hash_md5 = ?4,
                    tag_type = ?5,
                    tag_value = ?6,
                    enabled = ?7,
                    classification = ?8,
                    access_lvl = ?9,
                    updated = ?10,
                    expiry_ts = ?11,
                    data = ?12
                 WHERE id = ?13",
                params![
                    list_entry_type_str(entry.entry_type),
                    entry.hashes.sha256.as_deref().map(str::to_ascii_lowercase),
                    entry.hashes.sha1.as_deref().map(str::to_ascii_lowercase),
                    entry.hashes.md5.as_deref().map(str::to_ascii_lowercase),
                    entry.tag.as_ref().map(|t| t.tag_type.as_str()),
                    entry.tag.as_ref().map(|t| t.value.as_str()),
                    if entry.enabled { 1i64 } else { 0i64 },
                    entry.classification,
                    access_lvl,
                    fmt_dt(entry.updated),
                    entry.expiry_ts.map(fmt_dt),
                    data,
                    entry.id,
                ],
            )?;
        } else {
            tx.execute(
                "INSERT INTO badlist (
                    id, entry_type, hash_sha256, hash_sha1, hash_md5,
                    tag_type, tag_value, enabled, classification, access_lvl, updated, expiry_ts, data
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                params![
                    entry.id,
                    list_entry_type_str(entry.entry_type),
                    entry.hashes.sha256.as_deref().map(str::to_ascii_lowercase),
                    entry.hashes.sha1.as_deref().map(str::to_ascii_lowercase),
                    entry.hashes.md5.as_deref().map(str::to_ascii_lowercase),
                    entry.tag.as_ref().map(|t| t.tag_type.as_str()),
                    entry.tag.as_ref().map(|t| t.value.as_str()),
                    if entry.enabled { 1i64 } else { 0i64 },
                    entry.classification,
                    access_lvl,
                    fmt_dt(entry.updated),
                    entry.expiry_ts.map(fmt_dt),
                    data,
                ],
            )?;
        }
        tx.commit()?;
        Ok(entry)
    }

    pub fn delete_badlist(&self, id: &str) -> StoreResult<bool> {
        let conn = self.conn()?;
        let deleted = conn.execute("DELETE FROM badlist WHERE id = ?1", params![id])?;
        Ok(deleted > 0)
    }

    /// Find an enabled, non-expired file badlist entry matching any of `sha256`, `sha1`, or `md5`.
    pub fn find_badlist_by_hash(
        &self,
        sha256: Option<&str>,
        sha1: Option<&str>,
        md5: Option<&str>,
    ) -> StoreResult<Option<BadlistEntry>> {
        self.find_list_by_hash("badlist", sha256, sha1, md5)
    }

    /// Find an enabled, non-expired tag badlist entry matching `(tag_type, value)`.
    pub fn find_badlist_by_tag(
        &self,
        tag_type: &str,
        value: &str,
    ) -> StoreResult<Option<BadlistEntry>> {
        self.find_list_by_tag("badlist", tag_type, value)
    }

    pub fn search_badlist(
        &self,
        query: &str,
        offset: u64,
        rows: u64,
        sort: Option<&str>,
        user_classification: Option<&str>,
        markings: Option<&ClassificationEngine>,
    ) -> StoreResult<SearchResult<BadlistEntry>> {
        self.search_typed(
            &BADLIST_SCHEMA,
            query,
            offset,
            rows,
            sort,
            user_classification,
            markings,
        )
    }

    // ------------------------------------------------------------------------
    // Safelist
    // ------------------------------------------------------------------------

    pub fn put_safelist(&self, entry: &SafelistEntry) -> StoreResult<()> {
        let conn = self.conn()?;
        let data = serde_json::to_string(entry)?;
        let access_lvl = default_access_lvl(&entry.classification);
        conn.execute(
            "INSERT INTO safelist (
                id, entry_type, hash_sha256, hash_sha1, hash_md5,
                tag_type, tag_value, sig_name, enabled, classification, access_lvl, updated, expiry_ts, data
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
             ON CONFLICT(id) DO UPDATE SET
                entry_type = excluded.entry_type,
                hash_sha256 = excluded.hash_sha256,
                hash_sha1 = excluded.hash_sha1,
                hash_md5 = excluded.hash_md5,
                tag_type = excluded.tag_type,
                tag_value = excluded.tag_value,
                sig_name = excluded.sig_name,
                enabled = excluded.enabled,
                classification = excluded.classification,
                access_lvl = excluded.access_lvl,
                updated = excluded.updated,
                expiry_ts = excluded.expiry_ts,
                data = excluded.data",
            params![
                entry.id,
                list_entry_type_str(entry.entry_type),
                entry.hashes.sha256.as_deref().map(str::to_ascii_lowercase),
                entry.hashes.sha1.as_deref().map(str::to_ascii_lowercase),
                entry.hashes.md5.as_deref().map(str::to_ascii_lowercase),
                entry.tag.as_ref().map(|t| t.tag_type.as_str()),
                entry.tag.as_ref().map(|t| t.value.as_str()),
                entry.signature.as_ref().map(|s| s.name.as_str()),
                if entry.enabled { 1i64 } else { 0i64 },
                entry.classification,
                access_lvl,
                fmt_dt(entry.updated),
                entry.expiry_ts.map(fmt_dt),
                data,
            ],
        )?;
        Ok(())
    }

    pub fn get_safelist(&self, id: &str) -> StoreResult<Option<SafelistEntry>> {
        let conn = self.conn()?;
        let data: Option<String> = conn
            .query_row(
                "SELECT data FROM safelist WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()?;
        data.map(|d| Ok(serde_json::from_str(&d)?)).transpose()
    }

    pub fn set_safelist_enabled(&self, id: &str, enabled: bool) -> StoreResult<bool> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let raw: Option<String> = tx
            .query_row(
                "SELECT data FROM safelist WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(d) = raw else {
            return Ok(false);
        };
        let mut entry: SafelistEntry = serde_json::from_str(&d)?;
        entry.enabled = enabled;
        entry.updated = Utc::now();
        let data = serde_json::to_string(&entry)?;
        let changed = tx.execute(
            "UPDATE safelist SET enabled = ?1, updated = ?2, data = ?3 WHERE id = ?4",
            params![
                if enabled { 1i64 } else { 0i64 },
                fmt_dt(entry.updated),
                data,
                id
            ],
        )?;
        tx.commit()?;
        Ok(changed == 1)
    }

    /// Atomically toggle `safelist.enabled` while verifying caller clearance inside the same
    /// IMMEDIATE transaction. Returns `Ok(None)` if missing, `Ok(Some(false))` if inaccessible,
    /// or `Ok(Some(true))` if updated.
    pub fn set_safelist_enabled_with_clearance(
        &self,
        id: &str,
        enabled: bool,
        user_classification: &str,
        markings: &ClassificationEngine,
    ) -> StoreResult<Option<bool>> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let raw: Option<String> = tx
            .query_row(
                "SELECT data FROM safelist WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(d) = raw else {
            return Ok(None);
        };
        let mut entry: SafelistEntry = serde_json::from_str(&d)?;
        if !is_accessible_row(
            &entry.classification,
            Some(user_classification),
            Some(markings),
        ) {
            return Ok(Some(false));
        }
        entry.enabled = enabled;
        entry.updated = Utc::now();
        let data = serde_json::to_string(&entry)?;
        let changed = tx.execute(
            "UPDATE safelist SET enabled = ?1, updated = ?2, data = ?3 WHERE id = ?4",
            params![
                if enabled { 1i64 } else { 0i64 },
                fmt_dt(entry.updated),
                data,
                id
            ],
        )?;
        tx.commit()?;
        Ok(if changed == 1 { Some(true) } else { None })
    }

    /// Atomically read-modify-write a safelist entry inside an IMMEDIATE transaction.
    pub fn upsert_safelist_atomic<F>(&self, id: &str, build: F) -> StoreResult<SafelistEntry>
    where
        F: FnOnce(Option<SafelistEntry>) -> StoreResult<SafelistEntry>,
    {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let existing: Option<SafelistEntry> = tx
            .query_row(
                "SELECT data FROM safelist WHERE id = ?1",
                params![id],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .map(|d| Ok::<_, StoreError>(serde_json::from_str(&d)?))
            .transpose()?;
        let existed = existing.is_some();
        let entry = build(existing)?;
        let data = serde_json::to_string(&entry)?;
        let access_lvl = default_access_lvl(&entry.classification);
        if existed {
            tx.execute(
                "UPDATE safelist SET
                    entry_type = ?1,
                    hash_sha256 = ?2,
                    hash_sha1 = ?3,
                    hash_md5 = ?4,
                    tag_type = ?5,
                    tag_value = ?6,
                    sig_name = ?7,
                    enabled = ?8,
                    classification = ?9,
                    access_lvl = ?10,
                    updated = ?11,
                    expiry_ts = ?12,
                    data = ?13
                 WHERE id = ?14",
                params![
                    list_entry_type_str(entry.entry_type),
                    entry.hashes.sha256.as_deref().map(str::to_ascii_lowercase),
                    entry.hashes.sha1.as_deref().map(str::to_ascii_lowercase),
                    entry.hashes.md5.as_deref().map(str::to_ascii_lowercase),
                    entry.tag.as_ref().map(|t| t.tag_type.as_str()),
                    entry.tag.as_ref().map(|t| t.value.as_str()),
                    entry.signature.as_ref().map(|s| s.name.as_str()),
                    if entry.enabled { 1i64 } else { 0i64 },
                    entry.classification,
                    access_lvl,
                    fmt_dt(entry.updated),
                    entry.expiry_ts.map(fmt_dt),
                    data,
                    entry.id,
                ],
            )?;
        } else {
            tx.execute(
                "INSERT INTO safelist (
                    id, entry_type, hash_sha256, hash_sha1, hash_md5,
                    tag_type, tag_value, sig_name, enabled, classification, access_lvl, updated, expiry_ts, data
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                params![
                    entry.id,
                    list_entry_type_str(entry.entry_type),
                    entry.hashes.sha256.as_deref().map(str::to_ascii_lowercase),
                    entry.hashes.sha1.as_deref().map(str::to_ascii_lowercase),
                    entry.hashes.md5.as_deref().map(str::to_ascii_lowercase),
                    entry.tag.as_ref().map(|t| t.tag_type.as_str()),
                    entry.tag.as_ref().map(|t| t.value.as_str()),
                    entry.signature.as_ref().map(|s| s.name.as_str()),
                    if entry.enabled { 1i64 } else { 0i64 },
                    entry.classification,
                    access_lvl,
                    fmt_dt(entry.updated),
                    entry.expiry_ts.map(fmt_dt),
                    data,
                ],
            )?;
        }
        tx.commit()?;
        Ok(entry)
    }

    /// Return a fast generation fingerprint over active non-expired `badlist` and `safelist`
    /// entries so dispatch result caches automatically invalidate on list changes.
    pub fn list_generation_fingerprint(&self) -> StoreResult<String> {
        let conn = self.conn()?;
        let now_s = fmt_dt(Utc::now());
        let (b_cnt, b_max, b_len): (i64, String, i64) = conn.query_row(
            "SELECT COUNT(*), COALESCE(MAX(updated), ''), COALESCE(SUM(LENGTH(data)), 0)
             FROM badlist
             WHERE enabled = 1 AND (expiry_ts IS NULL OR expiry_ts > ?1)",
            params![&now_s],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let (s_cnt, s_max, s_len): (i64, String, i64) = conn.query_row(
            "SELECT COUNT(*), COALESCE(MAX(updated), ''), COALESCE(SUM(LENGTH(data)), 0)
             FROM safelist
             WHERE enabled = 1 AND (expiry_ts IS NULL OR expiry_ts > ?1)",
            params![&now_s],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        Ok(format!(
            "b:{b_cnt}:{b_max}:{b_len}|s:{s_cnt}:{s_max}:{s_len}"
        ))
    }

    pub fn delete_safelist(&self, id: &str) -> StoreResult<bool> {
        let conn = self.conn()?;
        let deleted = conn.execute("DELETE FROM safelist WHERE id = ?1", params![id])?;
        Ok(deleted > 0)
    }

    /// Find an enabled, non-expired file safelist entry matching any of `sha256`, `sha1`, or `md5`.
    pub fn find_safelist_by_hash(
        &self,
        sha256: Option<&str>,
        sha1: Option<&str>,
        md5: Option<&str>,
    ) -> StoreResult<Option<SafelistEntry>> {
        self.find_list_by_hash("safelist", sha256, sha1, md5)
    }

    /// Find an enabled, non-expired tag safelist entry matching `(tag_type, value)`.
    pub fn find_safelist_by_tag(
        &self,
        tag_type: &str,
        value: &str,
    ) -> StoreResult<Option<SafelistEntry>> {
        self.find_list_by_tag("safelist", tag_type, value)
    }

    /// Find an enabled, non-expired signature safelist entry matching `signature_name`.
    pub fn find_safelist_by_signature(
        &self,
        signature_name: &str,
    ) -> StoreResult<Option<SafelistEntry>> {
        let conn = self.conn()?;
        let now = fmt_dt(Utc::now());
        let data: Option<String> = conn
            .query_row(
                "SELECT data FROM safelist
                 WHERE enabled = 1
                   AND entry_type = 'signature'
                   AND sig_name = ?1
                   AND (expiry_ts IS NULL OR expiry_ts > ?2)
                 LIMIT 1",
                params![signature_name, now],
                |r| r.get(0),
            )
            .optional()?;
        data.map(|d| Ok(serde_json::from_str(&d)?)).transpose()
    }

    pub fn search_safelist(
        &self,
        query: &str,
        offset: u64,
        rows: u64,
        sort: Option<&str>,
        user_classification: Option<&str>,
        markings: Option<&ClassificationEngine>,
    ) -> StoreResult<SearchResult<SafelistEntry>> {
        self.search_typed(
            &SAFELIST_SCHEMA,
            query,
            offset,
            rows,
            sort,
            user_classification,
            markings,
        )
    }

    fn find_list_by_hash<T: DeserializeOwned>(
        &self,
        table: &str,
        sha256: Option<&str>,
        sha1: Option<&str>,
        md5: Option<&str>,
    ) -> StoreResult<Option<T>> {
        let mut conds = Vec::new();
        let mut binds: Vec<SqlValue> = Vec::new();
        if let Some(s) = sha256.map(str::trim).filter(|s| !s.is_empty()) {
            conds.push("hash_sha256 = ?");
            binds.push(SqlValue::Text(s.to_ascii_lowercase()));
        }
        if let Some(s) = sha1.map(str::trim).filter(|s| !s.is_empty()) {
            conds.push("hash_sha1 = ?");
            binds.push(SqlValue::Text(s.to_ascii_lowercase()));
        }
        if let Some(s) = md5.map(str::trim).filter(|s| !s.is_empty()) {
            conds.push("hash_md5 = ?");
            binds.push(SqlValue::Text(s.to_ascii_lowercase()));
        }
        if conds.is_empty() {
            return Ok(None);
        }

        let mut any_hash = format!("({})", conds.join(" OR "));
        // MD5 and SHA-1 collisions can be made on purpose. When an allowlist entry also has a
        // SHA-256 it must match, or a benign file would vouch for its malicious twin.
        if table == "safelist" {
            if let Some(s) = sha256.map(str::trim).filter(|s| !s.is_empty()) {
                any_hash.push_str(" AND COALESCE(hash_sha256, '') IN ('', ?)");
                binds.push(SqlValue::Text(s.to_ascii_lowercase()));
            }
        }
        let now = fmt_dt(Utc::now());
        binds.push(SqlValue::Text(now));

        let sql = format!(
            "SELECT data FROM {table}
             WHERE enabled = 1
               AND {any_hash}
               AND (expiry_ts IS NULL OR expiry_ts > ?)
             LIMIT 1"
        );
        let conn = self.conn()?;
        let param_refs: Vec<&dyn ToSql> = binds.iter().map(|v| v as &dyn ToSql).collect();
        let data: Option<String> = conn
            .query_row(&sql, param_refs.as_slice(), |r| r.get(0))
            .optional()?;
        data.map(|d| Ok(serde_json::from_str(&d)?)).transpose()
    }

    fn find_list_by_tag<T: DeserializeOwned>(
        &self,
        table: &str,
        tag_type: &str,
        value: &str,
    ) -> StoreResult<Option<T>> {
        let conn = self.conn()?;
        let now = fmt_dt(Utc::now());
        let sql = format!(
            "SELECT data FROM {table}
             WHERE enabled = 1
               AND entry_type = 'tag'
               AND LOWER(tag_type) = LOWER(?1)
               AND tag_value = ?2
               AND (expiry_ts IS NULL OR expiry_ts > ?3)
             LIMIT 1"
        );
        let data: Option<String> = conn
            .query_row(&sql, params![tag_type, value, now], |r| r.get(0))
            .optional()?;
        data.map(|d| Ok(serde_json::from_str(&d)?)).transpose()
    }

    // ------------------------------------------------------------------------
    // Users, Auth, Sessions & Seeding
    // ------------------------------------------------------------------------

    pub fn put_user(&self, user: &User) -> StoreResult<()> {
        self.write_user(user, true)
    }

    /// Insert a brand-new user. Fails with [`StoreError::Conflict`] when the username already
    /// exists, so a "create" can never silently overwrite an existing account.
    pub fn create_user(&self, user: &User) -> StoreResult<()> {
        self.write_user(user, false)
    }

    fn write_user(&self, user: &User, upsert: bool) -> StoreResult<()> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        Self::write_user_in_tx(&tx, user, upsert)?;
        tx.commit()?;
        Ok(())
    }

    /// Create an account for somebody signing in through an identity provider for the first time,
    /// and tie it to their identity there.
    ///
    /// The checks and the writes are one step. Otherwise two people whose names come out the same
    /// could sign in together and share an account.
    pub fn create_sso_user(
        &self,
        user: &User,
        provider_id: &str,
        issuer: &str,
        subject: &str,
    ) -> StoreResult<SsoAccount> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let linked: Option<String> = tx
            .query_row(
                "SELECT username FROM oidc_identities
                 WHERE provider_id = ?1 AND issuer = ?2 AND subject = ?3",
                params![provider_id, issuer, subject],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(username) = linked {
            return Ok(SsoAccount::AlreadyLinked(username));
        }
        // Ownership checks ignore case, so `alice` must not be created beside a local `Alice`. A
        // deleted name stays retired.
        let taken: i64 = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM users WHERE LOWER(username) = LOWER(?1))
                 OR EXISTS(SELECT 1 FROM deleted_usernames WHERE LOWER(username) = LOWER(?1))",
            params![user.username],
            |r| r.get(0),
        )?;
        if taken != 0 {
            return Ok(SsoAccount::NameTaken);
        }
        Self::write_user_in_tx(&tx, user, false)?;
        tx.execute(
            "INSERT INTO oidc_identities (provider_id, issuer, subject, username, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                provider_id,
                issuer,
                subject,
                user.username,
                fmt_dt(Utc::now())
            ],
        )?;
        tx.commit()?;
        Ok(SsoAccount::Created)
    }

    fn write_user_in_tx(
        tx: &rusqlite::Transaction<'_>,
        user: &User,
        upsert: bool,
    ) -> StoreResult<()> {
        if !upsert {
            let exists: i64 = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM users WHERE username = ?1)",
                params![user.username],
                |r| r.get(0),
            )?;
            if exists != 0 {
                return Err(StoreError::Conflict(format!(
                    "User '{}' already exists",
                    user.username
                )));
            }
        }
        let data = serde_json::to_string(user)?;
        // Persist password_hash and api_key key_hashes out-of-band because
        // `gantry_models::User` intentionally marks both `#[serde(skip_serializing)]`.
        let key_hashes: BTreeMap<String, String> = user
            .api_keys
            .iter()
            .map(|(k, rec)| (k.clone(), rec.key_hash.clone()))
            .collect();
        let key_hashes_json = serde_json::to_string(&key_hashes)?;

        tx.execute(
            "INSERT INTO users (
                username, is_admin, is_active, classification, created,
                password_hash, api_key_hashes_json, data
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(username) DO UPDATE SET
                is_admin = excluded.is_admin,
                is_active = excluded.is_active,
                classification = excluded.classification,
                created = excluded.created,
                password_hash = excluded.password_hash,
                api_key_hashes_json = excluded.api_key_hashes_json,
                data = excluded.data",
            params![
                user.username,
                if user.is_admin { 1i64 } else { 0i64 },
                if user.is_active { 1i64 } else { 0i64 },
                user.classification,
                fmt_dt(user.created),
                user.password_hash,
                key_hashes_json,
                data,
            ],
        )?;

        // Sync indexed `api_keys` table for O(1) lookup by SHA-256 key hash.
        tx.execute(
            "DELETE FROM api_keys WHERE username = ?1",
            params![user.username],
        )?;
        for (name, rec) in &user.api_keys {
            if rec.key_hash.is_empty() || rec.key_hash.starts_with("$argon2") {
                continue;
            }
            let acl_json = serde_json::to_string(&rec.acl)?;
            tx.execute(
                "INSERT OR REPLACE INTO api_keys (
                    key_hash, username, name, acl_json, created, last_used, expiry_ts
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    rec.key_hash.to_ascii_lowercase(),
                    user.username,
                    name,
                    acl_json,
                    fmt_dt(rec.created),
                    rec.last_used.map(fmt_dt),
                    rec.expiry_ts.map(fmt_dt),
                ],
            )?;
        }
        Ok(())
    }

    pub fn get_user(&self, username: &str) -> StoreResult<Option<User>> {
        let conn = self.conn()?;
        let row: Option<(String, String, String)> = conn
            .query_row(
                "SELECT data, password_hash, api_key_hashes_json
                 FROM users WHERE username = ?1",
                params![username],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((d, ph, kh)) = row else {
            return Ok(None);
        };
        let mut user = hydrate_user(&d, ph, &kh)?;
        overlay_api_key_last_used(&conn, &mut user)?;
        Ok(Some(user))
    }

    pub fn list_users(&self) -> StoreResult<Vec<User>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT data, password_hash, api_key_hashes_json FROM users ORDER BY username ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (d, ph, kh) = r?;
            let mut user = hydrate_user(&d, ph, &kh)?;
            overlay_api_key_last_used(&conn, &mut user)?;
            out.push(user);
        }
        Ok(out)
    }

    pub fn delete_user(&self, username: &str) -> StoreResult<bool> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM sessions WHERE username = ?1",
            params![username],
        )?;
        tx.execute(
            "DELETE FROM api_keys WHERE username = ?1",
            params![username],
        )?;
        tx.execute(
            "DELETE FROM user_mfa WHERE username = ?1",
            params![username],
        )?;
        tx.execute(
            "DELETE FROM password_changes_due WHERE username = ?1",
            params![username],
        )?;
        let transfer_prefix = format!("transfer:{username}:");
        let direct_prefix = format!("{username}:");
        tx.execute(
            "DELETE FROM idempotency_keys
             WHERE substr(key, 1, length(?1)) = ?1
                OR substr(key, 1, length(?2)) = ?2
                OR (instr(key, ':') > 0 AND substr(key, instr(key, ':') + 1, length(?2)) = ?2)",
            params![&transfer_prefix, &direct_prefix],
        )?;
        let _ = revoke_shares_for_creator_in_tx(&tx, username)?;

        // Disable all workflows created by the deleted user (column + JSON payload).
        let wf_rows: Vec<(String, String)> = {
            let mut stmt = tx.prepare(
                "SELECT workflow_id, data FROM workflows
                 WHERE enabled = 1 AND json_extract(data, '$.creator') = ?1",
            )?;
            let mapped = stmt.query_map(params![username], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?;
            mapped.collect::<Result<Vec<_>, _>>()?
        };
        for (wf_id, raw) in wf_rows {
            if let Ok(mut wf) = serde_json::from_str::<Workflow>(&raw) {
                wf.enabled = false;
                let updated_json = serde_json::to_string(&wf)?;
                tx.execute(
                    "UPDATE workflows SET enabled = 0, data = ?1 WHERE workflow_id = ?2",
                    params![updated_json, wf_id],
                )?;
            } else {
                tx.execute(
                    "UPDATE workflows SET enabled = 0 WHERE workflow_id = ?1",
                    params![wf_id],
                )?;
            }
        }

        let deleted = tx.execute("DELETE FROM users WHERE username = ?1", params![username])?;
        if deleted > 0 {
            tx.execute(
                "INSERT OR REPLACE INTO deleted_usernames (username, deleted_at)
                 VALUES (?1, ?2)",
                params![username, fmt_dt(Utc::now())],
            )?;
        }
        tx.commit()?;
        Ok(deleted > 0)
    }

    /// Check whether `username` was previously deleted and tombstoned.
    pub fn is_username_deleted(&self, username: &str) -> StoreResult<bool> {
        let conn = self.conn()?;
        let found: i64 = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM deleted_usernames WHERE LOWER(username) = LOWER(?1))",
            params![username],
            |r| r.get(0),
        )?;
        Ok(found != 0)
    }

    /// Atomically add an API key to an existing active user inside an IMMEDIATE transaction.
    /// Returns `Ok(false)` if the user does not exist or is inactive, and
    /// [`StoreError::Conflict`] if the user already has a key with that name.
    pub fn add_user_api_key(
        &self,
        username: &str,
        key_name: &str,
        key: ApiKeyRecord,
    ) -> StoreResult<bool> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let row: Option<(String, String, String, i64)> = tx
            .query_row(
                "SELECT data, password_hash, api_key_hashes_json, is_active
                 FROM users WHERE username = ?1",
                params![username],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let Some((d, ph, kh, is_active)) = row else {
            return Ok(false);
        };
        if is_active == 0 {
            return Ok(false);
        }
        let mut user = hydrate_user(&d, ph, &kh)?;
        if user.api_keys.contains_key(key_name) {
            return Err(StoreError::Conflict(format!(
                "An API key named '{key_name}' already exists; delete it first or choose another name"
            )));
        }
        user.api_keys.insert(key_name.to_string(), key.clone());
        let data = serde_json::to_string(&user)?;
        let key_hashes: BTreeMap<String, String> = user
            .api_keys
            .iter()
            .map(|(k, rec)| (k.clone(), rec.key_hash.clone()))
            .collect();
        let key_hashes_json = serde_json::to_string(&key_hashes)?;
        let changed = tx.execute(
            "UPDATE users SET api_key_hashes_json = ?1, data = ?2
             WHERE username = ?3 AND is_active = 1",
            params![key_hashes_json, data, username],
        )?;
        if changed == 0 {
            return Ok(false);
        }
        tx.execute(
            "DELETE FROM api_keys WHERE username = ?1 AND name = ?2",
            params![username, key_name],
        )?;
        if !key.key_hash.is_empty() && !key.key_hash.starts_with("$argon2") {
            let acl_json = serde_json::to_string(&key.acl)?;
            tx.execute(
                "INSERT OR REPLACE INTO api_keys (
                    key_hash, username, name, acl_json, created, last_used, expiry_ts
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    key.key_hash.to_ascii_lowercase(),
                    username,
                    key_name,
                    acl_json,
                    fmt_dt(key.created),
                    key.last_used.map(fmt_dt),
                    key.expiry_ts.map(fmt_dt),
                ],
            )?;
        }
        tx.commit()?;
        Ok(true)
    }

    /// Atomically remove a named API key from an existing user inside an IMMEDIATE transaction.
    /// Returns `Ok(false)` if the user or key does not exist.
    pub fn remove_user_api_key(&self, username: &str, key_name: &str) -> StoreResult<bool> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let row: Option<(String, String, String)> = tx
            .query_row(
                "SELECT data, password_hash, api_key_hashes_json
                 FROM users WHERE username = ?1",
                params![username],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((d, ph, kh)) = row else {
            return Ok(false);
        };
        let mut user = hydrate_user(&d, ph, &kh)?;
        if user.api_keys.remove(key_name).is_none() {
            return Ok(false);
        }
        let data = serde_json::to_string(&user)?;
        let key_hashes: BTreeMap<String, String> = user
            .api_keys
            .iter()
            .map(|(k, rec)| (k.clone(), rec.key_hash.clone()))
            .collect();
        let key_hashes_json = serde_json::to_string(&key_hashes)?;
        tx.execute(
            "UPDATE users SET api_key_hashes_json = ?1, data = ?2 WHERE username = ?3",
            params![key_hashes_json, data, username],
        )?;
        tx.execute(
            "DELETE FROM api_keys WHERE username = ?1 AND name = ?2",
            params![username, key_name],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Atomically revoke every API key belonging to `username`, clearing both `api_keys`
    /// and `users.data.api_keys` inside an IMMEDIATE transaction.
    pub fn revoke_all_user_api_keys(&self, username: &str) -> StoreResult<usize> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let deleted_indexed = tx.execute(
            "DELETE FROM api_keys WHERE username = ?1",
            params![username],
        )?;
        let row: Option<(String, String, String)> = tx
            .query_row(
                "SELECT data, password_hash, api_key_hashes_json
                 FROM users WHERE username = ?1",
                params![username],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let mut revoked = deleted_indexed;
        if let Some((d, ph, kh)) = row {
            let mut user = hydrate_user(&d, ph, &kh)?;
            revoked = revoked.max(user.api_keys.len());
            user.api_keys.clear();
            let data = serde_json::to_string(&user)?;
            tx.execute(
                "UPDATE users SET api_key_hashes_json = '{}', data = ?1 WHERE username = ?2",
                params![data, username],
            )?;
        }
        tx.commit()?;
        Ok(revoked)
    }

    /// Atomically update only `last_login` on an existing user without touching credentials,
    /// roles, active status, or API keys.
    pub fn update_user_last_login(&self, username: &str, ts: DateTime<Utc>) -> StoreResult<()> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let raw: Option<String> = tx
            .query_row(
                "SELECT data FROM users WHERE username = ?1",
                params![username],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(d) = raw {
            let mut user: User = serde_json::from_str(&d)?;
            user.last_login = Some(ts);
            let updated = serde_json::to_string(&user)?;
            tx.execute(
                "UPDATE users SET data = ?1 WHERE username = ?2",
                params![updated, username],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Atomically update only `settings` on an existing active user inside an IMMEDIATE transaction.
    pub fn update_user_settings_atomic(
        &self,
        username: &str,
        settings: &UserSettings,
    ) -> StoreResult<bool> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let row: Option<(String, i64)> = tx
            .query_row(
                "SELECT data, is_active FROM users WHERE username = ?1",
                params![username],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((d, is_active)) = row else {
            return Ok(false);
        };
        if is_active == 0 {
            return Ok(false);
        }
        let mut user: User = serde_json::from_str(&d)?;
        user.settings = settings.clone();
        let updated = serde_json::to_string(&user)?;
        let changed = tx.execute(
            "UPDATE users SET data = ?1 WHERE username = ?2 AND is_active = 1",
            params![updated, username],
        )?;
        tx.commit()?;
        Ok(changed == 1)
    }

    /// Atomically load, mutate, and persist an existing user inside an IMMEDIATE transaction
    /// without ever resurrecting a concurrently deleted user. Syncs `api_keys` only if changed.
    pub fn update_existing_user_atomic<F>(
        &self,
        username: &str,
        mutate: F,
    ) -> StoreResult<Option<User>>
    where
        F: FnOnce(&mut User) -> StoreResult<()>,
    {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let row: Option<(String, String, String)> = tx
            .query_row(
                "SELECT data, password_hash, api_key_hashes_json
                 FROM users WHERE username = ?1",
                params![username],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((d, ph, kh)) = row else {
            return Ok(None);
        };
        let mut user = hydrate_user(&d, ph, &kh)?;
        overlay_api_key_last_used(&tx, &mut user)?;
        let orig_keys = user.api_keys.clone();
        mutate(&mut user)?;

        let data = serde_json::to_string(&user)?;
        let key_hashes: BTreeMap<String, String> = user
            .api_keys
            .iter()
            .map(|(k, rec)| (k.clone(), rec.key_hash.clone()))
            .collect();
        let key_hashes_json = serde_json::to_string(&key_hashes)?;
        let changed = tx.execute(
            "UPDATE users SET
                is_admin = ?1,
                is_active = ?2,
                classification = ?3,
                created = ?4,
                password_hash = ?5,
                api_key_hashes_json = ?6,
                data = ?7
             WHERE username = ?8",
            params![
                if user.is_admin { 1i64 } else { 0i64 },
                if user.is_active { 1i64 } else { 0i64 },
                user.classification,
                fmt_dt(user.created),
                user.password_hash,
                key_hashes_json,
                data,
                username,
            ],
        )?;
        if changed == 0 {
            return Ok(None);
        }

        if user.api_keys != orig_keys {
            tx.execute(
                "DELETE FROM api_keys WHERE username = ?1",
                params![username],
            )?;
            for (name, rec) in &user.api_keys {
                if rec.key_hash.is_empty() || rec.key_hash.starts_with("$argon2") {
                    continue;
                }
                let acl_json = serde_json::to_string(&rec.acl)?;
                tx.execute(
                    "INSERT OR REPLACE INTO api_keys (
                        key_hash, username, name, acl_json, created, last_used, expiry_ts
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        rec.key_hash.to_ascii_lowercase(),
                        username,
                        name,
                        acl_json,
                        fmt_dt(rec.created),
                        rec.last_used.map(fmt_dt),
                        rec.expiry_ts.map(fmt_dt),
                    ],
                )?;
            }
        }

        tx.commit()?;
        Ok(Some(user))
    }

    /// Look up an active user by raw API key via O(1) indexed SHA-256 lookup in `api_keys`
    /// (falling back to Argon2 verification only for legacy Argon2-hashed keys).
    pub fn find_user_by_api_key(&self, raw_key: &str) -> StoreResult<Option<(User, ApiKeyRecord)>> {
        if raw_key.trim().is_empty() {
            return Ok(None);
        }
        let now = Utc::now();
        let candidate_hash = hash_api_key(raw_key);
        let conn = self.conn()?;

        // 1. O(1) indexed SHA-256 lookup in `api_keys`.
        let indexed: Option<(String, String, Option<String>, Option<String>)> = conn
            .query_row(
                "SELECT username, name, last_used, expiry_ts
                 FROM api_keys
                 WHERE key_hash = ?1",
                params![&candidate_hash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;

        if let Some((username, key_name, last_used_s, expiry_s)) = indexed {
            if let Some(exp_s) = expiry_s {
                if parse_dt(&exp_s).is_ok_and(|exp| exp <= now) {
                    return Ok(None);
                }
            }
            drop(conn);
            if let Some(user) = self.get_user(&username)? {
                if !user.is_active {
                    return Ok(None);
                }
                if let Some(mut rec) = user.api_keys.get(&key_name).cloned() {
                    if rec.expiry_ts.is_some_and(|exp| exp <= now) {
                        return Ok(None);
                    }
                    if let Some(lu_s) = last_used_s {
                        if let Ok(lu) = parse_dt(&lu_s) {
                            rec.last_used = Some(lu);
                        }
                    }
                    if verify_api_key(raw_key, &rec.key_hash) {
                        return Ok(Some((user, rec)));
                    }
                }
            }
            return Ok(None);
        }

        // 2. Fallback strictly for legacy Argon2-hashed API keys (empty set in normal operation).
        let mut stmt = conn.prepare(
            "SELECT data, password_hash, api_key_hashes_json
             FROM users
             WHERE is_active = 1 AND api_key_hashes_json LIKE '%$argon2%'",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        for r in rows {
            let (d, ph, kh) = r?;
            let user = hydrate_user(&d, ph, &kh)?;
            for rec in user.api_keys.values() {
                if rec.expiry_ts.is_some_and(|exp| exp <= now) {
                    continue;
                }
                if verify_api_key(raw_key, &rec.key_hash) {
                    return Ok(Some((user.clone(), rec.clone())));
                }
            }
        }
        Ok(None)
    }

    /// Debounced update of `api_keys.last_used` (writes at most once every 5 minutes per key)
    /// to avoid SQLite write amplification on high-throughput API key traffic.
    pub fn touch_api_key_last_used(&self, key_hash: &str, now: DateTime<Utc>) -> StoreResult<bool> {
        let normalized = key_hash.trim().to_ascii_lowercase();
        if normalized.is_empty() || normalized.starts_with("$argon2") {
            return Ok(false);
        }
        let conn = self.conn()?;
        let existing: Option<Option<String>> = conn
            .query_row(
                "SELECT last_used FROM api_keys WHERE key_hash = ?1",
                params![&normalized],
                |r| r.get(0),
            )
            .optional()?;
        let Some(last_used_opt) = existing else {
            return Ok(false);
        };
        if let Some(prev_s) = last_used_opt {
            if let Ok(prev_dt) = parse_dt(&prev_s) {
                if now.signed_duration_since(prev_dt) < ChronoDuration::minutes(5) {
                    return Ok(false);
                }
            }
        }
        let updated = conn.execute(
            "UPDATE api_keys SET last_used = ?1 WHERE key_hash = ?2",
            params![fmt_dt(now), &normalized],
        )?;
        Ok(updated > 0)
    }

    /// Look up a specific active user by username and raw API key.
    pub fn find_user_by_username_and_api_key(
        &self,
        username: &str,
        raw_key: &str,
    ) -> StoreResult<Option<(User, ApiKeyRecord)>> {
        let Some(user) = self.get_user(username)? else {
            return Ok(None);
        };
        if !user.is_active {
            return Ok(None);
        }
        let now = Utc::now();
        for rec in user.api_keys.values() {
            if rec.expiry_ts.is_some_and(|exp| exp <= now) {
                continue;
            }
            if verify_api_key(raw_key, &rec.key_hash) {
                return Ok(Some((user.clone(), rec.clone())));
            }
        }
        Ok(None)
    }

    /// Idempotently seed the default `admin` account with an Argon2id-hashed password.
    /// Returns `Ok(true)` if the admin account was created, or `Ok(false)` if it already exists.
    pub fn seed_default_admin(&self, password: &str, classification: &str) -> StoreResult<bool> {
        if self.get_user("admin")?.is_some() {
            return Ok(false);
        }

        let password_hash = hash_password(password)?;
        let admin = User {
            username: "admin".to_string(),
            name: "Administrator".to_string(),
            email: Some("admin@gantry.local".to_string()),
            classification: classification.to_string(),
            roles: vec![
                "administration".to_string(),
                "submission_create".to_string(),
                "submission_view".to_string(),
                "submission_manage".to_string(),
                "submission_delete".to_string(),
                "alert_view".to_string(),
                "alert_manage".to_string(),
                "signature_view".to_string(),
                "signature_manage".to_string(),
                "badlist_view".to_string(),
                "badlist_manage".to_string(),
                "safelist_view".to_string(),
                "safelist_manage".to_string(),
                "workflow_view".to_string(),
                "workflow_manage".to_string(),
                "file_detail".to_string(),
                "file_download".to_string(),
            ],
            is_admin: true,
            is_active: true,
            password_hash,
            api_keys: BTreeMap::new(),
            settings: UserSettings {
                classification: classification.to_string(),
                ..UserSettings::default()
            },
            groups: vec!["ADMINS".to_string()],
            created: Utc::now(),
            last_login: None,
        };

        self.put_user(&admin)?;
        Ok(true)
    }

    // ------------------------------------------------------------------------
    // Sessions
    // ------------------------------------------------------------------------

    pub fn create_session(&self, username: &str, ttl_secs: i64) -> StoreResult<Session> {
        self.create_session_with(username, ttl_secs, false)
    }

    /// Like [`Self::create_session`], recording whether a second factor was used.
    pub fn create_session_with(
        &self,
        username: &str,
        ttl_secs: i64,
        second_factor: bool,
    ) -> StoreResult<Session> {
        let raw_now = Utc::now();
        let now = DateTime::from_timestamp_micros(raw_now.timestamp_micros()).unwrap_or(raw_now);
        let session = Session {
            token: generate_session_token(),
            username: username.to_string(),
            created_at: now,
            expires_at: now + ChronoDuration::seconds(ttl_secs.max(1)),
            second_factor,
            password_change_due: self.is_password_change_due(username)?,
        };
        self.put_session(&session)?;
        Ok(session)
    }

    /// Set or clear that `username` must choose a new password at the next sign-in, and before doing
    /// anything else in the sessions that are open.
    pub fn set_password_change_due(&self, username: &str, is_due: bool) -> StoreResult<()> {
        let conn = self.conn()?;
        let change = if is_due {
            "INSERT OR IGNORE INTO password_changes_due (username) VALUES (?1)"
        } else {
            "DELETE FROM password_changes_due WHERE username = ?1"
        };
        conn.execute(change, params![username])?;
        Ok(())
    }

    pub fn is_password_change_due(&self, username: &str) -> StoreResult<bool> {
        let conn = self.conn()?;
        Ok(conn.query_row(
            &format!("SELECT {PASSWORD_CHANGE_DUE} FROM (SELECT ?1 AS username) account"),
            params![username],
            |r| r.get(0),
        )?)
    }

    pub fn put_session(&self, session: &Session) -> StoreResult<()> {
        let conn = self.conn()?;
        let token_hash = hash_api_key(&session.token);
        conn.execute(
            "INSERT INTO sessions (token, username, created_at, expires_at, last_active_at, second_factor)
             VALUES (?1, ?2, ?3, ?4, ?3, ?5)
             ON CONFLICT(token) DO UPDATE SET
                username = excluded.username,
                created_at = excluded.created_at,
                expires_at = excluded.expires_at,
                last_active_at = excluded.last_active_at,
                second_factor = excluded.second_factor",
            params![
                token_hash,
                session.username,
                fmt_dt(session.created_at),
                fmt_dt(session.expires_at),
                session.second_factor,
            ],
        )?;
        Ok(())
    }

    /// Fetch an active (non-expired) session strictly by SHA-256 hash of the raw bearer token.
    /// Returns `None` if missing or expired.
    pub fn get_session(&self, token: &str) -> StoreResult<Option<Session>> {
        let conn = self.conn()?;
        let token_hash = hash_api_key(token);
        let row: Option<(String, String, String, String, bool, bool)> = conn
            .query_row(
                &format!(
                    "SELECT token, username, created_at, expires_at, second_factor, {PASSWORD_CHANGE_DUE}
                     FROM sessions account WHERE token = ?1"
                ),
                params![&token_hash],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()?;
        let Some((stored_tok, username, created_s, expires_s, second_factor, password_change_due)) =
            row
        else {
            return Ok(None);
        };
        let created_at = parse_dt(&created_s)?;
        let expires_at = parse_dt(&expires_s)?;
        if expires_at <= Utc::now() {
            let _ = conn.execute(
                "DELETE FROM sessions WHERE token = ?1",
                params![&stored_tok],
            );
            return Ok(None);
        }
        Ok(Some(Session {
            token: token.to_string(),
            username,
            created_at,
            expires_at,
            second_factor,
            password_change_due,
        }))
    }

    /// Like [`Self::get_session`], but a session nobody has used for `idle_secs` is deleted and
    /// `None` is returned. An `idle_secs` of 0 or less sets no limit.
    ///
    /// `by_person` says that somebody is at the screen, which restarts the clock. A page that
    /// refreshes itself must pass `false`, or an unattended one would never be signed out.
    pub fn get_active_session(
        &self,
        token: &str,
        idle_secs: i64,
        by_person: bool,
    ) -> StoreResult<Option<Session>> {
        /// Saves writing to the database on every request.
        const RECORD_EVERY_SECS: i64 = 10;

        if idle_secs <= 0 {
            return self.get_session(token);
        }
        let conn = self.conn()?;
        let token_hash = hash_api_key(token);
        let now = Utc::now();
        // End it before looking it up. The other way round, two requests at the same moment could
        // both find it, and the one that did not delete it would be let in.
        conn.execute(
            "DELETE FROM sessions
             WHERE token = ?1 AND COALESCE(last_active_at, created_at) <= ?2",
            params![
                &token_hash,
                fmt_dt(now - ChronoDuration::seconds(idle_secs))
            ],
        )?;
        if by_person {
            conn.execute(
                "UPDATE sessions SET last_active_at = ?2
                 WHERE token = ?1 AND COALESCE(last_active_at, created_at) <= ?3",
                params![
                    &token_hash,
                    fmt_dt(now),
                    fmt_dt(now - ChronoDuration::seconds(RECORD_EVERY_SECS.min(idle_secs / 4)))
                ],
            )?;
        }
        drop(conn);
        self.get_session(token)
    }

    pub fn delete_session(&self, token: &str) -> StoreResult<bool> {
        let conn = self.conn()?;
        let token_hash = hash_api_key(token);
        let deleted = conn.execute(
            "DELETE FROM sessions WHERE token = ?1",
            params![&token_hash],
        )?;
        Ok(deleted > 0)
    }

    /// Revoke every active session belonging to `username` (e.g., on password change or account deactivation).
    pub fn delete_user_sessions(&self, username: &str) -> StoreResult<u64> {
        let conn = self.conn()?;
        let deleted = conn.execute(
            "DELETE FROM sessions WHERE username = ?1",
            params![username],
        )?;
        Ok(deleted as u64)
    }

    /// Revoke every active session belonging to `username` except the caller's current session
    /// token (if any). Used when enabling MFA so potentially stolen prior sessions are invalidated.
    pub fn delete_user_sessions_except(
        &self,
        username: &str,
        keep_token: Option<&str>,
    ) -> StoreResult<u64> {
        let conn = self.conn()?;
        let deleted = match keep_token {
            Some(tok) if !tok.trim().is_empty() => {
                let token_hash = hash_api_key(tok);
                conn.execute(
                    "DELETE FROM sessions WHERE username = ?1 AND token != ?2",
                    params![username, &token_hash],
                )?
            }
            _ => conn.execute(
                "DELETE FROM sessions WHERE username = ?1",
                params![username],
            )?,
        };
        Ok(deleted as u64)
    }

    pub fn purge_expired_sessions(&self, now: DateTime<Utc>) -> StoreResult<u64> {
        let conn = self.conn()?;
        let deleted = conn.execute(
            "DELETE FROM sessions WHERE expires_at <= ?1",
            params![fmt_dt(now)],
        )?;
        Ok(deleted as u64)
    }

    // ------------------------------------------------------------------------
    // Ontologies
    // ------------------------------------------------------------------------

    pub fn put_ontology(&self, key: &str, record: &OntologyRecord) -> StoreResult<()> {
        let conn = self.conn()?;
        let data = serde_json::to_string(record)?;
        conn.execute(
            "INSERT INTO ontologies (key, sid, sha256, service_name, classification, data)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(key) DO UPDATE SET
                sid = excluded.sid,
                sha256 = excluded.sha256,
                service_name = excluded.service_name,
                classification = excluded.classification,
                data = excluded.data",
            params![
                key,
                record.submission.sid,
                record.file.sha256.to_ascii_lowercase(),
                record.service.name,
                record.classification,
                data,
            ],
        )?;
        Ok(())
    }

    pub fn get_ontology(&self, key: &str) -> StoreResult<Option<OntologyRecord>> {
        let conn = self.conn()?;
        let data: Option<String> = conn
            .query_row(
                "SELECT data FROM ontologies WHERE key = ?1",
                params![key],
                |r| r.get(0),
            )
            .optional()?;
        data.map(|d| Ok(serde_json::from_str(&d)?)).transpose()
    }

    pub fn get_ontologies_for_submission(&self, sid: &str) -> StoreResult<Vec<OntologyRecord>> {
        let conn = self.conn()?;
        let mut stmt =
            conn.prepare("SELECT data FROM ontologies WHERE sid = ?1 ORDER BY key ASC")?;
        let rows = stmt.query_map(params![sid], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }

    // ------------------------------------------------------------------------
    // CDR Policies
    // ------------------------------------------------------------------------

    /// List all stored CDR policies ordered with built-in presets first, then alphabetically by name.
    pub fn list_cdr_policies(&self) -> StoreResult<Vec<CdrPolicy>> {
        let conn = self.conn()?;
        let mut stmt =
            conn.prepare("SELECT data FROM cdr_policies ORDER BY is_builtin DESC, name ASC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }

    /// Fetch a single CDR policy by exact name.
    pub fn get_cdr_policy(&self, name: &str) -> StoreResult<Option<CdrPolicy>> {
        let conn = self.conn()?;
        let data: Option<String> = conn
            .query_row(
                "SELECT data FROM cdr_policies WHERE name = ?1",
                params![name],
                |r| r.get(0),
            )
            .optional()?;
        data.map(|d| Ok(serde_json::from_str(&d)?)).transpose()
    }

    /// Insert or update a named CDR policy.
    pub fn put_cdr_policy(&self, policy: &CdrPolicy) -> StoreResult<()> {
        let trimmed = policy.name.trim();
        if trimmed.is_empty() {
            return Err(StoreError::InvalidKey(
                "CDR policy name must not be empty".to_string(),
            ));
        }
        let conn = self.conn()?;
        let data = serde_json::to_string(policy)?;
        conn.execute(
            "INSERT INTO cdr_policies (name, is_builtin, updated_at, data)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(name) DO UPDATE SET
                is_builtin = excluded.is_builtin,
                updated_at = excluded.updated_at,
                data = excluded.data",
            params![
                trimmed,
                if policy.is_builtin { 1i64 } else { 0i64 },
                fmt_dt(policy.updated_at),
                data,
            ],
        )?;
        Ok(())
    }

    /// Delete a CDR policy by name. Refuses to delete the built-in `"default"` policy.
    pub fn delete_cdr_policy(&self, name: &str) -> StoreResult<bool> {
        let trimmed = name.trim();
        if trimmed.eq_ignore_ascii_case("default") {
            return Err(StoreError::InvalidKey(
                "cannot delete built-in 'default' CDR policy".to_string(),
            ));
        }
        let conn = self.conn()?;
        let deleted = conn.execute("DELETE FROM cdr_policies WHERE name = ?1", params![trimmed])?;
        Ok(deleted > 0)
    }

    /// Idempotently seed built-in CDR policies (`default`, `strict`, `permissive`) if missing.
    /// Returns the number of newly inserted policies.
    pub fn seed_default_cdr_policies(&self) -> StoreResult<usize> {
        let conn = self.conn()?;
        seed_default_cdr_policies_on_conn(&conn)
    }

    // ------------------------------------------------------------------------
    // Gatekeeper Workflow Profiles
    // ------------------------------------------------------------------------

    /// List all Gatekeeper profiles ordered with built-in presets first, then alphabetically.
    pub fn list_gatekeeper_profiles(&self) -> StoreResult<Vec<GatekeeperProfile>> {
        let conn = self.conn()?;
        let mut stmt = conn
            .prepare("SELECT data FROM gatekeeper_profiles ORDER BY is_builtin DESC, name ASC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }

    /// Fetch a single Gatekeeper profile by exact name.
    pub fn get_gatekeeper_profile(&self, name: &str) -> StoreResult<Option<GatekeeperProfile>> {
        let conn = self.conn()?;
        let data: Option<String> = conn
            .query_row(
                "SELECT data FROM gatekeeper_profiles WHERE name = ?1",
                params![name],
                |r| r.get(0),
            )
            .optional()?;
        data.map(|d| Ok(serde_json::from_str(&d)?)).transpose()
    }

    /// Insert or update a named Gatekeeper profile.
    pub fn put_gatekeeper_profile(&self, profile: &GatekeeperProfile) -> StoreResult<()> {
        let trimmed = profile.name.trim();
        if trimmed.is_empty() {
            return Err(StoreError::InvalidKey(
                "Gatekeeper profile name must not be empty".to_string(),
            ));
        }
        let conn = self.conn()?;
        let data = serde_json::to_string(profile)?;
        conn.execute(
            "INSERT INTO gatekeeper_profiles (name, is_builtin, updated_at, data)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(name) DO UPDATE SET
                is_builtin = excluded.is_builtin,
                updated_at = excluded.updated_at,
                data = excluded.data",
            params![
                trimmed,
                if profile.is_builtin { 1i64 } else { 0i64 },
                fmt_dt(profile.updated),
                data,
            ],
        )?;
        Ok(())
    }

    /// Delete a Gatekeeper profile by name. Refuses to delete built-in `"default"`.
    pub fn delete_gatekeeper_profile(&self, name: &str) -> StoreResult<bool> {
        let trimmed = name.trim();
        if trimmed.eq_ignore_ascii_case("default") {
            return Err(StoreError::InvalidKey(
                "cannot delete built-in 'default' Gatekeeper profile".to_string(),
            ));
        }
        let conn = self.conn()?;
        let deleted = conn.execute(
            "DELETE FROM gatekeeper_profiles WHERE name = ?1",
            params![trimmed],
        )?;
        Ok(deleted > 0)
    }

    // ------------------------------------------------------------------------
    // Proactive DLP Policies (JSON-backed to avoid crate cycles)
    // ------------------------------------------------------------------------

    pub fn list_dlp_policies_json(&self) -> StoreResult<Vec<serde_json::Value>> {
        let conn = self.conn()?;
        let mut stmt =
            conn.prepare("SELECT data FROM dlp_policies ORDER BY is_builtin DESC, name ASC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }

    pub fn get_dlp_policy_json(&self, name: &str) -> StoreResult<Option<serde_json::Value>> {
        let conn = self.conn()?;
        let data: Option<String> = conn
            .query_row(
                "SELECT data FROM dlp_policies WHERE name = ?1",
                params![name],
                |r| r.get(0),
            )
            .optional()?;
        data.map(|d| Ok(serde_json::from_str(&d)?)).transpose()
    }

    pub fn put_dlp_policy_json(
        &self,
        name: &str,
        is_builtin: bool,
        value: &serde_json::Value,
    ) -> StoreResult<()> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(StoreError::InvalidKey(
                "DLP policy name must not be empty".to_string(),
            ));
        }
        let conn = self.conn()?;
        let data = serde_json::to_string(value)?;
        conn.execute(
            "INSERT INTO dlp_policies (name, is_builtin, updated_at, data)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(name) DO UPDATE SET
                is_builtin = excluded.is_builtin,
                updated_at = excluded.updated_at,
                data = excluded.data",
            params![
                trimmed,
                if is_builtin { 1i64 } else { 0i64 },
                fmt_dt(Utc::now()),
                data,
            ],
        )?;
        Ok(())
    }

    pub fn delete_dlp_policy(&self, name: &str) -> StoreResult<bool> {
        let trimmed = name.trim();
        let conn = self.conn()?;
        let deleted = conn.execute("DELETE FROM dlp_policies WHERE name = ?1", params![trimmed])?;
        Ok(deleted > 0)
    }

    // ------------------------------------------------------------------------
    // External Intel & OSV TTL Cache (Quota Protection)
    // ------------------------------------------------------------------------

    pub fn get_intel_cache(&self, cache_key: &str) -> StoreResult<Option<serde_json::Value>> {
        let conn = self.conn()?;
        let now_str = fmt_dt(Utc::now());
        let data: Option<String> = conn
            .query_row(
                "SELECT data FROM intel_cache WHERE cache_key = ?1 AND expires_at > ?2",
                params![cache_key, now_str],
                |r| r.get(0),
            )
            .optional()?;
        data.map(|d| Ok(serde_json::from_str(&d)?)).transpose()
    }

    pub fn put_intel_cache(
        &self,
        cache_key: &str,
        provider: &str,
        ttl_secs: i64,
        value: &serde_json::Value,
    ) -> StoreResult<()> {
        let conn = self.conn()?;
        let expires_at = Utc::now() + ChronoDuration::seconds(ttl_secs.max(1));
        let data = serde_json::to_string(value)?;
        conn.execute(
            "INSERT INTO intel_cache (cache_key, provider, expires_at, data)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(cache_key) DO UPDATE SET
                provider = excluded.provider,
                expires_at = excluded.expires_at,
                data = excluded.data",
            params![cache_key, provider, fmt_dt(expires_at), data],
        )?;
        Ok(())
    }

    pub fn purge_expired_intel_cache(&self) -> StoreResult<u64> {
        let conn = self.conn()?;
        let deleted = conn.execute(
            "DELETE FROM intel_cache WHERE expires_at <= ?1",
            params![fmt_dt(Utc::now())],
        )?;
        Ok(deleted as u64)
    }

    // ------------------------------------------------------------------------
    // Directional Cross-Domain Policies
    // ------------------------------------------------------------------------

    pub fn list_directional_policies(&self) -> StoreResult<Vec<DirectionalPolicy>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT name, data FROM directional_policies ORDER BY is_builtin DESC, name ASC",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        rows.map(|row| {
            let (name, data) = row?;
            self.open_directional_policy(&name, &data)
        })
        .collect()
    }

    fn open_directional_policy(&self, name: &str, stored: &str) -> StoreResult<DirectionalPolicy> {
        let mut policy: DirectionalPolicy =
            self.open_document("directional_policies", name, stored)?;
        policy.decryption_passwords.retain(|p| !p.is_empty());
        Ok(policy)
    }

    pub fn get_directional_policy(&self, name: &str) -> StoreResult<Option<DirectionalPolicy>> {
        let conn = self.conn()?;
        let data: Option<String> = conn
            .query_row(
                "SELECT data FROM directional_policies WHERE name = ?1",
                params![name],
                |r| r.get(0),
            )
            .optional()?;
        data.map(|d| self.open_directional_policy(name, &d))
            .transpose()
    }

    pub fn put_directional_policy(&self, policy: &DirectionalPolicy) -> StoreResult<()> {
        let trimmed = policy.name.trim();
        if trimmed.is_empty() {
            return Err(StoreError::InvalidKey(
                "Directional policy name must not be empty".to_string(),
            ));
        }
        let conn = self.conn()?;
        let data = self.seal_document("directional_policies", trimmed, policy)?;
        conn.execute(
            "INSERT INTO directional_policies (name, is_builtin, updated_at, data)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(name) DO UPDATE SET
                is_builtin = excluded.is_builtin,
                updated_at = excluded.updated_at,
                data = excluded.data",
            params![
                trimmed,
                if policy.is_builtin { 1i64 } else { 0i64 },
                fmt_dt(policy.updated_at),
                data,
            ],
        )?;
        Ok(())
    }

    pub fn delete_directional_policy(&self, name: &str) -> StoreResult<bool> {
        let trimmed = name.trim();
        if matches!(
            trimmed.to_ascii_lowercase().as_str(),
            "one-way-low-to-high" | "bidirectional-controlled" | "external-exchange"
        ) {
            return Err(StoreError::InvalidKey(
                "cannot delete built-in directional policy".to_string(),
            ));
        }
        let conn = self.conn()?;
        let deleted = conn.execute(
            "DELETE FROM directional_policies WHERE name = ?1",
            params![trimmed],
        )?;
        Ok(deleted > 0)
    }

    // ------------------------------------------------------------------------
    // Transfer Quarantine & Approval Queue
    // ------------------------------------------------------------------------

    pub fn put_quarantine_item(&self, item: &TransferQuarantineItem) -> StoreResult<()> {
        put_quarantine_item_on(&*self.conn()?, item)
    }

    pub fn get_quarantine_item(&self, id: &str) -> StoreResult<Option<TransferQuarantineItem>> {
        let conn = self.conn()?;
        let data: Option<String> = conn
            .query_row(
                "SELECT data FROM transfer_quarantine WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()?;
        data.map(|d| Ok(serde_json::from_str(&d)?)).transpose()
    }

    pub fn list_quarantine_items(
        &self,
        status_filter: Option<&str>,
        limit: usize,
    ) -> StoreResult<Vec<TransferQuarantineItem>> {
        let conn = self.conn()?;
        let cap = limit.clamp(1, 500) as i64;
        let mut out = Vec::new();
        if let Some(st) = status_filter
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "all")
        {
            let mut stmt = conn.prepare(
                "SELECT data FROM transfer_quarantine WHERE status = ?1 ORDER BY created_at DESC LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![st, cap], |r| r.get::<_, String>(0))?;
            for r in rows {
                out.push(serde_json::from_str(&r?)?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT data FROM transfer_quarantine ORDER BY created_at DESC LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![cap], |r| r.get::<_, String>(0))?;
            for r in rows {
                out.push(serde_json::from_str(&r?)?);
            }
        }
        Ok(out)
    }

    /// Every transfer of a file, before or after cleaning, newest first. Decisions about a file must
    /// use this, because a list with a limit can leave out the transfer that matters.
    pub fn quarantine_items_for_file(
        &self,
        sha256: &str,
    ) -> StoreResult<Vec<TransferQuarantineItem>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT data FROM transfer_quarantine
             WHERE json_extract(data, '$.sha256') = ?1
                OR json_extract(data, '$.clean_sha256') = ?1
             ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map(params![sha256.trim().to_ascii_lowercase()], |r| {
            r.get::<_, String>(0)
        })?;
        rows.map(|data| Ok(serde_json::from_str(&data?)?)).collect()
    }

    /// One page of transfers, newest first, starting after `position`. Also returns the position of
    /// the next page, or `None` at the end.
    pub fn quarantine_page(
        &self,
        status: Option<&str>,
        submitter: Option<&str>,
        position: Option<&QuarantinePosition>,
        limit: usize,
    ) -> StoreResult<(Vec<TransferQuarantineItem>, Option<QuarantinePosition>)> {
        let status = status
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "all");
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT created_at, id, data FROM transfer_quarantine
             WHERE (?1 IS NULL OR status = ?1)
               AND (?2 IS NULL OR LOWER(submitter) = LOWER(?2))
               AND (?3 IS NULL OR (created_at, id) < (?3, ?4))
             ORDER BY created_at DESC, id DESC LIMIT ?5",
        )?;
        let rows = stmt.query_map(
            params![
                status,
                submitter,
                position.map(|p| &p.created_at),
                position.map(|p| &p.id),
                limit as i64
            ],
            |r| {
                let position = QuarantinePosition {
                    created_at: r.get(0)?,
                    id: r.get(1)?,
                };
                Ok((position, r.get::<_, String>(2)?))
            },
        )?;
        let mut items = Vec::new();
        let mut last = None;
        for row in rows {
            let (position, data) = row?;
            items.push(serde_json::from_str(&data)?);
            last = Some(position);
        }
        let next = last.filter(|_| items.len() == limit);
        Ok((items, next))
    }

    /// Transfers submitted or decided on from `from` to `to`, both included, oldest first. One that
    /// was submitted in one month and approved in the next is in the reports of both.
    pub fn quarantine_items_in_period(
        &self,
        from: Option<DateTime<Utc>>,
        to: Option<DateTime<Utc>>,
    ) -> StoreResult<Vec<TransferQuarantineItem>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT data FROM transfer_quarantine
             WHERE (?1 IS NULL OR created_at >= ?1 OR updated_at >= ?1)
               AND (?2 IS NULL OR created_at <= ?2)
             ORDER BY created_at ASC",
        )?;
        let is_inside =
            |at: DateTime<Utc>| from.is_none_or(|from| at >= from) && to.is_none_or(|to| at <= to);
        let mut out = Vec::new();
        let bounds = params![from.map(fmt_dt), to.map(fmt_dt)];
        for data in stmt.query_map(bounds, |r| r.get::<_, String>(0))? {
            let item: TransferQuarantineItem = serde_json::from_str(&data?)?;
            if is_inside(item.created_at) || item.approvals.iter().any(|a| is_inside(a.decided_at))
            {
                out.push(item);
            }
        }
        Ok(out)
    }

    /// Look up the local Gantry username bound to an external OIDC `(provider_id, issuer, subject)` tuple.
    pub fn get_oidc_identity(
        &self,
        provider_id: &str,
        issuer: &str,
        subject: &str,
    ) -> StoreResult<Option<String>> {
        let conn = self.conn()?;
        let uname: Option<String> = conn
            .query_row(
                "SELECT username FROM oidc_identities
                 WHERE provider_id = ?1 AND issuer = ?2 AND subject = ?3",
                params![provider_id, issuer, subject],
                |r| r.get(0),
            )
            .optional()?;
        Ok(uname)
    }

    /// Whether this account belongs to somebody who uses single sign-on.
    pub fn has_oidc_identity(&self, username: &str) -> StoreResult<bool> {
        let conn = self.conn()?;
        Ok(conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM oidc_identities WHERE username = ?1)",
            params![username],
            |r| r.get(0),
        )?)
    }

    /// Atomically allocate the next monotonic outbound sequence number (`>= 1`) for a diode channel.
    pub fn next_diode_send_sequence(&self, channel_id: &str) -> StoreResult<u64> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let now = fmt_dt(Utc::now());
        tx.execute(
            "INSERT INTO diode_channels (channel_id, direction, last_sequence, duplicate_count, missing_json, seen_json, updated_at)
             VALUES (?1, 'send', 0, 0, '[]', '[]', ?2)
             ON CONFLICT(channel_id, direction) DO NOTHING",
            params![channel_id, now],
        )?;
        let cur: i64 = tx.query_row(
            "SELECT last_sequence FROM diode_channels
             WHERE channel_id = ?1 AND direction = 'send'",
            params![channel_id],
            |r| r.get(0),
        )?;
        let next = (cur.max(0) as u64).saturating_add(1);
        tx.execute(
            "UPDATE diode_channels SET last_sequence = ?1, updated_at = ?2
             WHERE channel_id = ?3 AND direction = 'send'",
            params![next as i64, now, channel_id],
        )?;
        tx.commit()?;
        Ok(next)
    }

    /// Note a bundle that arrived but could not be scanned, so it is still accepted later even if
    /// newer bundles get through first. Does nothing for a sequence number already used.
    pub fn defer_diode_receive_sequence(
        &self,
        channel_id: &str,
        sequence_number: u64,
    ) -> StoreResult<()> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let now = fmt_dt(Utc::now());
        tx.execute(
            "INSERT INTO diode_channels (channel_id, direction, last_sequence, duplicate_count, missing_json, seen_json, updated_at)
             VALUES (?1, 'receive', 0, 0, '[]', '[]', ?2)
             ON CONFLICT(channel_id, direction) DO NOTHING",
            params![channel_id, now],
        )?;
        let (last_seq, missing_json): (i64, String) = tx.query_row(
            "SELECT last_sequence, missing_json FROM diode_channels
             WHERE channel_id = ?1 AND direction = 'receive'",
            params![channel_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let mut missing: Vec<u64> = serde_json::from_str(&missing_json).unwrap_or_default();
        // Only a correctly signed bundle gets here, so the list needs no limit of its own.
        if sequence_number > last_seq.max(0) as u64 && !missing.contains(&sequence_number) {
            missing.push(sequence_number);
            tx.execute(
                "UPDATE diode_channels SET missing_json = ?1, updated_at = ?2
                 WHERE channel_id = ?3 AND direction = 'receive'",
                params![serde_json::to_string(&missing)?, now, channel_id],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Atomically record an incoming high-side diode bundle sequence number, detecting duplicates
    /// (replay rejection) and missing sequence gaps. `received` is stored in the same step, because
    /// a bundle whose number is used but whose file is not listed would be lost.
    pub fn record_diode_receive_sequence(
        &self,
        channel_id: &str,
        sequence_number: u64,
        received: Option<&TransferQuarantineItem>,
    ) -> StoreResult<DiodeSequenceCheck> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let now = fmt_dt(Utc::now());
        tx.execute(
            "INSERT INTO diode_channels (channel_id, direction, last_sequence, duplicate_count, missing_json, seen_json, updated_at)
             VALUES (?1, 'receive', 0, 0, '[]', '[]', ?2)
             ON CONFLICT(channel_id, direction) DO NOTHING",
            params![channel_id, now],
        )?;
        let (last_seq_i64, dup_count_i64, missing_json, seen_json): (i64, i64, String, String) = tx
            .query_row(
                "SELECT last_sequence, duplicate_count, missing_json, seen_json
                 FROM diode_channels WHERE channel_id = ?1 AND direction = 'receive'",
                params![channel_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?;
        let last_seq = last_seq_i64.max(0) as u64;
        let mut dup_count = dup_count_i64.max(0) as u64;
        let mut missing: Vec<u64> = serde_json::from_str(&missing_json).unwrap_or_default();
        let mut seen: Vec<u64> = serde_json::from_str(&seen_json).unwrap_or_default();

        if seen.contains(&sequence_number)
            || (sequence_number <= last_seq && !missing.contains(&sequence_number))
        {
            dup_count = dup_count.saturating_add(1);
            tx.execute(
                "UPDATE diode_channels SET duplicate_count = ?1, updated_at = ?2
                 WHERE channel_id = ?3 AND direction = 'receive'",
                params![dup_count as i64, now, channel_id],
            )?;
            tx.commit()?;
            return Ok(DiodeSequenceCheck {
                channel_id: channel_id.to_string(),
                sequence_number,
                accepted: false,
                duplicate: true,
                previous_highest: last_seq,
                new_missing_sequences: Vec::new(),
                outstanding_missing_sequences: missing,
            });
        }

        // It has arrived now, whether it left a gap earlier or was deferred.
        missing.retain(|&m| m != sequence_number);
        let mut newly_missing = Vec::new();
        let new_highest = if sequence_number > last_seq {
            if last_seq > 0 && sequence_number > last_seq + 1 {
                // Bound gap recording to 1024 entries to avoid memory exhaustion on huge jumps
                let cap_end = sequence_number.min(last_seq.saturating_add(1025));
                for gap in (last_seq + 1)..cap_end {
                    newly_missing.push(gap);
                    if missing.len() < 4096 && !missing.contains(&gap) {
                        missing.push(gap);
                    }
                }
            }
            sequence_number
        } else {
            // Out-of-order arrival filling a previously missing slot
            last_seq
        };

        seen.push(sequence_number);
        if seen.len() > 2048 {
            let drain_count = seen.len() - 2048;
            seen.drain(0..drain_count);
        }

        tx.execute(
            "UPDATE diode_channels
             SET last_sequence = ?1, missing_json = ?2, seen_json = ?3, updated_at = ?4
             WHERE channel_id = ?5 AND direction = 'receive'",
            params![
                new_highest as i64,
                serde_json::to_string(&missing)?,
                serde_json::to_string(&seen)?,
                now,
                channel_id
            ],
        )?;
        if let Some(item) = received {
            put_quarantine_item_on(&tx, item)?;
        }
        tx.commit()?;

        Ok(DiodeSequenceCheck {
            channel_id: channel_id.to_string(),
            sequence_number,
            accepted: true,
            duplicate: false,
            previous_highest: last_seq,
            new_missing_sequences: newly_missing,
            outstanding_missing_sequences: missing,
        })
    }

    /// List persisted diode channels and their sequence state.
    pub fn list_diode_channels(&self) -> StoreResult<Vec<DiodeChannelState>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT channel_id, direction, last_sequence, duplicate_count, missing_json, updated_at
             FROM diode_channels ORDER BY channel_id, direction",
        )?;
        let rows = stmt
            .query_map([], |r| {
                let missing_s: String = r.get(4)?;
                Ok(DiodeChannelState {
                    channel_id: r.get(0)?,
                    direction: r.get(1)?,
                    last_sequence: r.get::<_, i64>(2)?.max(0) as u64,
                    duplicate_count: r.get::<_, i64>(3)?.max(0) as u64,
                    missing_sequences: serde_json::from_str(&missing_s).unwrap_or_default(),
                    updated_at: parse_dt(&r.get::<_, String>(5)?).unwrap_or_else(|_| Utc::now()),
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }
    /// inside an IMMEDIATE SQLite transaction (Council H4: prevents concurrent approve/reject
    /// races and expiry clobbering). Returns `Ok(true)` if the row transitioned, `Ok(false)` if
    /// the status no longer matched `expected_status`.
    pub fn transition_quarantine_item(
        &self,
        id: &str,
        expected_status: gantry_models::QuarantineStatus,
        updated: &TransferQuarantineItem,
    ) -> StoreResult<bool> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let data = serde_json::to_string(updated)?;
        let changed = tx.execute(
            "UPDATE transfer_quarantine
             SET status = ?1, expires_at = ?2, updated_at = ?3, data = ?4
             WHERE id = ?5 AND status = ?6",
            params![
                updated.status.as_str(),
                updated.expires_at.map(fmt_dt),
                fmt_dt(updated.updated_at),
                data,
                id,
                expected_status.as_str(),
            ],
        )?;
        tx.commit()?;
        Ok(changed == 1)
    }

    /// Compare-and-swap conditional update on a quarantined transfer checking both `status` and
    /// `updated_at` inside an IMMEDIATE transaction so concurrent multi-approver quorum votes
    /// never overwrite each other.
    pub fn transition_quarantine_item_cas(
        &self,
        id: &str,
        expected_status: gantry_models::QuarantineStatus,
        expected_updated_at: DateTime<Utc>,
        updated: &TransferQuarantineItem,
    ) -> StoreResult<bool> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let data = serde_json::to_string(updated)?;
        let changed = tx.execute(
            "UPDATE transfer_quarantine
             SET status = ?1, expires_at = ?2, updated_at = ?3, data = ?4
             WHERE id = ?5 AND status = ?6 AND updated_at = ?7",
            params![
                updated.status.as_str(),
                updated.expires_at.map(fmt_dt),
                fmt_dt(updated.updated_at),
                data,
                id,
                expected_status.as_str(),
                fmt_dt(expected_updated_at),
            ],
        )?;
        tx.commit()?;
        Ok(changed == 1)
    }

    /// Expired and rejected items whose files and share links have not been removed yet, longest ago
    /// first.
    pub fn quarantine_items_to_clean_up(
        &self,
        limit: usize,
    ) -> StoreResult<Vec<TransferQuarantineItem>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT data FROM transfer_quarantine
             WHERE status IN ('expired', 'rejected', 'remediated') AND cleaned_up = 0
             ORDER BY updated_at LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |r| r.get::<_, String>(0))?;
        rows.map(|data| Ok(serde_json::from_str(&data?)?)).collect()
    }

    pub fn mark_quarantine_item_cleaned_up(&self, id: &str) -> StoreResult<()> {
        self.conn()?.execute(
            "UPDATE transfer_quarantine SET cleaned_up = 1 WHERE id = ?1",
            params![id],
        )?;
        Ok(())
    }

    pub fn expire_quarantine_items(&self) -> StoreResult<u64> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let now = Utc::now();
        let now_str = fmt_dt(now);
        let rows: Vec<(String, String)> = {
            let mut stmt = tx.prepare(
                "SELECT id, data FROM transfer_quarantine
                 WHERE status IN ('pending_review', 'approved_released')
                   AND expires_at IS NOT NULL AND expires_at <= ?1",
            )?;
            let mapped = stmt.query_map(params![&now_str], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?;
            mapped.filter_map(Result::ok).collect()
        };
        let mut updated = 0u64;
        for (id, raw) in rows {
            if let Ok(mut item) = serde_json::from_str::<TransferQuarantineItem>(&raw) {
                item.status = gantry_models::QuarantineStatus::Expired;
                item.updated_at = now;
                let data = serde_json::to_string(&item)?;
                let changed = tx.execute(
                    "UPDATE transfer_quarantine
                     SET status = 'expired', updated_at = ?1, data = ?2
                     WHERE id = ?3 AND status IN ('pending_review', 'approved_released')",
                    params![fmt_dt(now), data, id],
                )?;
                updated += changed as u64;
            }
        }
        tx.commit()?;
        Ok(updated)
    }

    // ------------------------------------------------------------------------
    // External Share Links & Entity Dropboxes
    // ------------------------------------------------------------------------

    pub fn put_external_share(&self, share: &ExternalShare) -> StoreResult<()> {
        let conn = self.conn()?;
        let data = serde_json::to_string(share)?;
        conn.execute(
            "INSERT INTO external_shares (id, token_hash, passphrase_hash, created_by, revoked, expires_at, created_at, data)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(id) DO UPDATE SET
                revoked = excluded.revoked,
                expires_at = excluded.expires_at,
                data = excluded.data",
            params![
                share.id,
                share.token_hash,
                share.passphrase_hash,
                share.created_by,
                if share.revoked { 1i64 } else { 0i64 },
                fmt_dt(share.expires_at),
                fmt_dt(share.created_at),
                data,
            ],
        )?;
        Ok(())
    }

    pub fn get_external_share_by_id(&self, id: &str) -> StoreResult<Option<ExternalShare>> {
        let conn = self.conn()?;
        let row: Option<(String, Option<String>, String)> = conn
            .query_row(
                "SELECT token_hash, passphrase_hash, data FROM external_shares WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        row.map(|(th, ph, d)| {
            let mut s: ExternalShare = serde_json::from_str(&d)?;
            s.token_hash = th;
            s.passphrase_hash = ph;
            Ok(s)
        })
        .transpose()
    }

    pub fn get_external_share_by_token_hash(
        &self,
        token_hash: &str,
    ) -> StoreResult<Option<ExternalShare>> {
        let conn = self.conn()?;
        let row: Option<(String, Option<String>, String)> = conn
            .query_row(
                "SELECT token_hash, passphrase_hash, data FROM external_shares WHERE token_hash = ?1",
                params![token_hash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        row.map(|(th, ph, d)| {
            let mut s: ExternalShare = serde_json::from_str(&d)?;
            s.token_hash = th;
            s.passphrase_hash = ph;
            Ok(s)
        })
        .transpose()
    }

    /// A page of external shares, usable ones first and then newest first, and how many there are.
    /// `may_see` says which classifications count; the rest are left out of both.
    pub fn list_external_shares_page(
        &self,
        created_by: Option<&str>,
        active_only: bool,
        may_see: impl Fn(&str) -> bool,
        offset: u64,
        limit: u64,
    ) -> StoreResult<(Vec<ExternalShare>, u64)> {
        let conn = self.conn()?;
        let now = SqlValue::Text(fmt_dt(Utc::now()));
        let markings = conn
            .prepare("SELECT DISTINCT COALESCE(data ->> '$.classification', 'TLP:CLEAR') FROM external_shares")?
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        let mut binds: Vec<SqlValue> = markings
            .into_iter()
            .filter(|marking| may_see(marking))
            .map(SqlValue::Text)
            .collect();
        let mut conds = vec![format!(
            "COALESCE(data ->> '$.classification', 'TLP:CLEAR') IN ({})",
            vec!["?"; binds.len()].join(", ")
        )];

        if let Some(owner) = created_by.map(str::trim).filter(|s| !s.is_empty()) {
            conds.push("created_by = ?".to_string());
            binds.push(SqlValue::Text(owner.to_string()));
        }
        if active_only {
            conds.push("revoked = 0 AND expires_at > ?".to_string());
            binds.push(now.clone());
        }

        let where_sql = conds.join(" AND ");

        let count_refs: Vec<&dyn ToSql> = binds.iter().map(|v| v as &dyn ToSql).collect();
        let total: i64 = conn.query_row(
            &format!("SELECT COUNT(*) FROM external_shares WHERE {where_sql}"),
            count_refs.as_slice(),
            |r| r.get(0),
        )?;

        let cap = limit.clamp(1, 500) as i64;
        let off = offset as i64;
        let mut data_binds = binds;
        data_binds.push(now);
        data_binds.push(SqlValue::Integer(cap));
        data_binds.push(SqlValue::Integer(off));
        let data_refs: Vec<&dyn ToSql> = data_binds.iter().map(|v| v as &dyn ToSql).collect();

        let mut stmt = conn.prepare(&format!(
            "SELECT token_hash, passphrase_hash, data FROM external_shares
             WHERE {where_sql}
             ORDER BY (revoked = 0 AND expires_at > ?) DESC, created_at DESC, id
             LIMIT ? OFFSET ?"
        ))?;
        let rows = stmt.query_map(data_refs.as_slice(), |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (th, ph, d) = r?;
            let mut s: ExternalShare = serde_json::from_str(&d)?;
            s.token_hash = th;
            s.passphrase_hash = ph;
            out.push(s);
        }
        Ok((out, total.max(0) as u64))
    }

    /// Count active (non-revoked, non-expired) external shares created by `username`.
    pub fn count_active_external_shares_by_user(&self, username: &str) -> StoreResult<u64> {
        let conn = self.conn()?;
        let now_s = fmt_dt(Utc::now());
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM external_shares
             WHERE created_by = ?1 AND revoked = 0 AND expires_at > ?2",
            params![username, now_s],
            |r| r.get(0),
        )?;
        Ok(count.max(0) as u64)
    }

    /// Atomically revoke all active external shares created by `username`.
    pub fn revoke_shares_for_creator(&self, username: &str) -> StoreResult<usize> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let revoked = revoke_shares_for_creator_in_tx(&tx, username)?;
        tx.commit()?;
        Ok(revoked)
    }

    /// Atomically revoke all active external shares bound to a quarantined transfer item
    /// (matching either the quarantine item's `sha256`/`clean_sha256` or an uploaded file's `quarantine_id`).
    pub fn revoke_shares_for_quarantine(&self, quarantine_id: &str) -> StoreResult<usize> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let q_raw: Option<String> = tx
            .query_row(
                "SELECT data FROM transfer_quarantine WHERE id = ?1",
                params![quarantine_id],
                |r| r.get(0),
            )
            .optional()?;
        let mut target_shas: BTreeSet<String> = BTreeSet::new();
        if let Some(raw) = q_raw {
            if let Ok(item) = serde_json::from_str::<TransferQuarantineItem>(&raw) {
                if !item.sha256.trim().is_empty() {
                    target_shas.insert(item.sha256.trim().to_ascii_lowercase());
                }
                if let Some(clean) = item.clean_sha256 {
                    if !clean.trim().is_empty() {
                        target_shas.insert(clean.trim().to_ascii_lowercase());
                    }
                }
            }
        }

        let mut approved_shas: BTreeSet<String> = BTreeSet::new();
        for sha in &target_shas {
            let approved_elsewhere: bool = tx.query_row(
                "SELECT EXISTS(
                     SELECT 1 FROM transfer_quarantine
                     WHERE status = 'approved_released' AND id <> ?1
                       AND (json_extract(data, '$.sha256') = ?2
                            OR json_extract(data, '$.clean_sha256') = ?2)
                 )",
                params![quarantine_id, sha],
                |r| r.get(0),
            )?;
            if approved_elsewhere {
                approved_shas.insert(sha.clone());
            }
        }

        let active_shares: Vec<(String, String)> = {
            let mut stmt = tx.prepare("SELECT id, data FROM external_shares WHERE revoked = 0")?;
            let mapped =
                stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            mapped.collect::<Result<Vec<_>, _>>()?
        };

        let mut revoked = 0usize;
        for (share_id, raw) in active_shares {
            let Ok(mut share) = serde_json::from_str::<ExternalShare>(&raw) else {
                continue;
            };
            let matches_direct_qid = share.quarantine_id.as_deref() == Some(quarantine_id);
            // A share that names its own approval stands or falls with that item. Matching by hash is
            // only for shares without one, and not when another approval covers the same file.
            let matches_sha = share.quarantine_id.is_none()
                && share
                    .file_sha256
                    .as_deref()
                    .map(|s| s.trim().to_ascii_lowercase())
                    .is_some_and(|s| target_shas.contains(&s) && !approved_shas.contains(&s));
            let matches_upload = share
                .uploaded_files
                .iter()
                .any(|u| u.quarantine_id.as_deref() == Some(quarantine_id));
            if matches_direct_qid || matches_sha || matches_upload {
                share.revoked = true;
                let updated_json = serde_json::to_string(&share)?;
                let changed = tx.execute(
                    "UPDATE external_shares SET revoked = 1, data = ?1 WHERE id = ?2 AND revoked = 0",
                    params![updated_json, share_id],
                )?;
                revoked += changed;
            }
        }
        tx.commit()?;
        Ok(revoked)
    }

    /// Purge expired or revoked external shares older than `older_than`.
    pub fn purge_stale_external_shares(&self, older_than: DateTime<Utc>) -> StoreResult<u64> {
        let conn = self.conn()?;
        let cutoff = fmt_dt(older_than);
        let deleted = conn.execute(
            "DELETE FROM external_shares
             WHERE expires_at <= ?1 OR (revoked = 1 AND created_at <= ?1)",
            params![&cutoff],
        )?;
        Ok(deleted as u64)
    }

    pub fn revoke_external_share(&self, id: &str) -> StoreResult<bool> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let raw: Option<String> = tx
            .query_row(
                "SELECT data FROM external_shares WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(d) = raw else {
            return Ok(false);
        };
        let mut share: ExternalShare = serde_json::from_str(&d)?;
        share.revoked = true;
        let updated_json = serde_json::to_string(&share)?;
        tx.execute(
            "UPDATE external_shares SET revoked = 1, data = ?1 WHERE id = ?2",
            params![updated_json, id],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Atomically reserve a single use of an external share inside an IMMEDIATE transaction.
    /// Prevents TOCTOU races on `max_uses` and stale-write un-revocation.
    pub fn reserve_external_share_use(
        &self,
        token_hash: &str,
        allowed_modes: &[gantry_models::ShareMode],
    ) -> StoreResult<Option<ExternalShare>> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let row: Option<(String, Option<String>, String)> = tx
            .query_row(
                "SELECT token_hash, passphrase_hash, data FROM external_shares WHERE token_hash = ?1 AND revoked = 0",
                params![token_hash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((th, ph, raw)) = row else {
            return Ok(None);
        };
        let mut share: ExternalShare = serde_json::from_str(&raw)?;
        share.token_hash = th;
        share.passphrase_hash = ph;
        let now = Utc::now();
        if share.revoked || share.expires_at <= now {
            return Ok(None);
        }
        if !allowed_modes.contains(&share.mode) {
            return Ok(None);
        }
        if let Some(max) = share.max_uses {
            if share.use_count >= max {
                return Ok(None);
            }
        }
        share.use_count = share.use_count.saturating_add(1);
        share.last_accessed_at = Some(now);
        let updated_json = serde_json::to_string(&share)?;
        tx.execute(
            "UPDATE external_shares SET data = ?1 WHERE id = ?2 AND revoked = 0",
            params![updated_json, share.id],
        )?;
        tx.commit()?;
        Ok(Some(share))
    }

    /// Undo one [`Self::reserve_external_share_use`].
    pub fn return_external_share_use(&self, share_id: &str) -> StoreResult<()> {
        let conn = self.conn()?;
        conn.execute(
            "UPDATE external_shares
             SET data = json_set(data, '$.use_count', max(0, (data ->> '$.use_count') - 1))
             WHERE id = ?1",
            params![share_id],
        )?;
        Ok(())
    }

    /// Atomically append an uploaded file record to an external share without overwriting
    /// concurrent revocation or `use_count` changes. Retains at most the 200 most recent
    /// upload entries so the share JSON never grows unbounded.
    pub fn append_external_share_upload(
        &self,
        share_id: &str,
        upload: gantry_models::ShareUploadedFile,
    ) -> StoreResult<()> {
        const MAX_SHARE_UPLOADED_FILES: usize = 200;
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let raw: Option<String> = tx
            .query_row(
                "SELECT data FROM external_shares WHERE id = ?1",
                params![share_id],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(d) = raw {
            let mut share: ExternalShare = serde_json::from_str(&d)?;
            share.uploaded_files.push(upload);
            if share.uploaded_files.len() > MAX_SHARE_UPLOADED_FILES {
                let excess = share.uploaded_files.len() - MAX_SHARE_UPLOADED_FILES;
                share.uploaded_files.drain(..excess);
            }
            let updated_json = serde_json::to_string(&share)?;
            tx.execute(
                "UPDATE external_shares SET data = ?1 WHERE id = ?2",
                params![updated_json, share_id],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Atomically record a failed passphrase attempt on an external share and auto-revoke
    /// after `max_attempts` failures.
    pub fn record_share_passphrase_failure(
        &self,
        share_id: &str,
        max_attempts: u32,
    ) -> StoreResult<bool> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let raw: Option<String> = tx
            .query_row(
                "SELECT data FROM external_shares WHERE id = ?1",
                params![share_id],
                |r| r.get(0),
            )
            .optional()?;
        let mut locked = false;
        if let Some(d) = raw {
            let mut share: ExternalShare = serde_json::from_str(&d)?;
            share.failed_passphrase_attempts = share.failed_passphrase_attempts.saturating_add(1);
            if share.failed_passphrase_attempts >= max_attempts {
                share.revoked = true;
                locked = true;
            }
            let updated_json = serde_json::to_string(&share)?;
            tx.execute(
                "UPDATE external_shares SET revoked = ?1, data = ?2 WHERE id = ?3",
                params![
                    if share.revoked { 1i64 } else { 0i64 },
                    updated_json,
                    share_id
                ],
            )?;
        }
        tx.commit()?;
        Ok(locked)
    }

    // ------------------------------------------------------------------------
    // Watched Folder / Scheduled Transfer Connectors
    // ------------------------------------------------------------------------

    pub fn list_transfer_connectors(&self) -> StoreResult<Vec<TransferConnector>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare("SELECT data FROM transfer_connectors ORDER BY name ASC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }

    pub fn get_transfer_connector(&self, id: &str) -> StoreResult<Option<TransferConnector>> {
        let conn = self.conn()?;
        let data: Option<String> = conn
            .query_row(
                "SELECT data FROM transfer_connectors WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()?;
        data.map(|d| Ok(serde_json::from_str(&d)?)).transpose()
    }

    pub fn put_transfer_connector(&self, connector: &TransferConnector) -> StoreResult<()> {
        let conn = self.conn()?;
        let data = serde_json::to_string(connector)?;
        conn.execute(
            "INSERT INTO transfer_connectors (id, name, enabled, updated_at, data)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                enabled = excluded.enabled,
                updated_at = excluded.updated_at,
                data = excluded.data",
            params![
                connector.id,
                connector.name,
                if connector.enabled { 1i64 } else { 0i64 },
                fmt_dt(connector.updated_at),
                data,
            ],
        )?;
        Ok(())
    }

    pub fn delete_transfer_connector(&self, id: &str) -> StoreResult<bool> {
        let mut conn = self.conn()?;
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM connector_objects WHERE connector_id = ?1",
            params![id],
        )?;
        let deleted = tx.execute("DELETE FROM transfer_connectors WHERE id = ?1", params![id])?;
        tx.commit()?;
        Ok(deleted > 0)
    }

    /// Whether a connector has already ingested this exact version of a source object.
    pub fn connector_object_seen(
        &self,
        connector_id: &str,
        object_key: &str,
        version: &str,
    ) -> StoreResult<bool> {
        let conn = self.conn()?;
        Ok(conn
            .query_row(
                "SELECT 1 FROM connector_objects
                 WHERE connector_id = ?1 AND object_key = ?2 AND version = ?3",
                params![connector_id, object_key, version],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// The version last recorded for a source object, or `None` if it was never ingested.
    pub fn connector_object_version(
        &self,
        connector_id: &str,
        object_key: &str,
    ) -> StoreResult<Option<String>> {
        let conn = self.conn()?;
        Ok(conn
            .query_row(
                "SELECT version FROM connector_objects WHERE connector_id = ?1 AND object_key = ?2",
                params![connector_id, object_key],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Remember that a connector has ingested this version of a source object, so an object left
    /// at its source is not ingested again on every poll.
    pub fn record_connector_object(
        &self,
        connector_id: &str,
        object_key: &str,
        version: &str,
    ) -> StoreResult<()> {
        let conn = self.conn()?;
        conn.execute(
            "INSERT INTO connector_objects (connector_id, object_key, version, ingested_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(connector_id, object_key) DO UPDATE SET
                version = excluded.version,
                ingested_at = excluded.ingested_at",
            params![connector_id, object_key, version, fmt_dt(Utc::now())],
        )?;
        Ok(())
    }

    /// Set or clear a connector's last problem without touching its configuration.
    pub fn set_transfer_connector_error(&self, id: &str, error: Option<&str>) -> StoreResult<()> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let raw: Option<String> = tx
            .query_row(
                "SELECT data FROM transfer_connectors WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(data) = raw else {
            return Ok(());
        };
        let mut connector: TransferConnector = serde_json::from_str(&data)?;
        if connector.last_error.as_deref() != error {
            connector.last_error = error.map(str::to_string);
            tx.execute(
                "UPDATE transfer_connectors SET data = ?1 WHERE id = ?2",
                params![serde_json::to_string(&connector)?, id],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Atomically update runtime counters (`last_run`, `files_processed`, `files_quarantined`)
    /// on an existing transfer connector without resurrecting a deleted connector or clobbering
    /// concurrent configuration changes.
    pub fn update_transfer_connector_stats(
        &self,
        id: &str,
        last_run: DateTime<Utc>,
        processed_delta: u64,
        quarantined_delta: u64,
    ) -> StoreResult<bool> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let raw: Option<String> = tx
            .query_row(
                "SELECT data FROM transfer_connectors WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(d) = raw else {
            return Ok(false);
        };
        let mut connector: TransferConnector = serde_json::from_str(&d)?;
        connector.last_run = Some(last_run);
        connector.files_processed = connector.files_processed.saturating_add(processed_delta);
        connector.files_quarantined = connector
            .files_quarantined
            .saturating_add(quarantined_delta);
        connector.updated_at = last_run;
        let data = serde_json::to_string(&connector)?;
        let changed = tx.execute(
            "UPDATE transfer_connectors SET updated_at = ?1, data = ?2 WHERE id = ?3",
            params![fmt_dt(last_run), data, id],
        )?;
        tx.commit()?;
        Ok(changed == 1)
    }

    // ------------------------------------------------------------------------
    // API Idempotency Keys (24h TTL)
    // ------------------------------------------------------------------------

    pub fn get_idempotency_record(&self, key: &str) -> StoreResult<Option<IdempotencyRecord>> {
        let conn = self.conn()?;
        let now_str = fmt_dt(Utc::now());
        let row: Option<(String, String, i64, String, String, String)> = conn
            .query_row(
                "SELECT key, request_hash, status_code, response_json, created_at, expires_at
                 FROM idempotency_keys WHERE key = ?1 AND expires_at > ?2",
                params![key, now_str],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()?;
        row.map(|(k, req_hash, status, resp, created, expires)| {
            Ok(IdempotencyRecord {
                key: k,
                request_hash: req_hash,
                status_code: status as u16,
                response_json: resp,
                created_at: parse_dt(&created)?,
                expires_at: parse_dt(&expires)?,
            })
        })
        .transpose()
    }

    /// Atomically claim an `Idempotency-Key` slot before executing work (Council M1).
    /// Returns `Ok(true)` if this caller owns the new claim, or `Ok(false)` if an unexpired
    /// record (completed or in-progress) already exists.
    pub fn try_claim_idempotency_key(
        &self,
        key: &str,
        request_hash: &str,
        ttl_secs: i64,
    ) -> StoreResult<bool> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let now = Utc::now();
        let now_str = fmt_dt(now);
        // Clean up any expired row for the same key first.
        tx.execute(
            "DELETE FROM idempotency_keys WHERE key = ?1 AND expires_at <= ?2",
            params![key, &now_str],
        )?;
        let expires = now + ChronoDuration::seconds(ttl_secs.max(60));
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO idempotency_keys (key, request_hash, status_code, response_json, created_at, expires_at)
             VALUES (?1, ?2, 102, '', ?3, ?4)",
            params![key, request_hash, now_str, fmt_dt(expires)],
        )?;
        tx.commit()?;
        Ok(inserted == 1)
    }

    /// Delete an idempotency key (used to release an in-progress claim if execution fails).
    pub fn delete_idempotency_record(&self, key: &str) -> StoreResult<()> {
        let conn = self.conn()?;
        conn.execute("DELETE FROM idempotency_keys WHERE key = ?1", params![key])?;
        Ok(())
    }

    pub fn put_idempotency_record(
        &self,
        key: &str,
        request_hash: &str,
        status_code: u16,
        response_json: &str,
        ttl_secs: i64,
    ) -> StoreResult<()> {
        let conn = self.conn()?;
        let now = Utc::now();
        let expires = now + ChronoDuration::seconds(ttl_secs.max(60));
        conn.execute(
            "INSERT INTO idempotency_keys (key, request_hash, status_code, response_json, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(key) DO UPDATE SET
                request_hash = excluded.request_hash,
                status_code = excluded.status_code,
                response_json = excluded.response_json,
                expires_at = excluded.expires_at",
            params![
                key,
                request_hash,
                status_code as i64,
                response_json,
                fmt_dt(now),
                fmt_dt(expires),
            ],
        )?;
        Ok(())
    }

    /// Atomically purge any expired row for `key`, inspect if an active record exists, and
    /// if absent insert an in-progress (`102`) claim with a short TTL — all inside one IMMEDIATE
    /// transaction.
    ///
    /// Returns `Ok(Some(existing))` if a live (completed or in-progress) record already exists,
    /// or `Ok(None)` if this caller successfully claimed the slot.
    pub fn claim_or_get_idempotency(
        &self,
        key: &str,
        request_hash: &str,
        now: DateTime<Utc>,
        in_progress_ttl_secs: i64,
    ) -> StoreResult<Option<IdempotencyRecord>> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let now_str = fmt_dt(now);
        tx.execute(
            "DELETE FROM idempotency_keys WHERE key = ?1 AND expires_at <= ?2",
            params![key, &now_str],
        )?;
        let existing: Option<(String, String, i64, String, String, String)> = tx
            .query_row(
                "SELECT key, request_hash, status_code, response_json, created_at, expires_at
                 FROM idempotency_keys WHERE key = ?1",
                params![key],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()?;
        if let Some((k, req_hash, status, resp, created, expires)) = existing {
            tx.commit()?;
            return Ok(Some(IdempotencyRecord {
                key: k,
                request_hash: req_hash,
                status_code: status as u16,
                response_json: resp,
                created_at: parse_dt(&created)?,
                expires_at: parse_dt(&expires)?,
            }));
        }
        let expires = now + ChronoDuration::seconds(in_progress_ttl_secs.max(1));
        tx.execute(
            "INSERT INTO idempotency_keys (key, request_hash, status_code, response_json, created_at, expires_at)
             VALUES (?1, ?2, 102, '', ?3, ?4)",
            params![key, request_hash, now_str, fmt_dt(expires)],
        )?;
        tx.commit()?;
        Ok(None)
    }

    /// Release an in-progress (`status_code = 102`) idempotency claim only if it belongs to
    /// `request_hash`, preventing a failing request from deleting another caller's finalized record.
    pub fn delete_idempotency_if_in_progress(
        &self,
        key: &str,
        request_hash: &str,
    ) -> StoreResult<()> {
        let conn = self.conn()?;
        conn.execute(
            "DELETE FROM idempotency_keys
             WHERE key = ?1 AND request_hash = ?2 AND status_code = 102",
            params![key, request_hash],
        )?;
        Ok(())
    }

    /// Atomically finalize an in-progress (`status_code = 102`) idempotency claim matching both
    /// `rec.key` and `rec.request_hash`. Returns `Ok(true)` if the claim was finalized.
    pub fn finalize_idempotency_record(&self, rec: &IdempotencyRecord) -> StoreResult<bool> {
        let conn = self.conn()?;
        let changed = conn.execute(
            "UPDATE idempotency_keys
             SET status_code = ?2, response_json = ?3, expires_at = ?4
             WHERE key = ?1 AND request_hash = ?5 AND status_code = 102",
            params![
                rec.key,
                rec.status_code as i64,
                rec.response_json,
                fmt_dt(rec.expires_at),
                rec.request_hash,
            ],
        )?;
        Ok(changed == 1)
    }

    pub fn purge_expired_idempotency_keys(&self) -> StoreResult<u64> {
        let conn = self.conn()?;
        let deleted = conn.execute(
            "DELETE FROM idempotency_keys WHERE expires_at <= ?1",
            params![fmt_dt(Utc::now())],
        )?;
        Ok(deleted as u64)
    }

    // ------------------------------------------------------------------------
    // Enterprise Identity: User TOTP MFA, OIDC/SSO Providers, PKCE States, AD/LDAP
    // ------------------------------------------------------------------------

    pub fn get_user_mfa(&self, username: &str) -> StoreResult<Option<UserMfaRecord>> {
        let conn = self.conn()?;
        type MfaRow = (String, String, i64, Option<String>, Option<i64>, String);
        let row: Option<MfaRow> = conn
            .query_row(
                "SELECT username, secret_b32, enabled, enrolled_at, last_used_step, recovery_hashes_json
                 FROM user_mfa WHERE username = ?1",
                params![username],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .optional()?;
        row.map(|(u, secret, enabled, enrolled, last_step, hashes_json)| {
            let aad = format!("user_mfa:{u}");
            let decrypted_secret = self.decrypt_secret_col(&aad, &secret)?;
            let recovery_hashes: Vec<String> =
                serde_json::from_str(&hashes_json).unwrap_or_default();
            Ok(UserMfaRecord {
                username: u,
                secret_b32: decrypted_secret,
                enabled: enabled != 0,
                enrolled_at: enrolled.map(|s| parse_dt(&s)).transpose()?,
                last_used_step: last_step.map(|v| v as u64),
                recovery_hashes,
            })
        })
        .transpose()
    }

    pub fn put_user_mfa(&self, rec: &UserMfaRecord) -> StoreResult<()> {
        let conn = self.conn()?;
        let hashes_json = serde_json::to_string(&rec.recovery_hashes)?;
        let aad = format!("user_mfa:{}", rec.username);
        let stored_secret = self.encrypt_secret_col(&aad, &rec.secret_b32)?;
        conn.execute(
            "INSERT INTO user_mfa (username, secret_b32, enabled, enrolled_at, last_used_step, recovery_hashes_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(username) DO UPDATE SET
                secret_b32 = excluded.secret_b32,
                enabled = excluded.enabled,
                enrolled_at = excluded.enrolled_at,
                last_used_step = excluded.last_used_step,
                recovery_hashes_json = excluded.recovery_hashes_json",
            params![
                rec.username,
                stored_secret,
                if rec.enabled { 1i64 } else { 0i64 },
                rec.enrolled_at.map(fmt_dt),
                rec.last_used_step.map(|v| v as i64),
                hashes_json,
            ],
        )?;
        Ok(())
    }

    pub fn delete_user_mfa(&self, username: &str) -> StoreResult<bool> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let deleted = tx.execute(
            "DELETE FROM user_mfa WHERE username = ?1",
            params![username],
        )?;
        tx.execute(
            "UPDATE sessions SET second_factor = 0 WHERE username = ?1",
            params![username],
        )?;
        tx.commit()?;
        Ok(deleted > 0)
    }

    /// Atomically store a pending (`enabled = 0`) MFA enrollment record inside an IMMEDIATE
    /// transaction. Returns `Ok(false)` without modifying the table if an enabled MFA row
    /// already exists for `rec.username`.
    pub fn put_user_mfa_pending(&self, rec: &UserMfaRecord) -> StoreResult<bool> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let existing_enabled: Option<i64> = tx
            .query_row(
                "SELECT enabled FROM user_mfa WHERE username = ?1",
                params![rec.username],
                |r| r.get(0),
            )
            .optional()?;
        if existing_enabled.is_some_and(|e| e != 0) {
            return Ok(false);
        }
        let hashes_json = serde_json::to_string(&rec.recovery_hashes)?;
        let aad = format!("user_mfa:{}", rec.username);
        let stored_secret = self.encrypt_secret_col(&aad, &rec.secret_b32)?;
        tx.execute(
            "INSERT INTO user_mfa (username, secret_b32, enabled, enrolled_at, last_used_step, recovery_hashes_json)
             VALUES (?1, ?2, 0, ?3, ?4, ?5)
             ON CONFLICT(username) DO UPDATE SET
                secret_b32 = excluded.secret_b32,
                enabled = 0,
                enrolled_at = excluded.enrolled_at,
                last_used_step = excluded.last_used_step,
                recovery_hashes_json = excluded.recovery_hashes_json
             WHERE user_mfa.enabled = 0",
            params![
                rec.username,
                stored_secret,
                rec.enrolled_at.map(fmt_dt),
                rec.last_used_step.map(|v| v as i64),
                hashes_json,
            ],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Atomically transition a pending (`enabled = 0`) MFA record to `enabled = 1` with
    /// `last_used_step = step` inside an IMMEDIATE transaction. Returns `Ok(None)` if no
    /// pending record exists or MFA is already enabled.
    pub fn enable_user_mfa_atomic(
        &self,
        username: &str,
        step: i64,
    ) -> StoreResult<Option<UserMfaRecord>> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        type MfaRow = (String, String, i64, Option<String>, Option<i64>, String);
        let row: Option<MfaRow> = tx
            .query_row(
                "SELECT username, secret_b32, enabled, enrolled_at, last_used_step, recovery_hashes_json
                 FROM user_mfa WHERE username = ?1",
                params![username],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()?;
        let Some((u, secret, enabled, _enrolled, _last_step, hashes_json)) = row else {
            return Ok(None);
        };
        if enabled != 0 {
            return Ok(None);
        }
        let now = Utc::now();
        let changed = tx.execute(
            "UPDATE user_mfa
             SET enabled = 1, enrolled_at = ?1, last_used_step = ?2
             WHERE username = ?3 AND enabled = 0",
            params![fmt_dt(now), step, username],
        )?;
        if changed != 1 {
            return Ok(None);
        }
        tx.commit()?;
        let aad = format!("user_mfa:{u}");
        let decrypted_secret = self.decrypt_secret_col(&aad, &secret)?;
        let recovery_hashes: Vec<String> = serde_json::from_str(&hashes_json).unwrap_or_default();
        Ok(Some(UserMfaRecord {
            username: u,
            secret_b32: decrypted_secret,
            enabled: true,
            enrolled_at: Some(now),
            last_used_step: u64::try_from(step).ok(),
            recovery_hashes,
        }))
    }

    /// Delete a pending (disabled) MFA enrollment without affecting an active MFA enrollment.
    pub fn delete_user_mfa_if_disabled(&self, username: &str) -> StoreResult<bool> {
        let conn = self.conn()?;
        let deleted = conn.execute(
            "DELETE FROM user_mfa WHERE username = ?1 AND enabled = 0",
            params![username],
        )?;
        Ok(deleted > 0)
    }

    /// Atomically advance `last_used_step` for an enabled MFA account to prevent concurrent
    /// TOTP replay within the same 30-second window.
    pub fn try_advance_mfa_step(&self, username: &str, step: u64) -> StoreResult<bool> {
        let conn = self.conn()?;
        let changed = conn.execute(
            "UPDATE user_mfa SET last_used_step = ?1
             WHERE username = ?2 AND enabled = 1 AND (last_used_step IS NULL OR last_used_step < ?1)",
            params![step as i64, username],
        )?;
        Ok(changed == 1)
    }

    /// Atomically consume a single-use SHA-256 recovery code hash inside an IMMEDIATE transaction.
    pub fn try_consume_mfa_recovery_hash(
        &self,
        username: &str,
        candidate_hash_hex: &str,
    ) -> StoreResult<bool> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let raw: Option<String> = tx
            .query_row(
                "SELECT recovery_hashes_json FROM user_mfa WHERE username = ?1 AND enabled = 1",
                params![username],
                |r| r.get(0),
            )
            .optional()?;
        let Some(hashes_json) = raw else {
            return Ok(false);
        };
        let mut hashes: Vec<String> = serde_json::from_str(&hashes_json).unwrap_or_default();
        let mut matched_idx: Option<usize> = None;
        for (idx, stored) in hashes.iter().enumerate() {
            if stored.len() == candidate_hash_hex.len() {
                let mut diff = 0u8;
                for (&a, &b) in stored.as_bytes().iter().zip(candidate_hash_hex.as_bytes()) {
                    diff |= a ^ b;
                }
                if diff == 0 && matched_idx.is_none() {
                    matched_idx = Some(idx);
                }
            }
        }
        let Some(idx) = matched_idx else {
            return Ok(false);
        };
        hashes.remove(idx);
        let updated = serde_json::to_string(&hashes)?;
        tx.execute(
            "UPDATE user_mfa SET recovery_hashes_json = ?1 WHERE username = ?2",
            params![updated, username],
        )?;
        tx.commit()?;
        Ok(true)
    }

    pub fn purge_expired_oidc_states(&self) -> StoreResult<u64> {
        let conn = self.conn()?;
        let deleted = conn.execute(
            "DELETE FROM oidc_states WHERE expires_at <= ?1",
            params![fmt_dt(Utc::now())],
        )?;
        Ok(deleted as u64)
    }

    /// Return the current number of rows in `oidc_states` (for bounding state-table DoS).
    pub fn count_oidc_states(&self) -> StoreResult<usize> {
        let conn = self.conn()?;
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM oidc_states", [], |r| r.get(0))?;
        Ok(n.max(0) as usize)
    }

    pub fn list_sso_providers(&self) -> StoreResult<Vec<SsoProviderConfig>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare("SELECT id, data FROM sso_providers ORDER BY name ASC")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        let mut out = Vec::new();
        for r in rows {
            let (id, raw) = r?;
            let aad = format!("sso_provider:{id}");
            let plain = self.decrypt_secret_col(&aad, &raw)?;
            out.push(serde_json::from_str(&plain)?);
        }
        Ok(out)
    }

    pub fn get_sso_provider(&self, id: &str) -> StoreResult<Option<SsoProviderConfig>> {
        let conn = self.conn()?;
        let data: Option<String> = conn
            .query_row(
                "SELECT data FROM sso_providers WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()?;
        data.map(|d| {
            let aad = format!("sso_provider:{id}");
            let plain = self.decrypt_secret_col(&aad, &d)?;
            Ok(serde_json::from_str(&plain)?)
        })
        .transpose()
    }

    pub fn put_sso_provider(&self, provider: &SsoProviderConfig) -> StoreResult<()> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let data_plain = serde_json::to_string(provider)?;
        let aad = format!("sso_provider:{}", provider.id);
        let data = self.encrypt_secret_col(&aad, &data_plain)?;
        tx.execute(
            "INSERT INTO sso_providers (id, name, enabled, updated_at, data)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                enabled = excluded.enabled,
                updated_at = excluded.updated_at,
                data = excluded.data",
            params![
                provider.id,
                provider.name,
                if provider.enabled { 1i64 } else { 0i64 },
                fmt_dt(provider.updated_at),
                data,
            ],
        )?;
        // Invalidate any in-flight OIDC PKCE states issued under prior provider settings
        // or before disablement.
        tx.execute(
            "DELETE FROM oidc_states WHERE provider_id = ?1",
            params![provider.id],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn delete_sso_provider(&self, id: &str) -> StoreResult<bool> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM oidc_states WHERE provider_id = ?1",
            params![id],
        )?;
        let deleted = tx.execute("DELETE FROM sso_providers WHERE id = ?1", params![id])?;
        tx.commit()?;
        Ok(deleted > 0)
    }

    pub fn put_oidc_state(&self, rec: &OidcStateRecord) -> StoreResult<()> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let provider_updated_at: Option<String> = tx
            .query_row(
                "SELECT updated_at FROM sso_providers WHERE id = ?1 AND enabled = 1",
                params![rec.provider_id],
                |r| r.get(0),
            )
            .optional()?;
        tx.execute(
            "INSERT INTO oidc_states (
                state_token, provider_id, code_verifier, expires_at,
                provider_updated_at, browser_binding_hash, nonce, redirect_uri
             ) VALUES (?1, ?2, ?3, ?4, ?5, NULL, NULL, NULL)",
            params![
                rec.state_token,
                rec.provider_id,
                rec.code_verifier,
                fmt_dt(rec.expires_at),
                provider_updated_at,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Store an OIDC PKCE state along with optional `provider_updated_at`, `browser_binding_hash`,
    /// `nonce`, and `redirect_uri` fields. If `provider_updated_at` is `None`, snapshots the
    /// current `sso_providers.updated_at` for an enabled provider.
    pub fn put_oidc_state_full(&self, rec: &OidcStateFull) -> StoreResult<()> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let provider_updated_at = match rec.provider_updated_at {
            Some(dt) => Some(fmt_dt(dt)),
            None => tx
                .query_row(
                    "SELECT updated_at FROM sso_providers WHERE id = ?1 AND enabled = 1",
                    params![rec.provider_id],
                    |r| r.get(0),
                )
                .optional()?,
        };
        tx.execute(
            "INSERT INTO oidc_states (
                state_token, provider_id, code_verifier, expires_at,
                provider_updated_at, browser_binding_hash, nonce, redirect_uri
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                rec.state_token,
                rec.provider_id,
                rec.code_verifier,
                fmt_dt(rec.expires_at),
                provider_updated_at,
                rec.browser_binding_hash,
                rec.nonce,
                rec.redirect_uri,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Atomically consume a single-use OIDC PKCE state inside an IMMEDIATE transaction
    /// (`DELETE ... RETURNING`) and verify the referenced SSO provider still exists, has
    /// `enabled = 1`, and matches `provider_updated_at`.
    pub fn consume_oidc_state(&self, state_token: &str) -> StoreResult<Option<OidcStateRecord>> {
        Ok(self
            .consume_oidc_state_full(state_token)?
            .map(|full| OidcStateRecord {
                state_token: full.state_token,
                provider_id: full.provider_id,
                code_verifier: full.code_verifier,
                expires_at: full.expires_at,
            }))
    }

    /// Atomically consume a single-use OIDC PKCE state (returning full metadata) inside an
    /// IMMEDIATE transaction and verify the referenced SSO provider still exists, is enabled,
    /// and matches `provider_updated_at`.
    pub fn consume_oidc_state_full(&self, state_token: &str) -> StoreResult<Option<OidcStateFull>> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let now_str = fmt_dt(Utc::now());

        // Purge expired states first.
        tx.execute(
            "DELETE FROM oidc_states WHERE expires_at <= ?1",
            params![&now_str],
        )?;

        type OidcRow = (
            String,
            String,
            String,
            String,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
        );
        let row: Option<OidcRow> = tx
            .query_row(
                "DELETE FROM oidc_states
                 WHERE state_token = ?1 AND expires_at > ?2
                 RETURNING state_token, provider_id, code_verifier, expires_at,
                           provider_updated_at, browser_binding_hash, nonce, redirect_uri",
                params![state_token, &now_str],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                    ))
                },
            )
            .optional()?;

        let Some((st, pid, cv, exp, rec_prov_upd, bbh, nonce, redirect_uri)) = row else {
            tx.commit()?;
            return Ok(None);
        };

        // Verify the referenced SSO provider still exists, is enabled, and has not been modified
        // since this state was issued. Commit the deletion either way so stale states are purged.
        let provider_row: Option<(i64, String)> = tx
            .query_row(
                "SELECT enabled, updated_at FROM sso_providers WHERE id = ?1",
                params![&pid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        tx.commit()?;

        let Some((enabled, current_updated_at)) = provider_row else {
            return Ok(None);
        };
        if enabled == 0 {
            return Ok(None);
        }
        let Some(ref recorded_updated_at) = rec_prov_upd else {
            return Ok(None);
        };
        if recorded_updated_at != &current_updated_at {
            return Ok(None);
        }

        Ok(Some(OidcStateFull {
            state_token: st,
            provider_id: pid,
            code_verifier: cv,
            expires_at: parse_dt(&exp)?,
            provider_updated_at: Some(parse_dt(recorded_updated_at)?),
            browser_binding_hash: bbh,
            nonce,
            redirect_uri,
        }))
    }

    pub fn get_directory_config(&self) -> StoreResult<DirectoryConfig> {
        let conn = self.conn()?;
        let data: Option<String> = conn
            .query_row(
                "SELECT data FROM directory_config WHERE id = 'default'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        match data {
            Some(d) => Ok(serde_json::from_str(&d)?),
            None => Ok(DirectoryConfig::default()),
        }
    }

    pub fn put_directory_config(&self, cfg: &DirectoryConfig) -> StoreResult<()> {
        let conn = self.conn()?;
        let data = serde_json::to_string(cfg)?;
        conn.execute(
            "INSERT INTO directory_config (id, updated_at, data)
             VALUES ('default', ?1, ?2)
             ON CONFLICT(id) DO UPDATE SET
                updated_at = excluded.updated_at,
                data = excluded.data",
            params![fmt_dt(cfg.updated_at), data],
        )?;
        Ok(())
    }

    // ------------------------------------------------------------------------
    // Security Audit Log (Append-Only)
    // ------------------------------------------------------------------------

    /// Append an immutable, SHA-256 hash-chained security audit event to `audit_log`.
    ///
    /// Most callers have already done what they record and carry on if this fails, so a failure is
    /// also written to the server log and counted.
    pub fn append_audit_log(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        outcome: &str,
        detail: serde_json::Value,
    ) -> StoreResult<AuditLogEntry> {
        let written = self.write_audit_entry(actor, action, target, outcome, detail);
        if let Err(error) = &written {
            self.audit_write_failures.fetch_add(1, Ordering::Relaxed);
            tracing::error!(actor, action, target, outcome, %error, "could not write to the audit log");
        }
        self.audit_broken.store(written.is_err(), Ordering::Relaxed);
        written
    }

    /// Check before an automatic release that it can be recorded. This only has work to do if the
    /// newest entry could not be written. Then it writes one, which says how many are missing.
    pub fn ensure_audit_log_works(&self) -> StoreResult<()> {
        if self.audit_log_works() {
            return Ok(());
        }
        let missing = serde_json::json!({ "entries_missing": self.audit_write_failures() });
        self.write_audit_entry("system", "audit.restored", "audit_log", "success", missing)?;
        self.audit_broken.store(false, Ordering::Relaxed);
        Ok(())
    }

    /// Whether the newest audit entry could be written.
    pub fn audit_log_works(&self) -> bool {
        !self.audit_broken.load(Ordering::Relaxed)
    }

    /// How many audit entries could not be written since start-up.
    pub fn audit_write_failures(&self) -> u64 {
        self.audit_write_failures.load(Ordering::Relaxed)
    }

    fn write_audit_entry(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        outcome: &str,
        detail: serde_json::Value,
    ) -> StoreResult<AuditLogEntry> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let raw_now = Utc::now();
        let ts = DateTime::from_timestamp_micros(raw_now.timestamp_micros()).unwrap_or(raw_now);
        let ts_str = fmt_dt(ts);
        let detail_json = serde_json::to_string(&detail)?;

        let prev_hash: String = tx
            .query_row(
                "SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?
            .filter(|h: &String| !h.is_empty())
            .unwrap_or_else(|| AUDIT_GENESIS_HASH.to_string());

        let entry_hash = compute_audit_entry_hash(
            &prev_hash,
            &ts_str,
            actor,
            action,
            target,
            outcome,
            &detail_json,
        );

        tx.execute(
            "INSERT INTO audit_log (ts, actor, action, target, outcome, detail_json, prev_hash, entry_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                ts_str,
                actor,
                action,
                target,
                outcome,
                detail_json,
                prev_hash,
                entry_hash
            ],
        )?;
        let id = tx.last_insert_rowid();
        tx.commit()?;
        // The listener may need one too, and there are only so many.
        drop(conn);
        let entry = AuditLogEntry {
            id,
            ts,
            ts_raw: ts_str,
            actor: actor.to_string(),
            action: action.to_string(),
            target: target.to_string(),
            outcome: outcome.to_string(),
            detail,
            detail_json_raw: detail_json,
            prev_hash,
            entry_hash,
        };
        let listener = self.audit_listener.read();
        if let Some(listener) = listener.unwrap_or_else(|e| e.into_inner()).as_ref() {
            listener(&entry);
        }
        Ok(entry)
    }

    /// Call `listener` with every audit log entry from now on, instead of any earlier listener.
    pub fn on_audit(&self, listener: impl Fn(&AuditLogEntry) + Send + Sync + 'static) {
        let slot = self.audit_listener.write();
        *slot.unwrap_or_else(|e| e.into_inner()) = Some(Box::new(listener));
    }

    /// Walk the entire `audit_log` hash chain in ascending `id` order and verify every
    /// `prev_hash` linkage and `entry_hash` digest. Reports the first broken entry if tampered.
    pub fn verify_audit_chain(&self) -> StoreResult<AuditChainVerification> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, ts, actor, action, target, outcome, detail_json, prev_hash, entry_hash
             FROM audit_log
             ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, String>(8)?,
            ))
        })?;

        let mut expected_prev = AUDIT_GENESIS_HASH.to_string();
        let mut last_id: Option<i64> = None;
        let mut total_entries: u64 = 0;
        let mut verified_entries: u64 = 0;
        let mut first_broken_id: Option<i64> = None;
        let mut first_error: Option<String> = None;
        let mut head_hash = AUDIT_GENESIS_HASH.to_string();

        for row_res in rows {
            let (id, ts_s, actor, action, target, outcome, detail_json, prev_hash, entry_hash) =
                row_res?;
            total_entries += 1;

            if first_broken_id.is_none() {
                let recomputed = compute_audit_entry_hash(
                    &prev_hash,
                    &ts_s,
                    &actor,
                    &action,
                    &target,
                    &outcome,
                    &detail_json,
                );
                let step_ok = crate::filestore::audit_chain_step_valid_bytes(
                    last_id.is_some(),
                    last_id.unwrap_or(0),
                    id,
                    prev_hash.as_bytes(),
                    expected_prev.as_bytes(),
                    entry_hash.as_bytes(),
                    recomputed.as_bytes(),
                );
                if !step_ok {
                    first_broken_id = Some(id);
                    if let Some(prev_i) = last_id {
                        if id <= prev_i {
                            first_error = Some(format!(
                                "Audit entry sequence out of order at id={id} (previous id={prev_i})"
                            ));
                        }
                    }
                    if first_error.is_none() && prev_hash != expected_prev {
                        first_error = Some(format!(
                            "Hash chain link broken at audit entry id={id}: prev_hash mismatch (expected {expected_prev}, found {prev_hash})"
                        ));
                    } else if first_error.is_none() {
                        first_error = Some(format!(
                            "Audit entry tampered at id={id}: entry_hash mismatch (expected {recomputed}, found {entry_hash})"
                        ));
                    }
                } else {
                    verified_entries += 1;
                    last_id = Some(id);
                    expected_prev = entry_hash.clone();
                    head_hash = entry_hash;
                }
            }
        }

        Ok(AuditChainVerification {
            valid: first_broken_id.is_none(),
            total_entries,
            verified_entries,
            head_hash,
            first_broken_id,
            error: first_error,
        })
    }

    /// Audit log entries after `after_id`, oldest first, and whether there are more than `limit`.
    pub fn export_audit_logs_ordered(
        &self,
        after_id: i64,
        from_ts: Option<&str>,
        to_ts: Option<&str>,
        action_filter: Option<&str>,
        limit: u64,
    ) -> StoreResult<(Vec<AuditLogEntry>, bool)> {
        let conn = self.conn()?;
        let limit = limit.clamp(1, 50_000) as usize;
        let mut stmt = conn.prepare(
            "SELECT id, ts, actor, action, target, outcome, detail_json, prev_hash, entry_hash
             FROM audit_log
             WHERE id > ?1
             ORDER BY id ASC",
        )?;
        let parse = |ts: Option<&str>| {
            ts.and_then(|s| DateTime::parse_from_rfc3339(s.trim()).ok())
                .map(|dt| dt.with_timezone(&Utc))
        };
        let (from, to) = (parse(from_ts), parse(to_ts));
        let action = action_filter.map(str::trim).filter(|s| !s.is_empty());

        let mut out = Vec::new();
        for entry in stmt.query_map(params![after_id], row_to_audit_entry)? {
            let entry = entry?;
            let in_range =
                from.is_none_or(|from| entry.ts >= from) && to.is_none_or(|to| entry.ts <= to);
            let is_wanted = action.is_none_or(|action| match action.strip_suffix('*') {
                Some(prefix) => entry.action.starts_with(prefix),
                None => entry.action == action,
            });
            if !(in_range && is_wanted) {
                continue;
            }
            if out.len() == limit {
                return Ok((out, true));
            }
            out.push(entry);
        }
        Ok((out, false))
    }

    /// List security audit log entries ordered newest-first, with optional exact or prefix `action` filter.
    /// Who most recently performed `action` on `target`, according to the audit log.
    pub fn last_audit_actor(&self, action: &str, target: &str) -> StoreResult<Option<String>> {
        let conn = self.conn()?;
        Ok(conn
            .query_row(
                "SELECT actor FROM audit_log WHERE action = ?1 AND target = ?2
                 ORDER BY id DESC LIMIT 1",
                params![action, target],
                |r| r.get(0),
            )
            .optional()?)
    }

    pub fn list_audit_logs(
        &self,
        limit: u64,
        offset: u64,
        action_filter: Option<&str>,
    ) -> StoreResult<(Vec<AuditLogEntry>, u64)> {
        let conn = self.conn()?;
        let limit_i64 = limit.clamp(1, 500) as i64;
        let offset_i64 = offset as i64;

        let filter = action_filter.map(str::trim).filter(|s| !s.is_empty());
        let (total, rows_vec): (i64, Vec<AuditLogEntry>) = if let Some(act) = filter {
            if let Some(prefix) = act.strip_suffix('*') {
                let pattern = format!("{prefix}%");
                let total: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE action LIKE ?1",
                    params![&pattern],
                    |r| r.get(0),
                )?;
                let mut stmt = conn.prepare(
                    "SELECT id, ts, actor, action, target, outcome, detail_json, prev_hash, entry_hash
                     FROM audit_log
                     WHERE action LIKE ?1
                     ORDER BY id DESC
                     LIMIT ?2 OFFSET ?3",
                )?;
                let mapped =
                    stmt.query_map(params![&pattern, limit_i64, offset_i64], row_to_audit_entry)?;
                let mut out = Vec::new();
                for r in mapped {
                    out.push(r?);
                }
                (total, out)
            } else {
                let total: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE action = ?1",
                    params![act],
                    |r| r.get(0),
                )?;
                let mut stmt = conn.prepare(
                    "SELECT id, ts, actor, action, target, outcome, detail_json, prev_hash, entry_hash
                     FROM audit_log
                     WHERE action = ?1
                     ORDER BY id DESC
                     LIMIT ?2 OFFSET ?3",
                )?;
                let mapped =
                    stmt.query_map(params![act, limit_i64, offset_i64], row_to_audit_entry)?;
                let mut out = Vec::new();
                for r in mapped {
                    out.push(r?);
                }
                (total, out)
            }
        } else {
            let total: i64 = conn.query_row("SELECT COUNT(*) FROM audit_log", [], |r| r.get(0))?;
            let mut stmt = conn.prepare(
                "SELECT id, ts, actor, action, target, outcome, detail_json, prev_hash, entry_hash
                 FROM audit_log
                 ORDER BY id DESC
                 LIMIT ?1 OFFSET ?2",
            )?;
            let mapped = stmt.query_map(params![limit_i64, offset_i64], row_to_audit_entry)?;
            let mut out = Vec::new();
            for r in mapped {
                out.push(r?);
            }
            (total, out)
        };

        Ok((rows_vec, total.max(0) as u64))
    }

    // ------------------------------------------------------------------------
    // Persisted SIEM Sinks
    // ------------------------------------------------------------------------

    /// Load all persisted SIEM sink rows ordered by `id`.
    pub fn list_siem_sinks(&self) -> StoreResult<Vec<SiemSinkRow>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, name, kind, enabled, config_json, updated_at
             FROM siem_sinks
             ORDER BY id ASC",
        )?;
        let mapped = stmt.query_map([], |r| {
            let updated_s: String = r.get(5)?;
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)? != 0,
                r.get::<_, String>(4)?,
                updated_s,
            ))
        })?;
        let mut out = Vec::new();
        for item in mapped {
            let (id, name, kind, enabled, raw_config_json, updated_s) = item?;
            let aad = format!("siem_sink:{id}");
            let config_json = self.decrypt_secret_col(&aad, &raw_config_json)?;
            out.push(SiemSinkRow {
                id,
                name,
                kind,
                enabled,
                config_json,
                updated_at: parse_dt(&updated_s)?,
            });
        }
        Ok(out)
    }

    /// Upsert a SIEM sink configuration row in SQLite (encrypting `config_json` when at-rest
    /// encryption is enabled).
    pub fn put_siem_sink(&self, row: &SiemSinkRow) -> StoreResult<()> {
        let trimmed = row.id.trim();
        if trimmed.is_empty() {
            return Err(StoreError::InvalidKey(
                "SIEM sink id must not be empty".to_string(),
            ));
        }
        let aad = format!("siem_sink:{trimmed}");
        let stored_config = self.encrypt_secret_col(&aad, &row.config_json)?;
        let conn = self.conn()?;
        conn.execute(
            "INSERT INTO siem_sinks (id, name, kind, enabled, config_json, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                kind = excluded.kind,
                enabled = excluded.enabled,
                config_json = excluded.config_json,
                updated_at = excluded.updated_at",
            params![
                trimmed,
                row.name,
                row.kind,
                if row.enabled { 1i64 } else { 0i64 },
                stored_config,
                fmt_dt(row.updated_at),
            ],
        )?;
        Ok(())
    }

    /// Keep an event that could not be delivered to a sink until it can be.
    ///
    /// Each sink keeps its newest 5,000, so that one that is never coming back cannot push out the
    /// events of the others.
    pub fn enqueue_siem_dlq(
        &self,
        sink_id: &str,
        event_id: &str,
        event_type: &str,
        event_json: &str,
        last_error: &str,
    ) -> StoreResult<i64> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let now = fmt_dt(Utc::now());
        tx.execute(
            "INSERT INTO siem_dlq (sink_id, event_id, event_type, event_json, attempts, last_error, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6, ?6)",
            params![sink_id, event_id, event_type, event_json, last_error, now],
        )?;
        let id = tx.last_insert_rowid();
        tx.execute(
            "DELETE FROM siem_dlq WHERE id IN (
                SELECT id FROM siem_dlq WHERE sink_id = ?1 ORDER BY id DESC LIMIT -1 OFFSET 5000
             )",
            params![sink_id],
        )?;
        tx.commit()?;
        Ok(id)
    }

    /// List the undelivered events of a sink: the least tried first, and then the oldest.
    ///
    /// An event that the receiver keeps refusing therefore does not hold up the rest.
    pub fn list_siem_dlq(&self, sink_id: &str, limit: usize) -> StoreResult<Vec<SiemDlqEntry>> {
        let conn = self.conn()?;
        let cap = limit.clamp(1, 500) as i64;
        let mut stmt = conn.prepare(
            "SELECT id, sink_id, event_id, event_type, event_json, attempts, last_error, created_at, updated_at
             FROM siem_dlq
             WHERE sink_id = ?1
             ORDER BY attempts ASC, id ASC
             LIMIT ?2",
        )?;
        let mapped = stmt.query_map(params![sink_id, cap], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, String>(8)?,
            ))
        })?;
        let mut out = Vec::new();
        for item in mapped {
            let (id, sid, eid, etype, ejson, attempts, err, created_s, updated_s) = item?;
            out.push(SiemDlqEntry {
                id,
                sink_id: sid,
                event_id: eid,
                event_type: etype,
                event_json: ejson,
                attempts: attempts.max(0) as u32,
                last_error: err,
                created_at: parse_dt(&created_s)?,
                updated_at: parse_dt(&updated_s)?,
            });
        }
        Ok(out)
    }

    /// Count dead-lettered SIEM events waiting in SQLite for `sink_id`.
    pub fn count_siem_dlq(&self, sink_id: &str) -> StoreResult<u64> {
        let conn = self.conn()?;
        let n: i64 = conn.query_row(
            "SELECT COUNT(*) FROM siem_dlq WHERE sink_id = ?1",
            params![sink_id],
            |r| r.get(0),
        )?;
        Ok(n.max(0) as u64)
    }

    /// Delete a successfully replayed SIEM DLQ entry by row `id`.
    pub fn delete_siem_dlq(&self, id: i64) -> StoreResult<bool> {
        let conn = self.conn()?;
        let deleted = conn.execute("DELETE FROM siem_dlq WHERE id = ?1", params![id])?;
        Ok(deleted > 0)
    }

    /// Increment attempt counter and update error message on a failed SIEM DLQ replay.
    pub fn record_siem_dlq_failure(&self, id: i64, last_error: &str) -> StoreResult<()> {
        let conn = self.conn()?;
        conn.execute(
            "UPDATE siem_dlq SET attempts = attempts + 1, last_error = ?1, updated_at = ?2 WHERE id = ?3",
            params![last_error, fmt_dt(Utc::now()), id],
        )?;
        Ok(())
    }

    /// Delete a persisted SIEM sink by `id`, with the events that were waiting for it.
    pub fn delete_siem_sink(&self, id: &str) -> StoreResult<bool> {
        let conn = self.conn()?;
        conn.execute("DELETE FROM siem_dlq WHERE sink_id = ?1", params![id])?;
        let deleted = conn.execute("DELETE FROM siem_sinks WHERE id = ?1", params![id])?;
        Ok(deleted > 0)
    }

    // ------------------------------------------------------------------------
    // Persisted Threat Intelligence Platform (TIP) Connectors
    // ------------------------------------------------------------------------

    /// Load all persisted TIP connectors (OpenCTI / MISP / TAXII 2.1) ordered by `id`.
    pub fn list_tip_connectors(&self) -> StoreResult<Vec<TipConnectorRow>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, name, kind, enabled, config_json, updated_at
             FROM tip_connectors
             ORDER BY id ASC",
        )?;
        let mapped = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)? != 0,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in mapped {
            let (id, name, kind, enabled, raw_config_json, updated_s) = row?;
            let aad = format!("tip_connector:{id}");
            let config_json = self.decrypt_secret_col(&aad, &raw_config_json)?;
            out.push(TipConnectorRow {
                id,
                name,
                kind,
                enabled,
                config_json,
                updated_at: parse_dt(&updated_s)?,
            });
        }
        Ok(out)
    }

    /// Fetch a single persisted TIP connector by `id`.
    pub fn get_tip_connector(&self, id: &str) -> StoreResult<Option<TipConnectorRow>> {
        let trimmed = id.trim();
        let conn = self.conn()?;
        let row: Option<(String, String, String, bool, String, String)> = conn
            .query_row(
                "SELECT id, name, kind, enabled, config_json, updated_at
                 FROM tip_connectors
                 WHERE id = ?1",
                params![trimmed],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)? != 0,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                    ))
                },
            )
            .optional()?;
        match row {
            Some((id, name, kind, enabled, raw_config_json, updated_s)) => {
                let aad = format!("tip_connector:{id}");
                let config_json = self.decrypt_secret_col(&aad, &raw_config_json)?;
                Ok(Some(TipConnectorRow {
                    id,
                    name,
                    kind,
                    enabled,
                    config_json,
                    updated_at: parse_dt(&updated_s)?,
                }))
            }
            None => Ok(None),
        }
    }

    /// Upsert a TIP connector row in SQLite (encrypting `config_json` when at-rest encryption is enabled).
    pub fn put_tip_connector(&self, row: &TipConnectorRow) -> StoreResult<()> {
        let trimmed = row.id.trim();
        if trimmed.is_empty() {
            return Err(StoreError::InvalidKey(
                "TIP connector id must not be empty".to_string(),
            ));
        }
        let aad = format!("tip_connector:{trimmed}");
        let stored_config = self.encrypt_secret_col(&aad, &row.config_json)?;
        let conn = self.conn()?;
        conn.execute(
            "INSERT INTO tip_connectors (id, name, kind, enabled, config_json, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                kind = excluded.kind,
                enabled = excluded.enabled,
                config_json = excluded.config_json,
                updated_at = excluded.updated_at",
            params![
                trimmed,
                row.name,
                row.kind,
                if row.enabled { 1i64 } else { 0i64 },
                stored_config,
                fmt_dt(row.updated_at),
            ],
        )?;
        Ok(())
    }

    /// Delete a persisted TIP connector row by `id`.
    pub fn delete_tip_connector(&self, id: &str) -> StoreResult<bool> {
        let conn = self.conn()?;
        let deleted = conn.execute("DELETE FROM tip_connectors WHERE id = ?1", params![id])?;
        Ok(deleted > 0)
    }

    // ------------------------------------------------------------------------
    // Unified Search, Hash Search, System Counts & Expiry Housekeeping
    // ------------------------------------------------------------------------

    /// Unified search across any named collection or `"all"`, enforcing classification
    /// accessibility when `user_classification` and `markings` are provided.
    #[allow(clippy::too_many_arguments)]
    pub fn search_index(
        &self,
        index: &str,
        query: &str,
        offset: u64,
        rows: u64,
        sort: Option<&str>,
        user_classification: Option<&str>,
        markings: Option<&ClassificationEngine>,
    ) -> StoreResult<SearchResult<serde_json::Value>> {
        let normalized = index.trim().to_ascii_lowercase();
        if normalized == "all" {
            return self.search_all_indexes(query, offset, rows, user_classification, markings);
        }
        let schema = schema_for_index(&normalized)
            .ok_or_else(|| StoreError::InvalidIndex(format!("unknown search index: {index:?}")))?;
        self.search_typed(
            schema,
            query,
            offset,
            rows,
            sort,
            user_classification,
            markings,
        )
    }

    fn search_all_indexes(
        &self,
        query: &str,
        offset: u64,
        rows: u64,
        user_classification: Option<&str>,
        markings: Option<&ClassificationEngine>,
    ) -> StoreResult<SearchResult<serde_json::Value>> {
        let target_schemas: &[&TableSchema] = &[
            &SUBMISSIONS_SCHEMA,
            &FILES_SCHEMA,
            &ALERTS_SCHEMA,
            &SIGNATURES_SCHEMA,
            &HEURISTICS_SCHEMA,
            &BADLIST_SCHEMA,
            &SAFELIST_SCHEMA,
            &WORKFLOWS_SCHEMA,
        ];

        let mut all_items: Vec<serde_json::Value> = Vec::new();
        let mut index_facets: BTreeMap<String, u64> = BTreeMap::new();
        let mut total = 0u64;

        let cap = (offset.saturating_add(rows)).clamp(50, 10_000);
        let mut first_error = None;
        for schema in target_schemas {
            // A field can have another type in another index, so a value that does not suit one of
            // them only rules that one out.
            let res: SearchResult<serde_json::Value> =
                match self.search_typed(schema, query, 0, cap, None, user_classification, markings)
                {
                    Ok(r) => r,
                    Err(err @ StoreError::InvalidQuery(_)) => {
                        first_error.get_or_insert(err);
                        continue;
                    }
                    Err(err) => return Err(err),
                };
            index_facets.insert(schema.index_name.to_string(), res.total);
            total = total.saturating_add(res.total);
            for mut item in res.items {
                if let Some(obj) = item.as_object_mut() {
                    obj.insert(
                        "_index".to_string(),
                        serde_json::Value::String(schema.index_name.to_string()),
                    );
                }
                all_items.push(item);
            }
        }

        if let Some(err) = first_error.filter(|_| index_facets.is_empty()) {
            return Err(err);
        }

        let start = (offset as usize).min(all_items.len());
        let end = start.saturating_add(rows as usize).min(all_items.len());
        let page = all_items[start..end].to_vec();

        let mut facets = BTreeMap::new();
        facets.insert("index".to_string(), index_facets);

        Ok(SearchResult {
            items: page,
            total,
            offset,
            rows,
            facets,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn search_typed<T: DeserializeOwned>(
        &self,
        schema: &TableSchema,
        query: &str,
        offset: u64,
        rows: u64,
        sort: Option<&str>,
        user_classification: Option<&str>,
        markings: Option<&ClassificationEngine>,
    ) -> StoreResult<SearchResult<T>> {
        let ast = parse_query(query)?;
        let compiled = compile_ast(&ast, schema)?;
        let order_by = compile_sort(sort, schema);
        let conn = self.conn()?;

        let enforce_c12n =
            user_classification.is_some() && markings.is_some_and(ClassificationEngine::enforce);

        if !enforce_c12n {
            // Fast SQL-level COUNT + LIMIT/OFFSET path when classification is not enforced.
            let param_refs: Vec<&dyn ToSql> =
                compiled.params.iter().map(|p| p as &dyn ToSql).collect();
            let count_sql = format!(
                "SELECT COUNT(*) FROM {} WHERE {}",
                schema.table, compiled.where_sql
            );
            let total: i64 = conn.query_row(&count_sql, param_refs.as_slice(), |row| row.get(0))?;

            let mut items = Vec::new();
            if rows > 0 {
                let data_sql = format!(
                    "SELECT data FROM {} WHERE {} ORDER BY {} LIMIT ? OFFSET ?",
                    schema.table, compiled.where_sql, order_by
                );
                let mut all_params = compiled.params;
                all_params.push(SqlValue::Integer(rows as i64));
                all_params.push(SqlValue::Integer(offset as i64));
                let refs: Vec<&dyn ToSql> = all_params.iter().map(|p| p as &dyn ToSql).collect();

                let mut stmt = conn.prepare(&data_sql)?;
                let mapped = stmt.query_map(refs.as_slice(), |row| row.get::<_, String>(0))?;
                for r in mapped {
                    items.push(serde_json::from_str(&r?)?);
                }
            }

            return Ok(SearchResult {
                items,
                total: total.max(0) as u64,
                offset,
                rows,
                facets: BTreeMap::new(),
            });
        }

        // Always enforce per-row `ClassificationEngine::is_accessible` rather than relying
        // solely on derived `access_lvl` integers (which cannot represent caveats/groups or
        // protect against preset drift).
        let (Some(user_c), Some(engine)) = (user_classification, markings) else {
            unreachable!("enforce_c12n implies user_classification and markings are Some");
        };

        let needs_nested_redaction = matches!(schema.index_name, "result" | "badlist" | "safelist");
        let is_match_all = matches!(ast, QueryAst::MatchAll);
        let has_not = ast_contains_not(&ast);

        // Rows are sorted and counted without their documents, which can be large. Only those that
        // are needed are read.
        let mut document_stmt = conn.prepare(&format!(
            "SELECT data FROM {} WHERE rowid = ?",
            schema.table
        ))?;
        let mut read_document =
            |rowid: i64| document_stmt.query_row([rowid], |row| row.get::<_, String>(0));
        let mut may_see = HashMap::new();
        let mut may_see = |classification: &str| match may_see.get(classification) {
            Some(allowed) => *allowed,
            None => {
                let allowed = is_accessible_row(classification, user_classification, markings);
                may_see.insert(classification.to_string(), allowed);
                allowed
            }
        };
        let end = offset.saturating_add(rows);

        if !needs_nested_redaction || is_match_all {
            let param_refs: Vec<&dyn ToSql> =
                compiled.params.iter().map(|p| p as &dyn ToSql).collect();
            let mut stmt = conn.prepare(&format!(
                "SELECT rowid, classification FROM {} WHERE {} ORDER BY {}",
                schema.table, compiled.where_sql, order_by
            ))?;
            let mut found = stmt.query(param_refs.as_slice())?;

            let mut total = 0u64;
            let mut items = Vec::new();
            while let Some(row) = found.next()? {
                if !may_see(row.get_ref(1)?.as_str().map_err(rusqlite::Error::from)?) {
                    continue;
                }
                if total >= offset && total < end {
                    let data = read_document(row.get(0)?)?;
                    let (visible, _) = redact_document(schema, data, user_c, engine)?;
                    items.push(serde_json::from_str(&visible)?);
                }
                total += 1;
            }

            return Ok(SearchResult {
                items,
                total,
                offset,
                rows,
                facets: BTreeMap::new(),
            });
        }

        // Redacted-document search path (`result`, `badlist`, `safelist`):
        // 1. Verify top-level row accessibility via `ClassificationEngine`.
        // 2. Redact inaccessible nested `sections`/`subsections`/`extracted`/`supplementary`
        //    (for `result`) or `sources` (for `badlist`/`safelist`).
        // 3. Re-evaluate the compiled query against the redacted JSON so queries cannot match
        //    (or use `NOT` to probe) text inside redacted sections/sources.
        let pk_col = if schema.index_name == "result" {
            "key"
        } else {
            "id"
        };
        // With NOT, a match in hidden text can keep a row out, so every row has to be looked at.
        let (condition, bind_params): (&str, Vec<&dyn ToSql>) = if has_not {
            ("1 = 1", Vec::new())
        } else {
            (
                &compiled.where_sql,
                compiled.params.iter().map(|p| p as &dyn ToSql).collect(),
            )
        };
        let mut candidates_stmt = conn.prepare(&format!(
            "SELECT rowid, {pk_col}, classification FROM {} WHERE {condition} ORDER BY {order_by}",
            schema.table
        ))?;
        let mut candidates = candidates_stmt.query(bind_params.as_slice())?;

        let verify_sql = {
            let projection = match schema.index_name {
                "result" => {
                    "SELECT key, sha256, service_name, service_version, score, classification, created, expiry_ts, ? AS data FROM results WHERE key = ?"
                }
                "badlist" => {
                    "SELECT id, entry_type, hash_sha256, hash_sha1, hash_md5, tag_type, tag_value, enabled, classification, updated, expiry_ts, ? AS data FROM badlist WHERE id = ?"
                }
                "safelist" => {
                    "SELECT id, entry_type, hash_sha256, hash_sha1, hash_md5, tag_type, tag_value, sig_name, enabled, classification, updated, expiry_ts, ? AS data FROM safelist WHERE id = ?"
                }
                _ => unreachable!(),
            };
            format!(
                "SELECT 1 FROM ({projection}) WHERE ({})",
                compiled.where_sql
            )
        };
        let mut verify_stmt = conn.prepare(&verify_sql)?;

        let mut total = 0u64;
        let mut items = Vec::new();

        while let Some(row) = candidates.next()? {
            if !may_see(row.get_ref(2)?.as_str().map_err(rusqlite::Error::from)?) {
                continue;
            }
            let (final_json, was_redacted) =
                redact_document(schema, read_document(row.get(0)?)?, user_c, engine)?;

            if was_redacted || has_not {
                let pk: String = row.get(1)?;
                let mut vparams: Vec<&dyn ToSql> = vec![&final_json, &pk];
                vparams.extend(compiled.params.iter().map(|p| p as &dyn ToSql));
                if !verify_stmt.exists(vparams.as_slice())? {
                    continue;
                }
            }

            if total >= offset && total < end {
                items.push(serde_json::from_str(&final_json)?);
            }
            total += 1;
        }

        Ok(SearchResult {
            items,
            total,
            offset,
            rows,
            facets: BTreeMap::new(),
        })
    }

    /// Cross-collection hash lookup across `files`, `badlist`, `safelist`, and `submissions`.
    pub fn hash_search(
        &self,
        hash: &str,
        user_classification: Option<&str>,
        markings: Option<&ClassificationEngine>,
    ) -> StoreResult<HashSearchResult> {
        let norm = hash.trim().to_ascii_lowercase();
        let conn = self.conn()?;

        // 1. Files matching sha256, sha1, or md5
        let mut files = Vec::new();
        let mut resolved_sha256s = BTreeSet::new();
        {
            let mut stmt = conn.prepare(
                "SELECT classification, data FROM files
                 WHERE sha256 = ?1 OR sha1 = ?1 OR md5 = ?1",
            )?;
            let rows = stmt.query_map(params![&norm], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?;
            for r in rows {
                let (c12n, data) = r?;
                if !is_accessible_row(&c12n, user_classification, markings) {
                    continue;
                }
                let f: FileInfo = serde_json::from_str(&data)?;
                resolved_sha256s.insert(f.sha256.to_ascii_lowercase());
                files.push(f);
            }
        }
        if norm.len() == 64 && norm.bytes().all(|b| b.is_ascii_hexdigit()) {
            resolved_sha256s.insert(norm.clone());
        }

        // 2. Badlist entries matching hash or id (redacting inaccessible sources)
        let mut badlist = Vec::new();
        {
            let mut stmt = conn.prepare(
                "SELECT classification, data FROM badlist
                 WHERE id = ?1 OR hash_sha256 = ?1 OR hash_sha1 = ?1 OR hash_md5 = ?1",
            )?;
            let rows = stmt.query_map(params![&norm], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?;
            for r in rows {
                let (c12n, data) = r?;
                if is_accessible_row(&c12n, user_classification, markings) {
                    let mut entry: BadlistEntry = serde_json::from_str(&data)?;
                    if let (Some(user_c), Some(engine)) = (user_classification, markings) {
                        if engine.enforce() {
                            redact_list_sources(&mut entry.sources, user_c, engine);
                        }
                    }
                    badlist.push(entry);
                }
            }
        }

        // 3. Safelist entries matching hash or id (redacting inaccessible sources)
        let mut safelist = Vec::new();
        {
            let mut stmt = conn.prepare(
                "SELECT classification, data FROM safelist
                 WHERE id = ?1 OR hash_sha256 = ?1 OR hash_sha1 = ?1 OR hash_md5 = ?1",
            )?;
            let rows = stmt.query_map(params![&norm], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?;
            for r in rows {
                let (c12n, data) = r?;
                if is_accessible_row(&c12n, user_classification, markings) {
                    let mut entry: SafelistEntry = serde_json::from_str(&data)?;
                    if let (Some(user_c), Some(engine)) = (user_classification, markings) {
                        if engine.enforce() {
                            redact_list_sources(&mut entry.sources, user_c, engine);
                        }
                    }
                    safelist.push(entry);
                }
            }
        }

        // 4. Submissions referencing any resolved sha256 (via submission_files OR root submission JSON)
        let mut seen_sids = BTreeSet::new();
        let mut submissions = Vec::new();
        for sha in &resolved_sha256s {
            {
                let mut stmt = conn.prepare(
                    "SELECT DISTINCT s.sid, s.classification, s.data
                     FROM submissions s
                     INNER JOIN submission_files sf ON sf.sid = s.sid
                     WHERE sf.sha256 = ?1
                     ORDER BY s.created DESC",
                )?;
                let rows = stmt.query_map(params![sha], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                })?;
                for r in rows {
                    let (sid, c12n, data) = r?;
                    if seen_sids.insert(sid)
                        && is_accessible_row(&c12n, user_classification, markings)
                    {
                        submissions.push(serde_json::from_str(&data)?);
                    }
                }
            }
            {
                let like_pattern = format!("%{sha}%");
                let mut stmt = conn.prepare(
                    "SELECT sid, classification, data FROM submissions
                     WHERE LOWER(data) LIKE ?1
                     ORDER BY created DESC",
                )?;
                let rows = stmt.query_map(params![like_pattern], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                })?;
                for r in rows {
                    let (sid, c12n, data) = r?;
                    if seen_sids.insert(sid)
                        && is_accessible_row(&c12n, user_classification, markings)
                    {
                        submissions.push(serde_json::from_str(&data)?);
                    }
                }
            }
        }

        let primary_sha256 = files
            .first()
            .map(|f| f.sha256.clone())
            .or_else(|| resolved_sha256s.iter().next().cloned());

        Ok(HashSearchResult {
            hash: norm,
            sha256: primary_sha256,
            files,
            badlist,
            safelist,
            submissions,
        })
    }

    /// Return row counts across all core tables.
    pub fn system_counts(&self) -> StoreResult<SystemCounts> {
        let conn = self.conn()?;
        let count_table = |tbl: &str| -> StoreResult<u64> {
            let n: i64 =
                conn.query_row(&format!("SELECT COUNT(*) FROM {tbl}"), [], |r| r.get(0))?;
            Ok(n.max(0) as u64)
        };
        Ok(SystemCounts {
            submissions: count_table("submissions")?,
            files: count_table("files")?,
            results: count_table("results")?,
            errors: count_table("errors")?,
            alerts: count_table("alerts")?,
            workflows: count_table("workflows")?,
            services: count_table("services")?,
            heuristics: count_table("heuristics")?,
            signatures: count_table("signatures")?,
            badlist: count_table("badlist")?,
            safelist: count_table("safelist")?,
            users: count_table("users")?,
            sessions: count_table("sessions")?,
            ontologies: count_table("ontologies")?,
        })
    }

    /// Return clearance-filtered row counts across all core tables for non-admin callers.
    pub fn system_counts_for_clearance(
        &self,
        user_c12n: &str,
        markings: &ClassificationEngine,
    ) -> StoreResult<SystemCounts> {
        if !markings.enforce() {
            return self.system_counts();
        }
        let conn = self.conn()?;
        let count_accessible = |tbl: &str| -> StoreResult<u64> {
            let mut stmt = conn.prepare(&format!("SELECT classification FROM {tbl}"))?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            let mut count = 0u64;
            for r in rows {
                let c12n = r?;
                if markings.is_accessible(user_c12n, &c12n).unwrap_or(false) {
                    count += 1;
                }
            }
            Ok(count)
        };
        let services: i64 = conn.query_row("SELECT COUNT(*) FROM services", [], |r| r.get(0))?;
        let sessions = {
            let mut stmt = conn.prepare(
                "SELECT u.classification FROM sessions s
                 INNER JOIN users u ON u.username = s.username",
            )?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            let mut count = 0u64;
            for r in rows {
                let c12n = r?;
                if markings.is_accessible(user_c12n, &c12n).unwrap_or(false) {
                    count += 1;
                }
            }
            count
        };
        Ok(SystemCounts {
            submissions: count_accessible("submissions")?,
            files: count_accessible("files")?,
            results: count_accessible("results")?,
            errors: count_accessible("errors")?,
            alerts: count_accessible("alerts")?,
            workflows: count_accessible("workflows")?,
            services: services.max(0) as u64,
            heuristics: count_accessible("heuristics")?,
            signatures: count_accessible("signatures")?,
            badlist: count_accessible("badlist")?,
            safelist: count_accessible("safelist")?,
            users: count_accessible("users")?,
            sessions,
            ontologies: count_accessible("ontologies")?,
        })
    }

    /// Return `true` if `sha256` is still actively referenced by any non-expired `files` row,
    /// non-expired active `transfer_quarantine` item (`sha256` or `clean_sha256`), or active
    /// `external_shares` row (`file_sha256`).
    pub fn is_blob_referenced(&self, sha256: &str) -> StoreResult<bool> {
        let conn = self.conn()?;
        let now_s = fmt_dt(Utc::now());
        is_blob_referenced_on_conn(&conn, sha256, &now_s)
    }

    /// Delete all expired records (`expiry_ts <= now`) across submissions, files, results,
    /// alerts, badlist, safelist, sessions, idempotency keys, OIDC states, and long-expired/
    /// revoked external shares (> 30 days).
    ///
    /// `expired_file_sha256s` excludes any blob still actively referenced by non-expired
    /// `transfer_quarantine` items or active `external_shares`, and includes unreferenced blobs
    /// from expired/rejected quarantine items and expired/revoked shares so `Storage::purge_expired`
    /// reclaims them cleanly.
    pub fn delete_expired(&self, now: DateTime<Utc>) -> StoreResult<ExpiryReport> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let now_s = fmt_dt(now);

        // Collect expired submission IDs so we also clean up submission_files & ontologies.
        let expired_sids: Vec<String> = {
            let mut stmt = tx.prepare(
                "SELECT sid FROM submissions WHERE expiry_ts IS NOT NULL AND expiry_ts <= ?1",
            )?;
            let rows = stmt.query_map(params![&now_s], |r| r.get::<_, String>(0))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        for sid in &expired_sids {
            tx.execute("DELETE FROM submission_files WHERE sid = ?1", params![sid])?;
            tx.execute("DELETE FROM ontologies WHERE sid = ?1", params![sid])?;
        }
        let submissions = tx.execute(
            "DELETE FROM submissions WHERE expiry_ts IS NOT NULL AND expiry_ts <= ?1",
            params![&now_s],
        )? as u64;

        // Collect candidate blob hashes from expired files, expired/rejected quarantine items,
        // and expired/revoked external shares before pruning DB rows.
        let mut candidate_shas: BTreeSet<String> = BTreeSet::new();
        {
            let mut stmt = tx.prepare(
                "SELECT sha256 FROM files WHERE expiry_ts IS NOT NULL AND expiry_ts <= ?1",
            )?;
            let rows = stmt.query_map(params![&now_s], |r| r.get::<_, String>(0))?;
            for r in rows {
                let s = r?.trim().to_ascii_lowercase();
                if !s.is_empty() {
                    candidate_shas.insert(s);
                }
            }
        }
        {
            let mut stmt = tx.prepare(
                "SELECT json_extract(data, '$.sha256'), json_extract(data, '$.clean_sha256')
                 FROM transfer_quarantine
                 WHERE status IN ('rejected', 'remediated', 'expired')
                    OR (expires_at IS NOT NULL AND expires_at <= ?1)",
            )?;
            let rows = stmt.query_map(params![&now_s], |r| {
                Ok((
                    r.get::<_, Option<String>>(0)?,
                    r.get::<_, Option<String>>(1)?,
                ))
            })?;
            for r in rows {
                let (sha_opt, clean_opt) = r?;
                if let Some(s) = sha_opt {
                    let norm = s.trim().to_ascii_lowercase();
                    if !norm.is_empty() {
                        candidate_shas.insert(norm);
                    }
                }
                if let Some(s) = clean_opt {
                    let norm = s.trim().to_ascii_lowercase();
                    if !norm.is_empty() {
                        candidate_shas.insert(norm);
                    }
                }
            }
        }
        {
            let mut stmt = tx.prepare(
                "SELECT json_extract(data, '$.file_sha256')
                 FROM external_shares
                 WHERE revoked = 1 OR expires_at <= ?1",
            )?;
            let rows = stmt.query_map(params![&now_s], |r| r.get::<_, Option<String>>(0))?;
            for r in rows {
                if let Some(s) = r? {
                    let norm = s.trim().to_ascii_lowercase();
                    if !norm.is_empty() {
                        candidate_shas.insert(norm);
                    }
                }
            }
        }

        let files = tx.execute(
            "DELETE FROM files WHERE expiry_ts IS NOT NULL AND expiry_ts <= ?1",
            params![&now_s],
        )? as u64;

        let results = tx.execute(
            "DELETE FROM results WHERE expiry_ts IS NOT NULL AND expiry_ts <= ?1",
            params![&now_s],
        )? as u64;

        let alerts = tx.execute(
            "DELETE FROM alerts WHERE expiry_ts IS NOT NULL AND expiry_ts <= ?1",
            params![&now_s],
        )? as u64;

        let badlist = tx.execute(
            "DELETE FROM badlist WHERE expiry_ts IS NOT NULL AND expiry_ts <= ?1",
            params![&now_s],
        )? as u64;

        let safelist = tx.execute(
            "DELETE FROM safelist WHERE expiry_ts IS NOT NULL AND expiry_ts <= ?1",
            params![&now_s],
        )? as u64;

        let sessions = tx.execute(
            "DELETE FROM sessions WHERE expires_at <= ?1",
            params![&now_s],
        )? as u64;

        // Purge expired idempotency keys, expired OIDC states, and long-expired/revoked shares (> 30d).
        tx.execute(
            "DELETE FROM idempotency_keys WHERE expires_at <= ?1",
            params![&now_s],
        )?;
        tx.execute(
            "DELETE FROM oidc_states WHERE expires_at <= ?1",
            params![&now_s],
        )?;
        let share_purge_cutoff = fmt_dt(now - ChronoDuration::days(30));
        tx.execute(
            "DELETE FROM external_shares
             WHERE expires_at <= ?1 OR (revoked = 1 AND created_at <= ?1)",
            params![&share_purge_cutoff],
        )?;

        // Only return blobs that have NO remaining active reference across files,
        // transfer_quarantine, and external_shares.
        let mut expired_file_sha256s = Vec::new();
        for sha in candidate_shas {
            if !is_blob_referenced_on_conn(&tx, &sha, &now_s)? {
                expired_file_sha256s.push(sha);
            }
        }

        tx.commit()?;

        Ok(ExpiryReport {
            submissions,
            files,
            results,
            alerts,
            badlist,
            safelist,
            sessions,
            expired_file_sha256s,
        })
    }
}

// ============================================================================
// Internal Helpers
// ============================================================================

/// Encrypt the secrets in `document` that are not encrypted. Returns how many there were.
fn seal_secrets(
    cipher: &AtRestCipher,
    table: &str,
    id: &str,
    document: &mut serde_json::Value,
) -> StoreResult<u64> {
    let mut count = 0;
    for secret in secrets_in(table, document) {
        let text = secret.as_str().unwrap_or_default();
        if !is_encrypted_string(text) {
            *secret = cipher
                .encrypt_string(&format!("{table}:{id}"), text)?
                .into();
            count += 1;
        }
    }
    Ok(count)
}

/// Let `change` work on every document that can have secrets, and store those that it changed.
/// Returns how many secrets it says that it changed.
pub(crate) fn change_documents(
    tx: &rusqlite::Transaction<'_>,
    mut change: impl FnMut(&str, &str, &mut serde_json::Value) -> StoreResult<u64>,
) -> StoreResult<u64> {
    let mut total = 0;
    for table in DOCUMENTS_WITH_SECRETS {
        let mut select = tx.prepare(&format!("SELECT name, data FROM {table}"))?;
        let rows = select
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        for (id, stored) in rows {
            let mut document = serde_json::from_str(&stored)?;
            let changed = change(table, &id, &mut document)?;
            if changed > 0 {
                let update = format!("UPDATE {table} SET data = ?1 WHERE name = ?2");
                tx.execute(&update, params![document.to_string(), id])?;
                total += changed;
            }
        }
    }
    Ok(total)
}

/// A column that is encrypted at rest. `context` and the key of the row are part of what is
/// authenticated, so that a value cannot be moved to another row.
pub(crate) struct SecretColumn {
    pub table: &'static str,
    pub key: &'static str,
    pub value: &'static str,
    pub context: &'static str,
}

pub(crate) const SECRET_COLUMNS: [SecretColumn; 4] = [
    SecretColumn {
        table: "user_mfa",
        key: "username",
        value: "secret_b32",
        context: "user_mfa",
    },
    SecretColumn {
        table: "sso_providers",
        key: "id",
        value: "data",
        context: "sso_provider",
    },
    SecretColumn {
        table: "siem_sinks",
        key: "id",
        value: "config_json",
        context: "siem_sink",
    },
    SecretColumn {
        table: "tip_connectors",
        key: "id",
        value: "config_json",
        context: "tip_connector",
    },
];

/// Tables whose documents have secrets among other things. Only the secrets are encrypted, so that
/// losing the key does not lose the rest.
pub(crate) const DOCUMENTS_WITH_SECRETS: [&str; 2] = ["services", "directional_policies"];

/// The secrets in a document from `table`: API keys of services, and passwords for locked files.
pub(crate) fn secrets_in<'a>(
    table: &str,
    document: &'a mut serde_json::Value,
) -> Vec<&'a mut serde_json::Value> {
    use gantry_models::is_secret_name;
    use serde_json::Value;
    let Some(document) = document.as_object_mut() else {
        return Vec::new();
    };
    let mut found: Vec<&mut Value> = Vec::new();
    for (key, value) in document {
        match (table, key.as_str(), value) {
            ("directional_policies", "decryption_passwords", Value::Array(passwords)) => {
                found.extend(passwords);
            }
            ("services", "config", Value::Object(config)) => {
                let secret = config.iter_mut().filter(|(name, _)| is_secret_name(name));
                found.extend(secret.map(|(_, value)| value));
            }
            ("services", "submission_params", Value::Array(params)) => {
                for param in params.iter_mut().filter_map(Value::as_object_mut) {
                    let name = param.get("name").and_then(Value::as_str);
                    if name.is_some_and(is_secret_name) {
                        let values = param.iter_mut();
                        let values =
                            values.filter(|(key, _)| ["value", "default"].contains(&key.as_str()));
                        found.extend(values.map(|(_, value)| value));
                    }
                }
            }
            _ => {}
        }
    }
    found.retain(|value| value.as_str().is_some_and(|text| !text.is_empty()));
    found
}

pub(crate) const RESTORE_MASTER_KEY: &str = "Restore that key. If it is lost for good, start once \
    with --accept-new-master-key; what was encrypted with it then stays unreadable";

/// The master key that the data in the database at `path` is encrypted with, if there is any.
pub(crate) fn master_key_used_in(path: &Path) -> StoreResult<Option<String>> {
    if !path.try_exists()? {
        return Ok(None);
    }
    master_key_used(&*Datastore::open_read_only(path)?.conn()?)
}

fn master_key_used(conn: &rusqlite::Connection) -> StoreResult<Option<String>> {
    if conn.table_exists(None, "system_meta")? {
        let recorded: Option<String> = conn
            .query_row(
                "SELECT value FROM system_meta WHERE key = 'master_key_id'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        // Empty if somebody chose to go on without a key.
        if let Some(id) = recorded {
            return Ok(Some(id).filter(|id| !id.is_empty()));
        }
    }
    // Versions before 0.1.0 did not record the key, but each encrypted value names it.
    for SecretColumn { table, value, .. } in SECRET_COLUMNS {
        if !conn.table_exists(None, table)? {
            continue;
        }
        let query = format!("SELECT {value} FROM {table} WHERE {value} LIKE 'enc:v1:%' LIMIT 1");
        let value: Option<String> = conn.query_row(&query, [], |r| r.get(0)).optional()?;
        if let Some(id) = value.as_deref().and_then(encrypted_string_key_id) {
            return Ok(Some(id.to_string()));
        }
    }
    Ok(None)
}

pub(crate) fn fmt_dt(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

pub(crate) fn parse_dt(s: &str) -> StoreResult<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| StoreError::InvalidQuery(format!("invalid stored timestamp {s:?}: {e}")))
}

fn hydrate_user(data: &str, password_hash: String, key_hashes_json: &str) -> StoreResult<User> {
    let mut user: User = serde_json::from_str(data)?;
    user.password_hash = password_hash;
    let key_hashes: BTreeMap<String, String> =
        serde_json::from_str(key_hashes_json).unwrap_or_default();
    for (name, rec) in &mut user.api_keys {
        if let Some(h) = key_hashes.get(name) {
            rec.key_hash = h.clone();
        }
    }
    Ok(user)
}

fn overlay_api_key_last_used(conn: &rusqlite::Connection, user: &mut User) -> StoreResult<()> {
    if user.api_keys.is_empty() {
        return Ok(());
    }
    let mut stmt = conn.prepare(
        "SELECT name, last_used FROM api_keys WHERE username = ?1 AND last_used IS NOT NULL",
    )?;
    let rows = stmt.query_map(params![&user.username], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })?;
    for r in rows {
        let (name, last_used_s) = r?;
        if let Ok(ts) = parse_dt(&last_used_s) {
            if let Some(rec) = user.api_keys.get_mut(&name) {
                rec.last_used = Some(match rec.last_used {
                    Some(existing) if existing > ts => existing,
                    _ => ts,
                });
            }
        }
    }
    Ok(())
}

/// Take out the parts of a stored document that this person may not see. Says whether there were any.
fn redact_document(
    schema: &TableSchema,
    data: String,
    user_c12n: &str,
    markings: &ClassificationEngine,
) -> StoreResult<(String, bool)> {
    let redacted = match schema.index_name {
        "result" => {
            let mut result: AnalysisResult = serde_json::from_str(&data)?;
            redact_analysis_result(&mut result, user_c12n, markings)
                .then(|| serde_json::to_string(&result))
        }
        "badlist" => {
            let mut entry: BadlistEntry = serde_json::from_str(&data)?;
            redact_list_sources(&mut entry.sources, user_c12n, markings)
                .then(|| serde_json::to_string(&entry))
        }
        "safelist" => {
            let mut entry: SafelistEntry = serde_json::from_str(&data)?;
            redact_list_sources(&mut entry.sources, user_c12n, markings)
                .then(|| serde_json::to_string(&entry))
        }
        _ => None,
    };
    Ok(match redacted.transpose()? {
        Some(visible) => (visible, true),
        None => (data, false),
    })
}

/// Redact inaccessible `sections`, nested `subsections`, `extracted`, and `supplementary`
/// entries on an `AnalysisResult` according to `user_c12n` and `markings`.
/// Returns `true` if any item was removed.
pub fn redact_analysis_result(
    result: &mut AnalysisResult,
    user_c12n: &str,
    markings: &ClassificationEngine,
) -> bool {
    if !markings.enforce() {
        return false;
    }
    let mut redacted = redact_sections_recursive(&mut result.sections, user_c12n, markings);
    let orig_ext = result.extracted.len();
    result.extracted.retain(|f| {
        markings
            .is_accessible(user_c12n, &f.classification)
            .unwrap_or(false)
    });
    if result.extracted.len() != orig_ext {
        redacted = true;
    }
    let orig_supp = result.supplementary.len();
    result.supplementary.retain(|f| {
        markings
            .is_accessible(user_c12n, &f.classification)
            .unwrap_or(false)
    });
    if result.supplementary.len() != orig_supp {
        redacted = true;
    }
    redacted
}

fn redact_sections_recursive(
    sections: &mut Vec<ResultSection>,
    user_c12n: &str,
    markings: &ClassificationEngine,
) -> bool {
    let mut redacted = false;
    let mut skip_deeper_than: Option<u32> = None;
    let mut kept = Vec::with_capacity(sections.len());
    for mut sec in sections.drain(..) {
        if let Some(d) = skip_deeper_than {
            if sec.depth > d {
                redacted = true;
                continue;
            }
            skip_deeper_than = None;
        }
        if !markings
            .is_accessible(user_c12n, &sec.classification)
            .unwrap_or(false)
        {
            redacted = true;
            skip_deeper_than = Some(sec.depth);
            continue;
        }
        if redact_sections_recursive(&mut sec.subsections, user_c12n, markings) {
            redacted = true;
        }
        kept.push(sec);
    }
    *sections = kept;
    redacted
}

/// Redact inaccessible `ListSource` provenance entries on a badlist/safelist item.
/// Returns `true` if any source was removed.
pub fn redact_list_sources(
    sources: &mut Vec<ListSource>,
    user_c12n: &str,
    markings: &ClassificationEngine,
) -> bool {
    if !markings.enforce() {
        return false;
    }
    let orig = sources.len();
    sources.retain(|src| {
        markings
            .is_accessible(user_c12n, &src.classification)
            .unwrap_or(false)
    });
    sources.len() != orig
}

fn ast_contains_not(ast: &QueryAst) -> bool {
    match ast {
        QueryAst::Not(_) => true,
        QueryAst::And(items) | QueryAst::Or(items) => items.iter().any(ast_contains_not),
        _ => false,
    }
}

fn revoke_shares_for_creator_in_tx(
    tx: &rusqlite::Transaction<'_>,
    username: &str,
) -> StoreResult<usize> {
    let rows: Vec<(String, String)> = {
        let mut stmt = tx.prepare(
            "SELECT id, data FROM external_shares WHERE created_by = ?1 AND revoked = 0",
        )?;
        let mapped = stmt.query_map(params![username], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        mapped.collect::<Result<Vec<_>, _>>()?
    };
    let mut revoked = 0usize;
    for (share_id, raw) in rows {
        if let Ok(mut share) = serde_json::from_str::<ExternalShare>(&raw) {
            share.revoked = true;
            let updated_json = serde_json::to_string(&share)?;
            let changed = tx.execute(
                "UPDATE external_shares SET revoked = 1, data = ?1 WHERE id = ?2 AND revoked = 0",
                params![updated_json, share_id],
            )?;
            revoked += changed;
        } else {
            let changed = tx.execute(
                "UPDATE external_shares SET revoked = 1 WHERE id = ?1 AND revoked = 0",
                params![share_id],
            )?;
            revoked += changed;
        }
    }
    Ok(revoked)
}

fn is_blob_referenced_on_conn(
    conn: &rusqlite::Connection,
    sha256: &str,
    now_s: &str,
) -> StoreResult<bool> {
    let sha_lower = sha256.trim().to_ascii_lowercase();
    if sha_lower.is_empty() {
        return Ok(false);
    }
    let has_record: bool = conn.query_row(
        "SELECT EXISTS (
            SELECT 1 FROM files
            WHERE sha256 = ?1 AND (expiry_ts IS NULL OR expiry_ts > ?2)
        )",
        params![&sha_lower, now_s],
        |r| r.get(0),
    )?;
    Ok(has_record || is_blob_handed_over_on_conn(conn, &sha_lower, now_s)?)
}

/// Whether a transfer or an external share that is still open uses this file.
fn is_blob_handed_over_on_conn(
    conn: &rusqlite::Connection,
    sha_lower: &str,
    now_s: &str,
) -> StoreResult<bool> {
    let handed_over: bool = conn.query_row(
        "SELECT (
            EXISTS (
                SELECT 1 FROM transfer_quarantine
                WHERE status NOT IN ('rejected', 'remediated', 'expired')
                  AND (expires_at IS NULL OR expires_at > ?2)
                  AND (
                      LOWER(COALESCE(json_extract(data, '$.sha256'), '')) = ?1
                      OR LOWER(COALESCE(json_extract(data, '$.clean_sha256'), '')) = ?1
                  )
            )
            OR EXISTS (
                SELECT 1 FROM external_shares
                WHERE revoked = 0
                  AND expires_at > ?2
                  AND LOWER(COALESCE(json_extract(data, '$.file_sha256'), '')) = ?1
            )
        )",
        params![sha_lower, now_s],
        |r| r.get(0),
    )?;
    Ok(handed_over)
}

#[cfg(unix)]
fn restrict_dir_mode_0700(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if path.exists() {
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
    }
}

#[cfg(not(unix))]
fn restrict_dir_mode_0700(_path: &Path) {}

#[cfg(unix)]
fn restrict_file_mode_0600(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if path.exists() {
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
}

#[cfg(unix)]
fn restrict_sqlite_files_0600(db_path: &Path) {
    restrict_file_mode_0600(db_path);
    let mut wal = db_path.as_os_str().to_os_string();
    wal.push("-wal");
    restrict_file_mode_0600(Path::new(&wal));
    let mut shm = db_path.as_os_str().to_os_string();
    shm.push("-shm");
    restrict_file_mode_0600(Path::new(&shm));
}

#[cfg(not(unix))]
fn restrict_sqlite_files_0600(_db_path: &Path) {}

fn has_any_classified_rows(conn: &rusqlite::Connection) -> StoreResult<bool> {
    for &table in CLASSIFIED_TABLES
        .iter()
        .chain(["transfer_quarantine", "external_shares", "ontologies"].iter())
    {
        let exists: i64 = conn.query_row(
            &format!("SELECT EXISTS(SELECT 1 FROM {table} LIMIT 1)"),
            [],
            |r| r.get(0),
        )?;
        if exists != 0 {
            return Ok(true);
        }
    }
    Ok(false)
}

fn default_access_lvl(c12n: &str) -> i64 {
    Preset::Tlp
        .engine()
        .parts(c12n)
        .ok()
        .filter(|p| p.required.is_empty() && p.groups.is_empty() && p.subgroups.is_empty())
        .map(|p| i64::from(p.level))
        .unwrap_or(i64::from(gantry_markings::INVALID_LVL))
}

fn migrate_oidc_states_columns(conn: &mut rusqlite::Connection) -> StoreResult<()> {
    let existing_cols: BTreeSet<String> = {
        let mut stmt = conn.prepare("PRAGMA table_info(oidc_states)")?;
        let cols = stmt.query_map([], |r| r.get::<_, String>(1))?;
        cols.collect::<Result<BTreeSet<_>, _>>()?
    };
    for col in [
        "provider_updated_at",
        "browser_binding_hash",
        "nonce",
        "redirect_uri",
    ] {
        if !existing_cols.contains(col) {
            conn.execute(
                &format!("ALTER TABLE oidc_states ADD COLUMN {col} TEXT"),
                [],
            )?;
        }
    }
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_oidc_states_provider ON oidc_states(provider_id)",
        [],
    )?;
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_oidc_states_expires ON oidc_states(expires_at)",
        [],
    )?;
    Ok(())
}

fn has_column(conn: &rusqlite::Connection, table: &str, column: &str) -> StoreResult<bool> {
    let mut stmt = conn.prepare("SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2")?;
    Ok(stmt.exists(params![table, column])?)
}

fn put_quarantine_item_on(
    conn: &rusqlite::Connection,
    item: &TransferQuarantineItem,
) -> StoreResult<()> {
    conn.execute(
        "INSERT INTO transfer_quarantine (id, status, submitter, classification, expires_at, created_at, updated_at, data)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(id) DO UPDATE SET
            status = excluded.status,
            expires_at = excluded.expires_at,
            updated_at = excluded.updated_at,
            data = excluded.data",
        params![
            item.id,
            item.status.as_str(),
            item.submitter,
            item.classification,
            item.expires_at.map(fmt_dt),
            fmt_dt(item.created_at),
            fmt_dt(item.updated_at),
            serde_json::to_string(item)?,
        ],
    )?;
    Ok(())
}

/// Sending and receiving on a channel of the same name used to share one count.
fn migrate_diode_channel_directions(conn: &mut rusqlite::Connection) -> StoreResult<()> {
    let is_done: bool = conn.query_row(
        "SELECT pk > 0 FROM pragma_table_info('diode_channels') WHERE name = 'direction'",
        [],
        |r| r.get(0),
    )?;
    if is_done {
        return Ok(());
    }
    // Where one count served both, both go on from it. Starting again at 1 would make the other
    // side refuse the next bundles as repeats.
    conn.execute_batch(
        "BEGIN IMMEDIATE;
         ALTER TABLE diode_channels RENAME TO diode_channels_shared;
         CREATE TABLE diode_channels (
            channel_id TEXT NOT NULL,
            direction TEXT NOT NULL,
            last_sequence INTEGER NOT NULL DEFAULT 0,
            duplicate_count INTEGER NOT NULL DEFAULT 0,
            missing_json TEXT NOT NULL DEFAULT '[]',
            seen_json TEXT NOT NULL DEFAULT '[]',
            updated_at TEXT NOT NULL,
            PRIMARY KEY (channel_id, direction)
         );
         INSERT INTO diode_channels
            SELECT channel_id, 'receive', last_sequence, duplicate_count, missing_json, seen_json, updated_at
            FROM diode_channels_shared
            WHERE direction = 'receive' OR seen_json <> '[]' OR missing_json <> '[]';
         INSERT INTO diode_channels
            SELECT channel_id, 'send', last_sequence, 0, '[]', '[]', updated_at
            FROM diode_channels_shared shared
            WHERE direction = 'send' OR EXISTS (
                SELECT 1 FROM audit_log WHERE action = 'diode.package' AND target = shared.channel_id);
         DROP TABLE diode_channels_shared;
         COMMIT;",
    )?;
    Ok(())
}

/// Everything already expired or rejected is gone through once more, because items used to be
/// missed.
fn migrate_quarantine_cleaned_up(conn: &rusqlite::Connection) -> StoreResult<()> {
    if !has_column(conn, "transfer_quarantine", "cleaned_up")? {
        conn.execute(
            "ALTER TABLE transfer_quarantine ADD COLUMN cleaned_up INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    Ok(())
}

fn migrate_sessions_last_active(conn: &mut rusqlite::Connection) -> StoreResult<()> {
    if !has_column(conn, "sessions", "last_active_at")? {
        conn.execute("ALTER TABLE sessions ADD COLUMN last_active_at TEXT", [])?;
        // Count from the upgrade, so that people who are signed in are not all signed out by it.
        conn.execute(
            "UPDATE sessions SET last_active_at = ?1",
            params![fmt_dt(Utc::now())],
        )?;
    }
    Ok(())
}

fn migrate_sessions_second_factor(conn: &mut rusqlite::Connection) -> StoreResult<()> {
    if !has_column(conn, "sessions", "second_factor")? {
        let tx = conn.transaction()?;
        tx.execute(
            "ALTER TABLE sessions ADD COLUMN second_factor INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
        // Signing in with a password always asked for the code. Single sign-on never did.
        tx.execute(
            "UPDATE sessions SET second_factor = 1
             WHERE username IN (SELECT username FROM user_mfa WHERE enabled = 1)
               AND username NOT IN (SELECT username FROM oidc_identities)",
            [],
        )?;
        tx.commit()?;
    }
    Ok(())
}

const CLASSIFIED_TABLES: &[&str] = &[
    "submissions",
    "files",
    "results",
    "errors",
    "alerts",
    "workflows",
    "heuristics",
    "signatures",
    "badlist",
    "safelist",
];

fn migrate_access_lvl_columns(conn: &mut rusqlite::Connection) -> StoreResult<()> {
    for &table in CLASSIFIED_TABLES {
        let has_col: bool = {
            let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
            let cols = stmt.query_map([], |r| r.get::<_, String>(1))?;
            let mut found = false;
            for c in cols {
                if c? == "access_lvl" {
                    found = true;
                    break;
                }
            }
            found
        };
        if !has_col {
            conn.execute(
                &format!("ALTER TABLE {table} ADD COLUMN access_lvl INTEGER NOT NULL DEFAULT 0"),
                [],
            )?;
        }
        conn.execute(
            &format!("CREATE INDEX IF NOT EXISTS idx_{table}_access_lvl ON {table}(access_lvl)"),
            [],
        )?;

        let to_backfill: Vec<(i64, String)> = {
            let mut stmt = conn.prepare(&format!(
                "SELECT rowid, classification FROM {table} WHERE access_lvl = 0"
            ))?;
            let rows = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        if !to_backfill.is_empty() {
            let tx = conn.transaction()?;
            {
                let mut upd = tx.prepare(&format!(
                    "UPDATE {table} SET access_lvl = ?1 WHERE rowid = ?2"
                ))?;
                for (rowid, c12n) in to_backfill {
                    upd.execute(params![default_access_lvl(&c12n), rowid])?;
                }
            }
            tx.commit()?;
        }
    }
    Ok(())
}

fn backfill_api_keys_table(conn: &mut rusqlite::Connection) -> StoreResult<()> {
    let users_rows: Vec<(String, String, String)> = {
        let mut stmt = conn.prepare(
            "SELECT data, password_hash, api_key_hashes_json FROM users WHERE api_key_hashes_json != '{}'",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        rows.collect::<Result<Vec<_>, _>>()?
    };
    if users_rows.is_empty() {
        return Ok(());
    }
    let tx = conn.transaction()?;
    for (data, ph, kh) in users_rows {
        let Ok(user) = hydrate_user(&data, ph, &kh) else {
            continue;
        };
        for (name, rec) in &user.api_keys {
            if rec.key_hash.is_empty() || rec.key_hash.starts_with("$argon2") {
                continue;
            }
            let acl_json = serde_json::to_string(&rec.acl)?;
            tx.execute(
                "INSERT OR IGNORE INTO api_keys (
                    key_hash, username, name, acl_json, created, last_used, expiry_ts
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    rec.key_hash.to_ascii_lowercase(),
                    user.username,
                    name,
                    acl_json,
                    fmt_dt(rec.created),
                    rec.last_used.map(fmt_dt),
                    rec.expiry_ts.map(fmt_dt),
                ],
            )?;
        }
    }
    tx.commit()?;
    Ok(())
}

fn row_to_audit_entry(row: &rusqlite::Row<'_>) -> rusqlite::Result<AuditLogEntry> {
    let ts_s: String = row.get(1)?;
    let detail_s: String = row.get(6)?;
    let ts = DateTime::parse_from_rfc3339(&ts_s)
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now());
    let detail = serde_json::from_str(&detail_s).unwrap_or_else(|_| serde_json::json!({}));
    Ok(AuditLogEntry {
        id: row.get(0)?,
        ts,
        ts_raw: ts_s,
        actor: row.get(2)?,
        action: row.get(3)?,
        target: row.get(4)?,
        outcome: row.get(5)?,
        detail,
        detail_json_raw: detail_s,
        prev_hash: row.get::<_, String>(7).unwrap_or_default(),
        entry_hash: row.get::<_, String>(8).unwrap_or_default(),
    })
}

/// Idempotently add `prev_hash` and `entry_hash` to `audit_log`, backfill ONLY a legacy
/// unchained database where NO chained rows exist yet (preventing chain-laundering of tampered
/// databases on restart), and install SQLite immutability triggers rejecting `UPDATE` and `DELETE`.
fn migrate_audit_log_hash_chain(conn: &mut rusqlite::Connection) -> StoreResult<()> {
    let mut existing_cols = std::collections::HashSet::new();
    {
        let mut stmt = conn.prepare("PRAGMA table_info(audit_log)")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(1))?;
        for r in rows {
            existing_cols.insert(r?);
        }
    }
    if !existing_cols.contains("prev_hash") {
        conn.execute(
            "ALTER TABLE audit_log ADD COLUMN prev_hash TEXT NOT NULL DEFAULT ''",
            [],
        )?;
    }
    if !existing_cols.contains("entry_hash") {
        conn.execute(
            "ALTER TABLE audit_log ADD COLUMN entry_hash TEXT NOT NULL DEFAULT ''",
            [],
        )?;
    }

    let chained_count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM audit_log WHERE entry_hash != '' AND prev_hash != ''",
        [],
        |r| r.get(0),
    )?;
    let unchained_count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM audit_log WHERE entry_hash = '' OR prev_hash = ''",
        [],
        |r| r.get(0),
    )?;
    // Council H2/H6: ONLY migrate when zero chained rows exist (true legacy pre-hash-chain DB).
    // If chained rows already exist and an attacker injected an unchained row, NEVER drop triggers
    // or re-hash existing rows — let `verify_audit_chain()` report the exact tamper point!
    if unchained_count > 0 && chained_count == 0 {
        conn.execute_batch(
            "DROP TRIGGER IF EXISTS trg_audit_log_no_update;
             DROP TRIGGER IF EXISTS trg_audit_log_no_delete;",
        )?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let rows_data: Vec<(i64, String, String, String, String, String, String)> = {
            let mut stmt = tx.prepare(
                "SELECT id, ts, actor, action, target, outcome, detail_json
                 FROM audit_log
                 ORDER BY id ASC",
            )?;
            let mapped = stmt.query_map([], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            })?;
            let mut v = Vec::new();
            for row in mapped {
                v.push(row?);
            }
            v
        };
        let mut prev = AUDIT_GENESIS_HASH.to_string();
        for (id, ts_s, actor, action, target, outcome, detail_json) in rows_data {
            let hash = compute_audit_entry_hash(
                &prev,
                &ts_s,
                &actor,
                &action,
                &target,
                &outcome,
                &detail_json,
            );
            tx.execute(
                "UPDATE audit_log SET prev_hash = ?1, entry_hash = ?2 WHERE id = ?3",
                params![prev, hash, id],
            )?;
            prev = hash;
        }
        tx.commit()?;
    }

    conn.execute_batch(
        "CREATE TRIGGER IF NOT EXISTS trg_audit_log_no_update
         BEFORE UPDATE ON audit_log
         BEGIN
             SELECT RAISE(ABORT, 'audit_log is immutable: UPDATE is prohibited');
         END;
         CREATE TRIGGER IF NOT EXISTS trg_audit_log_no_delete
         BEFORE DELETE ON audit_log
         BEGIN
             SELECT RAISE(ABORT, 'audit_log is immutable: DELETE is prohibited');
         END;",
    )?;
    Ok(())
}

fn is_accessible_row(
    doc_classification: &str,
    user_classification: Option<&str>,
    markings: Option<&ClassificationEngine>,
) -> bool {
    let (Some(user_c), Some(engine)) = (user_classification, markings) else {
        return true;
    };
    if !engine.enforce() {
        return true;
    }
    engine
        .is_accessible(user_c, doc_classification)
        .unwrap_or(false)
}

fn format_labels_text(labels: &[String]) -> String {
    if labels.is_empty() {
        String::new()
    } else {
        format!(" {} ", labels.join(" "))
    }
}

fn top_k_counts(counts: HashMap<String, u64>, k: usize) -> Vec<LabelCount> {
    let mut vec: Vec<LabelCount> = counts
        .into_iter()
        .map(|(label, count)| LabelCount { label, count })
        .collect();
    vec.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.label.cmp(&b.label)));
    vec.truncate(k);
    vec
}

fn row_to_edge(row: &rusqlite::Row<'_>) -> rusqlite::Result<SubmissionFileEdge> {
    let parent_raw: String = row.get(2)?;
    let keys_json: String = row.get(6)?;
    let result_keys: Vec<String> = serde_json::from_str(&keys_json).unwrap_or_default();
    Ok(SubmissionFileEdge {
        sid: row.get(0)?,
        sha256: row.get(1)?,
        parent_sha256: if parent_raw.is_empty() {
            None
        } else {
            Some(parent_raw)
        },
        name: row.get(3)?,
        depth: row.get::<_, i64>(4)?.max(0) as u32,
        is_supplementary: row.get::<_, i64>(5)? != 0,
        result_keys,
    })
}

fn submission_state_str(state: SubmissionState) -> &'static str {
    match state {
        SubmissionState::Submitted => "submitted",
        SubmissionState::Completed => "completed",
        SubmissionState::Error => "error",
    }
}

fn error_type_str(err_type: ErrorType) -> &'static str {
    match err_type {
        ErrorType::Unknown => "UNKNOWN",
        ErrorType::Exception => "EXCEPTION",
        ErrorType::MaxDepthReached => "MAX_DEPTH_REACHED",
        ErrorType::MaxFilesReached => "MAX_FILES_REACHED",
        ErrorType::MaxRetryReached => "MAX_RETRY_REACHED",
        ErrorType::ServiceBusy => "SERVICE_BUSY",
        ErrorType::ServiceDown => "SERVICE_DOWN",
        ErrorType::TaskPreempted => "TASK_PREEMPTED",
    }
}

fn alert_priority_str(p: AlertPriority) -> &'static str {
    match p {
        AlertPriority::Low => "LOW",
        AlertPriority::Medium => "MEDIUM",
        AlertPriority::High => "HIGH",
        AlertPriority::Critical => "CRITICAL",
    }
}

fn alert_status_str(s: AlertStatus) -> &'static str {
    match s {
        AlertStatus::Malicious => "MALICIOUS",
        AlertStatus::NonMalicious => "NON-MALICIOUS",
        AlertStatus::Assess => "ASSESS",
        AlertStatus::Triaged => "TRIAGED",
    }
}

fn signature_status_str(s: SignatureStatus) -> &'static str {
    match s {
        SignatureStatus::Deployed => "DEPLOYED",
        SignatureStatus::Noisy => "NOISY",
        SignatureStatus::Disabled => "DISABLED",
    }
}

fn seed_default_cdr_policies_on_conn(conn: &rusqlite::Connection) -> StoreResult<usize> {
    let mut inserted = 0usize;
    for policy in CdrPolicy::builtins() {
        let data = serde_json::to_string(&policy)?;
        let changed = conn.execute(
            "INSERT OR IGNORE INTO cdr_policies (name, is_builtin, updated_at, data)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                policy.name,
                if policy.is_builtin { 1i64 } else { 0i64 },
                fmt_dt(policy.updated_at),
                data,
            ],
        )?;
        inserted += changed;
    }
    Ok(inserted)
}

fn seed_default_gatekeeper_profiles_on_conn(conn: &rusqlite::Connection) -> StoreResult<usize> {
    let mut inserted = 0usize;
    for profile in GatekeeperProfile::builtins() {
        let data = serde_json::to_string(&profile)?;
        let changed = conn.execute(
            "INSERT OR IGNORE INTO gatekeeper_profiles (name, is_builtin, updated_at, data)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                profile.name,
                if profile.is_builtin { 1i64 } else { 0i64 },
                fmt_dt(profile.updated),
                data,
            ],
        )?;
        inserted += changed;
    }
    Ok(inserted)
}

fn seed_default_directional_policies_on_conn(conn: &rusqlite::Connection) -> StoreResult<usize> {
    let mut inserted = 0usize;
    for policy in DirectionalPolicy::builtins() {
        let data = serde_json::to_string(&policy)?;
        let changed = conn.execute(
            "INSERT OR IGNORE INTO directional_policies (name, is_builtin, updated_at, data)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                policy.name,
                if policy.is_builtin { 1i64 } else { 0i64 },
                fmt_dt(policy.updated_at),
                data,
            ],
        )?;
        inserted += changed;
    }
    Ok(inserted)
}

fn list_entry_type_str(t: ListEntryType) -> &'static str {
    match t {
        ListEntryType::File => "file",
        ListEntryType::Tag => "tag",
        ListEntryType::Signature => "signature",
    }
}

// ============================================================================
// SQLite Schema Migration
// ============================================================================

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS submissions (
    sid TEXT PRIMARY KEY,
    state TEXT NOT NULL,
    max_score INTEGER NOT NULL,
    verdict TEXT NOT NULL,
    classification TEXT NOT NULL,
    access_lvl INTEGER NOT NULL DEFAULT 0,
    owner TEXT NOT NULL,
    description TEXT NOT NULL,
    created TEXT NOT NULL,
    completed TEXT,
    expiry_ts TEXT,
    file_count INTEGER NOT NULL,
    data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_submissions_created ON submissions(created);
CREATE INDEX IF NOT EXISTS idx_submissions_state ON submissions(state);
CREATE INDEX IF NOT EXISTS idx_submissions_max_score ON submissions(max_score);
CREATE INDEX IF NOT EXISTS idx_submissions_verdict ON submissions(verdict);
CREATE INDEX IF NOT EXISTS idx_submissions_owner ON submissions(owner);
CREATE INDEX IF NOT EXISTS idx_submissions_expiry ON submissions(expiry_ts);

CREATE TABLE IF NOT EXISTS files (
    sha256 TEXT PRIMARY KEY,
    sha1 TEXT NOT NULL,
    md5 TEXT NOT NULL,
    ssdeep TEXT NOT NULL,
    file_type TEXT NOT NULL,
    size INTEGER NOT NULL,
    entropy REAL NOT NULL,
    classification TEXT NOT NULL,
    access_lvl INTEGER NOT NULL DEFAULT 0,
    seen_first TEXT NOT NULL,
    seen_last TEXT NOT NULL,
    seen_count INTEGER NOT NULL,
    expiry_ts TEXT,
    data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_files_sha1 ON files(sha1);
CREATE INDEX IF NOT EXISTS idx_files_md5 ON files(md5);
CREATE INDEX IF NOT EXISTS idx_files_type ON files(file_type);
CREATE INDEX IF NOT EXISTS idx_files_seen_last ON files(seen_last);
CREATE INDEX IF NOT EXISTS idx_files_expiry ON files(expiry_ts);

CREATE TABLE IF NOT EXISTS results (
    key TEXT PRIMARY KEY,
    sha256 TEXT NOT NULL,
    service_name TEXT NOT NULL,
    service_version TEXT NOT NULL,
    score INTEGER NOT NULL,
    classification TEXT NOT NULL,
    access_lvl INTEGER NOT NULL DEFAULT 0,
    created TEXT NOT NULL,
    expiry_ts TEXT,
    data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_results_sha256 ON results(sha256);
CREATE INDEX IF NOT EXISTS idx_results_service ON results(service_name);
CREATE INDEX IF NOT EXISTS idx_results_score ON results(score);
CREATE INDEX IF NOT EXISTS idx_results_created ON results(created);
CREATE INDEX IF NOT EXISTS idx_results_expiry ON results(expiry_ts);

CREATE TABLE IF NOT EXISTS errors (
    key TEXT PRIMARY KEY,
    sha256 TEXT NOT NULL,
    service_name TEXT NOT NULL,
    error_type TEXT NOT NULL,
    classification TEXT NOT NULL,
    access_lvl INTEGER NOT NULL DEFAULT 0,
    created TEXT NOT NULL,
    data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_errors_sha256 ON errors(sha256);
CREATE INDEX IF NOT EXISTS idx_errors_service ON errors(service_name);
CREATE INDEX IF NOT EXISTS idx_errors_type ON errors(error_type);
CREATE INDEX IF NOT EXISTS idx_errors_created ON errors(created);

CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    sid TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    score INTEGER NOT NULL,
    verdict TEXT NOT NULL,
    priority TEXT,
    status TEXT,
    owner TEXT,
    classification TEXT NOT NULL,
    access_lvl INTEGER NOT NULL DEFAULT 0,
    reporting_ts TEXT NOT NULL,
    ts TEXT NOT NULL,
    expiry_ts TEXT,
    labels_text TEXT NOT NULL,
    data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_sid ON alerts(sid);
CREATE INDEX IF NOT EXISTS idx_alerts_sha256 ON alerts(sha256);
CREATE INDEX IF NOT EXISTS idx_alerts_score ON alerts(score);
CREATE INDEX IF NOT EXISTS idx_alerts_verdict ON alerts(verdict);
CREATE INDEX IF NOT EXISTS idx_alerts_priority ON alerts(priority);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
CREATE INDEX IF NOT EXISTS idx_alerts_owner ON alerts(owner);
CREATE INDEX IF NOT EXISTS idx_alerts_reporting_ts ON alerts(reporting_ts);
CREATE INDEX IF NOT EXISTS idx_alerts_expiry ON alerts(expiry_ts);

CREATE TABLE IF NOT EXISTS workflows (
    workflow_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    enabled INTEGER NOT NULL,
    priority TEXT,
    status TEXT,
    classification TEXT NOT NULL,
    access_lvl INTEGER NOT NULL DEFAULT 0,
    hit_count INTEGER NOT NULL,
    last_edit TEXT NOT NULL,
    data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_workflows_enabled ON workflows(enabled);
CREATE INDEX IF NOT EXISTS idx_workflows_last_edit ON workflows(last_edit);

CREATE TABLE IF NOT EXISTS services (
    name TEXT PRIMARY KEY,
    stage TEXT NOT NULL,
    category TEXT NOT NULL,
    enabled INTEGER NOT NULL,
    is_external INTEGER NOT NULL,
    version TEXT NOT NULL,
    data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_services_stage ON services(stage);
CREATE INDEX IF NOT EXISTS idx_services_enabled ON services(enabled);

CREATE TABLE IF NOT EXISTS heuristics (
    heur_id TEXT PRIMARY KEY,
    service_name TEXT NOT NULL,
    name TEXT NOT NULL,
    score INTEGER NOT NULL,
    classification TEXT NOT NULL,
    access_lvl INTEGER NOT NULL DEFAULT 0,
    data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_heuristics_service ON heuristics(service_name);
CREATE INDEX IF NOT EXISTS idx_heuristics_score ON heuristics(score);

CREATE TABLE IF NOT EXISTS signatures (
    id TEXT PRIMARY KEY,
    signature_id TEXT NOT NULL,
    name TEXT NOT NULL,
    source TEXT NOT NULL,
    sig_type TEXT NOT NULL,
    status TEXT NOT NULL,
    classification TEXT NOT NULL,
    access_lvl INTEGER NOT NULL DEFAULT 0,
    last_modified TEXT NOT NULL,
    data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_signatures_type_status ON signatures(sig_type, status);
CREATE INDEX IF NOT EXISTS idx_signatures_source ON signatures(source);
CREATE INDEX IF NOT EXISTS idx_signatures_last_modified ON signatures(last_modified);

CREATE TABLE IF NOT EXISTS badlist (
    id TEXT PRIMARY KEY,
    entry_type TEXT NOT NULL,
    hash_sha256 TEXT,
    hash_sha1 TEXT,
    hash_md5 TEXT,
    tag_type TEXT,
    tag_value TEXT,
    enabled INTEGER NOT NULL,
    classification TEXT NOT NULL,
    access_lvl INTEGER NOT NULL DEFAULT 0,
    updated TEXT NOT NULL,
    expiry_ts TEXT,
    data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_badlist_sha256 ON badlist(hash_sha256);
CREATE INDEX IF NOT EXISTS idx_badlist_sha1 ON badlist(hash_sha1);
CREATE INDEX IF NOT EXISTS idx_badlist_md5 ON badlist(hash_md5);
CREATE INDEX IF NOT EXISTS idx_badlist_tag ON badlist(tag_type, tag_value);
CREATE INDEX IF NOT EXISTS idx_badlist_enabled ON badlist(enabled);
CREATE INDEX IF NOT EXISTS idx_badlist_expiry ON badlist(expiry_ts);

CREATE TABLE IF NOT EXISTS safelist (
    id TEXT PRIMARY KEY,
    entry_type TEXT NOT NULL,
    hash_sha256 TEXT,
    hash_sha1 TEXT,
    hash_md5 TEXT,
    tag_type TEXT,
    tag_value TEXT,
    sig_name TEXT,
    enabled INTEGER NOT NULL,
    classification TEXT NOT NULL,
    access_lvl INTEGER NOT NULL DEFAULT 0,
    updated TEXT NOT NULL,
    expiry_ts TEXT,
    data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_safelist_sha256 ON safelist(hash_sha256);
CREATE INDEX IF NOT EXISTS idx_safelist_sha1 ON safelist(hash_sha1);
CREATE INDEX IF NOT EXISTS idx_safelist_md5 ON safelist(hash_md5);
CREATE INDEX IF NOT EXISTS idx_safelist_tag ON safelist(tag_type, tag_value);
CREATE INDEX IF NOT EXISTS idx_safelist_sig ON safelist(sig_name);
CREATE INDEX IF NOT EXISTS idx_safelist_enabled ON safelist(enabled);
CREATE INDEX IF NOT EXISTS idx_safelist_expiry ON safelist(expiry_ts);

CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    is_admin INTEGER NOT NULL,
    is_active INTEGER NOT NULL,
    classification TEXT NOT NULL,
    created TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    api_key_hashes_json TEXT NOT NULL DEFAULT '{}',
    data TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS api_keys (
    key_hash TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    name TEXT NOT NULL,
    acl_json TEXT NOT NULL,
    created TEXT NOT NULL,
    last_used TEXT,
    expiry_ts TEXT
);
CREATE INDEX IF NOT EXISTS idx_api_keys_username ON api_keys(username);

CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    last_active_at TEXT,
    second_factor INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_sessions_username ON sessions(username);

CREATE TABLE IF NOT EXISTS password_changes_due (
    username TEXT PRIMARY KEY
);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS ontologies (
    key TEXT PRIMARY KEY,
    sid TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    service_name TEXT NOT NULL,
    classification TEXT NOT NULL,
    data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ontologies_sid ON ontologies(sid);
CREATE INDEX IF NOT EXISTS idx_ontologies_sha256 ON ontologies(sha256);

CREATE TABLE IF NOT EXISTS submission_files (
    sid TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    parent_sha256 TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL,
    depth INTEGER NOT NULL DEFAULT 0,
    is_supplementary INTEGER NOT NULL DEFAULT 0,
    result_keys_json TEXT NOT NULL DEFAULT '[]',
    PRIMARY KEY (sid, sha256, parent_sha256, name)
);
CREATE INDEX IF NOT EXISTS idx_subfiles_sid ON submission_files(sid);
CREATE INDEX IF NOT EXISTS idx_subfiles_sha256 ON submission_files(sha256);
CREATE INDEX IF NOT EXISTS idx_subfiles_parent ON submission_files(parent_sha256);

CREATE TABLE IF NOT EXISTS cdr_policies (
    name TEXT PRIMARY KEY,
    is_builtin INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    data TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    outcome TEXT NOT NULL,
    detail_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL DEFAULT '',
    entry_hash TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS oidc_identities (
    provider_id TEXT NOT NULL,
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    username TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (provider_id, issuer, subject)
);
CREATE INDEX IF NOT EXISTS idx_oidc_identities_username ON oidc_identities(username);

CREATE TABLE IF NOT EXISTS diode_channels (
    channel_id TEXT NOT NULL,
    direction TEXT NOT NULL,
    last_sequence INTEGER NOT NULL DEFAULT 0,
    duplicate_count INTEGER NOT NULL DEFAULT 0,
    missing_json TEXT NOT NULL DEFAULT '[]',
    seen_json TEXT NOT NULL DEFAULT '[]',
    updated_at TEXT NOT NULL,
    PRIMARY KEY (channel_id, direction)
);
CREATE INDEX IF NOT EXISTS idx_audit_log_ts ON audit_log(ts DESC);
CREATE INDEX IF NOT EXISTS idx_audit_log_action ON audit_log(action);
CREATE INDEX IF NOT EXISTS idx_audit_log_actor ON audit_log(actor);

CREATE TABLE IF NOT EXISTS siem_sinks (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    enabled INTEGER NOT NULL,
    config_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS gatekeeper_profiles (
    name TEXT PRIMARY KEY,
    is_builtin INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    data TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dlp_policies (
    name TEXT PRIMARY KEY,
    is_builtin INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    data TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS intel_cache (
    cache_key TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_intel_cache_expires ON intel_cache(expires_at);

CREATE TABLE IF NOT EXISTS directional_policies (
    name TEXT PRIMARY KEY,
    is_builtin INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    data TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS transfer_quarantine (
    id TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    submitter TEXT NOT NULL,
    classification TEXT NOT NULL,
    expires_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    data TEXT NOT NULL,
    cleaned_up INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_quarantine_status ON transfer_quarantine(status);
CREATE INDEX IF NOT EXISTS idx_quarantine_created ON transfer_quarantine(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_quarantine_sha256 ON transfer_quarantine(json_extract(data, '$.sha256'));
CREATE INDEX IF NOT EXISTS idx_quarantine_clean_sha256 ON transfer_quarantine(json_extract(data, '$.clean_sha256'));

CREATE TABLE IF NOT EXISTS external_shares (
    id TEXT PRIMARY KEY,
    token_hash TEXT UNIQUE NOT NULL,
    passphrase_hash TEXT,
    created_by TEXT NOT NULL,
    revoked INTEGER NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_shares_token_hash ON external_shares(token_hash);
CREATE INDEX IF NOT EXISTS idx_shares_created_by_active ON external_shares(created_by, revoked, expires_at);
CREATE INDEX IF NOT EXISTS idx_shares_active_created ON external_shares(revoked, expires_at, created_at DESC);

CREATE TABLE IF NOT EXISTS transfer_connectors (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    enabled INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    data TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS connector_objects (
    connector_id TEXT NOT NULL,
    object_key TEXT NOT NULL,
    version TEXT NOT NULL,
    ingested_at TEXT NOT NULL,
    PRIMARY KEY (connector_id, object_key)
);

CREATE TABLE IF NOT EXISTS idempotency_keys (
    key TEXT PRIMARY KEY,
    request_hash TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_idempotency_expires ON idempotency_keys(expires_at);

CREATE TABLE IF NOT EXISTS user_mfa (
    username TEXT PRIMARY KEY,
    secret_b32 TEXT NOT NULL,
    enabled INTEGER NOT NULL,
    enrolled_at TEXT,
    last_used_step INTEGER,
    recovery_hashes_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sso_providers (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    enabled INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    data TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS oidc_states (
    state_token TEXT PRIMARY KEY,
    provider_id TEXT NOT NULL,
    code_verifier TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    provider_updated_at TEXT,
    browser_binding_hash TEXT,
    nonce TEXT,
    redirect_uri TEXT
);
CREATE INDEX IF NOT EXISTS idx_oidc_states_provider ON oidc_states(provider_id);
CREATE INDEX IF NOT EXISTS idx_oidc_states_expires ON oidc_states(expires_at);

CREATE TABLE IF NOT EXISTS directory_config (
    id TEXT PRIMARY KEY,
    updated_at TEXT NOT NULL,
    data TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS system_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS deleted_usernames (
    username TEXT PRIMARY KEY,
    deleted_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS siem_dlq (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sink_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    event_json TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 1,
    last_error TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_siem_dlq_sink_id ON siem_dlq(sink_id, id);

CREATE TABLE IF NOT EXISTS tip_connectors (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    enabled INTEGER NOT NULL,
    config_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"#;
