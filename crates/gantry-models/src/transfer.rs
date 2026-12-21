use std::collections::BTreeMap;
use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::common::default_classification;
use crate::user::User;

// =============================================================================
// 1. Separation of Duties & Granular RBAC Helpers
// =============================================================================

/// Full system administrator role (also implied by `User::is_admin`).
pub const ROLE_ADMIN: &str = "administration";
/// Cross-domain quarantine reviewer / release approver role.
pub const ROLE_APPROVER: &str = "approver";
/// Compliance and audit-log reviewer role.
pub const ROLE_AUDITOR: &str = "auditor";
/// File transfer submitter role.
pub const ROLE_SUBMITTER: &str = "submitter";
/// Standard authenticated user role.
pub const ROLE_USER: &str = "user";

/// Returns `true` if the user holds `role` (case-insensitive check on `user.roles`).
///
/// Users with `user.is_admin == true` implicitly hold `ROLE_ADMIN` (`"administration"`).
pub fn user_has_role(user: &User, role: &str) -> bool {
    let target = role.trim();
    if target.is_empty() {
        return false;
    }
    if user.is_admin && target.eq_ignore_ascii_case(ROLE_ADMIN) {
        return true;
    }
    user.roles
        .iter()
        .any(|r| r.trim().eq_ignore_ascii_case(target))
}

/// Returns `true` if the user is authorized to approve, reject, or remediate quarantined transfers.
pub fn user_can_approve(user: &User) -> bool {
    user.is_admin || user_has_role(user, ROLE_APPROVER)
}

/// Returns `true` if the user is authorized to inspect compliance and audit trails.
pub fn user_can_audit(user: &User) -> bool {
    user.is_admin || user_has_role(user, ROLE_AUDITOR)
}

/// Enforce Separation of Duties (SoD): a transfer reviewer must be a non-empty identity
/// distinct from the transfer submitter (case-insensitive).
pub fn check_separation_of_duties(submitter: &str, reviewer: &str) -> Result<(), String> {
    let sub = submitter.trim();
    let rev = reviewer.trim();
    if sub.is_empty() {
        return Err("Separation of duties violation: submitter identity is required".to_string());
    }
    if rev.is_empty() {
        return Err("Separation of duties violation: reviewer identity is required".to_string());
    }
    if sub.eq_ignore_ascii_case(rev) {
        return Err(format!(
            "Separation of duties violation: reviewer '{rev}' cannot approve or review their own transfer"
        ));
    }
    Ok(())
}

// =============================================================================
// 2. Directional Cross-Domain Models
// =============================================================================

/// Direction of a cross-domain or external boundary transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TransferDirection {
    OneWayLowToHigh,
    BiDirectional,
    #[default]
    LowToHigh,
    HighToLow,
    Lateral,
    ExternalIngress,
    ExternalEgress,
}

impl TransferDirection {
    /// Canonical snake_case string representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            TransferDirection::OneWayLowToHigh => "one_way_low_to_high",
            TransferDirection::BiDirectional => "bi_directional",
            TransferDirection::LowToHigh => "low_to_high",
            TransferDirection::HighToLow => "high_to_low",
            TransferDirection::Lateral => "lateral",
            TransferDirection::ExternalIngress => "external_ingress",
            TransferDirection::ExternalEgress => "external_egress",
        }
    }
}

impl fmt::Display for TransferDirection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Maximum supported distinct human approvals required for N-of-M quorum release.
pub const MAX_REQUIRED_APPROVALS: u32 = 10;

fn default_required_approvals() -> u32 {
    1
}

/// Policy governing permitted cross-domain transfer directions, security gates,
/// and mandatory human approval requirements.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectionalPolicy {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub is_builtin: bool,
    #[serde(default)]
    pub source_domain: String,
    #[serde(default)]
    pub target_domain: String,
    #[serde(default = "default_true")]
    pub allow_low_to_high: bool,
    #[serde(default)]
    pub allow_high_to_low: bool,
    #[serde(default = "default_true")]
    pub allow_lateral: bool,
    #[serde(default = "default_true")]
    pub require_human_approval_high_to_low: bool,
    #[serde(default)]
    pub require_human_approval_low_to_high: bool,
    /// Number of distinct human approvers required to release a quarantined transfer (1..=10).
    /// Setting `required_approvals >= 2` enforces multi-person dual-control quorum release
    /// (Owl ReCon / Defence SECRET & TOP SECRET release pattern).
    #[serde(default = "default_required_approvals")]
    pub required_approvals: u32,
    #[serde(default = "default_true")]
    pub require_cdr_before_release: bool,
    #[serde(default = "default_true")]
    pub require_dlp_clean: bool,
    #[serde(default = "default_true")]
    pub allow_urgent_override: bool,
    #[serde(default = "default_max_target_classification")]
    pub max_target_classification: String,
    /// When true (default), inspect file banners, headers/footers, properties, and MIP labels
    /// and hold transfers whose embedded marking exceeds the declared or target classification.
    #[serde(default = "default_true")]
    pub enforce_content_marking_match: bool,
    /// Agency-defined dirty-word / keyword list checked case-insensitively across all extracted text.
    #[serde(default)]
    pub dirty_words: Vec<String>,
    /// Caveat tokens (e.g. `AUSTEO`, `AGAO`, `REL`) blocked or held on transfers under this policy.
    #[serde(default)]
    pub blocked_caveats: Vec<String>,
    /// Map of Microsoft Purview (MIP) sensitivity label GUIDs or label names to PSPF/TLP levels.
    #[serde(default)]
    pub mip_label_map: BTreeMap<String, String>,
    /// Policy for RMS / Purview rights-protected encrypted files: `"hold"` (default) or `"block"`.
    #[serde(default = "default_rms_policy")]
    pub rms_encrypted_policy: String,
    /// Optional policy-scoped decryption password list for password-protected ZIPs and PDFs.
    #[serde(default)]
    pub decryption_passwords: Vec<String>,
    /// Optional structured data schema name (XML/JSON/CSV) enforced on transfers under this policy.
    #[serde(default)]
    pub structured_schema_name: Option<String>,
    #[serde(default = "Utc::now")]
    pub updated_at: DateTime<Utc>,
}

fn default_rms_policy() -> String {
    "hold".to_string()
}

impl Default for DirectionalPolicy {
    fn default() -> Self {
        Self::preset_one_way_low_to_high()
    }
}

impl DirectionalPolicy {
    /// Built-in unidirectional low-to-high policy (e.g. PROTECTED -> SECRET) that strictly
    /// blocks high-to-low return flows.
    pub fn preset_one_way_low_to_high() -> Self {
        Self {
            name: "one-way-low-to-high".to_string(),
            description: "Unidirectional low-to-high cross-domain policy allowing sanitized ingress from PROTECTED to SECRET while blocking all high-to-low releases.".to_string(),
            is_builtin: true,
            source_domain: "PROTECTED".to_string(),
            target_domain: "SECRET".to_string(),
            allow_low_to_high: true,
            allow_high_to_low: false,
            allow_lateral: true,
            require_human_approval_high_to_low: true,
            require_human_approval_low_to_high: false,
            required_approvals: 1,
            require_cdr_before_release: true,
            require_dlp_clean: true,
            allow_urgent_override: false,
            max_target_classification: default_max_target_classification(),
            enforce_content_marking_match: true,
            dirty_words: Vec::new(),
            blocked_caveats: Vec::new(),
            mip_label_map: BTreeMap::new(),
            rms_encrypted_policy: default_rms_policy(),
            decryption_passwords: Vec::new(),
            structured_schema_name: None,
            updated_at: Utc::now(),
        }
    }

    /// Built-in controlled bidirectional policy requiring CDR + DLP in both directions
    /// and mandatory human approval with separation of duties on high-to-low release.
    pub fn preset_bidirectional_controlled() -> Self {
        Self {
            name: "bidirectional-controlled".to_string(),
            description: "Controlled bidirectional cross-domain transfer policy requiring CDR sanitization, DLP verification, and mandatory human approval on high-to-low release.".to_string(),
            is_builtin: true,
            source_domain: "PROTECTED".to_string(),
            target_domain: "SECRET".to_string(),
            allow_low_to_high: true,
            allow_high_to_low: true,
            allow_lateral: true,
            require_human_approval_high_to_low: true,
            require_human_approval_low_to_high: false,
            required_approvals: 1,
            require_cdr_before_release: true,
            require_dlp_clean: true,
            allow_urgent_override: true,
            max_target_classification: default_max_target_classification(),
            enforce_content_marking_match: true,
            dirty_words: Vec::new(),
            blocked_caveats: vec![
                "AUSTEO".to_string(),
                "AGAO".to_string(),
                "REL TO".to_string(),
            ],
            mip_label_map: BTreeMap::new(),
            rms_encrypted_policy: default_rms_policy(),
            decryption_passwords: Vec::new(),
            structured_schema_name: None,
            updated_at: Utc::now(),
        }
    }

    /// Built-in policy governing external entity dropbox / partner exchange between
    /// `EXTERNAL` and `INTERNAL` domains.
    pub fn preset_external_exchange() -> Self {
        Self {
            name: "external-exchange".to_string(),
            description: "External entity exchange policy governing transfers between EXTERNAL partners and INTERNAL domains with mandatory CDR, DLP inspection, and human review on downgrades.".to_string(),
            is_builtin: true,
            source_domain: "EXTERNAL".to_string(),
            target_domain: "INTERNAL".to_string(),
            allow_low_to_high: true,
            allow_high_to_low: true,
            allow_lateral: true,
            require_human_approval_high_to_low: true,
            require_human_approval_low_to_high: false,
            required_approvals: 1,
            require_cdr_before_release: true,
            require_dlp_clean: true,
            allow_urgent_override: true,
            max_target_classification: default_max_target_classification(),
            enforce_content_marking_match: true,
            dirty_words: Vec::new(),
            blocked_caveats: vec![
                "AUSTEO".to_string(),
                "AGAO".to_string(),
                "REL TO".to_string(),
            ],
            mip_label_map: BTreeMap::new(),
            rms_encrypted_policy: default_rms_policy(),
            decryption_passwords: Vec::new(),
            structured_schema_name: None,
            updated_at: Utc::now(),
        }
    }

    /// Returns all built-in directional transfer policy presets.
    pub fn builtins() -> Vec<Self> {
        vec![
            Self::preset_one_way_low_to_high(),
            Self::preset_bidirectional_controlled(),
            Self::preset_external_exchange(),
        ]
    }
}

/// Evaluation outcome produced by the directional cross-domain policy engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectionalEvalResult {
    pub allowed: bool,
    pub requires_human_approval: bool,
    pub direction: TransferDirection,
    pub source_level: i32,
    pub target_level: i32,
    #[serde(default)]
    pub reasons: Vec<String>,
}

// =============================================================================
// 3. Quarantine & Human Approval Models
// =============================================================================

/// Lifecycle status of a quarantined cross-domain transfer item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineStatus {
    #[default]
    PendingReview,
    ApprovedReleased,
    Rejected,
    Remediated,
    Expired,
}

impl QuarantineStatus {
    /// Canonical snake_case string representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            QuarantineStatus::PendingReview => "pending_review",
            QuarantineStatus::ApprovedReleased => "approved_released",
            QuarantineStatus::Rejected => "rejected",
            QuarantineStatus::Remediated => "remediated",
            QuarantineStatus::Expired => "expired",
        }
    }
}

impl fmt::Display for QuarantineStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured reason explaining why a transfer was held in quarantine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineReason {
    HighToLowRelease,
    ThreatScoreExceeded,
    DlpViolation,
    CdrDisallowed,
    EncryptedArchive,
    UnsupportedFileType,
    TypeMismatch,
    CveGateBlocked,
    DirectionalBlocked,
    ManualHold,
    MarkingMismatch,
    MipLabelMismatch,
    RmsProtected,
    DirtyWordMatch,
    CaveatBlocked,
    StructuredDataInvalid,
}

impl QuarantineReason {
    /// Canonical snake_case string representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            QuarantineReason::HighToLowRelease => "high_to_low_release",
            QuarantineReason::ThreatScoreExceeded => "threat_score_exceeded",
            QuarantineReason::DlpViolation => "dlp_violation",
            QuarantineReason::CdrDisallowed => "cdr_disallowed",
            QuarantineReason::EncryptedArchive => "encrypted_archive",
            QuarantineReason::UnsupportedFileType => "unsupported_file_type",
            QuarantineReason::TypeMismatch => "type_mismatch",
            QuarantineReason::CveGateBlocked => "cve_gate_blocked",
            QuarantineReason::DirectionalBlocked => "directional_blocked",
            QuarantineReason::ManualHold => "manual_hold",
            QuarantineReason::MarkingMismatch => "marking_mismatch",
            QuarantineReason::MipLabelMismatch => "mip_label_mismatch",
            QuarantineReason::RmsProtected => "rms_protected",
            QuarantineReason::DirtyWordMatch => "dirty_word_match",
            QuarantineReason::CaveatBlocked => "caveat_blocked",
            QuarantineReason::StructuredDataInvalid => "structured_data_invalid",
        }
    }
}

impl fmt::Display for QuarantineReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Recorded human review decision on a quarantined transfer item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalDecision {
    pub reviewer: String,
    /// Action taken by the reviewer: `"approve"`, `"reject"`, or `"remediate"`.
    pub action: String,
    #[serde(default)]
    pub justification: String,
    #[serde(default)]
    pub urgent_override: bool,
    #[serde(default = "Utc::now")]
    pub decided_at: DateTime<Utc>,
}

/// A cross-domain transfer held in quarantine pending human approval, remediation, or release.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TransferQuarantineItem {
    pub id: String,
    pub filename: String,
    pub sha256: String,
    #[serde(default)]
    pub clean_sha256: Option<String>,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub file_type: String,
    #[serde(default)]
    pub source_domain: String,
    #[serde(default)]
    pub target_domain: String,
    #[serde(default = "default_classification")]
    pub classification: String,
    #[serde(default = "default_classification")]
    pub target_classification: String,
    #[serde(default)]
    pub direction: TransferDirection,
    #[serde(default)]
    pub policy_name: String,
    #[serde(default)]
    pub profile_name: String,
    pub submitter: String,
    #[serde(default)]
    pub sponsor: Option<String>,
    #[serde(default)]
    pub status: QuarantineStatus,
    #[serde(default)]
    pub reasons: Vec<QuarantineReason>,
    #[serde(default)]
    pub reason_details: Vec<String>,
    #[serde(default)]
    pub urgent: bool,
    #[serde(default)]
    pub urgent_justification: Option<String>,
    #[serde(default)]
    pub callback_url: Option<String>,
    #[serde(default)]
    pub retention_purpose: Option<String>,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default = "Utc::now")]
    pub created_at: DateTime<Utc>,
    #[serde(default = "Utc::now")]
    pub updated_at: DateTime<Utc>,
    #[serde(default = "default_required_approvals")]
    pub required_approvals: u32,
    #[serde(default)]
    pub approvals: Vec<ApprovalDecision>,
    #[serde(default)]
    pub gatekeeper_summary: serde_json::Value,
    #[serde(default)]
    pub quarantine_file_rel: Option<String>,
    /// Highest protective marking or MIP label detected inside the file content (if any).
    #[serde(default)]
    pub highest_detected_marking: Option<String>,
}

impl TransferQuarantineItem {
    /// Clamped quorum count (`1..=MAX_REQUIRED_APPROVALS`).
    pub fn effective_required_approvals(&self) -> u32 {
        self.required_approvals.clamp(1, MAX_REQUIRED_APPROVALS)
    }

    /// Distinct reviewer usernames (preserving first-seen casing, deduplicated case-insensitively)
    /// who have recorded an `"approve"` decision on this transfer.
    pub fn distinct_approvers(&self) -> Vec<String> {
        let mut seen = Vec::new();
        for decision in &self.approvals {
            if !decision.action.eq_ignore_ascii_case("approve") {
                continue;
            }
            let rev = decision.reviewer.trim();
            if rev.is_empty() {
                continue;
            }
            if !seen
                .iter()
                .any(|existing: &String| existing.eq_ignore_ascii_case(rev))
            {
                seen.push(rev.to_string());
            }
        }
        seen
    }

    /// Count of distinct human approvals collected so far.
    pub fn approvals_collected(&self) -> u32 {
        self.distinct_approvers().len() as u32
    }

    /// Returns `true` if `reviewer` has already recorded an `"approve"` decision on this transfer.
    pub fn has_reviewer_approved(&self, reviewer: &str) -> bool {
        let target = reviewer.trim();
        !target.is_empty()
            && self.approvals.iter().any(|d| {
                d.action.eq_ignore_ascii_case("approve")
                    && d.reviewer.trim().eq_ignore_ascii_case(target)
            })
    }
}

// =============================================================================
// 4. Watched Folder / Scheduled Transfer Connector Models
// =============================================================================

/// Execution mode for an automated cross-domain transfer connector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ConnectorKind {
    #[default]
    WatchedFolder,
    ScheduledPull,
    Sftp,
    Smb,
    S3,
    Sharepoint,
}

impl ConnectorKind {
    /// Canonical snake_case string representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            ConnectorKind::WatchedFolder => "watched_folder",
            ConnectorKind::ScheduledPull => "scheduled_pull",
            ConnectorKind::Sftp => "sftp",
            ConnectorKind::Smb => "smb",
            ConnectorKind::S3 => "s3",
            ConnectorKind::Sharepoint => "sharepoint",
        }
    }
}

impl fmt::Display for ConnectorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Remote endpoint configuration for native MFT connectors (`sftp`, `smb`, `s3`, `sharepoint`).
/// Secrets are referenced ONLY by environment variable name under `GANTRY_MFT_*` and are never
/// stored in SQLite.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MftEndpointConfig {
    /// Endpoint URL or hostname (e.g. `sftp.partner.gov.au`, `https://s3.ap-southeast-2.amazonaws.com`,
    /// `//fileserver.internal/drop`, or `https://graph.microsoft.com`).
    #[serde(default)]
    pub endpoint: String,
    /// Optional TCP port (e.g. `22` for SFTP, `445` for SMB).
    #[serde(default)]
    pub port: Option<u16>,
    /// Username, access key ID, or Entra ID client ID (non-secret identifier).
    #[serde(default)]
    pub username_or_client_id: Option<String>,
    /// Environment variable name (`GANTRY_MFT_*`) holding the password, S3 secret key, or Graph client secret.
    #[serde(default)]
    pub secret_env: Option<String>,
    /// Optional SSH private key path (for SFTP) or known_hosts path.
    #[serde(default)]
    pub ssh_identity_file: Option<String>,
    /// Optional SSH `known_hosts` file for strict host-key verification.
    #[serde(default)]
    pub ssh_known_hosts_file: Option<String>,
    /// S3 bucket name, SMB share name, or SharePoint/Graph drive ID.
    #[serde(default)]
    pub bucket_or_drive: Option<String>,
    /// S3 region (e.g. `ap-southeast-2`) or Microsoft Entra ID tenant ID (for SharePoint).
    #[serde(default)]
    pub region_or_tenant: Option<String>,
    /// Remote inbound folder / object key prefix to pull from.
    #[serde(default)]
    pub remote_inbound_path: String,
    /// Optional remote outbound folder / object key prefix to push cleaned files into.
    #[serde(default)]
    pub remote_outbound_path: Option<String>,
    /// Optional OAuth2 token endpoint override (defaults to Microsoft Entra ID v2 token URL for SharePoint).
    #[serde(default)]
    pub token_endpoint: Option<String>,
    /// Optional cron/schedule description (e.g. `"*/5 * * * *"`). Execution interval is governed by `poll_interval_secs`.
    #[serde(default)]
    pub schedule_hint: Option<String>,
}

/// Configuration and runtime counters for a confined watched-folder or native MFT transfer connector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferConnector {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub kind: ConnectorKind,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub watch_subdir: String,
    pub output_subdir: String,
    pub quarantine_subdir: String,
    #[serde(default)]
    pub mft_config: Option<MftEndpointConfig>,
    #[serde(default = "default_policy_name")]
    pub profile_name: String,
    #[serde(default = "default_directional_policy_name")]
    pub directional_policy_name: String,
    #[serde(default = "default_classification")]
    pub classification: String,
    #[serde(default = "default_classification")]
    pub target_classification: String,
    #[serde(default = "default_poll_interval_secs")]
    pub poll_interval_secs: u64,
    #[serde(default = "default_true")]
    pub delete_source_after_ingest: bool,
    #[serde(default)]
    pub retention_days: Option<u32>,
    #[serde(default)]
    pub retention_purpose: Option<String>,
    #[serde(default)]
    pub last_run: Option<DateTime<Utc>>,
    #[serde(default)]
    pub files_processed: u64,
    #[serde(default)]
    pub files_quarantined: u64,
    #[serde(default = "Utc::now")]
    pub updated_at: DateTime<Utc>,
}

// =============================================================================
// 5. External Share Link / Entity Dropbox Models
// =============================================================================

/// Permitted access mode for an external entity share link or dropbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ShareMode {
    #[default]
    WriteOnly,
    ReadOnly,
    ReadWrite,
}

impl ShareMode {
    /// Canonical snake_case string representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            ShareMode::WriteOnly => "write_only",
            ShareMode::ReadOnly => "read_only",
            ShareMode::ReadWrite => "read_write",
        }
    }
}

impl fmt::Display for ShareMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Record of an artifact uploaded by an external entity through a share dropbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareUploadedFile {
    pub filename: String,
    pub sha256: String,
    pub size: u64,
    #[serde(default = "Utc::now")]
    pub uploaded_at: DateTime<Utc>,
    #[serde(default)]
    pub gatekeeper_action: String,
    #[serde(default)]
    pub quarantine_id: Option<String>,
}

/// Time-limited external share link or entity dropbox.
///
/// `token_hash` and `passphrase_hash` are always skipped during JSON serialization
/// so secret digests are never exposed to API clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalShare {
    pub id: String,
    #[serde(skip_serializing, default)]
    pub token_hash: String,
    pub entity_name: String,
    #[serde(default)]
    pub folder_label: String,
    #[serde(default)]
    pub mode: ShareMode,
    pub created_by: String,
    #[serde(default = "default_classification")]
    pub classification: String,
    #[serde(default = "default_policy_name")]
    pub profile_name: String,
    #[serde(default)]
    pub file_sha256: Option<String>,
    #[serde(default)]
    pub filename: Option<String>,
    #[serde(default)]
    pub max_uses: Option<u32>,
    #[serde(default)]
    pub use_count: u32,
    pub expires_at: DateTime<Utc>,
    #[serde(default)]
    pub retention_days: Option<u32>,
    #[serde(default)]
    pub retention_purpose: Option<String>,
    #[serde(skip_serializing, default)]
    pub passphrase_hash: Option<String>,
    #[serde(default)]
    pub has_passphrase: bool,
    #[serde(default)]
    pub failed_passphrase_attempts: u32,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default = "Utc::now")]
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub last_accessed_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub uploaded_files: Vec<ShareUploadedFile>,
    #[serde(default)]
    pub quarantine_id: Option<String>,
}

// =============================================================================
// 6. Enterprise Identity Config Models
// =============================================================================

/// Multi-factor authentication enrollment summary returned to authenticated users.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct MfaStatusResponse {
    pub enabled: bool,
    #[serde(default)]
    pub enrolled_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub recovery_codes_remaining: usize,
    /// `true` when a secret has been issued by `/mfa/enroll` but not yet confirmed via `/mfa/verify`.
    #[serde(default)]
    pub pending: bool,
}

/// Enterprise SSO (OIDC / OAuth2 / SAML) identity provider configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsoProviderConfig {
    pub id: String,
    pub name: String,
    #[serde(default = "default_sso_kind")]
    pub kind: String,
    #[serde(default)]
    pub enabled: bool,
    pub issuer_url: String,
    #[serde(default)]
    pub authorization_endpoint: Option<String>,
    #[serde(default)]
    pub token_endpoint: Option<String>,
    #[serde(default)]
    pub jwks_uri: Option<String>,
    #[serde(default)]
    pub userinfo_endpoint: Option<String>,
    pub client_id: String,
    #[serde(default)]
    pub client_secret_env: Option<String>,
    #[serde(default)]
    pub redirect_uri: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default = "default_group_claim")]
    pub group_claim: String,
    #[serde(default)]
    pub role_mappings: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub clearance_mappings: BTreeMap<String, String>,
    /// Explicit tenant allowlist required when `issuer_url` uses Entra ID multi-tenant templates
    /// (`{tenantid}`, `common`, `organizations`).
    #[serde(default)]
    pub allowed_tenant_ids: Vec<String>,
    /// Safe default `false`: admins must opt in to just-in-time user provisioning per provider.
    #[serde(default)]
    pub allow_jit_provisioning: bool,
    #[serde(default = "Utc::now")]
    pub updated_at: DateTime<Utc>,
}

/// Enterprise LDAP / Active Directory synchronization configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_directory_protocol")]
    pub protocol: String,
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_ldaps_port")]
    pub port: u16,
    #[serde(default)]
    pub bind_dn: String,
    #[serde(default)]
    pub bind_password_env: Option<String>,
    #[serde(default)]
    pub base_dn: String,
    #[serde(default = "default_user_filter")]
    pub user_filter: String,
    #[serde(default = "default_group_filter")]
    pub group_filter: String,
    #[serde(default)]
    pub role_mappings: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub clearance_mappings: BTreeMap<String, String>,
    #[serde(default = "default_sync_interval_mins")]
    pub sync_interval_mins: u32,
    #[serde(default = "Utc::now")]
    pub updated_at: DateTime<Utc>,
}

impl Default for DirectoryConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            protocol: default_directory_protocol(),
            host: String::new(),
            port: default_ldaps_port(),
            bind_dn: String::new(),
            bind_password_env: None,
            base_dn: String::new(),
            user_filter: default_user_filter(),
            group_filter: default_group_filter(),
            role_mappings: BTreeMap::new(),
            clearance_mappings: BTreeMap::new(),
            sync_interval_mins: default_sync_interval_mins(),
            updated_at: Utc::now(),
        }
    }
}

// =============================================================================
// 7. Pure-Rust RFC 2104 HMAC-SHA256 Helper
// =============================================================================

/// Compute a lowercase hex-encoded RFC 2104 HMAC-SHA256 digest over `message` using `secret`.
pub fn hmac_sha256_hex(secret: &[u8], message: &[u8]) -> String {
    const BLOCK_SIZE: usize = 64;

    let mut key_block = [0u8; BLOCK_SIZE];
    if secret.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(secret);
        key_block[..hashed.len()].copy_from_slice(&hashed);
    } else {
        key_block[..secret.len()].copy_from_slice(secret);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for ((i_byte, o_byte), &k_byte) in ipad.iter_mut().zip(opad.iter_mut()).zip(key_block.iter()) {
        *i_byte ^= k_byte;
        *o_byte ^= k_byte;
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    hex::encode(outer.finalize())
}

// =============================================================================
// Internal Serde Defaults
// =============================================================================

fn default_true() -> bool {
    true
}

fn default_max_target_classification() -> String {
    "TLP:RED".to_string()
}

fn default_policy_name() -> String {
    "default".to_string()
}

fn default_directional_policy_name() -> String {
    "one-way-low-to-high".to_string()
}

fn default_poll_interval_secs() -> u64 {
    30
}

fn default_group_claim() -> String {
    "groups".to_string()
}

fn default_sso_kind() -> String {
    "oidc".to_string()
}

fn default_directory_protocol() -> String {
    "ldaps".to_string()
}

fn default_ldaps_port() -> u16 {
    636
}

fn default_user_filter() -> String {
    "(objectClass=person)".to_string()
}

fn default_group_filter() -> String {
    "(objectClass=group)".to_string()
}

fn default_sync_interval_mins() -> u32 {
    15
}

// =============================================================================
// Unit Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::user::UserSettings;

    fn sample_user(username: &str, roles: &[&str], is_admin: bool) -> User {
        User {
            username: username.to_string(),
            name: username.to_string(),
            email: Some(format!("{username}@example.gov")),
            classification: "TLP:AMBER".to_string(),
            roles: roles.iter().map(|r| (*r).to_string()).collect(),
            is_admin,
            is_active: true,
            password_hash: "redacted".to_string(),
            api_keys: BTreeMap::new(),
            settings: UserSettings::default(),
            groups: vec![],
            created: Utc::now(),
            last_login: None,
        }
    }

    #[test]
    fn rbac_helpers_and_admin_implications() {
        let submitter = sample_user("alice", &[ROLE_SUBMITTER, ROLE_USER], false);
        assert!(user_has_role(&submitter, "SUBMITTER"));
        assert!(!user_has_role(&submitter, ROLE_ADMIN));
        assert!(!user_has_role(&submitter, ""));
        assert!(!user_can_approve(&submitter));
        assert!(!user_can_audit(&submitter));

        let approver = sample_user("bob", &["Approver"], false);
        assert!(user_has_role(&approver, ROLE_APPROVER));
        assert!(user_can_approve(&approver));
        assert!(!user_can_audit(&approver));

        let auditor = sample_user("carol", &[ROLE_AUDITOR], false);
        assert!(user_can_audit(&auditor));
        assert!(!user_can_approve(&auditor));

        let admin = sample_user("root", &[], true);
        assert!(user_has_role(&admin, ROLE_ADMIN));
        assert!(user_can_approve(&admin));
        assert!(user_can_audit(&admin));
    }

    #[test]
    fn separation_of_duties_rejects_self_review_and_empty_identities() {
        assert!(check_separation_of_duties("alice", "bob").is_ok());
        assert!(check_separation_of_duties("alice", "alice").is_err());
        assert!(check_separation_of_duties("Alice", "  ALICE ").is_err());
        assert!(check_separation_of_duties("", "bob").is_err());
        assert!(check_separation_of_duties("alice", "   ").is_err());
    }

    #[test]
    fn directional_policy_builtins_and_defaults() {
        let builtins = DirectionalPolicy::builtins();
        assert_eq!(builtins.len(), 3);

        let one_way = DirectionalPolicy::preset_one_way_low_to_high();
        assert_eq!(one_way.name, "one-way-low-to-high");
        assert!(one_way.is_builtin);
        assert_eq!(one_way.source_domain, "PROTECTED");
        assert_eq!(one_way.target_domain, "SECRET");
        assert!(one_way.allow_low_to_high);
        assert!(!one_way.allow_high_to_low);
        assert!(one_way.require_human_approval_high_to_low);
        assert!(!one_way.require_human_approval_low_to_high);
        assert!(one_way.require_cdr_before_release);
        assert!(one_way.require_dlp_clean);

        let bidir = DirectionalPolicy::preset_bidirectional_controlled();
        assert_eq!(bidir.name, "bidirectional-controlled");
        assert!(bidir.allow_low_to_high);
        assert!(bidir.allow_high_to_low);
        assert!(bidir.require_human_approval_high_to_low);

        let ext = DirectionalPolicy::preset_external_exchange();
        assert_eq!(ext.name, "external-exchange");
        assert_eq!(ext.source_domain, "EXTERNAL");
        assert_eq!(ext.target_domain, "INTERNAL");

        // Verify serde defaults for a minimal policy payload
        let minimal: DirectionalPolicy =
            serde_json::from_str(r#"{"name":"custom-diode"}"#).unwrap();
        assert!(minimal.require_human_approval_high_to_low);
        assert!(!minimal.require_human_approval_low_to_high);
        assert!(minimal.require_cdr_before_release);
        assert!(minimal.require_dlp_clean);
        assert!(minimal.allow_urgent_override);
    }

    #[test]
    fn external_share_omits_secret_hashes_from_serialization() {
        let share = ExternalShare {
            id: "share-001".to_string(),
            token_hash: "super_secret_token_sha256_digest".to_string(),
            entity_name: "Partner Agency".to_string(),
            folder_label: "Q4 Submissions".to_string(),
            mode: ShareMode::WriteOnly,
            created_by: "alice".to_string(),
            classification: "TLP:AMBER".to_string(),
            profile_name: "zero-trust".to_string(),
            file_sha256: None,
            filename: None,
            max_uses: Some(5),
            use_count: 1,
            expires_at: Utc::now(),
            retention_days: Some(30),
            retention_purpose: Some("contract_review".to_string()),
            passphrase_hash: Some("$argon2id$super_secret_passphrase_hash".to_string()),
            has_passphrase: true,
            failed_passphrase_attempts: 0,
            revoked: false,
            created_at: Utc::now(),
            last_accessed_at: None,
            uploaded_files: vec![],
            quarantine_id: None,
        };

        let json = serde_json::to_string(&share).unwrap();
        assert!(!json.contains("token_hash"));
        assert!(!json.contains("super_secret_token_sha256_digest"));
        assert!(!json.contains("passphrase_hash"));
        assert!(!json.contains("super_secret_passphrase_hash"));
        assert!(json.contains("\"has_passphrase\":true"));
        assert!(json.contains("\"mode\":\"write_only\""));
    }

    #[test]
    fn enum_snake_case_serialization_matches_as_str() {
        assert_eq!(
            serde_json::to_string(&TransferDirection::OneWayLowToHigh).unwrap(),
            format!("\"{}\"", TransferDirection::OneWayLowToHigh.as_str())
        );
        assert_eq!(
            serde_json::to_string(&TransferDirection::BiDirectional).unwrap(),
            format!("\"{}\"", TransferDirection::BiDirectional.as_str())
        );
        assert_eq!(
            serde_json::to_string(&QuarantineStatus::ApprovedReleased).unwrap(),
            format!("\"{}\"", QuarantineStatus::ApprovedReleased.as_str())
        );
        assert_eq!(
            serde_json::to_string(&QuarantineReason::HighToLowRelease).unwrap(),
            format!("\"{}\"", QuarantineReason::HighToLowRelease.as_str())
        );
        assert_eq!(
            serde_json::to_string(&ConnectorKind::WatchedFolder).unwrap(),
            format!("\"{}\"", ConnectorKind::WatchedFolder.as_str())
        );
        assert_eq!(
            serde_json::to_string(&ShareMode::ReadWrite).unwrap(),
            format!("\"{}\"", ShareMode::ReadWrite.as_str())
        );
    }

    #[test]
    fn rfc4231_hmac_sha256_vectors() {
        // RFC 4231 Test Case 1
        let key1 = [0x0bu8; 20];
        assert_eq!(
            hmac_sha256_hex(&key1, b"Hi There"),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );

        // RFC 4231 Test Case 2
        assert_eq!(
            hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        // RFC 4231 Test Case 6 (key larger than 64-byte SHA-256 block size)
        let key6 = [0xaau8; 131];
        assert_eq!(
            hmac_sha256_hex(
                &key6,
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            ),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }
}
