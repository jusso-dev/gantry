use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Final enforcement action decided by a Gatekeeper profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum GatekeeperAction {
    #[default]
    Allow,
    Sanitize,
    Quarantine,
    Block,
}

impl GatekeeperAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            GatekeeperAction::Allow => "allow",
            GatekeeperAction::Sanitize => "sanitize",
            GatekeeperAction::Quarantine => "quarantine",
            GatekeeperAction::Block => "block",
        }
    }
}

impl fmt::Display for GatekeeperAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Disposition applied to password-protected or encrypted archives and documents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EncryptedArchiveAction {
    Allow,
    #[default]
    Quarantine,
    Block,
}

impl EncryptedArchiveAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            EncryptedArchiveAction::Allow => "allow",
            EncryptedArchiveAction::Quarantine => "quarantine",
            EncryptedArchiveAction::Block => "block",
        }
    }
}

impl fmt::Display for EncryptedArchiveAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Enforcement mode for the Proactive DLP gate stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DlpGateMode {
    Off,
    /// Report what the policy blocks.
    #[default]
    Detect,
    /// Redact whatever the policy looks for.
    Redact,
    /// Block whatever the policy looks for.
    Block,
    /// Do what the policy says for each kind and rule.
    Policy,
}

impl DlpGateMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            DlpGateMode::Off => "off",
            DlpGateMode::Detect => "detect",
            DlpGateMode::Policy => "policy",
            DlpGateMode::Redact => "redact",
            DlpGateMode::Block => "block",
        }
    }
}

impl fmt::Display for DlpGateMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Minimum CVE severity threshold at which the Vulnerability/SBOM gate blocks delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CveSeverityGate {
    #[default]
    None,
    Critical,
    High,
    Medium,
    Low,
}

impl CveSeverityGate {
    pub fn as_str(&self) -> &'static str {
        match self {
            CveSeverityGate::None => "none",
            CveSeverityGate::Critical => "critical",
            CveSeverityGate::High => "high",
            CveSeverityGate::Medium => "medium",
            CveSeverityGate::Low => "low",
        }
    }

    /// Returns `true` when an advisory severity string meets or exceeds this gate threshold.
    pub fn blocks_severity(&self, severity: &str) -> bool {
        let rank = match severity.trim().to_ascii_lowercase().as_str() {
            "critical" => 4,
            "high" => 3,
            "medium" | "moderate" => 2,
            "low" => 1,
            _ => 0,
        };
        let threshold = match self {
            CveSeverityGate::None => return false,
            CveSeverityGate::Critical => 4,
            CveSeverityGate::High => 3,
            CveSeverityGate::Medium => 2,
            CveSeverityGate::Low => 1,
        };
        rank >= threshold
    }
}

impl fmt::Display for CveSeverityGate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Output of comparing a file's claimed extension against its detected magic / true file type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TrueTypeCheckResult {
    pub filename: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension: Option<String>,
    pub detected_type: String,
    pub mismatch: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

fn default_channel() -> String {
    "general".to_string()
}

fn default_true() -> bool {
    true
}

fn default_max_threat_score() -> i32 {
    500
}

fn default_policy_name() -> String {
    "default".to_string()
}

fn default_on_threat_action() -> GatekeeperAction {
    GatekeeperAction::Block
}

/// Named Unified Gatekeeper Workflow profile coordinating True-Type verification,
/// malware scanning, Proactive DLP, Deep CDR, and SBOM/CVE gating.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatekeeperProfile {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub is_builtin: bool,
    #[serde(default = "default_channel")]
    pub channel: String,
    #[serde(default = "default_true")]
    pub verify_true_type: bool,
    #[serde(default)]
    pub block_on_type_mismatch: bool,
    #[serde(default = "default_max_threat_score")]
    pub max_threat_score: i32,
    #[serde(default)]
    pub dlp_mode: DlpGateMode,
    #[serde(default = "default_policy_name")]
    pub dlp_policy_name: String,
    #[serde(default = "default_true")]
    pub cdr_enabled: bool,
    #[serde(default = "default_policy_name")]
    pub cdr_policy_name: String,
    #[serde(default)]
    pub cdr_watermark: bool,
    #[serde(default)]
    pub cve_gate: CveSeverityGate,
    #[serde(default)]
    pub encrypted_archive_action: EncryptedArchiveAction,
    #[serde(default = "default_on_threat_action")]
    pub on_threat_action: GatekeeperAction,
    #[serde(default = "Utc::now")]
    pub updated: DateTime<Utc>,
}

impl Default for GatekeeperProfile {
    fn default() -> Self {
        Self::preset_default()
    }
}

impl GatekeeperProfile {
    /// Balanced default gatekeeper profile for general ingestion channels.
    pub fn preset_default() -> Self {
        Self {
            name: "default".to_string(),
            description: "Balanced general-purpose gatekeeper profile with true-type verification, DLP detection, Deep CDR sanitization, and quarantine for encrypted archives.".to_string(),
            is_builtin: true,
            channel: "general".to_string(),
            verify_true_type: true,
            block_on_type_mismatch: false,
            max_threat_score: 500,
            dlp_mode: DlpGateMode::Policy,
            dlp_policy_name: "default".to_string(),
            cdr_enabled: true,
            cdr_policy_name: "default".to_string(),
            cdr_watermark: false,
            cve_gate: CveSeverityGate::None,
            encrypted_archive_action: EncryptedArchiveAction::Quarantine,
            on_threat_action: GatekeeperAction::Block,
            updated: Utc::now(),
        }
    }

    /// Strict zero-trust profile for untrusted web uploads with active DLP redaction and watermarked CDR.
    pub fn preset_zero_trust() -> Self {
        Self {
            name: "zero-trust".to_string(),
            description: "Zero-trust web upload gate blocking type mismatches, encrypted archives, critical CVEs, and scores >= 300 while redacting PII and applying strict watermarked CDR.".to_string(),
            is_builtin: true,
            channel: "web_upload".to_string(),
            verify_true_type: true,
            block_on_type_mismatch: true,
            max_threat_score: 300,
            dlp_mode: DlpGateMode::Redact,
            dlp_policy_name: "strict".to_string(),
            cdr_enabled: true,
            cdr_policy_name: "strict".to_string(),
            cdr_watermark: true,
            cve_gate: CveSeverityGate::Critical,
            encrypted_archive_action: EncryptedArchiveAction::Block,
            on_threat_action: GatekeeperAction::Block,
            updated: Utc::now(),
        }
    }

    /// Enterprise email gateway profile quarantining threats and encrypted attachments while blocking DLP leaks and high CVEs.
    pub fn preset_email_gateway() -> Self {
        Self {
            name: "email-gateway".to_string(),
            description: "Email attachment gateway blocking spoofed extensions, DLP violations, and high/critical CVEs while quarantining encrypted archives and high-scoring threats.".to_string(),
            is_builtin: true,
            channel: "email".to_string(),
            verify_true_type: true,
            block_on_type_mismatch: true,
            max_threat_score: 500,
            dlp_mode: DlpGateMode::Block,
            dlp_policy_name: "default".to_string(),
            cdr_enabled: true,
            cdr_policy_name: "default".to_string(),
            cdr_watermark: false,
            cve_gate: CveSeverityGate::High,
            encrypted_archive_action: EncryptedArchiveAction::Quarantine,
            on_threat_action: GatekeeperAction::Quarantine,
            updated: Utc::now(),
        }
    }

    /// High-assurance media kiosk / air-gapped transfer profile with low threat tolerance and strict CDR + watermarking.
    pub fn preset_kiosk() -> Self {
        Self {
            name: "kiosk".to_string(),
            description: "High-assurance media kiosk transfer gate with low threat threshold (100), strict DLP blocking, high/critical CVE gating, and strict watermarked Deep CDR.".to_string(),
            is_builtin: true,
            channel: "kiosk".to_string(),
            verify_true_type: true,
            block_on_type_mismatch: true,
            max_threat_score: 100,
            dlp_mode: DlpGateMode::Block,
            dlp_policy_name: "strict".to_string(),
            cdr_enabled: true,
            cdr_policy_name: "strict".to_string(),
            cdr_watermark: true,
            cve_gate: CveSeverityGate::High,
            encrypted_archive_action: EncryptedArchiveAction::Block,
            on_threat_action: GatekeeperAction::Block,
            updated: Utc::now(),
        }
    }

    /// Returns all built-in Gatekeeper profile presets.
    pub fn builtins() -> Vec<Self> {
        vec![
            Self::preset_default(),
            Self::preset_zero_trust(),
            Self::preset_email_gateway(),
            Self::preset_kiosk(),
        ]
    }
}

/// Per-stage audit outcome recorded during a Gatekeeper evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatekeeperStageOutcome {
    /// Pipeline stage name: `"true_type"`, `"malware_scan"`, `"proactive_dlp"`, `"deep_cdr"`, `"vuln_sbom"`.
    pub stage: String,
    /// Stage status: `"pass"`, `"sanitized"`, `"redacted"`, `"warn"`, `"blocked"`, `"quarantined"`, `"skipped"`.
    pub status: String,
    pub detail: String,
}

/// Consolidated verdict and stage-by-stage audit trail returned by the Gatekeeper pipeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatekeeperDecision {
    pub profile_name: String,
    pub final_action: GatekeeperAction,
    pub allowed: bool,
    pub sanitized: bool,
    pub redacted: bool,
    #[serde(default)]
    pub blocked_reasons: Vec<String>,
    pub true_type: TrueTypeCheckResult,
    pub threat_score: i32,
    pub dlp_matches: usize,
    pub cve_count: usize,
    #[serde(default)]
    pub stages: Vec<GatekeeperStageOutcome>,
}

/// Supported open-source threat intelligence and detection feed formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreatFeedKind {
    MalwareBazaarSha256,
    ThreatFoxIoc,
    YaraRuleset,
    OsvAdvisoryBundle,
    Stix2,
}

impl ThreatFeedKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ThreatFeedKind::MalwareBazaarSha256 => "malware_bazaar_sha256",
            ThreatFeedKind::ThreatFoxIoc => "threat_fox_ioc",
            ThreatFeedKind::YaraRuleset => "yara_ruleset",
            ThreatFeedKind::OsvAdvisoryBundle => "osv_advisory_bundle",
            ThreatFeedKind::Stix2 => "stix2",
        }
    }
}

impl fmt::Display for ThreatFeedKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Summary metrics produced after importing or syncing a threat intelligence feed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreatFeedSyncSummary {
    pub kind: ThreatFeedKind,
    pub source: String,
    pub imported: usize,
    pub skipped: usize,
    #[serde(default)]
    pub errors: Vec<String>,
    pub synced_at: DateTime<Utc>,
}

/// API rate-limit quota bucket reported by OPSWAT MetaDefender Cloud v4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct MetaDefenderQuotaBucket {
    pub limit: u64,
    pub used: u64,
    pub remaining: u64,
}

impl MetaDefenderQuotaBucket {
    pub fn from_limit_used(limit: u64, used: u64) -> Self {
        Self {
            limit,
            used,
            remaining: limit.saturating_sub(used),
        }
    }
}

/// Sanitized OPSWAT MetaDefender Cloud v4 license & quota telemetry snapshot.
///
/// Intentionally excludes secret or PII account attributes (`api_key`, `portal_api_key`,
/// `nickname`, `email`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetaDefenderStatusSnapshot {
    pub configured: bool,
    pub reachable: bool,
    pub license_type: String,
    pub paid_user: bool,
    pub enforce_private_scan: bool,
    pub time_interval: String,
    pub max_upload_file_size_mb: u64,
    pub reputation: MetaDefenderQuotaBucket,
    pub prevention: MetaDefenderQuotaBucket,
    pub sandbox: MetaDefenderQuotaBucket,
    pub feed: MetaDefenderQuotaBucket,
    pub threat_intel_search: MetaDefenderQuotaBucket,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub checked_at: DateTime<Utc>,
}

/// Normalized IOC reputation lookup result (IP, domain, URL, or file hash).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IocReputationResult {
    /// Indicator kind: `"ip"`, `"domain"`, `"url"`, or `"hash"`.
    pub ioc_type: String,
    pub value: String,
    pub provider: String,
    pub detected_by: u64,
    pub total_sources: u64,
    /// Normalized verdict: `"clean"`, `"suspicious"`, `"malicious"`, `"unknown"`, or `"blocked_tlp"`.
    pub verdict: String,
    #[serde(default)]
    pub categories: Vec<String>,
    #[serde(default)]
    pub cached: bool,
    #[serde(default)]
    pub raw_summary: serde_json::Value,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enums_serialize_in_snake_case() {
        assert_eq!(
            serde_json::to_string(&GatekeeperAction::Allow).unwrap(),
            "\"allow\""
        );
        assert_eq!(
            serde_json::to_string(&GatekeeperAction::Sanitize).unwrap(),
            "\"sanitize\""
        );
        assert_eq!(
            serde_json::to_string(&GatekeeperAction::Quarantine).unwrap(),
            "\"quarantine\""
        );
        assert_eq!(
            serde_json::to_string(&GatekeeperAction::Block).unwrap(),
            "\"block\""
        );

        assert_eq!(
            serde_json::to_string(&EncryptedArchiveAction::Quarantine).unwrap(),
            "\"quarantine\""
        );
        assert_eq!(
            serde_json::to_string(&DlpGateMode::Redact).unwrap(),
            "\"redact\""
        );
        assert_eq!(
            serde_json::to_string(&CveSeverityGate::Critical).unwrap(),
            "\"critical\""
        );
        assert_eq!(
            serde_json::to_string(&ThreatFeedKind::MalwareBazaarSha256).unwrap(),
            "\"malware_bazaar_sha256\""
        );
        assert_eq!(
            serde_json::to_string(&ThreatFeedKind::ThreatFoxIoc).unwrap(),
            "\"threat_fox_ioc\""
        );
        assert_eq!(
            serde_json::to_string(&ThreatFeedKind::YaraRuleset).unwrap(),
            "\"yara_ruleset\""
        );
        assert_eq!(
            serde_json::to_string(&ThreatFeedKind::OsvAdvisoryBundle).unwrap(),
            "\"osv_advisory_bundle\""
        );
    }

    #[test]
    fn builtin_gatekeeper_profiles_match_specification() {
        let builtins = GatekeeperProfile::builtins();
        assert_eq!(builtins.len(), 4);

        let def = GatekeeperProfile::preset_default();
        assert_eq!(def.name, "default");
        assert!(def.is_builtin);
        assert_eq!(def.channel, "general");
        assert!(def.verify_true_type);
        assert!(!def.block_on_type_mismatch);
        assert_eq!(def.max_threat_score, 500);
        assert_eq!(def.dlp_mode, DlpGateMode::Policy);
        assert_eq!(def.dlp_policy_name, "default");
        assert!(def.cdr_enabled);
        assert_eq!(def.cdr_policy_name, "default");
        assert!(!def.cdr_watermark);
        assert_eq!(def.cve_gate, CveSeverityGate::None);
        assert_eq!(
            def.encrypted_archive_action,
            EncryptedArchiveAction::Quarantine
        );
        assert_eq!(def.on_threat_action, GatekeeperAction::Block);

        let zt = GatekeeperProfile::preset_zero_trust();
        assert_eq!(zt.name, "zero-trust");
        assert_eq!(zt.channel, "web_upload");
        assert!(zt.verify_true_type);
        assert!(zt.block_on_type_mismatch);
        assert_eq!(zt.max_threat_score, 300);
        assert_eq!(zt.dlp_mode, DlpGateMode::Redact);
        assert_eq!(zt.dlp_policy_name, "strict");
        assert!(zt.cdr_enabled);
        assert_eq!(zt.cdr_policy_name, "strict");
        assert!(zt.cdr_watermark);
        assert_eq!(zt.cve_gate, CveSeverityGate::Critical);
        assert_eq!(zt.encrypted_archive_action, EncryptedArchiveAction::Block);
        assert_eq!(zt.on_threat_action, GatekeeperAction::Block);

        let email = GatekeeperProfile::preset_email_gateway();
        assert_eq!(email.name, "email-gateway");
        assert_eq!(email.channel, "email");
        assert!(email.verify_true_type);
        assert!(email.block_on_type_mismatch);
        assert_eq!(email.max_threat_score, 500);
        assert_eq!(email.dlp_mode, DlpGateMode::Block);
        assert_eq!(email.dlp_policy_name, "default");
        assert!(email.cdr_enabled);
        assert_eq!(email.cdr_policy_name, "default");
        assert_eq!(email.cve_gate, CveSeverityGate::High);
        assert_eq!(
            email.encrypted_archive_action,
            EncryptedArchiveAction::Quarantine
        );
        assert_eq!(email.on_threat_action, GatekeeperAction::Quarantine);

        let kiosk = GatekeeperProfile::preset_kiosk();
        assert_eq!(kiosk.name, "kiosk");
        assert_eq!(kiosk.channel, "kiosk");
        assert!(kiosk.verify_true_type);
        assert!(kiosk.block_on_type_mismatch);
        assert_eq!(kiosk.max_threat_score, 100);
        assert_eq!(kiosk.dlp_mode, DlpGateMode::Block);
        assert_eq!(kiosk.dlp_policy_name, "strict");
        assert!(kiosk.cdr_enabled);
        assert_eq!(kiosk.cdr_policy_name, "strict");
        assert!(kiosk.cdr_watermark);
        assert_eq!(kiosk.cve_gate, CveSeverityGate::High);
        assert_eq!(
            kiosk.encrypted_archive_action,
            EncryptedArchiveAction::Block
        );
        assert_eq!(kiosk.on_threat_action, GatekeeperAction::Block);
    }

    #[test]
    fn partial_profile_deserializes_with_sensible_defaults() {
        let json = r#"{"name": "custom-icap", "channel": "icap"}"#;
        let profile: GatekeeperProfile = serde_json::from_str(json).unwrap();
        assert_eq!(profile.name, "custom-icap");
        assert_eq!(profile.channel, "icap");
        assert!(!profile.is_builtin);
        assert!(profile.verify_true_type);
        assert!(!profile.block_on_type_mismatch);
        assert_eq!(profile.max_threat_score, 500);
        assert_eq!(profile.dlp_mode, DlpGateMode::Detect);
        assert_eq!(profile.dlp_policy_name, "default");
        assert!(profile.cdr_enabled);
        assert_eq!(profile.cdr_policy_name, "default");
        assert_eq!(profile.cve_gate, CveSeverityGate::None);
        assert_eq!(
            profile.encrypted_archive_action,
            EncryptedArchiveAction::Quarantine
        );
        assert_eq!(profile.on_threat_action, GatekeeperAction::Block);
    }

    #[test]
    fn cve_severity_gate_thresholds_work() {
        assert!(!CveSeverityGate::None.blocks_severity("critical"));
        assert!(CveSeverityGate::Critical.blocks_severity("CRITICAL"));
        assert!(!CveSeverityGate::Critical.blocks_severity("high"));
        assert!(CveSeverityGate::High.blocks_severity("critical"));
        assert!(CveSeverityGate::High.blocks_severity("high"));
        assert!(!CveSeverityGate::High.blocks_severity("medium"));
        assert!(CveSeverityGate::Medium.blocks_severity("moderate"));
        assert!(CveSeverityGate::Low.blocks_severity("low"));
        assert!(!CveSeverityGate::Low.blocks_severity("unknown"));
    }

    #[test]
    fn decision_telemetry_and_ioc_models_roundtrip_json() {
        let decision = GatekeeperDecision {
            profile_name: "zero-trust".to_string(),
            final_action: GatekeeperAction::Block,
            allowed: false,
            sanitized: false,
            redacted: false,
            blocked_reasons: vec!["True-type mismatch".to_string()],
            true_type: TrueTypeCheckResult {
                filename: "invoice.pdf".to_string(),
                extension: Some("pdf".to_string()),
                detected_type: "executable/windows/pe32".to_string(),
                mismatch: true,
                reason: Some("Extension '.pdf' contradicts detected type".to_string()),
            },
            threat_score: 750,
            dlp_matches: 2,
            cve_count: 1,
            stages: vec![GatekeeperStageOutcome {
                stage: "true_type".to_string(),
                status: "blocked".to_string(),
                detail: "PE32 masquerading as PDF".to_string(),
            }],
        };
        let encoded = serde_json::to_string(&decision).unwrap();
        let decoded: GatekeeperDecision = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, decision);

        let bucket = MetaDefenderQuotaBucket::from_limit_used(100, 140);
        assert_eq!(bucket.remaining, 0);

        let snap = MetaDefenderStatusSnapshot {
            configured: true,
            reachable: true,
            license_type: "community".to_string(),
            paid_user: false,
            enforce_private_scan: false,
            time_interval: "daily".to_string(),
            max_upload_file_size_mb: 140,
            reputation: MetaDefenderQuotaBucket::from_limit_used(1000, 120),
            prevention: MetaDefenderQuotaBucket::from_limit_used(100, 5),
            sandbox: MetaDefenderQuotaBucket::from_limit_used(10, 0),
            feed: MetaDefenderQuotaBucket::from_limit_used(0, 0),
            threat_intel_search: MetaDefenderQuotaBucket::from_limit_used(100, 10),
            error: None,
            checked_at: Utc::now(),
        };
        let snap_json = serde_json::to_string(&snap).unwrap();
        let snap_back: MetaDefenderStatusSnapshot = serde_json::from_str(&snap_json).unwrap();
        assert_eq!(snap_back.reputation.remaining, 880);
        assert_eq!(snap_back.license_type, "community");

        let ioc = IocReputationResult {
            ioc_type: "ip".to_string(),
            value: "198.51.100.10".to_string(),
            provider: "metadefender".to_string(),
            detected_by: 4,
            total_sources: 12,
            verdict: "malicious".to_string(),
            categories: vec!["botnet".to_string()],
            cached: false,
            raw_summary: serde_json::json!({"detected_by": 4}),
        };
        let ioc_json = serde_json::to_string(&ioc).unwrap();
        let ioc_back: IocReputationResult = serde_json::from_str(&ioc_json).unwrap();
        assert_eq!(ioc_back, ioc);

        let summary = ThreatFeedSyncSummary {
            kind: ThreatFeedKind::ThreatFoxIoc,
            source: "abusech_threatfox".to_string(),
            imported: 25,
            skipped: 3,
            errors: vec![],
            synced_at: Utc::now(),
        };
        let sum_json = serde_json::to_string(&summary).unwrap();
        let sum_back: ThreatFeedSyncSummary = serde_json::from_str(&sum_json).unwrap();
        assert_eq!(sum_back, summary);
    }
}
