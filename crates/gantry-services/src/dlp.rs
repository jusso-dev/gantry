use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read, Write};
use std::sync::OnceLock;

use async_trait::async_trait;
use gantry_models::{ServiceParamType, ServiceSpec, ServiceStage};
use quick_xml::events::{BytesCData, BytesRef, BytesText, Event};
use quick_xml::{Reader, Writer, XmlVersion};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::sdk::{
    heuristic_def, param_def, section_heuristic, service_spec, GantryService, ResultBuilder,
    SectionBuilder, ServiceOutput, ServiceRequest,
};

const SERVICE_NAME: &str = "ProactiveDlp";
const SERVICE_VERSION: &str = "0.1.0";

const MAX_ZIP_XML_ENTRIES: usize = 100;
const MAX_ZIP_TOTAL_BYTES: usize = 16 * 1024 * 1024;
const MAX_ZIP_PASSTHROUGH_ENTRY_BYTES: usize = 32 * 1024 * 1024;
const MAX_ZIP_TOTAL_PASSTHROUGH_BYTES: usize = 64 * 1024 * 1024;
const MAX_PDF_INPUT_BYTES: usize = 32 * 1024 * 1024;
const MAX_PDF_PAGES: usize = 500;
const MAX_PDF_TEXT_BYTES: usize = 8 * 1024 * 1024;
const MAX_CUSTOM_REGEX_SIZE: usize = 2 * 1024 * 1024;
const MAX_FINDINGS_PER_BUCKET: usize = 64;
const CONTEXT_BEFORE_BYTES: usize = 80;
const CONTEXT_AFTER_BYTES: usize = 40;

// ============================================================================
// Data Models
// ============================================================================

/// Enforcement action taken when a DLP rule matches content.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum DlpAction {
    Allow,
    #[default]
    Detect,
    Redact,
    Block,
}

impl DlpAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Detect => "detect",
            Self::Redact => "redact",
            Self::Block => "block",
        }
    }
}

/// Severity classification of a DLP finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DlpSeverity {
    Low,
    Medium,
    High,
    Critical,
}

impl DlpSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

/// Logical category of a DLP rule or finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DlpCategory {
    Secret,
    Financial,
    GovernmentId,
    Pii,
    Custom,
}

impl DlpCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Secret => "secret",
            Self::Financial => "financial",
            Self::GovernmentId => "government_id",
            Self::Pii => "pii",
            Self::Custom => "custom",
        }
    }
}

/// User-defined regex-based DLP rule attached to a [`DlpPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DlpCustomRule {
    pub id: String,
    pub name: String,
    pub pattern: String,
    pub category: DlpCategory,
    pub severity: DlpSeverity,
    pub action: DlpAction,
}

fn default_true() -> bool {
    true
}

fn default_pii_action() -> DlpAction {
    DlpAction::Allow
}

fn default_redaction_marker() -> String {
    "[REDACTED]".to_string()
}

/// Proactive Data Loss Prevention (DLP) policy controlling detection, inline redaction,
/// and blocking behavior across built-in and custom detectors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DlpPolicy {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub secrets_action: DlpAction,
    #[serde(default)]
    pub financial_action: DlpAction,
    #[serde(default)]
    pub gov_id_action: DlpAction,
    #[serde(default = "default_pii_action")]
    pub pii_action: DlpAction,
    #[serde(default = "default_redaction_marker")]
    pub redaction_marker: String,
    #[serde(default)]
    pub custom_rules: Vec<DlpCustomRule>,
}

impl Default for DlpPolicy {
    fn default() -> Self {
        Self::preset_default()
    }
}

impl DlpPolicy {
    /// Balanced default policy: detects secrets, financial data, and government IDs without
    /// blocking or modifying files, while allowing generic email/phone PII to minimize noise.
    pub fn preset_default() -> Self {
        Self {
            name: "default".to_string(),
            description:
                "Detect secrets, financial numbers, and government IDs; allow generic PII."
                    .to_string(),
            enabled: true,
            secrets_action: DlpAction::Detect,
            financial_action: DlpAction::Detect,
            gov_id_action: DlpAction::Detect,
            pii_action: DlpAction::Allow,
            redaction_marker: default_redaction_marker(),
            custom_rules: Vec::new(),
        }
    }

    /// Strict compliance policy: blocks files containing credentials, financial numbers, or
    /// government IDs, and detects generic PII (email/phone).
    pub fn preset_strict() -> Self {
        Self {
            name: "strict".to_string(),
            description:
                "Block files containing credentials, financial data, or government IDs; detect PII."
                    .to_string(),
            enabled: true,
            secrets_action: DlpAction::Block,
            financial_action: DlpAction::Block,
            gov_id_action: DlpAction::Block,
            pii_action: DlpAction::Detect,
            redaction_marker: default_redaction_marker(),
            custom_rules: Vec::new(),
        }
    }

    /// Proactive redaction policy: rewrites sensitive secrets, financial numbers, government IDs,
    /// and generic PII inline with `[REDACTED]`.
    pub fn preset_redact() -> Self {
        Self {
            name: "redact".to_string(),
            description:
                "Proactively redact secrets, financial data, government IDs, and PII inline."
                    .to_string(),
            enabled: true,
            secrets_action: DlpAction::Redact,
            financial_action: DlpAction::Redact,
            gov_id_action: DlpAction::Redact,
            pii_action: DlpAction::Redact,
            redaction_marker: default_redaction_marker(),
            custom_rules: Vec::new(),
        }
    }

    /// Resolve a built-in preset by mode name (`"default"`, `"strict"`, `"redact"`).
    pub fn from_mode(mode: &str) -> Self {
        match mode.trim().to_ascii_lowercase().as_str() {
            "strict" => Self::preset_strict(),
            "redact" => Self::preset_redact(),
            _ => Self::preset_default(),
        }
    }

    /// Return the configured action for a built-in category.
    pub fn action_for_category(&self, category: DlpCategory) -> DlpAction {
        match category {
            DlpCategory::Secret => self.secrets_action,
            DlpCategory::Financial => self.financial_action,
            DlpCategory::GovernmentId => self.gov_id_action,
            DlpCategory::Pii => self.pii_action,
            DlpCategory::Custom => DlpAction::Detect,
        }
    }

    /// Whether any built-in category or custom rule is configured to redact content.
    fn has_any_redact_action(&self) -> bool {
        self.secrets_action == DlpAction::Redact
            || self.financial_action == DlpAction::Redact
            || self.gov_id_action == DlpAction::Redact
            || self.pii_action == DlpAction::Redact
            || self
                .custom_rules
                .iter()
                .any(|r| r.action == DlpAction::Redact)
    }
}

/// Single aggregated DLP finding.
///
/// **SECURITY INVARIANT:** `masked_match` NEVER contains raw unmasked secrets or PII.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DlpFinding {
    pub rule_id: String,
    pub rule_name: String,
    pub category: DlpCategory,
    pub severity: DlpSeverity,
    pub action_taken: DlpAction,
    pub location: String,
    pub masked_match: String,
    pub count: usize,
}

/// Complete report produced by scanning or redacting a payload under a [`DlpPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DlpReport {
    pub policy_name: String,
    pub blocked: bool,
    pub redacted: bool,
    pub total_matches: usize,
    pub findings: Vec<DlpFinding>,
    pub highest_severity: Option<DlpSeverity>,
}

impl DlpReport {
    fn empty(policy_name: &str) -> Self {
        Self {
            policy_name: policy_name.to_string(),
            blocked: false,
            redacted: false,
            total_matches: 0,
            findings: Vec::new(),
            highest_severity: None,
        }
    }
}

// ============================================================================
// Masking Invariant
// ============================================================================

/// Mask a matched secret or PII span so raw sensitive values are never stored or returned.
pub fn mask_sensitive_value(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "[REDACTED]".to_string();
    }

    // Never leak PEM header/body structure verbatim.
    if trimmed.contains("BEGIN") && trimmed.contains("PRIVATE KEY") {
        return "[REDACTED PRIVATE KEY]".to_string();
    }

    let clean: String = trimmed
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let chars: Vec<char> = clean.chars().collect();
    let len = chars.len();

    if len <= 8 {
        "[REDACTED]".to_string()
    } else if len <= 12 {
        let prefix: String = chars[..2].iter().collect();
        let suffix: String = chars[len - 2..].iter().collect();
        format!("{prefix}****{suffix}")
    } else {
        let prefix: String = chars[..4].iter().collect();
        let suffix: String = chars[len - 4..].iter().collect();
        format!("{prefix}****{suffix}")
    }
}

// ============================================================================
// Mathematical Checksum Validators
// ============================================================================

/// Validate a 13-19 digit payment card number using the Luhn checksum algorithm.
pub fn luhn_valid(digits: &str) -> bool {
    let bytes = digits.as_bytes();
    if !(13..=19).contains(&bytes.len()) || !bytes.iter().all(|b| b.is_ascii_digit()) {
        return false;
    }
    // Reject degenerate all-identical sequences (e.g. 0000000000000000).
    let first = bytes[0];
    if bytes.iter().all(|&b| b == first) {
        return false;
    }

    let mut sum: u32 = 0;
    for (idx, &b) in bytes.iter().rev().enumerate() {
        let mut d = (b - b'0') as u32;
        if idx % 2 == 1 {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
    }
    sum.is_multiple_of(10)
}

/// Validate a 9-digit Australian Tax File Number (TFN) using the official ATO mod-11 weights
/// `[1, 4, 3, 7, 5, 8, 6, 9, 10]`.
pub fn au_tfn_valid(digits: &str) -> bool {
    const WEIGHTS: [u32; 9] = [1, 4, 3, 7, 5, 8, 6, 9, 10];
    let bytes = digits.as_bytes();
    if bytes.len() != 9 || !bytes.iter().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let first = bytes[0];
    if bytes.iter().all(|&b| b == first) {
        return false;
    }
    let sum: u32 = bytes
        .iter()
        .zip(WEIGHTS.iter())
        .map(|(&b, &w)| ((b - b'0') as u32) * w)
        .sum();
    sum.is_multiple_of(11)
}

/// Validate a 10-digit Australian Medicare number using official weights
/// `[1, 3, 7, 9, 1, 3, 7, 9]` mod 10 == 9th digit.
pub fn au_medicare_valid(digits: &str) -> bool {
    const WEIGHTS: [u32; 8] = [1, 3, 7, 9, 1, 3, 7, 9];
    let bytes = digits.as_bytes();
    if bytes.len() != 10 || !bytes.iter().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if !(b'2'..=b'6').contains(&bytes[0]) {
        return false;
    }
    let sum: u32 = bytes[..8]
        .iter()
        .zip(WEIGHTS.iter())
        .map(|(&b, &w)| ((b - b'0') as u32) * w)
        .sum();
    let check_digit = (bytes[8] - b'0') as u32;
    sum % 10 == check_digit
}

/// Validate a US Social Security Number (`area`, `group`, `serial`) per SSA allocation rules.
pub fn us_ssn_valid(area: u16, group: u16, serial: u16) -> bool {
    area != 0 && area != 666 && area < 900 && group != 0 && serial != 0
}

/// Known ISO 13616 IBAN lengths by 2-letter country code.
fn known_iban_length(country: &str) -> Option<usize> {
    match country {
        "NO" => Some(15),
        "BE" => Some(16),
        "DK" | "FI" | "FO" | "GL" | "NL" | "SD" => Some(18),
        "MK" | "SI" => Some(19),
        "AT" | "BA" | "EE" | "KZ" | "LT" | "LU" | "MN" | "XK" => Some(20),
        "CH" | "CR" | "HR" | "LI" | "LV" => Some(21),
        "BH" | "BG" | "DE" | "GB" | "GE" | "IE" | "ME" | "RS" | "VA" => Some(22),
        "AE" | "GI" | "IL" | "IQ" | "OM" | "SO" | "TL" => Some(23),
        "AD" | "CZ" | "ES" | "MD" | "PK" | "RO" | "SA" | "SE" | "SK" | "TN" | "VG" => Some(24),
        "LY" | "PT" | "ST" => Some(25),
        "IS" | "TR" => Some(26),
        "BI" | "DJ" | "FR" | "GR" | "IT" | "MC" | "MR" | "SM" => Some(27),
        "AL" | "AZ" | "BY" | "CY" | "DO" | "GT" | "HU" | "LB" | "NI" | "PL" | "SV" => Some(28),
        "BR" | "EG" | "PS" | "QA" | "UA" => Some(29),
        "JO" | "KW" | "MU" | "YE" => Some(30),
        "MT" | "SC" => Some(31),
        "LC" => Some(32),
        "RU" => Some(33),
        _ => None,
    }
}

/// Validate an IBAN using ISO 7064 mod-97 (`rem == 1`) and ISO 13616 country lengths.
pub fn iban_mod97_valid(candidate: &str) -> bool {
    let cleaned: String = candidate
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let bytes = cleaned.as_bytes();
    if !(15..=34).contains(&bytes.len()) {
        return false;
    }
    if !bytes[0].is_ascii_uppercase()
        || !bytes[1].is_ascii_uppercase()
        || !bytes[2].is_ascii_digit()
        || !bytes[3].is_ascii_digit()
    {
        return false;
    }
    if !bytes[4..]
        .iter()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        return false;
    }

    // Check official length when country code is in the ISO 13616 registry.
    let country = &cleaned[..2];
    if let Some(expected_len) = known_iban_length(country) {
        if bytes.len() != expected_len {
            return false;
        }
    }

    // Require at least 6 digits in the BBAN to prevent random uppercase alphanumeric identifiers.
    let bban_digits = bytes[4..].iter().filter(|b| b.is_ascii_digit()).count();
    if bban_digits < 6 {
        return false;
    }

    // ISO 7064 mod-97: move first 4 chars to the end, expand A..Z -> 10..35, check % 97 == 1.
    let mut rem: u32 = 0;
    for &b in bytes[4..].iter().chain(bytes[..4].iter()) {
        if b.is_ascii_digit() {
            rem = (rem * 10 + (b - b'0') as u32) % 97;
        } else {
            let val = (b - b'A') as u32 + 10;
            rem = (rem * 100 + val) % 97;
        }
    }
    rem == 1
}

// ============================================================================
// Compiled Built-In Detector Patterns
// ============================================================================

struct DlpPatterns {
    // Secrets
    aws_key: Regex,
    github_pat: Regex,
    stripe_key: Regex,
    gcp_key: Regex,
    slack_token: Regex,
    pem_key: Regex,
    jwt: Regex,
    // Financial
    credit_card: Regex,
    iban: Regex,
    // Government IDs
    au_tfn: Regex,
    au_medicare: Regex,
    us_ssn: Regex,
    // Generic PII
    email: Regex,
    phone: Regex,
}

fn patterns() -> &'static DlpPatterns {
    static P: OnceLock<DlpPatterns> = OnceLock::new();
    P.get_or_init(|| DlpPatterns {
        aws_key: Regex::new(r"(?:AKIA|ASIA)[0-9A-Z]{16}").unwrap(),
        github_pat: Regex::new(
            r"(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,82})",
        )
        .unwrap(),
        stripe_key: Regex::new(r"(?:sk|rk)_live_[0-9a-zA-Z]{24,}").unwrap(),
        gcp_key: Regex::new(r"AIza[0-9A-Za-z_-]{35}").unwrap(),
        slack_token: Regex::new(r"xox[baprs]-[0-9A-Za-z-]{10,48}").unwrap(),
        pem_key: Regex::new(
            r"(?s)-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----(?:.*?-----END (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----)?",
        )
        .unwrap(),
        jwt: Regex::new(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")
            .unwrap(),
        credit_card: Regex::new(concat!(
            // Hyphen-grouped 4-4-4-4(-3) (Visa / MC / Discover)
            r"(?:4\d{3}|5[1-5]\d{2}|2(?:22[1-9]|2[3-9]\d|[3-6]\d{2}|7[01]\d|720)|6(?:011|5\d{2}|4[4-9]\d)|622(?:12[6-9]|1[3-9]\d|[2-8]\d{2}|9[01]\d|92[0-5]))-\d{4}-\d{4}-\d{4}(?:-\d{3})?",
            // Space-grouped 4-4-4-4( 3)
            r"|(?:4\d{3}|5[1-5]\d{2}|2(?:22[1-9]|2[3-9]\d|[3-6]\d{2}|7[01]\d|720)|6(?:011|5\d{2}|4[4-9]\d)|622(?:12[6-9]|1[3-9]\d|[2-8]\d{2}|9[01]\d|92[0-5])) \d{4} \d{4} \d{4}(?: \d{3})?",
            // Amex 4-6-5 (hyphen or space)
            r"|3[47]\d{2}-\d{6}-\d{5}|3[47]\d{2} \d{6} \d{5}",
            // Ungrouped 13-19 digit Visa / MC / Amex / Discover
            r"|4\d{12}(?:\d{3}(?:\d{3})?)?|5[1-5]\d{14}|2(?:22[1-9]|2[3-9]\d|[3-6]\d{2}|7[01]\d|720)\d{12}|3[47]\d{13}|6(?:011|5\d{2}|4[4-9]\d)\d{12,15}|622(?:12[6-9]|1[3-9]\d|[2-8]\d{2}|9[01]\d|92[0-5])\d{10,13}",
        ))
        .unwrap(),
        iban: Regex::new(
            r"[A-Z]{2}\d{2}(?: [A-Z0-9]{4}){2,7}(?: [A-Z0-9]{1,4})?|[A-Z]{2}\d{2}[A-Z0-9]{11,30}",
        )
        .unwrap(),
        au_tfn: Regex::new(r"\d{3} \d{3} \d{3}|\d{3}-\d{3}-\d{3}|\d{9}").unwrap(),
        au_medicare: Regex::new(r"[2-6]\d{3}[ -]?\d{5}[ -]?\d").unwrap(),
        us_ssn: Regex::new(r"\d{3}-\d{2}-\d{4}").unwrap(),
        email: Regex::new(r"\b[A-Za-z0-9._%+-]{2,64}@[A-Za-z0-9.-]{2,128}\.[A-Za-z]{2,10}\b")
            .unwrap(),
        phone: Regex::new(
            r"(?:\+[1-9]\d{0,2}[ -]?(?:\(\d{1,4}\)[ -]?)?(?:\d[ -]?){7,12}\d|\(\d{2,3}\)[ -]?\d{3,4}[ -]?\d{4}|04\d{2}[ -]\d{3}[ -]\d{3}|\b\d{3}[ -]\d{3}[ -]\d{4}\b)",
        )
        .unwrap(),
    })
}

struct CompiledCustomRule<'a> {
    rule: &'a DlpCustomRule,
    regex: Regex,
}

fn compile_custom_rules(policy: &DlpPolicy) -> Vec<CompiledCustomRule<'_>> {
    let mut compiled = Vec::new();
    for rule in &policy.custom_rules {
        if rule.action == DlpAction::Allow || rule.pattern.trim().is_empty() {
            continue;
        }
        match RegexBuilder::new(&rule.pattern)
            .size_limit(MAX_CUSTOM_REGEX_SIZE)
            .build()
        {
            Ok(regex) => compiled.push(CompiledCustomRule { rule, regex }),
            Err(err) => {
                tracing::warn!(
                    rule_id = %rule.id,
                    rule_name = %rule.name,
                    error = %err,
                    "Skipping invalid custom DLP regex rule"
                );
            }
        }
    }
    compiled
}

// ============================================================================
// Boundary & Context Helpers
// ============================================================================

fn prev_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn next_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

fn byte_before(text: &str, pos: usize) -> Option<u8> {
    if pos == 0 {
        None
    } else {
        text.as_bytes().get(pos - 1).copied()
    }
}

fn byte_after(text: &str, pos: usize) -> Option<u8> {
    text.as_bytes().get(pos).copied()
}

fn is_alnum_boundary(text: &str, start: usize, end: usize) -> bool {
    let before_ok = byte_before(text, start)
        .map(|b| !b.is_ascii_alphanumeric())
        .unwrap_or(true);
    let after_ok = byte_after(text, end)
        .map(|b| !b.is_ascii_alphanumeric())
        .unwrap_or(true);
    before_ok && after_ok
}

fn is_token_boundary(text: &str, start: usize, end: usize, extra_disallowed: &[u8]) -> bool {
    let before_ok = byte_before(text, start)
        .map(|b| !b.is_ascii_alphanumeric() && !extra_disallowed.contains(&b))
        .unwrap_or(true);
    let after_ok = byte_after(text, end)
        .map(|b| !b.is_ascii_alphanumeric() && !extra_disallowed.contains(&b))
        .unwrap_or(true);
    before_ok && after_ok
}

fn build_context_window(prefix_context: &str, text: &str, start: usize, end: usize) -> String {
    let mut window = String::with_capacity(CONTEXT_BEFORE_BYTES + CONTEXT_AFTER_BYTES + 16);
    if start < CONTEXT_BEFORE_BYTES && !prefix_context.is_empty() {
        let need = CONTEXT_BEFORE_BYTES - start;
        let pstart = prev_char_boundary(prefix_context, prefix_context.len().saturating_sub(need));
        window.push_str(&prefix_context[pstart..]);
        window.push(' ');
    }
    let before_start = prev_char_boundary(text, start.saturating_sub(CONTEXT_BEFORE_BYTES));
    window.push_str(&text[before_start..start]);
    window.push(' ');
    let after_end = next_char_boundary(text, (end + CONTEXT_AFTER_BYTES).min(text.len()));
    window.push_str(&text[end..after_end]);
    window.to_ascii_lowercase()
}

fn contains_keyword_word(haystack_lower: &str, keyword_lower: &str) -> bool {
    let bytes = haystack_lower.as_bytes();
    let klen = keyword_lower.len();
    let mut search_from = 0usize;
    while let Some(rel) = haystack_lower[search_from..].find(keyword_lower) {
        let pos = search_from + rel;
        let before_ok = pos == 0 || !bytes[pos - 1].is_ascii_alphanumeric();
        let after_pos = pos + klen;
        let after_ok = after_pos >= bytes.len() || !bytes[after_pos].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        search_from = pos + 1;
    }
    false
}

fn has_tfn_context(prefix_context: &str, text: &str, start: usize, end: usize) -> bool {
    let ctx = build_context_window(prefix_context, text, start, end);
    contains_keyword_word(&ctx, "tfn")
        || contains_keyword_word(&ctx, "ato")
        || ctx.contains("tax file")
        || ctx.contains("tax_file")
        || ctx.contains("taxfile")
        || ctx.contains("australian taxation")
}

fn has_medicare_context(prefix_context: &str, text: &str, start: usize, end: usize) -> bool {
    let ctx = build_context_window(prefix_context, text, start, end);
    ctx.contains("medicare")
}

fn append_context_tail(tail: &mut String, segment: &str) {
    if segment.is_empty() {
        return;
    }
    if !tail.is_empty() {
        tail.push(' ');
    }
    if segment.len() >= CONTEXT_BEFORE_BYTES * 2 {
        let cut = prev_char_boundary(segment, segment.len() - CONTEXT_BEFORE_BYTES * 2);
        tail.clear();
        tail.push_str(&segment[cut..]);
    } else {
        tail.push_str(segment);
        if tail.len() > CONTEXT_BEFORE_BYTES * 2 {
            let cut = prev_char_boundary(tail, tail.len() - CONTEXT_BEFORE_BYTES * 2);
            tail.drain(..cut);
        }
    }
}

// ============================================================================
// Core Detection & Inline Redaction Engine
// ============================================================================

#[derive(Debug, Clone)]
struct SpanMatch {
    start: usize,
    end: usize,
    rule_id: String,
    rule_name: String,
    category: DlpCategory,
    severity: DlpSeverity,
    action: DlpAction,
    masked_match: String,
    priority: u8,
}

fn scan_text_spans(
    text: &str,
    prefix_context: &str,
    policy: &DlpPolicy,
    custom_rules: &[CompiledCustomRule<'_>],
) -> Vec<SpanMatch> {
    if !policy.enabled || text.is_empty() {
        return Vec::new();
    }

    let pat = patterns();
    let mut raw_matches: Vec<SpanMatch> = Vec::new();

    // 1. Secrets (priority 5 — high-precision prefixes, zero context required)
    if policy.secrets_action != DlpAction::Allow {
        let action = policy.secrets_action;

        for m in pat.pem_key.find_iter(text) {
            raw_matches.push(SpanMatch {
                start: m.start(),
                end: m.end(),
                rule_id: "DLP-PEM-KEY".to_string(),
                rule_name: "PEM Private Key".to_string(),
                category: DlpCategory::Secret,
                severity: DlpSeverity::Critical,
                action,
                masked_match: mask_sensitive_value(m.as_str()),
                priority: 5,
            });
        }

        for m in pat.aws_key.find_iter(text) {
            if is_alnum_boundary(text, m.start(), m.end()) {
                raw_matches.push(SpanMatch {
                    start: m.start(),
                    end: m.end(),
                    rule_id: "DLP-AWS-KEY".to_string(),
                    rule_name: "AWS Access Key ID".to_string(),
                    category: DlpCategory::Secret,
                    severity: DlpSeverity::Critical,
                    action,
                    masked_match: mask_sensitive_value(m.as_str()),
                    priority: 5,
                });
            }
        }

        for m in pat.github_pat.find_iter(text) {
            if is_token_boundary(text, m.start(), m.end(), b"_") {
                raw_matches.push(SpanMatch {
                    start: m.start(),
                    end: m.end(),
                    rule_id: "DLP-GITHUB-PAT".to_string(),
                    rule_name: "GitHub Access Token".to_string(),
                    category: DlpCategory::Secret,
                    severity: DlpSeverity::Critical,
                    action,
                    masked_match: mask_sensitive_value(m.as_str()),
                    priority: 5,
                });
            }
        }

        for m in pat.stripe_key.find_iter(text) {
            if is_token_boundary(text, m.start(), m.end(), b"_") {
                raw_matches.push(SpanMatch {
                    start: m.start(),
                    end: m.end(),
                    rule_id: "DLP-STRIPE-KEY".to_string(),
                    rule_name: "Stripe Live API Key".to_string(),
                    category: DlpCategory::Secret,
                    severity: DlpSeverity::Critical,
                    action,
                    masked_match: mask_sensitive_value(m.as_str()),
                    priority: 5,
                });
            }
        }

        for m in pat.gcp_key.find_iter(text) {
            if is_token_boundary(text, m.start(), m.end(), b"_-") {
                raw_matches.push(SpanMatch {
                    start: m.start(),
                    end: m.end(),
                    rule_id: "DLP-GCP-KEY".to_string(),
                    rule_name: "Google Cloud API Key".to_string(),
                    category: DlpCategory::Secret,
                    severity: DlpSeverity::High,
                    action,
                    masked_match: mask_sensitive_value(m.as_str()),
                    priority: 5,
                });
            }
        }

        for m in pat.slack_token.find_iter(text) {
            if is_token_boundary(text, m.start(), m.end(), b"-") {
                raw_matches.push(SpanMatch {
                    start: m.start(),
                    end: m.end(),
                    rule_id: "DLP-SLACK-TOKEN".to_string(),
                    rule_name: "Slack API Token".to_string(),
                    category: DlpCategory::Secret,
                    severity: DlpSeverity::High,
                    action,
                    masked_match: mask_sensitive_value(m.as_str()),
                    priority: 5,
                });
            }
        }

        for m in pat.jwt.find_iter(text) {
            if is_token_boundary(text, m.start(), m.end(), b"_.-") {
                raw_matches.push(SpanMatch {
                    start: m.start(),
                    end: m.end(),
                    rule_id: "DLP-JWT".to_string(),
                    rule_name: "JSON Web Token (JWT)".to_string(),
                    category: DlpCategory::Secret,
                    severity: DlpSeverity::High,
                    action,
                    masked_match: mask_sensitive_value(m.as_str()),
                    priority: 5,
                });
            }
        }
    }

    // 2. Financial (priority 4 — checksum validated)
    if policy.financial_action != DlpAction::Allow {
        let action = policy.financial_action;

        for m in pat.credit_card.find_iter(text) {
            if !is_alnum_boundary(text, m.start(), m.end()) {
                continue;
            }
            let digits: String = m.as_str().chars().filter(|c| c.is_ascii_digit()).collect();
            if luhn_valid(&digits) {
                raw_matches.push(SpanMatch {
                    start: m.start(),
                    end: m.end(),
                    rule_id: "DLP-CC-LUHN".to_string(),
                    rule_name: "Payment Card Number (Luhn Verified)".to_string(),
                    category: DlpCategory::Financial,
                    severity: DlpSeverity::High,
                    action,
                    masked_match: mask_sensitive_value(m.as_str()),
                    priority: 4,
                });
            }
        }

        for m in pat.iban.find_iter(text) {
            if !is_alnum_boundary(text, m.start(), m.end()) {
                continue;
            }
            // If space-grouped, iteratively trim trailing space-delimited tokens in case a
            // trailing word (e.g. "USD" or "PAID") was captured greedily.
            let mut end_rel = m.as_str().len();
            let slice = m.as_str();
            let mut matched_span: Option<&str> = None;
            loop {
                let candidate = &slice[..end_rel];
                if iban_mod97_valid(candidate) {
                    matched_span = Some(candidate);
                    break;
                }
                if let Some(last_sp) = candidate.rfind(' ') {
                    if last_sp < 15 {
                        break;
                    }
                    end_rel = last_sp;
                } else {
                    break;
                }
            }
            if let Some(valid_iban) = matched_span {
                let actual_end = m.start() + valid_iban.len();
                if is_alnum_boundary(text, m.start(), actual_end) {
                    raw_matches.push(SpanMatch {
                        start: m.start(),
                        end: actual_end,
                        rule_id: "DLP-IBAN".to_string(),
                        rule_name: "International Bank Account Number (IBAN)".to_string(),
                        category: DlpCategory::Financial,
                        severity: DlpSeverity::High,
                        action,
                        masked_match: mask_sensitive_value(valid_iban),
                        priority: 4,
                    });
                }
            }
        }
    }

    // 3. Government IDs (priority 3 — checksum + contextual validation)
    if policy.gov_id_action != DlpAction::Allow {
        let action = policy.gov_id_action;

        for m in pat.au_medicare.find_iter(text) {
            if !is_alnum_boundary(text, m.start(), m.end()) {
                continue;
            }
            if !has_medicare_context(prefix_context, text, m.start(), m.end()) {
                continue;
            }
            let digits: String = m.as_str().chars().filter(|c| c.is_ascii_digit()).collect();
            if au_medicare_valid(&digits) {
                raw_matches.push(SpanMatch {
                    start: m.start(),
                    end: m.end(),
                    rule_id: "DLP-AU-MEDICARE".to_string(),
                    rule_name: "Australian Medicare Number".to_string(),
                    category: DlpCategory::GovernmentId,
                    severity: DlpSeverity::High,
                    action,
                    masked_match: mask_sensitive_value(m.as_str()),
                    priority: 3,
                });
            }
        }

        for m in pat.us_ssn.find_iter(text) {
            if !is_token_boundary(text, m.start(), m.end(), b"-") {
                continue;
            }
            let s = m.as_str();
            let area: u16 = s[0..3].parse().unwrap_or(0);
            let group: u16 = s[4..6].parse().unwrap_or(0);
            let serial: u16 = s[7..11].parse().unwrap_or(0);
            if us_ssn_valid(area, group, serial) {
                raw_matches.push(SpanMatch {
                    start: m.start(),
                    end: m.end(),
                    rule_id: "DLP-US-SSN".to_string(),
                    rule_name: "US Social Security Number".to_string(),
                    category: DlpCategory::GovernmentId,
                    severity: DlpSeverity::High,
                    action,
                    masked_match: mask_sensitive_value(s),
                    priority: 3,
                });
            }
        }

        for m in pat.au_tfn.find_iter(text) {
            if !is_token_boundary(text, m.start(), m.end(), b"-") {
                continue;
            }
            let s = m.as_str();
            let explicit_formatting = s.contains(' ') || s.contains('-');
            if !explicit_formatting && !has_tfn_context(prefix_context, text, m.start(), m.end()) {
                continue;
            }
            let digits: String = s.chars().filter(|c| c.is_ascii_digit()).collect();
            if au_tfn_valid(&digits) {
                raw_matches.push(SpanMatch {
                    start: m.start(),
                    end: m.end(),
                    rule_id: "DLP-AU-TFN".to_string(),
                    rule_name: "Australian Tax File Number (TFN)".to_string(),
                    category: DlpCategory::GovernmentId,
                    severity: DlpSeverity::High,
                    action,
                    masked_match: mask_sensitive_value(s),
                    priority: 3,
                });
            }
        }
    }

    // 4. Custom regex rules (priority 2)
    for cr in custom_rules {
        for m in cr.regex.find_iter(text) {
            if m.start() == m.end() {
                continue;
            }
            raw_matches.push(SpanMatch {
                start: m.start(),
                end: m.end(),
                rule_id: cr.rule.id.clone(),
                rule_name: cr.rule.name.clone(),
                category: cr.rule.category,
                severity: cr.rule.severity,
                action: cr.rule.action,
                masked_match: mask_sensitive_value(m.as_str()),
                priority: 2,
            });
        }
    }

    // 5. Generic PII (priority 1 — disabled in default policy to avoid noise)
    if policy.pii_action != DlpAction::Allow {
        let action = policy.pii_action;

        for m in pat.email.find_iter(text) {
            raw_matches.push(SpanMatch {
                start: m.start(),
                end: m.end(),
                rule_id: "DLP-PII-EMAIL".to_string(),
                rule_name: "Email Address".to_string(),
                category: DlpCategory::Pii,
                severity: DlpSeverity::Low,
                action,
                masked_match: mask_sensitive_value(m.as_str()),
                priority: 1,
            });
        }

        for m in pat.phone.find_iter(text) {
            if !is_alnum_boundary(text, m.start(), m.end()) {
                continue;
            }
            let digit_count = m.as_str().bytes().filter(|b| b.is_ascii_digit()).count();
            if (9..=15).contains(&digit_count) {
                raw_matches.push(SpanMatch {
                    start: m.start(),
                    end: m.end(),
                    rule_id: "DLP-PII-PHONE".to_string(),
                    rule_name: "Phone Number".to_string(),
                    category: DlpCategory::Pii,
                    severity: DlpSeverity::Low,
                    action,
                    masked_match: mask_sensitive_value(m.as_str()),
                    priority: 1,
                });
            }
        }
    }

    resolve_overlaps(raw_matches)
}

/// Resolve overlapping span matches by preferring higher priority, then longer span, then earlier
/// offset. Returns strictly disjoint matches sorted in ascending `start` order.
fn resolve_overlaps(mut matches: Vec<SpanMatch>) -> Vec<SpanMatch> {
    if matches.len() <= 1 {
        return matches;
    }

    matches.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| (b.end - b.start).cmp(&(a.end - a.start)))
            .then_with(|| a.start.cmp(&b.start))
    });

    let mut accepted: Vec<SpanMatch> = Vec::with_capacity(matches.len());
    for candidate in matches {
        let overlaps = accepted
            .iter()
            .any(|a| !(candidate.end <= a.start || candidate.start >= a.end));
        if !overlaps {
            accepted.push(candidate);
        }
    }

    accepted.sort_by_key(|m| m.start);
    accepted
}

fn apply_redactions(text: &str, matches: &[SpanMatch], marker: &str) -> (String, bool) {
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    let mut changed = false;

    for m in matches {
        if m.action != DlpAction::Redact {
            continue;
        }
        if m.start < cursor || m.end > text.len() || m.start > m.end {
            continue;
        }
        out.push_str(&text[cursor..m.start]);
        out.push_str(marker);
        cursor = m.end;
        changed = true;
    }

    if !changed {
        return (String::new(), false);
    }
    out.push_str(&text[cursor..]);
    (out, true)
}

// ============================================================================
// Finding Aggregator
// ============================================================================

struct FindingCollector {
    policy_name: String,
    blocked: bool,
    redacted: bool,
    // Keyed by (rule_id, location, masked_match) -> DlpFinding
    by_key: BTreeMap<(String, String, String), DlpFinding>,
    bucket_counts: BTreeMap<(String, String), usize>,
}

impl FindingCollector {
    fn new(policy_name: &str) -> Self {
        Self {
            policy_name: policy_name.to_string(),
            blocked: false,
            redacted: false,
            by_key: BTreeMap::new(),
            bucket_counts: BTreeMap::new(),
        }
    }

    fn record_spans(&mut self, location: &str, spans: &[SpanMatch]) {
        for sp in spans {
            if sp.action == DlpAction::Allow {
                continue;
            }
            if sp.action == DlpAction::Block {
                self.blocked = true;
            }
            let key = (
                sp.rule_id.clone(),
                location.to_string(),
                sp.masked_match.clone(),
            );
            if let Some(existing) = self.by_key.get_mut(&key) {
                existing.count += 1;
                if sp.action > existing.action_taken {
                    existing.action_taken = sp.action;
                }
                if sp.severity > existing.severity {
                    existing.severity = sp.severity;
                }
            } else {
                let bucket_key = (sp.rule_id.clone(), location.to_string());
                let distinct = self.bucket_counts.entry(bucket_key).or_insert(0);
                if *distinct >= MAX_FINDINGS_PER_BUCKET {
                    // Fold overflow count into a generic masked bucket so memory stays bounded.
                    let overflow_key = (
                        sp.rule_id.clone(),
                        location.to_string(),
                        "[REDACTED]".to_string(),
                    );
                    if let Some(existing) = self.by_key.get_mut(&overflow_key) {
                        existing.count += 1;
                    } else {
                        self.by_key.insert(
                            overflow_key,
                            DlpFinding {
                                rule_id: sp.rule_id.clone(),
                                rule_name: sp.rule_name.clone(),
                                category: sp.category,
                                severity: sp.severity,
                                action_taken: sp.action,
                                location: location.to_string(),
                                masked_match: "[REDACTED]".to_string(),
                                count: 1,
                            },
                        );
                    }
                } else {
                    *distinct += 1;
                    self.by_key.insert(
                        key,
                        DlpFinding {
                            rule_id: sp.rule_id.clone(),
                            rule_name: sp.rule_name.clone(),
                            category: sp.category,
                            severity: sp.severity,
                            action_taken: sp.action,
                            location: location.to_string(),
                            masked_match: sp.masked_match.clone(),
                            count: 1,
                        },
                    );
                }
            }
        }
    }

    fn into_report(self) -> DlpReport {
        let mut findings: Vec<DlpFinding> = self.by_key.into_values().collect();
        // Deterministic ordering: highest severity first, then rule_id, then location.
        findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.rule_id.cmp(&b.rule_id))
                .then_with(|| a.location.cmp(&b.location))
                .then_with(|| a.masked_match.cmp(&b.masked_match))
        });

        let total_matches: usize = findings.iter().map(|f| f.count).sum();
        let highest_severity = findings.iter().map(|f| f.severity).max();

        DlpReport {
            policy_name: self.policy_name,
            blocked: self.blocked,
            redacted: self.redacted && !self.blocked,
            total_matches,
            findings,
            highest_severity,
        }
    }
}

// ============================================================================
// Multi-Format Extraction & Encoding Helpers
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TextEncoding {
    Utf8,
    Utf8Bom,
    Utf16LeBom,
    Utf16BeBom,
}

fn decode_text_with_encoding(data: &[u8]) -> (String, TextEncoding) {
    if data.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = data[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        (String::from_utf16_lossy(&units), TextEncoding::Utf16LeBom)
    } else if data.starts_with(&[0xFE, 0xFF]) {
        let units: Vec<u16> = data[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes(*c))
            .collect();
        (String::from_utf16_lossy(&units), TextEncoding::Utf16BeBom)
    } else if data.starts_with(&[0xEF, 0xBB, 0xBF]) {
        (
            String::from_utf8_lossy(&data[3..]).into_owned(),
            TextEncoding::Utf8Bom,
        )
    } else {
        (
            String::from_utf8_lossy(data).into_owned(),
            TextEncoding::Utf8,
        )
    }
}

fn encode_text_with_encoding(text: &str, enc: TextEncoding) -> Vec<u8> {
    match enc {
        TextEncoding::Utf8 => text.as_bytes().to_vec(),
        TextEncoding::Utf8Bom => {
            let mut out = Vec::with_capacity(3 + text.len());
            out.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
            out.extend_from_slice(text.as_bytes());
            out
        }
        TextEncoding::Utf16LeBom => {
            let mut out = Vec::with_capacity(2 + text.len() * 2);
            out.extend_from_slice(&[0xFF, 0xFE]);
            for u in text.encode_utf16() {
                out.extend_from_slice(&u.to_le_bytes());
            }
            out
        }
        TextEncoding::Utf16BeBom => {
            let mut out = Vec::with_capacity(2 + text.len() * 2);
            out.extend_from_slice(&[0xFE, 0xFF]);
            for u in text.encode_utf16() {
                out.extend_from_slice(&u.to_be_bytes());
            }
            out
        }
    }
}

fn normalize_utf16_xml_decl(xml: &str) -> String {
    if let Some(decl_end) = xml.find("?>") {
        let decl = &xml[..decl_end];
        let lower = decl.to_ascii_lowercase();
        if lower.starts_with("<?xml") {
            for pat in ["utf-16le", "utf-16be", "utf-16"] {
                if let Some(pos) = lower.find(pat) {
                    let mut out = String::with_capacity(xml.len());
                    out.push_str(&xml[..pos]);
                    out.push_str("UTF-8");
                    out.push_str(&xml[pos + pat.len()..]);
                    return out;
                }
            }
        }
    }
    xml.to_string()
}

fn looks_like_zip(bytes: &[u8]) -> bool {
    bytes.len() >= 4
        && (bytes.starts_with(b"PK\x03\x04")
            || bytes.starts_with(b"PK\x05\x06")
            || bytes.starts_with(b"PK\x07\x08"))
}

fn find_pdf_header(bytes: &[u8]) -> Option<usize> {
    let limit = bytes.len().min(1024);
    bytes[..limit].windows(5).position(|w| w == b"%PDF-")
}

fn looks_like_pdf(bytes: &[u8], file_type: &str, filename: &str) -> bool {
    find_pdf_header(bytes).is_some()
        || file_type.to_ascii_lowercase().starts_with("document/pdf")
        || filename.to_ascii_lowercase().ends_with(".pdf")
}

fn is_text_format(bytes: &[u8], file_type: &str, filename: &str) -> bool {
    if bytes.starts_with(&[0xFF, 0xFE])
        || bytes.starts_with(&[0xFE, 0xFF])
        || bytes.starts_with(&[0xEF, 0xBB, 0xBF])
    {
        return true;
    }

    let ft = file_type.to_ascii_lowercase();
    if ft.starts_with("text/")
        || ft.starts_with("code/")
        || ft == "document/xml"
        || ft == "document/html"
        || ft == "image/svg"
    {
        return true;
    }

    let lower_name = filename.to_ascii_lowercase();
    for ext in [
        ".txt",
        ".csv",
        ".tsv",
        ".html",
        ".htm",
        ".svg",
        ".xml",
        ".json",
        ".md",
        ".markdown",
        ".yaml",
        ".yml",
        ".toml",
        ".ini",
        ".env",
        ".log",
        ".conf",
        ".cfg",
        ".sql",
        ".sh",
        ".ps1",
        ".py",
        ".js",
        ".ts",
        ".rs",
        ".go",
        ".rb",
        ".java",
        ".c",
        ".cpp",
        ".h",
        ".pem",
        ".key",
    ] {
        if lower_name.ends_with(ext) {
            return true;
        }
    }

    // Valid UTF-8 without NUL bytes is safely treatable as text.
    !bytes.contains(&0) && std::str::from_utf8(bytes).is_ok()
}

fn extract_printable_runs(data: &[u8], max_out: usize) -> String {
    let mut out = String::new();
    let mut run_start: Option<usize> = None;

    for (i, &b) in data.iter().enumerate() {
        let printable = (0x20..=0x7E).contains(&b) || b == b'\t' || b == b'\n' || b == b'\r';
        if printable {
            if run_start.is_none() {
                run_start = Some(i);
            }
        } else if let Some(s) = run_start.take() {
            if i - s >= 6 {
                if !out.is_empty() {
                    out.push('\n');
                }
                let take_len = (i - s).min(max_out.saturating_sub(out.len()));
                if take_len == 0 {
                    break;
                }
                out.push_str(&String::from_utf8_lossy(&data[s..s + take_len]));
                if out.len() >= max_out {
                    break;
                }
            }
        }
    }
    if let Some(s) = run_start {
        if data.len() - s >= 6 && out.len() < max_out {
            if !out.is_empty() {
                out.push('\n');
            }
            let take_len = (data.len() - s).min(max_out.saturating_sub(out.len()));
            out.push_str(&String::from_utf8_lossy(&data[s..s + take_len]));
        }
    }
    out
}

fn extract_pdf_text(bytes: &[u8]) -> String {
    let working = find_pdf_header(bytes)
        .map(|off| &bytes[off..])
        .unwrap_or(bytes);
    let mut extracted = String::new();

    if working.len() <= MAX_PDF_INPUT_BYTES {
        if let Ok(doc) = lopdf::Document::load_mem(working) {
            let pages: Vec<u32> = doc
                .get_pages()
                .keys()
                .copied()
                .take(MAX_PDF_PAGES)
                .collect();
            if !pages.is_empty() {
                if let Ok(text) = doc.extract_text_with_limit(&pages, MAX_PDF_TEXT_BYTES) {
                    let trimmed = text.trim();
                    if !trimmed.is_empty() {
                        extracted.push_str(trimmed);
                    }
                }
            }

            // Fallback to decompressed PDF streams if high-level text extraction returned nothing
            // (for example, minimal PDFs without full font tables or embedded text streams).
            if extracted.is_empty() {
                let mut budget = MAX_PDF_TEXT_BYTES;
                for obj in doc.objects.values() {
                    if budget == 0 {
                        break;
                    }
                    if let lopdf::Object::Stream(stream) = obj {
                        let cap = budget.min(2 * 1024 * 1024);
                        if let Ok(decompressed) = stream.decompressed_content_with_limit(cap) {
                            let printable = extract_printable_runs(&decompressed, cap);
                            if !printable.is_empty() {
                                if !extracted.is_empty() {
                                    extracted.push('\n');
                                }
                                extracted.push_str(&printable);
                                budget = budget.saturating_sub(printable.len());
                            }
                        }
                    }
                }
            }
        }
    }

    if extracted.is_empty() {
        extracted = extract_printable_runs(working, MAX_PDF_TEXT_BYTES);
    }

    extracted
}

// ============================================================================
// OOXML / ODF XML Streaming Scanner & Inline Redactor
// ============================================================================

fn is_redactable_ooxml_part(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if !lower.ends_with(".xml") || lower.contains("/_rels/") {
        return false;
    }
    lower.starts_with("word/")
        || lower == "xl/sharedstrings.xml"
        || lower.starts_with("xl/worksheets/")
        || lower.starts_with("xl/comments")
        || lower.starts_with("ppt/slides/")
        || lower.starts_with("ppt/notesslides/")
        || lower.starts_with("docprops/")
        || lower == "content.xml"
        || lower == "meta.xml"
}

fn resolve_general_ref(r: &BytesRef<'_>) -> Option<String> {
    if let Ok(Some(ch)) = r.resolve_char_ref() {
        return Some(ch.to_string());
    }
    let name = r.xml_content(XmlVersion::default());
    match name.as_ref() {
        "amp" => Some("&".to_string()),
        "lt" => Some("<".to_string()),
        "gt" => Some(">".to_string()),
        "quot" => Some("\"".to_string()),
        "apos" => Some("'".to_string()),
        _ => None,
    }
}

/// Scan an XML document's text and CDATA nodes for DLP matches without modifying it.
fn scan_xml_text_nodes(
    xml: &str,
    location: &str,
    policy: &DlpPolicy,
    custom_rules: &[CompiledCustomRule<'_>],
    collector: &mut FindingCollector,
) {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);

    let mut pending_text = String::new();
    let mut prev_context = String::new();

    let flush_pending =
        |pending: &mut String, prev_ctx: &mut String, collector: &mut FindingCollector| {
            if pending.is_empty() {
                return;
            }
            let spans = scan_text_spans(pending, prev_ctx, policy, custom_rules);
            if !spans.is_empty() {
                collector.record_spans(location, &spans);
            }
            append_context_tail(prev_ctx, pending);
            pending.clear();
        };

    loop {
        match reader.read_event() {
            Ok(Event::Text(e)) => {
                let raw = e.xml_content(XmlVersion::default());
                match quick_xml::escape::unescape(&raw) {
                    Ok(t) => pending_text.push_str(&t),
                    Err(_) => pending_text.push_str(&raw),
                }
            }
            Ok(Event::GeneralRef(r)) => {
                if let Some(resolved) = resolve_general_ref(&r) {
                    pending_text.push_str(&resolved);
                } else {
                    flush_pending(&mut pending_text, &mut prev_context, collector);
                }
            }
            Ok(Event::CData(c)) => {
                flush_pending(&mut pending_text, &mut prev_context, collector);
                let text = c.xml_content(XmlVersion::default());
                let spans = scan_text_spans(&text, &prev_context, policy, custom_rules);
                if !spans.is_empty() {
                    collector.record_spans(location, &spans);
                }
                append_context_tail(&mut prev_context, &text);
            }
            Ok(Event::Eof) => {
                flush_pending(&mut pending_text, &mut prev_context, collector);
                break;
            }
            Ok(_) => {
                flush_pending(&mut pending_text, &mut prev_context, collector);
            }
            Err(err) => {
                tracing::warn!(location = %location, error = %err, "Malformed XML encountered during DLP scan; falling back to plain scan");
                let spans = scan_text_spans(xml, "", policy, custom_rules);
                collector.record_spans(location, &spans);
                break;
            }
        }
    }
}

/// Stream-parse and rewrite an OOXML/ODF XML part, replacing matched sensitive spans inside
/// text and CDATA nodes while preserving valid XML structure and escaping.
///
/// Returns `(rewritten_bytes, was_modified)`.
fn scan_and_redact_xml_part(
    xml: &str,
    location: &str,
    policy: &DlpPolicy,
    custom_rules: &[CompiledCustomRule<'_>],
    collector: &mut FindingCollector,
) -> (Vec<u8>, bool) {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);
    let mut writer = Writer::new(Cursor::new(Vec::with_capacity(xml.len())));

    let mut pending_text = String::new();
    let mut pending_events: Vec<Event<'static>> = Vec::new();
    let mut prev_context = String::new();
    let mut modified = false;

    let flush_pending = |pending: &mut String,
                         raw_events: &mut Vec<Event<'static>>,
                         prev_ctx: &mut String,
                         writer: &mut Writer<Cursor<Vec<u8>>>,
                         collector: &mut FindingCollector,
                         modified: &mut bool|
     -> bool {
        if pending.is_empty() && raw_events.is_empty() {
            return true;
        }
        let spans = scan_text_spans(pending, prev_ctx, policy, custom_rules);
        if !spans.is_empty() {
            collector.record_spans(location, &spans);
        }
        let (redacted, did_redact) = apply_redactions(pending, &spans, &policy.redaction_marker);
        append_context_tail(prev_ctx, pending);
        pending.clear();

        if did_redact {
            *modified = true;
            raw_events.clear();
            // `BytesText::new` properly XML-escapes special characters (`<`, `>`, `&`, etc.).
            writer
                .write_event(Event::Text(BytesText::new(&redacted)))
                .is_ok()
        } else {
            let mut ok = true;
            for ev in raw_events.drain(..) {
                if writer.write_event(ev).is_err() {
                    ok = false;
                    break;
                }
            }
            ok
        }
    };

    loop {
        match reader.read_event() {
            Ok(Event::Text(e)) => {
                let raw = e.xml_content(XmlVersion::default());
                match quick_xml::escape::unescape(&raw) {
                    Ok(t) => pending_text.push_str(&t),
                    Err(_) => pending_text.push_str(&raw),
                }
                pending_events.push(Event::Text(e.into_owned()));
            }
            Ok(Event::GeneralRef(r)) => {
                if let Some(resolved) = resolve_general_ref(&r) {
                    pending_text.push_str(&resolved);
                    pending_events.push(Event::GeneralRef(r.into_owned()));
                } else {
                    if !flush_pending(
                        &mut pending_text,
                        &mut pending_events,
                        &mut prev_context,
                        &mut writer,
                        collector,
                        &mut modified,
                    ) {
                        return (xml.as_bytes().to_vec(), false);
                    }
                    if writer
                        .write_event(Event::GeneralRef(r.into_owned()))
                        .is_err()
                    {
                        return (xml.as_bytes().to_vec(), false);
                    }
                }
            }
            Ok(Event::CData(c)) => {
                if !flush_pending(
                    &mut pending_text,
                    &mut pending_events,
                    &mut prev_context,
                    &mut writer,
                    collector,
                    &mut modified,
                ) {
                    return (xml.as_bytes().to_vec(), false);
                }
                let text = c.xml_content(XmlVersion::default());
                let spans = scan_text_spans(&text, &prev_context, policy, custom_rules);
                if !spans.is_empty() {
                    collector.record_spans(location, &spans);
                }
                let (redacted, did_redact) =
                    apply_redactions(&text, &spans, &policy.redaction_marker);
                append_context_tail(&mut prev_context, &text);
                if did_redact {
                    modified = true;
                    let write_res = if redacted.contains("]]>") {
                        writer.write_event(Event::Text(BytesText::new(&redacted)))
                    } else {
                        writer.write_event(Event::CData(BytesCData::new(redacted)))
                    };
                    if write_res.is_err() {
                        return (xml.as_bytes().to_vec(), false);
                    }
                } else if writer.write_event(Event::CData(c.into_owned())).is_err() {
                    return (xml.as_bytes().to_vec(), false);
                }
            }
            Ok(Event::Eof) => {
                if !flush_pending(
                    &mut pending_text,
                    &mut pending_events,
                    &mut prev_context,
                    &mut writer,
                    collector,
                    &mut modified,
                ) {
                    return (xml.as_bytes().to_vec(), false);
                }
                break;
            }
            Ok(ev) => {
                if !flush_pending(
                    &mut pending_text,
                    &mut pending_events,
                    &mut prev_context,
                    &mut writer,
                    collector,
                    &mut modified,
                ) {
                    return (xml.as_bytes().to_vec(), false);
                }
                if writer.write_event(ev.into_owned()).is_err() {
                    return (xml.as_bytes().to_vec(), false);
                }
            }
            Err(err) => {
                tracing::warn!(location = %location, error = %err, "Malformed XML during DLP redaction; preserving original part");
                return (xml.as_bytes().to_vec(), false);
            }
        }
    }

    if modified {
        (writer.into_inner().into_inner(), true)
    } else {
        (xml.as_bytes().to_vec(), false)
    }
}

// ============================================================================
// Public Scan & Redaction Entrypoints
// ============================================================================

/// Scan raw bytes across supported formats (plain text/CSV/HTML/JSON/XML with UTF-8 or UTF-16 BOM,
/// OOXML/ODF ZIP XML parts bounded to 16 MiB and 100 entries, and PDF text streams) under `policy`.
///
/// Returned [`DlpReport`] findings ALWAYS have sensitive matches masked.
pub fn scan_bytes_dlp(
    bytes: &[u8],
    file_type: &str,
    filename: &str,
    policy: &DlpPolicy,
) -> DlpReport {
    if !policy.enabled || bytes.is_empty() {
        return DlpReport::empty(&policy.name);
    }

    let custom_rules = compile_custom_rules(policy);
    let mut collector = FindingCollector::new(&policy.name);

    // 1. OOXML / ODF ZIP XML parts (*.xml inside ZIP, bounded to 16 MiB total & 100 entries)
    if looks_like_zip(bytes) {
        if let Ok(mut archive) = ZipArchive::new(Cursor::new(bytes)) {
            let mut xml_count = 0usize;
            let mut total_xml_bytes = 0usize;
            for i in 0..archive.len() {
                if xml_count >= MAX_ZIP_XML_ENTRIES || total_xml_bytes >= MAX_ZIP_TOTAL_BYTES {
                    break;
                }
                let Ok(entry) = archive.by_index(i) else {
                    continue;
                };
                if entry.is_dir() {
                    continue;
                }
                let Ok(name_cow) = entry.name() else {
                    continue;
                };
                let name = name_cow.into_owned();
                if !name.to_ascii_lowercase().ends_with(".xml") {
                    continue;
                }
                xml_count += 1;
                let remaining = MAX_ZIP_TOTAL_BYTES.saturating_sub(total_xml_bytes);
                let mut buf = Vec::new();
                if entry.take(remaining as u64).read_to_end(&mut buf).is_err() {
                    continue;
                }
                total_xml_bytes = total_xml_bytes.saturating_add(buf.len());
                let (xml_str, _) = decode_text_with_encoding(&buf);
                scan_xml_text_nodes(&xml_str, &name, policy, &custom_rules, &mut collector);
            }
            return collector.into_report();
        }
    }

    // 2. PDF documents
    if looks_like_pdf(bytes, file_type, filename) {
        let pdf_text = extract_pdf_text(bytes);
        if !pdf_text.is_empty() {
            let spans = scan_text_spans(&pdf_text, "", policy, &custom_rules);
            collector.record_spans("pdf:text", &spans);
        }
        return collector.into_report();
    }

    // 3. Plain text / CSV / HTML / SVG / XML / JSON / UTF-16LE/BE with BOM
    if is_text_format(bytes, file_type, filename) {
        let (text, _) = decode_text_with_encoding(bytes);
        let spans = scan_text_spans(&text, "", policy, &custom_rules);
        collector.record_spans("body", &spans);
        return collector.into_report();
    }

    // 4. Generic binary fallback: inspect printable ASCII runs (read-only)
    let printable = extract_printable_runs(bytes, MAX_ZIP_TOTAL_BYTES);
    if !printable.is_empty() {
        let spans = scan_text_spans(&printable, "", policy, &custom_rules);
        collector.record_spans("body", &spans);
    }

    collector.into_report()
}

/// Scan and enforce `policy` on `bytes`:
/// - If any matched finding triggers [`DlpAction::Block`], sets `report.blocked = true` and
///   returns `(report, None)`.
/// - If any matched finding triggers [`DlpAction::Redact`], performs inline redaction for plain
///   text / CSV / HTML / SVG / XML / JSON / Markdown and OOXML ZIPs (`.docx`/`.xlsx`/`.pptx`),
///   preserving valid ZIP structure and XML escaping, and returns `(report, Some(redacted_bytes))`.
/// - Otherwise returns `(report, Some(bytes.to_vec()))`.
pub fn redact_bytes_dlp(
    bytes: &[u8],
    file_type: &str,
    filename: &str,
    policy: &DlpPolicy,
) -> (DlpReport, Option<Vec<u8>>) {
    if !policy.enabled || bytes.is_empty() {
        return (DlpReport::empty(&policy.name), Some(bytes.to_vec()));
    }

    let custom_rules = compile_custom_rules(policy);
    let mut collector = FindingCollector::new(&policy.name);

    // 1. OOXML / ODF ZIP archives
    if looks_like_zip(bytes) {
        if let Ok(mut archive) = ZipArchive::new(Cursor::new(bytes)) {
            let mut entries_out: Vec<(String, Vec<u8>, CompressionMethod)> = Vec::new();
            let mut xml_count = 0usize;
            let mut total_xml_bytes = 0usize;
            let mut total_passthrough_bytes = 0usize;
            let mut any_xml_modified = false;
            let mut can_rebuild_zip = true;

            for i in 0..archive.len() {
                let Ok(entry) = archive.by_index(i) else {
                    can_rebuild_zip = false;
                    continue;
                };
                if entry.is_dir() {
                    continue;
                }
                let Ok(name_cow) = entry.name() else {
                    continue;
                };
                let name = name_cow.into_owned();
                let compression = match entry.compression() {
                    CompressionMethod::Stored => CompressionMethod::Stored,
                    _ => CompressionMethod::Deflated,
                };
                let is_xml = name.to_ascii_lowercase().ends_with(".xml");

                if is_xml
                    && xml_count < MAX_ZIP_XML_ENTRIES
                    && total_xml_bytes < MAX_ZIP_TOTAL_BYTES
                {
                    xml_count += 1;
                    let remaining = MAX_ZIP_TOTAL_BYTES.saturating_sub(total_xml_bytes);
                    let mut buf = Vec::new();
                    if entry.take(remaining as u64).read_to_end(&mut buf).is_err() {
                        can_rebuild_zip = false;
                        continue;
                    }
                    total_xml_bytes = total_xml_bytes.saturating_add(buf.len());

                    let (decoded, enc) = decode_text_with_encoding(&buf);
                    let xml_str = match enc {
                        TextEncoding::Utf16LeBom | TextEncoding::Utf16BeBom => {
                            normalize_utf16_xml_decl(&decoded)
                        }
                        _ => decoded,
                    };

                    if is_redactable_ooxml_part(&name) && policy.has_any_redact_action() {
                        let (rewritten, modified) = scan_and_redact_xml_part(
                            &xml_str,
                            &name,
                            policy,
                            &custom_rules,
                            &mut collector,
                        );
                        if modified {
                            any_xml_modified = true;
                            entries_out.push((name, rewritten, compression));
                        } else {
                            entries_out.push((name, buf, compression));
                        }
                    } else {
                        scan_xml_text_nodes(&xml_str, &name, policy, &custom_rules, &mut collector);
                        entries_out.push((name, buf, compression));
                    }
                } else {
                    let cap = MAX_ZIP_PASSTHROUGH_ENTRY_BYTES.min(
                        MAX_ZIP_TOTAL_PASSTHROUGH_BYTES.saturating_sub(total_passthrough_bytes),
                    );
                    if cap == 0 {
                        can_rebuild_zip = false;
                        continue;
                    }
                    let mut buf = Vec::new();
                    if entry.take((cap + 1) as u64).read_to_end(&mut buf).is_err()
                        || buf.len() > cap
                    {
                        can_rebuild_zip = false;
                        continue;
                    }
                    total_passthrough_bytes = total_passthrough_bytes.saturating_add(buf.len());
                    entries_out.push((name, buf, compression));
                }
            }

            if collector.blocked {
                let report = collector.into_report();
                return (report, None);
            }

            if any_xml_modified && can_rebuild_zip {
                let mut out_cursor = Cursor::new(Vec::with_capacity(bytes.len()));
                let build_ok = {
                    let mut zw = ZipWriter::new(&mut out_cursor);
                    let mut ok = true;
                    for (name, data, method) in &entries_out {
                        let opts = SimpleFileOptions::default().compression_method(*method);
                        if zw.start_file(name, opts).is_err() || zw.write_all(data).is_err() {
                            ok = false;
                            break;
                        }
                    }
                    ok && zw.finish().is_ok()
                };
                if build_ok {
                    collector.redacted = true;
                    let report = collector.into_report();
                    return (report, Some(out_cursor.into_inner()));
                }
            }

            let report = collector.into_report();
            return (report, Some(bytes.to_vec()));
        }
    }

    // 2. PDF documents (detection & block enforcement; PDF stream inline rewrite is not performed)
    if looks_like_pdf(bytes, file_type, filename) {
        let pdf_text = extract_pdf_text(bytes);
        if !pdf_text.is_empty() {
            let spans = scan_text_spans(&pdf_text, "", policy, &custom_rules);
            collector.record_spans("pdf:text", &spans);
        }
        let report = collector.into_report();
        if report.blocked {
            return (report, None);
        }
        return (report, Some(bytes.to_vec()));
    }

    // 3. Plain text / CSV / HTML / SVG / XML / JSON / Markdown (inline redaction supported)
    if is_text_format(bytes, file_type, filename) {
        let (text, enc) = decode_text_with_encoding(bytes);
        let spans = scan_text_spans(&text, "", policy, &custom_rules);
        collector.record_spans("body", &spans);

        if collector.blocked {
            let report = collector.into_report();
            return (report, None);
        }

        let (redacted_text, changed) = apply_redactions(&text, &spans, &policy.redaction_marker);
        if changed {
            collector.redacted = true;
            let report = collector.into_report();
            let out_bytes = encode_text_with_encoding(&redacted_text, enc);
            return (report, Some(out_bytes));
        }

        let report = collector.into_report();
        return (report, Some(bytes.to_vec()));
    }

    // 4. Generic binary fallback (scan printable runs; block if triggered)
    let printable = extract_printable_runs(bytes, MAX_ZIP_TOTAL_BYTES);
    if !printable.is_empty() {
        let spans = scan_text_spans(&printable, "", policy, &custom_rules);
        collector.record_spans("body", &spans);
    }
    let report = collector.into_report();
    if report.blocked {
        (report, None)
    } else {
        (report, Some(bytes.to_vec()))
    }
}

// ============================================================================
// ProactiveDlpService (GantryService Implementation)
// ============================================================================

#[derive(Debug, Serialize)]
struct DlpTableRow {
    rule_id: String,
    rule_name: String,
    category: String,
    severity: String,
    action: String,
    location: String,
    masked_match: String,
    count: usize,
}

/// Core Gantry analysis service performing Proactive Data Loss Prevention (DLP) scanning
/// for leaked credentials, financial identifiers, government IDs, PII, and custom policy rules.
#[derive(Debug, Default, Clone)]
pub struct ProactiveDlpService;

impl ProactiveDlpService {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl GantryService for ProactiveDlpService {
    fn spec(&self) -> ServiceSpec {
        let mut policy_mode_param = param_def(
            "policy_mode",
            ServiceParamType::List,
            serde_json::json!("default"),
        );
        policy_mode_param.list = vec![
            serde_json::json!("default"),
            serde_json::json!("strict"),
            serde_json::json!("redact"),
        ];

        service_spec(
            SERVICE_NAME,
            SERVICE_VERSION,
            "Pure-Rust Proactive Data Loss Prevention (DLP) scanner detecting credentials, financial numbers, government IDs, PII, and custom regex rules with checksum validation.",
            "Data Loss Prevention",
            ServiceStage::Core,
            ".*",
            Some("empty|image/.*|audio/.*|video/.*"),
            15,
            false,
            vec![policy_mode_param],
            vec![
                heuristic_def(
                    SERVICE_NAME,
                    "DLP-1",
                    "Proactive DLP: Secrets / Credentials Detected",
                    "Detected exposed cloud keys, API tokens, JWTs, or private key material.",
                    ".*",
                    450,
                    Some(450),
                    &["T1552.001"],
                ),
                heuristic_def(
                    SERVICE_NAME,
                    "DLP-2",
                    "Proactive DLP: Regulated PII / Financial Data Detected",
                    "Detected checksum-validated financial identifiers, government IDs, or personal data.",
                    ".*",
                    300,
                    Some(300),
                    &["T1005"],
                ),
                heuristic_def(
                    SERVICE_NAME,
                    "DLP-3",
                    "Proactive DLP: Custom Policy Match",
                    "Content matched a custom organization DLP policy rule.",
                    ".*",
                    200,
                    Some(200),
                    &["T1005"],
                ),
            ],
        )
    }

    async fn execute(&self, req: &ServiceRequest) -> anyhow::Result<ServiceOutput> {
        // Support either an explicit serialized `DlpPolicy` in `service_params["policy"]`
        // or a named built-in preset in `service_params["policy_mode"]`.
        let policy = req
            .service_params
            .get("policy")
            .and_then(|v| serde_json::from_value::<DlpPolicy>(v.clone()).ok())
            .unwrap_or_else(|| {
                let mode = req.param_str("policy_mode").unwrap_or("default");
                DlpPolicy::from_mode(mode)
            });

        let (report, redacted_opt) = if policy.has_any_redact_action() {
            redact_bytes_dlp(
                &req.file_bytes,
                &req.file_info.file_type,
                &req.file_name,
                &policy,
            )
        } else {
            let rep = scan_bytes_dlp(
                &req.file_bytes,
                &req.file_info.file_type,
                &req.file_name,
                &policy,
            );
            (rep, None)
        };

        let mut out = ResultBuilder::new();
        if report.findings.is_empty() {
            return Ok(out.build());
        }

        let mut rows = Vec::with_capacity(report.findings.len());
        let mut categories = BTreeSet::new();
        let mut rule_ids = BTreeSet::new();
        let mut secret_sigs: BTreeMap<String, u32> = BTreeMap::new();
        let mut regulated_sigs: BTreeMap<String, u32> = BTreeMap::new();
        let mut custom_sigs: BTreeMap<String, u32> = BTreeMap::new();

        for f in &report.findings {
            categories.insert(f.category.as_str().to_string());
            rule_ids.insert(f.rule_id.clone());

            let count_u32 = f.count.min(u32::MAX as usize) as u32;
            match f.category {
                DlpCategory::Secret => {
                    *secret_sigs.entry(f.rule_id.clone()).or_insert(0) += count_u32;
                }
                DlpCategory::Financial | DlpCategory::GovernmentId | DlpCategory::Pii => {
                    *regulated_sigs.entry(f.rule_id.clone()).or_insert(0) += count_u32;
                }
                DlpCategory::Custom => {
                    *custom_sigs.entry(f.rule_id.clone()).or_insert(0) += count_u32;
                }
            }

            rows.push(DlpTableRow {
                rule_id: f.rule_id.clone(),
                rule_name: f.rule_name.clone(),
                category: f.category.as_str().to_string(),
                severity: f.severity.as_str().to_string(),
                action: f.action_taken.as_str().to_string(),
                location: f.location.clone(),
                masked_match: f.masked_match.clone(),
                count: f.count,
            });
        }

        let mut heuristics = Vec::new();
        if !secret_sigs.is_empty() {
            heuristics.push(section_heuristic(
                "DLP-1",
                "Proactive DLP: Secrets / Credentials Detected",
                450,
                &["T1552.001"],
                secret_sigs,
                "Exposed credentials, API keys, tokens, or private key headers detected.",
            ));
        }
        if !regulated_sigs.is_empty() {
            heuristics.push(section_heuristic(
                "DLP-2",
                "Proactive DLP: Regulated PII / Financial Data Detected",
                300,
                &["T1005"],
                regulated_sigs,
                "Validated financial identifiers, government IDs, or personal data detected.",
            ));
        }
        if !custom_sigs.is_empty() {
            heuristics.push(section_heuristic(
                "DLP-3",
                "Proactive DLP: Custom Policy Match",
                200,
                &["T1005"],
                custom_sigs,
                "Content matched one or more custom organization DLP rules.",
            ));
        }

        let status_label = if report.blocked {
            "BLOCKED"
        } else if report.redacted {
            "REDACTED"
        } else {
            "DETECTED"
        };

        let mut main_section = SectionBuilder::new(format!(
            "Proactive DLP Findings ({} matches, policy: {}, status: {})",
            report.total_matches, report.policy_name, status_label
        ))
        .table(&rows)
        .tags("dlp.category", categories)
        .tags("dlp.rule_id", rule_ids);

        let mut heur_iter = heuristics.into_iter();
        if let Some(primary) = heur_iter.next() {
            main_section = main_section.heuristic(primary);
        }
        for additional in heur_iter {
            let sub_title = additional.name.clone();
            let sub_desc = additional.description.clone().unwrap_or_default();
            let sub = SectionBuilder::new(sub_title)
                .text(sub_desc)
                .heuristic(additional);
            main_section = main_section.subsection(sub);
        }

        out.add_section(main_section);

        if let Ok(report_val) = serde_json::to_value(&report) {
            out.add_temp_data("dlp_report", report_val);
        }

        if report.redacted {
            if let Some(redacted_bytes) = redacted_opt {
                out.add_supplementary(
                    format!("redacted_{}", req.file_name),
                    redacted_bytes,
                    "Proactive DLP redacted copy (sensitive values replaced)",
                );
            }
        }

        Ok(out.build())
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use chrono::Utc;
    use gantry_identify::identify_bytes_with_name;
    use gantry_models::{BodyFormat, FileInfo, DEFAULT_CLASSIFICATION};

    use super::*;
    use crate::sdk::{DefaultSignatureProvider, NoopListLookup};

    fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut buf);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            for (name, content) in entries {
                zw.start_file(*name, opts).unwrap();
                zw.write_all(content).unwrap();
            }
            zw.finish().unwrap();
        }
        buf.into_inner()
    }

    fn make_request(
        file_name: &str,
        bytes: Vec<u8>,
        service_params: BTreeMap<String, serde_json::Value>,
    ) -> ServiceRequest {
        let ident = identify_bytes_with_name(&bytes, Some(file_name));
        let now = Utc::now();
        let file_info = FileInfo {
            sha256: ident.sha256.clone(),
            sha1: ident.sha1,
            md5: ident.md5,
            ssdeep: ident.ssdeep,
            tlsh: None,
            size: ident.size,
            file_type: ident.file_type,
            mime: Some(ident.mime),
            magic: ident.magic,
            entropy: ident.entropy,
            ascii: ident.ascii,
            hex: ident.hex,
            seen_first: now,
            seen_last: now,
            seen_count: 1,
            classification: DEFAULT_CLASSIFICATION.to_string(),
            expiry_ts: None,
            is_section_image: false,
            is_supplementary: false,
            labels: Vec::new(),
            uri_info: None,
        };
        ServiceRequest {
            sid: "test-dlp-sid".to_string(),
            sha256: ident.sha256,
            file_name: file_name.to_string(),
            file_bytes: Arc::new(bytes),
            file_info,
            depth: 0,
            max_depth: 3,
            deep_scan: false,
            service_params,
            temp_data: BTreeMap::new(),
            lists: Arc::new(NoopListLookup),
            signatures: Arc::new(DefaultSignatureProvider),
        }
    }

    #[test]
    fn luhn_credit_card_validation_accepts_valid_and_rejects_invalid() {
        assert!(luhn_valid("4532015112830366"));
        assert!(luhn_valid("378282246310005"));
        assert!(!luhn_valid("4532015112830367"));
        assert!(!luhn_valid("0000000000000000"));

        let policy = DlpPolicy::preset_default();
        let valid_text = b"Payment card: 4532-0151-1283-0366 CVC 123 and Amex 3782 822463 10005";
        let rep = scan_bytes_dlp(valid_text, "text/plain", "billing.txt", &policy);
        assert_eq!(rep.total_matches, 2);
        assert!(rep.findings.iter().all(|f| f.rule_id == "DLP-CC-LUHN"));

        // Invalid Luhn check digit must produce zero findings
        let invalid_text = b"Payment card: 4532-0151-1283-0367";
        let rep_bad = scan_bytes_dlp(invalid_text, "text/plain", "billing.txt", &policy);
        assert_eq!(rep_bad.total_matches, 0);
    }

    #[test]
    fn au_tfn_mod11_validation_and_context_rules() {
        assert!(au_tfn_valid("123456782"));
        assert!(au_tfn_valid("865414088"));
        assert!(!au_tfn_valid("123456789"));
        assert!(!au_tfn_valid("000000000"));

        let policy = DlpPolicy::preset_default();

        // Explicit 3-3-3 formatting passes without keyword
        let rep_fmt = scan_bytes_dlp(
            b"Employee ref: 123 456 782",
            "text/plain",
            "hr.txt",
            &policy,
        );
        assert_eq!(rep_fmt.total_matches, 1);
        assert_eq!(rep_fmt.findings[0].rule_id, "DLP-AU-TFN");

        // Unformatted 9 digits with contextual keyword "TFN" passes
        let rep_ctx = scan_bytes_dlp(b"ATO TFN: 865414088", "text/plain", "hr.txt", &policy);
        assert_eq!(rep_ctx.total_matches, 1);
        assert_eq!(rep_ctx.findings[0].rule_id, "DLP-AU-TFN");

        // Unformatted 9 digits WITHOUT context is ignored to avoid false positives
        let rep_no_ctx = scan_bytes_dlp(b"Invoice ID: 865414088", "text/plain", "inv.txt", &policy);
        assert_eq!(rep_no_ctx.total_matches, 0);

        // Invalid mod-11 checksum is rejected even with context and formatting
        let rep_invalid = scan_bytes_dlp(b"TFN: 123 456 789", "text/plain", "hr.txt", &policy);
        assert_eq!(rep_invalid.total_matches, 0);
    }

    #[test]
    fn au_medicare_checksum_and_context_validation() {
        assert!(au_medicare_valid("2123456701"));
        assert!(au_medicare_valid("3456789172"));
        assert!(!au_medicare_valid("2123456791"));
        assert!(!au_medicare_valid("1123456701")); // must start with 2-6

        let policy = DlpPolicy::preset_default();
        let rep_ok = scan_bytes_dlp(
            b"Patient Medicare card: 2123 45670 1",
            "text/plain",
            "patient.txt",
            &policy,
        );
        assert_eq!(rep_ok.total_matches, 1);
        assert_eq!(rep_ok.findings[0].rule_id, "DLP-AU-MEDICARE");

        // Missing "medicare" context -> no finding
        let rep_no_ctx = scan_bytes_dlp(
            b"Ticket number: 2123 45670 1",
            "text/plain",
            "ticket.txt",
            &policy,
        );
        assert_eq!(rep_no_ctx.total_matches, 0);

        // Invalid checksum -> no finding
        let rep_bad = scan_bytes_dlp(
            b"Patient Medicare card: 2123 45679 1",
            "text/plain",
            "patient.txt",
            &policy,
        );
        assert_eq!(rep_bad.total_matches, 0);
    }

    #[test]
    fn iban_mod97_and_us_ssn_validation() {
        assert!(iban_mod97_valid("GB82 WEST 1234 5698 7654 32"));
        assert!(iban_mod97_valid("DE89370400440532013000"));
        assert!(!iban_mod97_valid("GB82 WEST 1234 5698 7654 33"));

        let policy = DlpPolicy::preset_default();
        let payload = b"Wire to GB82 WEST 1234 5698 7654 32 PAID or DE89370400440532013000.\n\
                        SSN: 123-45-6789\n\
                        Invalid SSNs: 000-45-6789 666-45-6789 900-45-6789 123-00-6789 123-45-0000\n\
                        Invalid IBAN: GB82 WEST 1234 5698 7654 33\n";
        let rep = scan_bytes_dlp(payload, "text/plain", "payroll.txt", &policy);

        let iban_count: usize = rep
            .findings
            .iter()
            .filter(|f| f.rule_id == "DLP-IBAN")
            .map(|f| f.count)
            .sum();
        let ssn_count: usize = rep
            .findings
            .iter()
            .filter(|f| f.rule_id == "DLP-US-SSN")
            .map(|f| f.count)
            .sum();
        assert_eq!(iban_count, 2);
        assert_eq!(ssn_count, 1);
    }

    #[test]
    fn detects_secrets_and_enforces_masking_invariant() {
        let aws = concat!("AKIA", "IOSFODNN7EXAMPLE");
        let gh = concat!("ghp_", "1234567890abcdef1234567890abcdef1234");
        let stripe = concat!("sk_live_", "1234567890abcdefghijklmnop");
        let gcp = concat!("AIza", "SyDUMMYKEY1234567890abcdefghijklmno");
        let slack = concat!("xoxb-", "123456789012-123456789012-dummyTokenXYZ");
        let pem = concat!(
            "-----BEGIN RSA ",
            "PRIVATE KEY-----\nMIIEowIBAAKCAQEAtestBodyData\n-----END RSA ",
            "PRIVATE KEY-----"
        );
        let jwt = concat!(
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.",
            "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlRlc3QifQ.",
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        );

        let doc = format!(
            "aws={aws}\ngithub={gh}\nstripe={stripe}\ngcp={gcp}\nslack={slack}\njwt={jwt}\n{pem}\n"
        );

        let policy = DlpPolicy::preset_default();
        let rep = scan_bytes_dlp(doc.as_bytes(), "text/plain", "secrets.env", &policy);

        let rules: BTreeSet<&str> = rep.findings.iter().map(|f| f.rule_id.as_str()).collect();
        for expected in [
            "DLP-AWS-KEY",
            "DLP-GITHUB-PAT",
            "DLP-STRIPE-KEY",
            "DLP-GCP-KEY",
            "DLP-SLACK-TOKEN",
            "DLP-PEM-KEY",
            "DLP-JWT",
        ] {
            assert!(
                rules.contains(expected),
                "missing expected rule {expected}: {rules:?}"
            );
        }
        assert_eq!(rep.highest_severity, Some(DlpSeverity::Critical));

        // SECURITY INVARIANT: raw secrets MUST NEVER appear anywhere in serialized DlpReport JSON.
        let json = serde_json::to_string(&rep).unwrap();
        for secret in [
            aws,
            gh,
            stripe,
            gcp,
            slack,
            jwt,
            "MIIEowIBAAKCAQEAtestBodyData",
        ] {
            assert!(
                !json.contains(secret),
                "raw secret leaked into DlpReport JSON!"
            );
        }
    }

    #[test]
    fn ooxml_inline_redaction_preserves_valid_zip_and_removes_secret() {
        let aws = concat!("AKIA", "IOSFODNN7EXAMPLE");
        let doc_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p><w:r><w:t>Release notes &amp; credentials: {aws} and card 4532-0151-1283-0366</w:t></w:r></w:p>
  </w:body>
</w:document>"#
        );
        let content_types = br#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>"#;
        let docx = make_zip(&[
            ("[Content_Types].xml", content_types),
            ("word/document.xml", doc_xml.as_bytes()),
        ]);

        let policy = DlpPolicy::preset_redact();
        let (report, out_opt) =
            redact_bytes_dlp(&docx, "document/office/word", "report.docx", &policy);

        assert!(!report.blocked);
        assert!(report.redacted);
        assert_eq!(report.total_matches, 2);
        assert!(report
            .findings
            .iter()
            .all(|f| f.location == "word/document.xml"));

        let out_bytes = out_opt.expect("expected redacted OOXML ZIP bytes");
        let mut archive =
            ZipArchive::new(Cursor::new(&out_bytes)).expect("output must be valid ZIP");
        let mut rewritten_xml = String::new();
        archive
            .by_name("word/document.xml")
            .unwrap()
            .read_to_string(&mut rewritten_xml)
            .unwrap();

        assert!(!rewritten_xml.contains(aws), "AWS key must be removed");
        assert!(
            !rewritten_xml.contains("4532-0151-1283-0366"),
            "Credit card must be removed"
        );
        assert!(rewritten_xml.contains("[REDACTED]"));
        assert!(
            rewritten_xml.contains("&amp;"),
            "XML entity escaping must be preserved"
        );

        // Verify rewritten XML parses cleanly without errors
        let mut reader = Reader::from_str(&rewritten_xml);
        loop {
            match reader.read_event() {
                Ok(Event::Eof) => break,
                Ok(_) => {}
                Err(e) => panic!("redacted OOXML XML is invalid: {e}"),
            }
        }
    }

    #[test]
    fn strict_block_policy_returns_none() {
        let aws = concat!("AKIA", "IOSFODNN7EXAMPLE");
        let payload = format!("deploy_key = \"{aws}\"\n");
        let policy = DlpPolicy::preset_strict();

        let (report, out_opt) =
            redact_bytes_dlp(payload.as_bytes(), "text/plain", "deploy.toml", &policy);

        assert!(report.blocked);
        assert!(!report.redacted);
        assert!(out_opt.is_none());
        assert_eq!(report.total_matches, 1);
        assert_eq!(report.findings[0].action_taken, DlpAction::Block);
    }

    #[tokio::test]
    async fn proactive_dlp_service_execute_emits_masked_table_and_heuristics() {
        let svc = ProactiveDlpService::new();
        let spec = svc.spec();
        assert_eq!(spec.name, "ProactiveDlp");
        assert_eq!(spec.stage, ServiceStage::Core);
        assert_eq!(spec.heuristics.len(), 3);

        let aws = concat!("AKIA", "IOSFODNN7EXAMPLE");
        let payload =
            format!("AWS_ACCESS_KEY_ID={aws}\nTFN: 123 456 782\nINTERNAL_PROJECT=PROJ-998877\n");

        let mut policy = DlpPolicy::preset_default();
        policy.custom_rules.push(DlpCustomRule {
            id: "DLP-CUSTOM-PROJ".to_string(),
            name: "Internal Project Code".to_string(),
            pattern: r"PROJ-\d{6}".to_string(),
            category: DlpCategory::Custom,
            severity: DlpSeverity::Medium,
            action: DlpAction::Detect,
        });
        // Also ensure invalid custom regex is skipped gracefully
        policy.custom_rules.push(DlpCustomRule {
            id: "DLP-CUSTOM-BAD".to_string(),
            name: "Broken Regex".to_string(),
            pattern: r"[unclosed".to_string(),
            category: DlpCategory::Custom,
            severity: DlpSeverity::Low,
            action: DlpAction::Detect,
        });

        let mut params = BTreeMap::new();
        params.insert("policy".to_string(), serde_json::to_value(&policy).unwrap());

        let req = make_request("leak.txt", payload.into_bytes(), params);
        let out = svc.execute(&req).await.unwrap();

        assert_eq!(out.sections.len(), 1);
        let main = &out.sections[0];
        assert_eq!(main.body_format, BodyFormat::Table);
        assert_eq!(out.total_score(), 450 + 300 + 200);

        let cats = main
            .tags
            .get("dlp.category")
            .expect("expected dlp.category tags");
        assert!(cats.contains(&"secret".to_string()));
        assert!(cats.contains(&"government_id".to_string()));
        assert!(cats.contains(&"custom".to_string()));

        let rules = main
            .tags
            .get("dlp.rule_id")
            .expect("expected dlp.rule_id tags");
        assert!(rules.contains(&"DLP-AWS-KEY".to_string()));
        assert!(rules.contains(&"DLP-AU-TFN".to_string()));
        assert!(rules.contains(&"DLP-CUSTOM-PROJ".to_string()));

        // Verify raw secret never appears anywhere in serialized ServiceOutput
        let serialized = serde_json::to_string(&out).unwrap();
        assert!(
            !serialized.contains(aws),
            "raw secret leaked in ServiceOutput"
        );
        assert!(
            !serialized.contains("123 456 782"),
            "raw TFN leaked in ServiceOutput"
        );
        assert!(
            !serialized.contains("PROJ-998877"),
            "raw custom match leaked in ServiceOutput"
        );
    }

    #[test]
    fn utf16le_redaction_and_pdf_fallback_scanning() {
        let aws = concat!("AKIA", "IOSFODNN7EXAMPLE");

        // 1. UTF-16LE with BOM inline redaction preserves UTF-16LE BOM encoding
        let text = format!("key={aws}\n");
        let mut utf16_bytes = vec![0xFFu8, 0xFEu8];
        for u in text.encode_utf16() {
            utf16_bytes.extend_from_slice(&u.to_le_bytes());
        }
        let policy = DlpPolicy::preset_redact();
        let (rep, out_opt) = redact_bytes_dlp(&utf16_bytes, "text/plain", "config.txt", &policy);
        assert!(rep.redacted);
        assert_eq!(rep.total_matches, 1);
        let out_bytes = out_opt.unwrap();
        assert!(out_bytes.starts_with(&[0xFF, 0xFE]));
        let (decoded, enc) = decode_text_with_encoding(&out_bytes);
        assert_eq!(enc, TextEncoding::Utf16LeBom);
        assert!(!decoded.contains(aws));
        assert!(decoded.contains("[REDACTED]"));

        // 2. PDF scan extracts sensitive token under "pdf:text"
        let pdf = format!(
            "%PDF-1.4\n1 0 obj\n<< /Length 44 >>\nstream\nBT (Secret: {aws}) Tj ET\nendstream\nendobj\n%%EOF"
        );
        let rep_pdf = scan_bytes_dlp(
            pdf.as_bytes(),
            "document/pdf",
            "statement.pdf",
            &DlpPolicy::preset_default(),
        );
        assert_eq!(rep_pdf.total_matches, 1);
        assert_eq!(rep_pdf.findings[0].rule_id, "DLP-AWS-KEY");
        assert_eq!(rep_pdf.findings[0].location, "pdf:text");
    }
}
