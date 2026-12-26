use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read, Write};
use std::ops::Range;
use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use gantry_identify::{identify_bytes_with_name, open_zip_validated};
use gantry_models::{ServiceParamType, ServiceSpec, ServiceStage};
use quick_xml::events::{BytesCData, BytesRef, BytesStart, BytesText, Event};
use quick_xml::{Reader, Writer, XmlVersion};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::cdr::recording_notes;
use crate::cdr::{extract_mime_parts, MimePartKind};
use crate::data_uri::data_uris;
use crate::drawings::read_drawing;
use crate::embedded::rtf_objects;
use crate::embedded::EmbeddedFile;
use crate::extract::Packed;
use crate::extract::{holds_encrypted_text, unpack_compressed};
use crate::office_text::{
    letter_by_number, sheet_page_headers, whole_card_lines, without_hidden_runs,
};
use crate::ole2_text::{read_ole2, wide_runs};
use crate::pdf_extras::{attached_files, pdf_attachments};
use crate::pdf_text::pdf_shown_text;
use crate::picture_text;
use crate::qr_codes;
use crate::sdk::{
    heuristic_def, param_def, section_heuristic, service_spec, GantryService, ResultBuilder,
    SectionBuilder, ServiceOutput, ServiceRequest,
};
use crate::visible_text::{
    displayed_text, message_in_invisible_characters, with_plain_letters,
    without_invisible_characters,
};
use crate::xlsb;
use crate::xml_text::check_xml_part;

const SERVICE_NAME: &str = "ProactiveDlp";
const SERVICE_VERSION: &str = "0.1.0";

/// How many archives or emails deep DLP looks inside a file.
const MAX_NESTING: usize = 5;
const MAX_ZIP_ENTRIES: usize = 512;
const MAX_ZIP_TOTAL_BYTES: usize = 16 * 1024 * 1024;
/// Most bytes unpacked from files inside one file, however deeply they are nested.
const MAX_NESTED_BYTES: usize = 64 * 1024 * 1024;
const MAX_ZIP_PASSTHROUGH_ENTRY_BYTES: usize = 32 * 1024 * 1024;
const MAX_ZIP_TOTAL_PASSTHROUGH_BYTES: usize = 64 * 1024 * 1024;
const MAX_PDF_INPUT_BYTES: usize = 32 * 1024 * 1024;
const MAX_PDF_PAGES: usize = 500;
const MAX_PDF_TEXT_BYTES: usize = 8 * 1024 * 1024;
const MAX_PDF_STREAMS: usize = 256;
const MAX_PDF_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;
const MAX_CUSTOM_RULES: usize = 64;
const MAX_CUSTOM_PATTERN_BYTES: usize = 4096;
const MAX_CUSTOM_REGEX_SIZE: usize = 2 * 1024 * 1024;
const MAX_REDACTION_MARKER_BYTES: usize = 128;
const MAX_REDACTED_OUTPUT_BYTES: usize = 32 * 1024 * 1024;
const MAX_SPAN_MATCHES_PER_SCAN: usize = 8192;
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
                .take(MAX_CUSTOM_RULES)
                .any(|r| r.action == DlpAction::Redact)
    }

    /// Whether any built-in category or custom rule enforces blocking or redaction (fail-closed mode).
    fn is_enforcing(&self) -> bool {
        matches!(self.secrets_action, DlpAction::Block | DlpAction::Redact)
            || matches!(self.financial_action, DlpAction::Block | DlpAction::Redact)
            || matches!(self.gov_id_action, DlpAction::Block | DlpAction::Redact)
            || matches!(self.pii_action, DlpAction::Block | DlpAction::Redact)
            || self
                .custom_rules
                .iter()
                .take(MAX_CUSTOM_RULES)
                .any(|r| matches!(r.action, DlpAction::Block | DlpAction::Redact))
    }

    /// Bounded redaction marker preventing multi-GiB output expansion DoS.
    fn bounded_redaction_marker(&self) -> &str {
        let m = self.redaction_marker.as_str();
        if m.is_empty() {
            return "[REDACTED]";
        }
        if m.len() <= MAX_REDACTION_MARKER_BYTES {
            return m;
        }
        let end = prev_char_boundary(m, MAX_REDACTION_MARKER_BYTES);
        if end == 0 {
            "[REDACTED]"
        } else {
            &m[..end]
        }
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
    #[serde(default)]
    pub truncated: bool,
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
            truncated: false,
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

/// Validate an 11-digit Australian Business Number (ABN) using official ATO weights
/// `[10, 1, 3, 5, 7, 9, 11, 13, 15, 17, 19]` after subtracting 1 from the first digit, mod 89 == 0.
pub fn au_abn_valid(digits: &str) -> bool {
    const WEIGHTS: [u32; 11] = [10, 1, 3, 5, 7, 9, 11, 13, 15, 17, 19];
    let bytes = digits.as_bytes();
    if bytes.len() != 11 || !bytes.iter().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if bytes[0] == b'0' {
        return false;
    }
    let first = bytes[0];
    if bytes.iter().all(|&b| b == first) {
        return false;
    }
    let mut sum: u32 = ((bytes[0] - b'0') as u32 - 1) * WEIGHTS[0];
    for (&b, &w) in bytes[1..].iter().zip(WEIGHTS[1..].iter()) {
        sum += ((b - b'0') as u32) * w;
    }
    sum.is_multiple_of(89)
}

/// Validate a 9-digit Australian Company Number (ACN) using official ASIC weights
/// `[8, 7, 6, 5, 4, 3, 2, 1]` on the first 8 digits: `(10 - (sum % 10)) % 10 == 9th digit`.
pub fn au_acn_valid(digits: &str) -> bool {
    const WEIGHTS: [u32; 8] = [8, 7, 6, 5, 4, 3, 2, 1];
    let bytes = digits.as_bytes();
    if bytes.len() != 9 || !bytes.iter().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let first = bytes[0];
    if bytes.iter().all(|&b| b == first) {
        return false;
    }
    let sum: u32 = bytes[..8]
        .iter()
        .zip(WEIGHTS.iter())
        .map(|(&b, &w)| ((b - b'0') as u32) * w)
        .sum();
    let expected = (10 - (sum % 10)) % 10;
    expected == (bytes[8] - b'0') as u32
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
        "FK" => Some(18),
        "HN" => Some(28),
        // Not in the registry, but used by banks.
        "AO" | "CV" | "GW" | "MZ" => Some(25),
        "DZ" | "IR" => Some(26),
        "CF" | "CG" | "CM" | "GA" | "GQ" | "KM" | "MG" | "TD" => Some(27),
        "BF" | "BJ" | "CI" | "MA" | "ML" | "NE" | "SN" | "TG" => Some(28),
        _ => None,
    }
}

/// Whether the digits at `start` are the decimals of a number, such as `0.3411123412341234`.
fn is_after_decimal_point(text: &str, start: usize) -> bool {
    let before = &text.as_bytes()[..start];
    matches!(before, [.., digit, b'.'] if digit.is_ascii_digit())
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

    // Without this, one long hexadecimal number in a few hundred is an account in a country that
    // does not exist.
    if known_iban_length(&cleaned[..2]) != Some(bytes.len()) {
        return false;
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
    pem_line: Regex,
    jwt: Regex,
    // Financial
    credit_card: Regex,
    iban: Regex,
    au_abn: Regex,
    au_acn: Regex,
    au_bsb: Regex,
    // Government IDs
    au_tfn: Regex,
    au_medicare: Regex,
    au_passport: Regex,
    us_ssn: Regex,
    // Generic PII
    email: Regex,
    phone: Regex,
}

/// Private keys in PEM format, each up to its END line, and whether it has one. One pass, because a
/// search for the end from every BEGIN line takes minutes in a file that has nothing but those.
fn private_keys(text: &str, line: &Regex) -> Vec<(std::ops::Range<usize>, bool)> {
    let mut keys = Vec::new();
    // BEGIN lines that no END line has followed yet.
    let mut open: Vec<std::ops::Range<usize>> = Vec::new();
    for found in line.find_iter(text) {
        if found.as_str().starts_with("-----BEGIN") {
            open.push(found.range());
        } else if let Some(first) = open.first() {
            keys.push((first.start..found.end(), true));
            open.clear();
        }
    }
    keys.extend(open.into_iter().map(|begin| (begin, false)));
    keys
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
        pem_line: Regex::new(
            r"-----(?:BEGIN|END) (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----",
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
        au_abn: Regex::new(r"[1-9]\d[ -]?\d{3}[ -]?\d{3}[ -]?\d{3}").unwrap(),
        au_acn: Regex::new(r"\d{3}[ -]\d{3}[ -]\d{3}|\d{9}").unwrap(),
        au_bsb: Regex::new(r"\d{3}[ -]\d{3}").unwrap(),
        au_tfn: Regex::new(r"\d{3} \d{3} \d{3}|\d{3}-\d{3}-\d{3}|\d{9}").unwrap(),
        au_medicare: Regex::new(r"[2-6]\d{3}[ -]?\d{5}[ -]?\d").unwrap(),
        au_passport: Regex::new(r"(?:PA|PB|PC|PD|PE|RA|RB|N|E|M|L|D|C|R)[0-9]{7}").unwrap(),
        us_ssn: Regex::new(r"\d{3}-\d{2}-\d{4}").unwrap(),
        email: Regex::new(r"(?-u:\b)[A-Za-z0-9._%+-]{2,64}@[A-Za-z0-9.-]{2,128}\.[A-Za-z]{2,10}(?-u:\b)")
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
    for rule in policy.custom_rules.iter().take(MAX_CUSTOM_RULES) {
        if rule.action == DlpAction::Allow {
            continue;
        }
        match rule.compile() {
            Ok(regex) => compiled.push(CompiledCustomRule { rule, regex }),
            Err(why) => tracing::warn!(rule = %rule.name, "a DLP rule is not used: {why}"),
        }
    }
    compiled
}

impl DlpCustomRule {
    fn compile(&self) -> Result<Regex, String> {
        if self.pattern.trim().is_empty() {
            return Err("it has no pattern".to_string());
        }
        if self.pattern.len() > MAX_CUSTOM_PATTERN_BYTES {
            return Err(format!(
                "its pattern is longer than {MAX_CUSTOM_PATTERN_BYTES} bytes"
            ));
        }
        let built = RegexBuilder::new(&self.pattern)
            .size_limit(MAX_CUSTOM_REGEX_SIZE)
            .build();
        match built {
            Ok(regex) => Ok(regex),
            // The first line says only that there is an error, and the last one which.
            Err(regex::Error::Syntax(text)) => {
                let why = text.lines().last().unwrap_or_default();
                Err(format!(
                    "its pattern is wrong ({})",
                    why.trim_start_matches("error: ")
                ))
            }
            Err(_) => Err("its pattern is too complicated".to_string()),
        }
    }
}

impl DlpPolicy {
    /// The first custom rule that cannot be used, and why. It would find nothing, whatever the policy
    /// promises. With `enforced_only`, rules that only report are not looked at.
    pub fn unusable_rule(&self, enforced_only: bool) -> Option<String> {
        let is_enforced = |rule: &&DlpCustomRule| {
            let enforces = matches!(rule.action, DlpAction::Block | DlpAction::Redact);
            enforces || !enforced_only
        };
        for (index, rule) in self.custom_rules.iter().enumerate() {
            if !is_enforced(&rule) {
                continue;
            }
            let why = match rule.compile() {
                _ if index >= MAX_CUSTOM_RULES => {
                    format!("only the first {MAX_CUSTOM_RULES} rules are used")
                }
                Err(why) => why,
                Ok(_) => continue,
            };
            return Some(format!("the rule '{}' cannot be used: {why}", rule.name));
        }
        None
    }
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

fn digits_of(s: &str) -> String {
    s.chars().filter(char::is_ascii_digit).collect()
}

/// Matches that pass `accept`. After a rejected match the search resumes one character later, not
/// after its end: in `1990 123 456 782` the pattern first takes `990 123 456`, which must not hide
/// the real number that starts inside it.
fn find_accepted<'t>(
    re: &Regex,
    text: &'t str,
    accept: impl Fn(&regex::Match<'t>) -> bool,
) -> Vec<regex::Match<'t>> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while let Some(m) = re.find_at(text, at) {
        if accept(&m) {
            at = m.end().max(m.start() + 1);
            out.push(m);
            if out.len() > MAX_SPAN_MATCHES_PER_SCAN {
                break;
            }
        } else {
            at = next_char_boundary(text, m.start() + 1);
        }
        if at > text.len() {
            break;
        }
    }
    out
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

/// Whether this is in the middle of many numbers, as in a table of figures or the outline of a
/// drawing. One in eleven of any three groups of three digits passes for a TFN.
fn is_in_row_of_numbers(text: &str, start: usize, end: usize) -> bool {
    const MANY: usize = 5;
    // Outlines have a letter between some of them.
    let is_number = |word: &&str| {
        let letters = word
            .bytes()
            .filter(|b| !b".,-".contains(b) && !b.is_ascii_digit());
        letters.count() <= 1 && word.bytes().any(|b| b.is_ascii_digit())
    };
    // Room for that many numbers. Looking any further would take long in a file full of matches.
    const NEAR: usize = 80;
    let before = &text[prev_char_boundary(text, start.saturating_sub(NEAR))..start];
    let after = &text[end..next_char_boundary(text, (end + NEAR).min(text.len()))];
    let before = before.rsplit(['\n', '\t']).next().unwrap_or_default();
    let after = after.split(['\n', '\t']).next().unwrap_or_default();
    let before = before.strip_suffix(' ').unwrap_or_default();
    let after = after.strip_prefix(' ').unwrap_or_default();
    let numbers = before.rsplit(' ').take_while(is_number).take(MANY).count()
        + after.split(' ').take_while(is_number).take(MANY).count();
    numbers >= MANY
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

fn has_abn_context(prefix_context: &str, text: &str, start: usize, end: usize) -> bool {
    let ctx = build_context_window(prefix_context, text, start, end);
    contains_keyword_word(&ctx, "abn")
        || ctx.contains("business number")
        || ctx.contains("australian business")
}

fn has_acn_context(prefix_context: &str, text: &str, start: usize, end: usize) -> bool {
    let ctx = build_context_window(prefix_context, text, start, end);
    contains_keyword_word(&ctx, "acn")
        || contains_keyword_word(&ctx, "arbn")
        || contains_keyword_word(&ctx, "asic")
        || ctx.contains("company number")
}

fn has_bsb_context(prefix_context: &str, text: &str, start: usize, end: usize) -> bool {
    let ctx = build_context_window(prefix_context, text, start, end);
    contains_keyword_word(&ctx, "bsb")
        || contains_keyword_word(&ctx, "eft")
        || ctx.contains("bank state branch")
        || ctx.contains("direct debit")
        || ctx.contains("bank account")
}

fn has_passport_context(prefix_context: &str, text: &str, start: usize, end: usize) -> bool {
    let ctx = build_context_window(prefix_context, text, start, end);
    ctx.contains("passport")
        || ctx.contains("travel document")
        || contains_keyword_word(&ctx, "dfat")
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
) -> (Vec<SpanMatch>, bool) {
    if !policy.enabled || text.is_empty() {
        return (Vec::new(), false);
    }

    let pat = patterns();
    let mut raw_matches: Vec<SpanMatch> = Vec::new();
    let mut cap_reached = false;

    macro_rules! push_span {
        ($span:expr) => {
            if raw_matches.len() >= MAX_SPAN_MATCHES_PER_SCAN {
                cap_reached = true;
                break;
            }
            raw_matches.push($span);
        };
    }

    // 1. Secrets (priority 5 — high-precision prefixes, zero context required)
    if !cap_reached && policy.secrets_action != DlpAction::Allow {
        let action = policy.secrets_action;

        for (key, is_whole) in private_keys(text, &pat.pem_line) {
            // Without an END line the key body lies outside this match (Word stores one line per
            // paragraph), so redacting would release it. Block instead.
            let action = if action == DlpAction::Redact && !is_whole {
                DlpAction::Block
            } else {
                action
            };
            push_span!(SpanMatch {
                start: key.start,
                end: key.end,
                rule_id: "DLP-PEM-KEY".to_string(),
                rule_name: "PEM Private Key".to_string(),
                category: DlpCategory::Secret,
                severity: DlpSeverity::Critical,
                action,
                masked_match: mask_sensitive_value(&text[key.clone()]),
                priority: 5,
            });
        }

        if !cap_reached {
            for m in pat.aws_key.find_iter(text) {
                if is_alnum_boundary(text, m.start(), m.end()) {
                    push_span!(SpanMatch {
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
        }

        if !cap_reached {
            for m in pat.github_pat.find_iter(text) {
                if is_token_boundary(text, m.start(), m.end(), b"_") {
                    push_span!(SpanMatch {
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
        }

        if !cap_reached {
            for m in pat.stripe_key.find_iter(text) {
                if is_token_boundary(text, m.start(), m.end(), b"_") {
                    push_span!(SpanMatch {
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
        }

        if !cap_reached {
            for m in pat.gcp_key.find_iter(text) {
                if is_token_boundary(text, m.start(), m.end(), b"_-") {
                    push_span!(SpanMatch {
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
        }

        if !cap_reached {
            for m in pat.slack_token.find_iter(text) {
                if is_token_boundary(text, m.start(), m.end(), b"-") {
                    push_span!(SpanMatch {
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
        }

        if !cap_reached {
            for m in pat.jwt.find_iter(text) {
                if is_token_boundary(text, m.start(), m.end(), b"_.-") {
                    push_span!(SpanMatch {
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
    }

    // 2. Financial (priority 4 — checksum validated)
    if !cap_reached && policy.financial_action != DlpAction::Allow {
        let action = policy.financial_action;

        for m in find_accepted(&pat.credit_card, text, |m| {
            is_alnum_boundary(text, m.start(), m.end())
                && !is_after_decimal_point(text, m.start())
                && luhn_valid(&digits_of(m.as_str()))
        }) {
            if !is_alnum_boundary(text, m.start(), m.end()) {
                continue;
            }
            let digits: String = m.as_str().chars().filter(|c| c.is_ascii_digit()).collect();
            if luhn_valid(&digits) {
                push_span!(SpanMatch {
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

        if !cap_reached {
            for m in pat.iban.find_iter(text) {
                if !is_alnum_boundary(text, m.start(), m.end()) {
                    continue;
                }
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
                        push_span!(SpanMatch {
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

        if !cap_reached {
            for m in find_accepted(&pat.au_abn, text, |m| {
                is_alnum_boundary(text, m.start(), m.end()) && au_abn_valid(&digits_of(m.as_str()))
            }) {
                if !is_alnum_boundary(text, m.start(), m.end()) {
                    continue;
                }
                if !has_abn_context(prefix_context, text, m.start(), m.end()) {
                    continue;
                }
                let digits: String = m.as_str().chars().filter(|c| c.is_ascii_digit()).collect();
                if au_abn_valid(&digits) {
                    push_span!(SpanMatch {
                        start: m.start(),
                        end: m.end(),
                        rule_id: "DLP-AU-ABN".to_string(),
                        rule_name: "Australian Business Number (ABN)".to_string(),
                        category: DlpCategory::Financial,
                        severity: DlpSeverity::Medium,
                        action,
                        masked_match: mask_sensitive_value(m.as_str()),
                        priority: 4,
                    });
                }
            }
        }

        if !cap_reached {
            for m in find_accepted(&pat.au_acn, text, |m| {
                is_token_boundary(text, m.start(), m.end(), b"-")
                    && au_acn_valid(&digits_of(m.as_str()))
            }) {
                if !is_token_boundary(text, m.start(), m.end(), b"-") {
                    continue;
                }
                if !has_acn_context(prefix_context, text, m.start(), m.end()) {
                    continue;
                }
                let digits: String = m.as_str().chars().filter(|c| c.is_ascii_digit()).collect();
                if au_acn_valid(&digits) {
                    push_span!(SpanMatch {
                        start: m.start(),
                        end: m.end(),
                        rule_id: "DLP-AU-ACN".to_string(),
                        rule_name: "Australian Company Number (ACN)".to_string(),
                        category: DlpCategory::Financial,
                        severity: DlpSeverity::Medium,
                        action,
                        masked_match: mask_sensitive_value(m.as_str()),
                        priority: 4,
                    });
                }
            }
        }

        if !cap_reached {
            for m in pat.au_bsb.find_iter(text) {
                if !is_token_boundary(text, m.start(), m.end(), b"-") {
                    continue;
                }
                // Never match a 6-digit slice embedded inside a longer space-grouped number
                // (e.g. an 11-digit ABN `51 824 753 557` or 9-digit TFN/ACN `004 085 616`).
                if m.as_str().contains(' ') {
                    let prev_digit_group = m.start() >= 2
                        && text.as_bytes()[m.start() - 1] == b' '
                        && text.as_bytes()[m.start() - 2].is_ascii_digit();
                    let next_digit_group = m.end() + 2 <= text.len()
                        && text.as_bytes()[m.end()] == b' '
                        && text.as_bytes()[m.end() + 1].is_ascii_digit();
                    if prev_digit_group || next_digit_group {
                        continue;
                    }
                }
                if !has_bsb_context(prefix_context, text, m.start(), m.end()) {
                    continue;
                }
                let digits: String = m.as_str().chars().filter(|c| c.is_ascii_digit()).collect();
                if digits.len() == 6 && !digits.starts_with("00") {
                    push_span!(SpanMatch {
                        start: m.start(),
                        end: m.end(),
                        rule_id: "DLP-AU-BSB".to_string(),
                        rule_name: "Australian Bank-State-Branch (BSB)".to_string(),
                        category: DlpCategory::Financial,
                        severity: DlpSeverity::Medium,
                        action,
                        masked_match: mask_sensitive_value(m.as_str()),
                        priority: 4,
                    });
                }
            }
        }
    }

    // 3. Government IDs (priority 3 — checksum + contextual validation)
    if !cap_reached && policy.gov_id_action != DlpAction::Allow {
        let action = policy.gov_id_action;

        for m in find_accepted(&pat.au_medicare, text, |m| {
            is_alnum_boundary(text, m.start(), m.end()) && au_medicare_valid(&digits_of(m.as_str()))
        }) {
            if !is_alnum_boundary(text, m.start(), m.end()) {
                continue;
            }
            if !has_medicare_context(prefix_context, text, m.start(), m.end()) {
                continue;
            }
            let digits: String = m.as_str().chars().filter(|c| c.is_ascii_digit()).collect();
            if au_medicare_valid(&digits) {
                push_span!(SpanMatch {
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

        if !cap_reached {
            for m in pat.us_ssn.find_iter(text) {
                if !is_token_boundary(text, m.start(), m.end(), b"-") {
                    continue;
                }
                let s = m.as_str();
                let area: u16 = s[0..3].parse().unwrap_or(0);
                let group: u16 = s[4..6].parse().unwrap_or(0);
                let serial: u16 = s[7..11].parse().unwrap_or(0);
                if us_ssn_valid(area, group, serial) {
                    push_span!(SpanMatch {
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
        }

        if !cap_reached {
            for m in find_accepted(&pat.au_tfn, text, |m| {
                is_token_boundary(text, m.start(), m.end(), b"-")
                    && au_tfn_valid(&digits_of(m.as_str()))
            }) {
                if !is_token_boundary(text, m.start(), m.end(), b"-") {
                    continue;
                }
                let s = m.as_str();
                let explicit_formatting = (s.contains(' ') || s.contains('-'))
                    && !is_in_row_of_numbers(text, m.start(), m.end());
                if !explicit_formatting
                    && !has_tfn_context(prefix_context, text, m.start(), m.end())
                {
                    continue;
                }
                let digits: String = s.chars().filter(|c| c.is_ascii_digit()).collect();
                if au_tfn_valid(&digits) {
                    push_span!(SpanMatch {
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

        if !cap_reached {
            for m in pat.au_passport.find_iter(text) {
                if !is_alnum_boundary(text, m.start(), m.end()) {
                    continue;
                }
                if !has_passport_context(prefix_context, text, m.start(), m.end()) {
                    continue;
                }
                push_span!(SpanMatch {
                    start: m.start(),
                    end: m.end(),
                    rule_id: "DLP-AU-PASSPORT".to_string(),
                    rule_name: "Australian Passport Number".to_string(),
                    category: DlpCategory::GovernmentId,
                    severity: DlpSeverity::High,
                    action,
                    masked_match: mask_sensitive_value(m.as_str()),
                    priority: 3,
                });
            }
        }
    }

    // 4. Custom regex rules (priority 2)
    if !cap_reached {
        for cr in custom_rules {
            if cap_reached {
                break;
            }
            for m in cr.regex.find_iter(text) {
                if m.start() == m.end() {
                    continue;
                }
                push_span!(SpanMatch {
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
    }

    // 5. Generic PII (priority 1 — disabled in default policy to avoid noise)
    if !cap_reached && policy.pii_action != DlpAction::Allow {
        let action = policy.pii_action;

        for m in pat.email.find_iter(text) {
            push_span!(SpanMatch {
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

        if !cap_reached {
            for m in pat.phone.find_iter(text) {
                if !is_alnum_boundary(text, m.start(), m.end()) {
                    continue;
                }
                let digit_count = m.as_str().bytes().filter(|b| b.is_ascii_digit()).count();
                if (9..=15).contains(&digit_count) {
                    push_span!(SpanMatch {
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
    }

    (resolve_overlaps(raw_matches), cap_reached)
}

/// Resolve overlapping span matches in O(N log N) time using a `BTreeMap` of disjoint intervals,
/// preferring higher priority, then longer span, then earlier offset.
/// Returns strictly disjoint matches sorted in ascending `start` order.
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

    // Disjoint accepted intervals keyed by `start -> end`.
    let mut intervals: BTreeMap<usize, usize> = BTreeMap::new();
    let mut accepted: Vec<SpanMatch> = Vec::with_capacity(matches.len());

    for candidate in matches {
        if candidate.start >= candidate.end {
            continue;
        }
        let overlaps_prev = intervals
            .range(..=candidate.start)
            .next_back()
            .is_some_and(|(_, &prev_end)| prev_end > candidate.start);
        if overlaps_prev {
            continue;
        }
        let overlaps_next = intervals
            .range(candidate.start..)
            .next()
            .is_some_and(|(&next_start, _)| next_start < candidate.end);
        if overlaps_next {
            continue;
        }
        intervals.insert(candidate.start, candidate.end);
        accepted.push(candidate);
    }

    accepted.sort_by_key(|m| m.start);
    accepted
}

/// Apply inline redactions with strict output-size bounds.
/// Returns `(redacted_text, changed, overflowed)`.
fn apply_redactions(text: &str, matches: &[SpanMatch], marker: &str) -> (String, bool, bool) {
    let bounded_marker = if marker.is_empty() {
        "[REDACTED]"
    } else if marker.len() <= MAX_REDACTION_MARKER_BYTES {
        marker
    } else {
        let end = prev_char_boundary(marker, MAX_REDACTION_MARKER_BYTES);
        if end == 0 {
            "[REDACTED]"
        } else {
            &marker[..end]
        }
    };

    let mut out = String::with_capacity(text.len().min(MAX_REDACTED_OUTPUT_BYTES));
    let mut cursor = 0usize;
    let mut changed = false;

    for m in matches {
        if m.action != DlpAction::Redact {
            continue;
        }
        if m.start < cursor || m.end > text.len() || m.start > m.end {
            continue;
        }
        let seg_len = m.start - cursor;
        if out
            .len()
            .saturating_add(seg_len)
            .saturating_add(bounded_marker.len())
            > MAX_REDACTED_OUTPUT_BYTES
        {
            return (String::new(), false, true);
        }
        out.push_str(&text[cursor..m.start]);
        out.push_str(bounded_marker);
        cursor = m.end;
        changed = true;
    }

    if !changed {
        return (String::new(), false, false);
    }
    let tail_len = text.len().saturating_sub(cursor);
    if out.len().saturating_add(tail_len) > MAX_REDACTED_OUTPUT_BYTES {
        return (String::new(), false, true);
    }
    out.push_str(&text[cursor..]);
    (out, true, false)
}

// ============================================================================
// Finding Aggregator
// ============================================================================

struct FindingCollector {
    policy_name: String,
    blocked: bool,
    redacted: bool,
    truncated: bool,
    has_redact_finding: bool,
    /// What is left of `MAX_NESTED_BYTES`.
    unpack_budget: usize,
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
            truncated: false,
            has_redact_finding: false,
            unpack_budget: MAX_NESTED_BYTES,
            by_key: BTreeMap::new(),
            bucket_counts: BTreeMap::new(),
        }
    }

    /// The most one nested container may still unpack to.
    fn unpack_allowance(&self) -> usize {
        self.unpack_budget.min(MAX_ZIP_TOTAL_BYTES)
    }

    fn spend(&mut self, bytes: usize) {
        self.unpack_budget = self.unpack_budget.saturating_sub(bytes);
    }

    /// Record an inspection limit, malformed container, or unredactable sensitive artifact.
    /// When `enforcing` is true (policy uses Block or Redact), fails closed by setting `blocked = true`
    /// and adding an explicit `DLP-INSPECTION-LIMIT` finding.
    fn record_inspection_failure(&mut self, location: &str, reason: &str, enforcing: bool) {
        self.truncated = true;
        if !enforcing {
            return;
        }
        self.blocked = true;
        let masked = reason.chars().take(120).collect::<String>();
        let key = (
            "DLP-INSPECTION-LIMIT".to_string(),
            location.to_string(),
            masked.clone(),
        );
        if let Some(existing) = self.by_key.get_mut(&key) {
            existing.count += 1;
            existing.action_taken = DlpAction::Block;
        } else {
            self.by_key.insert(
                key,
                DlpFinding {
                    rule_id: "DLP-INSPECTION-LIMIT".to_string(),
                    rule_name: "DLP Inspection Limit / Fail-Closed Block".to_string(),
                    category: DlpCategory::Custom,
                    severity: DlpSeverity::High,
                    action_taken: DlpAction::Block,
                    location: location.to_string(),
                    masked_match: masked,
                    count: 1,
                },
            );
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
            if sp.action == DlpAction::Redact {
                self.has_redact_finding = true;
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
            truncated: self.truncated,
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
    Utf16Le,
    Utf16Be,
}

/// Decode UTF-16 text, or `None` if the data is not UTF-16.
pub(crate) fn utf16_to_utf8(data: &[u8]) -> Option<String> {
    match decode_text_with_encoding(data) {
        (_, TextEncoding::Utf8 | TextEncoding::Utf8Bom) => None,
        (text, _) => Some(text),
    }
}

fn detect_bomless_utf16(data: &[u8]) -> Option<TextEncoding> {
    if data.len() < 8 || !data.len().is_multiple_of(2) {
        return None;
    }
    let sample_len = data.len().min(4096) & !1;
    let pairs = sample_len / 2;
    if pairs < 4 {
        return None;
    }
    let mut even_nul = 0usize;
    let mut odd_nul = 0usize;
    let mut even_ascii = 0usize;
    let mut odd_ascii = 0usize;

    for chunk in data[..sample_len].as_chunks::<2>().0 {
        let b0 = chunk[0];
        let b1 = chunk[1];
        if b0 == 0 {
            even_nul += 1;
        }
        if b1 == 0 {
            odd_nul += 1;
        }
        if (0x20..=0x7E).contains(&b0) || matches!(b0, b'\n' | b'\r' | b'\t') {
            even_ascii += 1;
        }
        if (0x20..=0x7E).contains(&b1) || matches!(b1, b'\n' | b'\r' | b'\t') {
            odd_ascii += 1;
        }
    }

    if odd_nul * 10 >= pairs * 7 && even_nul == 0 && even_ascii * 10 >= pairs * 7 {
        Some(TextEncoding::Utf16Le)
    } else if even_nul * 10 >= pairs * 7 && odd_nul == 0 && odd_ascii * 10 >= pairs * 7 {
        Some(TextEncoding::Utf16Be)
    } else {
        None
    }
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
    } else if let Some(enc) = detect_bomless_utf16(data) {
        let units: Vec<u16> = data
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| match enc {
                TextEncoding::Utf16Le => u16::from_le_bytes(*c),
                _ => u16::from_be_bytes(*c),
            })
            .collect();
        (String::from_utf16_lossy(&units), enc)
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
        TextEncoding::Utf16Le => {
            let mut out = Vec::with_capacity(text.len() * 2);
            for u in text.encode_utf16() {
                out.extend_from_slice(&u.to_le_bytes());
            }
            out
        }
        TextEncoding::Utf16Be => {
            let mut out = Vec::with_capacity(text.len() * 2);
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
    crate::cdr::looks_like_zip(bytes)
}

fn is_zip_container(bytes: &[u8], file_type: &str) -> bool {
    // Legacy Office files share their type names with the ZIP-based formats.
    if read_ole2(bytes, 0).is_some() {
        return false;
    }
    if looks_like_zip(bytes) {
        return true;
    }
    let ft = file_type.to_ascii_lowercase();
    matches!(
        ft.as_str(),
        "archive/zip"
            | "archive/jar"
            | "archive/apk"
            | "document/office/word"
            | "document/office/excel"
            | "document/office/powerpoint"
            | "document/odt/text"
            | "document/odt/spreadsheet"
            | "document/odt/presentation"
    )
}

fn find_pdf_header(bytes: &[u8]) -> Option<usize> {
    let limit = bytes.len().min(1024);
    bytes[..limit].windows(5).position(|w| w == b"%PDF-")
}

fn looks_like_pdf(bytes: &[u8], file_type: &str, filename: &str) -> bool {
    let ft = file_type.to_ascii_lowercase();
    if ft.starts_with("document/pdf") || filename.to_ascii_lowercase().ends_with(".pdf") {
        return true;
    }
    if ft.starts_with("code/") || ft.starts_with("text/") {
        return false;
    }
    find_pdf_header(bytes).is_some()
}

fn is_text_format(bytes: &[u8], file_type: &str, filename: &str) -> bool {
    if bytes.starts_with(&[0xFF, 0xFE])
        || bytes.starts_with(&[0xFE, 0xFF])
        || bytes.starts_with(&[0xEF, 0xBB, 0xBF])
        || bytes.starts_with(b"{\\rtf")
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

    // Valid UTF-8 without NUL bytes or BOM-less UTF-16LE/BE is safely treatable as text.
    (!bytes.contains(&0) && std::str::from_utf8(bytes).is_ok())
        || detect_bomless_utf16(bytes).is_some()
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

struct PdfExtraction {
    text: String,
    /// Page and watermark text with words that were drawn in pieces put back together.
    joined: String,
    attachments: Vec<EmbeddedFile>,
    truncated: bool,
    reason: Option<String>,
}

fn collect_pdf_object_strings(
    obj: &lopdf::Object,
    depth: usize,
    out: &mut String,
    budget: &mut usize,
    visited: &mut usize,
) {
    if depth > 8 || *budget == 0 || *visited >= 4096 {
        return;
    }
    *visited += 1;
    match obj {
        lopdf::Object::String(bytes, _) => {
            if bytes.is_empty() {
                return;
            }
            let (decoded, _) = decode_text_with_encoding(bytes);
            let trimmed = decoded.trim();
            if trimmed.len() >= 4 {
                let take = prev_char_boundary(trimmed, (*budget).min(trimmed.len()));
                if take > 0 {
                    if !out.is_empty() {
                        out.push('\n');
                    }
                    out.push_str(&trimmed[..take]);
                    *budget = budget.saturating_sub(take);
                }
            }
        }
        lopdf::Object::Array(arr) => {
            for item in arr {
                if *budget == 0 || *visited >= 4096 {
                    break;
                }
                collect_pdf_object_strings(item, depth + 1, out, budget, visited);
            }
        }
        lopdf::Object::Dictionary(dict) => {
            for (_k, v) in dict.iter() {
                if *budget == 0 || *visited >= 4096 {
                    break;
                }
                collect_pdf_object_strings(v, depth + 1, out, budget, visited);
            }
        }
        lopdf::Object::Stream(stream) => {
            for (_k, v) in stream.dict.iter() {
                if *budget == 0 || *visited >= 4096 {
                    break;
                }
                collect_pdf_object_strings(v, depth + 1, out, budget, visited);
            }
        }
        _ => {}
    }
}

/// IDs of streams whose decoded bytes are PDF syntax or binary rather than document text,
/// established from their document role rather than from keys they carry:
/// - embedded font programs: streams referenced from a `/FontDescriptor`'s
///   `/FontFile`, `/FontFile2` or `/FontFile3` entry;
/// - image XObjects: `/Type /XObject` (or untyped) streams with `/Subtype /Image`;
/// - cross-reference streams (`/Type /XRef`);
/// - object streams (`/Type /ObjStm`), but only when every object the xref table places
///   in them was loaded into `doc.objects`, so their members are walked for strings.
///
/// Printable runs from these streams are integer arrays (glyph widths, offsets) that
/// spuriously satisfy checksum-validated ID rules such as `123 456 782`-formatted TFNs.
/// Anything not positively identified (metadata, attachments, content) is still scanned.
fn non_text_pdf_stream_ids(doc: &lopdf::Document) -> std::collections::HashSet<lopdf::ObjectId> {
    let mut ids = std::collections::HashSet::new();
    let name_of = |d: &lopdf::Dictionary, key: &[u8]| -> Option<Vec<u8>> {
        d.get(key)
            .ok()
            .and_then(|o| o.as_name().ok())
            .map(|n| n.to_vec())
    };

    // Objects the xref table says live in each object stream.
    let mut objstm_members: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for (num, entry) in &doc.reference_table.entries {
        if let lopdf::xref::XrefEntry::Compressed { container, .. } = entry {
            objstm_members.entry(*container).or_default().push(*num);
        }
    }

    for (id, obj) in &doc.objects {
        match obj {
            lopdf::Object::Stream(stream) => {
                let ty = name_of(&stream.dict, b"Type");
                let subtype = name_of(&stream.dict, b"Subtype");
                let is_image = subtype.as_deref() == Some(b"Image".as_slice())
                    && matches!(ty.as_deref(), None | Some(b"XObject"));
                let is_xref = ty.as_deref() == Some(b"XRef".as_slice());
                let is_loaded_objstm = ty.as_deref() == Some(b"ObjStm".as_slice())
                    && objstm_members.get(&id.0).is_some_and(|members| {
                        members.iter().all(|n| doc.objects.contains_key(&(*n, 0)))
                    });
                if is_image || is_xref || is_loaded_objstm {
                    ids.insert(*id);
                }
            }
            lopdf::Object::Dictionary(dict)
                if name_of(dict, b"Type").as_deref() == Some(b"FontDescriptor".as_slice()) =>
            {
                for key in [b"FontFile".as_slice(), b"FontFile2", b"FontFile3"] {
                    if let Ok(lopdf::Object::Reference(r)) = dict.get(key) {
                        if matches!(doc.objects.get(r), Some(lopdf::Object::Stream(_))) {
                            ids.insert(*r);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    ids
}

fn extract_pdf_text(bytes: &[u8]) -> PdfExtraction {
    let working = find_pdf_header(bytes)
        .map(|off| &bytes[off..])
        .unwrap_or(bytes);
    let mut extracted = String::new();
    let mut joined = String::new();
    let mut attachments = Vec::new();
    let mut truncated = false;
    let mut reason: Option<String> = None;

    if working.len() > MAX_PDF_INPUT_BYTES {
        truncated = true;
        reason = Some(format!(
            "PDF size ({} bytes) exceeds {} MiB inspection limit",
            working.len(),
            MAX_PDF_INPUT_BYTES / (1024 * 1024)
        ));
    } else {
        match lopdf::Document::load_mem(working) {
            Ok(doc) => {
                let all_pages = doc.get_pages();
                if all_pages.len() > MAX_PDF_PAGES {
                    truncated = true;
                    reason = Some(format!(
                        "PDF page count ({}) exceeds {MAX_PDF_PAGES}-page inspection limit",
                        all_pages.len()
                    ));
                }
                let pages: Vec<u32> = all_pages.keys().copied().take(MAX_PDF_PAGES).collect();
                if !pages.is_empty() {
                    match doc.extract_text_with_limit(&pages, MAX_PDF_TEXT_BYTES) {
                        Ok(text) => {
                            if text.len() >= MAX_PDF_TEXT_BYTES {
                                truncated = true;
                                reason.get_or_insert_with(|| {
                                    "PDF extracted text reached byte inspection cap".to_string()
                                });
                            }
                            let trimmed = text.trim();
                            if !trimmed.is_empty() {
                                extracted.push_str(trimmed);
                            }
                        }
                        Err(_) => {
                            truncated = true;
                            reason.get_or_insert_with(|| {
                                "PDF text extraction returned parse error".to_string()
                            });
                        }
                    }
                }

                // Watermarks, stamps, and form fields are not part of a page's own text.
                let shown = pdf_shown_text(&doc, MAX_PDF_DECOMPRESSED_BYTES);
                if shown.incomplete {
                    truncated = true;
                    reason.get_or_insert_with(|| "PDF has text that could not be read".to_string());
                }
                joined = shown.pages.joined;
                joined.push_str(&shown.forms.joined);
                if joined.len() > MAX_PDF_TEXT_BYTES {
                    joined = String::new();
                    truncated = true;
                    reason.get_or_insert_with(|| {
                        "PDF extracted text reached byte inspection cap".to_string()
                    });
                }

                if let Some(pictures) =
                    picture_text::read_pdf_pictures(&doc, &shown.inline_pictures)
                {
                    joined.push('\n');
                    joined.push_str(&pictures.text);
                    if let Some(unread) = pictures.unread {
                        truncated = true;
                        reason.get_or_insert_with(|| format!("PDF could not be read: {unread}"));
                    }
                }

                // Always inspect PDF metadata/annotations/form strings AND bounded decompressed
                // streams (even when page text is non-empty) under strict decompression budgets.
                let mut text_budget = MAX_PDF_TEXT_BYTES.saturating_sub(extracted.len());
                let mut visited_objs = 0usize;
                for (_k, v) in doc.trailer.iter() {
                    if text_budget == 0 || visited_objs >= 4096 {
                        break;
                    }
                    collect_pdf_object_strings(
                        v,
                        0,
                        &mut extracted,
                        &mut text_budget,
                        &mut visited_objs,
                    );
                }

                let mut decompressed_budget = MAX_PDF_DECOMPRESSED_BYTES;
                let mut streams_processed = 0usize;
                let mut skip_streams = non_text_pdf_stream_ids(&doc);
                match pdf_attachments(&doc, MAX_PDF_DECOMPRESSED_BYTES) {
                    Ok(files) => {
                        attachments = files;
                        skip_streams.extend(attached_files(&doc).into_keys());
                    }
                    Err(problem) => {
                        truncated = true;
                        reason.get_or_insert_with(|| format!("PDF could not be read: {problem}"));
                    }
                }
                for (obj_id, obj) in &doc.objects {
                    if text_budget > 0 && visited_objs < 4096 {
                        collect_pdf_object_strings(
                            obj,
                            0,
                            &mut extracted,
                            &mut text_budget,
                            &mut visited_objs,
                        );
                    }
                    if let lopdf::Object::Stream(stream) = obj {
                        if skip_streams.contains(obj_id) {
                            continue;
                        }
                        if streams_processed >= MAX_PDF_STREAMS {
                            truncated = true;
                            reason.get_or_insert_with(|| {
                                format!(
                                    "PDF stream count exceeds {MAX_PDF_STREAMS} inspection limit"
                                )
                            });
                            break;
                        }
                        if decompressed_budget == 0 {
                            truncated = true;
                            reason.get_or_insert_with(|| {
                                "PDF cumulative stream decompression budget exhausted".to_string()
                            });
                            break;
                        }
                        streams_processed += 1;
                        let cap = decompressed_budget.min(2 * 1024 * 1024);
                        match stream.decompressed_content_with_limit(cap) {
                            Ok(decompressed) => {
                                // Charge cumulative budget by TOTAL decompressed bytes (even if 0 printable!)
                                // to prevent zero-printable NUL stream decompression amplification.
                                decompressed_budget =
                                    decompressed_budget.saturating_sub(decompressed.len().max(1));
                                if decompressed.len() >= cap {
                                    truncated = true;
                                    reason.get_or_insert_with(|| {
                                        "PDF stream exceeded decompression cap".to_string()
                                    });
                                }
                                if text_budget > 0 {
                                    let printable =
                                        extract_printable_runs(&decompressed, text_budget.min(cap));
                                    if !printable.is_empty() {
                                        if !extracted.is_empty() {
                                            extracted.push('\n');
                                        }
                                        extracted.push_str(&printable);
                                        text_budget = text_budget.saturating_sub(printable.len());
                                    }
                                }
                            }
                            Err(_) => {
                                decompressed_budget = decompressed_budget.saturating_sub(4096);
                                if stream.is_compressed() {
                                    truncated = true;
                                    reason.get_or_insert_with(|| {
                                        "PDF stream decompression failed or exceeded limit"
                                            .to_string()
                                    });
                                }
                            }
                        }
                    }
                }
            }
            Err(_) => {
                truncated = true;
                reason = Some("PDF failed structural parse".to_string());
            }
        }
    }

    if extracted.is_empty() {
        let capped_working = &working[..working.len().min(MAX_PDF_INPUT_BYTES)];
        extracted = extract_printable_runs(capped_working, MAX_PDF_TEXT_BYTES);
    }

    let readings = [&extracted, &joined].map(|text| letters_as_shown(text));
    for reading in readings.iter().flatten() {
        joined.push('\n');
        joined.push_str(reading);
    }

    PdfExtraction {
        attachments,
        text: extracted,
        joined,
        truncated,
        reason,
    }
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

fn xml_local_name_lower(qname: &str) -> &str {
    match qname.rfind(':') {
        Some(idx) => &qname[idx + 1..],
        None => qname,
    }
}

fn is_xml_block_element(qname: &str) -> bool {
    let local = xml_local_name_lower(qname).to_ascii_lowercase();
    matches!(
        local.as_str(),
        "p" | "tr"
            | "tc"
            | "row"
            | "c"
            | "v"
            | "div"
            | "li"
            | "td"
            | "th"
            | "br"
            | "cr"
            | "h"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "section"
            | "body"
            | "document"
            | "worksheet"
            | "sheetdata"
            | "slide"
            | "comment"
            | "notes"
            | "table-row"
            | "table-cell"
            | "list-item"
    )
}

/// The character that an empty element stands for, such as the space OpenDocument stores as
/// `<text:s/>`.
fn xml_spacing_element(qname: &str) -> Option<char> {
    match qname {
        "text:s" | "text:tab" | "w:tab" => Some(' '),
        "w:noBreakHyphen" => Some('-'),
        _ => None,
    }
}

/// Whether an attribute holds the outline of a drawing, which is a long list of numbers.
fn is_outline(name: &str) -> bool {
    matches!(
        name,
        "d" | "points"
            | "viewBox"
            | "enhanced-path"
            | "glue-points"
            | "text-areas"
            | "path"
            | "transform"
    )
}

fn scan_xml_element_attributes(
    e: &BytesStart<'_>,
    location: &str,
    policy: &DlpPolicy,
    custom_rules: &[CompiledCustomRule<'_>],
    collector: &mut FindingCollector,
) -> bool {
    let mut has_redact = false;
    for attr_res in e.attributes() {
        let Ok(attr) = attr_res else {
            continue;
        };
        let val = match attr.normalized_value(XmlVersion::default()) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let is_number_list =
            || val.bytes().filter(u8::is_ascii_digit).count() * 3 >= val.chars().count();
        if val.is_empty() || is_outline(attr.key.local_name().as_ref()) && is_number_list() {
            continue;
        }
        let (spans, cap_hit) = scan_text_spans(&val, "", policy, custom_rules);
        if cap_hit {
            collector.record_inspection_failure(
                location,
                "DLP span match cap exceeded in XML attribute",
                policy.is_enforcing(),
            );
        }
        if !spans.is_empty() {
            if spans.iter().any(|s| s.action == DlpAction::Redact) {
                has_redact = true;
            }
            collector.record_spans(location, &spans);
        }
    }
    has_redact
}

/// Scan an Office part again as a reader sees it: without the text that Word hides and characters
/// that show nothing, which can break up a number, and with what those characters spell. Returns
/// whether that finds something to redact.
fn scan_xml_as_shown(
    xml: &str,
    location: &str,
    policy: &DlpPolicy,
    custom_rules: &[CompiledCustomRule<'_>],
    collector: &mut FindingCollector,
) -> bool {
    let shown = without_hidden_runs(xml);
    // Characters can be written as numbers.
    if shown.is_none() && xml.is_ascii() && !xml.contains("&#") {
        return false;
    }
    let mut again = FindingCollector::new("");
    let shown = shown.as_deref().unwrap_or(xml);
    scan_xml_text(shown, true, location, policy, custom_rules, &mut again);
    let mut redact = false;
    for (key, finding) in again.by_key {
        redact |= finding.action_taken == DlpAction::Redact;
        collector.blocked |= finding.action_taken == DlpAction::Block;
        collector.by_key.entry(key).or_insert(finding);
    }
    collector.has_redact_finding |= redact;
    redact
}

/// Scan an XML document's coalesced text/CDATA runs, attributes, and comments for DLP matches
/// without modifying it. Coalesces adjacent text across inline runs (e.g. `<w:t>`), comments,
/// and CDATA so split secrets cannot evade inspection.
fn scan_xml_text_nodes(
    xml: &str,
    location: &str,
    policy: &DlpPolicy,
    custom_rules: &[CompiledCustomRule<'_>],
    collector: &mut FindingCollector,
) {
    scan_xml_text(xml, false, location, policy, custom_rules, collector);
}

fn scan_xml_text(
    xml: &str,
    as_shown: bool,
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
            let others = if as_shown {
                letters_as_shown(pending)
            } else {
                Vec::new()
            };
            for text in std::iter::once(&*pending).chain(&others) {
                let (spans, cap_hit) = scan_text_spans(text, prev_ctx, policy, custom_rules);
                if cap_hit {
                    collector.record_inspection_failure(
                        location,
                        "DLP span match cap exceeded in XML text",
                        policy.is_enforcing(),
                    );
                }
                if !spans.is_empty() {
                    collector.record_spans(location, &spans);
                }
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
                if pending_text.len() >= 128 * 1024 {
                    flush_pending(&mut pending_text, &mut prev_context, collector);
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
                let text = c.xml_content(XmlVersion::default());
                // Coalesce CDATA directly into pending_text so secrets split across Text+CDATA are caught.
                pending_text.push_str(&text);
                if pending_text.len() >= 128 * 1024 {
                    flush_pending(&mut pending_text, &mut prev_context, collector);
                }
            }
            Ok(Event::Comment(c)) => {
                // Scan the comment body itself, without flushing pending_text so `AKIA<!---->...` coalesces.
                let comment_text = c.xml_content(XmlVersion::default());
                if !comment_text.is_empty() {
                    let (spans, cap_hit) =
                        scan_text_spans(&comment_text, &prev_context, policy, custom_rules);
                    if cap_hit {
                        collector.record_inspection_failure(
                            location,
                            "DLP span match cap exceeded in XML comment",
                            policy.is_enforcing(),
                        );
                    }
                    if !spans.is_empty() {
                        collector.record_spans(location, &spans);
                    }
                }
            }
            Ok(Event::Start(ref e)) => {
                scan_xml_element_attributes(e, location, policy, custom_rules, collector);
                if e.local_name().as_ref() == "sym" {
                    pending_text.extend(letter_by_number(e));
                }
                if is_xml_block_element(e.name().as_ref()) {
                    flush_pending(&mut pending_text, &mut prev_context, collector);
                }
            }
            Ok(Event::Empty(ref e)) => {
                scan_xml_element_attributes(e, location, policy, custom_rules, collector);
                pending_text.extend(xml_spacing_element(e.name().as_ref()));
                if e.local_name().as_ref() == "sym" {
                    pending_text.extend(letter_by_number(e));
                }
                if is_xml_block_element(e.name().as_ref()) {
                    flush_pending(&mut pending_text, &mut prev_context, collector);
                }
            }
            Ok(Event::End(ref e)) => {
                if is_xml_block_element(e.name().as_ref()) {
                    flush_pending(&mut pending_text, &mut prev_context, collector);
                }
            }
            Ok(Event::Eof) => {
                flush_pending(&mut pending_text, &mut prev_context, collector);
                break;
            }
            Ok(_) => {}
            Err(err) => {
                tracing::warn!(location = %location, error = %err, "Malformed XML encountered during DLP scan; falling back to plain scan");
                let (spans, cap_hit) = scan_text_spans(xml, "", policy, custom_rules);
                if cap_hit {
                    collector.record_inspection_failure(
                        location,
                        "DLP span match cap exceeded in malformed XML fallback",
                        policy.is_enforcing(),
                    );
                }
                collector.record_spans(location, &spans);
                collector.record_inspection_failure(
                    location,
                    "Malformed XML encountered during DLP scan",
                    policy.is_enforcing(),
                );
                break;
            }
        }
    }
}

struct XmlRedactOutcome {
    bytes: Vec<u8>,
    modified: bool,
    unredactable_sensitive: bool,
    parse_error: bool,
}

/// Stream-parse and rewrite an OOXML/ODF XML part, replacing matched sensitive spans inside
/// text and CDATA nodes while preserving valid XML structure and escaping. Also scans XML
/// attributes, comments, and post-redaction coalesced inline runs so split/attribute/comment
/// secrets are detected and fail closed rather than leaking unredacted.
fn scan_and_redact_xml_part(
    xml: &str,
    location: &str,
    policy: &DlpPolicy,
    custom_rules: &[CompiledCustomRule<'_>],
    collector: &mut FindingCollector,
) -> XmlRedactOutcome {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);
    let mut writer = Writer::new(Cursor::new(Vec::with_capacity(xml.len())));

    let marker = policy.bounded_redaction_marker();
    let mut pending_text = String::new();
    let mut pending_events: Vec<Event<'static>> = Vec::new();
    let mut prev_context = String::new();
    let mut post_redact_coalesced = String::new();
    let mut coalesced_ctx = String::new();
    let mut modified = false;
    let mut unredactable_sensitive = false;

    let check_coalesced = |coalesced: &mut String,
                           c_ctx: &mut String,
                           collector: &mut FindingCollector,
                           unredactable: &mut bool| {
        if coalesced.is_empty() {
            return;
        }
        let (spans, cap_hit) = scan_text_spans(coalesced, c_ctx, policy, custom_rules);
        if cap_hit {
            collector.record_inspection_failure(
                location,
                "DLP span match cap exceeded in coalesced XML text",
                policy.is_enforcing(),
            );
        }
        if !spans.is_empty() {
            if spans.iter().any(|s| s.action == DlpAction::Redact) {
                *unredactable = true;
            }
            collector.record_spans(location, &spans);
        }
        append_context_tail(c_ctx, coalesced);
        coalesced.clear();
    };

    let flush_pending = |pending: &mut String,
                         raw_events: &mut Vec<Event<'static>>,
                         prev_ctx: &mut String,
                         post_coalesced: &mut String,
                         writer: &mut Writer<Cursor<Vec<u8>>>,
                         collector: &mut FindingCollector,
                         modified: &mut bool,
                         unredactable: &mut bool|
     -> bool {
        if pending.is_empty() && raw_events.is_empty() {
            return true;
        }
        let (spans, cap_hit) = scan_text_spans(pending, prev_ctx, policy, custom_rules);
        if cap_hit {
            collector.record_inspection_failure(
                location,
                "DLP span match cap exceeded during XML redaction",
                policy.is_enforcing(),
            );
            *unredactable = true;
        }
        if !spans.is_empty() {
            collector.record_spans(location, &spans);
        }
        let (redacted, did_redact, overflowed) = apply_redactions(pending, &spans, marker);
        if overflowed {
            collector.record_inspection_failure(
                location,
                "Redacted XML output exceeded maximum size cap",
                policy.is_enforcing(),
            );
            *unredactable = true;
            return false;
        }
        append_context_tail(prev_ctx, pending);

        if did_redact {
            *modified = true;
            post_coalesced.push_str(&redacted);
            pending.clear();
            raw_events.clear();
            // `BytesText::new` properly XML-escapes special characters (`<`, `>`, `&`, etc.).
            writer
                .write_event(Event::Text(BytesText::new(&redacted)))
                .is_ok()
        } else {
            post_coalesced.push_str(pending);
            pending.clear();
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
                        &mut post_redact_coalesced,
                        &mut writer,
                        collector,
                        &mut modified,
                        &mut unredactable_sensitive,
                    ) {
                        return XmlRedactOutcome {
                            bytes: xml.as_bytes().to_vec(),
                            modified: false,
                            unredactable_sensitive: true,
                            parse_error: true,
                        };
                    }
                    if writer
                        .write_event(Event::GeneralRef(r.into_owned()))
                        .is_err()
                    {
                        return XmlRedactOutcome {
                            bytes: xml.as_bytes().to_vec(),
                            modified: false,
                            unredactable_sensitive: true,
                            parse_error: true,
                        };
                    }
                }
            }
            Ok(Event::CData(c)) => {
                if !flush_pending(
                    &mut pending_text,
                    &mut pending_events,
                    &mut prev_context,
                    &mut post_redact_coalesced,
                    &mut writer,
                    collector,
                    &mut modified,
                    &mut unredactable_sensitive,
                ) {
                    return XmlRedactOutcome {
                        bytes: xml.as_bytes().to_vec(),
                        modified: false,
                        unredactable_sensitive: true,
                        parse_error: true,
                    };
                }
                let text = c.xml_content(XmlVersion::default());
                let (spans, cap_hit) = scan_text_spans(&text, &prev_context, policy, custom_rules);
                if cap_hit {
                    collector.record_inspection_failure(
                        location,
                        "DLP span match cap exceeded in XML CDATA",
                        policy.is_enforcing(),
                    );
                    unredactable_sensitive = true;
                }
                if !spans.is_empty() {
                    collector.record_spans(location, &spans);
                }
                let (redacted, did_redact, overflowed) = apply_redactions(&text, &spans, marker);
                if overflowed {
                    collector.record_inspection_failure(
                        location,
                        "Redacted CDATA exceeded maximum size cap",
                        policy.is_enforcing(),
                    );
                    return XmlRedactOutcome {
                        bytes: xml.as_bytes().to_vec(),
                        modified: false,
                        unredactable_sensitive: true,
                        parse_error: true,
                    };
                }
                append_context_tail(&mut prev_context, &text);
                if did_redact {
                    modified = true;
                    post_redact_coalesced.push_str(&redacted);
                    let write_res = if redacted.contains("]]>") {
                        writer.write_event(Event::Text(BytesText::new(&redacted)))
                    } else {
                        writer.write_event(Event::CData(BytesCData::new(redacted)))
                    };
                    if write_res.is_err() {
                        return XmlRedactOutcome {
                            bytes: xml.as_bytes().to_vec(),
                            modified: false,
                            unredactable_sensitive: true,
                            parse_error: true,
                        };
                    }
                } else {
                    post_redact_coalesced.push_str(&text);
                    if writer.write_event(Event::CData(c.into_owned())).is_err() {
                        return XmlRedactOutcome {
                            bytes: xml.as_bytes().to_vec(),
                            modified: false,
                            unredactable_sensitive: true,
                            parse_error: true,
                        };
                    }
                }
            }
            Ok(Event::Comment(c)) => {
                if !flush_pending(
                    &mut pending_text,
                    &mut pending_events,
                    &mut prev_context,
                    &mut post_redact_coalesced,
                    &mut writer,
                    collector,
                    &mut modified,
                    &mut unredactable_sensitive,
                ) {
                    return XmlRedactOutcome {
                        bytes: xml.as_bytes().to_vec(),
                        modified: false,
                        unredactable_sensitive: true,
                        parse_error: true,
                    };
                }
                let comment_text = c.xml_content(XmlVersion::default());
                if !comment_text.is_empty() {
                    let (spans, cap_hit) =
                        scan_text_spans(&comment_text, &prev_context, policy, custom_rules);
                    if cap_hit {
                        collector.record_inspection_failure(
                            location,
                            "DLP span match cap exceeded in XML comment",
                            policy.is_enforcing(),
                        );
                    }
                    if !spans.is_empty() {
                        if spans.iter().any(|s| s.action == DlpAction::Redact) {
                            unredactable_sensitive = true;
                        }
                        collector.record_spans(location, &spans);
                    }
                }
                if writer.write_event(Event::Comment(c.into_owned())).is_err() {
                    return XmlRedactOutcome {
                        bytes: xml.as_bytes().to_vec(),
                        modified: false,
                        unredactable_sensitive: true,
                        parse_error: true,
                    };
                }
            }
            Ok(Event::Start(e)) => {
                if !flush_pending(
                    &mut pending_text,
                    &mut pending_events,
                    &mut prev_context,
                    &mut post_redact_coalesced,
                    &mut writer,
                    collector,
                    &mut modified,
                    &mut unredactable_sensitive,
                ) {
                    return XmlRedactOutcome {
                        bytes: xml.as_bytes().to_vec(),
                        modified: false,
                        unredactable_sensitive: true,
                        parse_error: true,
                    };
                }
                if scan_xml_element_attributes(&e, location, policy, custom_rules, collector) {
                    unredactable_sensitive = true;
                }
                if is_xml_block_element(e.name().as_ref())
                    || post_redact_coalesced.len() >= 128 * 1024
                {
                    check_coalesced(
                        &mut post_redact_coalesced,
                        &mut coalesced_ctx,
                        collector,
                        &mut unredactable_sensitive,
                    );
                }
                if writer.write_event(Event::Start(e.into_owned())).is_err() {
                    return XmlRedactOutcome {
                        bytes: xml.as_bytes().to_vec(),
                        modified: false,
                        unredactable_sensitive: true,
                        parse_error: true,
                    };
                }
            }
            Ok(Event::Empty(e)) => {
                if !flush_pending(
                    &mut pending_text,
                    &mut pending_events,
                    &mut prev_context,
                    &mut post_redact_coalesced,
                    &mut writer,
                    collector,
                    &mut modified,
                    &mut unredactable_sensitive,
                ) {
                    return XmlRedactOutcome {
                        bytes: xml.as_bytes().to_vec(),
                        modified: false,
                        unredactable_sensitive: true,
                        parse_error: true,
                    };
                }
                if scan_xml_element_attributes(&e, location, policy, custom_rules, collector) {
                    unredactable_sensitive = true;
                }
                post_redact_coalesced.extend(xml_spacing_element(e.name().as_ref()));
                if is_xml_block_element(e.name().as_ref())
                    || post_redact_coalesced.len() >= 128 * 1024
                {
                    check_coalesced(
                        &mut post_redact_coalesced,
                        &mut coalesced_ctx,
                        collector,
                        &mut unredactable_sensitive,
                    );
                }
                if writer.write_event(Event::Empty(e.into_owned())).is_err() {
                    return XmlRedactOutcome {
                        bytes: xml.as_bytes().to_vec(),
                        modified: false,
                        unredactable_sensitive: true,
                        parse_error: true,
                    };
                }
            }
            Ok(Event::End(e)) => {
                if !flush_pending(
                    &mut pending_text,
                    &mut pending_events,
                    &mut prev_context,
                    &mut post_redact_coalesced,
                    &mut writer,
                    collector,
                    &mut modified,
                    &mut unredactable_sensitive,
                ) {
                    return XmlRedactOutcome {
                        bytes: xml.as_bytes().to_vec(),
                        modified: false,
                        unredactable_sensitive: true,
                        parse_error: true,
                    };
                }
                if is_xml_block_element(e.name().as_ref())
                    || post_redact_coalesced.len() >= 128 * 1024
                {
                    check_coalesced(
                        &mut post_redact_coalesced,
                        &mut coalesced_ctx,
                        collector,
                        &mut unredactable_sensitive,
                    );
                }
                if writer.write_event(Event::End(e.into_owned())).is_err() {
                    return XmlRedactOutcome {
                        bytes: xml.as_bytes().to_vec(),
                        modified: false,
                        unredactable_sensitive: true,
                        parse_error: true,
                    };
                }
            }
            Ok(Event::Eof) => {
                if !flush_pending(
                    &mut pending_text,
                    &mut pending_events,
                    &mut prev_context,
                    &mut post_redact_coalesced,
                    &mut writer,
                    collector,
                    &mut modified,
                    &mut unredactable_sensitive,
                ) {
                    return XmlRedactOutcome {
                        bytes: xml.as_bytes().to_vec(),
                        modified: false,
                        unredactable_sensitive: true,
                        parse_error: true,
                    };
                }
                check_coalesced(
                    &mut post_redact_coalesced,
                    &mut coalesced_ctx,
                    collector,
                    &mut unredactable_sensitive,
                );
                break;
            }
            Ok(ev) => {
                if !flush_pending(
                    &mut pending_text,
                    &mut pending_events,
                    &mut prev_context,
                    &mut post_redact_coalesced,
                    &mut writer,
                    collector,
                    &mut modified,
                    &mut unredactable_sensitive,
                ) {
                    return XmlRedactOutcome {
                        bytes: xml.as_bytes().to_vec(),
                        modified: false,
                        unredactable_sensitive: true,
                        parse_error: true,
                    };
                }
                if writer.write_event(ev.into_owned()).is_err() {
                    return XmlRedactOutcome {
                        bytes: xml.as_bytes().to_vec(),
                        modified: false,
                        unredactable_sensitive: true,
                        parse_error: true,
                    };
                }
            }
            Err(err) => {
                tracing::warn!(location = %location, error = %err, "Malformed XML during DLP redaction; running fallback plain scan and failing closed");
                let (spans, cap_hit) = scan_text_spans(xml, "", policy, custom_rules);
                if cap_hit {
                    collector.record_inspection_failure(
                        location,
                        "DLP span match cap exceeded in malformed XML fallback",
                        policy.is_enforcing(),
                    );
                }
                let had_redact = spans.iter().any(|s| s.action == DlpAction::Redact);
                collector.record_spans(location, &spans);
                collector.record_inspection_failure(
                    location,
                    "Malformed XML part cannot be safely redacted",
                    policy.is_enforcing(),
                );
                return XmlRedactOutcome {
                    bytes: xml.as_bytes().to_vec(),
                    modified: false,
                    unredactable_sensitive: unredactable_sensitive || had_redact,
                    parse_error: true,
                };
            }
        }
    }

    if modified {
        XmlRedactOutcome {
            bytes: writer.into_inner().into_inner(),
            modified: true,
            unredactable_sensitive,
            parse_error: false,
        }
    } else {
        XmlRedactOutcome {
            bytes: xml.as_bytes().to_vec(),
            modified: false,
            unredactable_sensitive,
            parse_error: false,
        }
    }
}

/// Scan the contents of an archive or email found inside another file. Returns `false` if `buf` is
/// neither, so the caller should scan it as an ordinary file.
fn scan_nested_container(
    name: &str,
    buf: &[u8],
    nesting: usize,
    policy: &DlpPolicy,
    custom_rules: &[CompiledCustomRule<'_>],
    collector: &mut FindingCollector,
) -> bool {
    let is_zip = is_zip_container(buf, "");
    let unpacked = (!is_zip)
        .then(|| unpack_compressed(buf, name, collector.unpack_allowance()))
        .flatten();
    if let Some(ref unpacked) = unpacked {
        // A failed attempt may have unpacked everything it was allowed to.
        collector.spend(unpacked.as_ref().map_or(MAX_ZIP_TOTAL_BYTES, |files| {
            files.iter().map(|(_, content)| content.len()).sum()
        }));
    }
    let is_email = !is_zip && unpacked.is_none() && is_email(buf, name);
    let is_ole2 = read_ole2(buf, 0).is_some();
    if !is_zip && unpacked.is_none() && !is_email && !is_ole2 {
        return false;
    }
    let incomplete = |collector: &mut FindingCollector, reason: &str| {
        collector.record_inspection_failure(name, reason, policy.is_enforcing());
    };
    if nesting >= MAX_NESTING {
        incomplete(collector, "Nesting exceeds the DLP inspection depth");
        return true;
    }
    if is_ole2 {
        return scan_ole2(name, buf, nesting, policy, custom_rules, collector);
    }
    if is_email {
        scan_email_parts(name, buf, nesting, true, policy, custom_rules, collector);
        return true;
    }
    if let Some(unpacked) = unpacked {
        match unpacked {
            Ok(files) => {
                for (file, content) in files {
                    let path = format!("{name}/{file}");
                    scan_zip_member_bytes(
                        &path,
                        &content,
                        nesting + 1,
                        policy,
                        custom_rules,
                        collector,
                    );
                }
            }
            Err(reason) => {
                incomplete(
                    collector,
                    &format!("Compressed file not inspected: {reason}"),
                );
            }
        }
        return true;
    }
    let Ok(mut archive) = open_zip_validated(buf) else {
        incomplete(collector, "Nested ZIP failed structural validation");
        return true;
    };
    let comment = String::from_utf8_lossy(archive.comment()).into_owned();
    let (spans, _) = scan_text_spans(&comment, "", policy, custom_rules);
    collector.record_spans(name, &spans);
    if archive.len() > MAX_ZIP_ENTRIES {
        incomplete(
            collector,
            "Nested ZIP entry count exceeds the DLP inspection cap",
        );
    }
    let mut remaining = collector.unpack_allowance();
    for i in 0..archive.len().min(MAX_ZIP_ENTRIES) {
        let Ok(entry) = archive.by_index(i) else {
            incomplete(collector, "Nested ZIP entry could not be opened");
            continue;
        };
        if entry.is_dir() {
            continue;
        }
        let entry_name = String::from_utf8_lossy(entry.name_raw()).into_owned();
        let mut content = Vec::new();
        let read = entry
            .take(remaining as u64 + 1)
            .read_to_end(&mut content)
            .is_ok();
        if !read || content.len() > remaining {
            incomplete(collector, "Nested ZIP entry could not be fully read");
            if read {
                break;
            }
            continue;
        }
        remaining -= content.len();
        collector.spend(content.len());
        scan_zip_member_bytes(
            &format!("{name}/{entry_name}"),
            &content,
            nesting + 1,
            policy,
            custom_rules,
            collector,
        );
    }
    true
}

/// Scan a legacy Office or Outlook file. Returns `false` if `buf` is not one.
fn scan_ole2(
    name: &str,
    buf: &[u8],
    nesting: usize,
    policy: &DlpPolicy,
    custom_rules: &[CompiledCustomRule<'_>],
    collector: &mut FindingCollector,
) -> bool {
    let Some(streams) = read_ole2(buf, collector.unpack_allowance()) else {
        return false;
    };
    let streams = match streams {
        Ok(streams) => streams,
        Err(reason) => {
            // It may have been unpacked up to the limit before it failed.
            collector.spend(MAX_ZIP_TOTAL_BYTES);
            collector.record_inspection_failure(
                name,
                &format!("Legacy Office file not inspected: {reason}"),
                policy.is_enforcing(),
            );
            return true;
        }
    };
    for stream in streams {
        collector.spend(stream.bytes.len());
        let path = format!("{name}{}", stream.path);
        if let Some(reason) = &stream.unread {
            let reason = format!("Workbook not inspected in full: {reason}");
            collector.record_inspection_failure(&path, &reason, policy.is_enforcing());
        }
        let readings = letters_as_shown(&stream.text);
        for text in std::iter::once(&stream.text).chain(&readings) {
            let (spans, cap_hit) = scan_text_spans(text, "", policy, custom_rules);
            if cap_hit {
                collector.record_inspection_failure(
                    &path,
                    "DLP span match cap exceeded",
                    policy.is_enforcing(),
                );
            }
            collector.record_spans(&path, &spans);
        }
        // Attachments and embedded documents are whole files in a stream of their own. The rest are
        // parts of this document, whose text was scanned above.
        let kind = identify_bytes_with_name(&stream.bytes, None).file_type;
        let is_file = kind.starts_with("document/") || kind == "code/html";
        let scan = if is_file || stream.embedded.is_some() {
            scan_zip_member_bytes
        } else {
            scan_nested_container
        };
        scan(
            &path,
            &stream.bytes,
            nesting + 1,
            policy,
            custom_rules,
            collector,
        );
    }
    true
}

/// Scan the files embedded in an RTF document. Does nothing for any other file.
fn scan_rtf_objects(
    name: &str,
    buf: &[u8],
    nesting: usize,
    policy: &DlpPolicy,
    custom_rules: &[CompiledCustomRule<'_>],
    collector: &mut FindingCollector,
) {
    let files = match rtf_objects(buf) {
        None => return,
        Some(Ok(files)) if files.is_empty() || nesting < MAX_NESTING => files,
        Some(Ok(_)) => {
            let reason = "Nesting exceeds the DLP inspection depth";
            return collector.record_inspection_failure(name, reason, policy.is_enforcing());
        }
        Some(Err(reason)) => {
            let reason = format!("RTF not inspected: {reason}");
            return collector.record_inspection_failure(name, &reason, policy.is_enforcing());
        }
    };
    for file in files {
        if file.bytes.len() > collector.unpack_allowance() {
            let reason = "Embedded files exceed the DLP inspection limit";
            return collector.record_inspection_failure(name, reason, policy.is_enforcing());
        }
        collector.spend(file.bytes.len());
        let path = format!("{name}/{}", file.name);
        scan_zip_member_bytes(
            &path,
            &file.bytes,
            nesting + 1,
            policy,
            custom_rules,
            collector,
        );
    }
}

/// True for compressed files other than ZIP, and for legacy Office and Outlook files, which keep
/// much of their text as UTF-16.
fn is_other_container(bytes: &[u8]) -> bool {
    unpack_compressed(bytes, "", 0).is_some() || read_ole2(bytes, 0).is_some()
}

fn is_email(bytes: &[u8], filename: &str) -> bool {
    let name = filename.to_ascii_lowercase();
    // The last two are web pages that a browser saved in the same format.
    let is_named = [".eml", ".mht", ".mhtml"]
        .iter()
        .any(|ending| name.ends_with(ending));
    let start = bytes.trim_ascii_start().get(..13);
    is_named
        || start.is_some_and(|start| start.eq_ignore_ascii_case(b"mime-version:"))
        || crate::cdr::looks_like_eml(bytes)
}

/// Scan the decoded parts of an email. Without `include_plain_text`, skip message text that can be
/// read in the raw message, for a caller that scans that as well.
fn scan_email_parts(
    name: &str,
    message: &[u8],
    nesting: usize,
    include_plain_text: bool,
    policy: &DlpPolicy,
    custom_rules: &[CompiledCustomRule<'_>],
    collector: &mut FindingCollector,
) {
    let Ok(parts) = extract_mime_parts(message) else {
        collector.record_inspection_failure(
            name,
            "Email could not be decoded for DLP inspection",
            policy.is_enforcing(),
        );
        return;
    };
    for part in &parts {
        // A forwarded message is covered by its own parts, which follow it.
        if part.kind == MimePartKind::Message
            || (part.kind == MimePartKind::Text && !part.is_encoded() && !include_plain_text)
        {
            continue;
        }
        scan_zip_member_bytes(
            &format!("{name}/{}", part.name),
            &part.bytes,
            nesting + 1,
            policy,
            custom_rules,
            collector,
        );
    }
}

/// Scan text as a reader sees it, and report anything the scan of `source` missed because
/// formatting, character codes, or invisible characters broke it up. Returns whether any of that
/// should be redacted, which cannot be done in place.
fn scan_displayed_text(
    name: &str,
    source: &str,
    found: &[SpanMatch],
    policy: &DlpPolicy,
    custom_rules: &[CompiledCustomRule<'_>],
    collector: &mut FindingCollector,
) -> bool {
    if holds_encrypted_text(source) {
        collector.record_inspection_failure(
            name,
            "The text holds an encrypted message, which cannot be read",
            policy.is_enforcing(),
        );
    }
    let mut redact = false;
    for shown in other_readings(source) {
        redact |= scan_again(name, source, found, &shown, policy, custom_rules, collector);
    }
    redact
}

/// `source` as a reader sees it, and with letters and digits that look like English ones replaced by
/// them, if either differs.
fn other_readings(source: &str) -> Vec<String> {
    let cleaned = without_invisible_characters(source);
    let shown = displayed_text(cleaned.as_deref().unwrap_or(source)).or(cleaned);
    let plain = with_plain_letters(shown.as_deref().unwrap_or(source));
    let mut readings: Vec<String> = shown.into_iter().chain(plain).collect();
    readings.extend(whole_card_lines(source));
    readings.extend(qr_codes::said_in(source));
    readings.extend(message_in_invisible_characters(source));
    readings
}

/// The same for text that has no markup of its own.
fn letters_as_shown(source: &str) -> Vec<String> {
    let cleaned = without_invisible_characters(source);
    let plain = with_plain_letters(cleaned.as_deref().unwrap_or(source));
    let message = message_in_invisible_characters(source);
    cleaned.into_iter().chain(plain).chain(message).collect()
}

/// Whether `text` has anything to redact, as it stands or as a reader sees it. Run on redacted
/// output, because a value can appear twice: once in full, and once broken up so that it cannot be
/// replaced.
fn needs_redaction(
    text: &str,
    policy: &DlpPolicy,
    custom_rules: &[CompiledCustomRule<'_>],
) -> bool {
    let found = |text: &str| {
        let (spans, _) = scan_text_spans(text, "", policy, custom_rules);
        spans.iter().any(|span| span.action == DlpAction::Redact)
    };
    found(text) || other_readings(text).iter().any(|shown| found(shown))
}

/// Scan `shown`, another reading of `source`, and report what is not already in `found`. Returns
/// whether any of that should be redacted.
fn scan_again(
    name: &str,
    source: &str,
    found: &[SpanMatch],
    shown: &str,
    policy: &DlpPolicy,
    custom_rules: &[CompiledCustomRule<'_>],
    collector: &mut FindingCollector,
) -> bool {
    let (mut spans, cap_hit) = scan_text_spans(shown, "", policy, custom_rules);
    if cap_hit {
        collector.record_inspection_failure(
            name,
            "DLP span match cap exceeded in displayed text",
            policy.is_enforcing(),
        );
    }
    spans.retain(|span| {
        let already_found = found
            .iter()
            .any(|f| f.rule_id == span.rule_id && f.masked_match == span.masked_match);
        !(already_found && source.contains(&shown[span.start..span.end]))
    });
    collector.record_spans(name, &spans);
    spans.iter().any(|span| span.action == DlpAction::Redact)
}

/// Scan the files attached to a PDF.
fn scan_attachments(
    name: &str,
    pdf: &PdfExtraction,
    nesting: usize,
    policy: &DlpPolicy,
    custom_rules: &[CompiledCustomRule<'_>],
    collector: &mut FindingCollector,
) {
    for file in &pdf.attachments {
        let path = format!("{name}/{}", file.name);
        scan_zip_member_bytes(
            &path,
            &file.bytes,
            nesting + 1,
            policy,
            custom_rules,
            collector,
        );
    }
}

/// Scan the files that a web page or a drawing holds as `data:` addresses. Nothing in them can be
/// redacted.
fn scan_data_uris(
    name: &str,
    text: &str,
    nesting: usize,
    policy: &DlpPolicy,
    custom_rules: &[CompiledCustomRule<'_>],
    collector: &mut FindingCollector,
) {
    match data_uris(text, collector.unpack_allowance()) {
        Ok(files) if files.is_empty() || nesting < MAX_NESTING => {
            for file in files {
                collector.spend(file.len());
                let path = format!("{name}/data");
                scan_zip_member_bytes(&path, &file, nesting + 1, policy, custom_rules, collector);
            }
        }
        Ok(_) => {
            let reason = "Nesting exceeds the DLP inspection depth";
            collector.record_inspection_failure(name, reason, policy.is_enforcing());
        }
        Err(reason) => {
            let reason = format!("Web page not inspected in full: {reason}");
            collector.record_inspection_failure(name, &reason, policy.is_enforcing());
        }
    }
}

/// Scan the page headers of a sheet as they are printed. Returns whether anything in them should be
/// redacted that is not found in the codes as they stand, because that cannot be done in place.
fn scan_page_headers(
    name: &str,
    xml: &str,
    policy: &DlpPolicy,
    custom_rules: &[CompiledCustomRule<'_>],
    collector: &mut FindingCollector,
) -> bool {
    let printed = match name.to_ascii_lowercase().starts_with("xl/") {
        true => sheet_page_headers(xml),
        false => return false,
    };
    let (found, _) = scan_text_spans(xml, "", policy, custom_rules);
    scan_again(name, xml, &found, &printed, policy, custom_rules, collector)
}

/// Scan the text in a drawing, or in a picture if reading those is on. Nothing in either can be
/// redacted.
fn scan_picture(
    name: &str,
    bytes: &[u8],
    policy: &DlpPolicy,
    custom_rules: &[CompiledCustomRule<'_>],
    collector: &mut FindingCollector,
) {
    let drawing = read_drawing(bytes);
    let text = drawing.as_ref().map(|drawing| drawing.text.clone());
    for picture in drawing.into_iter().flat_map(|drawing| drawing.pictures) {
        scan_picture(name, &picture, policy, custom_rules, collector);
    }
    let picture = match text {
        Some(text) => picture_text::PictureText {
            text,
            ..Default::default()
        },
        None => match picture_text::read_picture(bytes, name) {
            Some(picture) => picture,
            None => return,
        },
    };
    let (spans, cap_hit) = scan_text_spans(&picture.text, "", policy, custom_rules);
    if cap_hit {
        collector.record_inspection_failure(
            name,
            "DLP span match cap exceeded in picture text",
            policy.is_enforcing(),
        );
    }
    collector.record_spans(name, &spans);
    if let Some(reason) = picture.unread {
        let reason = format!("Picture could not be read for DLP inspection: {reason}");
        collector.record_inspection_failure(name, &reason, policy.is_enforcing());
    }
}

fn scan_zip_member_bytes(
    name: &str,
    buf: &[u8],
    nesting: usize,
    policy: &DlpPolicy,
    custom_rules: &[CompiledCustomRule<'_>],
    collector: &mut FindingCollector,
) -> bool {
    let lower = name.to_ascii_lowercase();
    let prev_redact = collector.has_redact_finding;
    scan_rtf_objects(name, buf, nesting, policy, custom_rules, collector);
    if scan_nested_container(name, buf, nesting, policy, custom_rules, collector) {
        return !prev_redact && collector.has_redact_finding;
    }
    // A picture can be given any name, so this comes before anything that goes by the name.
    scan_picture(name, buf, policy, custom_rules, collector);
    if lower.ends_with(".xml") || lower.ends_with(".rels") {
        if let Err(why) = check_xml_part(buf) {
            let reason = format!("XML not inspected: {why}");
            collector.record_inspection_failure(name, &reason, policy.is_enforcing());
        }
        let (xml_str, _) = decode_text_with_encoding(buf);
        scan_xml_text_nodes(&xml_str, name, policy, custom_rules, collector);
        scan_xml_as_shown(&xml_str, name, policy, custom_rules, collector);
        scan_page_headers(name, &xml_str, policy, custom_rules, collector);
    } else if looks_like_pdf(buf, "", name) {
        let pdf = extract_pdf_text(buf);
        scan_attachments(name, &pdf, nesting, policy, custom_rules, collector);
        if !(pdf.text.is_empty() && pdf.joined.is_empty()) {
            let (spans, cap_hit) = scan_text_spans(&pdf.text, "", policy, custom_rules);
            if cap_hit {
                collector.record_inspection_failure(
                    name,
                    "DLP span match cap exceeded in embedded PDF",
                    policy.is_enforcing(),
                );
            }
            collector.record_spans(name, &spans);
            let (text, joined) = (&pdf.text, &pdf.joined);
            scan_again(name, text, &spans, joined, policy, custom_rules, collector);
        }
        if pdf.truncated {
            collector.record_inspection_failure(
                name,
                pdf.reason
                    .as_deref()
                    .unwrap_or("Embedded PDF inspection truncated"),
                policy.is_enforcing(),
            );
        }
    } else if is_text_format(buf, "", name) {
        let (text, _) = decode_text_with_encoding(buf);
        let (spans, cap_hit) = scan_text_spans(&text, "", policy, custom_rules);
        if cap_hit {
            collector.record_inspection_failure(
                name,
                "DLP span match cap exceeded in ZIP text member",
                policy.is_enforcing(),
            );
        }
        collector.record_spans(name, &spans);
        scan_displayed_text(name, &text, &spans, policy, custom_rules, collector);
        scan_data_uris(name, &text, nesting, policy, custom_rules, collector);
    } else {
        let notes = recording_notes(buf);
        let read = notes.as_deref().unwrap_or(buf);
        let mut printable = extract_printable_runs(read, MAX_ZIP_TOTAL_BYTES);
        if xlsb::is_workbook_part(name) {
            // The records come first, because they keep each value apart from its neighbours. The
            // rest catches text in records that are not read here.
            let (cells, complete) = xlsb::cell_text(buf);
            if !complete && xlsb::has_cells(name, buf) {
                let reason = "Binary workbook part could not be read to the end";
                collector.record_inspection_failure(name, reason, policy.is_enforcing());
            }
            printable = [cells, printable, wide_runs(buf)].join("\n");
        }
        if !printable.is_empty() {
            let (spans, cap_hit) = scan_text_spans(&printable, "", policy, custom_rules);
            if cap_hit {
                collector.record_inspection_failure(
                    name,
                    "DLP span match cap exceeded in ZIP binary member",
                    policy.is_enforcing(),
                );
            }
            collector.record_spans(name, &spans);
        }
    }
    !prev_redact && collector.has_redact_finding
}

// ============================================================================
// Public Scan & Redaction Entrypoints
// ============================================================================

/// Where `text` has sensitive data, and the rule that found it. Stops at the most that a scan reports.
pub fn places_in_text(text: &str, policy: &DlpPolicy) -> Vec<(Range<usize>, String)> {
    let custom_rules = compile_custom_rules(policy);
    let (spans, _) = scan_text_spans(text, "", policy, &custom_rules);
    let spans = spans.into_iter();
    spans
        .map(|span| (span.start..span.end, span.rule_name))
        .collect()
}

/// Scan raw bytes across supported formats (plain text/CSV/HTML/JSON/XML with UTF-8 or UTF-16
/// with/without BOM, OOXML/ODF/ZIP archives validated via `open_zip_validated` under bounded
/// budgets, and PDF text/annotation/metadata streams) under `policy`.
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

    let _timer = picture_text::FileTimer::start();
    let custom_rules = compile_custom_rules(policy);
    let mut collector = FindingCollector::new(&policy.name);
    let enforcing = policy.is_enforcing();

    // 1. OOXML / ODF / generic ZIP archives (validated against multi-EOCD, duplicate CD, header mismatch)
    if is_zip_container(bytes, file_type) {
        match open_zip_validated(bytes) {
            Ok(mut archive) => {
                let comment = String::from_utf8_lossy(archive.comment()).into_owned();
                let (spans, _) = scan_text_spans(&comment, "", policy, &custom_rules);
                collector.record_spans("zip:comment", &spans);
                let total_entries = archive.len();
                if total_entries > MAX_ZIP_ENTRIES {
                    collector.record_inspection_failure(
                        "zip",
                        &format!(
                            "ZIP entry count ({total_entries}) exceeds DLP inspection cap ({MAX_ZIP_ENTRIES})"
                        ),
                        enforcing,
                    );
                }
                let mut total_scanned_bytes = 0usize;
                let mut packed = Packed::new(bytes);
                for i in 0..total_entries.min(MAX_ZIP_ENTRIES) {
                    let Ok(entry) = archive.by_index(i) else {
                        collector.record_inspection_failure(
                            "zip",
                            &format!("Failed to open ZIP entry #{i} for DLP inspection"),
                            enforcing,
                        );
                        continue;
                    };
                    if entry.is_dir() {
                        continue;
                    }
                    let (name, invalid_name) = match entry.name() {
                        Ok(n) => (n.into_owned(), false),
                        Err(_) => (String::from_utf8_lossy(entry.name_raw()).into_owned(), true),
                    };
                    if invalid_name {
                        collector.record_inspection_failure(
                            &name,
                            "ZIP entry has invalid non-UTF-8 filename",
                            enforcing,
                        );
                    }
                    let remaining = MAX_ZIP_TOTAL_BYTES.saturating_sub(total_scanned_bytes);
                    if remaining == 0 {
                        collector.record_inspection_failure(
                            &name,
                            "ZIP aggregate DLP byte budget exhausted with remaining uninspected entries",
                            enforcing,
                        );
                        break;
                    }
                    let free = packed.free(entry.compressed_size());
                    let remaining = free + remaining;
                    let mut buf = Vec::new();
                    if entry
                        .take((remaining + 1) as u64)
                        .read_to_end(&mut buf)
                        .is_err()
                    {
                        collector.record_inspection_failure(
                            &name,
                            "ZIP entry decompression failed during DLP inspection",
                            enforcing,
                        );
                        continue;
                    }
                    let entry_truncated = buf.len() > remaining;
                    if entry_truncated {
                        buf.truncate(remaining);
                        collector.record_inspection_failure(
                            &name,
                            "ZIP entry exceeded aggregate DLP inspection byte budget",
                            enforcing,
                        );
                    }
                    total_scanned_bytes += buf.len().saturating_sub(free);
                    scan_zip_member_bytes(&name, &buf, 1, policy, &custom_rules, &mut collector);
                    if entry_truncated {
                        break;
                    }
                }
                return collector.into_report();
            }
            Err(reason) => {
                collector.record_inspection_failure(
                    "zip",
                    &format!("ZIP structural validation failed: {reason}"),
                    enforcing,
                );
                let printable = extract_printable_runs(bytes, MAX_ZIP_TOTAL_BYTES);
                if !printable.is_empty() {
                    let (spans, _) = scan_text_spans(&printable, "", policy, &custom_rules);
                    collector.record_spans("body", &spans);
                }
                return collector.into_report();
            }
        }
    }

    // 2. PDF documents
    if looks_like_pdf(bytes, file_type, filename) {
        let pdf = extract_pdf_text(bytes);
        scan_attachments("pdf", &pdf, 0, policy, &custom_rules, &mut collector);
        if !(pdf.text.is_empty() && pdf.joined.is_empty()) {
            let (spans, cap_hit) = scan_text_spans(&pdf.text, "", policy, &custom_rules);
            if cap_hit {
                collector.record_inspection_failure(
                    "pdf:text",
                    "DLP span match cap exceeded in PDF text",
                    enforcing,
                );
            }
            collector.record_spans("pdf:text", &spans);
            scan_again(
                "pdf:text",
                &pdf.text,
                &spans,
                &pdf.joined,
                policy,
                &custom_rules,
                &mut collector,
            );
        }
        if pdf.truncated {
            collector.record_inspection_failure(
                "pdf",
                pdf.reason
                    .as_deref()
                    .unwrap_or("PDF inspection truncated or incomplete"),
                enforcing,
            );
        }
        return collector.into_report();
    }

    // The contents of these can be read but not rewritten.
    if is_other_container(bytes) {
        scan_nested_container(filename, bytes, 0, policy, &custom_rules, &mut collector);
        return collector.into_report();
    }

    // RTF is text as well, apart from the files embedded in it.
    scan_rtf_objects(filename, bytes, 0, policy, &custom_rules, &mut collector);

    // Emails are text, so step 3 reads them too, but it cannot see inside encoded parts.
    if is_email(bytes, filename) {
        scan_email_parts(
            "email",
            bytes,
            0,
            false,
            policy,
            &custom_rules,
            &mut collector,
        );
    }

    // A picture can be given any name, so this comes before anything that goes by the name.
    scan_picture(filename, bytes, policy, &custom_rules, &mut collector);

    // 3. Plain text / CSV / HTML / SVG / XML / JSON / UTF-16LE/BE (with or without BOM)
    if is_text_format(bytes, file_type, filename) {
        let (text, _) = decode_text_with_encoding(bytes);
        let (spans, cap_hit) = scan_text_spans(&text, "", policy, &custom_rules);
        if cap_hit {
            collector.record_inspection_failure("body", "DLP span match cap exceeded", enforcing);
        }
        collector.record_spans("body", &spans);
        scan_displayed_text("body", &text, &spans, policy, &custom_rules, &mut collector);
        scan_data_uris("body", &text, 0, policy, &custom_rules, &mut collector);
        return collector.into_report();
    }

    // 4. Generic binary fallback: inspect printable ASCII runs (read-only)
    let notes = recording_notes(bytes);
    let read = notes.as_deref().unwrap_or(bytes);
    let printable = extract_printable_runs(read, MAX_ZIP_TOTAL_BYTES);
    if !printable.is_empty() {
        let (spans, cap_hit) = scan_text_spans(&printable, "", policy, &custom_rules);
        if cap_hit {
            collector.record_inspection_failure(
                "body",
                "DLP span match cap exceeded in binary printable scan",
                enforcing,
            );
        }
        collector.record_spans("body", &spans);
    }

    collector.into_report()
}

/// Scan and enforce `policy` on `bytes`:
/// - If any matched finding triggers [`DlpAction::Block`], sets `report.blocked = true` and
///   returns `(report, None)`.
/// - If any matched finding triggers [`DlpAction::Redact`], performs inline redaction for plain
///   text / CSV / HTML / SVG / XML / JSON / Markdown and redactable OOXML/ODF XML parts,
///   preserving valid ZIP structure and XML escaping, and returns `(report, Some(redacted_bytes))`.
/// - **Fail-closed guarantee:** Whenever a [`DlpAction::Redact`] finding occurs in a format or part
///   that cannot be safely rewritten (PDF, binary, non-redactable OOXML/ODF part, non-XML ZIP
///   member, XML attribute/comment/split run, malformed XML, oversized ZIP, or failed rebuild),
///   or an enforcing policy hits an inspection limit / malformed container, sets `report.blocked = true`
///   and returns `(report, None)` rather than releasing unredacted sensitive data.
pub fn redact_bytes_dlp(
    bytes: &[u8],
    file_type: &str,
    filename: &str,
    policy: &DlpPolicy,
) -> (DlpReport, Option<Vec<u8>>) {
    if !policy.enabled || bytes.is_empty() {
        return (DlpReport::empty(&policy.name), Some(bytes.to_vec()));
    }

    let _timer = picture_text::FileTimer::start();
    let custom_rules = compile_custom_rules(policy);
    let mut collector = FindingCollector::new(&policy.name);
    let enforcing = policy.is_enforcing();

    // 1. OOXML / ODF / generic ZIP archives
    if is_zip_container(bytes, file_type) {
        match open_zip_validated(bytes) {
            Ok(mut archive) => {
                let comment = String::from_utf8_lossy(archive.comment()).into_owned();
                let (spans, _) = scan_text_spans(&comment, "", policy, &custom_rules);
                collector.record_spans("zip:comment", &spans);
                let total_entries = archive.len();
                if total_entries > MAX_ZIP_ENTRIES {
                    collector.record_inspection_failure(
                        "zip",
                        &format!(
                            "ZIP entry count ({total_entries}) exceeds DLP inspection cap ({MAX_ZIP_ENTRIES})"
                        ),
                        enforcing,
                    );
                }

                let mut entries_out: Vec<(String, Vec<u8>, CompressionMethod)> = Vec::new();
                let mut total_scanned_bytes = 0usize;
                let mut packed = Packed::new(bytes);
                let mut total_passthrough_bytes = 0usize;
                let mut any_xml_modified = false;
                let mut any_unredacted_sensitive = collector.has_redact_finding;
                let mut can_rebuild_zip = total_entries <= MAX_ZIP_ENTRIES;

                for i in 0..total_entries.min(MAX_ZIP_ENTRIES) {
                    let Ok(entry) = archive.by_index(i) else {
                        can_rebuild_zip = false;
                        collector.record_inspection_failure(
                            "zip",
                            &format!("Failed to open ZIP entry #{i} during DLP redaction"),
                            enforcing,
                        );
                        continue;
                    };
                    if entry.is_dir() {
                        continue;
                    }
                    let (name, invalid_name) = match entry.name() {
                        Ok(n) => (n.into_owned(), false),
                        Err(_) => (String::from_utf8_lossy(entry.name_raw()).into_owned(), true),
                    };
                    if invalid_name {
                        can_rebuild_zip = false;
                        collector.record_inspection_failure(
                            &name,
                            "ZIP entry has invalid non-UTF-8 filename",
                            enforcing,
                        );
                    }
                    let compression = match entry.compression() {
                        CompressionMethod::Stored => CompressionMethod::Stored,
                        _ => CompressionMethod::Deflated,
                    };
                    let lower_name = name.to_ascii_lowercase();
                    let named_xml = lower_name.ends_with(".xml");

                    let remaining_scan = MAX_ZIP_TOTAL_BYTES.saturating_sub(total_scanned_bytes);
                    let remaining_pass = MAX_ZIP_PASSTHROUGH_ENTRY_BYTES.min(
                        MAX_ZIP_TOTAL_PASSTHROUGH_BYTES.saturating_sub(total_passthrough_bytes),
                    );

                    if remaining_scan == 0 {
                        can_rebuild_zip = false;
                        collector.record_inspection_failure(
                            &name,
                            "ZIP aggregate DLP byte budget exhausted with remaining entries",
                            enforcing,
                        );
                        break;
                    }

                    let free = packed.free(entry.compressed_size());
                    let remaining_scan = free + remaining_scan;
                    let remaining_pass = free + remaining_pass;
                    let mut buf = Vec::new();
                    if entry
                        .take((remaining_scan + 1) as u64)
                        .read_to_end(&mut buf)
                        .is_err()
                    {
                        can_rebuild_zip = false;
                        collector.record_inspection_failure(
                            &name,
                            "ZIP entry decompression failed during DLP redaction",
                            enforcing,
                        );
                        continue;
                    }
                    let entry_truncated = buf.len() > remaining_scan;
                    if entry_truncated {
                        buf.truncate(remaining_scan);
                        can_rebuild_zip = false;
                        collector.record_inspection_failure(
                            &name,
                            "ZIP entry exceeded aggregate DLP inspection byte budget",
                            enforcing,
                        );
                    }
                    total_scanned_bytes += buf.len().saturating_sub(free);

                    let is_xml = named_xml && !picture_text::is_picture(&buf, &name);
                    let out_entry_bytes = if is_xml {
                        let (decoded, enc) = decode_text_with_encoding(&buf);
                        let xml_str = match enc {
                            TextEncoding::Utf16LeBom
                            | TextEncoding::Utf16BeBom
                            | TextEncoding::Utf16Le
                            | TextEncoding::Utf16Be => normalize_utf16_xml_decl(&decoded),
                            _ => decoded,
                        };

                        any_unredacted_sensitive |= scan_page_headers(
                            &name,
                            &xml_str,
                            policy,
                            &custom_rules,
                            &mut collector,
                        );
                        if is_redactable_ooxml_part(&name) && policy.has_any_redact_action() {
                            let outcome = scan_and_redact_xml_part(
                                &xml_str,
                                &name,
                                policy,
                                &custom_rules,
                                &mut collector,
                            );
                            if outcome.unredactable_sensitive || outcome.parse_error {
                                any_unredacted_sensitive = true;
                            }
                            let rewritten = if outcome.modified {
                                any_xml_modified = true;
                                outcome.bytes
                            } else {
                                buf
                            };
                            any_unredacted_sensitive |= scan_xml_as_shown(
                                &decode_text_with_encoding(&rewritten).0,
                                &name,
                                policy,
                                &custom_rules,
                                &mut collector,
                            );
                            // Letters given by their number are read, but cannot be rewritten.
                            if xml_str.contains(":sym ") {
                                let (left, _) = decode_text_with_encoding(&rewritten);
                                let place = format!("{name}#symbols");
                                scan_xml_text_nodes(
                                    &left,
                                    &place,
                                    policy,
                                    &custom_rules,
                                    &mut collector,
                                );
                                any_unredacted_sensitive |= collector.by_key.values().any(|f| {
                                    f.location == place && f.action_taken == DlpAction::Redact
                                });
                            }
                            rewritten
                        } else {
                            let prev_redact = collector.has_redact_finding;
                            scan_xml_text_nodes(
                                &xml_str,
                                &name,
                                policy,
                                &custom_rules,
                                &mut collector,
                            );
                            // Any Redact finding inside a non-redactable XML part (e.g. customXml/*.xml,
                            // styles.xml) cannot be rewritten in-place -> fail closed.
                            if collector.has_redact_finding
                                && (!prev_redact
                                    || collector.by_key.values().any(|f| {
                                        f.location == name && f.action_taken == DlpAction::Redact
                                    }))
                            {
                                any_unredacted_sensitive = true;
                            }
                            buf
                        }
                    } else {
                        let new_redact = scan_zip_member_bytes(
                            &name,
                            &buf,
                            1,
                            policy,
                            &custom_rules,
                            &mut collector,
                        );
                        let inside = format!("{name}/");
                        if new_redact
                            || collector.by_key.values().any(|f| {
                                (f.location == name || f.location.starts_with(&inside))
                                    && f.action_taken == DlpAction::Redact
                            })
                        {
                            any_unredacted_sensitive = true;
                        }
                        buf
                    };

                    if out_entry_bytes.len() > remaining_pass {
                        can_rebuild_zip = false;
                    } else if can_rebuild_zip {
                        total_passthrough_bytes += out_entry_bytes.len().saturating_sub(free);
                        entries_out.push((name, out_entry_bytes, compression));
                    }

                    if entry_truncated {
                        break;
                    }
                }

                if any_unredacted_sensitive {
                    collector.record_inspection_failure(
                        "zip",
                        "Sensitive content requiring redaction occurred in non-redactable ZIP/XML part",
                        true,
                    );
                }

                if collector.blocked {
                    let report = collector.into_report();
                    return (report, None);
                }

                if collector.has_redact_finding || any_xml_modified {
                    if can_rebuild_zip && any_xml_modified {
                        let mut out_cursor = Cursor::new(Vec::with_capacity(bytes.len()));
                        let build_ok = {
                            let mut zw = ZipWriter::new(&mut out_cursor);
                            let mut ok = true;
                            for (name, data, method) in &entries_out {
                                let opts = SimpleFileOptions::default().compression_method(*method);
                                if zw.start_file(name, opts).is_err() || zw.write_all(data).is_err()
                                {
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
                    // Fail closed: redaction was required but ZIP could not be safely rebuilt.
                    collector.record_inspection_failure(
                        "zip",
                        "ZIP archive could not be safely rebuilt after DLP redaction",
                        true,
                    );
                    let report = collector.into_report();
                    return (report, None);
                }

                let report = collector.into_report();
                return (report, Some(bytes.to_vec()));
            }
            Err(reason) => {
                collector.record_inspection_failure(
                    "zip",
                    &format!("ZIP structural validation failed: {reason}"),
                    enforcing,
                );
                let printable = extract_printable_runs(bytes, MAX_ZIP_TOTAL_BYTES);
                if !printable.is_empty() {
                    let (spans, _) = scan_text_spans(&printable, "", policy, &custom_rules);
                    collector.record_spans("body", &spans);
                }
                if collector.has_redact_finding {
                    collector.blocked = true;
                }
                let report = collector.into_report();
                if report.blocked {
                    return (report, None);
                }
                return (report, Some(bytes.to_vec()));
            }
        }
    }

    // 2. PDF documents (inline PDF stream rewriting is not supported; fail closed on Redact findings)
    if looks_like_pdf(bytes, file_type, filename) {
        let pdf = extract_pdf_text(bytes);
        scan_attachments("pdf", &pdf, 0, policy, &custom_rules, &mut collector);
        if !(pdf.text.is_empty() && pdf.joined.is_empty()) {
            let (spans, cap_hit) = scan_text_spans(&pdf.text, "", policy, &custom_rules);
            if cap_hit {
                collector.record_inspection_failure(
                    "pdf:text",
                    "DLP span match cap exceeded in PDF text",
                    enforcing,
                );
            }
            collector.record_spans("pdf:text", &spans);
            scan_again(
                "pdf:text",
                &pdf.text,
                &spans,
                &pdf.joined,
                policy,
                &custom_rules,
                &mut collector,
            );
        }
        if pdf.truncated {
            collector.record_inspection_failure(
                "pdf",
                pdf.reason
                    .as_deref()
                    .unwrap_or("PDF inspection truncated or incomplete"),
                enforcing,
            );
        }
        if collector.has_redact_finding {
            collector.record_inspection_failure(
                "pdf",
                "PDF format cannot be safely inline-redacted; failing closed",
                true,
            );
        }
        let report = collector.into_report();
        if report.blocked {
            return (report, None);
        }
        return (report, Some(bytes.to_vec()));
    }

    // The contents of these can be read but not rewritten.
    if is_other_container(bytes) {
        scan_nested_container(filename, bytes, 0, policy, &custom_rules, &mut collector);
        if collector.has_redact_finding {
            collector.record_inspection_failure(
                filename,
                "Sensitive content inside this format cannot be redacted; failing closed",
                true,
            );
        }
        let blocked = collector.blocked;
        return (collector.into_report(), (!blocked).then(|| bytes.to_vec()));
    }

    // RTF is text as well, but nothing can be redacted inside the files embedded in it.
    scan_rtf_objects(filename, bytes, 0, policy, &custom_rules, &mut collector);
    if collector.has_redact_finding {
        collector.record_inspection_failure(
            filename,
            "Sensitive content in an embedded file cannot be redacted; failing closed",
            true,
        );
    }
    if collector.blocked {
        return (collector.into_report(), None);
    }

    // Emails are text, so step 3 redacts them too, but it cannot reach inside encoded parts.
    if is_email(bytes, filename) {
        scan_email_parts(
            "email",
            bytes,
            0,
            false,
            policy,
            &custom_rules,
            &mut collector,
        );
        if collector.has_redact_finding {
            collector.record_inspection_failure(
                "email",
                "Sensitive content in an encoded email part cannot be redacted; failing closed",
                true,
            );
        }
        if collector.blocked {
            return (collector.into_report(), None);
        }
    }

    scan_picture(filename, bytes, policy, &custom_rules, &mut collector);
    if collector.has_redact_finding {
        collector.record_inspection_failure(
            filename,
            "Sensitive content in a picture cannot be redacted; failing closed",
            true,
        );
    }
    if collector.blocked {
        return (collector.into_report(), None);
    }

    // 3. Plain text / CSV / HTML / SVG / XML / JSON / Markdown (inline redaction supported)
    if is_text_format(bytes, file_type, filename) {
        let (text, enc) = decode_text_with_encoding(bytes);
        scan_data_uris("body", &text, 0, policy, &custom_rules, &mut collector);
        if collector.has_redact_finding {
            collector.record_inspection_failure(
                "body",
                "Sensitive content in a picture or file written into the page cannot be redacted; failing closed",
                true,
            );
        }
        let (spans, cap_hit) = scan_text_spans(&text, "", policy, &custom_rules);
        if cap_hit {
            collector.record_inspection_failure("body", "DLP span match cap exceeded", enforcing);
        }
        collector.record_spans("body", &spans);
        if scan_displayed_text("body", &text, &spans, policy, &custom_rules, &mut collector) {
            collector.record_inspection_failure(
                "body",
                "Sensitive content broken up by markup cannot be redacted; failing closed",
                true,
            );
        }

        if collector.blocked {
            let report = collector.into_report();
            return (report, None);
        }

        let (redacted_text, changed, overflowed) =
            apply_redactions(&text, &spans, policy.bounded_redaction_marker());
        if overflowed {
            collector.record_inspection_failure(
                "body",
                "Redacted output exceeded maximum size cap; failing closed",
                true,
            );
            let report = collector.into_report();
            return (report, None);
        }
        if changed && needs_redaction(&redacted_text, policy, &custom_rules) {
            collector.record_inspection_failure(
                "body",
                "Sensitive content remained after redaction; failing closed",
                true,
            );
            return (collector.into_report(), None);
        }
        if changed {
            collector.redacted = true;
            let report = collector.into_report();
            let out_bytes = encode_text_with_encoding(&redacted_text, enc);
            return (report, Some(out_bytes));
        }
        if collector.has_redact_finding {
            collector.record_inspection_failure(
                "body",
                "Sensitive spans requiring redaction were not rewritten; failing closed",
                true,
            );
            let report = collector.into_report();
            return (report, None);
        }

        let report = collector.into_report();
        return (report, Some(bytes.to_vec()));
    }

    // 4. Generic binary fallback (inline redaction unsupported; fail closed on Redact or Block)
    let printable = extract_printable_runs(bytes, MAX_ZIP_TOTAL_BYTES);
    if !printable.is_empty() {
        let (spans, cap_hit) = scan_text_spans(&printable, "", policy, &custom_rules);
        if cap_hit {
            collector.record_inspection_failure(
                "body",
                "DLP span match cap exceeded in binary printable scan",
                enforcing,
            );
        }
        collector.record_spans("body", &spans);
    }
    if collector.has_redact_finding {
        collector.record_inspection_failure(
            "body",
            "Binary file format cannot be safely inline-redacted; failing closed",
            true,
        );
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
pub struct ProactiveDlpService {
    default_policy: Option<DlpPolicy>,
}

impl ProactiveDlpService {
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct a `ProactiveDlpService` configured with a server-side [`DlpPolicy`].
    pub fn with_policy(policy: DlpPolicy) -> Self {
        Self {
            default_policy: Some(policy),
        }
    }
}

impl ProactiveDlpService {
    /// Execute DLP scanning / redaction synchronously on the calling thread
    /// (used by the seccomp-isolated `--parser-worker` subprocess).
    pub fn execute_sync(&self, req: &ServiceRequest) -> anyhow::Result<ServiceOutput> {
        let policy = if let Some(mode) = req.param_str("policy_mode") {
            DlpPolicy::from_mode(mode)
        } else if let Some(ref server_policy) = self.default_policy {
            server_policy.clone()
        } else {
            DlpPolicy::preset_default()
        };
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
        Ok(build_dlp_service_output(
            report,
            redacted_opt,
            &req.file_name,
        ))
    }
}

fn build_dlp_service_output(
    report: DlpReport,
    redacted_opt: Option<Vec<u8>>,
    file_name: &str,
) -> ServiceOutput {
    let mut out = ResultBuilder::new();
    if report.findings.is_empty() {
        return out.build();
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
                format!("redacted_{file_name}"),
                redacted_bytes,
                "Proactive DLP redacted copy (sensitive values replaced)",
            );
        }
    }

    out.build()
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
        // NEVER honor untrusted inline `DlpPolicy` objects from `service_params["policy"]`.
        // Resolve ONLY from the allowlisted `policy_mode` preset or the server-configured policy.
        let policy = if let Some(mode) = req.param_str("policy_mode") {
            DlpPolicy::from_mode(mode)
        } else if let Some(ref server_policy) = self.default_policy {
            server_policy.clone()
        } else {
            DlpPolicy::preset_default()
        };

        let file_bytes = Arc::clone(&req.file_bytes);
        let file_type = req.file_info.file_type.clone();
        let file_name = req.file_name.clone();

        let (report, redacted_opt) = tokio::task::spawn_blocking(move || {
            if policy.has_any_redact_action() {
                redact_bytes_dlp(&file_bytes, &file_type, &file_name, &policy)
            } else {
                let rep = scan_bytes_dlp(&file_bytes, &file_type, &file_name, &policy);
                (rep, None)
            }
        })
        .await
        .map_err(|e| anyhow::anyhow!("ProactiveDlp worker task failed: {e}"))?;

        Ok(build_dlp_service_output(
            report,
            redacted_opt,
            &req.file_name,
        ))
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use base64::Engine as _;
    use chrono::Utc;
    use gantry_identify::identify_bytes_with_name;
    use gantry_models::{BodyFormat, FileInfo, DEFAULT_CLASSIFICATION};

    use super::*;

    /// Without the pairing in one pass, this took a minute.
    #[test]
    fn private_keys_are_found_whole_in_one_pass() {
        let line = &patterns().pem_line;
        let begin = "-----BEGIN RSA PRIVATE KEY-----";
        let end = "-----END RSA PRIVATE KEY-----";
        let key = format!("{begin}\nQUJD\n{end}");
        let found = |text: &str| -> Vec<(String, bool)> {
            let keys = private_keys(text, line);
            keys.into_iter()
                .map(|(at, whole)| (text[at].to_string(), whole))
                .collect()
        };
        let text = format!("{end} a {key} b {key} c {begin} d {begin}");
        let whole = (key.clone(), true);
        let half = (begin.to_string(), false);
        assert_eq!(found(&text), [whole.clone(), whole, half.clone(), half]);
        let text = format!("{begin} a {key} b");
        assert_eq!(found(&text), [(format!("{begin} a {key}"), true)]);

        let started = std::time::Instant::now();
        let many = format!("{begin}\n").repeat(60_000);
        let report = scan_bytes_dlp(many.as_bytes(), "", "a.txt", &DlpPolicy::preset_strict());
        assert!(
            report.blocked && started.elapsed().as_secs() < 30,
            "{:?}",
            started.elapsed()
        );
    }
    use crate::sdk::{DefaultSignatureProvider, NoopListLookup};

    fn legacy_file(content: &[u8]) -> Vec<u8> {
        let mut file = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
        file.create_stream("/Package")
            .unwrap()
            .write_all(content)
            .unwrap();
        file.flush().unwrap();
        file.into_inner().into_inner()
    }

    #[test]
    fn documents_inside_legacy_files_are_read_as_displayed() {
        let policy = DlpPolicy::preset_redact();
        for embedded in [
            &br"{\rtf1 Card 4111 {\b 1111} 1111 1111}"[..],
            b"<html><body>Card 4111 <b>1111</b> 1111 1111</body></html>",
        ] {
            let report = scan_bytes_dlp(&legacy_file(embedded), "", "a.doc", &policy);
            assert!(report.total_matches > 0, "{report:?}");
        }
    }

    #[test]
    fn many_small_files_cannot_unpack_without_end() {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), Default::default());
        gz.write_all(&vec![0; MAX_ZIP_TOTAL_BYTES - 1]).unwrap();
        let bomb = gz.finish().unwrap();
        let names: Vec<String> = (0..200).map(|i| format!("{i}.gz")).collect();
        let entries: Vec<(&str, &[u8])> = names.iter().map(|n| (&n[..], &bomb[..])).collect();
        let mut collector = FindingCollector::new("test");
        let policy = DlpPolicy::preset_redact();
        for (name, bytes) in &entries {
            scan_nested_container(name, bytes, 1, &policy, &[], &mut collector);
        }
        assert_eq!(collector.unpack_budget, 0);
        assert!(collector.truncated && collector.blocked);
    }

    #[test]
    fn legacy_files_nested_out_of_reach_are_reported() {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), Default::default());
        gz.write_all(b"Card 4111 1111 1111 1111").unwrap();
        let mut nested = gz.finish().unwrap();
        for _ in 0..=MAX_NESTING {
            nested = legacy_file(&nested);
        }
        let report = scan_bytes_dlp(&nested, "", "a.doc", &DlpPolicy::preset_redact());
        assert!(report.truncated || report.blocked, "{report:?}");
    }

    #[test]
    fn redaction_fails_closed_on_content_nested_out_of_reach() {
        let policy = DlpPolicy::preset_redact();
        let card = b"<p>Card 4111 1111 1111 1111</p>";
        let nested = make_zip(&[("a.zip", &make_zip(&[("page.html", card)]))]);
        let email = format!(
            "From: a@example.com\r\nTo: b@example.com\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{}",
            base64::engine::general_purpose::STANDARD.encode(card)
        );
        for (bytes, name) in [(nested, "n.zip"), (email.into_bytes(), "m.eml")] {
            let (report, output) = redact_bytes_dlp(&bytes, "", name, &policy);
            assert!(report.total_matches > 0, "{name}");
            assert!(
                output.is_none(),
                "{name} was released with the card number in it"
            );
        }
    }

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

        // Three groups of digits in the middle of many others are figures or a drawing.
        let count = |text: &str| {
            scan_bytes_dlp(text.as_bytes(), "text/plain", "a.txt", &policy).total_matches
        };
        assert_eq!(count("Total 430 118 123 456 782 547 90 1012"), 0);
        assert_eq!(count("M22 24-29 71 0 57 123 456 782 333 103z"), 0);
        for one in [
            "Total 430 118 TFN 123 456 782 547 90 1012",
            "Lee,123 456 782,1990-01-01",
            "Lee 14 123 456 782 2020",
            "1 2 3\n123 456 782\n4 5 6 7 8",
            "1 2 3 4 5 6\t123 456 782\t4 5 6 7 8",
        ] {
            assert_eq!(count(one), 1, "{one}");
        }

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
    fn the_decimals_of_a_number_are_not_a_card() {
        let count = |text: &str| {
            let report = scan_bytes_dlp(text.as_bytes(), "", "a.csv", &DlpPolicy::preset_strict());
            let cards = report
                .findings
                .iter()
                .filter(|f| f.rule_id == "DLP-CC-LUHN");
            cards.map(|f| f.count).sum::<usize>()
        };
        assert_eq!(count("0.4111111111111111,-3.4111111111111111\n"), 0);
        assert_eq!(count("Card.4111111111111111\n"), 1);
        assert_eq!(count("4111111111111111,4111 1111 1111 1111\n"), 2);
    }

    #[test]
    fn iban_mod97_and_us_ssn_validation() {
        assert!(iban_mod97_valid("GB82 WEST 1234 5698 7654 32"));
        assert!(iban_mod97_valid("DE89370400440532013000"));
        assert!(!iban_mod97_valid("GB82 WEST 1234 5698 7654 33"));
        // The checksum is right, but there is no such country.
        let made_up = (0..97)
            .map(|check| format!("DF{check:02}1234567890123456"))
            .find(|iban| {
                let digits = format!("{}1315{}", &iban[4..], &iban[2..4]);
                let left = digits
                    .bytes()
                    .fold(0, |rem, b| (rem * 10 + u32::from(b - b'0')) % 97);
                left == 1
            })
            .unwrap();
        assert!(!iban_mod97_valid(&made_up), "{made_up}");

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
            zip::ZipArchive::new(Cursor::new(&out_bytes)).expect("output must be valid ZIP");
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

        let svc = ProactiveDlpService::with_policy(policy);
        let req = make_request("leak.txt", payload.into_bytes(), BTreeMap::new());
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

    #[test]
    fn number_that_follows_other_digits_is_still_found() {
        let policy = DlpPolicy {
            pii_action: DlpAction::Block,
            financial_action: DlpAction::Block,
            ..DlpPolicy::default()
        };
        for (text, rule) in [
            ("born 1990 123 456 782 tfn", "DLP-AU-TFN"),
            ("ref 5500 4111 1111 1111 1111", "DLP-CC-LUHN"),
        ] {
            let report = scan_bytes_dlp(text.as_bytes(), "text/plain", "a.txt", &policy);
            assert!(
                report.findings.iter().any(|f| f.rule_id == rule),
                "{text}: {report:?}"
            );
        }
    }

    fn pdf_tfn_test_doc(
        font_file_dict: lopdf::Dictionary,
        font_body: &str,
        metadata: Option<&str>,
        use_object_streams: bool,
    ) -> Vec<u8> {
        use lopdf::dictionary;
        let mut doc = lopdf::Document::with_version("1.7");
        let pages_id = doc.new_object_id();
        let font_file = doc.add_object(lopdf::Stream::new(
            font_file_dict,
            font_body.as_bytes().to_vec(),
        ));
        let descriptor = doc.add_object(dictionary! {
            "Type" => "FontDescriptor",
            "FontName" => "Demo",
            "FontFile3" => font_file,
        });
        let font = doc.add_object(dictionary! {
            "Type" => "Font", "Subtype" => "Type1", "BaseFont" => "Demo",
            "FontDescriptor" => descriptor,
            "Widths" => vec![684.into(), 312.into(), 576.into()],
        });
        let content = doc.add_object(lopdf::Stream::new(
            lopdf::Dictionary::new(),
            b"BT /F1 12 Tf (Playbook overview) Tj ET".to_vec(),
        ));
        let page_id = doc.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id,
            "Contents" => content,
            "Resources" => dictionary! { "Font" => dictionary! { "F1" => font } },
        });
        doc.objects.insert(
            pages_id,
            lopdf::Object::Dictionary(dictionary! {
                "Type" => "Pages",
                "Kids" => vec![page_id.into()],
                "Count" => 1,
            }),
        );
        let mut catalog = dictionary! { "Type" => "Catalog", "Pages" => pages_id };
        if let Some(xmp) = metadata {
            // Textual XMP metadata that happens to carry a font-like `/Length1` key.
            let meta = doc.add_object(lopdf::Stream::new(
                dictionary! { "Type" => "Metadata", "Subtype" => "XML", "Length1" => 0 },
                xmp.as_bytes().to_vec(),
            ));
            catalog.set("Metadata", meta);
        }
        let catalog_id = doc.add_object(catalog);
        doc.trailer.set("Root", catalog_id);
        let mut pdf = Vec::new();
        if use_object_streams {
            let opts = lopdf::SaveOptions::builder()
                .use_object_streams(true)
                .use_xref_streams(true)
                .compression_level(6)
                .build();
            doc.save_with_options(&mut pdf, opts).unwrap();
        } else {
            doc.save_to(&mut pdf).unwrap();
        }
        pdf
    }

    fn tfn_findings(pdf: &[u8]) -> Vec<DlpFinding> {
        scan_bytes_dlp(
            pdf,
            "document/pdf",
            "playbook.pdf",
            &DlpPolicy::preset_default(),
        )
        .findings
        .into_iter()
        .filter(|f| f.rule_id == "DLP-AU-TFN")
        .collect()
    }

    #[test]
    fn pdf_font_and_object_stream_integers_are_not_scanned_as_tfns() {
        // GRiCk playbook false positive: glyph-width arrays such as `[591 607 610]` in a font
        // program / compressed object stream passed the 3-3-3 TFN format + mod-11 checksum.
        use lopdf::dictionary;
        let widths = "[684 312 576 591 607 610 628 534] [367 367 210 210]";
        for objstm in [false, true] {
            let pdf = pdf_tfn_test_doc(dictionary! { "Subtype" => "Type1C" }, widths, None, objstm);
            let hits = tfn_findings(&pdf);
            assert!(
                hits.is_empty(),
                "font program integers must not be reported as TFNs (objstm={objstm}): {hits:?}"
            );
        }
        // Sanity: the same digits are a checksum-valid TFN.
        assert!(au_tfn_valid("591607610"));
    }

    #[test]
    fn pdf_textual_metadata_with_font_like_keys_is_still_scanned() {
        // A `/Length1` key alone must not cause a textual stream to be skipped.
        use lopdf::dictionary;
        let xmp =
            "<x:xmpmeta><dc:description>Employee TFN: 123 456 782</dc:description></x:xmpmeta>";
        let pdf = pdf_tfn_test_doc(
            dictionary! { "Subtype" => "Type1C" },
            "[684 312 576]",
            Some(xmp),
            false,
        );
        assert_eq!(
            tfn_findings(&pdf).len(),
            1,
            "TFN in XMP metadata must be detected"
        );
    }
}
