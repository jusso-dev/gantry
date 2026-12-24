use std::collections::{BTreeSet, HashSet};
use std::net::IpAddr;
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{anyhow, bail};
use chrono::Utc;
use gantry_markings::ClassificationEngine;
use gantry_models::gatekeeper::{
    IocReputationResult, MetaDefenderQuotaBucket, MetaDefenderStatusSnapshot, TrueTypeCheckResult,
};
use gantry_models::{
    list_entry_id, BadlistEntry, ListEntryType, ListFileInfo, ListHashes, ListSource, Signature,
    SignatureStatus, Stats, TagEntry, DEFAULT_CLASSIFICATION,
};
use reqwest::header::ACCEPT;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::external_intel::{build_pinned_http_client, is_tlp_red};
use crate::yara_scanner::{check_rules, parse_yara_rules, MetaValue, YaraRule};

const MD_HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_FEED_ERRORS: usize = 50;
const MAX_MD_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_FEED_INPUT_BYTES: usize = 32 * 1024 * 1024;
const MAX_FEED_LINE_BYTES: usize = 16 * 1024;
const MAX_FEED_ENTRIES_HARD_CAP: usize = 100_000;
const MAX_YARA_BUNDLE_RULES_HARD_CAP: usize = 5_000;
/// TLP:CLEAR classification level (`TLP:CLEAR`, `TLP:WHITE`, `UNRESTRICTED`, `UNCLASSIFIED`).
const TLP_CLEAR_MAX_LEVEL: i32 = 100;

// ============================================================================
// 1. True-Type Verification Gate
// ============================================================================

/// Extract the lowercase extension from a filename, ignoring path components,
/// trailing dots/whitespace (which Windows silently strips), and dotfiles without
/// an extension (e.g. `.gitignore`).
fn extract_lowercase_extension(filename: &str) -> Option<String> {
    let trimmed = filename.trim();
    if trimmed.is_empty() {
        return None;
    }
    let basename = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed)
        .trim()
        .trim_end_matches(|c: char| c == '.' || c.is_whitespace());
    if basename.is_empty() {
        return None;
    }
    let candidate = if let Some(stripped) = basename.strip_prefix('.') {
        // Leading dot is a hidden-file marker, not an extension separator.
        stripped
    } else {
        basename
    };
    let (_, ext) = candidate.rsplit_once('.')?;
    let ext_clean = ext.trim().to_ascii_lowercase();
    if ext_clean.is_empty() {
        None
    } else {
        Some(ext_clean)
    }
}

/// Map common file extensions to allowed `gantry-identify` `file_type` prefixes.
///
/// Generic/unconstrained extensions (`.bin`, `.tmp`, `.dat`) and unknown extensions
/// return `None` so they do not trigger false positives.
fn allowed_type_prefixes_for_ext(ext: &str) -> Option<&'static [&'static str]> {
    match ext {
        // Generic binary/temp containers — intentionally unconstrained.
        "bin" | "tmp" | "dat" => None,

        // Documents
        "pdf" => Some(&["document/pdf"]),
        "docx" | "docm" => Some(&[
            "document/office/word",
            "document/office/unknown",
            "document/office/passwordprotected",
            "archive/zip",
        ]),
        "xlsx" | "xlsm" => Some(&[
            "document/office/excel",
            "document/office/unknown",
            "document/office/passwordprotected",
            "archive/zip",
        ]),
        "pptx" | "pptm" => Some(&[
            "document/office/powerpoint",
            "document/office/unknown",
            "document/office/passwordprotected",
            "archive/zip",
        ]),
        "doc" => Some(&[
            "document/office/word",
            "document/office/ole",
            "document/office/rtf",
            "document/office/passwordprotected",
        ]),
        "xls" => Some(&[
            "document/office/excel",
            "document/office/ole",
            "document/office/passwordprotected",
        ]),
        "ppt" => Some(&[
            "document/office/powerpoint",
            "document/office/ole",
            "document/office/passwordprotected",
        ]),
        "odt" => Some(&["document/odt/text", "archive/zip"]),
        "ods" => Some(&["document/odt/spreadsheet", "archive/zip"]),
        "odp" => Some(&["document/odt/presentation", "archive/zip"]),
        "rtf" => Some(&["document/office/rtf"]),

        // Web & Vector Graphics
        "html" | "htm" => Some(&["code/html", "code/xml", "text/html", "text/plain"]),
        "svg" => Some(&["image/svg", "code/xml", "code/html", "text/plain"]),

        // Raster Images
        "jpg" | "jpeg" => Some(&["image/jpeg"]),
        "png" => Some(&["image/png"]),
        "gif" => Some(&["image/gif"]),
        "bmp" => Some(&["image/bmp"]),
        "webp" => Some(&["image/webp"]),

        // Archives
        "zip" => Some(&["archive/zip"]),
        "gz" | "tgz" => Some(&["archive/gzip"]),
        "tar" => Some(&["archive/tar"]),
        "7z" => Some(&["archive/7-zip"]),

        // Email & Plain / Tabular Text
        "eml" => Some(&["document/email", "text/plain"]),
        "csv" => Some(&["text/csv", "text/plain"]),
        "txt" => Some(&["text/plain", "text/"]),

        // Executables & Scripts
        "exe" | "dll" => Some(&["executable/windows/"]),
        "ps1" => Some(&["code/powershell", "text/plain"]),
        "sh" => Some(&["code/shell", "text/plain"]),
        "py" => Some(&["code/python", "text/plain"]),
        "js" => Some(&["code/javascript", "text/plain"]),

        _ => None,
    }
}

/// Compare a file's claimed extension against its detected `gantry-identify` true file type.
///
/// Flags `mismatch = true` with an explanatory `reason` when an executable, script, archive,
/// or incompatible container masquerades under a mismatched extension, while avoiding false
/// positives on legitimate container subtypes (e.g. minimal `.docx` as `archive/zip`, `.csv`
/// as `text/plain`, `.eml` as `text/plain`, or unconstrained `.bin`/`.tmp`/`.dat` files).
pub fn check_true_file_type(filename: &str, detected_type: &str) -> TrueTypeCheckResult {
    let extension = extract_lowercase_extension(filename);
    let detected_clean = detected_type.trim();
    let detected_lower = detected_clean.to_ascii_lowercase();

    if let Some(ref ext) = extension {
        if let Some(allowed) = allowed_type_prefixes_for_ext(ext) {
            // Fail closed for strictly typed extensions when magic/type detection yields
            // "unknown", "empty", or an empty string.
            if detected_lower.is_empty() || detected_lower == "unknown" || detected_lower == "empty"
            {
                let label = if detected_clean.is_empty() {
                    "empty"
                } else {
                    detected_clean
                };
                return TrueTypeCheckResult {
                    filename: filename.to_string(),
                    extension: extension.clone(),
                    detected_type: detected_clean.to_string(),
                    mismatch: true,
                    reason: Some(format!(
                        "Extension '.{ext}' could not be verified: detected file type is '{label}' (expected: {})",
                        allowed.join(", ")
                    )),
                };
            }

            let matches = allowed
                .iter()
                .any(|prefix| detected_lower.starts_with(prefix));
            if !matches {
                return TrueTypeCheckResult {
                    filename: filename.to_string(),
                    extension: extension.clone(),
                    detected_type: detected_clean.to_string(),
                    mismatch: true,
                    reason: Some(format!(
                        "Extension '.{ext}' does not match detected true file type '{detected_clean}' (expected: {})",
                        allowed.join(", ")
                    )),
                };
            }
        }
    }

    TrueTypeCheckResult {
        filename: filename.to_string(),
        extension,
        detected_type: detected_clean.to_string(),
        mismatch: false,
        reason: None,
    }
}

// ============================================================================
// 2. Open-Source Threat Feed Parsers (MalwareBazaar, ThreatFox, YARA)
// ============================================================================

fn push_capped_error(errors: &mut Vec<String>, msg: String) {
    if errors.len() < MAX_FEED_ERRORS {
        errors.push(msg);
    }
}

fn is_valid_hex_of_len(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn clean_optional_field(raw: Option<&str>) -> Option<String> {
    let val = raw?.trim();
    if val.is_empty() || val.eq_ignore_ascii_case("n/a") || val.eq_ignore_ascii_case("none") {
        None
    } else {
        Some(val.to_string())
    }
}

/// Parse a single CSV record supporting quoted fields, escaped double-quotes (`""`),
/// and optional whitespace surrounding quoted fields (as emitted by Abuse.ch exports).
fn parse_csv_record(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut chars = line.chars().peekable();
    let mut in_quotes = false;

    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    current.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                current.push(c);
            }
        } else {
            match c {
                '"' if current.trim().is_empty() => {
                    current.clear();
                    in_quotes = true;
                }
                ',' => {
                    fields.push(current.trim().to_string());
                    current.clear();
                }
                _ => current.push(c),
            }
        }
    }
    fields.push(current.trim().to_string());
    fields
}

/// Parse an Abuse.ch MalwareBazaar SHA-256 feed in either plain-text (`recent_sha256.txt`)
/// or CSV export (`"first_seen_utc","sha256_hash","md5_hash","sha1_hash",...,"signature"`)
/// format into deduplicated `BadlistEntry` records capped at `max_entries`.
///
/// Returns `(entries, skipped_count, error_messages)`.
pub fn parse_malwarebazaar_sha256_feed(
    raw: &str,
    source_name: &str,
    max_entries: usize,
) -> (Vec<BadlistEntry>, usize, Vec<String>) {
    if raw.len() > MAX_FEED_INPUT_BYTES {
        return (
            Vec::new(),
            0,
            vec![format!(
                "MalwareBazaar feed exceeds maximum size limit ({} > {} bytes)",
                raw.len(),
                MAX_FEED_INPUT_BYTES
            )],
        );
    }
    let effective_max = max_entries.min(MAX_FEED_ENTRIES_HARD_CAP);
    let mut entries = Vec::new();
    let mut skipped = 0usize;
    let mut errors = Vec::new();
    let mut seen_ids = HashSet::new();
    let now = Utc::now();
    let src_label = if source_name.trim().is_empty() {
        "malwarebazaar"
    } else {
        source_name.trim()
    };

    for (line_idx, raw_line) in raw.lines().enumerate() {
        if raw_line.len() > MAX_FEED_LINE_BYTES {
            skipped += 1;
            push_capped_error(
                &mut errors,
                format!("line {}: exceeds maximum line length", line_idx + 1),
            );
            continue;
        }
        let line = raw_line.trim_start_matches('\u{FEFF}').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        if entries.len() >= effective_max {
            skipped += 1;
            continue;
        }

        let (sha256, md5, sha1, ssdeep, tlsh, file_name, file_type, signature) =
            if line.contains(',') {
                let cols = parse_csv_record(line);
                // Skip un-commented CSV header lines if present.
                if cols
                    .get(1)
                    .map(|c| c.eq_ignore_ascii_case("sha256_hash"))
                    .unwrap_or(false)
                {
                    continue;
                }
                let sha256_raw = cols.get(1).map(String::as_str).unwrap_or("").trim();
                if !is_valid_hex_of_len(sha256_raw, 64) {
                    skipped += 1;
                    push_capped_error(
                        &mut errors,
                        format!(
                            "line {}: invalid or missing SHA-256 hash in CSV row",
                            line_idx + 1
                        ),
                    );
                    continue;
                }
                let md5 = cols
                    .get(2)
                    .map(|s| s.trim())
                    .filter(|s| is_valid_hex_of_len(s, 32))
                    .map(|s| s.to_ascii_lowercase());
                let sha1 = cols
                    .get(3)
                    .map(|s| s.trim())
                    .filter(|s| is_valid_hex_of_len(s, 40))
                    .map(|s| s.to_ascii_lowercase());
                let file_name = clean_optional_field(cols.get(5).map(String::as_str));
                let file_type = clean_optional_field(cols.get(6).map(String::as_str));
                let signature = clean_optional_field(cols.get(8).map(String::as_str));
                let ssdeep = clean_optional_field(cols.get(12).map(String::as_str));
                let tlsh = clean_optional_field(cols.get(13).map(String::as_str));
                (
                    sha256_raw.to_ascii_lowercase(),
                    md5,
                    sha1,
                    ssdeep,
                    tlsh,
                    file_name,
                    file_type,
                    signature,
                )
            } else {
                let token = line.trim_matches('"').trim();
                if !is_valid_hex_of_len(token, 64) {
                    skipped += 1;
                    push_capped_error(
                        &mut errors,
                        format!("line {}: invalid SHA-256 hash '{token}'", line_idx + 1),
                    );
                    continue;
                }
                (
                    token.to_ascii_lowercase(),
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                )
            };

        let hashes = ListHashes {
            md5,
            sha1,
            sha256: Some(sha256),
            ssdeep,
            tlsh,
        };
        let id = list_entry_id("file", Some(&hashes), None, None);
        if !seen_ids.insert(id.clone()) {
            skipped += 1;
            continue;
        }

        let file_info = if file_name.is_some() || file_type.is_some() {
            Some(ListFileInfo {
                name: file_name.into_iter().collect(),
                size: None,
                file_type,
            })
        } else {
            None
        };

        let reason = match signature {
            Some(sig) => format!("MalwareBazaar: {sig}"),
            None => "MalwareBazaar SHA-256 threat feed".to_string(),
        };

        entries.push(BadlistEntry {
            id,
            entry_type: ListEntryType::File,
            hashes,
            tag: None,
            signature: None,
            file: file_info,
            classification: DEFAULT_CLASSIFICATION.to_string(),
            enabled: true,
            added: now,
            updated: now,
            expiry_ts: None,
            sources: vec![ListSource {
                name: src_label.to_string(),
                source_type: "external".to_string(),
                reason: vec![reason],
                classification: DEFAULT_CLASSIFICATION.to_string(),
            }],
        });
    }

    (entries, skipped, errors)
}

/// Extract a canonical IP address from an `ip:port` or `ip` IOC string (supporting IPv4 and IPv6).
fn extract_ip_from_ioc(raw_val: &str) -> Option<String> {
    let trimmed = raw_val.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Direct IP (IPv4 or unbracketed IPv6 without port).
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    // Bracketed IPv6 with optional port: `[2001:db8::1]:443`
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((ip_part, _)) = rest.split_once(']') {
            if let Ok(ip) = ip_part.parse::<IpAddr>() {
                return Some(ip.to_string());
            }
        }
    }
    // IPv4 with port: `198.51.100.10:8443`
    if let Some((host, port)) = trimmed.rsplit_once(':') {
        if port.chars().all(|c| c.is_ascii_digit()) {
            if let Ok(ip) = host.parse::<IpAddr>() {
                return Some(ip.to_string());
            }
        }
    }
    None
}

/// Parse an Abuse.ch ThreatFox JSON export (either API `{"data": [...]}` form,
/// bulk map `{"12345": [{...}]}`, or a bare JSON array `[...]`) into `BadlistEntry`
/// structs mapped to Gantry tag/hash types, capped at `max_entries`.
///
/// Mapping:
/// - `ip:port` / `ip` -> `TagEntry { tag_type: "network.static.ip", ... }`
/// - `domain` -> `TagEntry { tag_type: "network.static.domain", ... }`
/// - `url` -> `TagEntry { tag_type: "network.static.uri", ... }`
/// - `sha256_hash` -> file hash `BadlistEntry`
///
/// Returns `(entries, skipped_count, error_messages)`.
pub fn parse_threatfox_json_feed(
    raw: &str,
    source_name: &str,
    max_entries: usize,
) -> (Vec<BadlistEntry>, usize, Vec<String>) {
    if raw.len() > MAX_FEED_INPUT_BYTES {
        return (
            Vec::new(),
            0,
            vec![format!(
                "ThreatFox feed exceeds maximum size limit ({} > {} bytes)",
                raw.len(),
                MAX_FEED_INPUT_BYTES
            )],
        );
    }
    let effective_max = max_entries.min(MAX_FEED_ENTRIES_HARD_CAP);
    let parsed: Value = match serde_json::from_str(raw.trim_start_matches('\u{FEFF}')) {
        Ok(v) => v,
        Err(e) => return (Vec::new(), 0, vec![format!("invalid ThreatFox JSON: {e}")]),
    };

    let mut records: Vec<&Value> = Vec::new();
    match &parsed {
        Value::Array(arr) => {
            records.extend(arr.iter());
        }
        Value::Object(map) => {
            if let Some(Value::Array(data_arr)) = map.get("data") {
                records.extend(data_arr.iter());
            } else {
                // Bulk ThreatFox export format: `{ "<id>": [ { "ioc_value": ..., ... } ], ... }`
                for val in map.values() {
                    if let Some(arr) = val.as_array() {
                        records.extend(arr.iter());
                    } else if val.is_object()
                        && (val.get("ioc_value").is_some() || val.get("ioc").is_some())
                    {
                        records.push(val);
                    }
                }
            }
        }
        _ => {
            return (
                Vec::new(),
                0,
                vec!["ThreatFox JSON root must be an object or array".to_string()],
            );
        }
    }

    let mut entries = Vec::new();
    let mut skipped = 0usize;
    let mut errors = Vec::new();
    let mut seen_ids = HashSet::new();
    let now = Utc::now();
    let src_label = if source_name.trim().is_empty() {
        "threatfox"
    } else {
        source_name.trim()
    };

    for (idx, rec) in records.into_iter().enumerate() {
        if entries.len() >= effective_max {
            skipped += 1;
            continue;
        }

        let Some(obj) = rec.as_object() else {
            skipped += 1;
            push_capped_error(&mut errors, format!("record {idx}: expected JSON object"));
            continue;
        };

        let ioc_type = obj
            .get("ioc_type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let ioc_val = obj
            .get("ioc_value")
            .or_else(|| obj.get("ioc"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();

        if ioc_type.is_empty() || ioc_val.is_empty() {
            skipped += 1;
            push_capped_error(
                &mut errors,
                format!("record {idx}: missing ioc_type or ioc_value"),
            );
            continue;
        }

        let malware = obj
            .get("malware_printable")
            .or_else(|| obj.get("malware"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("unknown"))
            .unwrap_or("unknown");
        let threat_type = obj
            .get("threat_type")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let confidence = obj.get("confidence_level").and_then(Value::as_u64);

        let mut reason = format!("ThreatFox: {malware}");
        match (threat_type, confidence) {
            (Some(tt), Some(c)) => reason.push_str(&format!(" ({tt}, confidence={c})")),
            (Some(tt), None) => reason.push_str(&format!(" ({tt})")),
            (None, Some(c)) => reason.push_str(&format!(" (confidence={c})")),
            (None, None) => {}
        }

        let source = ListSource {
            name: src_label.to_string(),
            source_type: "external".to_string(),
            reason: vec![reason],
            classification: DEFAULT_CLASSIFICATION.to_string(),
        };

        match ioc_type.as_str() {
            "ip:port" | "ip" => {
                let Some(ip) = extract_ip_from_ioc(ioc_val) else {
                    skipped += 1;
                    push_capped_error(
                        &mut errors,
                        format!("record {idx}: invalid IP IOC '{ioc_val}'"),
                    );
                    continue;
                };
                let tag = TagEntry {
                    tag_type: "network.static.ip".to_string(),
                    value: ip,
                };
                let id = list_entry_id("tag", None, Some(&tag), None);
                if !seen_ids.insert(id.clone()) {
                    skipped += 1;
                    continue;
                }
                entries.push(BadlistEntry {
                    id,
                    entry_type: ListEntryType::Tag,
                    hashes: ListHashes::default(),
                    tag: Some(tag),
                    signature: None,
                    file: None,
                    classification: DEFAULT_CLASSIFICATION.to_string(),
                    enabled: true,
                    added: now,
                    updated: now,
                    expiry_ts: None,
                    sources: vec![source],
                });
            }
            "domain" => {
                let domain = ioc_val.trim_end_matches('.').to_ascii_lowercase();
                if domain.is_empty() || domain.chars().any(char::is_whitespace) {
                    skipped += 1;
                    push_capped_error(
                        &mut errors,
                        format!("record {idx}: invalid domain IOC '{ioc_val}'"),
                    );
                    continue;
                }
                let tag = TagEntry {
                    tag_type: "network.static.domain".to_string(),
                    value: domain,
                };
                let id = list_entry_id("tag", None, Some(&tag), None);
                if !seen_ids.insert(id.clone()) {
                    skipped += 1;
                    continue;
                }
                entries.push(BadlistEntry {
                    id,
                    entry_type: ListEntryType::Tag,
                    hashes: ListHashes::default(),
                    tag: Some(tag),
                    signature: None,
                    file: None,
                    classification: DEFAULT_CLASSIFICATION.to_string(),
                    enabled: true,
                    added: now,
                    updated: now,
                    expiry_ts: None,
                    sources: vec![source],
                });
            }
            "url" => {
                if ioc_val.chars().any(|c| c.is_control()) {
                    skipped += 1;
                    push_capped_error(&mut errors, format!("record {idx}: invalid URL IOC"));
                    continue;
                }
                let tag = TagEntry {
                    tag_type: "network.static.uri".to_string(),
                    value: ioc_val.to_string(),
                };
                let id = list_entry_id("tag", None, Some(&tag), None);
                if !seen_ids.insert(id.clone()) {
                    skipped += 1;
                    continue;
                }
                entries.push(BadlistEntry {
                    id,
                    entry_type: ListEntryType::Tag,
                    hashes: ListHashes::default(),
                    tag: Some(tag),
                    signature: None,
                    file: None,
                    classification: DEFAULT_CLASSIFICATION.to_string(),
                    enabled: true,
                    added: now,
                    updated: now,
                    expiry_ts: None,
                    sources: vec![source],
                });
            }
            "sha256_hash" => {
                if !is_valid_hex_of_len(ioc_val, 64) {
                    skipped += 1;
                    push_capped_error(
                        &mut errors,
                        format!("record {idx}: invalid sha256_hash '{ioc_val}'"),
                    );
                    continue;
                }
                let hashes = ListHashes {
                    sha256: Some(ioc_val.to_ascii_lowercase()),
                    ..Default::default()
                };
                let id = list_entry_id("file", Some(&hashes), None, None);
                if !seen_ids.insert(id.clone()) {
                    skipped += 1;
                    continue;
                }
                entries.push(BadlistEntry {
                    id,
                    entry_type: ListEntryType::File,
                    hashes,
                    tag: None,
                    signature: None,
                    file: None,
                    classification: DEFAULT_CLASSIFICATION.to_string(),
                    enabled: true,
                    added: now,
                    updated: now,
                    expiry_ts: None,
                    sources: vec![source],
                });
            }
            _ => {
                // Unsupported IOC types (e.g. md5_hash, sha1_hash) are cleanly skipped.
                skipped += 1;
            }
        }
    }

    (entries, skipped, errors)
}

// ============================================================================
// 3. YARA Multi-Rule Bundle Importer
// ============================================================================

fn next_char_len(s: &str, idx: usize) -> usize {
    s.get(idx..)
        .and_then(|rest| rest.chars().next())
        .map(char::len_utf8)
        .unwrap_or(1)
}

fn skip_ws_and_comments(s: &str, pos: &mut usize) {
    let bytes = s.as_bytes();
    let len = bytes.len();
    loop {
        while *pos < len && bytes[*pos].is_ascii_whitespace() {
            *pos += 1;
        }
        if *pos + 1 < len && bytes[*pos] == b'/' && bytes[*pos + 1] == b'/' {
            *pos += 2;
            while *pos < len && bytes[*pos] != b'\n' {
                *pos += 1;
            }
            continue;
        }
        if *pos + 1 < len && bytes[*pos] == b'/' && bytes[*pos + 1] == b'*' {
            *pos += 2;
            while *pos + 1 < len && !(bytes[*pos] == b'*' && bytes[*pos + 1] == b'/') {
                *pos += 1;
            }
            if *pos + 1 < len {
                *pos += 2;
            } else {
                *pos = len;
            }
            continue;
        }
        break;
    }
}

fn read_ident_at(s: &str, pos: &mut usize) -> Option<String> {
    let bytes = s.as_bytes();
    let start = *pos;
    if start >= bytes.len() || !(bytes[start].is_ascii_alphabetic() || bytes[start] == b'_') {
        return None;
    }
    while *pos < bytes.len() && (bytes[*pos].is_ascii_alphanumeric() || bytes[*pos] == b'_') {
        *pos += 1;
    }
    Some(s[start..*pos].to_string())
}

/// Find the matching `}` for the opening `{` of a YARA rule body, respecting
/// comments, double-quoted strings, regex literals (`= /.../`), and nested `{ ... }` hex patterns.
fn find_matching_rule_brace(s: &str, open_pos: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let len = bytes.len();
    let mut depth = 0usize;
    let mut i = open_pos;
    let mut in_str = false;
    let mut in_regex = false;

    while i < len {
        let b = bytes[i];
        if b >= 0x80 {
            i += next_char_len(s, i);
            continue;
        }
        if in_str {
            if b == b'\\' && i + 1 < len {
                i += 1;
                i += next_char_len(s, i);
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if in_regex {
            if b == b'\\' && i + 1 < len {
                i += 1;
                i += next_char_len(s, i);
                continue;
            }
            if b == b'/' {
                in_regex = false;
            }
            i += 1;
            continue;
        }
        // Comments outside strings/regexes
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = if i + 1 < len { i + 2 } else { len };
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'/' => {
                if s.get(..i)
                    .map(|p| p.trim_end().ends_with('='))
                    .unwrap_or(false)
                {
                    in_regex = true;
                }
            }
            b'{' => depth += 1,
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Split a multi-rule `.yar`/`.yara` bundle into individual rule source slices while
/// ignoring top-level comments and `import`/`include` directives.
fn split_yara_rule_blocks(raw: &str) -> Vec<Result<String, String>> {
    let bytes = raw.as_bytes();
    let len = bytes.len();
    let mut pos = 0usize;
    let mut blocks = Vec::new();

    while pos < len {
        skip_ws_and_comments(raw, &mut pos);
        if pos >= len {
            break;
        }

        let token_start = pos;
        let Some(first_word) = read_ident_at(raw, &mut pos) else {
            pos += next_char_len(raw, pos);
            continue;
        };

        if matches!(first_word.as_str(), "import" | "include") {
            // Skip directive argument through the end of the line.
            while pos < len && bytes[pos] != b'\n' {
                pos += 1;
            }
            continue;
        }

        let mut kw = first_word;
        while matches!(kw.as_str(), "private" | "global") {
            skip_ws_and_comments(raw, &mut pos);
            match read_ident_at(raw, &mut pos) {
                Some(next_kw) => kw = next_kw,
                None => break,
            }
        }

        if kw != "rule" {
            // Skip unexpected top-level token so scanning continues safely.
            continue;
        }

        // Advance to opening `{` of the rule body, skipping name, optional `: tags`, and comments.
        loop {
            skip_ws_and_comments(raw, &mut pos);
            if pos >= len || bytes[pos] == b'{' {
                break;
            }
            pos += next_char_len(raw, pos);
        }

        if pos >= len || bytes[pos] != b'{' {
            blocks.push(Err(format!(
                "YARA rule starting at byte {token_start} is missing opening '{{'"
            )));
            break;
        }

        match find_matching_rule_brace(raw, pos) {
            Some(close_pos) => {
                let snippet = raw[token_start..=close_pos].trim().to_string();
                blocks.push(Ok(snippet));
                pos = close_pos + 1;
            }
            None => {
                blocks.push(Err(format!(
                    "YARA rule starting at byte {token_start} has unclosed '{{'"
                )));
                break;
            }
        }
    }

    blocks
}

fn deterministic_yara_sig_id(source_name: &str, rule_name: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"yara:");
    hasher.update(source_name.as_bytes());
    hasher.update(b":");
    hasher.update(rule_name.as_bytes());
    hex::encode(hasher.finalize())
}

/// The source of a rule, after private copies of the rules that it refers to.
fn with_rules_it_needs(rule: &YaraRule, block: &str, earlier: &[(YaraRule, String)]) -> String {
    let refers_to = |rule: &YaraRule, name: &str| {
        rule.condition
            .split(|c: char| !(c.is_ascii_alphanumeric() || "_$#@!".contains(c)))
            .any(|word| word == name)
    };
    let mut needed: Vec<&(YaraRule, String)> = Vec::new();
    for candidate in earlier.iter().rev() {
        let name = &candidate.0.name;
        if refers_to(rule, name) || needed.iter().any(|(other, _)| refers_to(other, name)) {
            needed.push(candidate);
        }
    }
    let mut source = String::new();
    for (other, block) in needed.iter().rev() {
        if !other.is_private {
            source.push_str("private ");
        }
        source.push_str(block);
        source.push_str("\n\n");
    }
    source + block
}

/// Validate and extract individual YARA rules from a multi-rule `.yar`/`.yara` bundle
/// using [`crate::yara_scanner::parse_yara_rules`].
///
/// Preserves each individual rule's source text in `Signature::data`, with the rules that it refers
/// to. Private rules are only used in that way, because they are not meant to be reported. Constructs
/// deployed YARA [`Signature`] records (`status: SignatureStatus::Deployed`,
/// `sig_type: "yara"`, `source: source_name`) capped at `max_rules`.
///
/// Returns `(signatures, skipped_count, error_messages)`.
pub fn parse_yara_bundle(
    raw: &str,
    source_name: &str,
    max_rules: usize,
) -> (Vec<Signature>, usize, Vec<String>) {
    if raw.len() > MAX_FEED_INPUT_BYTES {
        return (
            Vec::new(),
            0,
            vec![format!(
                "YARA bundle exceeds maximum size limit ({} > {} bytes)",
                raw.len(),
                MAX_FEED_INPUT_BYTES
            )],
        );
    }
    let effective_max = max_rules.min(MAX_YARA_BUNDLE_RULES_HARD_CAP);
    let trimmed = raw.trim_start_matches('\u{FEFF}').trim();
    if trimmed.is_empty() {
        return (Vec::new(), 0, Vec::new());
    }

    let blocks = split_yara_rule_blocks(trimmed);
    if blocks.is_empty() {
        return match parse_yara_rules(trimmed) {
            Ok(_) => (Vec::new(), 0, Vec::new()),
            Err(e) => (Vec::new(), 1, vec![e]),
        };
    }

    let mut signatures = Vec::new();
    let mut skipped = 0usize;
    let mut errors = Vec::new();
    let mut seen_names = HashSet::new();
    let mut earlier: Vec<(YaraRule, String)> = Vec::new();
    let now = Utc::now();
    let src_label = if source_name.trim().is_empty() {
        "yara_feed"
    } else {
        source_name.trim()
    };

    for block_res in blocks {
        if signatures.len() >= effective_max {
            skipped += 1;
            continue;
        }
        let block_src = match block_res {
            Ok(s) => s,
            Err(e) => {
                skipped += 1;
                push_capped_error(&mut errors, e);
                continue;
            }
        };

        let parsed = match parse_yara_rules(&block_src) {
            Ok(rules) if !rules.is_empty() => rules,
            Ok(_) => {
                skipped += 1;
                continue;
            }
            Err(e) => {
                skipped += 1;
                push_capped_error(&mut errors, e);
                continue;
            }
        };

        for rule in parsed {
            if rule.is_global {
                skipped += 1;
                let name = &rule.name;
                push_capped_error(
                    &mut errors,
                    format!("rule '{name}' is global, which is only possible within one signature"),
                );
                continue;
            }
            if !seen_names.insert(rule.name.clone()) {
                skipped += 1;
                continue;
            }
            let data = with_rules_it_needs(&rule, &block_src, &earlier);
            let is_private = rule.is_private;
            let checked = parse_yara_rules(&data).and_then(|mut rules| {
                if let Some(last) = rules.last_mut() {
                    last.is_private = false;
                }
                check_rules(&rules)
            });
            if let Err(e) = checked {
                skipped += 1;
                push_capped_error(&mut errors, e);
                continue;
            }
            earlier.push((rule.clone(), block_src.clone()));
            if is_private {
                continue;
            }
            if signatures.len() >= effective_max {
                skipped += 1;
                continue;
            }

            let author = match rule.meta.get("author") {
                Some(MetaValue::Str(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
                _ => None,
            };
            let description = match rule.meta.get("description") {
                Some(MetaValue::Str(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
                _ => None,
            };
            let id = deterministic_yara_sig_id(src_label, &rule.name);

            signatures.push(Signature {
                id,
                signature_id: rule.name.clone(),
                name: rule.name,
                source: src_label.to_string(),
                sig_type: "yara".to_string(),
                data,
                status: SignatureStatus::Deployed,
                classification: DEFAULT_CLASSIFICATION.to_string(),
                author,
                description,
                last_modified: now,
                order: 1,
                stats: Stats::default(),
            });
        }
    }

    (signatures, skipped, errors)
}

// ============================================================================
// 4. MetaDefender Cloud v4 Telemetry, IOC Lookup & Community Upload Guard
// ============================================================================

async fn build_ssrf_safe_client(base_url: &str) -> anyhow::Result<reqwest::Client> {
    build_pinned_http_client(base_url, MD_HTTP_TIMEOUT, false).await
}

async fn read_json_bounded(mut resp: reqwest::Response) -> anyhow::Result<Value> {
    if let Some(cl) = resp.content_length() {
        if cl > MAX_MD_RESPONSE_BYTES as u64 {
            bail!(
                "MetaDefender response exceeded size limit ({cl} > {MAX_MD_RESPONSE_BYTES} bytes)"
            );
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if buf.len().saturating_add(chunk.len()) > MAX_MD_RESPONSE_BYTES {
            bail!(
                "MetaDefender response stream exceeded size limit ({MAX_MD_RESPONSE_BYTES} bytes)"
            );
        }
        buf.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&buf).map_err(|e| anyhow!("invalid JSON from MetaDefender: {e}"))
}

fn json_u64(v: Option<&Value>) -> u64 {
    match v {
        Some(Value::Number(n)) => n.as_u64().unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse::<u64>().unwrap_or(0),
        _ => 0,
    }
}

fn json_bool(v: Option<&Value>) -> bool {
    match v {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0) != 0,
        Some(Value::String(s)) => {
            matches!(s.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes")
        }
        _ => false,
    }
}

/// Percent-encode a string for safe inclusion as a single URL path segment.
/// Always percent-encodes dot-segments (`.` / `..` / dot-only strings) so HTTP clients
/// and reverse proxies cannot normalize them into parent-directory traversal.
fn percent_encode_path_segment(input: &str) -> String {
    let encode_dots = !input.is_empty() && input.bytes().all(|b| b == b'.');
    let mut out = String::with_capacity(input.len() * 2);
    for b in input.bytes() {
        let keep = b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'~')
            || (b == b'.' && !encode_dots);
        if keep {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn is_valid_domain_ioc(raw: &str) -> bool {
    let stripped = raw.strip_suffix('.').unwrap_or(raw);
    if stripped.is_empty() || stripped.len() > 253 || stripped == "." || stripped == ".." {
        return false;
    }
    let labels: Vec<&str> = stripped.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
    }
    // TLD must contain at least one ASCII letter (prevents IPv4 or dot-only confusion).
    labels
        .last()
        .is_some_and(|tld| tld.len() >= 2 && tld.bytes().any(|b| b.is_ascii_alphabetic()))
}

/// Query OPSWAT MetaDefender Cloud v4 `GET /v4/apikey/` and `GET /v4/apikey/limits`
/// to assemble a sanitized [`MetaDefenderStatusSnapshot`].
///
/// Validates `base_url` against SSRF metadata targets, disables HTTP redirects, and
/// NEVER copies `api_key`, `portal_api_key`, `nickname`, or `email` into the snapshot.
pub async fn fetch_metadefender_status(
    api_key: &str,
    base_url: &str,
) -> anyhow::Result<MetaDefenderStatusSnapshot> {
    let client = build_ssrf_safe_client(base_url).await?;
    let key = api_key.trim();
    let now = Utc::now();

    if key.is_empty() {
        return Ok(MetaDefenderStatusSnapshot {
            configured: false,
            reachable: false,
            license_type: "unknown".to_string(),
            paid_user: false,
            enforce_private_scan: false,
            time_interval: "daily".to_string(),
            max_upload_file_size_mb: 0,
            reputation: MetaDefenderQuotaBucket::default(),
            prevention: MetaDefenderQuotaBucket::default(),
            sandbox: MetaDefenderQuotaBucket::default(),
            feed: MetaDefenderQuotaBucket::default(),
            threat_intel_search: MetaDefenderQuotaBucket::default(),
            error: Some("MetaDefender API key is not configured".to_string()),
            checked_at: now,
        });
    }

    let base = base_url.trim().trim_end_matches('/');
    let info_url = format!("{base}/v4/apikey/");
    let info_resp = match client
        .get(&info_url)
        .header("apikey", key)
        .header(ACCEPT, "application/json")
        .send()
        .await
    {
        Ok(r) => r,
        Err(err) => {
            return Ok(MetaDefenderStatusSnapshot {
                configured: true,
                reachable: false,
                license_type: "unknown".to_string(),
                paid_user: false,
                enforce_private_scan: false,
                time_interval: "daily".to_string(),
                max_upload_file_size_mb: 0,
                reputation: MetaDefenderQuotaBucket::default(),
                prevention: MetaDefenderQuotaBucket::default(),
                sandbox: MetaDefenderQuotaBucket::default(),
                feed: MetaDefenderQuotaBucket::default(),
                threat_intel_search: MetaDefenderQuotaBucket::default(),
                error: Some(format!("MetaDefender status request failed: {err}")),
                checked_at: now,
            });
        }
    };

    if !info_resp.status().is_success() {
        let code = info_resp.status().as_u16();
        return Ok(MetaDefenderStatusSnapshot {
            configured: true,
            reachable: false,
            license_type: "unknown".to_string(),
            paid_user: false,
            enforce_private_scan: false,
            time_interval: "daily".to_string(),
            max_upload_file_size_mb: 0,
            reputation: MetaDefenderQuotaBucket::default(),
            prevention: MetaDefenderQuotaBucket::default(),
            sandbox: MetaDefenderQuotaBucket::default(),
            feed: MetaDefenderQuotaBucket::default(),
            threat_intel_search: MetaDefenderQuotaBucket::default(),
            error: Some(format!("MetaDefender /v4/apikey/ returned HTTP {code}")),
            checked_at: now,
        });
    }

    let info_json = read_json_bounded(info_resp).await?;

    let paid_user = json_bool(info_json.get("paid_user"));
    let enforce_private_scan = json_bool(info_json.get("enforce_private_scan"));
    let license_type = info_json
        .get("license_type")
        .or_else(|| info_json.get("plan"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| {
            if paid_user {
                "commercial".to_string()
            } else {
                "community".to_string()
            }
        });
    let time_interval = info_json
        .get("time_interval")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("daily")
        .to_string();
    let max_upload_file_size_mb = json_u64(
        info_json
            .get("max_upload_file_size")
            .or_else(|| info_json.get("max_upload_file_size_mb")),
    );

    let limit_reputation = json_u64(info_json.get("limit_reputation"));
    let limit_prevention = json_u64(info_json.get("limit_prevention"));
    let limit_sandbox = json_u64(info_json.get("limit_sandbox"));
    let limit_feed = json_u64(info_json.get("limit_feed"));
    let limit_threat_intel_search = json_u64(info_json.get("limit_threat_intel_search"));

    // Query live usage counters from /v4/apikey/limits
    let limits_url = format!("{base}/v4/apikey/limits");
    let mut limits_error: Option<String> = None;
    let limits_json = match client
        .get(&limits_url)
        .header("apikey", key)
        .header(ACCEPT, "application/json")
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => match read_json_bounded(resp).await {
            Ok(v) => Some(v),
            Err(e) => {
                limits_error = Some(format!("failed to parse /v4/apikey/limits: {e}"));
                None
            }
        },
        Ok(resp) => {
            limits_error = Some(format!(
                "MetaDefender /v4/apikey/limits returned HTTP {}",
                resp.status().as_u16()
            ));
            None
        }
        Err(e) => {
            limits_error = Some(format!(
                "MetaDefender /v4/apikey/limits request failed: {e}"
            ));
            None
        }
    };

    let used_reputation = limits_json
        .as_ref()
        .map(|j| json_u64(j.get("reputation_api").or_else(|| j.get("reputation"))))
        .unwrap_or(0);
    let used_prevention = limits_json
        .as_ref()
        .map(|j| json_u64(j.get("prevention_api").or_else(|| j.get("prevention"))))
        .unwrap_or(0);
    let used_sandbox = limits_json
        .as_ref()
        .map(|j| json_u64(j.get("sandbox_api").or_else(|| j.get("sandbox"))))
        .unwrap_or(0);
    let used_feed = limits_json
        .as_ref()
        .map(|j| json_u64(j.get("feed_api").or_else(|| j.get("feed"))))
        .unwrap_or(0);
    let used_threat_intel_search = limits_json
        .as_ref()
        .map(|j| {
            json_u64(
                j.get("threat_intel_search_api")
                    .or_else(|| j.get("threat_intel_search")),
            )
        })
        .unwrap_or(0);

    Ok(MetaDefenderStatusSnapshot {
        configured: true,
        reachable: true,
        license_type,
        paid_user,
        enforce_private_scan,
        time_interval,
        max_upload_file_size_mb,
        reputation: MetaDefenderQuotaBucket::from_limit_used(limit_reputation, used_reputation),
        prevention: MetaDefenderQuotaBucket::from_limit_used(limit_prevention, used_prevention),
        sandbox: MetaDefenderQuotaBucket::from_limit_used(limit_sandbox, used_sandbox),
        feed: MetaDefenderQuotaBucket::from_limit_used(limit_feed, used_feed),
        threat_intel_search: MetaDefenderQuotaBucket::from_limit_used(
            limit_threat_intel_search,
            used_threat_intel_search,
        ),
        error: limits_error,
        checked_at: now,
    })
}

/// Query OPSWAT MetaDefender Cloud v4 reputation for an IP, domain, URL, or file hash.
///
/// Enforces [`crate::external_intel::is_tlp_red`] BEFORE making any network connection:
/// restricted (`TLP:RED`, `TLP:AMBER+STRICT`, or unparseable) classifications return
/// `verdict: "blocked_tlp"` with zero outbound traffic.
pub async fn lookup_metadefender_ioc(
    api_key: &str,
    base_url: &str,
    ioc_type: &str,
    value: &str,
    classification: &str,
) -> anyhow::Result<IocReputationResult> {
    let ioc_kind = ioc_type.trim().to_ascii_lowercase();
    let val = value.trim();

    // TLP:RED / TLP:AMBER+STRICT fail-closed guardrail before ANY network call.
    if is_tlp_red(classification) {
        return Ok(IocReputationResult {
            ioc_type: ioc_kind,
            value: val.to_string(),
            provider: "metadefender".to_string(),
            detected_by: 0,
            total_sources: 0,
            verdict: "blocked_tlp".to_string(),
            categories: Vec::new(),
            cached: false,
            raw_summary: serde_json::json!({
                "blocked": true,
                "reason": "Outbound lookup blocked by TLP:RED / TLP:AMBER+STRICT guardrail",
                "classification": classification,
            }),
        });
    }

    if val.is_empty()
        || val == "."
        || val == ".."
        || val.bytes().all(|b| b == b'.')
        || val.chars().any(char::is_control)
    {
        bail!("invalid IOC value '{val}'");
    }
    let key = api_key.trim();
    if key.is_empty() {
        bail!("MetaDefender API key is not configured");
    }

    let client = build_ssrf_safe_client(base_url).await?;
    let base = base_url.trim().trim_end_matches('/');

    let endpoint = match ioc_kind.as_str() {
        "ip" => {
            let ip: IpAddr = val
                .parse()
                .map_err(|_| anyhow!("invalid IP address IOC '{val}'"))?;
            let encoded = percent_encode_path_segment(&ip.to_string());
            format!("{base}/v4/ip/{encoded}")
        }
        "domain" => {
            let lower = val.to_ascii_lowercase();
            if !is_valid_domain_ioc(&lower) {
                bail!("invalid domain IOC '{val}'");
            }
            let encoded = percent_encode_path_segment(lower.trim_end_matches('.'));
            format!("{base}/v4/domain/{encoded}")
        }
        "url" => {
            let parsed_ioc = reqwest::Url::parse(val)
                .map_err(|_| anyhow!("invalid URL IOC '{val}' (must be valid http/https URL)"))?;
            if !matches!(parsed_ioc.scheme(), "http" | "https") || parsed_ioc.host_str().is_none() {
                bail!("invalid URL IOC '{val}' (only http/https URLs with a host are permitted)");
            }
            let encoded = percent_encode_path_segment(val);
            format!("{base}/v4/url/{encoded}")
        }
        "hash" => {
            if !matches!(val.len(), 32 | 40 | 64) || !val.bytes().all(|b| b.is_ascii_hexdigit()) {
                bail!("invalid hash IOC '{val}' (expected MD5, SHA-1, or SHA-256 hex)");
            }
            format!("{base}/v4/hash/{}", val.to_ascii_lowercase())
        }
        other => bail!("unsupported IOC type '{other}' (expected ip, domain, url, or hash)"),
    };

    let resp = client
        .get(&endpoint)
        .header("apikey", key)
        .header(ACCEPT, "application/json")
        .send()
        .await
        .map_err(|e| anyhow!("MetaDefender IOC lookup request failed: {e}"))?;

    if resp.status().as_u16() == 404 {
        return Ok(IocReputationResult {
            ioc_type: ioc_kind,
            value: val.to_string(),
            provider: "metadefender".to_string(),
            detected_by: 0,
            total_sources: 0,
            verdict: "unknown".to_string(),
            categories: Vec::new(),
            cached: false,
            raw_summary: serde_json::json!({ "status": 404, "found": false }),
        });
    }

    if !resp.status().is_success() {
        bail!(
            "MetaDefender IOC lookup failed with HTTP {}",
            resp.status().as_u16()
        );
    }

    let body = read_json_bounded(resp).await?;

    let mut categories_set = BTreeSet::new();
    let (detected_by, total_sources, raw_summary) = if ioc_kind == "hash" {
        let scan_results = body.get("scan_results");
        let detected = scan_results
            .and_then(|sr| sr.get("total_detected_avs"))
            .map(|v| json_u64(Some(v)))
            .unwrap_or(0);
        let details = scan_results
            .and_then(|sr| sr.get("scan_details"))
            .and_then(Value::as_object);
        let total_avs = scan_results
            .and_then(|sr| sr.get("total_avs"))
            .map(|v| json_u64(Some(v)))
            .unwrap_or_else(|| details.map(|d| d.len() as u64).unwrap_or(0));

        if let Some(map) = details {
            for info in map.values() {
                if let Some(threat) = info
                    .get("threat_found")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if categories_set.len() < 20 {
                        categories_set.insert(threat.to_string());
                    }
                }
            }
        }

        let scan_all = scan_results
            .and_then(|sr| sr.get("scan_all_result_a"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let summary = serde_json::json!({
            "total_detected_avs": detected,
            "total_avs": total_avs,
            "scan_all_result": scan_all,
        });
        (detected, total_avs, summary)
    } else {
        let lookup = body.get("lookup_results");
        let detected = lookup
            .and_then(|lr| lr.get("detected_by"))
            .map(|v| json_u64(Some(v)))
            .unwrap_or(0);
        let sources = lookup
            .and_then(|lr| lr.get("sources"))
            .and_then(Value::as_array);
        let total = sources
            .map(|s| s.len() as u64)
            .or_else(|| {
                lookup
                    .and_then(|lr| lr.get("total_sources"))
                    .map(|v| json_u64(Some(v)))
            })
            .unwrap_or(detected);

        if let Some(arr) = sources {
            for src in arr {
                let status_flag = src.get("status").and_then(Value::as_i64).unwrap_or(0);
                for field in ["category", "assessment"] {
                    if let Some(label) = src
                        .get(field)
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        if (status_flag != 0 || !label.eq_ignore_ascii_case("clean"))
                            && categories_set.len() < 20
                        {
                            categories_set.insert(label.to_string());
                        }
                    }
                }
            }
        }

        let summary = serde_json::json!({
            "detected_by": detected,
            "total_sources": total,
        });
        (detected, total, summary)
    };

    let verdict = if total_sources == 0 && detected_by == 0 {
        "unknown"
    } else if detected_by == 0 {
        "clean"
    } else if detected_by >= 3 {
        "malicious"
    } else {
        "suspicious"
    };

    Ok(IocReputationResult {
        ioc_type: ioc_kind,
        value: val.to_string(),
        provider: "metadefender".to_string(),
        detected_by,
        total_sources,
        verdict: verdict.to_string(),
        categories: categories_set.into_iter().collect(),
        cached: false,
        raw_summary,
    })
}

/// Determine whether a file with `classification` may safely be uploaded to MetaDefender Cloud
/// given the account's `enforce_private_scan` and `paid_user` status.
///
/// - Always returns `false` when [`is_tlp_red`] is `true` (`TLP:AMBER+STRICT`, `TLP:RED`,
///   or unparseable classification strings).
/// - On community keys (`!paid_user && !enforce_private_scan`), ONLY returns `true` when
///   `classification` normalizes to `TLP:CLEAR` (`TLP:CLEAR`, `TLP:WHITE`, `UNRESTRICTED`,
///   level <= 100), preventing unintended public disclosure of `TLP:GREEN` or `TLP:AMBER` files.
pub fn is_safe_for_community_upload(
    classification: &str,
    enforce_private_scan: bool,
    paid_user: bool,
) -> bool {
    if is_tlp_red(classification) {
        return false;
    }
    if paid_user || enforce_private_scan {
        return true;
    }

    static ENGINE: OnceLock<ClassificationEngine> = OnceLock::new();
    let engine = ENGINE.get_or_init(ClassificationEngine::default);
    match engine.parts(classification) {
        Ok(parts) => parts.level <= TLP_CLEAR_MAX_LEVEL,
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::yara_scanner::CompiledYaraRuleset;

    #[test]
    fn true_type_verification_detects_masquerading_and_avoids_false_positives() {
        // Masquerading executables/scripts/archives
        let pe_as_pdf = check_true_file_type("invoice.pdf", "executable/windows/pe32");
        assert!(pe_as_pdf.mismatch);
        assert_eq!(pe_as_pdf.extension.as_deref(), Some("pdf"));
        assert!(pe_as_pdf.reason.as_deref().unwrap().contains(".pdf"));

        let ps_as_pdf = check_true_file_type("report.PDF", "code/powershell");
        assert!(ps_as_pdf.mismatch);
        assert_eq!(ps_as_pdf.extension.as_deref(), Some("pdf"));

        let html_as_jpg = check_true_file_type("photo.jpg", "code/html");
        assert!(html_as_jpg.mismatch);

        let zip_as_jpg = check_true_file_type("avatar.jpeg", "archive/zip");
        assert!(zip_as_jpg.mismatch);

        let pe_as_txt = check_true_file_type("readme.txt", "executable/windows/pe64");
        assert!(pe_as_txt.mismatch);

        // Legitimate files & acceptable container subtypes
        assert!(!check_true_file_type("invoice.pdf", "document/pdf").mismatch);
        assert!(!check_true_file_type("memo.docx", "document/office/word").mismatch);
        assert!(!check_true_file_type("minimal.docx", "archive/zip").mismatch);
        assert!(!check_true_file_type("sheet.xlsm", "document/office/excel").mismatch);
        assert!(!check_true_file_type("data.csv", "text/plain").mismatch);
        assert!(!check_true_file_type("data.csv", "text/csv").mismatch);
        assert!(!check_true_file_type("mail.eml", "text/plain").mismatch);
        assert!(!check_true_file_type("mail.eml", "document/email").mismatch);
        assert!(!check_true_file_type("icon.svg", "code/xml").mismatch);
        assert!(!check_true_file_type("script.ps1", "code/powershell").mismatch);
        assert!(!check_true_file_type("script.sh", "text/plain").mismatch);

        // Ignored hidden dotfiles, extensionless, and generic .bin/.tmp/.dat
        let dotfile = check_true_file_type(".gitignore", "executable/linux/elf64");
        assert!(!dotfile.mismatch);
        assert!(dotfile.extension.is_none());

        assert!(!check_true_file_type("Makefile", "text/plain").mismatch);
        assert!(!check_true_file_type("sample.bin", "executable/windows/pe32").mismatch);
        assert!(!check_true_file_type("upload.tmp", "archive/zip").mismatch);
        assert!(!check_true_file_type("blob.dat", "document/pdf").mismatch);
        assert!(!check_true_file_type("blob.bin", "unknown").mismatch);
        assert!(!check_true_file_type("empty.dat", "empty").mismatch);

        // Strictly typed extensions MUST fail closed on unknown/empty and trailing dots
        assert!(check_true_file_type("empty.pdf", "empty").mismatch);
        assert!(check_true_file_type("opaque.pdf", "unknown").mismatch);
        assert!(check_true_file_type("opaque.pdf", "").mismatch);
        assert!(check_true_file_type("invoice.pdf.", "executable/windows/pe32").mismatch);
        assert!(check_true_file_type("photo.jpg.. ", "code/powershell").mismatch);
    }

    #[test]
    fn parses_malwarebazaar_plain_text_and_csv_feeds() {
        let h1 = "a".repeat(64);
        let h2 = "B".repeat(64);
        let plain = format!(
            "# MalwareBazaar recent SHA256\n\
             {h1}\n\
             {h2}\n\
             {h1}\n\
             not_a_hash\n"
        );
        let (entries, skipped, errors) = parse_malwarebazaar_sha256_feed(&plain, "abusech_mb", 10);
        assert_eq!(entries.len(), 2);
        assert_eq!(skipped, 2); // 1 duplicate + 1 invalid
        assert_eq!(errors.len(), 1);
        assert_eq!(entries[0].id, h1);
        assert_eq!(entries[1].id, "b".repeat(64));
        assert_eq!(entries[0].entry_type, ListEntryType::File);
        assert_eq!(entries[0].sources[0].name, "abusech_mb");

        let md5 = "1".repeat(32);
        let sha1 = "2".repeat(40);
        let h3 = "c".repeat(64);
        let h4 = "d".repeat(64);
        let csv = format!(
            "# \"first_seen_utc\",\"sha256_hash\",\"md5_hash\",\"sha1_hash\",\"reporter\",\"file_name\",\"file_type_guess\",\"mime_type\",\"signature\"\n\
             \"2026-01-01 00:00:00\", \"{h3}\", \"{md5}\", \"{sha1}\", \"rep\", \"dropper.exe\", \"exe\", \"application/x-dosexec\", \"CobaltStrike\"\n\
             \"2026-01-01 00:01:00\", \"{h4}\", \"n/a\", \"n/a\", \"rep\", \"n/a\", \"n/a\", \"n/a\", \"LummaStealer\"\n"
        );
        let (csv_entries, csv_skipped, csv_errors) =
            parse_malwarebazaar_sha256_feed(&csv, "mb_csv", 1);
        assert_eq!(csv_entries.len(), 1);
        assert_eq!(csv_skipped, 1); // capped at max_entries = 1
        assert!(csv_errors.is_empty());
        assert_eq!(csv_entries[0].id, h3);
        assert_eq!(csv_entries[0].hashes.md5.as_deref(), Some(md5.as_str()));
        assert_eq!(csv_entries[0].hashes.sha1.as_deref(), Some(sha1.as_str()));
        assert!(csv_entries[0].sources[0].reason[0].contains("CobaltStrike"));
        assert_eq!(
            csv_entries[0].file.as_ref().unwrap().name,
            vec!["dropper.exe".to_string()]
        );
    }

    #[test]
    fn parses_threatfox_api_and_export_map_formats() {
        let sha = "e".repeat(64);
        let api_json = format!(
            r#"{{
                "query_status": "ok",
                "data": [
                    {{"ioc": "198.51.100.77:8443", "ioc_type": "ip:port", "threat_type": "botnet_cc", "malware_printable": "Cobalt Strike", "confidence_level": 100}},
                    {{"ioc_value": "C2.Evil.Example.", "ioc_type": "domain", "malware": "win.sliver", "confidence_level": 75}},
                    {{"ioc_value": "https://drop.example/stage2.bin", "ioc_type": "url", "malware_printable": "Amadey", "confidence_level": 90}},
                    {{"ioc_value": "{sha}", "ioc_type": "sha256_hash", "malware": "win.remcos", "confidence_level": 100}},
                    {{"ioc_value": "d41d8cd98f00b204e9800998ecf8427e", "ioc_type": "md5_hash", "malware": "other"}}
                ]
            }}"#
        );
        let (entries, skipped, errors) = parse_threatfox_json_feed(&api_json, "abusech_tf", 10);
        assert_eq!(entries.len(), 4);
        assert_eq!(skipped, 1); // md5_hash skipped
        assert!(errors.is_empty());

        let ip_entry = entries
            .iter()
            .find(|e| {
                e.tag
                    .as_ref()
                    .map(|t| t.tag_type == "network.static.ip")
                    .unwrap_or(false)
            })
            .expect("ip entry");
        assert_eq!(ip_entry.tag.as_ref().unwrap().value, "198.51.100.77");

        let dom_entry = entries
            .iter()
            .find(|e| {
                e.tag
                    .as_ref()
                    .map(|t| t.tag_type == "network.static.domain")
                    .unwrap_or(false)
            })
            .expect("domain entry");
        assert_eq!(dom_entry.tag.as_ref().unwrap().value, "c2.evil.example");

        let url_entry = entries
            .iter()
            .find(|e| {
                e.tag
                    .as_ref()
                    .map(|t| t.tag_type == "network.static.uri")
                    .unwrap_or(false)
            })
            .expect("url entry");
        assert_eq!(
            url_entry.tag.as_ref().unwrap().value,
            "https://drop.example/stage2.bin"
        );

        let hash_entry = entries
            .iter()
            .find(|e| e.entry_type == ListEntryType::File)
            .expect("hash entry");
        assert_eq!(hash_entry.id, sha);

        // Bulk export map format `{ "<id>": [ { ... } ] }`
        let export_json = r#"{
            "1001": [
                {"ioc_value": "[2001:db8::9]:443", "ioc_type": "ip:port", "malware": "win.qakbot"}
            ]
        }"#;
        let (exp_entries, exp_skipped, exp_errors) =
            parse_threatfox_json_feed(export_json, "tf_export", 10);
        assert_eq!(exp_entries.len(), 1);
        assert_eq!(exp_skipped, 0);
        assert!(exp_errors.is_empty());
        assert_eq!(exp_entries[0].tag.as_ref().unwrap().value, "2001:db8::9");
    }

    #[test]
    fn parses_multi_rule_yara_bundle_and_isolates_errors() {
        let bundle = r#"
            // Community YARA bundle
            import "pe"

            rule Detect_Alpha : malware {
                meta:
                    author = "SOC Team"
                    description = "Detects Alpha beacon"
                strings:
                    $a = "ALPHA_BEACON_123" ascii
                    $hex = { 4D 5A ?? 00 }
                condition:
                    $a or $hex
            }

            rule Broken_Missing_Condition {
                strings:
                    $bad = "oops"
            }

            private rule Detect_Beta {
                meta:
                    description = "Detects Beta"
                strings:
                    $re = /beta_[0-9]+\/drop/i
                condition:
                    $re
            }

            rule Detect_Gamma {
                condition:
                    Detect_Beta and not Detect_Alpha
            }

            global rule Everywhere { condition: filesize < 1MB }
        "#;

        let (sigs, skipped, errors) = parse_yara_bundle(bundle, "community_yara", 10);
        assert_eq!(sigs.len(), 2);
        assert_eq!(skipped, 2);
        assert_eq!(errors.len(), 2);

        assert_eq!(sigs[0].name, "Detect_Alpha");
        assert_eq!(sigs[0].sig_type, "yara");
        assert_eq!(sigs[0].status, SignatureStatus::Deployed);
        assert_eq!(sigs[0].source, "community_yara");
        assert_eq!(sigs[0].author.as_deref(), Some("SOC Team"));
        assert_eq!(sigs[0].description.as_deref(), Some("Detects Alpha beacon"));
        assert!(sigs[0].data.contains("ALPHA_BEACON_123"));
        assert!(parse_yara_rules(&sigs[0].data).is_ok());

        // The rules that this one refers to come with it, and are not reported on their own.
        assert_eq!(sigs[1].name, "Detect_Gamma");
        let ruleset = CompiledYaraRuleset::compile_signatures(&sigs);
        let names = |data: &[u8]| -> Vec<String> {
            let hits = ruleset.scan(data).into_iter();
            hits.map(|hit| hit.rule.name).collect()
        };
        assert_eq!(names(b"beta_1/drop"), ["Detect_Gamma"]);
        assert_eq!(names(b"beta_1/drop ALPHA_BEACON_123"), ["Detect_Alpha"]);
    }

    #[test]
    fn community_upload_guard_enforces_tlp_clear_on_community_keys() {
        // Community key (paid=false, private=false): ONLY TLP:CLEAR / aliases allowed
        assert!(is_safe_for_community_upload("TLP:CLEAR", false, false));
        assert!(is_safe_for_community_upload("TLP:WHITE", false, false));
        assert!(is_safe_for_community_upload("UNRESTRICTED", false, false));
        assert!(!is_safe_for_community_upload("TLP:GREEN", false, false));
        assert!(!is_safe_for_community_upload("TLP:AMBER", false, false));
        assert!(!is_safe_for_community_upload(
            "TLP:AMBER+STRICT",
            false,
            false
        ));
        assert!(!is_safe_for_community_upload("TLP:RED", false, false));
        assert!(!is_safe_for_community_upload(
            "NOT_A_VALID_TLP",
            false,
            false
        ));

        // Paid key or private-scan key: TLP:GREEN and TLP:AMBER allowed; TLP:AMBER+STRICT & TLP:RED still blocked
        assert!(is_safe_for_community_upload("TLP:GREEN", false, true));
        assert!(is_safe_for_community_upload("TLP:AMBER", true, false));
        assert!(!is_safe_for_community_upload(
            "TLP:AMBER+STRICT",
            true,
            true
        ));
        assert!(!is_safe_for_community_upload("TLP:RED", true, true));
    }

    async fn spawn_mock_md_server(routes: Vec<(String, u16, String)>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let max_conns = routes.len();

        tokio::spawn(async move {
            for _ in 0..max_conns {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req_text = String::from_utf8_lossy(&buf[..n]);
                let req_path = req_text
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");

                let (status, body) = routes
                    .iter()
                    .find(|(p, _, _)| p == req_path)
                    .map(|(_, s, b)| (*s, b.as_str()))
                    .unwrap_or((404, r#"{"error":"not found"}"#));

                let reason = match status {
                    200 => "OK",
                    404 => "Not Found",
                    _ => "Error",
                };
                let resp = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });

        format!("http://{addr}")
    }

    #[tokio::test]
    async fn fetch_metadefender_status_parses_quotas_and_strips_sensitive_fields() {
        let base_url = spawn_mock_md_server(vec![
            (
                "/v4/apikey/".to_string(),
                200,
                r#"{
                    "limit_reputation": 1000,
                    "limit_prevention": 100,
                    "limit_sandbox": 10,
                    "limit_feed": 0,
                    "limit_threat_intel_search": 50,
                    "max_upload_file_size": 140,
                    "paid_user": 0,
                    "enforce_private_scan": false,
                    "time_interval": "daily",
                    "nickname": "secret_nick",
                    "email": "secret@example.com",
                    "portal_api_key": "SUPER_SECRET_PORTAL_KEY"
                }"#
                .to_string(),
            ),
            (
                "/v4/apikey/limits".to_string(),
                200,
                r#"{
                    "reputation_api": 250,
                    "prevention_api": 120,
                    "sandbox_api": 2,
                    "feed_api": 0,
                    "threat_intel_search_api": 10
                }"#
                .to_string(),
            ),
        ])
        .await;

        let snap = fetch_metadefender_status("MY_SECRET_API_KEY", &base_url)
            .await
            .unwrap();
        assert!(snap.configured);
        assert!(snap.reachable);
        assert_eq!(snap.license_type, "community");
        assert!(!snap.paid_user);
        assert!(!snap.enforce_private_scan);
        assert_eq!(snap.max_upload_file_size_mb, 140);
        assert_eq!(snap.reputation.limit, 1000);
        assert_eq!(snap.reputation.used, 250);
        assert_eq!(snap.reputation.remaining, 750);
        // saturating_sub prevents underflow when used > limit
        assert_eq!(snap.prevention.remaining, 0);
        assert_eq!(snap.sandbox.remaining, 8);
        assert_eq!(snap.threat_intel_search.remaining, 40);

        let serialized = serde_json::to_string(&snap).unwrap();
        assert!(!serialized.contains("MY_SECRET_API_KEY"));
        assert!(!serialized.contains("SUPER_SECRET_PORTAL_KEY"));
        assert!(!serialized.contains("secret_nick"));
        assert!(!serialized.contains("secret@example.com"));

        // SSRF check blocks cloud metadata endpoints
        let ssrf = fetch_metadefender_status("k", "http://169.254.169.254").await;
        assert!(ssrf.is_err());
    }

    #[tokio::test]
    async fn lookup_metadefender_ioc_enforces_tlp_red_and_parses_ip_url_hash() {
        // TLP:RED blocks with ZERO network traffic (even with an unreachable/metadata URL)
        let blocked = lookup_metadefender_ioc(
            "key",
            "http://169.254.169.254",
            "ip",
            "198.51.100.1",
            "TLP:RED",
        )
        .await
        .unwrap();
        assert_eq!(blocked.verdict, "blocked_tlp");
        assert_eq!(blocked.detected_by, 0);

        let hash_val = "f".repeat(64);
        let encoded_url = percent_encode_path_segment("https://phish.example/login?id=1");
        let base_url = spawn_mock_md_server(vec![
            (
                "/v4/ip/198.51.100.5".to_string(),
                200,
                r#"{
                    "lookup_results": {
                        "detected_by": 4,
                        "sources": [
                            {"provider": "P1", "assessment": "malware", "category": "C2", "status": 1},
                            {"provider": "P2", "assessment": "", "status": 0}
                        ]
                    }
                }"#
                .to_string(),
            ),
            (
                format!("/v4/url/{encoded_url}"),
                200,
                r#"{
                    "lookup_results": {
                        "detected_by": 1,
                        "sources": [
                            {"provider": "PhishFeed", "assessment": "phishing", "status": 1}
                        ]
                    }
                }"#
                .to_string(),
            ),
            (
                format!("/v4/hash/{hash_val}"),
                200,
                r#"{
                    "scan_results": {
                        "total_detected_avs": 8,
                        "total_avs": 32,
                        "scan_all_result_a": "Infected",
                        "scan_details": {
                            "ClamAV": {"scan_result_i": 1, "threat_found": "Trojan.Test"}
                        }
                    }
                }"#
                .to_string(),
            ),
        ])
        .await;

        let ip_res = lookup_metadefender_ioc("key", &base_url, "ip", "198.51.100.5", "TLP:CLEAR")
            .await
            .unwrap();
        assert_eq!(ip_res.verdict, "malicious");
        assert_eq!(ip_res.detected_by, 4);
        assert_eq!(ip_res.total_sources, 2);
        assert!(ip_res.categories.contains(&"C2".to_string()));

        let url_res = lookup_metadefender_ioc(
            "key",
            &base_url,
            "url",
            "https://phish.example/login?id=1",
            "TLP:GREEN",
        )
        .await
        .unwrap();
        assert_eq!(url_res.verdict, "suspicious");
        assert_eq!(url_res.detected_by, 1);
        assert!(url_res.categories.contains(&"phishing".to_string()));

        let hash_res = lookup_metadefender_ioc("key", &base_url, "hash", &hash_val, "TLP:AMBER")
            .await
            .unwrap();
        assert_eq!(hash_res.verdict, "malicious");
        assert_eq!(hash_res.detected_by, 8);
        assert_eq!(hash_res.total_sources, 32);
        assert!(hash_res.categories.contains(&"Trojan.Test".to_string()));

        // Dot-segment traversal and invalid URL/domain IOCs MUST be rejected
        assert_eq!(percent_encode_path_segment("."), "%2E");
        assert_eq!(percent_encode_path_segment(".."), "%2E%2E");
        for (kind, bad) in [
            ("url", ".."),
            ("url", "."),
            ("url", "not-a-url"),
            ("url", "file:///etc/passwd"),
            ("domain", ".."),
            ("domain", "."),
            ("domain", "../v4"),
            ("domain", "singlelabel"),
        ] {
            assert!(
                lookup_metadefender_ioc("key", &base_url, kind, bad, "TLP:CLEAR")
                    .await
                    .is_err(),
                "expected ({kind}, {bad}) to be rejected"
            );
        }
    }
}
