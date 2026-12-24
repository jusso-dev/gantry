use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use base64::Engine as _;
use gantry_models::{ServiceSpec, ServiceStage};
use regex::Regex;
use serde::Serialize;

use crate::sdk::{
    heuristic_def, section_heuristic, service_spec, GantryService, ResultBuilder, SectionBuilder,
    ServiceOutput, ServiceRequest,
};

const SERVICE_NAME: &str = "FrankenStrings";
const SERVICE_VERSION: &str = "0.1.0";

const MIN_STRING_LEN: usize = 5;
const MAX_COLLECTED_STRINGS: usize = 4_000;
const MAX_STRING_SCAN_BYTES: usize = 8 * 1024 * 1024;
const MAX_SINGLE_STRING_BYTES: usize = 8_192;
const MAX_TOTAL_EXTRACTED_STRING_BYTES: usize = 2 * 1024 * 1024;
const MAX_IOCS_PER_CATEGORY: usize = 200;
const MAX_TOTAL_IOC_ROWS: usize = 1_000;
const MAX_IOC_VALUE_LEN: usize = 512;
const MAX_DECODED_ROWS: usize = 25;
const MAX_B64_CANDIDATE_LEN: usize = 512 * 1024;
const MAX_B64_DECODED_ARTIFACT_BYTES: usize = 256 * 1024;
const MAX_B64_TOTAL_DECODED_BYTES: usize = 1024 * 1024;
const MAX_PREVIEW_LINE_CHARS: usize = 200;
const MAX_XOR_SCAN_BYTES: usize = 2 * 1024 * 1024;

const CURATED_TLDS: &[&str] = &[
    "com", "net", "org", "io", "ru", "cn", "xyz", "top", "tk", "pw", "cc", "info", "biz", "onion",
    "au", "uk", "de", "fr", "ca", "us", "gov", "edu", "co", "me", "tv", "su", "to", "pro", "site",
    "online", "cloud", "app", "dev", "test", "evil", "local", "internal", "sh", "ai", "gg", "in",
    "br", "nl", "pl", "ua", "jp", "kr", "sg",
];

const POWERSHELL_CMDLETS: &[&str] = &[
    "Invoke-Expression",
    "Invoke-WebRequest",
    "Invoke-RestMethod",
    "Invoke-Mimikatz",
    "Invoke-Command",
    "DownloadString",
    "DownloadFile",
    "FromBase64String",
    "New-Object",
    "Start-Process",
    "Add-MpPreference",
    "Set-MpPreference",
    "EncodedCommand",
    "Net.WebClient",
];

const XOR_NEEDLES: &[&[u8]] = &[
    b"http://",
    b"https://",
    b"HTTP://",
    b"HTTPS://",
    b"cmd.exe",
    b"CMD.EXE",
    b"powershell",
    b"PowerShell",
    b"MZ\x90\x00",
];

#[derive(Debug, Serialize)]
struct IocRow {
    ioc_type: String,
    value: String,
    source: String,
}

#[derive(Debug, Serialize)]
struct DecodedRow {
    kind: String,
    encoded_preview: String,
    decoded_preview: String,
}

#[derive(Debug, Serialize)]
struct XorHitRow {
    key: String,
    offset: String,
    keyword: String,
    decoded: String,
}

#[derive(Default)]
struct IocCollector {
    urls: BTreeSet<String>,
    ips: BTreeSet<String>,
    domains: BTreeSet<String>,
    emails: BTreeSet<String>,
    registry_keys: BTreeSet<String>,
    persistence_reg_keys: BTreeSet<String>,
    suspicious_paths: BTreeSet<String>,
    cred_or_persist_paths: BTreeSet<String>,
    crypto_wallets: BTreeSet<String>,
    ps_cmdlets: BTreeSet<String>,
    rows: Vec<IocRow>,
}

/// Core static analysis service performing ASCII/UTF-16LE string extraction, Base64/PowerShell
/// payload decoding, single-byte XOR recovery, and comprehensive regex IOC extraction.
#[derive(Debug, Default, Clone)]
pub struct FrankenStringsService;

impl FrankenStringsService {
    pub fn new() -> Self {
        Self
    }
}

struct Patterns {
    url: Regex,
    ipv4: Regex,
    email: Regex,
    domain: Regex,
    registry: Regex,
    win_path: Regex,
    linux_path: Regex,
    eth_wallet: Regex,
    btc_wallet: Regex,
    ps_enc: Regex,
    b64_blob: Regex,
}

fn patterns() -> &'static Patterns {
    static P: OnceLock<Patterns> = OnceLock::new();
    P.get_or_init(|| Patterns {
        url: Regex::new(r#"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,}"#).unwrap(),
        ipv4: Regex::new(r#"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b"#).unwrap(),
        email: Regex::new(r#"\b[A-Za-z0-9._%+-]{2,64}@[A-Za-z0-9.-]{2,128}\.[A-Za-z]{2,10}\b"#)
            .unwrap(),
        domain: Regex::new(r#"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+([a-zA-Z]{2,10})\b"#)
            .unwrap(),
        registry: Regex::new(
            r#"(?i)\b(?:HKLM|HKCU|HKCR|HKU|HKCC|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS)\\[A-Za-z0-9_\\.\-\s{}]{3,}"#,
        )
        .unwrap(),
        win_path: Regex::new(
            r#"(?i)(?:[A-Z]:\\|%APPDATA%\\|%LOCALAPPDATA%\\|%TEMP%\\|%USERPROFILE%\\|%SYSTEMROOT%\\)[A-Za-z0-9_\\.\-\s()]{3,}"#,
        )
        .unwrap(),
        linux_path: Regex::new(
            r#"(?:/etc/shadow|/etc/passwd|/root/\.ssh/[A-Za-z0-9_.-]*|/etc/cron(?:\.[a-z]+)?/[A-Za-z0-9_.-]*|/etc/rc\.local|/tmp/[A-Za-z0-9_.-]{3,}|/dev/shm/[A-Za-z0-9_.-]{2,})"#,
        )
        .unwrap(),
        eth_wallet: Regex::new(r#"\b0x[a-fA-F0-9]{40}\b"#).unwrap(),
        btc_wallet: Regex::new(r#"\b(?:bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b"#)
            .unwrap(),
        ps_enc: Regex::new(
            r#"(?i)(?:^|\s)-(?:e|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+['"]?([A-Za-z0-9+/]{16,}={0,2})['"]?"#,
        )
        .unwrap(),
        b64_blob: Regex::new(r#"[A-Za-z0-9+/]{24,}={0,2}"#).unwrap(),
    })
}

fn extract_ascii_strings(data: &[u8]) -> Vec<String> {
    let scan_slice = &data[..data.len().min(MAX_STRING_SCAN_BYTES)];
    let mut out = Vec::new();
    let mut total_bytes = 0usize;
    let mut start: Option<usize> = None;

    for (i, &b) in scan_slice.iter().enumerate() {
        let printable = (0x20..=0x7E).contains(&b) || b == b'\t';
        if printable {
            let s = *start.get_or_insert(i);
            if i - s + 1 >= MAX_SINGLE_STRING_BYTES {
                let end = i + 1;
                let rem = MAX_TOTAL_EXTRACTED_STRING_BYTES.saturating_sub(total_bytes);
                if rem < MIN_STRING_LEN {
                    start = None;
                    break;
                }
                let take = (end - s).min(rem);
                out.push(String::from_utf8_lossy(&scan_slice[s..s + take]).into_owned());
                total_bytes = total_bytes.saturating_add(take);
                start = None;
                if out.len() >= MAX_COLLECTED_STRINGS
                    || total_bytes >= MAX_TOTAL_EXTRACTED_STRING_BYTES
                {
                    break;
                }
            }
        } else if let Some(s) = start.take() {
            if i - s >= MIN_STRING_LEN {
                let rem = MAX_TOTAL_EXTRACTED_STRING_BYTES.saturating_sub(total_bytes);
                if rem < MIN_STRING_LEN {
                    break;
                }
                let take = (i - s).min(MAX_SINGLE_STRING_BYTES).min(rem);
                out.push(String::from_utf8_lossy(&scan_slice[s..s + take]).into_owned());
                total_bytes = total_bytes.saturating_add(take);
                if out.len() >= MAX_COLLECTED_STRINGS
                    || total_bytes >= MAX_TOTAL_EXTRACTED_STRING_BYTES
                {
                    break;
                }
            }
        }
    }
    if let Some(s) = start {
        if scan_slice.len() - s >= MIN_STRING_LEN
            && out.len() < MAX_COLLECTED_STRINGS
            && total_bytes < MAX_TOTAL_EXTRACTED_STRING_BYTES
        {
            let rem = MAX_TOTAL_EXTRACTED_STRING_BYTES.saturating_sub(total_bytes);
            let take = (scan_slice.len() - s).min(MAX_SINGLE_STRING_BYTES).min(rem);
            if take >= MIN_STRING_LEN {
                out.push(String::from_utf8_lossy(&scan_slice[s..s + take]).into_owned());
            }
        }
    }
    out
}

fn extract_utf16le_strings(data: &[u8]) -> Vec<String> {
    let scan_slice = &data[..data.len().min(MAX_STRING_SCAN_BYTES)];
    let max_strings = MAX_COLLECTED_STRINGS / 2;
    let max_bytes = MAX_TOTAL_EXTRACTED_STRING_BYTES / 2;
    let mut out = Vec::new();
    let mut total_bytes = 0usize;
    let mut cur = String::new();
    let mut i = 0usize;

    while i + 1 < scan_slice.len() {
        let lo = scan_slice[i];
        let hi = scan_slice[i + 1];
        if hi == 0x00 && ((0x20..=0x7E).contains(&lo) || lo == b'\t') {
            cur.push(lo as char);
            i += 2;
            if cur.len() >= MAX_SINGLE_STRING_BYTES {
                let rem = max_bytes.saturating_sub(total_bytes);
                if rem < MIN_STRING_LEN {
                    cur.clear();
                    break;
                }
                if cur.len() > rem {
                    cur.truncate(rem);
                }
                total_bytes = total_bytes.saturating_add(cur.len());
                out.push(std::mem::take(&mut cur));
                if out.len() >= max_strings || total_bytes >= max_bytes {
                    break;
                }
            }
        } else {
            if cur.len() >= MIN_STRING_LEN {
                let rem = max_bytes.saturating_sub(total_bytes);
                if rem < MIN_STRING_LEN {
                    cur.clear();
                    break;
                }
                if cur.len() > rem {
                    cur.truncate(rem);
                }
                total_bytes = total_bytes.saturating_add(cur.len());
                out.push(std::mem::take(&mut cur));
                if out.len() >= max_strings || total_bytes >= max_bytes {
                    break;
                }
            } else {
                cur.clear();
            }
            i += 1;
        }
    }
    if cur.len() >= MIN_STRING_LEN && out.len() < max_strings && total_bytes < max_bytes {
        let rem = max_bytes.saturating_sub(total_bytes);
        if cur.len() > rem {
            cur.truncate(rem);
        }
        if cur.len() >= MIN_STRING_LEN {
            out.push(cur);
        }
    }
    out
}

fn is_public_routable_ip(s: &str) -> bool {
    let Ok(ip) = s.parse::<Ipv4Addr>() else {
        return false;
    };
    let [a, b, _, d] = ip.octets();
    if a == 0 || a == 10 || a == 127 || a >= 224 {
        return false;
    }
    if a == 169 && b == 254 {
        return false;
    }
    if a == 172 && (16..=31).contains(&b) {
        return false;
    }
    if a == 192 && b == 168 {
        return false;
    }
    if a == 100 && (64..=127).contains(&b) {
        return false;
    }
    // Filter common version-like patterns e.g. 1.0.0.0 / 2.0.0.0
    if d == 0 && b == 0 && a <= 9 {
        return false;
    }
    true
}

/// Whether what looks like an address is a version or an object identifier, which programs and
/// certificates are full of.
fn is_other_number(text: &str, start: usize, end: usize) -> bool {
    let (before, after) = (&text.as_bytes()[..start], &text.as_bytes()[end..]);
    // Part of a longer number, such as 1.3.6.1.5.5.7.3.
    let goes_on = matches!(after, [b'.', next, ..] if next.is_ascii_digit());
    if goes_on || matches!(before, [.., last, b'.'] if last.is_ascii_digit()) {
        return true;
    }
    let port = matches!(after, [b':', next, ..] if next.is_ascii_digit());
    if port || before.ends_with(b"//") || before.ends_with(b"@") {
        return false;
    }
    let number = &text[start..end];
    // The names of fields in certificates, networks rather than computers, and numbered versions.
    let is_field = number.starts_with("2.5.29.") || number.starts_with("2.5.4.");
    let near = String::from_utf8_lossy(&before[before.len().saturating_sub(16)..]).to_lowercase();
    is_field || number.ends_with(".0") || near.contains("version")
}

fn is_valid_domain(domain: &str, tld: &str) -> bool {
    let lower_tld = tld.to_ascii_lowercase();
    if !CURATED_TLDS.contains(&lower_tld.as_str()) {
        return false;
    }
    let lower = domain.to_ascii_lowercase();
    if lower.len() < 4 || lower.len() > 128 {
        return false;
    }
    // Reject obvious code / API namespaces like System.Net.WebClient
    let blocked_prefixes = ["system.", "microsoft.", "windows.", "wscript.", "adodb."];
    !blocked_prefixes.iter().any(|p| lower.starts_with(p))
}

fn is_persistence_or_cred_registry(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    [
        "\\currentversion\\run",
        "\\runonce",
        "\\winlogon",
        "\\services\\",
        "\\image file execution options",
        "\\sam\\",
        "\\security\\",
        "\\policies\\",
        "\\appinit_dlls",
        "\\shell\\open\\command",
    ]
    .iter()
    .any(|p| lower.contains(p))
}

fn is_cred_or_persist_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    [
        "/etc/shadow",
        "/etc/passwd",
        "/.ssh/",
        "/etc/cron",
        "/etc/rc.local",
        "\\lsass.exe",
        "\\ntds.dit",
        "\\system32\\config\\sam",
        "\\startup\\",
        "\\login data",
        "\\credentials\\",
    ]
    .iter()
    .any(|p| lower.contains(p))
}

fn push_ioc_row(iocs: &mut IocCollector, ioc_type: &str, value: String, source: &str) {
    if iocs.rows.len() < MAX_TOTAL_IOC_ROWS {
        iocs.rows.push(IocRow {
            ioc_type: ioc_type.to_string(),
            value,
            source: source.to_string(),
        });
    }
}

/// Whether `url` only names a file format. Every Office, SVG, and PDF file has some, and nothing
/// fetches them. The host has to match exactly: `http://www.w3.org@a.example` goes somewhere else.
fn is_format_name(url: &str) -> bool {
    const HOSTS: &[&str] = &[
        "docs.oasis-open.org",
        "ns.adobe.com",
        "openoffice.org",
        "purl.oclc.org",
        "purl.org",
        "schemas.android.com",
        "schemas.microsoft.com",
        "schemas.openxmlformats.org",
        "schemas.xmlsoap.org",
        // In the colour profile of most photographs.
        "www.color.org",
        "www.iec.ch",
        "www.aiim.org",
        "www.w3.org",
        "www.xfa.org",
    ];
    let Some((_, rest)) = url.split_once("://") else {
        return false;
    };
    let host = rest.split(['/', '?', '#', '\\']).next().unwrap_or(rest);
    HOSTS.iter().any(|known| host.eq_ignore_ascii_case(known))
}

fn scan_iocs_in_text(text: &str, source: &str, iocs: &mut IocCollector) {
    let p = patterns();

    if iocs.urls.len() < MAX_IOCS_PER_CATEGORY {
        for m in p.url.find_iter(text) {
            if iocs.urls.len() >= MAX_IOCS_PER_CATEGORY {
                break;
            }
            let val = m
                .as_str()
                .trim_end_matches(['.', ',', ';', ')', ']', '"', '\'']);
            if val.len() > MAX_IOC_VALUE_LEN || is_format_name(val) {
                continue;
            }
            if iocs.urls.insert(val.to_string()) {
                push_ioc_row(iocs, "url", val.to_string(), source);
            }
        }
    }

    if iocs.ips.len() < MAX_IOCS_PER_CATEGORY {
        for cap in p.ipv4.captures_iter(text) {
            if iocs.ips.len() >= MAX_IOCS_PER_CATEGORY {
                break;
            }
            let full = cap.get(1).unwrap();
            // Skip version strings like "v1.2.3.4"
            if full.start() > 0 {
                let prev = text.as_bytes()[full.start() - 1];
                if prev == b'v' || prev == b'V' {
                    continue;
                }
                // Or like "LibreOffice/7.0.4.2", but not "http://1.2.3.4".
                let before = text.as_bytes()[..full.start() - 1].last();
                if prev == b'/' && before.is_some_and(u8::is_ascii_alphanumeric) {
                    continue;
                }
            }
            let val = full.as_str();
            if is_public_routable_ip(val)
                && !is_other_number(text, full.start(), full.end())
                && iocs.ips.insert(val.to_string())
            {
                push_ioc_row(iocs, "ipv4", val.to_string(), source);
            }
        }
    }

    if iocs.emails.len() < MAX_IOCS_PER_CATEGORY {
        for m in p.email.find_iter(text) {
            if iocs.emails.len() >= MAX_IOCS_PER_CATEGORY {
                break;
            }
            let val = m.as_str();
            if val.len() > MAX_IOC_VALUE_LEN {
                continue;
            }
            if iocs.emails.insert(val.to_string()) {
                push_ioc_row(iocs, "email", val.to_string(), source);
            }
        }
    }

    if iocs.domains.len() < MAX_IOCS_PER_CATEGORY {
        for cap in p.domain.captures_iter(text) {
            if iocs.domains.len() >= MAX_IOCS_PER_CATEGORY {
                break;
            }
            let dom = cap.get(0).unwrap().as_str();
            let tld = cap.get(1).unwrap().as_str();
            if is_valid_domain(dom, tld) {
                let lower = dom.to_ascii_lowercase();
                if iocs.domains.insert(lower.clone()) {
                    push_ioc_row(iocs, "domain", lower, source);
                }
            }
        }
    }

    if iocs.registry_keys.len() < MAX_IOCS_PER_CATEGORY {
        for m in p.registry.find_iter(text) {
            if iocs.registry_keys.len() >= MAX_IOCS_PER_CATEGORY {
                break;
            }
            let raw_val = m.as_str().trim();
            if raw_val.len() > MAX_IOC_VALUE_LEN {
                continue;
            }
            let val = raw_val.to_string();
            if iocs.registry_keys.insert(val.clone()) {
                push_ioc_row(iocs, "registry_key", val.clone(), source);
            }
            if iocs.persistence_reg_keys.len() < MAX_IOCS_PER_CATEGORY
                && is_persistence_or_cred_registry(&val)
            {
                iocs.persistence_reg_keys.insert(val);
            }
        }
    }

    if iocs.suspicious_paths.len() < MAX_IOCS_PER_CATEGORY {
        for m in p.win_path.find_iter(text) {
            if iocs.suspicious_paths.len() >= MAX_IOCS_PER_CATEGORY {
                break;
            }
            let raw_val = m.as_str().trim();
            if raw_val.len() < 6 || raw_val.len() > MAX_IOC_VALUE_LEN {
                continue;
            }
            let val = raw_val.to_string();
            if iocs.suspicious_paths.insert(val.clone()) && is_cred_or_persist_path(&val) {
                if iocs.cred_or_persist_paths.len() < MAX_IOCS_PER_CATEGORY {
                    iocs.cred_or_persist_paths.insert(val.clone());
                }
                push_ioc_row(iocs, "file_path", val, source);
            }
        }
    }

    if iocs.suspicious_paths.len() < MAX_IOCS_PER_CATEGORY {
        for m in p.linux_path.find_iter(text) {
            if iocs.suspicious_paths.len() >= MAX_IOCS_PER_CATEGORY {
                break;
            }
            let raw_val = m.as_str();
            if raw_val.len() > MAX_IOC_VALUE_LEN {
                continue;
            }
            let val = raw_val.to_string();
            if iocs.suspicious_paths.insert(val.clone()) {
                if iocs.cred_or_persist_paths.len() < MAX_IOCS_PER_CATEGORY
                    && is_cred_or_persist_path(&val)
                {
                    iocs.cred_or_persist_paths.insert(val.clone());
                }
                push_ioc_row(iocs, "file_path", val, source);
            }
        }
    }

    if iocs.crypto_wallets.len() < MAX_IOCS_PER_CATEGORY {
        for m in p.eth_wallet.find_iter(text) {
            if iocs.crypto_wallets.len() >= MAX_IOCS_PER_CATEGORY {
                break;
            }
            let val = m.as_str().to_string();
            if iocs.crypto_wallets.insert(val.clone()) {
                push_ioc_row(iocs, "eth_wallet", val, source);
            }
        }
    }

    if iocs.crypto_wallets.len() < MAX_IOCS_PER_CATEGORY {
        for m in p.btc_wallet.find_iter(text) {
            if iocs.crypto_wallets.len() >= MAX_IOCS_PER_CATEGORY {
                break;
            }
            let val = m.as_str();
            // Require a mix of digits and letters to reduce false positives on random tokens
            let has_digit = val.bytes().any(|b| b.is_ascii_digit());
            let has_alpha = val.bytes().any(|b| b.is_ascii_alphabetic());
            if has_digit && has_alpha && iocs.crypto_wallets.insert(val.to_string()) {
                push_ioc_row(iocs, "btc_wallet", val.to_string(), source);
            }
        }
    }

    let lower = text.to_ascii_lowercase();
    for &cmdlet in POWERSHELL_CMDLETS {
        if lower.contains(&cmdlet.to_ascii_lowercase()) {
            iocs.ps_cmdlets.insert(cmdlet.to_string());
        }
    }
}

fn decode_utf16le_bytes(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 8 || !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut u16s = Vec::with_capacity(bytes.len() / 2);
    let mut ascii_printable = 0usize;
    for chunk in bytes.as_chunks::<2>().0 {
        let v = u16::from_le_bytes(*chunk);
        if v == 0 {
            continue;
        }
        if v < 128
            && ((0x20..=0x7E).contains(&(v as u8)) || matches!(v as u8, b'\n' | b'\r' | b'\t'))
        {
            ascii_printable += 1;
        }
        u16s.push(v);
    }
    if u16s.is_empty() || ascii_printable * 10 < u16s.len() * 8 {
        return None;
    }
    String::from_utf16(&u16s).ok()
}

fn is_meaningful_decoded_text(s: &str) -> bool {
    let printable = s
        .bytes()
        .filter(|&b| (0x20..=0x7E).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t'))
        .count();
    if s.len() < 8 || printable * 10 < s.len() * 8 {
        return false;
    }
    let lower = s.to_ascii_lowercase();
    [
        "http://",
        "https://",
        "powershell",
        "invoke-",
        "iex",
        "downloadstring",
        "cmd.exe",
        "/bin/sh",
        "/bin/bash",
        "wscript",
        "webclient",
        "frombase64string",
        "start-process",
        "hklm\\",
        "hkcu\\",
        "eval(",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn decode_base64_candidates(
    all_text: &str,
    iocs: &mut IocCollector,
    out: &mut ResultBuilder,
    can_extract: bool,
) -> Vec<DecodedRow> {
    let p = patterns();
    let mut rows = Vec::new();
    let mut seen = BTreeSet::new();
    let mut total_decoded_bytes = 0usize;

    // 1. Explicit PowerShell -EncodedCommand / -enc
    for cap in p.ps_enc.captures_iter(all_text) {
        if rows.len() >= MAX_DECODED_ROWS || total_decoded_bytes >= MAX_B64_TOTAL_DECODED_BYTES {
            break;
        }
        let b64 = cap.get(1).unwrap().as_str();
        if b64.len() > MAX_B64_CANDIDATE_LEN || !seen.insert(b64.to_string()) {
            continue;
        }
        let padded = pad_base64(b64);
        let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(&padded) else {
            continue;
        };
        if raw.is_empty() || raw.len() > MAX_B64_DECODED_ARTIFACT_BYTES {
            continue;
        }
        total_decoded_bytes = total_decoded_bytes.saturating_add(raw.len());

        // Require valid UTF-16LE text or mostly-printable valid UTF-8 to avoid 3x lossy
        // expansion of arbitrary binary garbage into oversized extracted artifacts.
        let Some(decoded_str) = decode_utf16le_bytes(&raw).or_else(|| {
            std::str::from_utf8(&raw).ok().and_then(|s| {
                let printable = s
                    .bytes()
                    .filter(|&b| (0x20..=0x7E).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t'))
                    .count();
                if !s.is_empty() && printable * 10 >= s.len() * 7 {
                    Some(s.to_string())
                } else {
                    None
                }
            })
        }) else {
            continue;
        };
        if decoded_str.trim().is_empty() || decoded_str.len() > MAX_B64_DECODED_ARTIFACT_BYTES {
            continue;
        }
        scan_iocs_in_text(&decoded_str, "powershell_base64", iocs);
        if can_extract && rows.len() < 10 {
            out.add_extracted(
                format!("ps_decoded_{}.ps1", rows.len() + 1),
                decoded_str.as_bytes().to_vec(),
                "Decoded PowerShell -EncodedCommand payload".to_string(),
            );
        }
        rows.push(DecodedRow {
            kind: "powershell_encoded_command".to_string(),
            encoded_preview: truncate_preview(b64, 60),
            decoded_preview: truncate_preview(&decoded_str, 200),
        });
    }

    // 2. General embedded Base64 blobs
    for m in p.b64_blob.find_iter(all_text) {
        if rows.len() >= MAX_DECODED_ROWS || total_decoded_bytes >= MAX_B64_TOTAL_DECODED_BYTES {
            break;
        }
        let b64 = m.as_str();
        if b64.len() > MAX_B64_CANDIDATE_LEN || b64.len() % 4 != 0 || !seen.insert(b64.to_string())
        {
            continue;
        }
        // Reject pure hex and low character diversity
        if b64.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let unique: BTreeSet<u8> = b64.bytes().collect();
        if unique.len() <= 6 {
            continue;
        }
        let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(b64) else {
            continue;
        };
        if raw.len() < 12 || raw.len() > MAX_B64_DECODED_ARTIFACT_BYTES {
            continue;
        }
        total_decoded_bytes = total_decoded_bytes.saturating_add(raw.len());

        if raw.starts_with(b"MZ") || raw.starts_with(b"\x7FELF") {
            let kind = if raw.starts_with(b"MZ") {
                "base64_pe_binary"
            } else {
                "base64_elf_binary"
            };
            if can_extract && rows.len() < 10 {
                out.add_extracted(
                    format!("b64_carved_{}.bin", rows.len() + 1),
                    raw.clone(),
                    format!("Base64-decoded executable ({kind})"),
                );
            }
            rows.push(DecodedRow {
                kind: kind.to_string(),
                encoded_preview: truncate_preview(b64, 60),
                decoded_preview: format!("Binary header ({} bytes)", raw.len()),
            });
            continue;
        }

        if let Some(u16_str) = decode_utf16le_bytes(&raw) {
            if is_meaningful_decoded_text(&u16_str) {
                scan_iocs_in_text(&u16_str, "base64_utf16", iocs);
                rows.push(DecodedRow {
                    kind: "base64_utf16le".to_string(),
                    encoded_preview: truncate_preview(b64, 60),
                    decoded_preview: truncate_preview(&u16_str, 200),
                });
                continue;
            }
        }

        if let Ok(utf8_str) = std::str::from_utf8(&raw) {
            if is_meaningful_decoded_text(utf8_str) {
                scan_iocs_in_text(utf8_str, "base64_utf8", iocs);
                rows.push(DecodedRow {
                    kind: "base64_utf8".to_string(),
                    encoded_preview: truncate_preview(b64, 60),
                    decoded_preview: truncate_preview(utf8_str, 200),
                });
            }
        }
    }

    rows
}

fn pad_base64(s: &str) -> String {
    let rem = s.len() % 4;
    if rem == 0 {
        s.to_string()
    } else {
        format!("{s}{}", "=".repeat(4 - rem))
    }
}

fn truncate_preview(s: &str, max_chars: usize) -> String {
    let clean: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(max_chars)
        .collect();
    if s.chars().count() > max_chars {
        format!("{clean}...")
    } else {
        clean
    }
}

/// Whether `data`, once XORed with `key`, is a Windows program: its first header says where the
/// second one is.
fn is_xored_program(data: &[u8], key: u8) -> bool {
    let Some(at) = data.get(0x3C..0x40) else {
        return false;
    };
    let at = u32::from_le_bytes([at[0] ^ key, at[1] ^ key, at[2] ^ key, at[3] ^ key]) as usize;
    data.get(at..)
        .and_then(|header| header.get(..4))
        .is_some_and(|header| header.iter().zip(b"PE\0\0").all(|(a, b)| a ^ key == *b))
}

/// Key-independent O(N) single-byte XOR scan across keys `1..=255` (excluding `0x20` ASCII case flip).
fn scan_single_byte_xor(data: &[u8], iocs: &mut IocCollector) -> Vec<XorHitRow> {
    let scan_slice = &data[..data.len().min(MAX_XOR_SCAN_BYTES)];
    let mut hits = Vec::new();
    let mut seen = BTreeSet::new();

    for &needle in XOR_NEEDLES {
        let nlen = needle.len();
        if scan_slice.len() < nlen {
            continue;
        }
        let is_binary_needle = needle.starts_with(b"MZ");
        for i in 0..=scan_slice.len() - nlen {
            let key = scan_slice[i] ^ needle[0];
            if key == 0 || key == 0x20 {
                continue;
            }
            let mut matched = true;
            for j in 1..nlen {
                if (scan_slice[i + j] ^ key) != needle[j] {
                    matched = false;
                    break;
                }
            }
            // Four bytes turn up by chance in one large photograph out of eight.
            if !matched || (is_binary_needle && !is_xored_program(&data[i..], key)) {
                continue;
            }

            let decoded = if is_binary_needle {
                format!("MZ\\x90\\x00 PE header XORed with 0x{key:02X}")
            } else {
                // Expand backward & forward to capture full XOR-encoded printable string
                let mut start = i;
                while start > 0 && i - start < 64 {
                    let b = scan_slice[start - 1] ^ key;
                    if (0x20..=0x7E).contains(&b) {
                        start -= 1;
                    } else {
                        break;
                    }
                }
                let mut end = i + nlen;
                while end < scan_slice.len() && end - start < 256 {
                    let b = scan_slice[end] ^ key;
                    if (0x20..=0x7E).contains(&b) {
                        end += 1;
                    } else {
                        break;
                    }
                }
                let bytes: Vec<u8> = scan_slice[start..end].iter().map(|&b| b ^ key).collect();
                String::from_utf8_lossy(&bytes).into_owned()
            };

            let kw = String::from_utf8_lossy(needle).into_owned();
            if seen.insert((key, decoded.clone())) {
                if !is_binary_needle {
                    scan_iocs_in_text(&decoded, &format!("xor_0x{key:02x}"), iocs);
                }
                hits.push(XorHitRow {
                    key: format!("0x{key:02X}"),
                    offset: format!("0x{i:X}"),
                    keyword: kw,
                    decoded: truncate_preview(&decoded, 160),
                });
                if hits.len() >= 30 {
                    return hits;
                }
            }
        }
    }
    hits
}

#[async_trait]
impl GantryService for FrankenStringsService {
    fn spec(&self) -> ServiceSpec {
        service_spec(
            SERVICE_NAME,
            SERVICE_VERSION,
            "Extracts ASCII and UTF-16LE strings, decodes embedded Base64 / PowerShell payloads, performs single-byte XOR recovery, and extracts network, registry, path, and crypto IOCs.",
            "Static Analysis",
            ServiceStage::Core,
            ".*",
            Some("empty|metadata/.*"),
            45,
            false,
            Vec::new(),
            vec![
                heuristic_def(
                    SERVICE_NAME,
                    "FS-1",
                    "Embedded URLs / C2 Endpoints",
                    "Extracted strings contain embedded HTTP(S) URLs or routable IPv4 network endpoints.",
                    "*",
                    150,
                    Some(150),
                    &["T1071"],
                ),
                heuristic_def(
                    SERVICE_NAME,
                    "FS-2",
                    "Obfuscated Base64 / PowerShell Payload Decoded",
                    "Decoded embedded Base64 or PowerShell -EncodedCommand payload.",
                    "*",
                    400,
                    Some(400),
                    &["T1027"],
                ),
                heuristic_def(
                    SERVICE_NAME,
                    "FS-3",
                    "XOR-Encoded Suspicious Strings Recovered",
                    "Single-byte XOR brute-force recovered hidden URLs, command shells, or PE headers.",
                    "*",
                    500,
                    Some(500),
                    &["T1140"],
                ),
                heuristic_def(
                    SERVICE_NAME,
                    "FS-4",
                    "Suspicious Registry Persistence or Credential Path",
                    "Strings reference Windows autostart/persistence registry keys or credential file paths.",
                    "*",
                    250,
                    Some(250),
                    &["T1547"],
                ),
            ],
        )
    }

    async fn execute(&self, req: &ServiceRequest) -> anyhow::Result<ServiceOutput> {
        if req.file_bytes.is_empty() {
            return Ok(ServiceOutput::default());
        }

        let bytes = Arc::clone(&req.file_bytes);
        let can_extract = req.can_extract_more();
        let output =
            tokio::task::spawn_blocking(move || analyze_frankenstrings(&bytes, can_extract))
                .await
                .map_err(|e| anyhow::anyhow!("FrankenStrings blocking task failed: {e}"))?;
        Ok(output)
    }
}

fn analyze_frankenstrings(data: &[u8], can_extract: bool) -> ServiceOutput {
    let mut out = ResultBuilder::new();
    let mut iocs = IocCollector::default();

    let ascii_strings = extract_ascii_strings(data);
    let utf16_strings = extract_utf16le_strings(data);

    let ascii_joined = ascii_strings.join("\n");
    let utf16_joined = utf16_strings.join("\n");

    scan_iocs_in_text(&ascii_joined, "ascii", &mut iocs);
    scan_iocs_in_text(&utf16_joined, "utf16le", &mut iocs);

    let combined_for_b64 = if utf16_joined.is_empty() {
        ascii_joined
    } else {
        format!("{ascii_joined}\n{utf16_joined}")
    };
    let decoded_rows =
        decode_base64_candidates(&combined_for_b64, &mut iocs, &mut out, can_extract);

    let xor_hits = scan_single_byte_xor(data, &mut iocs);

    // Section 1: Decoded Base64 / PowerShell Payloads (FS-2)
    if !decoded_rows.is_empty() {
        let mut sigs = BTreeMap::new();
        sigs.insert("base64_decoded".to_string(), decoded_rows.len() as u32);
        let mut sec = SectionBuilder::new(format!(
            "Decoded Base64 / PowerShell Payloads ({})",
            decoded_rows.len()
        ))
        .table(&decoded_rows)
        .heuristic(section_heuristic(
            "FS-2",
            "Obfuscated Base64 / PowerShell Payload Decoded",
            400,
            &["T1027"],
            sigs,
            "Decoded obfuscated Base64 or PowerShell -EncodedCommand payload.",
        ));
        for row in &decoded_rows {
            sec = sec.tag("file.string.decoded", row.decoded_preview.clone());
        }
        for cmd in &iocs.ps_cmdlets {
            sec = sec.tag("file.powershell.cmdlet", cmd.clone());
        }
        out.add_section(sec);
    }

    // Section 2: XOR-Recovered Strings (FS-3)
    if !xor_hits.is_empty() {
        let mut sigs = BTreeMap::new();
        sigs.insert("xor_decoded".to_string(), xor_hits.len() as u32);
        let mut sec = SectionBuilder::new(format!(
            "XOR-Encoded Suspicious Strings Recovered ({})",
            xor_hits.len()
        ))
        .table(&xor_hits)
        .heuristic(section_heuristic(
            "FS-3",
            "XOR-Encoded Suspicious Strings Recovered",
            500,
            &["T1140"],
            sigs,
            "Single-byte XOR scan recovered hidden URLs, shell invocations, or PE headers.",
        ))
        .tag("technique.obfuscation", "xor_encoded_strings");
        for hit in &xor_hits {
            sec = sec.tag("file.string.decoded", hit.decoded.clone());
        }
        out.add_section(sec);
    }

    // Section 3: Extracted Network & General IOCs (FS-1 when URLs or public IPs found)
    if !iocs.rows.is_empty() {
        let mut sec = SectionBuilder::new(format!(
            "Extracted Strings & Network IOCs ({})",
            iocs.rows.len()
        ))
        .table(&iocs.rows);

        for u in &iocs.urls {
            sec = sec.tag("network.static.uri", u.clone());
        }
        for ip in &iocs.ips {
            sec = sec.tag("network.static.ip", ip.clone());
        }
        for d in &iocs.domains {
            sec = sec.tag("network.static.domain", d.clone());
        }
        for e in &iocs.emails {
            sec = sec.tag("network.email.address", e.clone());
        }
        for r in &iocs.registry_keys {
            sec = sec.tag("dynamic.registry_key", r.clone());
        }
        for cmd in &iocs.ps_cmdlets {
            sec = sec.tag("file.powershell.cmdlet", cmd.clone());
        }
        for p in &iocs.suspicious_paths {
            sec = sec.tag("file.path", p.clone());
        }

        if !iocs.urls.is_empty() || !iocs.ips.is_empty() {
            let mut sigs = BTreeMap::new();
            if !iocs.urls.is_empty() {
                sigs.insert("embedded_url".to_string(), iocs.urls.len() as u32);
            }
            if !iocs.ips.is_empty() {
                sigs.insert("embedded_ip".to_string(), iocs.ips.len() as u32);
            }
            sec = sec.heuristic(section_heuristic(
                "FS-1",
                "Embedded URLs / C2 Endpoints",
                150,
                &["T1071"],
                sigs,
                "Embedded URLs or routable IPv4 addresses discovered in file strings.",
            ));
        }
        out.add_section(sec);
    }

    // Section 4: Registry Persistence & Credential Paths (FS-4)
    if !iocs.persistence_reg_keys.is_empty() || !iocs.cred_or_persist_paths.is_empty() {
        let mut lines = Vec::new();
        for k in &iocs.persistence_reg_keys {
            lines.push(format!("Registry: {k}"));
        }
        for p in &iocs.cred_or_persist_paths {
            lines.push(format!("Path: {p}"));
        }
        let mut sigs = BTreeMap::new();
        sigs.insert("persistence_or_cred_path".to_string(), lines.len() as u32);
        let mut sec = SectionBuilder::new(format!(
            "Suspicious Persistence Registry / Credential Paths ({})",
            lines.len()
        ))
        .text(lines.join("\n"))
        .heuristic(section_heuristic(
            "FS-4",
            "Suspicious Registry Persistence or Credential Path",
            250,
            &["T1547"],
            sigs,
            "File strings reference Windows persistence registry keys or sensitive credential stores.",
        ));
        for k in &iocs.persistence_reg_keys {
            sec = sec.tag("dynamic.registry_key", k.clone());
        }
        for p in &iocs.cred_or_persist_paths {
            sec = sec.tag("file.path", p.clone());
        }
        out.add_section(sec);
    }

    // Section 5: Extracted Strings Preview (auto-collapsed, line-truncated, tagged)
    let interesting: Vec<String> = ascii_strings
        .iter()
        .chain(utf16_strings.iter())
        .filter(|s| s.len() >= 8)
        .take(40)
        .map(|s| truncate_preview(s, MAX_PREVIEW_LINE_CHARS))
        .collect();
    if !interesting.is_empty() {
        let mut sec = SectionBuilder::new(format!(
            "Extracted Strings Preview ({} ASCII, {} UTF-16LE)",
            ascii_strings.len(),
            utf16_strings.len()
        ))
        .text(interesting.join("\n"))
        .auto_collapse(true);
        for s in interesting.iter().take(15) {
            sec = sec.tag("file.string.extracted", truncate_preview(s, 120));
        }
        for cmd in &iocs.ps_cmdlets {
            sec = sec.tag("file.powershell.cmdlet", cmd.clone());
        }
        out.add_section(sec);
    }

    out.build()
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    #[test]
    fn ioc_and_ps_enc_and_string_caps_bound_work_and_memory() {
        // 1. Massive unique IPv4s capped at MAX_IOCS_PER_CATEGORY
        let mut text = String::new();
        for b in 1..=20u16 {
            for c in 1..=50u16 {
                text.push_str(&format!("198.51.{b}.{c} "));
            }
        }
        let mut iocs = IocCollector::default();
        scan_iocs_in_text(&text, "ascii", &mut iocs);
        assert_eq!(iocs.ips.len(), MAX_IOCS_PER_CATEGORY);
        assert!(iocs.rows.len() <= MAX_TOTAL_IOC_ROWS);

        // 2. Massive -e tokens capped at MAX_DECODED_ROWS
        let mut ps_text = String::new();
        for i in 0..100 {
            let cmd = format!("Write-Host {i} hello world");
            let u16_bytes: Vec<u8> = cmd.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
            let b64 = base64::engine::general_purpose::STANDARD.encode(&u16_bytes);
            ps_text.push_str(&format!("powershell -e {b64}\n"));
        }
        let mut out = ResultBuilder::new();
        let rows = decode_base64_candidates(&ps_text, &mut iocs, &mut out, true);
        assert_eq!(rows.len(), MAX_DECODED_ROWS);

        // 3. Single huge printable buffer is capped per-string and Section 5 body is truncated
        let giant = vec![b'A'; 50_000];
        let extracted = extract_ascii_strings(&giant);
        assert!(extracted.iter().all(|s| s.len() <= MAX_SINGLE_STRING_BYTES));
        let res = analyze_frankenstrings(&giant, false);
        let preview = res
            .sections
            .iter()
            .find(|s| s.title_text.starts_with("Extracted Strings Preview"))
            .unwrap();
        assert!(preview.body.as_deref().unwrap().len() < 12_000);

        // 4. Binary garbage in -e //// does NOT expand into extracted .ps1 artifact
        let garbage = format!("-e {}", "/".repeat(400));
        let res_garbage = analyze_frankenstrings(garbage.as_bytes(), true);
        assert!(res_garbage.extracted.is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hidden_program_needs_both_its_headers() {
        let mut program = vec![0u8; 0x200];
        program[..4].copy_from_slice(b"MZ\x90\0");
        program[0x3C] = 0x80;
        program[0x80..0x84].copy_from_slice(b"PE\0\0");
        let hits = |bytes: &[u8]| {
            let mut data = b"some other data ".to_vec();
            data.extend(bytes.iter().map(|b| b ^ 0x5A));
            scan_single_byte_xor(&data, &mut IocCollector::default()).len()
        };
        assert_eq!(hits(&program), 1);
        program[0x80] = b'X';
        assert_eq!(hits(&program), 0);
        assert_eq!(hits(b"MZ\x90\0"), 0);
    }

    #[test]
    fn version_numbers_are_not_addresses() {
        let found = |text: &str| {
            let mut iocs = IocCollector::default();
            scan_iocs_in_text(text, "test", &mut iocs);
            iocs.ips.len()
        };
        assert_eq!(found("LibreOffice/7.0.4.2$Linux_X86_64 v8.8.4.4"), 0);
        assert_eq!(found("http://8.8.4.4/a"), 1);
        assert_eq!(found("connect 8.8.4.4 now"), 1);
        for other in [
            "System.Runtime, Version=8.8.4.4, Culture=neutral",
            "FileVersion\n17.8.4.4",
            "ProductName 15.1.0.0",
            "id 1.3.6.1.5.5.7.3 and 1.2.840.113549.1.12.1.3",
            "2.5.29.17 2.5.4.3",
        ] {
            assert_eq!(found(other), 0, "{other}");
        }
        for address in [
            "8.8.4.4.",
            "8.8.4.4. 5 more",
            "8.8.8.8.in-addr.arpa",
            "http://17.8.4.0/a",
            "17.8.4.0:443",
            "user@17.8.4.0",
        ] {
            assert_eq!(found(address), 1, "{address}");
        }
    }

    #[test]
    fn names_of_formats_are_not_links() {
        let found = |text: &str| {
            let mut iocs = IocCollector::default();
            scan_iocs_in_text(text, "test", &mut iocs);
            iocs.urls.len()
        };
        for name in [
            "<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\">",
            "<svg xmlns=\"http://www.w3.org/2000/svg\">",
            "IEC http://www.iec.ch",
        ] {
            assert_eq!(found(name), 0, "{name}");
        }
        for link in [
            "http://www.w3.org@a.example/x",
            "http://www.w3.org.a.example/x",
            "http://www.w3.org:8080/x",
            "https://a.example/?http://www.w3.org/",
        ] {
            assert_eq!(found(link), 1, "{link}");
        }
    }
}
