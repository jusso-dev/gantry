//! Pure-Rust enterprise authentication primitives for Gantry:
//! - RFC 6238 TOTP MFA (HMAC-SHA1 compatible with 1Password, Google Authenticator,
//!   Authy, and Microsoft Authenticator) with single-use recovery codes.
//! - OIDC PKCE (`S256`) and group-to-role / clearance mapping helpers.
//! - Bounded per-principal / per-IP API rate limiter.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};

/// Standard TOTP time-step period in seconds (RFC 6238).
pub const TOTP_PERIOD_SECS: u64 = 30;
/// Standard TOTP code length in decimal digits.
pub const TOTP_DIGITS: u32 = 6;

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
/// Unambiguous 32-character alphabet (no 0/O/1/I) for human-readable recovery codes.
const RECOVERY_ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

const RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
const MAX_TRACKED_RATE_LIMIT_KEYS: usize = 10_000;

// ---------------------------------------------------------------------------
// Pure-Rust RFC 3174 / FIPS 180-4 SHA-1 & RFC 2104 HMAC-SHA1
// ---------------------------------------------------------------------------

/// Compute the 20-byte SHA-1 digest of `data` (FIPS 180-4 / RFC 3174).
///
/// Used exclusively for RFC 6238 / RFC 4226 TOTP HMAC-SHA1 interoperability
/// with standard authenticator apps.
pub fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (word, bytes) in w.iter_mut().take(16).zip(chunk.as_chunks::<4>().0) {
            *word = u32::from_be_bytes(*bytes);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

/// Compute the 20-byte RFC 2104 HMAC-SHA1 tag over `message` using `key`.
pub fn hmac_sha1(key: &[u8], message: &[u8]) -> [u8; 20] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = sha1_digest(key);
        key_block[..20].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5Cu8; BLOCK_SIZE];
    for ((i_byte, o_byte), &k_byte) in ipad.iter_mut().zip(opad.iter_mut()).zip(key_block.iter()) {
        *i_byte ^= k_byte;
        *o_byte ^= k_byte;
    }

    let mut inner = Vec::with_capacity(BLOCK_SIZE + message.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(message);
    let inner_hash = sha1_digest(&inner);

    let mut outer = [0u8; BLOCK_SIZE + 20];
    outer[..BLOCK_SIZE].copy_from_slice(&opad);
    outer[BLOCK_SIZE..].copy_from_slice(&inner_hash);
    sha1_digest(&outer)
}

// ---------------------------------------------------------------------------
// Pure-Rust RFC 4648 Base32
// ---------------------------------------------------------------------------

/// Encode bytes using RFC 4648 Base32 (uppercase, without `=` padding).
pub fn base32_encode(data: &[u8]) -> String {
    if data.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in data {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buffer >> bits) & 0x1F) as usize;
            out.push(BASE32_ALPHABET[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((buffer << (5 - bits)) & 0x1F) as usize;
        out.push(BASE32_ALPHABET[idx] as char);
    }
    out
}

/// Decode an RFC 4648 Base32 string (case-insensitive, tolerates whitespace,
/// hyphens, and optional trailing `=` padding).
pub fn base32_decode(input: &str) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity((input.len() * 5) / 8);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    let mut seen_pad = false;

    for ch in input.chars() {
        if ch.is_ascii_whitespace() || ch == '-' {
            continue;
        }
        if ch == '=' {
            seen_pad = true;
            continue;
        }
        if seen_pad {
            bail!("unexpected character after Base32 padding");
        }
        let upper = ch.to_ascii_uppercase();
        let val: u32 = match upper {
            'A'..='Z' => (upper as u32) - ('A' as u32),
            '2'..='7' => (upper as u32) - ('2' as u32) + 26,
            _ => bail!("invalid Base32 character: '{ch}'"),
        };
        buffer = (buffer << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xFF) as u8);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// RFC 6238 TOTP MFA & Single-Use Recovery Codes
// ---------------------------------------------------------------------------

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

fn totp_code_for_step(key: &[u8], step: u64) -> String {
    let digest = hmac_sha1(key, &step.to_be_bytes());
    let offset = (digest[19] & 0x0F) as usize;
    let binary = u32::from_be_bytes([
        digest[offset] & 0x7F,
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]);
    let otp = binary % 1_000_000;
    format!("{otp:06}")
}

/// Generate a fresh 160-bit (20-byte) TOTP secret encoded as a 32-character
/// uppercase Base32 string.
pub fn generate_totp_secret() -> String {
    let mut secret = [0u8; 20];
    OsRng.fill_bytes(&mut secret);
    base32_encode(&secret)
}

/// Compute the 6-digit zero-padded RFC 6238 TOTP code (30-second period) for
/// `secret_b32` at Unix timestamp `unix_secs`.
pub fn totp_code_at(secret_b32: &str, unix_secs: u64) -> Result<String> {
    let key = base32_decode(secret_b32)?;
    if key.is_empty() {
        bail!("TOTP secret must not be empty");
    }
    Ok(totp_code_for_step(&key, unix_secs / TOTP_PERIOD_SECS))
}

/// Verify a 6-digit TOTP `code` against `secret_b32` across
/// `step - skew_steps ..= step + skew_steps` using constant-time comparison.
///
/// Returns `Some(matched_step)` on success so callers can persist the last
/// accepted 30-second step and reject TOTP code replays within the same window.
pub fn verify_totp(secret_b32: &str, code: &str, unix_secs: u64, skew_steps: i64) -> Option<u64> {
    let normalized: String = code.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if normalized.len() != TOTP_DIGITS as usize || !normalized.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }

    let key = base32_decode(secret_b32).ok()?;
    if key.is_empty() {
        return None;
    }

    let current_step = unix_secs / TOTP_PERIOD_SECS;
    let skew = skew_steps.unsigned_abs();
    let start_step = current_step.saturating_sub(skew);
    let end_step = current_step.saturating_add(skew);

    let mut matched: Option<u64> = None;
    for step in start_step..=end_step {
        let expected = totp_code_for_step(&key, step);
        if constant_time_eq(expected.as_bytes(), normalized.as_bytes()) && matched.is_none() {
            matched = Some(step);
        }
    }
    matched
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0F) as usize] as char);
        }
    }
    out
}

/// Build an RFC/Google-Authenticator-compatible `otpauth://totp/...` enrollment URI
/// with properly percent-encoded issuer and account name.
pub fn build_otpauth_uri(issuer: &str, username: &str, secret_b32: &str) -> String {
    let clean_secret: String = secret_b32
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '=' && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let enc_issuer = percent_encode(issuer.trim());
    let enc_username = percent_encode(username.trim());
    let enc_secret = percent_encode(&clean_secret);

    let label = if enc_issuer.is_empty() {
        enc_username
    } else {
        format!("{enc_issuer}:{enc_username}")
    };

    format!(
        "otpauth://totp/{label}?secret={enc_secret}&issuer={enc_issuer}&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_PERIOD_SECS}"
    )
}

fn canonical_recovery_code(raw: &str) -> String {
    let stripped: String = raw
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if stripped.len() == 12 {
        format!(
            "{}-{}-{}",
            &stripped[0..4],
            &stripped[4..8],
            &stripped[8..12]
        )
    } else {
        stripped
    }
}

/// Canonicalize and SHA-256 hash a recovery code for constant-time storage/lookup.
pub fn hash_recovery_code(code: &str) -> String {
    let canonical = canonical_recovery_code(code);
    hex::encode(Sha256::digest(canonical.as_bytes()))
}

/// Generate `count` single-use recovery codes formatted as `XXXX-XXXX-XXXX`.
///
/// Returns `(plaintext_codes, sha256_hex_hashes)`. Only the hashes should be
/// persisted server-side.
pub fn generate_recovery_codes(count: usize) -> (Vec<String>, Vec<String>) {
    let mut plaintext = Vec::with_capacity(count);
    let mut hashes = Vec::with_capacity(count);
    let mut buf = [0u8; 12];

    for _ in 0..count {
        OsRng.fill_bytes(&mut buf);
        let mut code = String::with_capacity(14);
        for (idx, &b) in buf.iter().enumerate() {
            if idx > 0 && idx.is_multiple_of(4) {
                code.push('-');
            }
            code.push(RECOVERY_ALPHABET[(b & 0x1F) as usize] as char);
        }
        hashes.push(hash_recovery_code(&code));
        plaintext.push(code);
    }

    (plaintext, hashes)
}

/// Validate `candidate` against stored SHA-256 recovery code `hashes` in constant
/// time and burn (remove) the matched hash so each code is strictly single-use.
pub fn consume_recovery_code(candidate: &str, hashes: &mut Vec<String>) -> bool {
    let canonical = canonical_recovery_code(candidate);
    if canonical.is_empty() {
        return false;
    }
    let candidate_hash = hex::encode(Sha256::digest(canonical.as_bytes()));

    let mut matched_idx: Option<usize> = None;
    for (idx, stored) in hashes.iter().enumerate() {
        let stored_lower = stored.trim().to_ascii_lowercase();
        if constant_time_eq(stored_lower.as_bytes(), candidate_hash.as_bytes())
            && matched_idx.is_none()
        {
            matched_idx = Some(idx);
        }
    }

    if let Some(idx) = matched_idx {
        hashes.remove(idx);
        true
    } else {
        false
    }
}

// ---------------------------------------------------------------------------
// OIDC PKCE & Group Mapping Helpers
// ---------------------------------------------------------------------------

/// Generate an RFC 7636 PKCE pair `(code_verifier, code_challenge)` using `S256`.
///
/// - `code_verifier`: 43-character URL-safe base64 (no padding) encoding of 32 random bytes.
/// - `code_challenge`: `BASE64URL_NO_PAD(SHA256(code_verifier))`.
pub fn generate_pkce_pair() -> (String, String) {
    let mut entropy = [0u8; 32];
    OsRng.fill_bytes(&mut entropy);
    let verifier = URL_SAFE_NO_PAD.encode(entropy);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

/// Generate a 256-bit (32-byte) cryptographically random OIDC `state` token encoded as hex.
pub fn generate_state_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1"
}

fn is_cloud_metadata_host(host: &str) -> bool {
    let lower = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if let Ok(ip) = lower.parse::<std::net::IpAddr>() {
        match ip {
            std::net::IpAddr::V4(v4) => {
                return v4.is_link_local()
                    || v4 == std::net::Ipv4Addr::new(169, 254, 169, 254)
                    || v4 == std::net::Ipv4Addr::new(169, 254, 170, 2)
                    || v4 == std::net::Ipv4Addr::new(100, 100, 100, 200);
            }
            std::net::IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    return mapped.is_link_local()
                        || mapped == std::net::Ipv4Addr::new(169, 254, 169, 254)
                        || mapped == std::net::Ipv4Addr::new(169, 254, 170, 2)
                        || mapped == std::net::Ipv4Addr::new(100, 100, 100, 200);
                }
                if v6 == std::net::Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254) {
                    return true;
                }
            }
        }
    }
    lower == "169.254.169.254"
        || lower == "169.254.170.2"
        || lower == "100.100.100.200"
        || lower == "fd00:ec2::254"
        || lower == "metadata.google.internal"
        || lower == "metadata.goog"
        || lower == "metadata"
        || lower.starts_with("169.254.")
}

/// Validate an OIDC issuer or endpoint URL (https:// or loopback http://, blocking metadata hosts).
pub fn validate_oidc_endpoint_url(raw: &str, label: &str) -> Result<()> {
    validate_oidc_url(raw, label)
}

fn validate_oidc_url(raw: &str, label: &str) -> Result<()> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("{label} must not be empty");
    }
    if trimmed
        .chars()
        .any(|c| c.is_ascii_whitespace() || c.is_control())
    {
        bail!("{label} contains invalid whitespace or control characters");
    }

    let (is_https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        bail!("{label} must use https:// (or loopback http:// for local testing)");
    };

    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() {
        bail!("{label} is missing a host");
    }
    if authority.contains('@') {
        bail!("{label} must not contain userinfo credentials");
    }

    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some(end) = bracketed.find(']') else {
            bail!("{label} has malformed IPv6 host");
        };
        &bracketed[..end]
    } else {
        authority.split(':').next().unwrap_or_default()
    };

    if host.is_empty() {
        bail!("{label} is missing a host");
    }
    if is_cloud_metadata_host(host) {
        bail!("{label} targets a forbidden cloud metadata host: {host}");
    }
    if !is_https && !is_loopback_host(host) {
        bail!("{label} must use https:// for non-loopback host: {host}");
    }

    Ok(())
}

/// Build a standards-compliant OIDC Authorization Code + PKCE (`S256`) authorization URL.
///
/// Validates URL schemes (`https://`, or loopback `http://127.0.0.1` / `http://localhost`
/// / `http://[::1]` for local testing) and rejects cloud metadata hosts.
pub fn build_oidc_authorize_url(
    issuer_url: &str,
    auth_endpoint: Option<&str>,
    client_id: &str,
    redirect_uri: &str,
    scopes: &[String],
    state: &str,
    code_challenge: &str,
) -> Result<String> {
    let client_id = client_id.trim();
    let redirect_uri = redirect_uri.trim();
    let state = state.trim();
    let code_challenge = code_challenge.trim();

    if client_id.is_empty() {
        bail!("OIDC client_id must not be empty");
    }
    if state.is_empty() {
        bail!("OIDC state must not be empty");
    }
    if code_challenge.is_empty() {
        bail!("OIDC code_challenge must not be empty");
    }

    let issuer_trimmed = issuer_url.trim();
    if !issuer_trimmed.is_empty() {
        validate_oidc_url(issuer_trimmed, "OIDC issuer_url")?;
    }
    validate_oidc_url(redirect_uri, "OIDC redirect_uri")?;

    let endpoint = match auth_endpoint.map(str::trim).filter(|s| !s.is_empty()) {
        Some(ep) => {
            validate_oidc_url(ep, "OIDC auth_endpoint")?;
            ep.to_string()
        }
        None => {
            if issuer_trimmed.is_empty() {
                bail!("OIDC issuer_url or auth_endpoint must be provided");
            }
            format!("{}/authorize", issuer_trimmed.trim_end_matches('/'))
        }
    };

    let joined_scopes: Vec<&str> = scopes
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    let scope_str = if joined_scopes.is_empty() {
        "openid profile email".to_string()
    } else {
        joined_scopes.join(" ")
    };

    let sep = if endpoint.contains('?') { '&' } else { '?' };
    Ok(format!(
        "{endpoint}{sep}response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&code_challenge={}&code_challenge_method=S256",
        percent_encode(client_id),
        percent_encode(redirect_uri),
        percent_encode(&scope_str),
        percent_encode(state),
        percent_encode(code_challenge),
    ))
}

fn clearance_rank(clearance: &str) -> u16 {
    let base = clearance
        .split("//")
        .next()
        .unwrap_or(clearance)
        .trim()
        .to_ascii_uppercase();
    match base.as_str() {
        "OFFICIAL" | "O" | "UNOFFICIAL" | "UNCLASSIFIED" | "UNRESTRICTED" | "U" | "TLP:CLEAR"
        | "TLP:WHITE" | "TLP:C" | "TLP:W" => 100,
        "OFFICIAL: SENSITIVE"
        | "OFFICIAL:SENSITIVE"
        | "OS"
        | "O:S"
        | "SENSITIVE"
        | "TLP:GREEN"
        | "TLP:G" => 110,
        "PROTECTED" | "P" | "PROT" | "CONFIDENTIAL" | "TLP:AMBER" | "TLP:A" => 120,
        "TLP:AMBER+STRICT" | "TLP:AMBER_STRICT" | "TLP:A+S" => 125,
        "SECRET" | "S" | "SEC" | "RESTRICTED" | "TLP:RED" | "TLP:R" => 130,
        "TOP SECRET" | "TOP_SECRET" | "TOPSECRET" | "TS" => 140,
        _ => 0,
    }
}

/// Map external OIDC/SSO group claims into deduplicated Gantry roles and the
/// highest matching security clearance (falling back to `default_clearance`).
pub fn map_external_groups(
    groups: &[String],
    role_mappings: &BTreeMap<String, Vec<String>>,
    clearance_mappings: &BTreeMap<String, String>,
    default_clearance: &str,
) -> (Vec<String>, String) {
    let mut roles = BTreeSet::new();
    let mut best_clearance: Option<(u16, String)> = None;

    for raw_group in groups {
        let group = raw_group.trim();
        if group.is_empty() {
            continue;
        }

        for (mapped_group, mapped_roles) in role_mappings {
            if mapped_group.trim().eq_ignore_ascii_case(group) {
                for role in mapped_roles {
                    let trimmed = role.trim();
                    if !trimmed.is_empty() {
                        roles.insert(trimmed.to_string());
                    }
                }
            }
        }

        for (mapped_group, mapped_clearance) in clearance_mappings {
            if mapped_group.trim().eq_ignore_ascii_case(group) {
                let candidate = mapped_clearance.trim();
                if candidate.is_empty() {
                    continue;
                }
                let rank = clearance_rank(candidate);
                if best_clearance
                    .as_ref()
                    .is_none_or(|(best_rank, _)| rank > *best_rank)
                {
                    best_clearance = Some((rank, candidate.to_string()));
                }
            }
        }
    }

    let clearance = best_clearance.map_or_else(|| default_clearance.to_string(), |(_, c)| c);
    (roles.into_iter().collect(), clearance)
}

// ---------------------------------------------------------------------------
// Bounded Per-Principal / Per-IP API Rate Limiter
// ---------------------------------------------------------------------------

/// Outcome of an `ApiRateLimiter::check` evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitDecision {
    /// Whether the request is permitted.
    pub allowed: bool,
    /// Configured maximum requests per minute (`0` when rate limiting is disabled).
    pub limit: u32,
    /// Remaining requests in the current window.
    pub remaining: u32,
    /// Seconds until the current fixed window resets.
    pub reset_secs: u64,
}

/// Bounded in-memory fixed-window API rate limiter keyed by principal or client IP.
///
/// Tracks at most 10,000 keys with expired-entry eviction (and oldest-entry
/// fallback under active key floods) so an IP flood cannot OOM the server.
#[derive(Debug, Clone)]
pub struct ApiRateLimiter {
    max_rpm: u32,
    max_keys: usize,
    window: Duration,
    buckets: Arc<Mutex<HashMap<String, (u32, Instant)>>>,
}

impl ApiRateLimiter {
    /// Create a new rate limiter allowing at most `max_rpm` requests per 60-second
    /// window per key. Passing `0` disables rate limiting.
    pub fn new(max_rpm: u32) -> Self {
        Self {
            max_rpm,
            max_keys: MAX_TRACKED_RATE_LIMIT_KEYS,
            window: RATE_LIMIT_WINDOW,
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Return the configured maximum requests per minute (`0` when disabled).
    pub fn max_rpm(&self) -> u32 {
        self.max_rpm
    }

    /// Return the number of currently tracked keys.
    pub fn tracked_keys(&self) -> usize {
        self.buckets.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Evaluate and record one request for `key`.
    pub fn check(&self, key: &str) -> RateLimitDecision {
        if self.max_rpm == 0 {
            return RateLimitDecision {
                allowed: true,
                limit: 0,
                remaining: 0,
                reset_secs: 0,
            };
        }

        let now = Instant::now();
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());

        if let Some((count, window_start)) = map.get_mut(key) {
            let elapsed = now.saturating_duration_since(*window_start);
            if elapsed >= self.window {
                *count = 1;
                *window_start = now;
                return RateLimitDecision {
                    allowed: true,
                    limit: self.max_rpm,
                    remaining: self.max_rpm.saturating_sub(1),
                    reset_secs: self.window.as_secs(),
                };
            }

            let reset_secs = self.window.saturating_sub(elapsed).as_secs().max(1);
            if *count < self.max_rpm {
                *count += 1;
                return RateLimitDecision {
                    allowed: true,
                    limit: self.max_rpm,
                    remaining: self.max_rpm.saturating_sub(*count),
                    reset_secs,
                };
            }

            return RateLimitDecision {
                allowed: false,
                limit: self.max_rpm,
                remaining: 0,
                reset_secs,
            };
        }

        if map.len() >= self.max_keys {
            map.retain(|_, (_, started)| now.saturating_duration_since(*started) < self.window);
        }
        if map.len() >= self.max_keys {
            // Council M5: Never evict active buckets (which would let a throttled caller reset
            // their own window) and avoid O(N log N) sorting under the lock. Route overflow keys
            // into a bounded shared overflow bucket instead.
            const OVERFLOW_KEY: &str = "__overflow__";
            let entry = map.entry(OVERFLOW_KEY.to_string()).or_insert((0, now));
            let elapsed = now.saturating_duration_since(entry.1);
            if elapsed >= self.window {
                *entry = (1, now);
                return RateLimitDecision {
                    allowed: true,
                    limit: self.max_rpm,
                    remaining: self.max_rpm.saturating_sub(1),
                    reset_secs: self.window.as_secs(),
                };
            }
            let reset_secs = self.window.saturating_sub(elapsed).as_secs().max(1);
            if entry.0 < self.max_rpm {
                entry.0 += 1;
                return RateLimitDecision {
                    allowed: true,
                    limit: self.max_rpm,
                    remaining: self.max_rpm.saturating_sub(entry.0),
                    reset_secs,
                };
            }
            return RateLimitDecision {
                allowed: false,
                limit: self.max_rpm,
                remaining: 0,
                reset_secs,
            };
        }

        map.insert(key.to_string(), (1, now));
        RateLimitDecision {
            allowed: true,
            limit: self.max_rpm,
            remaining: self.max_rpm.saturating_sub(1),
            reset_secs: self.window.as_secs(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fips_180_4_sha1_vectors() {
        assert_eq!(
            hex::encode(sha1_digest(b"")),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(
            hex::encode(sha1_digest(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex::encode(sha1_digest(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
    }

    #[test]
    fn rfc_2202_hmac_sha1_vectors() {
        assert_eq!(
            hex::encode(hmac_sha1(&[0x0b; 20], b"Hi There")),
            "b617318655057264e28bc0b6fb378c8ef146be00"
        );
        assert_eq!(
            hex::encode(hmac_sha1(b"Jefe", b"what do ya want for nothing?")),
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
        );
    }

    #[test]
    fn base32_round_trip_and_rfc4648_vectors() {
        let vectors: &[(&[u8], &str)] = &[
            (b"", ""),
            (b"f", "MY"),
            (b"fo", "MZXQ"),
            (b"foo", "MZXW6"),
            (b"foob", "MZXW6YQ"),
            (b"fooba", "MZXW6YTB"),
            (b"foobar", "MZXW6YTBOI"),
            (b"12345678901234567890", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
        ];

        for &(raw, encoded) in vectors {
            assert_eq!(base32_encode(raw), encoded);
            assert_eq!(base32_decode(encoded).unwrap(), raw);
        }

        // Case-insensitive, whitespace, hyphen, and padding tolerance
        assert_eq!(base32_decode("my======").unwrap(), b"f");
        assert_eq!(base32_decode("mzxw-6ytb oi").unwrap(), b"foobar");
        assert!(base32_decode("INVALID!10").is_err());
        assert!(base32_decode("MY==MY").is_err());
    }

    #[test]
    fn rfc_6238_totp_official_vectors_and_replay_step() {
        let secret_b32 = base32_encode(b"12345678901234567890");
        assert_eq!(secret_b32, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");

        // RFC 6238 Appendix B (SHA-1, period = 30s, 6-digit = 8-digit mod 10^6)
        assert_eq!(totp_code_at(&secret_b32, 59).unwrap(), "287082");
        assert_eq!(totp_code_at(&secret_b32, 1_111_111_109).unwrap(), "081804");
        assert_eq!(totp_code_at(&secret_b32, 1_111_111_111).unwrap(), "050471");
        assert_eq!(totp_code_at(&secret_b32, 1_234_567_890).unwrap(), "005924");
        assert_eq!(totp_code_at(&secret_b32, 2_000_000_000).unwrap(), "279037");
        assert_eq!(totp_code_at(&secret_b32, 20_000_000_000).unwrap(), "353130");

        // Verification with skew and step return for replay prevention
        assert_eq!(verify_totp(&secret_b32, "287082", 59, 0), Some(1));
        assert_eq!(verify_totp(&secret_b32, "287082", 89, 1), Some(1));
        assert_eq!(verify_totp(&secret_b32, "287082", 89, 0), None);
        assert_eq!(verify_totp(&secret_b32, "000000", 59, 1), None);

        // Generated secrets are 32-char Base32 (20 random bytes)
        let generated = generate_totp_secret();
        assert_eq!(generated.len(), 32);
        assert_eq!(base32_decode(&generated).unwrap().len(), 20);
        let code = totp_code_at(&generated, 1_700_000_000).unwrap();
        assert_eq!(code.len(), 6);
        assert_eq!(
            verify_totp(&generated, &code, 1_700_000_000, 1),
            Some(1_700_000_000 / 30)
        );
    }

    #[test]
    fn otpauth_uri_percent_encodes_issuer_and_username() {
        let uri = build_otpauth_uri("Gantry SOC", "alice@example.com", "GEZDGNBVGY3TQOJQ");
        assert_eq!(
            uri,
            "otpauth://totp/Gantry%20SOC:alice%40example.com?secret=GEZDGNBVGY3TQOJQ&issuer=Gantry%20SOC&algorithm=SHA1&digits=6&period=30"
        );
    }

    #[test]
    fn recovery_codes_are_formatted_and_single_use() {
        let (codes, mut hashes) = generate_recovery_codes(5);
        assert_eq!(codes.len(), 5);
        assert_eq!(hashes.len(), 5);
        for code in &codes {
            assert_eq!(code.len(), 14);
            assert_eq!(code.as_bytes()[4], b'-');
            assert_eq!(code.as_bytes()[9], b'-');
        }

        // First use succeeds and removes the hash
        assert!(consume_recovery_code(&codes[2], &mut hashes));
        assert_eq!(hashes.len(), 4);
        // Replay fails immediately
        assert!(!consume_recovery_code(&codes[2], &mut hashes));

        // Lowercase / dashless input still matches once and burns
        let variant = codes[0].replace('-', "").to_ascii_lowercase();
        assert!(consume_recovery_code(&variant, &mut hashes));
        assert_eq!(hashes.len(), 3);
        assert!(!consume_recovery_code(&codes[0], &mut hashes));
        assert!(!consume_recovery_code("ZZZZ-ZZZZ-ZZZZ", &mut hashes));
    }

    #[test]
    fn pkce_s256_and_state_token_generation() {
        let (verifier, challenge) = generate_pkce_pair();
        assert_eq!(verifier.len(), 43);
        let expected = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        assert_eq!(challenge, expected);

        let state = generate_state_token();
        assert_eq!(state.len(), 64);
        assert!(state.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn oidc_authorize_url_validation_and_building() {
        let (_, challenge) = generate_pkce_pair();
        let scopes = vec![
            "openid".to_string(),
            "profile".to_string(),
            "groups".to_string(),
        ];

        let url = build_oidc_authorize_url(
            "https://idp.example.gov.au/oauth2/",
            None,
            "gantry-web",
            "https://gantry.example.gov.au/api/v4/auth/oidc/callback",
            &scopes,
            "state123",
            &challenge,
        )
        .unwrap();
        assert!(url.starts_with("https://idp.example.gov.au/oauth2/authorize?"));
        assert!(url.contains("response_type=code"));
        assert!(url.contains("client_id=gantry-web"));
        assert!(url.contains("scope=openid%20profile%20groups"));
        assert!(url.contains("state=state123"));
        assert!(url.contains("code_challenge_method=S256"));

        // Loopback http:// allowed for local testing
        assert!(build_oidc_authorize_url(
            "http://127.0.0.1:8080",
            Some("http://localhost:8080/auth"),
            "client",
            "http://127.0.0.1:3000/callback",
            &[],
            "s",
            &challenge,
        )
        .is_ok());

        // Non-loopback http:// rejected
        assert!(build_oidc_authorize_url(
            "http://idp.example.com",
            None,
            "client",
            "https://gantry.example.com/cb",
            &[],
            "s",
            &challenge,
        )
        .is_err());

        // Cloud metadata hosts rejected
        for bad in [
            "http://169.254.169.254/latest/meta-data",
            "https://169.254.169.254/authorize",
            "https://metadata.google.internal/computeMetadata/v1",
            "https://[fd00:ec2::254]/authorize",
        ] {
            assert!(
                build_oidc_authorize_url(
                    bad,
                    None,
                    "client",
                    "https://gantry.example.com/cb",
                    &[],
                    "s",
                    &challenge,
                )
                .is_err(),
                "expected metadata URL to be rejected: {bad}"
            );
        }
    }

    #[test]
    fn external_group_mapping_deduplicates_roles_and_picks_highest_clearance() {
        let mut role_map = BTreeMap::new();
        role_map.insert(
            "soc-analysts".to_string(),
            vec!["submission_create".to_string(), "file_detail".to_string()],
        );
        role_map.insert(
            "soc-admins".to_string(),
            vec!["administration".to_string(), "file_detail".to_string()],
        );

        let mut clearance_map = BTreeMap::new();
        clearance_map.insert("soc-analysts".to_string(), "PROTECTED".to_string());
        clearance_map.insert("soc-secret".to_string(), "SECRET//AUSTEO".to_string());

        let (roles, clearance) = map_external_groups(
            &[
                "SOC-Analysts".to_string(),
                "soc-admins".to_string(),
                "soc-secret".to_string(),
            ],
            &role_map,
            &clearance_map,
            "OFFICIAL",
        );
        assert_eq!(
            roles,
            vec!["administration", "file_detail", "submission_create"]
        );
        assert_eq!(clearance, "SECRET//AUSTEO");

        let (empty_roles, fallback) = map_external_groups(
            &["unrelated-group".to_string()],
            &role_map,
            &clearance_map,
            "OFFICIAL",
        );
        assert!(empty_roles.is_empty());
        assert_eq!(fallback, "OFFICIAL");
    }

    #[test]
    fn rate_limiter_enforces_limits_and_evicts_bounded_keys() {
        // Disabled limiter (max_rpm = 0)
        let disabled = ApiRateLimiter::new(0);
        let d0 = disabled.check("10.0.0.1");
        assert!(d0.allowed);
        assert_eq!(d0.limit, 0);

        // Enforced limit
        let limiter = ApiRateLimiter::new(3);
        let r1 = limiter.check("user:alice");
        assert!(r1.allowed);
        assert_eq!(r1.limit, 3);
        assert_eq!(r1.remaining, 2);

        let r2 = limiter.check("user:alice");
        assert!(r2.allowed);
        assert_eq!(r2.remaining, 1);

        let r3 = limiter.check("user:alice");
        assert!(r3.allowed);
        assert_eq!(r3.remaining, 0);

        let r4 = limiter.check("user:alice");
        assert!(!r4.allowed);
        assert_eq!(r4.remaining, 0);
        assert!(r4.reset_secs >= 1);

        // Independent key still allowed
        assert!(limiter.check("user:bob").allowed);

        // Bounded overflow bucket under flood: active keys are never evicted, and overflow keys
        // share a throttled bucket rather than bypassing the limiter.
        let bounded = ApiRateLimiter {
            max_rpm: 5,
            max_keys: 20,
            window: Duration::from_secs(60),
            buckets: Arc::new(Mutex::new(HashMap::new())),
        };
        // Exhaust ip:0 completely before flooding
        for _ in 0..5 {
            assert!(bounded.check("ip:0").allowed);
        }
        assert!(!bounded.check("ip:0").allowed);
        for i in 1..20 {
            assert!(bounded.check(&format!("ip:{i}")).allowed);
        }
        // Next 5 overflow keys share the bounded __overflow__ bucket, then are denied
        for i in 20..25 {
            assert!(bounded.check(&format!("ip:{i}")).allowed);
            assert!(bounded.tracked_keys() <= 21);
        }
        assert!(!bounded.check("ip:99").allowed);
        // Active bucket ip:0 must still be throttled (never evicted)
        assert!(!bounded.check("ip:0").allowed);

        // Expired entries are cleaned up before evicting fresh ones
        let expired_limiter = ApiRateLimiter {
            max_rpm: 2,
            max_keys: 2,
            window: Duration::from_millis(15),
            buckets: Arc::new(Mutex::new(HashMap::new())),
        };
        assert!(expired_limiter.check("stale-1").allowed);
        assert!(expired_limiter.check("stale-2").allowed);
        assert_eq!(expired_limiter.tracked_keys(), 2);
        std::thread::sleep(Duration::from_millis(25));
        assert!(expired_limiter.check("fresh-1").allowed);
        assert_eq!(expired_limiter.tracked_keys(), 1);
    }
}
