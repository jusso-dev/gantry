use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use chrono::Utc;
use gantry_markings::ClassificationEngine;
use gantry_models::transfer::{DirectionalEvalResult, DirectionalPolicy, TransferDirection};
use reqwest::redirect::Policy as RedirectPolicy;
use tracing::{debug, warn};

use crate::sinks::validate_sink_url;

const CALLBACK_TIMEOUT_SECS: u64 = 10;
const CALLBACK_MAX_ATTEMPTS: usize = 3;

/// Evaluate a cross-domain transfer against a `DirectionalPolicy` and the active
/// `ClassificationEngine`.
///
/// Enforces fail-closed semantics:
/// - Unparseable source or target classifications immediately return `allowed = false`.
/// - High-to-low, low-to-high, and lateral flows are governed by policy flags.
/// - CDR sanitization and DLP cleanliness gates fail closed when required by policy.
/// - High-to-low (and optionally low-to-high) transfers set `requires_human_approval = true`
///   so callers hold the artifact in quarantine pending Separation-of-Duties approval.
pub fn evaluate_directional_transfer(
    engine: &ClassificationEngine,
    policy: &DirectionalPolicy,
    source_classification: &str,
    target_classification: &str,
    cdr_clean_or_sanitized: bool,
    dlp_blocked: bool,
) -> DirectionalEvalResult {
    let source_parsed = engine.parts(source_classification);
    let target_parsed = engine.parts(target_classification);

    let (source_parts, target_parts) = match (source_parsed, target_parsed) {
        (Ok(src), Ok(dst)) => (src, dst),
        (src_res, dst_res) => {
            let mut reasons = Vec::new();
            let source_level = match src_res {
                Ok(p) => p.level,
                Err(err) => {
                    reasons.push(format!(
                        "Unparseable source classification '{source_classification}': {err}"
                    ));
                    0
                }
            };
            let target_level = match dst_res {
                Ok(p) => p.level,
                Err(err) => {
                    reasons.push(format!(
                        "Unparseable target classification '{target_classification}': {err}"
                    ));
                    0
                }
            };
            return DirectionalEvalResult {
                allowed: false,
                requires_human_approval: false,
                direction: TransferDirection::Lateral,
                source_level,
                target_level,
                reasons,
            };
        }
    };

    let source_level = source_parts.level;
    let target_level = target_parts.level;

    // Council C1 & F-0dcac7538a: Decide direction by true document-to-document security-lattice
    // dominance (level + conjunctive required markings + disjunctive groups + disjunctive
    // subgroups), NOT user-clearance `is_accessible`. Expanding releasability (e.g.
    // SECRET//AUSTEO -> SECRET//REL TO AUSTEO, REL FVEY), dropping a required marking (e.g.
    // PROTECTED//CABINET -> PROTECTED), or switching incomparable caveats (e.g. SECRET//AUSTEO ->
    // SECRET//REL FVEY) is a downgrade / cross-caveat release and MUST be governed as HighToLow.
    let src_dominates_dst = engine
        .document_dominates(source_classification, target_classification)
        .unwrap_or(false);
    let dst_dominates_src = engine
        .document_dominates(target_classification, source_classification)
        .unwrap_or(false);

    let mut reasons = Vec::new();
    let direction = match (src_dominates_dst, dst_dominates_src) {
        (true, true) => TransferDirection::Lateral,
        (false, true) => TransferDirection::LowToHigh,
        (true, false) => TransferDirection::HighToLow,
        (false, false) => {
            reasons.push(format!(
                "Incomparable security markings ({source_classification} -> {target_classification}); governed as high-to-low release"
            ));
            TransferDirection::HighToLow
        }
    };

    let mut allowed = true;
    let mut requires_human_approval = false;

    match direction {
        TransferDirection::HighToLow if !policy.allow_high_to_low => {
            allowed = false;
            reasons.push(format!(
                "Policy '{}' blocks high-to-low release ({source_classification} -> {target_classification})",
                policy.name
            ));
        }
        TransferDirection::LowToHigh if !policy.allow_low_to_high => {
            allowed = false;
            reasons.push(format!(
                "Policy '{}' blocks low-to-high transfer ({source_classification} -> {target_classification})",
                policy.name
            ));
        }
        TransferDirection::Lateral if !policy.allow_lateral => {
            allowed = false;
            reasons.push(format!(
                "Policy '{}' blocks lateral transfer ({source_classification} -> {target_classification})",
                policy.name
            ));
        }
        _ => {}
    }

    // Council M4, F-730e550347 & X-f78980594d: Enforce unconditional document-to-document
    // dominance of `max_target_classification` over `target_classification` across level,
    // conjunctive required caveats, disjunctive dissemination groups, and subgroups.
    // Fail closed if `max_target_classification` is configured but unparseable.
    let max_cls = policy.max_target_classification.trim();
    if !max_cls.is_empty() {
        match engine.parts(max_cls) {
            Ok(max_parts) => {
                let within_ceiling = engine
                    .document_dominates(max_cls, target_classification)
                    .unwrap_or(false);
                if !within_ceiling {
                    allowed = false;
                    reasons.push(format!(
                        "Target classification '{target_classification}' (level {target_level}) exceeds policy maximum '{}' (level {})",
                        policy.max_target_classification, max_parts.level
                    ));
                }
            }
            Err(err) => {
                allowed = false;
                reasons.push(format!(
                    "Policy '{}' has unparseable max_target_classification '{}': {err}",
                    policy.name, policy.max_target_classification
                ));
            }
        }
    }

    if policy.require_cdr_before_release && !cdr_clean_or_sanitized {
        allowed = false;
        reasons.push(format!(
            "Policy '{}' requires CDR sanitization or clean verification before release",
            policy.name
        ));
    }

    if policy.require_dlp_clean && dlp_blocked {
        allowed = false;
        reasons.push(format!(
            "Policy '{}' requires DLP-clean content before release",
            policy.name
        ));
    }

    if direction == TransferDirection::HighToLow && policy.require_human_approval_high_to_low {
        requires_human_approval = true;
        reasons.push(format!(
            "Policy '{}' requires human approval with separation of duties before high-to-low release",
            policy.name
        ));
    }

    if direction == TransferDirection::LowToHigh && policy.require_human_approval_low_to_high {
        requires_human_approval = true;
        reasons.push(format!(
            "Policy '{}' requires human approval before low-to-high transfer",
            policy.name
        ));
    }

    DirectionalEvalResult {
        allowed,
        requires_human_approval,
        direction,
        source_level,
        target_level,
        reasons,
    }
}

/// Compute a lowercase hex-encoded RFC 2104 HMAC-SHA256 digest over `message` using `secret`.
pub fn hmac_sha256_hex(secret: &[u8], message: &[u8]) -> String {
    gantry_models::transfer::hmac_sha256_hex(secret, message)
}

/// Returns `true` if `ip` is NOT a globally routable public unicast IP (blocks the full RFC 6890
/// non-global IPv4/IPv6 special-purpose ranges: loopback, private, link-local, cloud metadata,
/// CGNAT, ULA, IPv4-mapped/compatible/translated IPv6, NAT64, 6to4, Teredo, site-local, discard,
/// benchmarking, documentation, multicast, unspecified, broadcast, and reserved ranges).
pub fn is_forbidden_callback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _d] = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_multicast()
                || v4.is_unspecified()
                // 0.0.0.0/8 ("This host on this network")
                || a == 0
                // Carrier-grade NAT 100.64.0.0/10 (includes Alibaba metadata 100.100.100.200)
                || (a == 100 && (b & 0b1100_0000) == 64)
                // 192.0.0.0/24 (IETF Protocol Assignments), 192.88.99.0/24 (6to4 Relay Anycast)
                || (a == 192 && ((b == 0 && c == 0) || (b == 88 && c == 99)))
                // 198.18.0.0/15 (Benchmarking)
                || (a == 198 && (b == 18 || b == 19))
                // 240.0.0.0/4 (Reserved for Future Use)
                || a >= 240
        }
        IpAddr::V6(v6) => {
            // Always reject IPv4-mapped (::ffff:0:0/96) and deprecated IPv4-compatible (::/96)
            if v6.to_ipv4_mapped().is_some() || v6.to_ipv4().is_some() {
                return true;
            }
            let segs = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // IPv4-translated ::ffff:0:0:0/96
                || (segs[0..5] == [0, 0, 0, 0, 0xffff] && segs[5] == 0)
                // NAT64 well-known 64:ff9b::/96 and local-use 64:ff9b:1::/48
                || (segs[0] == 0x0064
                    && segs[1] == 0xff9b
                    && (segs[2] == 0x0001 || segs[2..6] == [0, 0, 0, 0]))
                // Discard-only 100::/64
                || (segs[0] == 0x0100 && segs[1..4] == [0, 0, 0])
                // Teredo 2001::/32, Benchmarking 2001:2::/48, Documentation 2001:db8::/32
                || (segs[0] == 0x2001
                    && (segs[1] == 0x0000
                        || segs[1] == 0x0db8
                        || (segs[1] == 0x0002 && segs[2] == 0)))
                // 6to4 2002::/16
                || segs[0] == 0x2002
                // Unique local fc00::/7 (includes AWS IPv6 metadata fd00:ec2::254)
                || (segs[0] & 0xfe00) == 0xfc00
                // Link-local fe80::/10
                || (segs[0] & 0xffc0) == 0xfe80
                // Deprecated site-local fec0::/10
                || (segs[0] & 0xffc0) == 0xfec0
        }
    }
}

fn redact_callback_url(parsed: &reqwest::Url) -> String {
    let mut clean = parsed.clone();
    let _ = clean.set_username("");
    let _ = clean.set_password(None);
    let had_query = clean.query().is_some();
    clean.set_query(None);
    clean.set_fragment(None);
    if had_query {
        format!("{clean}?<redacted>")
    } else {
        clean.to_string()
    }
}

/// Validate a transfer callback URL against strict HTTPS-only, SSRF, trailing-dot rejection,
/// and mandatory `GANTRY_CALLBACK_ALLOWED_HOSTS` allowlist rules (Council C2 & F-0ae7ec4120).
pub fn validate_callback_url(callback_url: &str) -> Result<(reqwest::Url, String, u16)> {
    let trimmed = callback_url.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b < 0x20 || b == 0x7f || b.is_ascii_whitespace())
    {
        bail!("invalid callback URL: must not be empty or contain control/whitespace characters");
    }
    validate_sink_url(trimmed)?;
    let parsed = reqwest::Url::parse(trimmed).map_err(|e| anyhow!("invalid callback URL: {e}"))?;
    if parsed.scheme() != "https" {
        bail!("transfer callback URL must use https://");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("transfer callback URL must not embed credentials");
    }
    let raw_host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("transfer callback URL missing host"))?;
    // Reject trailing dots so reqwest's host lookup key always matches our DNS-pinned host.
    if raw_host.ends_with('.') {
        bail!("transfer callback host '{raw_host}' must not have a trailing dot");
    }
    let host = raw_host.to_ascii_lowercase();
    if host.is_empty()
        || host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host == "metadata"
        || host == "metadata.goog"
        || host.ends_with(".metadata.goog")
        || host == "instance-data"
    {
        bail!("transfer callback host '{host}' is forbidden");
    }
    let bare_host = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare_host.parse::<IpAddr>() {
        if is_forbidden_callback_ip(ip) {
            bail!("transfer callback IP '{ip}' is forbidden (non-global address)");
        }
    }
    // Enforce admin-managed callback host allowlist (fail closed unless configured).
    let allowlist = std::env::var("GANTRY_CALLBACK_ALLOWED_HOSTS").unwrap_or_default();
    let allowed_hosts: Vec<String> = allowlist
        .split(',')
        .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if allowed_hosts.is_empty() {
        bail!(
            "transfer callbacks require GANTRY_CALLBACK_ALLOWED_HOSTS to be configured by an administrator"
        );
    }
    if !allowed_hosts.iter().any(|allowed| allowed == &host) {
        bail!("transfer callback host '{host}' is not in GANTRY_CALLBACK_ALLOWED_HOSTS");
    }
    let port = parsed.port_or_known_default().unwrap_or(443);
    Ok((parsed, host, port))
}

/// Deliver a transfer status webhook callback with strict SSRF + DNS-pinning validation,
/// `.no_proxy()`, no redirects, timestamped RFC 2104 HMAC-SHA256 signing (`X-Gantry-Timestamp` +
/// `X-Gantry-Signature-256` over `{timestamp}.{body}`), non-2xx failure detection, and
/// bounded exponential-backoff retries (Council C2, M6, F-0ae7ec4120).
pub async fn deliver_status_callback(
    callback_url: &str,
    signing_secret: Option<&str>,
    payload: &serde_json::Value,
) -> Result<u16> {
    let (parsed, host, port) = validate_callback_url(callback_url)?;
    let safe_url = redact_callback_url(&parsed);

    // Resolve DNS once with a bounded timeout, verify every returned IP is globally routable,
    // and pin all validated addresses in reqwest with `.no_proxy()` so neither DNS rebinding nor
    // ambient proxy env vars can pivot to an internal/non-global endpoint.
    let resolved: Vec<SocketAddr> = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::lookup_host((host.as_str(), port)),
    )
    .await
    .map_err(|_| anyhow!("DNS lookup timed out for callback host '{host}'"))?
    .with_context(|| format!("failed resolving callback host '{host}'"))?
    .collect();
    if resolved.is_empty() {
        bail!("callback host '{host}' resolved to no IP addresses");
    }
    for addr in &resolved {
        if is_forbidden_callback_ip(addr.ip()) {
            bail!(
                "callback host '{host}' resolved to forbidden non-global IP '{}'",
                addr.ip()
            );
        }
    }

    let body =
        serde_json::to_vec(payload).context("failed to serialize status callback payload")?;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(CALLBACK_TIMEOUT_SECS))
        .no_proxy()
        .redirect(RedirectPolicy::none())
        .resolve_to_addrs(&host, &resolved)
        .build()
        .context("failed to construct callback HTTP client")?;

    let mut last_err: Option<anyhow::Error> = None;
    for attempt in 1..=CALLBACK_MAX_ATTEMPTS {
        let timestamp = Utc::now().timestamp().to_string();
        let mut request = client
            .post(parsed.as_str())
            .header("Content-Type", "application/json")
            .header("X-Gantry-Event", "transfer.status")
            .header("X-Gantry-Timestamp", &timestamp);

        if let Some(secret) = signing_secret.map(str::trim).filter(|s| !s.is_empty()) {
            let mut signed_msg = Vec::with_capacity(timestamp.len() + 1 + body.len());
            signed_msg.extend_from_slice(timestamp.as_bytes());
            signed_msg.push(b'.');
            signed_msg.extend_from_slice(&body);
            let signature = hmac_sha256_hex(secret.as_bytes(), &signed_msg);
            request = request.header("X-Gantry-Signature-256", format!("sha256={signature}"));
        }

        match request.body(body.clone()).send().await {
            Ok(response) => {
                let status = response.status();
                if status.is_success() {
                    debug!(
                        callback_url = %safe_url,
                        status = status.as_u16(),
                        attempt,
                        "delivered transfer status callback"
                    );
                    return Ok(status.as_u16());
                }
                last_err = Some(anyhow!(
                    "callback endpoint '{safe_url}' returned non-2xx HTTP status {}",
                    status.as_u16()
                ));
            }
            Err(err) => {
                last_err = Some(anyhow!(
                    "failed to deliver transfer status callback to '{safe_url}': {}",
                    err.without_url()
                ));
            }
        }

        if attempt < CALLBACK_MAX_ATTEMPTS {
            let backoff_ms = 250u64 * (1u64 << (attempt - 1));
            warn!(
                callback_url = %safe_url,
                attempt,
                backoff_ms,
                "retrying transfer status callback delivery"
            );
            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
        }
    }

    Err(last_err.unwrap_or_else(|| anyhow!("transfer status callback delivery failed")))
}

/// Resolve a connector transfer subdirectory strictly confined within `{data_dir}/transfers/{subdir}`.
///
/// Rejects empty paths, null bytes, leading slashes or backslashes, parent-directory traversal (`..`),
/// current-directory segments (`.`), and any existing symlink component along `{data_dir}/transfers`
/// or the resolved subdirectory.
pub fn resolve_confined_transfer_dir(data_dir: &Path, subdir: &str) -> Result<PathBuf> {
    let trimmed = subdir.trim();
    if trimmed.is_empty() {
        bail!("transfer subdirectory must not be empty");
    }
    if trimmed.contains('\0') {
        bail!("transfer subdirectory must not contain null bytes");
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') || trimmed.contains('\\') {
        bail!("transfer subdirectory '{trimmed}' must be a relative POSIX path");
    }

    let mut segments = Vec::new();
    for component in Path::new(trimmed).components() {
        match component {
            Component::Normal(seg) => {
                let s = seg
                    .to_str()
                    .ok_or_else(|| anyhow!("transfer subdirectory contains non-UTF-8 component"))?;
                if s.is_empty() || s == "." || s == ".." {
                    bail!("transfer subdirectory '{trimmed}' contains invalid path component");
                }
                segments.push(seg.to_os_string());
            }
            Component::ParentDir => {
                bail!("transfer subdirectory '{trimmed}' must not contain '..' traversal");
            }
            Component::RootDir | Component::Prefix(_) => {
                bail!("transfer subdirectory '{trimmed}' must be relative");
            }
            Component::CurDir => {
                bail!("transfer subdirectory '{trimmed}' must not contain '.' segments");
            }
        }
    }

    if segments.is_empty() {
        bail!("transfer subdirectory '{trimmed}' resolved to no path components");
    }

    let transfers_root = data_dir.join("transfers");
    if std::fs::symlink_metadata(&transfers_root).is_ok_and(|meta| meta.file_type().is_symlink()) {
        bail!(
            "transfers root '{}' must not be a symlink",
            transfers_root.display()
        );
    }

    let mut resolved = transfers_root.clone();
    for seg in &segments {
        resolved.push(seg);
        match std::fs::symlink_metadata(&resolved) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    bail!(
                        "transfer path '{}' must not traverse a symlink",
                        resolved.display()
                    );
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(anyhow!(
                    "failed to inspect transfer path '{}': {err}",
                    resolved.display()
                ));
            }
        }
    }

    if let (Ok(root_canon), Ok(target_canon)) = (
        std::fs::canonicalize(&transfers_root),
        std::fs::canonicalize(&resolved),
    ) {
        anyhow::ensure!(
            target_canon.starts_with(&root_canon),
            "transfer path '{}' escapes confined transfers root '{}'",
            resolved.display(),
            transfers_root.display()
        );
    }

    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_way_low_to_high_allows_ingress_and_blocks_high_to_low_return() {
        let engine = ClassificationEngine::default();
        let policy = DirectionalPolicy::preset_one_way_low_to_high();

        // Low -> High with clean CDR and clean DLP is allowed automatically
        let low_to_high =
            evaluate_directional_transfer(&engine, &policy, "TLP:CLEAR", "TLP:AMBER", true, false);
        assert!(low_to_high.allowed);
        assert!(!low_to_high.requires_human_approval);
        assert_eq!(low_to_high.direction, TransferDirection::LowToHigh);
        assert!(low_to_high.source_level < low_to_high.target_level);
        assert!(low_to_high.reasons.is_empty());

        // High -> Low return flow is strictly blocked by one-way policy
        let high_to_low =
            evaluate_directional_transfer(&engine, &policy, "TLP:RED", "TLP:CLEAR", true, false);
        assert!(!high_to_low.allowed);
        assert_eq!(high_to_low.direction, TransferDirection::HighToLow);
        assert!(high_to_low.source_level > high_to_low.target_level);
        assert!(high_to_low
            .reasons
            .iter()
            .any(|r| r.contains("blocks high-to-low")));
    }

    #[test]
    fn bidirectional_requires_human_approval_on_high_to_low_and_enforces_cdr_dlp() {
        let engine = ClassificationEngine::default();
        let policy = DirectionalPolicy::preset_bidirectional_controlled();

        // High -> Low permitted by policy, but MUST require human approval
        let release =
            evaluate_directional_transfer(&engine, &policy, "TLP:RED", "TLP:GREEN", true, false);
        assert!(release.allowed);
        assert!(release.requires_human_approval);
        assert_eq!(release.direction, TransferDirection::HighToLow);

        // Missing CDR verification fails closed
        let no_cdr =
            evaluate_directional_transfer(&engine, &policy, "TLP:CLEAR", "TLP:GREEN", false, false);
        assert!(!no_cdr.allowed);
        assert!(no_cdr.reasons.iter().any(|r| r.contains("CDR")));

        // DLP violation fails closed
        let dlp_hit =
            evaluate_directional_transfer(&engine, &policy, "TLP:CLEAR", "TLP:GREEN", true, true);
        assert!(!dlp_hit.allowed);
        assert!(dlp_hit.reasons.iter().any(|r| r.contains("DLP")));

        // Unparseable classification fails closed
        let invalid = evaluate_directional_transfer(
            &engine,
            &policy,
            "UNKNOWN:LEVEL",
            "TLP:GREEN",
            true,
            false,
        );
        assert!(!invalid.allowed);
        assert!(invalid.reasons.iter().any(|r| r.contains("Unparseable")));
    }

    #[test]
    fn rfc4231_hmac_sha256_test_vector() {
        let key = [0x0bu8; 20];
        assert_eq!(
            hmac_sha256_hex(&key, b"Hi There"),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[tokio::test]
    async fn deliver_status_callback_blocks_ssrf_and_invalid_schemes() {
        let payload = serde_json::json!({"transfer_id": "tx-1", "status": "approved_released"});

        let imds = deliver_status_callback(
            "http://169.254.169.254/latest/meta-data/",
            Some("secret"),
            &payload,
        )
        .await;
        assert!(imds.is_err());

        let gcp_meta = deliver_status_callback(
            "http://metadata.google.internal/computeMetadata/v1/",
            None,
            &payload,
        )
        .await;
        assert!(gcp_meta.is_err());

        let file_scheme =
            deliver_status_callback("file:///etc/passwd", Some("secret"), &payload).await;
        assert!(file_scheme.is_err());

        // Council C2: Loopback, private RFC1918, IPv4-mapped IPv6, and plaintext http:// blocked
        for bad in [
            "https://127.0.0.1/hook",
            "https://localhost/hook",
            "https://[::1]/hook",
            "https://10.0.0.5/hook",
            "https://192.168.1.10/hook",
            "https://[::ffff:169.254.169.254]/hook",
            "http://example.com/hook",
        ] {
            assert!(
                deliver_status_callback(bad, Some("secret"), &payload)
                    .await
                    .is_err(),
                "expected callback URL to be rejected: {bad}"
            );
        }
    }

    #[test]
    fn pspf_caveat_dropping_and_incomparable_groups_governed_as_high_to_low() {
        let pspf = ClassificationEngine::new(gantry_markings::au_pspf_ism_config()).unwrap();
        let mut one_way = DirectionalPolicy::preset_one_way_low_to_high();
        one_way.max_target_classification = "TOP SECRET".to_string();
        let mut bidir = DirectionalPolicy::preset_bidirectional_controlled();
        bidir.max_target_classification = "TOP SECRET".to_string();

        // Council C1: Dropping CABINET at the same level (PROTECTED//CABINET -> PROTECTED)
        // MUST be HighToLow (blocked by one-way, requires human approval under bidirectional)
        let cab_strip_ow = evaluate_directional_transfer(
            &pspf,
            &one_way,
            "PROTECTED//CABINET",
            "PROTECTED",
            true,
            false,
        );
        assert_eq!(cab_strip_ow.direction, TransferDirection::HighToLow);
        assert!(!cab_strip_ow.allowed);

        let cab_strip_bi = evaluate_directional_transfer(
            &pspf,
            &bidir,
            "PROTECTED//CABINET",
            "PROTECTED",
            true,
            false,
        );
        assert_eq!(cab_strip_bi.direction, TransferDirection::HighToLow);
        assert!(cab_strip_bi.requires_human_approval);

        // Council C1: Incomparable groups (SECRET//AUSTEO -> SECRET//REL FVEY) MUST be HighToLow
        let austeo_to_fvey = evaluate_directional_transfer(
            &pspf,
            &one_way,
            "SECRET//AUSTEO",
            "SECRET//REL FVEY",
            true,
            false,
        );
        assert_eq!(austeo_to_fvey.direction, TransferDirection::HighToLow);
        assert!(!austeo_to_fvey.allowed);

        // Adding CABINET (PROTECTED -> PROTECTED//CABINET) is strictly LowToHigh,
        // and MUST be blocked if max_target_classification does not permit CABINET.
        let cab_add_capped = evaluate_directional_transfer(
            &pspf,
            &one_way,
            "PROTECTED",
            "PROTECTED//CABINET",
            true,
            false,
        );
        assert_eq!(cab_add_capped.direction, TransferDirection::LowToHigh);
        assert!(
            !cab_add_capped.allowed,
            "PROTECTED//CABINET must be rejected when max_target_classification='TOP SECRET' lacks CABINET"
        );

        let mut one_way_cab = one_way.clone();
        one_way_cab.max_target_classification = "TOP SECRET//CABINET".to_string();
        let cab_add = evaluate_directional_transfer(
            &pspf,
            &one_way_cab,
            "PROTECTED",
            "PROTECTED//CABINET",
            true,
            false,
        );
        assert_eq!(cab_add.direction, TransferDirection::LowToHigh);
        assert!(cab_add.allowed);

        // F-0dcac7538a: Expanding disjunctive releasability (SECRET//AUSTEO -> SECRET//REL TO AUSTEO, REL FVEY)
        // is a declassification (HighToLow), NOT Lateral!
        let expand_ow = evaluate_directional_transfer(
            &pspf,
            &one_way,
            "SECRET//AUSTEO",
            "SECRET//REL TO AUSTEO, REL FVEY",
            true,
            false,
        );
        assert_eq!(expand_ow.direction, TransferDirection::HighToLow);
        assert!(!expand_ow.allowed);

        let mut bidir_fvey = bidir.clone();
        bidir_fvey.max_target_classification = "TOP SECRET//AUSTEO".to_string();
        let expand_bi = evaluate_directional_transfer(
            &pspf,
            &bidir_fvey,
            "SECRET//AUSTEO",
            "SECRET//REL TO AUSTEO, REL FVEY",
            true,
            false,
        );
        assert_eq!(expand_bi.direction, TransferDirection::HighToLow);
        assert!(expand_bi.requires_human_approval);

        // F-730e550347 & X-f78980594d: max_target_classification ceiling enforces required caveats
        // and strictly narrower disjunctive groups via document_dominates.
        let mut cap_prot = bidir.clone();
        cap_prot.max_target_classification = "PROTECTED".to_string();
        let over_req = evaluate_directional_transfer(
            &pspf,
            &cap_prot,
            "PROTECTED//CABINET",
            "PROTECTED//CABINET",
            true,
            false,
        );
        assert!(!over_req.allowed);
        let over_grp = evaluate_directional_transfer(
            &pspf,
            &cap_prot,
            "PROTECTED//AUSTEO",
            "PROTECTED//AUSTEO",
            true,
            false,
        );
        assert!(!over_grp.allowed);

        let mut cap_multi_grp = bidir.clone();
        cap_multi_grp.max_target_classification = "SECRET//REL TO AUSTEO, REL FVEY".to_string();
        let narrower_grp = evaluate_directional_transfer(
            &pspf,
            &cap_multi_grp,
            "SECRET//AUSTEO",
            "SECRET//AUSTEO",
            true,
            false,
        );
        assert!(!narrower_grp.allowed);

        // F-aa1608eed3: Expanded RFC 6890 non-global IP blocklist
        for forbidden_ip in [
            "0.0.0.1",
            "100.100.100.200",
            "192.0.0.1",
            "198.18.0.1",
            "240.0.0.1",
            "::169.254.169.254",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::1",
            "2002:a9fe:a9fe::1",
            "2001::1",
            "2001:db8::1",
            "fec0::1",
            "100::1",
        ] {
            let ip: IpAddr = forbidden_ip.parse().unwrap();
            assert!(
                is_forbidden_callback_ip(ip),
                "expected IP {forbidden_ip} to be forbidden"
            );
        }
        assert!(!is_forbidden_callback_ip("1.1.1.1".parse().unwrap()));
        assert!(!is_forbidden_callback_ip(
            "2606:4700:4700::1111".parse().unwrap()
        ));

        // F-0ae7ec4120: Trailing dot host rejected
        assert!(validate_callback_url("https://allowed.example./hook").is_err());

        // Council M4: Unparseable max_target_classification fails closed
        let mut bad_max = bidir.clone();
        bad_max.max_target_classification = "NOT_A_REAL_LEVEL".to_string();
        let res =
            evaluate_directional_transfer(&pspf, &bad_max, "OFFICIAL", "OFFICIAL", true, false);
        assert!(!res.allowed);
        assert!(res
            .reasons
            .iter()
            .any(|r| r.contains("max_target_classification")));
    }

    #[test]
    fn resolve_confined_transfer_dir_allows_valid_and_rejects_traversal() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path();

        let ok = resolve_confined_transfer_dir(data_dir, "partner-a/inbox").unwrap();
        assert_eq!(
            ok,
            data_dir.join("transfers").join("partner-a").join("inbox")
        );

        assert!(resolve_confined_transfer_dir(data_dir, "../escape").is_err());
        assert!(resolve_confined_transfer_dir(data_dir, "inbox/../../escape").is_err());
        assert!(resolve_confined_transfer_dir(data_dir, "/etc/passwd").is_err());
        assert!(resolve_confined_transfer_dir(data_dir, "inbox\0evil").is_err());
        assert!(resolve_confined_transfer_dir(data_dir, "").is_err());
        assert!(resolve_confined_transfer_dir(data_dir, "   ").is_err());
        assert!(resolve_confined_transfer_dir(data_dir, "./inbox").is_err());
        assert!(resolve_confined_transfer_dir(data_dir, r"inbox\sub").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn resolve_confined_transfer_dir_rejects_symlinks() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let transfers_root = tmp.path().join("transfers");
        std::fs::create_dir_all(&transfers_root).unwrap();

        let link_path = transfers_root.join("linked");
        symlink(outside.path(), &link_path).unwrap();

        assert!(resolve_confined_transfer_dir(tmp.path(), "linked").is_err());
        assert!(resolve_confined_transfer_dir(tmp.path(), "linked/nested").is_err());
    }
}
