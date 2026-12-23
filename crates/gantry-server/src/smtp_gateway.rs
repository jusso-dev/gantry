//! Native Rust SMTP Email Gateway / Relay Mode (Priority 2 Item 11).
//!
//! Binds an RFC 5321 SMTP listener (`--smtp-bind`, e.g. `0.0.0.0:2525`), inspects every incoming
//! email and MIME attachment through Gantry's malware scan, decryption, protective-marking/MIP/
//! dirty-word detector, Deep CDR rebuild, and DLP Gatekeeper pipeline:
//! - Clean or CDR-rebuilt messages have their attachments replaced in-place with the sanitized
//!   bytes, stamped with `X-Gantry-Gateway`, and forwarded to `--smtp-upstream` (e.g. Microsoft
//!   Exchange / Postfix / smart host).
//! - Policy-violating messages (disallowed CDR, DLP violation, marking/MIP mismatch, blocked
//!   caveat, dirty word, un-decryptable archive) are quarantined in Gantry's SQLite transfer
//!   queue, recorded in the tamper-evident audit chain, and rejected with `550 5.7.1` (fail closed).
//! - When a malware engine is unavailable, messages are deferred with `451` so the sending server
//!   keeps them queued and retries.

use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::Utc;
use gantry_core::{
    attempt_controlled_decryption, evaluate_gatekeeper_with_cdr,
    inspect_file_markings_and_keywords, DecryptOutcome, GantryEngine, ReleaseScan,
    ReleaseScanRequest, ScanScope,
};
use gantry_models::{
    DirectionalPolicy, GatekeeperAction, GatekeeperProfile, QuarantineReason, QuarantineStatus,
    TransferDirection, TransferQuarantineItem,
};
use gantry_services::dlp::DlpPolicy;
use gantry_services::extract_mime_leaves;
use gantry_store::{BlobStore, Storage};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::cdr_sandbox::protect_bytes_with_isolation;

const MAX_SMTP_CONNECTIONS: usize = 64;
const MAX_SMTP_MESSAGE_BYTES: usize = 25 * 1024 * 1024;
const MAX_SMTP_RECIPIENTS: usize = 100;
const SMTP_IO_TIMEOUT: Duration = Duration::from_secs(60);
const SMTP_SCAN_TIMEOUT_SECS: u64 = 60;

/// Runtime configuration for the native SMTP email gateway relay.
#[derive(Debug, Clone)]
pub struct SmtpGatewayConfig {
    pub upstream: Option<String>,
    pub directional_policy: String,
    pub gatekeeper_profile: String,
    pub target_classification: String,
    pub cdr_sandbox: bool,
}

impl Default for SmtpGatewayConfig {
    fn default() -> Self {
        Self {
            upstream: None,
            directional_policy: "external-exchange".to_string(),
            gatekeeper_profile: "email-gateway".to_string(),
            target_classification: String::new(),
            cdr_sandbox: true,
        }
    }
}

/// Atomic counters for the native SMTP email gateway.
#[derive(Debug, Default)]
pub struct SmtpGatewayMetrics {
    pub messages_total: AtomicU64,
    pub messages_forwarded: AtomicU64,
    pub messages_sanitised: AtomicU64,
    pub messages_quarantined: AtomicU64,
    pub errors_total: AtomicU64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmtpGatewayStatus {
    pub enabled: bool,
    pub bind: Option<String>,
    pub upstream: Option<String>,
    pub messages_total: u64,
    pub messages_forwarded: u64,
    pub messages_sanitised: u64,
    pub messages_quarantined: u64,
    pub errors_total: u64,
}

impl SmtpGatewayMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(
        &self,
        enabled: bool,
        bind: Option<String>,
        upstream: Option<String>,
    ) -> SmtpGatewayStatus {
        SmtpGatewayStatus {
            enabled,
            bind,
            upstream,
            messages_total: self.messages_total.load(Ordering::Relaxed),
            messages_forwarded: self.messages_forwarded.load(Ordering::Relaxed),
            messages_sanitised: self.messages_sanitised.load(Ordering::Relaxed),
            messages_quarantined: self.messages_quarantined.load(Ordering::Relaxed),
            errors_total: self.errors_total.load(Ordering::Relaxed),
        }
    }
}

/// Start the pure-Rust SMTP email CDR/DLP gateway on `listener` until `shutdown` resolves.
pub async fn serve_smtp_gateway<F>(
    listener: TcpListener,
    engine: GantryEngine,
    metrics: Arc<SmtpGatewayMetrics>,
    config: SmtpGatewayConfig,
    shutdown: F,
) -> Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let local_addr = listener.local_addr()?;
    let sem = Arc::new(Semaphore::new(MAX_SMTP_CONNECTIONS));
    let config = Arc::new(config);

    info!(
        bind = %local_addr,
        upstream = ?config.upstream,
        policy = %config.directional_policy,
        profile = %config.gatekeeper_profile,
        "Gantry native SMTP Email Gateway listening"
    );

    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => {
                info!(bind = %local_addr, "SMTP Email Gateway shutting down");
                break;
            }
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(p) => p,
                    Err(e) => {
                        warn!(error = %e, "SMTP accept error");
                        metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                };
                let permit = match sem.clone().try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        let mut s = stream;
                        let _ = s.write_all(b"421 4.7.0 Too many concurrent connections\r\n").await;
                        continue;
                    }
                };
                let engine = engine.clone();
                let metrics = metrics.clone();
                let config = config.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(err) = handle_smtp_session(stream, engine, metrics, config).await {
                        debug!(peer = %peer, error = %err, "SMTP session ended");
                    }
                });
            }
        }
    }
    Ok(())
}

fn extract_envelope_addr(arg: &str) -> String {
    let trimmed = arg.trim();
    if let (Some(lt), Some(gt)) = (trimmed.find('<'), trimmed.find('>')) {
        if gt > lt {
            return trimmed[lt + 1..gt]
                .chars()
                .filter(|c| !c.is_control())
                .take(256)
                .collect();
        }
    }
    trimmed
        .split_whitespace()
        .next()
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(256)
        .collect()
}

async fn handle_smtp_session(
    stream: TcpStream,
    engine: GantryEngine,
    metrics: Arc<SmtpGatewayMetrics>,
    config: Arc<SmtpGatewayConfig>,
) -> Result<()> {
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);
    w.write_all(b"220 gantry.local ESMTP Gantry Email CDR Gateway\r\n")
        .await?;
    w.flush().await?;

    let mut mail_from: Option<String> = None;
    let mut rcpt_to: Vec<String> = Vec::new();
    let mut line = String::new();

    loop {
        line.clear();
        let n = tokio::time::timeout(SMTP_IO_TIMEOUT, reader.read_line(&mut line))
            .await
            .context("SMTP read timeout")??;
        if n == 0 {
            return Ok(());
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let upper = trimmed.to_ascii_uppercase();

        if upper.starts_with("EHLO ") || upper == "EHLO" {
            w.write_all(
                format!(
                    "250-gantry.local\r\n250-SIZE {MAX_SMTP_MESSAGE_BYTES}\r\n250-8BITMIME\r\n250 OK\r\n"
                )
                .as_bytes(),
            )
            .await?;
        } else if upper.starts_with("HELO ") || upper == "HELO" {
            w.write_all(b"250 gantry.local\r\n").await?;
        } else if upper.starts_with("MAIL FROM:") {
            mail_from = Some(extract_envelope_addr(&trimmed[10..]));
            rcpt_to.clear();
            w.write_all(b"250 2.1.0 Sender OK\r\n").await?;
        } else if upper.starts_with("RCPT TO:") {
            if rcpt_to.len() >= MAX_SMTP_RECIPIENTS {
                w.write_all(b"452 4.5.3 Too many recipients\r\n").await?;
            } else {
                rcpt_to.push(extract_envelope_addr(&trimmed[8..]));
                w.write_all(b"250 2.1.5 Recipient OK\r\n").await?;
            }
        } else if upper == "RSET" {
            mail_from = None;
            rcpt_to.clear();
            w.write_all(b"250 2.0.0 Reset OK\r\n").await?;
        } else if upper == "NOOP" {
            w.write_all(b"250 2.0.0 OK\r\n").await?;
        } else if upper == "QUIT" {
            w.write_all(b"221 2.0.0 Bye\r\n").await?;
            w.flush().await?;
            return Ok(());
        } else if upper == "DATA" {
            let Some(sender) = mail_from.clone() else {
                w.write_all(b"503 5.5.1 Need MAIL command first\r\n")
                    .await?;
                w.flush().await?;
                continue;
            };
            if rcpt_to.is_empty() {
                w.write_all(b"503 5.5.1 Need RCPT command first\r\n")
                    .await?;
                w.flush().await?;
                continue;
            }
            w.write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                .await?;
            w.flush().await?;

            let mut raw_msg = Vec::new();
            let mut oversized = false;
            loop {
                let mut data_line = Vec::new();
                let read =
                    tokio::time::timeout(SMTP_IO_TIMEOUT, reader.read_until(b'\n', &mut data_line))
                        .await
                        .context("SMTP DATA timeout")??;
                if read == 0 {
                    return Ok(());
                }
                if data_line == b".\r\n" || data_line == b".\n" {
                    break;
                }
                // RFC 5321 §4.5.2 dot-unstuffing
                let slice = if data_line.starts_with(b"..") {
                    &data_line[1..]
                } else {
                    &data_line[..]
                };
                if raw_msg.len().saturating_add(slice.len()) > MAX_SMTP_MESSAGE_BYTES {
                    oversized = true;
                } else {
                    raw_msg.extend_from_slice(slice);
                }
            }

            if oversized {
                metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                w.write_all(b"552 5.3.4 Message exceeds maximum permitted size\r\n")
                    .await?;
                w.flush().await?;
                mail_from = None;
                rcpt_to.clear();
                continue;
            }

            metrics.messages_total.fetch_add(1, Ordering::Relaxed);
            match process_and_relay_message(&engine, &config, &sender, &rcpt_to, &raw_msg).await {
                Ok(MessageOutcome::Forwarded {
                    sanitised,
                    attachments_scanned,
                }) => {
                    metrics.messages_forwarded.fetch_add(1, Ordering::Relaxed);
                    if sanitised {
                        metrics.messages_sanitised.fetch_add(1, Ordering::Relaxed);
                    }
                    let msg = format!(
                        "250 2.0.0 OK (Gantry scanned {attachments_scanned} attachment(s), sanitised={sanitised})\r\n"
                    );
                    w.write_all(msg.as_bytes()).await?;
                }
                Ok(MessageOutcome::Quarantined {
                    quarantine_id,
                    summary,
                }) => {
                    metrics.messages_quarantined.fetch_add(1, Ordering::Relaxed);
                    let safe_summary: String = summary
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(180)
                        .collect();
                    let msg = format!(
                        "550 5.7.1 Message quarantined by Gantry Email Gateway (id={quarantine_id}): {safe_summary}\r\n"
                    );
                    w.write_all(msg.as_bytes()).await?;
                }
                Err(err) => {
                    metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                    warn!(error = %err, "SMTP gateway processing error");
                    w.write_all(
                        b"451 4.3.0 Temporary local error in Gantry Email Gateway (fail closed)\r\n",
                    )
                    .await?;
                }
            }
            mail_from = None;
            rcpt_to.clear();
        } else {
            w.write_all(b"500 5.5.2 Command not recognized\r\n").await?;
        }
        w.flush().await?;
    }
}

enum MessageOutcome {
    Forwarded {
        sanitised: bool,
        attachments_scanned: usize,
    },
    Quarantined {
        quarantine_id: String,
        summary: String,
    },
}

fn find_header_body_split(raw: &[u8]) -> Option<(usize, usize)> {
    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some((pos, pos + 4));
    }
    if let Some(pos) = raw.windows(2).position(|w| w == b"\n\n") {
        return Some((pos, pos + 2));
    }
    None
}

fn extract_mime_boundary(headers_str: &str) -> Option<String> {
    let unfolded = headers_str.replace("\r\n ", " ").replace("\r\n\t", " ");
    for line in unfolded.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("content-type:") {
            if let Some(idx) = lower.find("boundary=") {
                let rest = line[idx + 9..].trim();
                let val = if let Some(stripped) = rest.strip_prefix('"') {
                    stripped.split('"').next().unwrap_or("")
                } else {
                    rest.split([';', ' ', '\t']).next().unwrap_or("")
                };
                let b = val.trim();
                if !b.is_empty() && b.len() <= 128 {
                    return Some(b.to_string());
                }
            }
        }
    }
    None
}

fn extract_part_filename(part_headers: &str) -> Option<String> {
    let unfolded = part_headers.replace("\r\n ", " ").replace("\r\n\t", " ");
    for line in unfolded.lines() {
        let lower = line.to_ascii_lowercase();
        for key in ["filename=", "name="] {
            if let Some(idx) = lower.find(key) {
                let rest = line[idx + key.len()..].trim();
                let val = if let Some(stripped) = rest.strip_prefix('"') {
                    stripped.split('"').next().unwrap_or("")
                } else {
                    rest.split([';', ' ', '\t']).next().unwrap_or("")
                };
                let clean = val.trim();
                if !clean.is_empty() {
                    return Some(clean.to_string());
                }
            }
        }
    }
    None
}

fn part_is_base64(part_headers: &str) -> bool {
    part_headers.lines().any(|l| {
        let lower = l.to_ascii_lowercase();
        lower.starts_with("content-transfer-encoding:") && lower.contains("base64")
    })
}

fn wrap_base64_76(b64: &str) -> String {
    let mut out = String::with_capacity(b64.len() + (b64.len() / 76) * 2 + 4);
    for chunk in b64.as_bytes().chunks(76) {
        if let Ok(s) = std::str::from_utf8(chunk) {
            out.push_str(s);
            out.push_str("\r\n");
        }
    }
    out
}

async fn scan_part(
    engine: &GantryEngine,
    name: &str,
    bytes: Vec<u8>,
    classification: &str,
) -> ReleaseScan {
    engine
        .scan_for_release(ReleaseScanRequest {
            bytes,
            filename: name.to_string(),
            source: "smtp-gateway".to_string(),
            classification: classification.to_string(),
            actor: "smtp-gateway".to_string(),
            clearance: None,
            scope: ScanScope::LocalOnly,
            timeout_secs: SMTP_SCAN_TIMEOUT_SECS,
        })
        .await
}

/// Why a scanned part stops the message, or `None` if it may continue.
fn scan_verdict(
    scan: &ReleaseScan,
    name: &str,
    profile: &GatekeeperProfile,
) -> Option<(QuarantineReason, String)> {
    if let Some(ref reason) = scan.hold_reason {
        return Some((QuarantineReason::ManualHold, format!("'{name}': {reason}")));
    }
    let blocks = matches!(
        profile.on_threat_action,
        GatekeeperAction::Block | GatekeeperAction::Quarantine
    );
    if scan.known_malware || (blocks && scan.score >= profile.max_threat_score) {
        return Some((
            QuarantineReason::ThreatScoreExceeded,
            format!("'{name}' was identified as a threat (score {})", scan.score),
        ));
    }
    None
}

async fn process_and_relay_message(
    engine: &GantryEngine,
    config: &SmtpGatewayConfig,
    sender: &str,
    recipients: &[String],
    raw_msg: &[u8],
) -> Result<MessageOutcome> {
    let storage = engine.storage();
    let dir_policy = storage
        .db
        .get_directional_policy(&config.directional_policy)?
        .or_else(|| {
            DirectionalPolicy::builtins()
                .into_iter()
                .find(|p| p.name == config.directional_policy)
        })
        .unwrap_or_else(|| {
            DirectionalPolicy::builtins()
                .into_iter()
                .find(|p| p.name == "external-exchange")
                .unwrap_or_else(|| DirectionalPolicy::builtins().remove(0))
        });
    let profile = storage
        .db
        .get_gatekeeper_profile(&config.gatekeeper_profile)?
        .or_else(|| {
            GatekeeperProfile::builtins()
                .into_iter()
                .find(|p| p.name == config.gatekeeper_profile)
        })
        .unwrap_or_else(|| {
            GatekeeperProfile::builtins()
                .into_iter()
                .find(|p| p.name == "email-gateway")
                .unwrap_or_else(|| GatekeeperProfile::builtins().remove(0))
        });
    let cdr_policy = storage
        .db
        .get_cdr_policy(&profile.cdr_policy_name)?
        .unwrap_or_default();
    let dlp_policy: DlpPolicy = storage
        .db
        .get_dlp_policy_json(&profile.dlp_policy_name)?
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();

    let target_cls = if config.target_classification.trim().is_empty() {
        storage.markings.unrestricted().to_string()
    } else {
        storage
            .markings
            .normalize_classification(&config.target_classification, true)
            .unwrap_or_else(|_| storage.markings.unrestricted().to_string())
    };
    let declared_cls = storage.markings.unrestricted().to_string();

    // 1. Inspect the full EML envelope/body for protective markings, dirty words, and caveats.
    let eml_report = inspect_file_markings_and_keywords(
        raw_msg,
        "message.eml",
        &declared_cls,
        &target_cls,
        &dir_policy,
        &storage.markings,
    );
    if !eml_report.hold_reasons.is_empty() || eml_report.block_recommended {
        let qid = quarantine_smtp_message(
            storage,
            sender,
            recipients,
            "message.eml",
            raw_msg,
            &dir_policy,
            &profile,
            &declared_cls,
            &target_cls,
            eml_report.highest_detected_marking.clone(),
            vec![QuarantineReason::MarkingMismatch],
            eml_report.hold_reasons.clone(),
            eml_report.block_recommended,
            Value::Null,
        )
        .await?;
        return Ok(MessageOutcome::Quarantined {
            quarantine_id: qid,
            summary: eml_report
                .hold_reasons
                .first()
                .cloned()
                .unwrap_or_else(|| "Email marking/policy violation".to_string()),
        });
    }

    // 2. Malware-scan every decoded body part, however deeply it is nested and whether or not it
    //    is labelled as an attachment. Mail clients open all of them.
    let mut scanned: Vec<(String, ReleaseScan)> = Vec::new();
    let mut stop: Option<(String, Vec<u8>, QuarantineReason, String, Value)> = None;
    match extract_mime_leaves(raw_msg) {
        Ok(leaves) => {
            for leaf in leaves.into_iter().filter(|l| !l.bytes.is_empty()) {
                let sha = hex::encode(Sha256::digest(&leaf.bytes));
                if scanned.iter().any(|(seen, _)| *seen == sha) {
                    continue;
                }
                let scan = scan_part(engine, &leaf.name, leaf.bytes.clone(), &declared_cls).await;
                if scan.retryable {
                    bail!("malware scan unavailable: {:?}", scan.hold_reason);
                }
                if let Some((reason, detail)) = scan_verdict(&scan, &leaf.name, &profile) {
                    stop = Some((leaf.name, leaf.bytes, reason, detail, json!(scan)));
                    break;
                }
                scanned.push((sha, scan));
            }
        }
        Err(err) => {
            stop = Some((
                "message.eml".to_string(),
                raw_msg.to_vec(),
                QuarantineReason::ManualHold,
                format!("Email could not be decoded for malware scanning: {err}"),
                Value::Null,
            ));
        }
    }
    if let Some((name, bytes, reason, detail, evidence)) = stop {
        let qid = quarantine_smtp_message(
            storage,
            sender,
            recipients,
            &name,
            &bytes,
            &dir_policy,
            &profile,
            &declared_cls,
            &target_cls,
            None,
            vec![reason],
            vec![detail.clone()],
            false,
            evidence,
        )
        .await?;
        return Ok(MessageOutcome::Quarantined {
            quarantine_id: qid,
            summary: detail,
        });
    }

    // 3. Parse MIME multipart attachments, inspect & CDR-rebuild each attachment in-place.
    let mut attachments_scanned = 0usize;
    let mut any_sanitised = false;
    let rebuilt_msg: Vec<u8> = if let Some((hdr_end, body_start)) = find_header_body_split(raw_msg)
    {
        let headers_str = String::from_utf8_lossy(&raw_msg[..hdr_end]).into_owned();
        if let Some(boundary) = extract_mime_boundary(&headers_str) {
            let delimiter = format!("--{boundary}");
            let body_str = String::from_utf8_lossy(&raw_msg[body_start..]).into_owned();
            let segments: Vec<&str> = body_str.split(&delimiter).collect();
            let mut out_body = String::with_capacity(body_str.len() + 256);

            for (idx, seg) in segments.iter().enumerate() {
                if idx == 0 {
                    out_body.push_str(seg);
                    continue;
                }
                out_body.push_str(&delimiter);
                if seg.starts_with("--") {
                    out_body.push_str(seg);
                    continue;
                }
                let seg_bytes = seg.as_bytes();
                let Some((p_hdr_end, p_body_start)) = find_header_body_split(seg_bytes) else {
                    out_body.push_str(seg);
                    continue;
                };
                let part_headers = &seg[..p_hdr_end];
                let Some(att_name) = extract_part_filename(part_headers) else {
                    out_body.push_str(seg);
                    continue;
                };
                attachments_scanned += 1;

                let is_b64 = part_is_base64(part_headers);
                let raw_part_body = &seg[p_body_start..];
                let att_bytes = if is_b64 {
                    let cleaned: String = raw_part_body
                        .chars()
                        .filter(|c| !c.is_whitespace())
                        .collect();
                    STANDARD
                        .decode(cleaned)
                        .unwrap_or_else(|_| raw_part_body.as_bytes().to_vec())
                } else {
                    raw_part_body.as_bytes().to_vec()
                };

                // Decrypt + inspect markings/MIP/dirty words + Deep CDR/DLP on attachment
                let dec = attempt_controlled_decryption(
                    &att_bytes,
                    &att_name,
                    None,
                    &dir_policy.decryption_passwords,
                );
                let (eff_bytes, dec_err) = match dec {
                    DecryptOutcome::NotEncrypted => (att_bytes.clone(), None),
                    DecryptOutcome::Decrypted {
                        plaintext_bytes, ..
                    } => (plaintext_bytes, None),
                    DecryptOutcome::FailedClosed { reason, .. } => {
                        (att_bytes.clone(), Some(reason))
                    }
                };
                let att_report = inspect_file_markings_and_keywords(
                    &eff_bytes,
                    &att_name,
                    &declared_cls,
                    &target_cls,
                    &dir_policy,
                    &storage.markings,
                );

                // Decrypting an attachment reveals content the pass above could not see.
                let eff_sha = hex::encode(Sha256::digest(&eff_bytes));
                let known = scanned.iter().find(|(sha, _)| *sha == eff_sha);
                let scan = match known {
                    Some((_, scan)) => scan.clone(),
                    None => scan_part(engine, &att_name, eff_bytes.clone(), &declared_cls).await,
                };
                if scan.retryable {
                    bail!("malware scan unavailable: {:?}", scan.hold_reason);
                }
                let threat = scan_verdict(&scan, &att_name, &profile);

                let cdr_sandbox = config.cdr_sandbox;
                let mut gk_eval = if cdr_sandbox {
                    evaluate_gatekeeper_with_cdr(
                        &eff_bytes,
                        &att_name,
                        scan.score,
                        &target_cls,
                        &profile,
                        &cdr_policy,
                        &dlp_policy,
                        move |cdr_bytes, file_type, fname, policy| async move {
                            protect_bytes_with_isolation(cdr_bytes, file_type, fname, policy, true)
                                .await
                        },
                    )
                    .await
                } else {
                    let gk_bytes = eff_bytes.clone();
                    let gk_name = att_name.clone();
                    let gk_cls = target_cls.clone();
                    let gk_prof = profile.clone();
                    let gk_cdr = cdr_policy.clone();
                    let gk_dlp = dlp_policy.clone();
                    let gk_score = scan.score;
                    tokio::task::spawn_blocking(move || {
                        gantry_core::evaluate_gatekeeper(
                            &gk_bytes, &gk_name, gk_score, &gk_cls, &gk_prof, &gk_cdr, &gk_dlp,
                        )
                    })
                    .await
                    .context("SMTP attachment Gatekeeper task failed")?
                };
                scan.enforce(&mut gk_eval.decision);

                let blocked = dec_err.is_some()
                    || threat.is_some()
                    || !att_report.hold_reasons.is_empty()
                    || att_report.block_recommended
                    || !gk_eval.decision.allowed;

                if blocked {
                    let mut reasons = Vec::new();
                    let mut details = Vec::new();
                    if let Some((reason, detail)) = threat {
                        reasons.push(reason);
                        details.push(detail);
                    }
                    if let Some(m) = dec_err {
                        reasons.push(QuarantineReason::EncryptedArchive);
                        details.push(m);
                    }
                    if att_report.rms_protected {
                        reasons.push(QuarantineReason::RmsProtected);
                    }
                    if att_report.exceeds_declared_classification
                        || att_report.exceeds_target_classification
                    {
                        reasons.push(QuarantineReason::MarkingMismatch);
                    }
                    if !att_report.dirty_word_hits.is_empty() {
                        reasons.push(QuarantineReason::DirtyWordMatch);
                    }
                    if !att_report.blocked_caveat_hits.is_empty() {
                        reasons.push(QuarantineReason::CaveatBlocked);
                    }
                    if !gk_eval.decision.allowed {
                        reasons.push(QuarantineReason::CdrDisallowed);
                        details.push(format!(
                            "Attachment '{}' rejected by Gatekeeper ({:?})",
                            att_name, gk_eval.decision.final_action
                        ));
                    }
                    details.extend(att_report.hold_reasons.clone());
                    let summary = details
                        .first()
                        .cloned()
                        .unwrap_or_else(|| format!("Attachment '{att_name}' blocked by policy"));
                    let qid = quarantine_smtp_message(
                        storage,
                        sender,
                        recipients,
                        &att_name,
                        &att_bytes,
                        &dir_policy,
                        &profile,
                        &declared_cls,
                        &target_cls,
                        att_report.highest_detected_marking.clone(),
                        reasons,
                        details,
                        att_report.block_recommended,
                        json!(scan),
                    )
                    .await?;
                    return Ok(MessageOutcome::Quarantined {
                        quarantine_id: qid,
                        summary,
                    });
                }

                let rebuilt_bytes = gk_eval.output_bytes.as_deref().unwrap_or(&eff_bytes);
                if gk_eval.decision.sanitized || rebuilt_bytes != att_bytes.as_slice() {
                    any_sanitised = true;
                }

                // Re-emit part headers + sanitized attachment body
                if is_b64 {
                    out_body.push_str(part_headers);
                    out_body.push_str("\r\n\r\n");
                    out_body.push_str(&wrap_base64_76(&STANDARD.encode(rebuilt_bytes)));
                } else {
                    out_body.push_str(part_headers);
                    out_body.push_str("\r\n\r\n");
                    out_body.push_str(&String::from_utf8_lossy(rebuilt_bytes));
                    if !out_body.ends_with("\r\n") {
                        out_body.push_str("\r\n");
                    }
                }
            }

            let mut rebuilt = Vec::with_capacity(raw_msg.len() + 128);
            rebuilt.extend_from_slice(
                format!(
                    "X-Gantry-Gateway: scanned; outcome={}; attachments={attachments_scanned}\r\n",
                    if any_sanitised { "sanitised" } else { "clean" }
                )
                .as_bytes(),
            );
            rebuilt.extend_from_slice(&raw_msg[..body_start]);
            rebuilt.extend_from_slice(out_body.as_bytes());
            rebuilt
        } else {
            let mut rebuilt = Vec::with_capacity(raw_msg.len() + 96);
            rebuilt
                .extend_from_slice(b"X-Gantry-Gateway: scanned; outcome=clean; attachments=0\r\n");
            rebuilt.extend_from_slice(raw_msg);
            rebuilt
        }
    } else {
        raw_msg.to_vec()
    };

    // 4. Forward rebuilt clean message to upstream SMTP relay (if configured).
    if let Some(ref upstream) = config.upstream {
        forward_smtp_message(upstream, sender, recipients, &rebuilt_msg).await?;
    }

    let _ = storage.db.append_audit_log(
        &format!("smtp:{sender}"),
        "smtp.gateway.forward",
        &recipients.join(","),
        if any_sanitised { "sanitised" } else { "clean" },
        json!({
            "sender": sender,
            "recipients": recipients,
            "attachments_scanned": attachments_scanned,
            "sanitised": any_sanitised,
            "upstream": config.upstream,
            "malware_scan": scanned
                .iter()
                .map(|(sha, scan)| json!({ "sha256": sha, "scan": scan.audit_summary() }))
                .collect::<Vec<_>>(),
        }),
    );

    Ok(MessageOutcome::Forwarded {
        sanitised: any_sanitised,
        attachments_scanned,
    })
}

#[allow(clippy::too_many_arguments)]
async fn quarantine_smtp_message(
    storage: &Storage,
    sender: &str,
    recipients: &[String],
    filename: &str,
    bytes: &[u8],
    dir_policy: &DirectionalPolicy,
    profile: &GatekeeperProfile,
    declared_cls: &str,
    target_cls: &str,
    highest_detected_marking: Option<String>,
    reasons: Vec<QuarantineReason>,
    reason_details: Vec<String>,
    block_recommended: bool,
    malware_evidence: Value,
) -> Result<String> {
    let sha = hex::encode(Sha256::digest(bytes));
    storage.filestore.put(&sha, bytes).await?;
    let now = Utc::now();
    let qid = format!("tx-{}", &Uuid::new_v4().simple().to_string()[..16]);
    let item = TransferQuarantineItem {
        id: qid.clone(),
        filename: filename.to_string(),
        sha256: sha,
        clean_sha256: None,
        size: bytes.len() as u64,
        file_type: "email/attachment".to_string(),
        source_domain: format!("SMTP:{sender}"),
        target_domain: format!("SMTP:{}", recipients.join(",")),
        classification: declared_cls.to_string(),
        target_classification: target_cls.to_string(),
        highest_detected_marking,
        direction: TransferDirection::ExternalIngress,
        policy_name: dir_policy.name.clone(),
        profile_name: profile.name.clone(),
        submitter: format!("smtp:{sender}"),
        sponsor: None,
        status: if block_recommended {
            QuarantineStatus::Rejected
        } else {
            QuarantineStatus::PendingReview
        },
        reasons,
        reason_details,
        urgent: false,
        urgent_justification: None,
        callback_url: None,
        retention_purpose: Some("SMTP Email Gateway Quarantine".to_string()),
        expires_at: None,
        created_at: now,
        updated_at: now,
        approvals: Vec::new(),
        gatekeeper_summary: json!({
            "source": "smtp_gateway",
            "malware_evidence": malware_evidence,
        }),
        quarantine_file_rel: None,
    };
    storage.db.put_quarantine_item(&item)?;
    let _ = storage.db.append_audit_log(
        &format!("smtp:{sender}"),
        "smtp.gateway.quarantine",
        &qid,
        item.status.as_str(),
        json!({
            "filename": filename,
            "recipients": recipients,
            "reasons": item.reasons,
        }),
    );
    Ok(qid)
}

async fn read_smtp_reply<R: AsyncBufReadExt + Unpin>(reader: &mut R) -> Result<(u16, String)> {
    let mut full = String::new();
    let mut code = 0u16;
    loop {
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(15), reader.read_line(&mut line))
            .await
            .context("upstream SMTP reply timeout")??;
        if n == 0 {
            bail!("Upstream SMTP server closed connection unexpectedly");
        }
        full.push_str(&line);
        if line.len() >= 3 {
            code = line[..3].parse::<u16>().unwrap_or(0);
        }
        if line.len() < 4 || line.as_bytes()[3] != b'-' {
            break;
        }
    }
    Ok((code, full))
}

/// Forward a clean/rebuilt message to an upstream SMTP smart host (Exchange/Postfix) with RFC 5321
/// CRLF dot-stuffing.
async fn forward_smtp_message(
    upstream: &str,
    sender: &str,
    recipients: &[String],
    message_bytes: &[u8],
) -> Result<()> {
    let stream = tokio::time::timeout(Duration::from_secs(15), TcpStream::connect(upstream))
        .await
        .context("upstream SMTP connect timeout")?
        .with_context(|| format!("failed connecting to upstream SMTP '{upstream}'"))?;
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);

    let (code, _) = read_smtp_reply(&mut reader).await?;
    if code != 220 {
        bail!("Upstream SMTP greeting rejected ({code})");
    }
    w.write_all(b"EHLO gantry.local\r\n").await?;
    w.flush().await?;
    let (code, _) = read_smtp_reply(&mut reader).await?;
    if code != 250 {
        bail!("Upstream SMTP EHLO rejected ({code})");
    }

    w.write_all(format!("MAIL FROM:<{sender}>\r\n").as_bytes())
        .await?;
    w.flush().await?;
    let (code, _) = read_smtp_reply(&mut reader).await?;
    if code != 250 {
        bail!("Upstream SMTP MAIL FROM rejected ({code})");
    }

    for rcpt in recipients {
        w.write_all(format!("RCPT TO:<{rcpt}>\r\n").as_bytes())
            .await?;
        w.flush().await?;
        let (code, _) = read_smtp_reply(&mut reader).await?;
        if code != 250 && code != 251 {
            bail!("Upstream SMTP RCPT TO '{rcpt}' rejected ({code})");
        }
    }

    w.write_all(b"DATA\r\n").await?;
    w.flush().await?;
    let (code, _) = read_smtp_reply(&mut reader).await?;
    if code != 354 {
        bail!("Upstream SMTP DATA rejected ({code})");
    }

    // RFC 5321 dot-stuffing
    let text = String::from_utf8_lossy(message_bytes);
    let mut stuffed = String::with_capacity(text.len() + 64);
    for line in text.split('\n') {
        let l = line.strip_suffix('\r').unwrap_or(line);
        if l.starts_with('.') {
            stuffed.push('.');
        }
        stuffed.push_str(l);
        stuffed.push_str("\r\n");
    }
    stuffed.push_str(".\r\n");
    w.write_all(stuffed.as_bytes()).await?;
    w.flush().await?;

    let (code, _) = read_smtp_reply(&mut reader).await?;
    if code != 250 {
        bail!("Upstream SMTP rejected message body ({code})");
    }
    let _ = w.write_all(b"QUIT\r\n").await;
    let _ = w.flush().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use gantry_markings::{au_pspf_ism_config, ClassificationEngine};
    use gantry_services::ClamAvService;

    fn test_engine(dir: &std::path::Path) -> GantryEngine {
        let markings = ClassificationEngine::new(au_pspf_ism_config()).unwrap();
        let engine = GantryEngine::with_defaults(Storage::open(dir, markings).unwrap());
        engine.bootstrap().unwrap();
        engine
    }

    fn mixed_email(parts: &str) -> String {
        format!(
            "From: partner@external.example\r\nTo: analyst@agency.gov.au\r\n\
             Subject: Monthly briefing\r\nMIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=\"OUT\"\r\n\r\n\
             --OUT\r\nContent-Type: text/plain\r\n\r\nPlease see attached.\r\n\
             {parts}\r\n--OUT--"
        )
    }

    #[tokio::test]
    async fn malware_in_any_mime_part_is_quarantined_and_engine_outages_defer_mail() {
        let dir = tempfile::tempdir().unwrap();
        let engine = test_engine(dir.path());
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let config = SmtpGatewayConfig {
            upstream: Some(upstream),
            target_classification: "OFFICIAL".to_string(),
            cdr_sandbox: false,
            ..Default::default()
        };
        tokio::spawn(serve_smtp_gateway(
            listener,
            engine.clone(),
            Arc::new(SmtpGatewayMetrics::new()),
            config,
            std::future::pending(),
        ));
        let send = |eml: String| {
            let addr = addr.clone();
            async move { send_raw_smtp(&addr, "p@external.example", "a@agency.gov.au", &eml).await }
        };

        let page = STANDARD.encode("<html><body><p>Figures</p></body></html>");
        let clean = mixed_email(&format!(
            "--OUT\r\nContent-Type: text/html; name=\"figures.html\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{page}"
        ));
        let reply = send(clean.clone()).await;
        assert!(reply.starts_with("250 "), "{reply}");
        assert_eq!(delivered.lock().await.len(), 1);

        // Unnamed, and one multipart deeper than the attachment loop looks.
        let eicar = STANDARD
            .encode(r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
        let nested = mixed_email(&format!(
            "--OUT\r\nContent-Type: multipart/related; boundary=\"IN\"\r\n\r\n\
             --IN\r\nContent-Type: application/octet-stream\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{eicar}\r\n--IN--"
        ));
        let single = format!(
            "Subject: x\r\nContent-Type: application/octet-stream; name=\"a.com\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{eicar}"
        );
        for eml in [nested, single] {
            let reply = send(eml).await;
            assert!(reply.starts_with("550 5.7.1"), "{reply}");
        }
        let held = engine.db().list_quarantine_items(None, 10).unwrap();
        assert_eq!(held.len(), 2);
        assert_eq!(held[0].reasons, [QuarantineReason::ThreatScoreExceeded]);
        assert_eq!(
            held[0].gatekeeper_summary["malware_evidence"]["complete"],
            true
        );

        // With antivirus down, the sender keeps the message and retries.
        engine
            .registry()
            .register_native(Arc::new(ClamAvService::with_addr("127.0.0.1:1")));
        let reply = send(clean.clone()).await;
        assert!(reply.starts_with("451 "), "{reply}");
        assert_eq!(
            engine.db().list_quarantine_items(None, 10).unwrap().len(),
            2
        );
        engine
            .registry()
            .register_native(Arc::new(ClamAvService::new()));
        assert!(send(clean).await.starts_with("250 "));
        assert_eq!(delivered.lock().await.len(), 2);
    }

    use tokio::sync::Mutex;

    async fn start_mock_upstream_exchange() -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let received = Arc::new(Mutex::new(Vec::new()));
        let rec_clone = received.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let rec = rec_clone.clone();
                tokio::spawn(async move {
                    let (r, mut w) = stream.into_split();
                    let mut reader = BufReader::new(r);
                    let _ = w.write_all(b"220 exchange.mock ESMTP\r\n").await;
                    let mut line = String::new();
                    loop {
                        line.clear();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                            break;
                        }
                        let up = line.trim().to_ascii_uppercase();
                        if up.starts_with("EHLO")
                            || up.starts_with("HELO")
                            || up.starts_with("MAIL FROM")
                            || up.starts_with("RCPT TO")
                        {
                            let _ = w.write_all(b"250 OK\r\n").await;
                        } else if up == "DATA" {
                            let _ = w.write_all(b"354 Go ahead\r\n").await;
                            let mut body = String::new();
                            loop {
                                let mut dl = String::new();
                                if reader.read_line(&mut dl).await.unwrap_or(0) == 0 {
                                    break;
                                }
                                if dl == ".\r\n" || dl == ".\n" {
                                    break;
                                }
                                body.push_str(&dl);
                            }
                            rec.lock().await.push(body);
                            let _ = w.write_all(b"250 2.0.0 Queued\r\n").await;
                        } else if up == "QUIT" {
                            let _ = w.write_all(b"221 Bye\r\n").await;
                            break;
                        }
                    }
                });
            }
        });
        (addr, received)
    }

    async fn send_raw_smtp(addr: &str, from: &str, to: &str, data: &str) -> String {
        let stream = TcpStream::connect(addr).await.unwrap();
        let (r, mut w) = stream.into_split();
        let mut reader = BufReader::new(r);
        let _ = read_smtp_reply(&mut reader).await.unwrap();
        w.write_all(b"EHLO client.test\r\n").await.unwrap();
        let _ = read_smtp_reply(&mut reader).await.unwrap();
        w.write_all(format!("MAIL FROM:<{from}>\r\n").as_bytes())
            .await
            .unwrap();
        let _ = read_smtp_reply(&mut reader).await.unwrap();
        w.write_all(format!("RCPT TO:<{to}>\r\n").as_bytes())
            .await
            .unwrap();
        let _ = read_smtp_reply(&mut reader).await.unwrap();
        w.write_all(b"DATA\r\n").await.unwrap();
        let _ = read_smtp_reply(&mut reader).await.unwrap();
        w.write_all(format!("{data}\r\n.\r\n").as_bytes())
            .await
            .unwrap();
        let (_code, reply) = read_smtp_reply(&mut reader).await.unwrap();
        let _ = w.write_all(b"QUIT\r\n").await;
        reply
    }

    #[tokio::test]
    async fn smtp_gateway_sanitises_html_attachment_and_quarantines_marked_email() {
        let dir = tempfile::tempdir().unwrap();
        let engine = test_engine(dir.path());
        let (upstream_addr, delivered) = start_mock_upstream_exchange().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = listener.local_addr().unwrap().to_string();
        let metrics = Arc::new(SmtpGatewayMetrics::new());
        let (tx_stop, rx_stop) = tokio::sync::oneshot::channel::<()>();

        let gw_cfg = SmtpGatewayConfig {
            upstream: Some(upstream_addr),
            directional_policy: "external-exchange".to_string(),
            gatekeeper_profile: "email-gateway".to_string(),
            target_classification: "OFFICIAL".to_string(),
            cdr_sandbox: false,
        };
        let m_clone = metrics.clone();
        let gw_task = tokio::spawn(async move {
            let _ = serve_smtp_gateway(listener, engine, m_clone, gw_cfg, async move {
                let _ = rx_stop.await;
            })
            .await;
        });

        // 1. Multipart email with HTML attachment containing <script> -> CDR strips script & forwards!
        let dirty_html = b"<html><body><p>Hello</p><script>alert(1)</script></body></html>";
        let html_b64 = STANDARD.encode(dirty_html);
        let eml1 = format!(
            "From: partner@external.example\r\n\
             To: analyst@agency.gov.au\r\n\
             Subject: Monthly briefing\r\n\
             MIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=\"BND123\"\r\n\
             \r\n\
             --BND123\r\n\
             Content-Type: text/plain\r\n\
             \r\n\
             Please see attached report.\r\n\
             --BND123\r\n\
             Content-Type: text/html; name=\"brief.html\"\r\n\
             Content-Transfer-Encoding: base64\r\n\
             Content-Disposition: attachment; filename=\"brief.html\"\r\n\
             \r\n\
             {html_b64}\r\n\
             --BND123--"
        );
        let reply1 = send_raw_smtp(
            &gw_addr,
            "partner@external.example",
            "analyst@agency.gov.au",
            &eml1,
        )
        .await;
        assert!(reply1.starts_with("250 "), "expected 250 OK, got: {reply1}");
        {
            let msgs = delivered.lock().await;
            assert_eq!(msgs.len(), 1);
            assert!(msgs[0].contains("X-Gantry-Gateway: scanned; outcome=sanitised"));
            // Decoded rebuilt attachment must NOT contain <script>
            assert!(!msgs[0].contains(&html_b64));
        }

        // 2. Email carrying PROTECTED // AUSTEO header into OFFICIAL target -> 550 quarantined, NOT forwarded!
        let eml2 = "From: leak@external.example\r\n\
             To: analyst@agency.gov.au\r\n\
             Subject: Classified [SEC=PROTECTED]\r\n\
             X-Protective-Marking: VER=2018.4, NS=gov.au, SEC=PROTECTED, CAVEAT=AUSTEO\r\n\
             \r\n\
             PROTECTED // AUSTEO sensitive payload";
        let reply2 = send_raw_smtp(
            &gw_addr,
            "leak@external.example",
            "analyst@agency.gov.au",
            eml2,
        )
        .await;
        assert!(
            reply2.starts_with("550 5.7.1"),
            "expected 550 quarantine rejection, got: {reply2}"
        );
        assert_eq!(
            delivered.lock().await.len(),
            1,
            "blocked email must never reach Exchange"
        );
        assert_eq!(metrics.messages_quarantined.load(Ordering::Relaxed), 1);

        let _ = tx_stop.send(());
        let _ = gw_task.await;
    }
}
