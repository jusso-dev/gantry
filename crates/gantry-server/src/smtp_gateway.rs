//! Native Rust SMTP Email Gateway / Relay Mode (Priority 2 Item 11).
//!
//! Binds an RFC 5321 SMTP listener (`--smtp-bind`, e.g. `0.0.0.0:2525`), inspects every incoming
//! email and MIME attachment through Gantry's decryption, protective-marking/MIP/dirty-word
//! detector, Deep CDR rebuild, and DLP Gatekeeper pipeline:
//! - Clean or CDR-rebuilt messages have their attachments replaced in-place with the sanitized
//!   bytes, stamped with `X-Gantry-Gateway`, and forwarded to `--smtp-upstream` (e.g. Microsoft
//!   Exchange / Postfix / smart host).
//! - Policy-violating messages (disallowed CDR, DLP violation, marking/MIP mismatch, blocked
//!   caveat, dirty word, un-decryptable archive) are quarantined in Gantry's SQLite transfer
//!   queue, recorded in the tamper-evident audit chain, and rejected with `550 5.7.1` (fail closed).

use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use chrono::Utc;
use gantry_core::{
    attempt_controlled_decryption, evaluate_gatekeeper_with_cdr,
    inspect_file_markings_and_keywords, DecryptOutcome, GantryEngine, IngressOptions, PersistMode,
};
use gantry_models::{
    DirectionalPolicy, GatekeeperProfile, QuarantineReason, QuarantineStatus, TransferDirection,
    TransferQuarantineItem,
};
use gantry_services::cdr::{collect_mime_leaves, replace_mime_leaves};
use gantry_services::dlp::DlpPolicy;
use gantry_store::{BlobStore, Storage};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::cdr_sandbox::protect_bytes_with_isolation;

const MAX_SMTP_CONNECTIONS: usize = 64;
const MAX_SMTP_MESSAGE_BYTES: usize = 25 * 1024 * 1024;
const MAX_SMTP_COMMAND_BYTES: usize = 4096;
const MAX_SMTP_RECIPIENTS: usize = 100;
const SMTP_IO_TIMEOUT: Duration = Duration::from_secs(60);

/// Runtime configuration for the native SMTP email gateway relay.
#[derive(Debug, Clone)]
pub struct SmtpGatewayConfig {
    pub upstream: Option<String>,
    pub directional_policy: String,
    pub gatekeeper_profile: String,
    pub target_classification: String,
    pub cdr_sandbox: bool,
    /// Recipient domains this gateway accepts mail for. Empty accepts any domain.
    pub allowed_recipient_domains: Vec<String>,
}

impl Default for SmtpGatewayConfig {
    fn default() -> Self {
        Self {
            upstream: None,
            directional_policy: "external-exchange".to_string(),
            gatekeeper_profile: "email-gateway".to_string(),
            target_classification: String::new(),
            cdr_sandbox: true,
            allowed_recipient_domains: Vec::new(),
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
/// Without an engine, attachments get CDR and DLP but no malware scan.
pub async fn serve_smtp_gateway<F>(
    listener: TcpListener,
    storage: Arc<Storage>,
    metrics: Arc<SmtpGatewayMetrics>,
    config: SmtpGatewayConfig,
    shutdown: F,
) -> Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    serve_smtp_gateway_with_engine(listener, storage, None, metrics, config, shutdown).await
}

/// As [`serve_smtp_gateway`], and also run every file part through the malware scan pipeline.
pub async fn serve_smtp_gateway_with_engine<F>(
    listener: TcpListener,
    storage: Arc<Storage>,
    engine: Option<GantryEngine>,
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
                        // Descriptor exhaustion fails instantly; do not spin on it.
                        tokio::time::sleep(Duration::from_millis(50)).await;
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
                let storage = storage.clone();
                let metrics = metrics.clone();
                let config = config.clone();
                let engine = engine.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(err) = handle_smtp_session(stream, storage, engine, metrics, config).await {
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

/// Read one line, including its `\n`, without buffering more than `max` bytes.
/// An empty result means the peer closed the connection.
async fn read_line_bounded<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    max: usize,
) -> Result<Vec<u8>> {
    let mut line = Vec::new();
    let mut limited = reader.take(max as u64 + 1);
    tokio::time::timeout(SMTP_IO_TIMEOUT, limited.read_until(b'\n', &mut line))
        .await
        .context("SMTP read timeout")??;
    if line.len() > max {
        bail!("SMTP line exceeds {max} bytes");
    }
    Ok(line)
}

fn recipient_allowed(config: &SmtpGatewayConfig, addr: &str) -> bool {
    config.allowed_recipient_domains.is_empty()
        || addr.rsplit_once('@').is_some_and(|(_, domain)| {
            config
                .allowed_recipient_domains
                .iter()
                .any(|d| d.eq_ignore_ascii_case(domain))
        })
}

async fn handle_smtp_session(
    stream: TcpStream,
    storage: Arc<Storage>,
    engine: Option<GantryEngine>,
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

    loop {
        let raw_line = read_line_bounded(&mut reader, MAX_SMTP_COMMAND_BYTES).await?;
        if raw_line.is_empty() {
            return Ok(());
        }
        let Ok(line) = std::str::from_utf8(&raw_line) else {
            w.write_all(b"500 5.5.2 Command is not valid UTF-8\r\n")
                .await?;
            w.flush().await?;
            continue;
        };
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
                let addr = extract_envelope_addr(&trimmed[8..]);
                if recipient_allowed(&config, &addr) {
                    rcpt_to.push(addr);
                    w.write_all(b"250 2.1.5 Recipient OK\r\n").await?;
                } else {
                    w.write_all(
                        b"550 5.7.1 Relaying to this recipient domain is not permitted\r\n",
                    )
                    .await?;
                }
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
                let data_line = read_line_bounded(&mut reader, MAX_SMTP_MESSAGE_BYTES + 2).await?;
                if data_line.is_empty() {
                    return Ok(());
                }
                if data_line == b".\r\n" {
                    break;
                }
                // A bare LF lets two servers disagree on where a message ends, which is how SMTP
                // smuggling forges a second message. RFC 5321 forbids it, so end the session.
                if !data_line.ends_with(b"\r\n") {
                    metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                    w.write_all(b"550 5.5.2 Bare <LF> is not permitted in message data\r\n")
                        .await?;
                    w.flush().await?;
                    return Ok(());
                }
                // RFC 5321 §4.5.2 dot-unstuffing
                let slice = if data_line.starts_with(b".") {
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
            match process_and_relay_message(
                &storage,
                engine.as_ref(),
                &config,
                &sender,
                &rcpt_to,
                &raw_msg,
            )
            .await
            {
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
                    // Pass a permanent upstream refusal on as permanent, so the sender gets a
                    // bounce now instead of retrying for days.
                    let reply: &[u8] = match err.downcast_ref::<UpstreamRejected>() {
                        Some(rej) if (500..600).contains(&rej.code) => {
                            b"554 5.0.0 Message permanently refused by the downstream mail server\r\n"
                        }
                        _ => {
                            b"451 4.3.0 Temporary local error in Gantry Email Gateway (fail closed)\r\n"
                        }
                    };
                    w.write_all(reply).await?;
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

/// The downstream server answered with an error status.
#[derive(Debug)]
struct UpstreamRejected {
    stage: &'static str,
    code: u16,
}

impl std::fmt::Display for UpstreamRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Upstream SMTP rejected {} ({})", self.stage, self.code)
    }
}

impl std::error::Error for UpstreamRejected {}

async fn process_and_relay_message(
    storage: &Arc<Storage>,
    engine: Option<&GantryEngine>,
    config: &SmtpGatewayConfig,
    sender: &str,
    recipients: &[String],
    raw_msg: &[u8],
) -> Result<MessageOutcome> {
    // An unknown policy is an error, not a reason to fall back to a different one.
    let dir_policy = storage
        .db
        .get_directional_policy(&config.directional_policy)?
        .or_else(|| {
            DirectionalPolicy::builtins()
                .into_iter()
                .find(|p| p.name == config.directional_policy)
        })
        .with_context(|| {
            format!(
                "SMTP directional policy '{}' does not exist",
                config.directional_policy
            )
        })?;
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

    // 2. Inspect every decoded part at any nesting depth, and rebuild the ones that change. A
    //    message that cannot be parsed cannot be inspected, so it is never forwarded.
    let raw_owned = raw_msg.to_vec();
    let leaves = match tokio::task::spawn_blocking(move || collect_mime_leaves(&raw_owned))
        .await
        .context("MIME parser task failed")?
    {
        Ok(leaves) => leaves,
        Err(err) => {
            let summary = format!("Message could not be parsed as valid MIME: {err}");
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
                None,
                vec![QuarantineReason::CdrDisallowed],
                vec![summary.clone()],
                false,
            )
            .await?;
            return Ok(MessageOutcome::Quarantined {
                quarantine_id: qid,
                summary,
            });
        }
    };
    let mut attachments_scanned = 0usize;
    let mut replacements: std::collections::BTreeMap<usize, Vec<u8>> =
        std::collections::BTreeMap::new();
    for (idx, leaf) in leaves.into_iter().enumerate() {
        if leaf.bytes.is_empty() {
            continue;
        }
        // Plain message text has no active content to disarm, and rebuilding it could damage
        // charsets and languages the text engine does not model. It still gets DLP and marking
        // checks.
        let is_plain_body = leaf.is_body_text && leaf.content_type == "text/plain";
        let mut leaf_profile = profile.clone();
        if is_plain_body {
            leaf_profile.cdr_enabled = false;
            leaf_profile.verify_true_type = false;
        }
        let att_name = leaf.name.clone();
        let att_bytes = leaf.bytes.clone();
        if !leaf.is_body_text {
            attachments_scanned += 1;
        }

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
            DecryptOutcome::FailedClosed { reason, .. } => (att_bytes.clone(), Some(reason)),
        };
        let att_report = inspect_file_markings_and_keywords(
            &eff_bytes,
            &att_name,
            &declared_cls,
            &target_cls,
            &dir_policy,
            &storage.markings,
        );

        let (threat_score, scan_hold) = match engine {
            Some(engine) if !leaf.is_body_text => {
                let opts = IngressOptions {
                    filename: att_name.clone(),
                    source: Some("smtp-gateway".to_string()),
                    classification: Some(declared_cls.clone()),
                    persist: PersistMode::Never,
                    timeout_secs: 30,
                    metadata: std::collections::BTreeMap::new(),
                };
                match engine
                    .scan_ingress_for_user(
                        eff_bytes.clone(),
                        opts,
                        "smtp-gateway",
                        Some(&target_cls),
                    )
                    .await
                {
                    Ok(ev) => (ev.scan.score, ev.scan.incomplete_reason()),
                    Err(err) => (0, Some(format!("Attachment malware scan failed: {err}"))),
                }
            }
            _ => (0, None),
        };

        let cdr_sandbox = config.cdr_sandbox;
        let gk_eval = if cdr_sandbox {
            evaluate_gatekeeper_with_cdr(
                &eff_bytes,
                &att_name,
                threat_score,
                &target_cls,
                &leaf_profile,
                &cdr_policy,
                &dlp_policy,
                move |cdr_bytes, file_type, fname, policy| async move {
                    protect_bytes_with_isolation(cdr_bytes, file_type, fname, policy, true).await
                },
            )
            .await
        } else {
            let gk_bytes = eff_bytes.clone();
            let gk_name = att_name.clone();
            let gk_cls = target_cls.clone();
            let gk_prof = leaf_profile.clone();
            let gk_cdr = cdr_policy.clone();
            let gk_dlp = dlp_policy.clone();
            tokio::task::spawn_blocking(move || {
                gantry_core::evaluate_gatekeeper(
                    &gk_bytes,
                    &gk_name,
                    threat_score,
                    &gk_cls,
                    &gk_prof,
                    &gk_cdr,
                    &gk_dlp,
                )
            })
            .await
            .context("SMTP attachment Gatekeeper task failed")?
        };

        let blocked = dec_err.is_some()
            || leaf.conflicting_names
            || scan_hold.is_some()
            || !att_report.hold_reasons.is_empty()
            || att_report.block_recommended
            || !gk_eval.decision.allowed;

        if blocked {
            let mut reasons = Vec::new();
            let mut details = Vec::new();
            if let Some(m) = dec_err {
                reasons.push(QuarantineReason::EncryptedArchive);
                details.push(m);
            }
            if leaf.conflicting_names {
                reasons.push(QuarantineReason::ManualHold);
                details.push(format!(
                    "Attachment '{att_name}' declares conflicting filenames"
                ));
            }
            if let Some(m) = scan_hold {
                reasons.push(QuarantineReason::ManualHold);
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
                reasons.push(if threat_score >= profile.max_threat_score {
                    QuarantineReason::ThreatScoreExceeded
                } else {
                    QuarantineReason::CdrDisallowed
                });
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
            )
            .await?;
            return Ok(MessageOutcome::Quarantined {
                quarantine_id: qid,
                summary,
            });
        }

        let rebuilt_bytes = gk_eval.output_bytes.unwrap_or(eff_bytes);
        if rebuilt_bytes != att_bytes {
            replacements.insert(idx, rebuilt_bytes);
        }
    }
    let any_sanitised = !replacements.is_empty();
    let body = replace_mime_leaves(raw_msg, &replacements)
        .map_err(|e| anyhow::anyhow!("failed rebuilding sanitised message: {e}"))?;
    let mut rebuilt_msg = format!(
        "X-Gantry-Gateway: scanned; outcome={}; attachments={attachments_scanned}\r\n",
        if any_sanitised { "sanitised" } else { "clean" }
    )
    .into_bytes();
    rebuilt_msg.extend_from_slice(&body);

    // 3. Forward rebuilt clean message to upstream SMTP relay (if configured).
    //    Without one, a `250` would tell the sender that mail we are about to drop was delivered.
    let upstream = config
        .upstream
        .as_deref()
        .context("no SMTP upstream is configured, so the message cannot be delivered")?;
    forward_smtp_message(upstream, sender, recipients, &rebuilt_msg).await?;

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
        }),
    );

    Ok(MessageOutcome::Forwarded {
        sanitised: any_sanitised,
        attachments_scanned,
    })
}

#[allow(clippy::too_many_arguments)]
async fn quarantine_smtp_message(
    storage: &Arc<Storage>,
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
        required_approvals: dir_policy
            .required_approvals
            .clamp(1, gantry_models::MAX_REQUIRED_APPROVALS),
        approvals: Vec::new(),
        gatekeeper_summary: json!({ "source": "smtp_gateway" }),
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
            code = line
                .get(..3)
                .and_then(|c| c.parse::<u16>().ok())
                .unwrap_or(0);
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
        bail!(UpstreamRejected {
            stage: "MAIL FROM",
            code
        });
    }

    for rcpt in recipients {
        w.write_all(format!("RCPT TO:<{rcpt}>\r\n").as_bytes())
            .await?;
        w.flush().await?;
        let (code, _) = read_smtp_reply(&mut reader).await?;
        if code != 250 && code != 251 {
            bail!(UpstreamRejected {
                stage: "RCPT TO",
                code
            });
        }
    }

    w.write_all(b"DATA\r\n").await?;
    w.flush().await?;
    let (code, _) = read_smtp_reply(&mut reader).await?;
    if code != 354 {
        bail!(UpstreamRejected {
            stage: "DATA",
            code
        });
    }

    // RFC 5321 dot-stuffing, on bytes so 8-bit content is passed on unchanged.
    let content = message_bytes.strip_suffix(b"\n").unwrap_or(message_bytes);
    let mut stuffed = Vec::with_capacity(message_bytes.len() + 64);
    for line in content.split(|&b| b == b'\n') {
        if line.starts_with(b".") {
            stuffed.push(b'.');
        }
        stuffed.extend_from_slice(line.strip_suffix(b"\r").unwrap_or(line));
        stuffed.extend_from_slice(b"\r\n");
    }
    stuffed.extend_from_slice(b".\r\n");
    w.write_all(&stuffed).await?;
    w.flush().await?;

    let (code, _) = read_smtp_reply(&mut reader).await?;
    if code != 250 {
        bail!(UpstreamRejected {
            stage: "message body",
            code
        });
    }
    let _ = w.write_all(b"QUIT\r\n").await;
    let _ = w.flush().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    use gantry_markings::{au_pspf_ism_config, ClassificationEngine};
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
        let storage = Arc::new(
            Storage::open(
                dir.path(),
                ClassificationEngine::new(au_pspf_ism_config()).unwrap(),
            )
            .unwrap(),
        );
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
            ..SmtpGatewayConfig::default()
        };
        let m_clone = metrics.clone();
        let s_clone = storage.clone();
        let gw_task = tokio::spawn(async move {
            let _ = serve_smtp_gateway(listener, s_clone, m_clone, gw_cfg, async move {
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

    async fn gateway(upstream: Option<String>, domains: &[&str]) -> (String, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let storage = Arc::new(Storage::open(dir.path(), ClassificationEngine::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let cfg = SmtpGatewayConfig {
            upstream,
            cdr_sandbox: false,
            allowed_recipient_domains: domains.iter().map(|d| d.to_string()).collect(),
            ..SmtpGatewayConfig::default()
        };
        let metrics = Arc::new(SmtpGatewayMetrics::new());
        tokio::spawn(serve_smtp_gateway(
            listener,
            storage,
            metrics,
            cfg,
            std::future::pending(),
        ));
        (addr, dir)
    }

    const HEAD: &str = "From: a@x.test\r\nTo: b@y.test\r\nSubject: t\r\nMIME-Version: 1.0\r\n";

    #[tokio::test]
    async fn active_content_is_found_wherever_it_sits_in_the_message() {
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let (addr, _dir) = gateway(Some(upstream), &[]).await;
        let html = STANDARD.encode("<p>hi</p><script>alert(1)</script>");
        for body in [
            // The whole message is the file.
            format!("Content-Type: text/html; name=x.html\r\nContent-Transfer-Encoding: base64\r\n\r\n{html}"),
            // Nested container, and a name only in RFC 2231 form.
            format!("Content-Type: multipart/mixed; boundary=O\r\n\r\n--O\r\nContent-Type: multipart/mixed; boundary=I\r\n\r\n--I\r\nContent-Type: text/html\r\nContent-Disposition: attachment; filename*=UTF-8''x.html\r\nContent-Transfer-Encoding:\r\n base64\r\n\r\n{html}\r\n--I--\r\n--O--"),
            // Unnamed HTML body.
            "Content-Type: text/html\r\n\r\n<p>hi</p><script>alert(1)</script>".to_string(),
        ] {
            let reply = send_raw_smtp(&addr, "a@x.test", "b@y.test", &format!("{HEAD}{body}")).await;
            assert!(reply.starts_with("250 "), "{reply}");
            let mail = delivered.lock().await.pop().unwrap();
            assert!(mail.contains("outcome=sanitised"), "{mail}");
            assert!(!mail.contains(&html) && !mail.contains("<script>"), "{mail}");
        }
        let broken = format!("{HEAD}Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n\r\nx");
        let reply = send_raw_smtp(&addr, "a@x.test", "b@y.test", &broken).await;
        assert!(reply.starts_with("550 "), "{reply}");
        assert!(delivered.lock().await.is_empty());
    }

    #[tokio::test]
    async fn undeliverable_relayed_and_smuggled_mail_is_refused() {
        let plain = format!("{HEAD}\r\nhello");
        let (addr, _dir) = gateway(None, &[]).await;
        let reply = send_raw_smtp(&addr, "a@x.test", "b@y.test", &plain).await;
        assert!(
            reply.starts_with("451 "),
            "accepted mail it cannot deliver: {reply}"
        );

        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let (addr, _dir) = gateway(Some(upstream), &["agency.test"]).await;
        let reply = send_raw_smtp(&addr, "a@x.test", "b@elsewhere.test", &plain).await;
        assert!(reply.starts_with('5'), "{reply}");
        let smuggled = format!("{plain}\n.\nMAIL FROM:<ceo@agency.test>\r\nx");
        let reply = send_raw_smtp(&addr, "a@x.test", "b@agency.test", &smuggled).await;
        assert!(reply.starts_with("550 5.5.2"), "{reply}");
        assert!(delivered.lock().await.is_empty());
    }
}
