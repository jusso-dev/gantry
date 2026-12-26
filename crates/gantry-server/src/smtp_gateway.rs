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

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use chrono::Utc;
use gantry_core::{
    attempt_controlled_decryption, evaluate_gatekeeper_with_cdr, inspect_email_text_markings,
    inspect_file_markings_and_keywords, inspect_rebuilt_file, DecryptOutcome, GantryEngine,
    MailServer, MailStream, ReleaseScan, ReleaseScanRequest, ScanScope, SmtpClient, SmtpRefusal,
};
use gantry_models::{
    DirectionalPolicy, GatekeeperAction, GatekeeperProfile, Passage, QuarantineReason,
    QuarantineStatus, TransferDirection, TransferQuarantineItem,
};
use gantry_services::cdr::{collect_mime_leaves, replace_mime_leaves, LeafReplacement};
use gantry_store::{BlobStore, Storage};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::cdr_sandbox::protect_bytes_with_isolation;
use crate::look_back::{note_copy, note_passage};
use crate::policies;
use crate::routes::transfers::apply_content_reasons;
use crate::tls::TLS_HANDSHAKE_TIMEOUT;

const MAX_SMTP_CONNECTIONS: usize = 64;
const SMTP_SCAN_TIMEOUT_SECS: u64 = 60;
const MAX_SMTP_MESSAGE_BYTES: usize = 25 * 1024 * 1024;
const MAX_SMTP_COMMAND_BYTES: usize = 4096;
const MAX_SMTP_RECIPIENTS: usize = 100;
const SMTP_IO_TIMEOUT: Duration = Duration::from_secs(60);
/// How long one message may take to arrive, so that a sender who trickles does not keep a connection.
const SMTP_MESSAGE_TIMEOUT: Duration = Duration::from_secs(10 * 60);
/// Commands that a connection may send without getting a message through.
const MAX_IDLE_COMMANDS: usize = 300;
/// A message that passed through this many mail servers is going in circles (RFC 5321, 6.3).
const MAX_HOPS: usize = 50;

/// Encryption of incoming mail (STARTTLS).
#[derive(Clone)]
pub struct SmtpTls {
    pub acceptor: TlsAcceptor,
    /// Refuse mail on connections that are not encrypted.
    pub required: bool,
}

impl std::fmt::Debug for SmtpTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SmtpTls {{ required: {} }}", self.required)
    }
}

/// Runtime configuration for the native SMTP email gateway relay.
#[derive(Debug, Clone)]
pub struct SmtpGatewayConfig {
    pub upstream: Option<MailServer>,
    pub tls: Option<SmtpTls>,
    pub directional_policy: String,
    pub gatekeeper_profile: String,
    /// The highest marking of mail that the mail server may get. Empty is the lowest level.
    pub target_classification: String,
    pub cdr_sandbox: bool,
    /// Recipient domains this gateway accepts mail for. Empty accepts any domain.
    pub allowed_recipient_domains: Vec<String>,
}

impl Default for SmtpGatewayConfig {
    fn default() -> Self {
        Self {
            upstream: None,
            tls: None,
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
    /// Whether senders can (`offered`) or have to (`required`) encrypt, or cannot (`off`).
    pub tls: String,
    /// Whether mail is only passed on encrypted.
    pub upstream_tls: bool,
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

    /// What the gateway does with `config` on `bind`. Without them, it is not running.
    pub fn snapshot(&self, running: Option<(&str, &SmtpGatewayConfig)>) -> SmtpGatewayStatus {
        let config = running.map(|(_, config)| config);
        let upstream = config.and_then(|c| c.upstream.as_ref());
        let tls = match config.and_then(|c| c.tls.as_ref()) {
            Some(tls) if tls.required => "required",
            Some(_) => "offered",
            None => "off",
        };
        SmtpGatewayStatus {
            enabled: running.is_some(),
            bind: running.map(|(bind, _)| bind.to_string()),
            upstream: upstream.map(|u| u.address().to_string()),
            tls: tls.to_string(),
            upstream_tls: upstream.is_some_and(MailServer::is_encrypted),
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
        upstream = config.upstream.as_ref().map(MailServer::address),
        upstream_encrypted = config.upstream.as_ref().is_some_and(MailServer::is_encrypted),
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
                let metrics = metrics.clone();
                let config = config.clone();
                let engine = engine.clone();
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

/// The size that a client announces with `MAIL FROM:<…> SIZE=…` (RFC 1870).
fn announced_size(upper: &str) -> Option<u64> {
    let (_, parameters) = upper.rsplit_once('>')?;
    parameters
        .split_whitespace()
        .find_map(|p| p.strip_prefix("SIZE="))?
        .parse()
        .ok()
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

/// What a client may call itself in `EHLO`, as far as it can go into a header.
fn announced_name(argument: &str) -> String {
    let name: String = argument
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']'))
        .take(255)
        .collect();
    if name.is_empty() {
        "unknown".to_string()
    } else {
        name
    }
}

/// How many mail servers a message says that it passed through.
fn hops(message: &[u8]) -> usize {
    message
        .split(|&b| b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .take_while(|line| !line.is_empty())
        .filter(|line| {
            line.get(..9)
                .is_some_and(|start| start.eq_ignore_ascii_case(b"received:"))
        })
        .count()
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
    tcp: TcpStream,
    engine: GantryEngine,
    metrics: Arc<SmtpGatewayMetrics>,
    config: Arc<SmtpGatewayConfig>,
) -> Result<()> {
    let peer = tcp.peer_addr()?.ip().to_canonical();
    let mut stream: BufReader<Box<dyn MailStream>> = BufReader::new(Box::new(tcp));
    stream
        .write_all(b"220 gantry.local ESMTP Gantry Email CDR Gateway\r\n")
        .await?;
    stream.flush().await?;

    let mut mail_from: Option<String> = None;
    let mut rcpt_to: Vec<String> = Vec::new();
    let mut asking: Option<SmtpClient> = None;
    let mut client_name = "unknown".to_string();
    let mut protocol = "SMTP";
    let mut is_encrypted = false;
    let mut idle_commands = 0;

    loop {
        let raw_line = read_line_bounded(&mut stream, MAX_SMTP_COMMAND_BYTES).await?;
        if raw_line.is_empty() {
            return Ok(());
        }
        idle_commands += 1;
        if idle_commands > MAX_IDLE_COMMANDS {
            stream
                .write_all(b"421 4.7.0 Too many commands without a message\r\n")
                .await?;
            stream.flush().await?;
            return Ok(());
        }
        let Ok(line) = std::str::from_utf8(&raw_line) else {
            stream
                .write_all(b"500 5.5.2 Command is not valid UTF-8\r\n")
                .await?;
            stream.flush().await?;
            continue;
        };
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let upper = trimmed.to_ascii_uppercase();

        if upper.starts_with("EHLO ") || upper == "EHLO" {
            client_name = announced_name(&trimmed[4..]);
            protocol = if is_encrypted { "ESMTPS" } else { "ESMTP" };
            mail_from = None;
            rcpt_to.clear();
            stop_asking(&mut asking).await;
            let starttls = match &config.tls {
                Some(_) if !is_encrypted => "250-STARTTLS\r\n",
                _ => "",
            };
            stream.write_all(
                format!(
                    "250-gantry.local\r\n250-SIZE {MAX_SMTP_MESSAGE_BYTES}\r\n250-8BITMIME\r\n{starttls}250 OK\r\n"
                )
                .as_bytes(),
            )
            .await?;
        } else if upper.starts_with("HELO ") || upper == "HELO" {
            client_name = announced_name(&trimmed[4..]);
            mail_from = None;
            rcpt_to.clear();
            stop_asking(&mut asking).await;
            stream.write_all(b"250 gantry.local\r\n").await?;
        } else if upper == "STARTTLS" && config.tls.is_some() {
            if is_encrypted {
                stream
                    .write_all(b"503 5.5.1 The connection is already encrypted\r\n")
                    .await?;
            } else if !stream.buffer().is_empty() {
                // Commands that came along in the clear could be from somebody in between, and
                // would be taken for encrypted ones.
                stream
                    .write_all(b"501 5.5.4 Wait for the reply to STARTTLS\r\n")
                    .await?;
                stream.flush().await?;
                return Ok(());
            } else if let Some(tls) = &config.tls {
                stream
                    .write_all(b"220 2.0.0 Ready to start TLS\r\n")
                    .await?;
                stream.flush().await?;
                let handshake = tls.acceptor.accept(stream.into_inner());
                let encrypted = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, handshake)
                    .await
                    .context("the TLS handshake took too long")?
                    .context("the TLS handshake failed")?;
                stream = BufReader::new(Box::new(encrypted));
                is_encrypted = true;
                // Nothing that was said before counts any more (RFC 3207, 4.2).
                mail_from = None;
                rcpt_to.clear();
                stop_asking(&mut asking).await;
                continue;
            }
        } else if upper.starts_with("MAIL FROM:") {
            mail_from = None;
            rcpt_to.clear();
            stop_asking(&mut asking).await;
            if !is_encrypted && config.tls.as_ref().is_some_and(|tls| tls.required) {
                stream
                    .write_all(b"530 5.7.0 Must issue a STARTTLS command first\r\n")
                    .await?;
            } else if announced_size(&upper)
                .is_some_and(|size| size > MAX_SMTP_MESSAGE_BYTES as u64)
            {
                // Before the sender transfers all of it for nothing.
                stream
                    .write_all(b"552 5.3.4 Message exceeds the maximum size\r\n")
                    .await?;
            } else {
                mail_from = Some(extract_envelope_addr(&trimmed[10..]));
                stream.write_all(b"250 2.1.0 Sender OK\r\n").await?;
            }
        } else if upper.starts_with("RCPT TO:") {
            let addr = extract_envelope_addr(&trimmed[8..]);
            let reply: &[u8] = if rcpt_to.len() >= MAX_SMTP_RECIPIENTS {
                b"452 4.5.3 Too many recipients\r\n"
            } else if !recipient_allowed(&config, &addr) {
                b"550 5.7.1 Relaying to this recipient domain is not permitted\r\n"
            } else if let Some(sender) = &mail_from {
                let answer = match &config.upstream {
                    Some(upstream) => {
                        ask_about_recipient(&mut asking, upstream, sender, &addr).await
                    }
                    // Refused when the message arrives, with the reason.
                    None => Ok(()),
                };
                match answer {
                    Ok(()) => {
                        rcpt_to.push(addr);
                        b"250 2.1.5 Recipient OK\r\n"
                    }
                    Err(err) => match err.downcast_ref::<SmtpRefusal>() {
                        Some(refusal) if refusal.is_final() && refusal.stage == "MAIL FROM" => {
                            b"550 5.7.1 The mail server does not accept mail from this sender\r\n"
                        }
                        Some(refusal) if refusal.is_final() => {
                            b"550 5.1.1 The mail server does not accept mail for this recipient\r\n"
                        }
                        _ => {
                            warn!(
                                error = format!("{err:#}"),
                                "could not check a recipient with the mail server"
                            );
                            b"451 4.4.1 The mail server cannot take mail for this recipient now\r\n"
                        }
                    },
                }
            } else {
                b"503 5.5.1 Need MAIL command first\r\n"
            };
            stream.write_all(reply).await?;
        } else if upper == "RSET" {
            mail_from = None;
            rcpt_to.clear();
            stop_asking(&mut asking).await;
            stream.write_all(b"250 2.0.0 Reset OK\r\n").await?;
        } else if upper == "NOOP" {
            stream.write_all(b"250 2.0.0 OK\r\n").await?;
        } else if upper == "QUIT" {
            stream.write_all(b"221 2.0.0 Bye\r\n").await?;
            stream.flush().await?;
            return Ok(());
        } else if upper == "DATA" {
            let Some(sender) = mail_from.clone() else {
                stream
                    .write_all(b"503 5.5.1 Need MAIL command first\r\n")
                    .await?;
                stream.flush().await?;
                continue;
            };
            if rcpt_to.is_empty() {
                stream
                    .write_all(b"503 5.5.1 Need RCPT command first\r\n")
                    .await?;
                stream.flush().await?;
                continue;
            }
            stop_asking(&mut asking).await;
            stream
                .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                .await?;
            stream.flush().await?;

            let mut raw_msg = Vec::new();
            let mut oversized = false;
            let started = Instant::now();
            loop {
                if started.elapsed() > SMTP_MESSAGE_TIMEOUT {
                    bail!("the message took too long to arrive");
                }
                let data_line = read_line_bounded(&mut stream, MAX_SMTP_MESSAGE_BYTES + 2).await?;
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
                    stream
                        .write_all(b"550 5.5.2 Bare <LF> is not permitted in message data\r\n")
                        .await?;
                    stream.flush().await?;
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
                stream
                    .write_all(b"552 5.3.4 Message exceeds maximum permitted size\r\n")
                    .await?;
                stream.flush().await?;
                mail_from = None;
                rcpt_to.clear();
                continue;
            }

            idle_commands = 0;
            metrics.messages_total.fetch_add(1, Ordering::Relaxed);
            if hops(&raw_msg) > MAX_HOPS {
                metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                warn!(peer = %peer, "a message is going in circles; does the mail server send it back to Gantry?");
                stream
                    .write_all(b"554 5.4.6 Too many hops, the message is going in circles\r\n")
                    .await?;
                stream.flush().await?;
                mail_from = None;
                rcpt_to.clear();
                continue;
            }
            let trace = format!(
                "Received: from {client_name} ([{peer}])\r\n\tby gantry.local with {protocol}; {}\r\n",
                Utc::now().to_rfc2822()
            );
            match process_and_relay_message(&engine, &config, &sender, &rcpt_to, &trace, &raw_msg)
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
                    stream.write_all(msg.as_bytes()).await?;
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
                    stream.write_all(msg.as_bytes()).await?;
                }
                Err(err) => {
                    metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                    warn!(error = format!("{err:#}"), "SMTP gateway processing error");
                    // Pass a permanent upstream refusal on as permanent, so the sender gets a
                    // bounce now instead of retrying for days.
                    let reply: &[u8] = match err.downcast_ref::<SmtpRefusal>() {
                        Some(refusal) if refusal.is_final() => {
                            b"554 5.0.0 Message permanently refused by the downstream mail server\r\n"
                        }
                        _ => {
                            b"451 4.3.0 Temporary local error in Gantry Email Gateway (fail closed)\r\n"
                        }
                    };
                    stream.write_all(reply).await?;
                }
            }
            mail_from = None;
            rcpt_to.clear();
        } else {
            stream
                .write_all(b"500 5.5.2 Command not recognized\r\n")
                .await?;
        }
        stream.flush().await?;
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

/// `name` with the extension of `rebuilt`, or `None` if rebuilding kept the extension.
pub(crate) fn with_extension_of(name: &str, rebuilt: &str) -> Option<String> {
    let (_, extension) = rebuilt.rsplit_once('.')?;
    let (stem, current) = name.rsplit_once('.')?;
    (!current.eq_ignore_ascii_case(extension)).then(|| format!("{stem}.{extension}"))
}

async fn process_and_relay_message(
    engine: &GantryEngine,
    config: &SmtpGatewayConfig,
    sender: &str,
    recipients: &[String],
    trace: &str,
    raw_msg: &[u8],
) -> Result<MessageOutcome> {
    let storage = engine.storage();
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
        .with_context(|| {
            format!(
                "SMTP Gatekeeper profile '{}' does not exist",
                config.gatekeeper_profile
            )
        })?;
    let cdr_policy = policies::cdr_policy(&storage.db, &profile.cdr_policy_name)?;
    let dlp_policy = policies::dlp_policy(&storage.db, &profile.dlp_policy_name)?;

    let target_cls = if config.target_classification.trim().is_empty() {
        storage.markings.unrestricted().to_string()
    } else {
        storage
            .markings
            .normalize_classification(&config.target_classification, true)
            .unwrap_or_else(|_| storage.markings.unrestricted().to_string())
    };
    // Nobody declares a classification for an email, so there is none that its marking can exceed.
    let any_cls = storage.markings.restricted().to_string();

    // 1. Inspect the headers and message text for protective markings, dirty words, and caveats.
    //    Attachments are inspected in step 2, once any that are encrypted have been opened.
    let eml_report = inspect_email_text_markings(
        raw_msg,
        &any_cls,
        &target_cls,
        &dir_policy,
        &storage.markings,
    );
    let message_cls = eml_report
        .highest_detected_marking
        .as_deref()
        .and_then(|m| storage.markings.normalize_classification(m, true).ok())
        .unwrap_or_else(|| storage.markings.unrestricted().to_string());
    if !eml_report.hold_reasons.is_empty() || eml_report.block_recommended {
        let mut reasons = Vec::new();
        let mut details = Vec::new();
        apply_content_reasons(&mut reasons, &mut details, None, &eml_report);
        if reasons.is_empty() {
            reasons.push(QuarantineReason::ManualHold);
        }
        let summary = details
            .first()
            .cloned()
            .unwrap_or_else(|| "Email marking/policy violation".to_string());
        let qid = quarantine_smtp_message(
            storage,
            sender,
            recipients,
            "message.eml",
            raw_msg,
            &dir_policy,
            &profile,
            &message_cls,
            &target_cls,
            eml_report.highest_detected_marking.clone(),
            reasons,
            details,
            eml_report.block_recommended,
            Value::Null,
        )
        .await?;
        return Ok(MessageOutcome::Quarantined {
            quarantine_id: qid,
            summary,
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
                &message_cls,
                &target_cls,
                None,
                vec![QuarantineReason::CdrDisallowed],
                vec![summary.clone()],
                false,
                Value::Null,
            )
            .await?;
            return Ok(MessageOutcome::Quarantined {
                quarantine_id: qid,
                summary,
            });
        }
    };
    let mut attachments_scanned = 0usize;
    let mut any_sanitised = false;
    let mut replacements: std::collections::BTreeMap<usize, LeafReplacement> =
        std::collections::BTreeMap::new();
    let mut scanned: Vec<(String, String, ReleaseScan)> = Vec::new();
    let mut names_of_files: HashSet<String> = HashSet::new();
    let mut cleaned: HashMap<String, String> = HashMap::new();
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
        let mut att_report = {
            let (bytes, name) = (eff_bytes.clone(), att_name.clone());
            let (declared, target) = (any_cls.clone(), target_cls.clone());
            let (policy, markings) = (dir_policy.clone(), storage.markings.clone());
            tokio::task::spawn_blocking(move || {
                inspect_file_markings_and_keywords(
                    &bytes, &name, &declared, &target, &policy, &markings,
                )
            })
            .await
            .context("SMTP attachment marking inspection task failed")?
        };

        // Mail clients open every part, so message text is scanned too. A locked attachment holds the
        // message below, and scanning it would find nothing.
        let sha = hex::encode(Sha256::digest(&eff_bytes));
        // The name matters too, because the badlist can hold file names.
        let known = scanned
            .iter()
            .find(|(hash, name, _)| *hash == sha && *name == att_name);
        let scan = match known {
            Some((_, _, scan)) => scan.clone(),
            None if dec_err.is_some() => {
                ReleaseScan::not_run(format!("'{att_name}' is locked and was not scanned"))
            }
            None => {
                let scan = scan_part(engine, &att_name, eff_bytes.clone(), &message_cls).await;
                scanned.push((sha, att_name.clone(), scan.clone()));
                scan
            }
        };
        if scan.retryable {
            bail!("malware scan unavailable: {:?}", scan.hold_reason);
        }
        let threat = scan_verdict(&scan, &att_name, &profile);
        let threat_score = scan.score;

        let cdr_sandbox = config.cdr_sandbox;
        let mut gk_eval = if cdr_sandbox {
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

        scan.enforce(&mut gk_eval.decision);
        if let Some(rebuilt) = gk_eval
            .output_bytes
            .clone()
            .filter(|rebuilt| *rebuilt != eff_bytes)
        {
            let name = att_name.clone();
            let (declared, target) = (any_cls.clone(), target_cls.clone());
            let (policy, markings) = (dir_policy.clone(), storage.markings.clone());
            att_report = tokio::task::spawn_blocking(move || {
                inspect_rebuilt_file(
                    &mut att_report,
                    &rebuilt,
                    &name,
                    &declared,
                    &target,
                    &policy,
                    &markings,
                );
                att_report
            })
            .await
            .context("SMTP attachment marking inspection task failed")?;
        }

        let blocked = dec_err.is_some()
            || leaf.conflicting_names
            || threat.is_some()
            || !att_report.hold_reasons.is_empty()
            || att_report.block_recommended
            || !gk_eval.decision.allowed;

        if blocked {
            let mut reasons = Vec::new();
            let mut details = Vec::new();
            // The Gatekeeper refuses a threat as well, but that is not a second problem.
            let only_threat = threat.is_some();
            if let Some((reason, detail)) = threat {
                reasons.push(reason);
                details.push(detail);
            }
            if leaf.conflicting_names {
                reasons.push(QuarantineReason::ManualHold);
                details.push(format!(
                    "Attachment '{att_name}' declares conflicting filenames"
                ));
            }
            apply_content_reasons(&mut reasons, &mut details, dec_err, &att_report);
            if !gk_eval.decision.allowed && !only_threat {
                reasons.push(QuarantineReason::CdrDisallowed);
                details.push(format!(
                    "Attachment '{}' rejected by Gatekeeper ({:?})",
                    att_name, gk_eval.decision.final_action
                ));
            }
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
                &message_cls,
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

        let original = hex::encode(Sha256::digest(&eff_bytes));
        let rebuilt = gk_eval.output_bytes.unwrap_or(eff_bytes);
        if !leaf.is_body_text {
            names_of_files.insert(att_name.clone());
            let now = hex::encode(Sha256::digest(&rebuilt));
            if now != original {
                note_copy(&storage.db, Some(&now), &original, &att_name, &rebuilt).await;
                cleaned.insert(original, now);
            }
        }
        any_sanitised |= gk_eval.decision.sanitized || rebuilt != att_bytes;
        if rebuilt != att_bytes {
            let renamed = gk_eval.cdr_report.filter(|_| !leaf.is_body_text);
            let renamed = renamed.and_then(|report| {
                let name = with_extension_of(&att_name, &report.sanitized_filename)?;
                Some((name, report.mime))
            });
            let replacement = LeafReplacement {
                bytes: rebuilt,
                renamed,
            };
            replacements.insert(idx, replacement);
        }
    }
    let body = replace_mime_leaves(raw_msg, &replacements)
        .map_err(|e| anyhow::anyhow!("failed rebuilding sanitised message: {e}"))?;
    let mut rebuilt_msg = format!(
        "{trace}X-Gantry-Gateway: scanned; outcome={}; attachments={attachments_scanned}\r\n",
        if any_sanitised { "sanitised" } else { "clean" }
    )
    .into_bytes();
    rebuilt_msg.extend_from_slice(&body);

    // 3. Forward rebuilt clean message to upstream SMTP relay (if configured).
    //    Without one, a `250` would tell the sender that mail we are about to drop was delivered.
    let upstream = config
        .upstream
        .as_ref()
        .context("no SMTP upstream is configured, so the message cannot be delivered")?;
    storage
        .db
        .ensure_audit_log_works()
        .context("the audit log cannot be written to, so no mail is delivered")?;
    forward_smtp_message(upstream, sender, recipients, &rebuilt_msg).await?;

    for (sha, name, scan) in &scanned {
        // The text of the mail itself is no file.
        if !names_of_files.contains(name) {
            continue;
        }
        let passage = Passage {
            at: Utc::now(),
            channel: "mail".to_string(),
            sha256: sha.clone(),
            clean_sha256: cleaned.get(sha).cloned(),
            name: name.clone(),
            sender: sender.to_string(),
            receiver: recipients.join(", "),
            classification: message_cls.clone(),
            transfer_id: None,
        };
        note_passage(&storage.db, passage, &scan.contents);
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
            "upstream": upstream.address(),
            "upstream_encrypted": upstream.is_encrypted(),
            "malware_scan": scanned
                .iter()
                .map(|(sha, name, scan)| {
                    json!({ "sha256": sha, "filename": name, "scan": scan.audit_summary() })
                })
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
    message_cls: &str,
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
        clean_filename: None,
        sha256: sha,
        clean_sha256: None,
        size: bytes.len() as u64,
        file_type: "email/attachment".to_string(),
        source_domain: format!("SMTP:{sender}"),
        target_domain: format!("SMTP:{}", recipients.join(",")),
        classification: message_cls.to_string(),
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

/// Forward a clean or rebuilt message to the mail server behind Gantry (Exchange or Postfix, say).
async fn forward_smtp_message(
    server: &MailServer,
    sender: &str,
    recipients: &[String],
    message: &[u8],
) -> Result<()> {
    let mut upstream = server.connect().await?;
    upstream.sender(sender).await?;
    for recipient in recipients {
        upstream.recipient(recipient).await?;
    }
    upstream.message(message).await?;
    upstream.quit().await;
    Ok(())
}

/// Ask the mail server whether it takes mail for `recipient`, keeping the conversation open in
/// `asking` for the next one.
///
/// A message can only be answered as a whole. If a recipient were refused after the others had been
/// accepted, nobody would get it, so the sender has to hear about each one when naming them.
async fn ask_about_recipient(
    asking: &mut Option<SmtpClient>,
    server: &MailServer,
    sender: &str,
    recipient: &str,
) -> Result<()> {
    let mut upstream = match asking.take() {
        Some(upstream) => upstream,
        None => {
            let mut upstream = server.connect().await?;
            upstream.sender(sender).await?;
            upstream
        }
    };
    let answer = upstream.recipient(recipient).await;
    let still_talking = match &answer {
        Ok(()) => true,
        Err(err) => err.is::<SmtpRefusal>(),
    };
    if still_talking {
        *asking = Some(upstream);
    }
    answer
}

async fn stop_asking(asking: &mut Option<SmtpClient>) {
    if let Some(upstream) = asking.take() {
        upstream.quit().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    use gantry_markings::{au_pspf_ism_config, ClassificationEngine};
    use gantry_services::{extract_mime_parts, ClamAvService, MimePart, MimePartKind};
    use tokio::sync::Mutex;

    async fn read_smtp_reply<R: AsyncBufReadExt + Unpin>(reader: &mut R) -> Result<(u16, String)> {
        let mut full = String::new();
        loop {
            let start = full.len();
            anyhow::ensure!(reader.read_line(&mut full).await? > 0, "closed");
            let line = &full[start..];
            if line.as_bytes().get(3) != Some(&b'-') {
                return Ok((line[..3].parse()?, full));
            }
        }
    }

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
                        if up.starts_with("RCPT TO:<GONE@") {
                            let _ = w
                                .write_all(b"550-5.1.1 No such\r\n550 5.1.1 user\r\n")
                                .await;
                        } else if up.starts_with("EHLO")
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
            upstream: Some(MailServer::plain(upstream_addr)),
            directional_policy: "external-exchange".to_string(),
            gatekeeper_profile: "email-gateway".to_string(),
            target_classification: "OFFICIAL".to_string(),
            cdr_sandbox: false,
            ..SmtpGatewayConfig::default()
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

    async fn gateway(upstream: Option<String>, domains: &[&str]) -> (String, tempfile::TempDir) {
        gateway_for(upstream, domains, "").await
    }

    async fn gateway_for(
        upstream: Option<String>,
        domains: &[&str],
        target: &str,
    ) -> (String, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let engine = test_engine(dir.path());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let cfg = SmtpGatewayConfig {
            upstream: upstream.map(MailServer::plain),
            target_classification: target.to_string(),
            cdr_sandbox: false,
            allowed_recipient_domains: domains.iter().map(|d| d.to_string()).collect(),
            ..SmtpGatewayConfig::default()
        };
        let metrics = Arc::new(SmtpGatewayMetrics::new());
        tokio::spawn(serve_smtp_gateway(
            listener,
            engine,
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

    async fn converse(addr: &str, steps: &[(&str, u16)]) {
        let (r, mut w) = TcpStream::connect(addr).await.unwrap().into_split();
        let mut reader = BufReader::new(r);
        read_smtp_reply(&mut reader).await.unwrap();
        for (command, expected) in steps {
            w.write_all(format!("{command}\r\n").as_bytes())
                .await
                .unwrap();
            let (code, reply) = read_smtp_reply(&mut reader).await.unwrap();
            assert_eq!(code, *expected, "{command}: {reply}");
        }
    }

    /// One person who has left must not cost everybody else the message.
    #[tokio::test]
    async fn a_message_that_is_too_large_is_refused_before_it_is_sent() {
        let (addr, _dir) = gateway(None, &[]).await;
        let steps = [
            ("EHLO test", 250),
            ("MAIL FROM:<a@example.org> SIZE=999999999", 552),
            ("RCPT TO:<b@example.org>", 503),
            ("MAIL FROM:<a@example.org> SIZE=2048 BODY=8BITMIME", 250),
            ("QUIT", 221),
        ];
        converse(&addr, &steps).await;
    }

    #[tokio::test]
    async fn marked_mail_goes_to_a_mail_system_that_may_have_it() {
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        for (target, marking, expected) in [
            ("", "OFFICIAL", Ok(())),
            (
                "",
                "OFFICIAL:Sensitive",
                Err("exceeds target domain classification 'OFFICIAL'"),
            ),
            ("PROTECTED", "OFFICIAL:Sensitive", Ok(())),
            ("PROTECTED", "PROTECTED", Ok(())),
            (
                "PROTECTED",
                "SECRET",
                Err("exceeds target domain classification 'PROTECTED'"),
            ),
            ("PROTECTED", "PROTECTED, CAVEAT=RI:AUSTEO", Err("AUSTEO")),
        ] {
            let (addr, dir) = gateway_for(Some(upstream.clone()), &[], target).await;
            let text = marking.split(',').next().unwrap();
            let note = STANDARD.encode(format!("{text}\nMinutes of the meeting"));
            let mail = format!(
                "X-Protective-Marking: VER=2018.4, NS=gov.au, SEC={marking}, ORIGIN=a@x.test\r\n{HEAD}\
                 Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n\r\nHello\r\n--B\r\n\
                 Content-Type: text/plain; name=note.txt\r\nContent-Transfer-Encoding: base64\r\n\r\n\
                 {note}\r\n--B--"
            );
            let reply = send_raw_smtp(&addr, "a@x.test", "b@y.test", &mail).await;
            let arrived = delivered.lock().await.pop();
            match expected {
                Ok(()) => {
                    assert!(reply.starts_with("250 "), "{target} {marking}: {reply}");
                    assert!(arrived.is_some());
                }
                Err(why) => {
                    assert!(
                        reply.starts_with("550 5.7.1"),
                        "{target} {marking}: {reply}"
                    );
                    assert!(reply.contains(why), "{target} {marking}: {reply}");
                    assert!(arrived.is_none());
                    let store =
                        gantry_store::Datastore::open(dir.path().join("gantry.db")).unwrap();
                    let held = store.list_quarantine_items(None, 10).unwrap().remove(0);
                    let markings = ClassificationEngine::new(au_pspf_ism_config()).unwrap();
                    let marked = markings.normalize_classification(text, true).unwrap();
                    assert_eq!(held.classification, marked);
                }
            }
        }
    }

    #[tokio::test]
    async fn mail_that_goes_in_circles_is_refused() {
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let (addr, _dir) = gateway(Some(upstream), &[]).await;
        for (hops, expected) in [(50, "250 "), (51, "554 5.4.6")] {
            let trace = "Received: from a by b; Thu, 1 Jan 2026 00:00:00 +0000\r\n".repeat(hops);
            // What the text says does not count.
            let message = format!("{trace}{HEAD}\r\nReceived: yes\r\n");
            let reply = send_raw_smtp(&addr, "a@x.test", "b@y.test", &message).await;
            assert!(reply.starts_with(expected), "{hops}: {reply}");
        }
        assert_eq!(delivered.lock().await.len(), 1);
        assert_eq!(announced_name(" ex.test\r\nX: (a) "), "ex.testX:a");
        assert_eq!(announced_name(" ()"), "unknown");
    }

    #[tokio::test]
    async fn a_refused_recipient_does_not_stop_the_others_from_getting_the_message() {
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let (addr, _dir) = gateway(Some(upstream), &[]).await;
        let message = format!("{HEAD}\r\nhello\r\n.");
        converse(
            &addr,
            &[
                ("EHLO test", 250),
                ("RCPT TO:<early@agency.test>", 503),
                ("MAIL FROM:<a@x.test>", 250),
                ("RCPT TO:<gone@agency.test>", 550),
                ("RCPT TO:<jo@agency.test>", 250),
                ("RCPT TO:<gone@agency.test>", 550),
                ("RCPT TO:<sam@agency.test>", 250),
                ("DATA", 354),
                (&message, 250),
            ],
        )
        .await;
        assert_eq!(delivered.lock().await.len(), 1);

        // A mail server that is down is a reason to try later, not to give up.
        let (addr, _dir) = gateway(Some("127.0.0.1:1".to_string()), &[]).await;
        converse(
            &addr,
            &[
                ("MAIL FROM:<a@x.test>", 250),
                ("RCPT TO:<jo@agency.test>", 451),
            ],
        )
        .await;
    }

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
            upstream: Some(MailServer::plain(upstream)),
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

        // What went out is remembered, in case it turns out to be malicious. The text of a mail is not.
        let hash = hex::encode(Sha256::digest("<html><body><p>Figures</p></body></html>"));
        let (passages, times) = engine.db().passages_of(&hash, 10).unwrap();
        assert_eq!((times, engine.db().passages_on_record().unwrap().0), (1, 1));
        let passage = &passages[0];
        assert_eq!(
            (passage.channel.as_str(), passage.name.as_str()),
            ("mail", "figures.html")
        );
        assert_eq!(passage.receiver, "a@agency.gov.au");

        // Unnamed, and inside a nested multipart.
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

        // Nor is mail delivered while the audit log cannot be written to. The message that finds
        // this out has gone already.
        let disk = rusqlite::Connection::open(dir.path().join("gantry.db")).unwrap();
        disk.execute_batch(
            "CREATE TRIGGER full BEFORE INSERT ON audit_log
             BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END;",
        )
        .unwrap();
        let _ = engine
            .db()
            .append_audit_log("jo", "test", "", "success", json!({}));
        let reply = send(clean.clone()).await;
        assert!(reply.starts_with("451 "), "{reply}");
        assert_eq!(delivered.lock().await.len(), 1);
        disk.execute_batch("DROP TRIGGER full").unwrap();
        let reply = send(clean.clone()).await;
        assert!(reply.starts_with("250 "), "{reply}");
        assert_eq!(delivered.lock().await.len(), 2);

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
        assert_eq!(delivered.lock().await.len(), 3);

        // The second of two identical attachments has a name that is on the badlist.
        let now = Utc::now();
        let entry = serde_json::from_value(json!({
            "id": "bad-name", "type": "tag",
            "tag": { "type": "file.name.extracted", "value": "bad.html" },
            "classification": engine.markings().unrestricted(), "added": now, "updated": now,
        }))
        .unwrap();
        engine.db().put_badlist(&entry).unwrap();
        let attachment = |name: &str| {
            format!(
                "--OUT\r\nContent-Type: text/html; name=\"{name}\"\r\n\
                 Content-Transfer-Encoding: base64\r\n\r\n{page}"
            )
        };
        let twins = format!("{}\r\n{}", attachment("good.html"), attachment("bad.html"));
        let reply = send(mixed_email(&twins)).await;
        assert!(reply.starts_with("550 5.7.1"), "{reply}");
    }

    #[tokio::test]
    async fn attachments_are_rebuilt_wherever_they_sit_and_the_rest_is_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let engine = test_engine(dir.path());
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let config = SmtpGatewayConfig {
            upstream: Some(MailServer::plain(upstream)),
            target_classification: "OFFICIAL".to_string(),
            cdr_sandbox: false,
            ..Default::default()
        };
        tokio::spawn(serve_smtp_gateway(
            listener,
            engine,
            Arc::new(SmtpGatewayMetrics::new()),
            config,
            std::future::pending(),
        ));

        let page = "<html><body><p>Figures</p><script>alert(1)</script></body></html>";
        let b64 = STANDARD.encode(page);
        let base64_page = format!("Content-Transfer-Encoding: base64\r\n\r\n{b64}");
        let html = "Content-Type: text/html; name=\"figures.html\"\r\n";
        let cases = [
            (
                "one multipart deeper",
                mixed_email(&format!(
                    "--OUT\r\nContent-Type: multipart/related; boundary=\"IN\"\r\n\r\n\
                     --IN\r\n{html}{base64_page}\r\n--IN--"
                )),
            ),
            (
                "no name",
                mixed_email(&format!(
                    "--OUT\r\nContent-Type: application/octet-stream\r\n{base64_page}"
                )),
            ),
            (
                "only an international name",
                mixed_email(&format!(
                    "--OUT\r\nContent-Type: text/html\r\n\
                     Content-Disposition: attachment; filename*=UTF-8''r%C3%A9sum%C3%A9.html\r\n\
                     {base64_page}"
                )),
            ),
            (
                "quoted-printable",
                mixed_email(&format!(
                    "--OUT\r\n{html}Content-Transfer-Encoding: quoted-printable\r\n\r\n{}",
                    page.replace("<script>", "<scr=\r\nipt>")
                )),
            ),
            (
                "inside a forwarded message",
                mixed_email(&format!(
                    "--OUT\r\nContent-Type: message/rfc822\r\n\r\n\
                     From: x@external.example\r\nSubject: original\r\n\
                     Content-Type: multipart/mixed; boundary=\"FWD\"\r\n\r\n\
                     --FWD\r\n{html}{base64_page}\r\n--FWD--"
                )),
            ),
            (
                "the whole message",
                format!("From: p@external.example\r\nSubject: x\r\n{html}{base64_page}"),
            ),
        ];
        for (case, eml) in cases {
            let before = extract_mime_parts(eml.as_bytes()).unwrap();
            let decoded = |parts: &[MimePart]| {
                parts
                    .iter()
                    .filter(|p| p.kind != MimePartKind::Message)
                    .map(|p| String::from_utf8_lossy(&p.bytes).into_owned())
                    .collect::<Vec<_>>()
            };
            assert!(
                decoded(&before).iter().any(|t| t.contains("<script")),
                "{case}"
            );

            let reply = send_raw_smtp(&addr, "p@external.example", "a@agency.gov.au", &eml).await;
            assert!(reply.starts_with("250 "), "{case}: {reply}");
            let message = delivered.lock().await.pop().unwrap();
            assert!(
                message.contains("outcome=sanitised; attachments=1"),
                "{case}: {message}"
            );
            assert!(!message.contains(&b64), "{case}: {message}");
            let after = decoded(&extract_mime_parts(message.as_bytes()).unwrap());
            assert_eq!(after.len(), decoded(&before).len(), "{case}");
            assert!(
                after.iter().any(|t| t.contains("Figures")),
                "{case}: {after:?}"
            );
            assert!(
                after.iter().all(|t| !t.contains("<script")),
                "{case}: {after:?}"
            );
        }

        // With nothing to rebuild, the message arrives exactly as it was sent.
        let clean = mixed_email(
            "--OUT\r\nContent-Type: text/html\r\nContent-Transfer-Encoding: quoted-printable\r\n\
             \r\n<p>caf=C3=A9</p>",
        );
        let reply = send_raw_smtp(&addr, "p@external.example", "a@agency.gov.au", &clean).await;
        assert!(reply.starts_with("250 "), "{reply}");
        let message = delivered.lock().await.pop().unwrap();
        let (stamps, rest) = message.split_once("attachments=0\r\n").unwrap();
        assert!(
            stamps.starts_with(
                "Received: from client.test ([127.0.0.1])\r\n\tby gantry.local with ESMTP; "
            ),
            "{stamps}"
        );
        assert!(stamps.ends_with("\r\nX-Gantry-Gateway: scanned; outcome=clean; "));
        assert_eq!(rest.trim_end(), clean);
    }

    #[tokio::test]
    async fn encoded_markings_are_held_and_locked_attachments_are_still_opened() {
        use std::io::Write as _;

        let dir = tempfile::tempdir().unwrap();
        let engine = test_engine(dir.path());
        let mut policy = DirectionalPolicy::preset_external_exchange();
        policy.dirty_words = vec!["Project Falcon".to_string()];
        policy.decryption_passwords = vec!["Canberra2026!".to_string()];
        engine.db().put_directional_policy(&policy).unwrap();
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let config = SmtpGatewayConfig {
            upstream: Some(MailServer::plain(upstream)),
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

        let encoded = |subject: &str, body: &str| {
            format!(
                "From: a@external.example\r\nSubject: {subject}\r\n\
                 Content-Transfer-Encoding: base64\r\n\r\n{}",
                STANDARD.encode(body)
            )
        };
        for (eml, reason) in [
            (
                encoded("x", "PROTECTED\r\n\r\nBrief"),
                QuarantineReason::MarkingMismatch,
            ),
            (
                encoded("=?utf-8?Q?Caf=C3=A9_=5BSEC=3DPROTECTED=5D?=", "Hello"),
                QuarantineReason::MarkingMismatch,
            ),
            (
                encoded("x", "Notes on project falcon"),
                QuarantineReason::DirtyWordMatch,
            ),
        ] {
            let reply = send_raw_smtp(&addr, "a@external.example", "b@agency.gov.au", &eml).await;
            assert!(reply.starts_with("550 5.7.1"), "{reply}");
            let id = reply
                .split("id=")
                .nth(1)
                .unwrap()
                .split(')')
                .next()
                .unwrap();
            let held = engine.db().get_quarantine_item(id).unwrap().unwrap();
            assert_eq!(held.reasons, [reason], "{:?}", held.reason_details);
        }
        assert!(delivered.lock().await.is_empty());

        // The policy knows this archive's password, so it is opened rather than held as unreadable.
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let locked = zip::write::SimpleFileOptions::default()
            .with_aes_encryption(zip::AesMode::Aes256, "Canberra2026!");
        zip.start_file("page.html", locked).unwrap();
        zip.write_all(b"<html><body><p>Figures</p></body></html>")
            .unwrap();
        let archive = STANDARD.encode(zip.finish().unwrap().into_inner());
        let eml = mixed_email(&format!(
            "--OUT\r\nContent-Type: application/zip; name=\"figures.zip\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{archive}"
        ));
        let reply = send_raw_smtp(&addr, "a@external.example", "b@agency.gov.au", &eml).await;
        assert!(reply.starts_with("250 "), "{reply}");
    }

    #[tokio::test]
    async fn mail_is_checked_with_the_policies_that_the_profile_names() {
        let dir = tempfile::tempdir().unwrap();
        let engine = test_engine(dir.path());
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let config = SmtpGatewayConfig {
            upstream: Some(MailServer::plain(upstream)),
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
        let attachment = STANDARD.encode("Contact: jo.citizen@example.org, 0412 345 678\n");
        let eml = mixed_email(&format!(
            "--OUT\r\nContent-Type: text/plain; name=\"contacts.txt\"\r\n\
             Content-Disposition: attachment; filename=\"contacts.txt\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{attachment}"
        ));
        let send = || send_raw_smtp(&addr, "a@external.example", "b@agency.gov.au", &eml);
        let mut profile = GatekeeperProfile::preset_email_gateway();

        // The default policy allows personal information. The strict one looks for it.
        engine.db().put_gatekeeper_profile(&profile).unwrap();
        assert!(send().await.starts_with("250 "));
        profile.dlp_policy_name = "strict".to_string();
        engine.db().put_gatekeeper_profile(&profile).unwrap();
        let reply = send().await;
        assert!(reply.starts_with("550 5.7.1"), "{reply}");

        // A policy that does not exist is a fault here, so the sender's server tries again later.
        for (dlp, cdr) in [("missing", "default"), ("default", "missing")] {
            profile.dlp_policy_name = dlp.to_string();
            profile.cdr_policy_name = cdr.to_string();
            engine.db().put_gatekeeper_profile(&profile).unwrap();
            let reply = send().await;
            assert!(reply.starts_with("451 "), "{reply}");
        }
        assert_eq!(delivered.lock().await.len(), 1);
    }

    #[test]
    fn rebuilt_attachments_take_their_new_extension() {
        let renamed = with_extension_of("Q3 plan.docm", "Q3_plan.docx");
        assert_eq!(renamed.as_deref(), Some("Q3 plan.docx"));
        assert_eq!(with_extension_of("a.PDF", "a.pdf"), None);
        assert_eq!(with_extension_of("README", "README"), None);
    }
}
