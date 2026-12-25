//! Transfer status notifications (webhook & SMTP email) and actionable remediation steps
//! for submitters and approvers across the cross-domain transfer lifecycle
//! (`received`, `held`, `rejected`, `released`, `failed`).

use std::path::Path;
use std::sync::OnceLock;

use base64::Engine as _;
use chrono::{DateTime, Utc};
use gantry_markings::{au_pspf_ism_config, ClassificationEngine};
use gantry_models::QuarantineReason;
use gantry_services::settings;
use serde::{Deserialize, Serialize};

use crate::directional::{deliver_status_callback, validate_callback_url};
use crate::smtp_client::MailServer;

/// Lifecycle notification stage for a transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferNotificationEvent {
    Received,
    Held,
    Rejected,
    Released,
    Failed,
}

impl TransferNotificationEvent {
    pub fn as_str(&self) -> &'static str {
        match self {
            TransferNotificationEvent::Received => "transfer.received",
            TransferNotificationEvent::Held => "transfer.held",
            TransferNotificationEvent::Rejected => "transfer.rejected",
            TransferNotificationEvent::Released => "transfer.released",
            TransferNotificationEvent::Failed => "transfer.failed",
        }
    }
}

/// Structured status notification payload sent to webhooks, email recipients, and the status API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferNotificationPayload {
    pub event: String,
    pub transfer_id: String,
    pub filename: String,
    pub status: String,
    pub submitter: String,
    pub source_domain: String,
    pub target_domain: String,
    pub classification: String,
    pub target_classification: String,
    pub summary: String,
    pub reasons: Vec<String>,
    pub remediation_steps: Vec<String>,
    pub timestamp: DateTime<Utc>,
}

/// Map structured `QuarantineReason` values into clear, non-jargon remediation instructions
/// for submitters and approvers.
pub fn remediation_steps_for_reasons(reasons: &[QuarantineReason]) -> Vec<String> {
    let mut steps = Vec::new();
    for reason in reasons {
        let step = match reason {
            QuarantineReason::HighToLowRelease => {
                "Transfer moves from a higher classification to a lower domain. A second authorised reviewer (not the submitter) must approve release in the Quarantine queue."
            }
            QuarantineReason::MarkingMismatch => {
                "An embedded protective marking inside the file exceeds the declared or target classification. Verify the document banner/headers/footers, re-classify accurately, or obtain formal declassification review."
            }
            QuarantineReason::MipLabelMismatch => {
                "The Microsoft Purview (MIP) sensitivity label on this file exceeds the target domain limit. Re-label the document in Microsoft 365 if appropriate or route to the matching domain."
            }
            QuarantineReason::RmsProtected => {
                "This file is encrypted with Microsoft Purview RMS / Information Rights Management and cannot be inspected. Remove RMS protection or export an unprotected copy before re-submitting."
            }
            QuarantineReason::DirtyWordMatch => {
                "One or more policy-restricted keywords were detected in the file text. Remove restricted references or request an authorised policy exception review."
            }
            QuarantineReason::CaveatBlocked => {
                "A restricted handling caveat (such as AUSTEO, AGAO, or REL) was detected. Remove caveat-restricted material or obtain formal release authority before cross-domain transfer."
            }
            QuarantineReason::EncryptedArchive => {
                "The archive or PDF is password-encrypted and could not be decrypted. Re-submit with the decryption password via the controlled prompt or upload an unencrypted copy."
            }
            QuarantineReason::DlpViolation => {
                "Sensitive personal or secret data (such as TFN, ABN, Medicare number, or credentials) was detected. Redact the sensitive fields or use a policy profile that permits controlled redaction."
            }
            QuarantineReason::CdrDisallowed => {
                "Deep CDR could not safely rebuild this file (corrupt structure, unsupported format, or prohibited active content). Re-export the document cleanly from its source application (e.g. Print to PDF / Save As DOCX) and re-submit."
            }
            QuarantineReason::ThreatScoreExceeded => {
                "Malware or high-risk active indicators exceeded the policy threshold. Do not retry unchanged; escalate to the Security Operations team for review."
            }
            QuarantineReason::UnsupportedFileType => {
                "This file format is not permitted on the selected transfer channel. Convert the content to an approved business format (PDF, DOCX, XLSX, CSV, PNG/JPEG) and re-submit."
            }
            QuarantineReason::TypeMismatch => {
                "The file extension does not match its true binary content (disguised file). Rename with the accurate extension or regenerate the file from a trusted source."
            }
            QuarantineReason::CveGateBlocked => {
                "The software archive or manifest contains known vulnerable dependencies exceeding policy limits. Upgrade affected packages and rebuild before transfer."
            }
            QuarantineReason::DirectionalBlocked => {
                "The selected cross-domain policy prohibits transfers in this direction (e.g. one-way low-to-high diode). Submit under an approved bidirectional policy with dual-person review."
            }
            QuarantineReason::StructuredDataInvalid => {
                "The XML, JSON, or CSV payload failed structured schema validation (disallowed element, missing field, or size limit). Fix schema errors and re-submit."
            }
            QuarantineReason::ManualHold => {
                "Held for routine human approval. An authorised reviewer will inspect and release or reject this transfer."
            }
        };
        if !steps.iter().any(|s: &String| s == step) {
            steps.push(step.to_string());
        }
    }
    if steps.is_empty() {
        steps.push("No remediation required; transfer passed all automated checks.".to_string());
    }
    steps
}

/// Send a transfer notification to the operator's webhook (`GANTRY_NOTIFY_WEBHOOK_URL`) and to the
/// submitter by email (`GANTRY_NOTIFY_SMTP_ADDR`). It names the file and its markings, so it must
/// not go to a submitter's `callback_url`.
pub fn spawn_transfer_notification(
    payload: TransferNotificationPayload,
    recipient_email: Option<String>,
    hmac_secret: Option<String>,
) {
    let webhook = std::env::var("GANTRY_NOTIFY_WEBHOOK_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| validate_callback_url(s).is_ok());
    let mail_server = notification_mail_server();
    let smtp_from = std::env::var("GANTRY_NOTIFY_SMTP_FROM")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "gantry-notifications@localhost".to_string());

    if webhook.is_none() && (mail_server.is_none() || recipient_email.is_none()) {
        return;
    }

    tokio::spawn(async move {
        let json_val = serde_json::to_value(&payload).unwrap_or_else(|_| serde_json::json!({}));
        if let Some(url) = webhook {
            if let Err(err) = deliver_status_callback(&url, hmac_secret.as_deref(), &json_val).await
            {
                tracing::warn!(error = %err, "transfer notification webhook delivery failed");
            }
        }
        if let (Some(server), Some(to_email)) = (mail_server, recipient_email) {
            let sent = match server {
                Ok(server) => {
                    send_smtp_notification(&server, &smtp_from, &to_email, &payload).await
                }
                Err(err) => Err(err),
            };
            if let Err(err) = sent {
                tracing::warn!(to = %to_email, error = format!("{err:#}"), "transfer notification email delivery failed");
            }
        }
    });
}

/// News for the people who look after Gantry.
#[derive(Debug, Clone)]
pub struct Notice {
    pub subject: String,
    /// Plain text. Its lines are kept.
    pub text: String,
    pub classification: String,
    /// The addresses of those who may see it.
    pub recipients: Vec<String>,
}

/// Send mails, and `event` to the operator's webhook, as far as they are set up.
pub fn spawn_notices(notices: Vec<Notice>, event: serde_json::Value, hmac_secret: Option<String>) {
    let webhook = settings::text(&["GANTRY_NOTIFY_WEBHOOK_URL"]);
    let webhook = webhook.filter(|url| validate_callback_url(url).is_ok());
    let server = notification_mail_server();
    let from = settings::text(&["GANTRY_NOTIFY_SMTP_FROM"]);
    let from = from.unwrap_or_else(|| "gantry-notifications@localhost".to_string());
    tokio::spawn(async move {
        if let Some(url) = webhook {
            let sent = deliver_status_callback(&url, hmac_secret.as_deref(), &event).await;
            if let Err(err) = sent {
                tracing::warn!(error = %err, "notification webhook delivery failed");
            }
        }
        let server = match server {
            Some(Ok(server)) => server,
            Some(Err(err)) => {
                return tracing::warn!(
                    error = format!("{err:#}"),
                    "cannot send notification emails"
                )
            }
            None => return,
        };
        for notice in &notices {
            for to in &notice.recipients {
                if let Err(err) = send_notice(&server, &from, to, notice).await {
                    tracing::warn!(to = %to, error = format!("{err:#}"), "notification email delivery failed");
                }
            }
        }
    });
}

async fn send_notice(
    server: &MailServer,
    from: &str,
    to: &str,
    notice: &Notice,
) -> anyhow::Result<()> {
    let (from, to) = (mailbox(from)?, mailbox(to)?);
    let text: String = notice
        .text
        .chars()
        .filter(|&c| c == '\n' || !c.is_control())
        .collect();
    let message = marked_message(from, to, &notice.subject, &text, &notice.classification);
    let mut client = server.connect().await?;
    client.sender(from).await?;
    client.recipient(to).await?;
    client.message(message.as_bytes()).await?;
    client.quit().await;
    Ok(())
}

/// The mail server from `GANTRY_NOTIFY_SMTP_ADDR`, encrypted with `GANTRY_NOTIFY_SMTP_TLS`.
fn notification_mail_server() -> Option<anyhow::Result<MailServer>> {
    let address = settings::text(&["GANTRY_NOTIFY_SMTP_ADDR"])?;
    if settings::switch("GANTRY_NOTIFY_SMTP_TLS") != Some(true) {
        return Some(Ok(MailServer::plain(address)));
    }
    let ca = settings::text(&["GANTRY_NOTIFY_SMTP_CA"]);
    Some(MailServer::encrypted_with(
        address,
        ca.as_ref().map(Path::new),
    ))
}

fn sanitize_smtp_single_line(raw: &str) -> String {
    raw.chars().filter(|c| !c.is_control()).take(512).collect()
}

/// `classification` as the Australian Government's Email Protective Marking Standard writes it, for
/// example `SEC=OFFICIAL:Sensitive, ACCESS=Personal-Privacy`. `None` if it is not one of its markings.
///
/// Receiving mail systems compare the text. With a space after the colon, for example, they take
/// the message to be OFFICIAL.
fn protective_marking(classification: &str) -> Option<String> {
    static ENGINE: OnceLock<ClassificationEngine> = OnceLock::new();
    let engine = ENGINE.get_or_init(|| {
        ClassificationEngine::new(au_pspf_ism_config()).expect("the built-in markings are valid")
    });
    // That engine also reads TLP markings, as the nearest government one.
    if classification
        .trim_start()
        .to_ascii_uppercase()
        .starts_with("TLP")
    {
        return None;
    }
    let parts = engine.parts(classification).ok()?;
    let level = match parts.level {
        100 => "OFFICIAL",
        110 => "OFFICIAL:Sensitive",
        120 => "PROTECTED",
        130 => "SECRET",
        140 => "TOP-SECRET",
        _ => return None,
    };
    let mut out = format!("SEC={level}");
    // The standard has the caveats before the information management markers.
    for (short_name, field) in [
        ("CAB", "CAVEAT=SH:CABINET"),
        ("NC", "CAVEAT=SH:NATIONAL-CABINET"),
        ("AUSTEO", "CAVEAT=RI:AUSTEO"),
        ("AGAO", "CAVEAT=RI:AGAO"),
        ("FVEY", "CAVEAT=RI:REL AUS/CAN/GBR/NZL/USA"),
        ("LP", "ACCESS=Legal-Privilege"),
        ("PP", "ACCESS=Personal-Privacy"),
    ] {
        if parts
            .required
            .iter()
            .chain(&parts.groups)
            .any(|p| p == short_name)
        {
            out.push_str(", ");
            out.push_str(field);
        }
    }
    Some(out)
}

/// Text for a header line: as it is if it is ASCII, or else in RFC 2047 encoded words.
fn header_text(text: &str) -> String {
    // An encoded word may have 75 characters, which leaves room for 45 bytes.
    const MAX_WORD_BYTES: usize = 45;
    if text.is_ascii() && !text.contains("=?") {
        return text.to_string();
    }
    let mut words = vec![String::new()];
    for c in text.chars() {
        if words
            .last()
            .is_some_and(|w| w.len() + c.len_utf8() > MAX_WORD_BYTES)
        {
            words.push(String::new());
        }
        words.last_mut().expect("never empty").push(c);
    }
    let encode = |word: &String| {
        let encoded = base64::engine::general_purpose::STANDARD.encode(word);
        format!("=?utf-8?B?{encoded}?=")
    };
    words.iter().map(encode).collect::<Vec<_>>().join("\r\n ")
}

/// The message about a transfer, ready to send: headers and body.
fn notification_message(from: &str, to: &str, payload: &TransferNotificationPayload) -> String {
    let line = |raw: &str| sanitize_smtp_single_line(raw);
    let status = line(&payload.status);
    let file = line(&payload.filename);
    let id = line(&payload.transfer_id);
    let marking = line(&payload.classification);
    let steps = payload
        .remediation_steps
        .iter()
        .enumerate()
        .map(|(i, s)| format!("  {}. {}", i + 1, line(s)))
        .collect::<Vec<_>>()
        .join("\n");
    let text = format!(
        "Transfer ID: {id}\n\
         File: {file}\n\
         Status: {status}\n\
         Route: {} ({marking}) -> {} ({})\n\
         Submitter: {}\n\
         Summary: {}\n\n\
         Next / Remediation Steps:\n{steps}",
        line(&payload.source_domain),
        line(&payload.target_domain),
        line(&payload.target_classification),
        line(&payload.submitter),
        line(&payload.summary),
    );
    let subject = format!("Transfer {status}: {file} ({id})");
    marked_message(from, to, &subject, &text, &payload.classification)
}

/// A message with its marking at the top, at the bottom, in the subject, and in a header.
fn marked_message(from: &str, to: &str, subject: &str, text: &str, classification: &str) -> String {
    let marking = sanitize_smtp_single_line(classification);
    let subject = sanitize_smtp_single_line(subject);
    let body = format!("{marking}\n\n{text}\n\n{marking}");
    let (encoding, body) = if body.is_ascii() && body.lines().all(|l| l.len() < 990) {
        ("7bit", body.replace('\n', "\r\n") + "\r\n")
    } else {
        let encoded = base64::engine::general_purpose::STANDARD.encode(body.replace('\n', "\r\n"));
        let mut lines = String::with_capacity(encoded.len() + encoded.len() / 38 + 2);
        for chunk in encoded.as_bytes().chunks(76) {
            lines.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
            lines.push_str("\r\n");
        }
        ("base64", lines)
    };

    let protective = protective_marking(classification);
    let shown = protective.as_deref().unwrap_or(&marking);
    let subject = header_text(&format!("[Gantry] {subject} [{shown}]"));
    let marking_header = protective.as_deref().map_or_else(String::new, |sec| {
        format!("X-Protective-Marking: VER=2018.4, NS=gov.au, {sec}, ORIGIN={from}\r\n")
    });
    let host = from
        .rsplit_once('@')
        .map_or("gantry.local", |(_, host)| host);
    format!(
        "From: {from}\r\n\
         To: {to}\r\n\
         Subject: {subject}\r\n\
         Date: {}\r\n\
         Message-ID: <{}@{host}>\r\n\
         Auto-Submitted: auto-generated\r\n\
         {marking_header}\
         MIME-Version: 1.0\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Content-Transfer-Encoding: {encoding}\r\n\r\n\
         {body}",
        Utc::now().to_rfc2822(),
        uuid::Uuid::new_v4().simple(),
    )
}

/// An address that can go between `<` and `>` in an SMTP command.
fn mailbox(raw: &str) -> anyhow::Result<&str> {
    let address = raw.trim();
    let usable = address.contains('@')
        && address.len() <= 254
        && !address
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '<' | '>'));
    anyhow::ensure!(
        usable,
        "'{}' is not an email address",
        address.escape_debug()
    );
    Ok(address)
}

/// Tell somebody about a transfer by email.
pub async fn send_smtp_notification(
    server: &MailServer,
    from_addr: &str,
    to_addr: &str,
    payload: &TransferNotificationPayload,
) -> anyhow::Result<()> {
    let from = mailbox(from_addr)?;
    let to = mailbox(to_addr)?;
    let mut client = server.connect().await?;
    client.sender(from).await?;
    client.recipient(to).await?;
    client
        .message(notification_message(from, to, payload).as_bytes())
        .await?;
    client.quit().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remediation_steps_cover_marking_mip_rms_dirty_words_and_encryption() {
        let steps = remediation_steps_for_reasons(&[
            QuarantineReason::MarkingMismatch,
            QuarantineReason::MipLabelMismatch,
            QuarantineReason::RmsProtected,
            QuarantineReason::DirtyWordMatch,
            QuarantineReason::CaveatBlocked,
            QuarantineReason::EncryptedArchive,
        ]);
        assert_eq!(steps.len(), 6);
        assert!(steps[0].contains("protective marking"));
        assert!(steps[1].contains("Microsoft Purview"));
        assert!(steps[2].contains("RMS"));
        assert!(steps[3].contains("keywords"));
        assert!(steps[4].contains("AUSTEO"));
        assert!(steps[5].contains("password"));
    }

    fn payload(filename: &str, classification: &str) -> TransferNotificationPayload {
        TransferNotificationPayload {
            event: "transfer.held".to_string(),
            transfer_id: "tx-1".to_string(),
            filename: filename.to_string(),
            status: "pending".to_string(),
            submitter: "jo".to_string(),
            source_domain: "high".to_string(),
            target_domain: "low".to_string(),
            classification: classification.to_string(),
            target_classification: "OFFICIAL".to_string(),
            summary: ".starts with a dot".to_string(),
            reasons: Vec::new(),
            remediation_steps: vec!["Wait.".to_string()],
            timestamp: Utc::now(),
        }
    }

    #[test]
    fn markings_are_written_as_the_email_standard_has_them() {
        for (classification, expected) in [
            ("OFFICIAL", "SEC=OFFICIAL"),
            ("OFFICIAL: Sensitive", "SEC=OFFICIAL:Sensitive"),
            (
                "OFFICIAL: Sensitive//PERSONAL PRIVACY",
                "SEC=OFFICIAL:Sensitive, ACCESS=Personal-Privacy",
            ),
            (
                "PROTECTED//LEGAL PRIVILEGE/CABINET",
                "SEC=PROTECTED, CAVEAT=SH:CABINET, ACCESS=Legal-Privilege",
            ),
            ("SECRET//AUSTEO", "SEC=SECRET, CAVEAT=RI:AUSTEO"),
            (
                "SECRET//REL FVEY",
                "SEC=SECRET, CAVEAT=RI:REL AUS/CAN/GBR/NZL/USA",
            ),
            ("TOP SECRET", "SEC=TOP-SECRET"),
        ] {
            assert_eq!(
                protective_marking(classification).as_deref(),
                Some(expected),
                "{classification}"
            );
        }
        for other in ["TLP:AMBER", "tlp:red", "COMPANY CONFIDENTIAL", ""] {
            assert_eq!(protective_marking(other), None, "{other}");
        }
    }

    #[test]
    fn the_message_is_valid_whatever_the_file_is_called() {
        let message = |file: &str, marking: &str| {
            notification_message(
                "gantry@agency.test",
                "jo@agency.test",
                &payload(file, marking),
            )
        };
        let plain = message("report.pdf", "OFFICIAL: Sensitive");
        assert!(plain.contains(
            "\r\nSubject: [Gantry] Transfer pending: report.pdf (tx-1) [SEC=OFFICIAL:Sensitive]\r\n"
        ));
        assert!(plain.contains(
            "\r\nX-Protective-Marking: VER=2018.4, NS=gov.au, SEC=OFFICIAL:Sensitive, ORIGIN=gantry@agency.test\r\n"
        ));
        assert!(plain.contains("\r\nMIME-Version: 1.0\r\n"));

        let name = "Résumé – 機密 plan\r\nBcc: x@example.org ".repeat(6);
        let encoded = message(&name, "TLP:AMBER");
        assert!(encoded.is_ascii());
        assert!(!encoded.contains("\r\nBcc:") && !encoded.contains("X-Protective-Marking"));
        let lines: Vec<&str> = encoded.split("\r\n").collect();
        assert!(lines.iter().all(|l| l.len() <= 78 + "Subject: ".len()));
        let (headers, _) = encoded.split_once("\r\n\r\n").unwrap();
        let shown = gantry_services::cdr::decode_encoded_words(&headers.replace("\r\n ", " "));
        assert!(
            shown.contains("Résumé – 機密 planBcc: x@example.org"),
            "{shown}"
        );
        assert!(shown.contains("[TLP:AMBER]"), "{shown}");

        assert!(mailbox("jo@agency.test").is_ok());
        for bad in ["jo", "jo@x> NOTIFY=NEVER", "jo@x\r\nDATA", "<jo@x>"] {
            assert!(mailbox(bad).is_err(), "{bad}");
        }
    }
}
