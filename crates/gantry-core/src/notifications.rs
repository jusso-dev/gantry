//! Transfer status notifications (webhook & SMTP email) and actionable remediation steps
//! for submitters and approvers across the cross-domain transfer lifecycle
//! (`received`, `held`, `rejected`, `released`, `failed`).

use chrono::{DateTime, Utc};
use gantry_models::QuarantineReason;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use crate::directional::{deliver_status_callback, validate_callback_url};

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

/// Dispatch transfer notification to configured webhook (`callback_url` and/or
/// `GANTRY_NOTIFY_WEBHOOK_URL`) and optional SMTP mail relay (`GANTRY_NOTIFY_SMTP_ADDR`).
pub fn spawn_transfer_notification(
    payload: TransferNotificationPayload,
    explicit_webhook: Option<String>,
    recipient_email: Option<String>,
    hmac_secret: Option<String>,
) {
    let env_webhook = std::env::var("GANTRY_NOTIFY_WEBHOOK_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let smtp_addr = std::env::var("GANTRY_NOTIFY_SMTP_ADDR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let smtp_from = std::env::var("GANTRY_NOTIFY_SMTP_FROM")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "gantry-notifications@localhost".to_string());

    let webhook_targets: Vec<String> = [explicit_webhook, env_webhook]
        .into_iter()
        .flatten()
        .filter(|u| validate_callback_url(u).is_ok())
        .collect();

    if webhook_targets.is_empty() && (smtp_addr.is_none() || recipient_email.is_none()) {
        return;
    }

    tokio::spawn(async move {
        let json_val = serde_json::to_value(&payload).unwrap_or_else(|_| serde_json::json!({}));
        for url in webhook_targets {
            if let Err(err) = deliver_status_callback(&url, hmac_secret.as_deref(), &json_val).await
            {
                tracing::warn!(url = %url, error = %err, "transfer notification webhook delivery failed");
            }
        }
        if let (Some(addr), Some(to_email)) = (smtp_addr, recipient_email) {
            if let Err(err) = send_smtp_notification(&addr, &smtp_from, &to_email, &payload).await {
                tracing::warn!(smtp = %addr, to = %to_email, error = %err, "transfer notification email delivery failed");
            }
        }
    });
}

async fn read_smtp_reply(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
) -> anyhow::Result<(u16, String)> {
    let mut last_line = String::new();
    loop {
        last_line.clear();
        let n = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            reader.read_line(&mut last_line),
        )
        .await
        .map_err(|_| anyhow::anyhow!("SMTP read timeout"))??;
        if n == 0 {
            anyhow::bail!("SMTP server closed connection unexpectedly");
        }
        let bytes = last_line.as_bytes();
        if bytes.len() >= 4 && bytes[3] == b'-' {
            continue;
        }
        break;
    }
    let code: u16 = last_line
        .get(..3)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    Ok((code, last_line))
}

/// Minimal pure-Rust async SMTP client (RFC 5321) for delivering transfer status notices
/// to submitters and approvers via an internal relay or Exchange Smart Host.
pub async fn send_smtp_notification(
    smtp_addr: &str,
    from_addr: &str,
    to_addr: &str,
    payload: &TransferNotificationPayload,
) -> anyhow::Result<()> {
    let stream = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        TcpStream::connect(smtp_addr),
    )
    .await
    .map_err(|_| anyhow::anyhow!("SMTP connect timeout to {smtp_addr}"))??;

    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    let (code, line) = read_smtp_reply(&mut reader).await?;
    if code >= 400 {
        anyhow::bail!("SMTP greeting rejected: {line}");
    }

    for cmd in [
        "EHLO gantry.local\r\n".to_string(),
        format!("MAIL FROM:<{}>\r\n", from_addr.replace(['\r', '\n'], "")),
        format!("RCPT TO:<{}>\r\n", to_addr.replace(['\r', '\n'], "")),
        "DATA\r\n".to_string(),
    ] {
        write_half.write_all(cmd.as_bytes()).await?;
        write_half.flush().await?;
        let (c, l) = read_smtp_reply(&mut reader).await?;
        if c >= 400 {
            anyhow::bail!("SMTP command rejected ({c}): {l}");
        }
    }

    let steps_text = payload
        .remediation_steps
        .iter()
        .enumerate()
        .map(|(i, s)| format!("  {}. {}", i + 1, s))
        .collect::<Vec<_>>()
        .join("\r\n");

    let msg = format!(
        "From: {from}\r\nTo: {to}\r\nSubject: [Gantry] Transfer {status}: {file} ({id})\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n\
         Transfer ID: {id}\r\n\
         File: {file}\r\n\
         Status: {status}\r\n\
         Route: {src_dom} ({src_cls}) -> {dst_dom} ({dst_cls})\r\n\
         Submitter: {sub}\r\n\
         Summary: {summary}\r\n\r\n\
         Next / Remediation Steps:\r\n{steps}\r\n.\r\n",
        from = from_addr.replace(['\r', '\n'], ""),
        to = to_addr.replace(['\r', '\n'], ""),
        status = payload.status,
        file = payload.filename.replace(['\r', '\n'], ""),
        id = payload.transfer_id,
        src_dom = payload.source_domain,
        src_cls = payload.classification,
        dst_dom = payload.target_domain,
        dst_cls = payload.target_classification,
        sub = payload.submitter,
        summary = payload.summary,
        steps = steps_text,
    );
    write_half.write_all(msg.as_bytes()).await?;
    write_half.flush().await?;
    let (c, l) = read_smtp_reply(&mut reader).await?;
    if c >= 400 {
        anyhow::bail!("SMTP DATA rejected ({c}): {l}");
    }
    let _ = write_half.write_all(b"QUIT\r\n").await;
    let _ = write_half.flush().await;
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
}
