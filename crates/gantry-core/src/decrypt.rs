//! Pre-inspection decryption stage for encrypted ZIP archives (ZipCrypto & AES-256)
//! and password-protected PDF documents (ISM-1293).
//!
//! Tries an optional submitter-supplied password and/or a policy-configured password list.
//! Strictly fails closed whenever an encrypted container cannot be decrypted.

use std::io::{Cursor, Read, Write};

use gantry_services::pdf_extras::{open_pdf, unlock_pdf, OpenedPdf};
use serde::{Deserialize, Serialize};
use zip::write::SimpleFileOptions;
use zip::{ZipArchive, ZipWriter};

const MAX_PASSWORDS_TRIED: usize = 32;
const MAX_DECRYPTED_TOTAL_BYTES: usize = 64 * 1024 * 1024;
const MAX_ARCHIVE_ENTRIES: usize = 512;

/// Outcome of the pre-inspection decryption stage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DecryptOutcome {
    /// File was not encrypted; proceed with original bytes.
    NotEncrypted,
    /// File was successfully decrypted into clean unencrypted bytes ready for inspection & CDR.
    Decrypted {
        format: String,
        password_source: String, // "submitter" | "policy_list"
        entries_decrypted: usize,
        #[serde(skip)]
        plaintext_bytes: Vec<u8>,
    },
    /// File is encrypted and could not be decrypted; caller MUST fail closed (block/quarantine).
    FailedClosed {
        format: String,
        reason: String,
        remediation: String,
    },
}

/// Inspect `bytes` for encryption (ZIP or PDF) and attempt controlled decryption using
/// `submitter_password` (if provided) followed by `policy_passwords`.
pub fn attempt_controlled_decryption(
    bytes: &[u8],
    filename: &str,
    submitter_password: Option<&str>,
    policy_passwords: &[String],
) -> DecryptOutcome {
    let mut candidates: Vec<(String, &'static str)> = Vec::new();
    if let Some(pw) = submitter_password.map(str::trim).filter(|s| !s.is_empty()) {
        candidates.push((pw.to_string(), "submitter"));
    }
    for pw in policy_passwords.iter().take(MAX_PASSWORDS_TRIED) {
        let trimmed = pw.trim();
        if !trimmed.is_empty() && !candidates.iter().any(|(existing, _)| existing == trimmed) {
            candidates.push((trimmed.to_string(), "policy_list"));
        }
    }

    let preceded = gantry_services::preceded_document(bytes);
    if bytes.starts_with(b"PK\x03\x04") || preceded.is_zip {
        return try_decrypt_zip(bytes, &candidates);
    }
    let bytes = preceded.pdf.unwrap_or(bytes);
    if bytes.starts_with(b"%PDF-") {
        return try_decrypt_pdf(bytes, &candidates);
    }

    let _ = filename;
    DecryptOutcome::NotEncrypted
}

fn try_decrypt_zip(bytes: &[u8], candidates: &[(String, &'static str)]) -> DecryptOutcome {
    let Ok(mut archive) = ZipArchive::new(Cursor::new(bytes)) else {
        // Council M6: Fail closed on unparseable ZIP-magic containers instead of NotEncrypted.
        return DecryptOutcome::FailedClosed {
            format: "zip".to_string(),
            reason: "ZIP container could not be parsed for encryption inspection".to_string(),
            remediation: "Re-create the ZIP archive with standard tooling and re-submit."
                .to_string(),
        };
    };

    if archive.len() > MAX_ARCHIVE_ENTRIES {
        return DecryptOutcome::FailedClosed {
            format: "zip".to_string(),
            reason: format!(
                "ZIP archive contains {} entries, exceeding inspection cap ({MAX_ARCHIVE_ENTRIES})",
                archive.len()
            ),
            remediation: "Split the archive into smaller bundles and re-submit.".to_string(),
        };
    }

    let mut first_encrypted_idx: Option<usize> = None;
    for i in 0..archive.len() {
        if let Ok(raw) = archive.by_index_raw(i) {
            if raw.encrypted() {
                first_encrypted_idx = Some(i);
                break;
            }
        }
    }

    let Some(enc_idx) = first_encrypted_idx else {
        return DecryptOutcome::NotEncrypted;
    };

    if candidates.is_empty() {
        return DecryptOutcome::FailedClosed {
            format: "zip".to_string(),
            reason: "ZIP archive is encrypted and no decryption password was supplied or configured"
                .to_string(),
            remediation:
                "Re-submit the archive with a valid decryption password via the controlled prompt or remove archive encryption before transfer."
                    .to_string(),
        };
    }

    // Why the archive could not be rebuilt with a password that opened its first file.
    let mut opened_but: Option<String> = None;
    // Council M7: Probe the first encrypted entry cheaply before rebuilding the entire archive.
    for (pw, source) in candidates {
        let probe_ok = match archive.by_index_decrypt(enc_idx, pw.as_bytes()) {
            Ok(mut entry) => {
                let mut probe = [0u8; 64];
                entry.read(&mut probe).is_ok()
            }
            Err(_) => false,
        };
        if !probe_ok {
            continue;
        }
        match decrypt_zip_with_password(bytes, pw.as_bytes()) {
            Ok((rebuilt, count)) => {
                return DecryptOutcome::Decrypted {
                    format: "zip".to_string(),
                    password_source: (*source).to_string(),
                    entries_decrypted: count,
                    plaintext_bytes: rebuilt,
                };
            }
            Err(e) => opened_but = Some(e.to_string()),
        }
    }

    if let Some(problem) = opened_but {
        return DecryptOutcome::FailedClosed {
            format: "zip".to_string(),
            reason: format!("Encrypted ZIP archive could not be opened completely: {problem}"),
            remediation:
                "Re-package the files without password encryption, or as smaller archives with one password each."
                    .to_string(),
        };
    }

    DecryptOutcome::FailedClosed {
        format: "zip".to_string(),
        reason: format!(
            "Encrypted ZIP archive could not be decrypted with {} candidate password(s)",
            candidates.len()
        ),
        remediation:
            "Supply the correct archive password through the transfer prompt or re-package the files without password encryption."
                .to_string(),
    }
}

fn decrypt_zip_with_password(bytes: &[u8], password: &[u8]) -> anyhow::Result<(Vec<u8>, usize)> {
    let mut archive = ZipArchive::new(Cursor::new(bytes))?;
    let mut out_cursor = Cursor::new(Vec::new());
    let mut decrypted_count = 0usize;
    let mut total_bytes = 0usize;
    {
        let mut writer = ZipWriter::new(&mut out_cursor);
        let opts =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        let count = archive.len();
        for i in 0..count {
            let mut entry = archive
                .by_index_decrypt(i, password)
                .map_err(|e| anyhow::anyhow!("file {} of {}: {e}", i + 1, count))?;
            let name = entry.name()?.into_owned();
            // Enforce strict Zip-Slip confinement during reassembly
            if name.starts_with('/')
                || name.contains('\\')
                || name.split('/').any(|part| part == "..")
            {
                anyhow::bail!("it contains the unsafe path '{name}'");
            }
            if entry.is_dir() {
                continue;
            }
            let remaining = MAX_DECRYPTED_TOTAL_BYTES.saturating_sub(total_bytes);
            let mut buf = Vec::new();
            let read_n = (&mut entry)
                .take((remaining + 1) as u64)
                .read_to_end(&mut buf)?;
            if read_n > remaining {
                anyhow::bail!(
                    "its contents are larger than {} MB",
                    MAX_DECRYPTED_TOTAL_BYTES / (1024 * 1024)
                );
            }
            total_bytes += read_n;
            writer.start_file(&name, opts)?;
            writer.write_all(&buf)?;
            decrypted_count += 1;
        }
        writer.finish()?;
    }

    Ok((out_cursor.into_inner(), decrypted_count))
}

fn try_decrypt_pdf(bytes: &[u8], candidates: &[(String, &'static str)]) -> DecryptOutcome {
    if bytes.len() > MAX_DECRYPTED_TOTAL_BYTES {
        return DecryptOutcome::FailedClosed {
            format: "pdf".to_string(),
            reason: "PDF exceeds controlled decryption memory budget".to_string(),
            remediation: "Reduce PDF file size or submit an unencrypted copy.".to_string(),
        };
    }
    match open_pdf(bytes) {
        OpenedPdf::Encrypted => {}
        // Rebuilding refuses one that is damaged.
        OpenedPdf::Readable(_) | OpenedPdf::Damaged => return DecryptOutcome::NotEncrypted,
    }

    for (password, source) in candidates {
        if let Some(plaintext_bytes) = unlock_pdf(bytes, password) {
            return DecryptOutcome::Decrypted {
                format: "pdf".to_string(),
                password_source: (*source).to_string(),
                entries_decrypted: 1,
                plaintext_bytes,
            };
        }
    }

    let (reason, remediation) = if candidates.is_empty() {
        (
            "PDF document is encrypted and no decryption password was supplied or configured"
                .to_string(),
            "Re-submit the PDF with its password via the controlled prompt or supply an unencrypted copy.",
        )
    } else {
        (
            format!(
                "Encrypted PDF could not be decrypted with {} candidate password(s)",
                candidates.len()
            ),
            "Provide the correct PDF password through the transfer prompt or save an unencrypted PDF before uploading.",
        )
    };
    DecryptOutcome::FailedClosed {
        format: "pdf".to_string(),
        reason,
        remediation: remediation.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zip::write::SimpleFileOptions;

    fn make_aes_encrypted_zip(password: &str) -> Vec<u8> {
        let mut cur = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut cur);
            let opts =
                SimpleFileOptions::default().with_aes_encryption(zip::AesMode::Aes256, password);
            zw.start_file("report.txt", opts).unwrap();
            zw.write_all(b"OFFICIAL report content inside encrypted archive")
                .unwrap();
            zw.finish().unwrap();
        }
        cur.into_inner()
    }

    #[test]
    fn says_what_is_wrong_when_the_password_is_right() {
        let zip = |files: &[(&str, &str, usize)]| {
            let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
            for (name, password, size) in files {
                let options = SimpleFileOptions::default()
                    .with_aes_encryption(zip::AesMode::Aes256, password);
                writer.start_file(*name, options).unwrap();
                writer.write_all(&vec![b'a'; *size]).unwrap();
            }
            writer.finish().unwrap().into_inner()
        };
        let open = |bytes: &[u8]| attempt_controlled_decryption(bytes, "a.zip", Some("one"), &[]);

        let dots = open(&zip(&[("reports/report..final.txt", "one", 9)]));
        assert!(matches!(dots, DecryptOutcome::Decrypted { .. }), "{dots:?}");
        for (files, expected) in [
            (vec![("../a.txt", "one", 9)], "unsafe path"),
            (vec![("a", "one", 9), ("b", "two", 9)], "file 2 of 2"),
            (vec![("a", "one", MAX_DECRYPTED_TOTAL_BYTES + 1)], "64 MB"),
            (vec![("a", "two", 9)], "candidate password"),
        ] {
            match open(&zip(&files)) {
                DecryptOutcome::FailedClosed { reason, .. } => {
                    assert!(reason.contains(expected), "{reason}")
                }
                other => panic!("{expected}: {other:?}"),
            }
        }
    }

    #[test]
    fn decrypts_aes256_zip_with_policy_or_submitter_password_and_fails_closed_otherwise() {
        let enc_zip = make_aes_encrypted_zip("Canberra2026!");

        // 1. No password -> strictly fails closed
        let fail_no_pw = attempt_controlled_decryption(&enc_zip, "bundle.zip", None, &[]);
        assert!(matches!(fail_no_pw, DecryptOutcome::FailedClosed { .. }));

        // 2. Wrong password -> strictly fails closed
        let fail_wrong = attempt_controlled_decryption(
            &enc_zip,
            "bundle.zip",
            Some("WrongPass"),
            &["AlsoWrong".to_string()],
        );
        assert!(matches!(fail_wrong, DecryptOutcome::FailedClosed { .. }));

        // 3. Correct policy password -> decrypts into clean unencrypted ZIP
        let ok_policy = attempt_controlled_decryption(
            &enc_zip,
            "bundle.zip",
            None,
            &["Other".to_string(), "Canberra2026!".to_string()],
        );
        match ok_policy {
            DecryptOutcome::Decrypted {
                format,
                password_source,
                entries_decrypted,
                plaintext_bytes,
            } => {
                assert_eq!(format, "zip");
                assert_eq!(password_source, "policy_list");
                assert_eq!(entries_decrypted, 1);
                let mut plain_zip = ZipArchive::new(Cursor::new(plaintext_bytes)).unwrap();
                let mut entry = plain_zip.by_index(0).unwrap();
                let mut s = String::new();
                entry.read_to_string(&mut s).unwrap();
                assert!(s.contains("OFFICIAL report content"));
            }
            other => panic!("expected Decrypted, got {other:?}"),
        }

        // 4. Correct submitter password -> takes priority
        let ok_sub =
            attempt_controlled_decryption(&enc_zip, "bundle.zip", Some("Canberra2026!"), &[]);
        assert!(matches!(
            ok_sub,
            DecryptOutcome::Decrypted {
                ref password_source,
                ..
            } if password_source == "submitter"
        ));
    }
}
