//! Diode-friendly one-way transport (Priority 2 Item 8).
//!
//! Packages clean, CDR-rebuilt transfer artifacts into self-contained, Ed25519-signed ZIP bundles
//! carrying monotonic sequence numbers (`manifest.signed.json` + `<file>` + `<file>.sig`), so a
//! physical optical/hardware data diode (or unidirectional folder/UDP proxy) can carry files from
//! a low-side Gantry instance to a high-side Gantry instance with zero return channel.
//!
//! On the high side, [`verify_and_unpack_diode_bundle`] verifies the Ed25519 manifest signature,
//! `key_id`, detached file signature, and payload SHA-256 against an explicitly trusted sender
//! public key before handing the payload to sequence tracking (gap & duplicate detection) and
//! Pass-2 content inspection.

use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use tokio::net::UdpSocket;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::signing::{
    sign_release_receipt, verify_signed_release_receipt, AgencySigningKey, ReleaseReceiptManifest,
    SignedReleaseReceipt,
};

/// Maximum single diode bundle size accepted over UDP or folder ingest (32 MiB).
pub const MAX_DIODE_BUNDLE_BYTES: usize = 32 * 1024 * 1024;
/// Maximum UDP payload slice per datagram (safe under 1500-byte Ethernet MTU + 24-byte header).
pub const DIODE_UDP_CHUNK_BYTES: usize = 1200;
const DIODE_UDP_MAGIC: &[u8; 4] = b"GNTD";
const DIODE_UDP_HEADER_LEN: usize = 24;

/// Sanitize an archive filename for deterministic single-file diode bundles.
fn sanitize_diode_entry_name(raw: &str) -> String {
    let base = Path::new(raw)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("payload.bin");
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .take(128)
        .collect();
    let trimmed = cleaned.trim_matches('.');
    if trimmed.is_empty() || trimmed == "manifest.signed.json" {
        "payload.bin".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Result of packing a one-way diode bundle.
#[derive(Debug, Clone)]
pub struct PackedDiodeBundle {
    pub sequence_number: u64,
    pub receipt: SignedReleaseReceipt,
    pub bundle_bytes: Vec<u8>,
    pub bundle_filename: String,
}

/// Package a clean file and its metadata into a deterministic, Ed25519-signed one-way diode ZIP
/// bundle with a monotonic `sequence_number` signed inside `manifest.signed.json`.
pub fn pack_diode_bundle(
    signing_key: &AgencySigningKey,
    channel_id: &str,
    sequence_number: u64,
    mut manifest: ReleaseReceiptManifest,
    file_bytes: &[u8],
) -> Result<PackedDiodeBundle> {
    if sequence_number == 0 {
        bail!("Diode bundle sequence_number must be >= 1");
    }
    if file_bytes.len() > MAX_DIODE_BUNDLE_BYTES {
        bail!(
            "Payload ({} bytes) exceeds diode bundle limit ({} bytes)",
            file_bytes.len(),
            MAX_DIODE_BUNDLE_BYTES
        );
    }

    let safe_name = sanitize_diode_entry_name(&manifest.filename);
    manifest.sequence_number = Some(sequence_number);
    manifest.output_size_bytes = file_bytes.len() as u64;

    let receipt = sign_release_receipt(signing_key, manifest, Some(file_bytes))
        .context("failed signing diode release receipt")?;
    let manifest_json =
        serde_json::to_vec_pretty(&receipt).context("failed serializing diode manifest")?;

    let mut cur = Cursor::new(Vec::with_capacity(
        file_bytes.len() + manifest_json.len() + 1024,
    ));
    {
        let mut zw = ZipWriter::new(&mut cur);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        zw.start_file("manifest.signed.json", opts)?;
        zw.write_all(&manifest_json)?;
        zw.start_file(&safe_name, opts)?;
        zw.write_all(file_bytes)?;
        if let Some(ref detached) = receipt.manifest.detached_file_signature_b64 {
            zw.start_file(format!("{safe_name}.sig"), opts)?;
            zw.write_all(detached.as_bytes())?;
        }
        zw.finish()?;
    }

    let safe_chan: String = channel_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .take(48)
        .collect();
    let bundle_filename = format!("{safe_chan}_{sequence_number:012}.gantry-diode.zip");

    Ok(PackedDiodeBundle {
        sequence_number,
        receipt,
        bundle_bytes: cur.into_inner(),
        bundle_filename,
    })
}

/// Verified unpacked contents of an incoming diode bundle on the high side.
#[derive(Debug, Clone)]
pub struct VerifiedDiodeBundle {
    pub sequence_number: u64,
    pub receipt: SignedReleaseReceipt,
    pub manifest: ReleaseReceiptManifest,
    pub payload_filename: String,
    pub payload_bytes: Vec<u8>,
}

/// Verify and unpack a diode ZIP bundle on the receiving (high) side against an explicitly trusted
/// sender Ed25519 public key PEM.
///
/// Enforces:
/// - Bounded archive size (`MAX_DIODE_BUNDLE_BYTES`) and max 8 entries
/// - Presence of `manifest.signed.json` with a monotonic `sequence_number >= 1`
/// - Exact Ed25519 signature + `key_id` + SHA-256 + detached file signature verification
pub fn verify_and_unpack_diode_bundle(
    bundle_bytes: &[u8],
    trusted_sender_public_key_pem: &str,
) -> Result<VerifiedDiodeBundle> {
    if bundle_bytes.is_empty() || bundle_bytes.len() > MAX_DIODE_BUNDLE_BYTES {
        bail!("Diode bundle size out of bounds");
    }
    let mut archive =
        ZipArchive::new(Cursor::new(bundle_bytes)).context("invalid diode bundle ZIP archive")?;
    if archive.is_empty() || archive.len() > 8 {
        bail!(
            "Diode bundle entry count ({}) out of allowed range (1..=8)",
            archive.len()
        );
    }

    let mut manifest_bytes: Option<Vec<u8>> = None;
    let mut payload_entry: Option<(String, Vec<u8>)> = None;
    let mut detached_sig_bytes: Option<String> = None;

    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        let name = entry
            .name()
            .map(|c| c.into_owned())
            .context("invalid UTF-8 entry name in diode bundle")?;
        if name.contains("..") || name.starts_with('/') || name.starts_with('\\') {
            bail!("Unsafe path '{name}' inside diode bundle");
        }
        let mut buf = Vec::new();
        entry
            .by_ref()
            .take((MAX_DIODE_BUNDLE_BYTES + 1) as u64)
            .read_to_end(&mut buf)?;
        if buf.len() > MAX_DIODE_BUNDLE_BYTES {
            bail!("Diode bundle entry '{name}' exceeds size limit");
        }

        if name == "manifest.signed.json" {
            manifest_bytes = Some(buf);
        } else if name.ends_with(".sig") {
            detached_sig_bytes = Some(String::from_utf8_lossy(&buf).trim().to_string());
        } else if payload_entry.is_none() {
            payload_entry = Some((name, buf));
        } else {
            bail!("Diode bundle contains unexpected extra file entry '{name}'");
        }
    }

    let manifest_raw = manifest_bytes
        .ok_or_else(|| anyhow::anyhow!("Diode bundle missing manifest.signed.json"))?;
    let (payload_filename, payload_bytes) =
        payload_entry.ok_or_else(|| anyhow::anyhow!("Diode bundle missing payload file"))?;

    let receipt: SignedReleaseReceipt =
        serde_json::from_slice(&manifest_raw).context("malformed manifest.signed.json")?;
    let seq = receipt
        .manifest
        .sequence_number
        .filter(|&n| n >= 1)
        .ok_or_else(|| anyhow::anyhow!("Diode bundle manifest missing valid sequence_number"))?;

    // If a detached .sig file was bundled, require it to match the signed manifest's detached sig.
    if let (Some(file_sig), Some(manifest_sig)) = (
        detached_sig_bytes.as_deref(),
        receipt.manifest.detached_file_signature_b64.as_deref(),
    ) {
        if file_sig != manifest_sig.trim() {
            bail!(
                "Bundled .sig file does not match detached_file_signature_b64 in signed manifest"
            );
        }
    }

    let verified_manifest = verify_signed_release_receipt(
        &receipt,
        trusted_sender_public_key_pem,
        Some(&payload_bytes),
    )
    .context("diode bundle cryptographic verification failed")?;

    Ok(VerifiedDiodeBundle {
        sequence_number: seq,
        receipt,
        manifest: verified_manifest,
        payload_filename,
        payload_bytes,
    })
}

/// Atomically write a packed diode bundle into a sender drop directory (write `.tmp` then rename)
/// so an external hardware diode file-pusher never observes a partially written ZIP.
pub fn write_diode_drop_bundle(drop_dir: &Path, packed: &PackedDiodeBundle) -> Result<PathBuf> {
    std::fs::create_dir_all(drop_dir)?;
    let tmp_path = drop_dir.join(format!(".{}.tmp", packed.bundle_filename));
    let final_path = drop_dir.join(&packed.bundle_filename);
    {
        let mut f = std::fs::File::create(&tmp_path)?;
        f.write_all(&packed.bundle_bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp_path, &final_path)?;
    Ok(final_path)
}

/// Optional one-way framed UDP diode sender (no ACK / no return packets).
/// Frame layout:
/// - `[0..4]` magic `"GNTD"`
/// - `[4..12]` `sequence_number` (u64 BE)
/// - `[12..16]` `chunk_index` (u32 BE)
/// - `[16..20]` `total_chunks` (u32 BE)
/// - `[20..24]` `payload_len` (u32 BE)
/// - `[24..]` chunk payload bytes
pub async fn send_diode_bundle_udp(
    target: SocketAddr,
    sequence_number: u64,
    bundle_bytes: &[u8],
    inter_packet_delay: Duration,
) -> Result<u32> {
    if bundle_bytes.is_empty() || bundle_bytes.len() > 8 * 1024 * 1024 {
        bail!("UDP diode bundle size must be 1..=8388608 bytes");
    }
    let bind_addr: SocketAddr = if target.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let sock = UdpSocket::bind(bind_addr).await?;
    let total_chunks = bundle_bytes.len().div_ceil(DIODE_UDP_CHUNK_BYTES) as u32;
    let mut frame = Vec::with_capacity(DIODE_UDP_HEADER_LEN + DIODE_UDP_CHUNK_BYTES);

    for (idx, chunk) in bundle_bytes.chunks(DIODE_UDP_CHUNK_BYTES).enumerate() {
        frame.clear();
        frame.extend_from_slice(DIODE_UDP_MAGIC);
        frame.extend_from_slice(&sequence_number.to_be_bytes());
        frame.extend_from_slice(&(idx as u32).to_be_bytes());
        frame.extend_from_slice(&total_chunks.to_be_bytes());
        frame.extend_from_slice(&(chunk.len() as u32).to_be_bytes());
        frame.extend_from_slice(chunk);
        sock.send_to(&frame, target).await?;
        if !inter_packet_delay.is_zero() {
            tokio::time::sleep(inter_packet_delay).await;
        }
    }
    Ok(total_chunks)
}

/// Receive one complete framed diode bundle over UDP (strictly one-way, never sends back).
pub async fn receive_diode_bundle_udp(
    sock: &UdpSocket,
    timeout: Duration,
) -> Result<(u64, Vec<u8>)> {
    let mut buf = vec![0u8; DIODE_UDP_HEADER_LEN + DIODE_UDP_CHUNK_BYTES + 64];
    let mut active_seq: Option<u64> = None;
    let mut expected_total: u32 = 0;
    let mut chunks: BTreeMap<u32, Vec<u8>> = BTreeMap::new();

    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            bail!("Timed out waiting for complete UDP diode bundle");
        }
        let n = tokio::time::timeout(deadline - now, sock.recv(&mut buf))
            .await
            .context("UDP diode receive timed out")??;
        if n < DIODE_UDP_HEADER_LEN || &buf[0..4] != DIODE_UDP_MAGIC {
            continue;
        }
        let seq = u64::from_be_bytes(buf[4..12].try_into().unwrap());
        let idx = u32::from_be_bytes(buf[12..16].try_into().unwrap());
        let total = u32::from_be_bytes(buf[16..20].try_into().unwrap());
        let plen = u32::from_be_bytes(buf[20..24].try_into().unwrap()) as usize;
        if total == 0 || total > 8192 || idx >= total || DIODE_UDP_HEADER_LEN + plen > n {
            continue;
        }
        match active_seq {
            None => {
                active_seq = Some(seq);
                expected_total = total;
            }
            Some(s) if s != seq || total != expected_total => continue,
            _ => {}
        }
        chunks
            .entry(idx)
            .or_insert_with(|| buf[DIODE_UDP_HEADER_LEN..DIODE_UDP_HEADER_LEN + plen].to_vec());
        if chunks.len() == expected_total as usize {
            let mut out = Vec::new();
            for i in 0..expected_total {
                if let Some(part) = chunks.get(&i) {
                    out.extend_from_slice(part);
                }
            }
            return Ok((active_seq.unwrap(), out));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use serde_json::json;

    fn sample_manifest(filename: &str, bytes: &[u8]) -> ReleaseReceiptManifest {
        use sha2::{Digest, Sha256};
        let sha = hex::encode(Sha256::digest(bytes));
        ReleaseReceiptManifest {
            schema_version: "1.0".to_string(),
            transfer_id: "tx-diode-1".to_string(),
            sequence_number: None,
            filename: filename.to_string(),
            input_sha256: sha.clone(),
            output_sha256: sha,
            output_size_bytes: bytes.len() as u64,
            source_domain: "OFFICIAL".to_string(),
            target_domain: "PROTECTED".to_string(),
            source_classification: "OFFICIAL".to_string(),
            target_classification: "PROTECTED".to_string(),
            policy_name: "one-way-low-to-high".to_string(),
            profile_name: "default".to_string(),
            submitter: "alice".to_string(),
            approvers: vec!["bob".to_string()],
            cdr_applied: true,
            urgent_override: false,
            verdicts: json!({"allowed": true}),
            issued_at: Utc::now(),
            detached_file_signature_b64: None,
        }
    }

    #[test]
    fn diode_bundle_roundtrip_and_tamper_rejection() {
        let sender_key = AgencySigningKey::generate().unwrap();
        let wrong_key = AgencySigningKey::generate().unwrap();
        let payload = b"clean sanitized report bytes\n";

        let packed = pack_diode_bundle(
            &sender_key,
            "low-to-high-01",
            42,
            sample_manifest("report.txt", payload),
            payload,
        )
        .unwrap();
        assert_eq!(packed.sequence_number, 42);
        assert!(packed.bundle_filename.contains("000000000042"));

        let verified =
            verify_and_unpack_diode_bundle(&packed.bundle_bytes, sender_key.public_key_pem())
                .unwrap();
        assert_eq!(verified.sequence_number, 42);
        assert_eq!(verified.payload_bytes, payload);

        // Wrong trusted key must fail closed
        assert!(
            verify_and_unpack_diode_bundle(&packed.bundle_bytes, wrong_key.public_key_pem())
                .is_err()
        );
    }

    #[tokio::test]
    async fn diode_udp_one_way_transfer_roundtrip() {
        let sender_key = AgencySigningKey::generate().unwrap();
        let payload = vec![b'A'; 4096]; // spans multiple UDP chunks
        let packed = pack_diode_bundle(
            &sender_key,
            "udp-ch1",
            7,
            sample_manifest("multi_chunk.txt", &payload),
            &payload,
        )
        .unwrap();

        let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let rx_addr = rx.local_addr().unwrap();

        let tx_bytes = packed.bundle_bytes.clone();
        let send_task = tokio::spawn(async move {
            send_diode_bundle_udp(rx_addr, 7, &tx_bytes, Duration::from_millis(1))
                .await
                .unwrap()
        });

        let (seq, reassembled) = receive_diode_bundle_udp(&rx, Duration::from_secs(5))
            .await
            .unwrap();
        let chunks_sent = send_task.await.unwrap();
        assert!(chunks_sent >= 3);
        assert_eq!(seq, 7);

        let verified =
            verify_and_unpack_diode_bundle(&reassembled, sender_key.public_key_pem()).unwrap();
        assert_eq!(verified.sequence_number, 7);
        assert_eq!(verified.payload_bytes, payload);
    }
}
