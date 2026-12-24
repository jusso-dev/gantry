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

use std::collections::btree_map::Entry;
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
/// Largest file that can be sent, which leaves room in the bundle for the manifest.
pub const MAX_DIODE_PAYLOAD_BYTES: usize = 31 * 1024 * 1024;
/// Maximum UDP payload slice per datagram (safe under 1500-byte Ethernet MTU + 24-byte header).
pub const DIODE_UDP_CHUNK_BYTES: usize = 1200;
const DIODE_UDP_MAGIC: &[u8; 4] = b"GNTD";
const DIODE_UDP_HEADER_LEN: usize = 24;
const DIODE_UDP_FEC_MAGIC: &[u8; 4] = b"GNTF";
const DIODE_UDP_FEC_HEADER_LEN: usize = 32;
const DIODE_UDP_FEC_FLAG_DATA: u8 = 0;
const DIODE_UDP_FEC_FLAG_PARITY: u8 = 1;
/// Default number of data chunks per XOR parity block (1 parity datagram per 4 data datagrams).
pub const DEFAULT_DIODE_FEC_GROUP_SIZE: u32 = 4;
/// Maximum allowed FEC group size.
pub const MAX_DIODE_FEC_GROUP_SIZE: u32 = 64;
/// Maximum redundant transmission passes for burst-loss tolerance over hardware diodes.
pub const MAX_DIODE_UDP_REPEATS: u8 = 4;

/// Configuration for Forward Error Correction (FEC) over a strictly unidirectional UDP data diode.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DiodeFecConfig {
    /// Number of data chunks covered by each XOR parity packet (1..=64).
    /// Any single dropped data chunk within a group is reconstructed without a return channel.
    #[serde(default = "default_fec_group_size")]
    pub fec_group_size: u32,
    /// Number of redundant transmission passes (1..=4) to survive optical burst drops.
    #[serde(default = "default_repeat_count")]
    pub repeat_count: u8,
    /// Inter-packet pacing delay in microseconds to prevent optical diode receiver buffer overrun.
    #[serde(default = "default_inter_packet_delay_us")]
    pub inter_packet_delay_us: u64,
}

fn default_fec_group_size() -> u32 {
    DEFAULT_DIODE_FEC_GROUP_SIZE
}

fn default_repeat_count() -> u8 {
    1
}

fn default_inter_packet_delay_us() -> u64 {
    500
}

impl Default for DiodeFecConfig {
    fn default() -> Self {
        Self {
            fec_group_size: DEFAULT_DIODE_FEC_GROUP_SIZE,
            repeat_count: 1,
            inter_packet_delay_us: 500,
        }
    }
}

impl DiodeFecConfig {
    pub fn clamped_group_size(&self) -> u32 {
        self.fec_group_size.clamp(1, MAX_DIODE_FEC_GROUP_SIZE)
    }

    pub fn clamped_repeat_count(&self) -> u8 {
        self.repeat_count.clamp(1, MAX_DIODE_UDP_REPEATS)
    }
}

/// Telemetry returned after transmitting a one-way FEC-protected diode bundle over UDP.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DiodeUdpSendStats {
    pub sequence_number: u64,
    pub bundle_bytes: usize,
    pub data_chunks: u32,
    pub parity_chunks: u32,
    pub total_datagrams_sent: u32,
    pub fec_group_size: u32,
    pub repeat_count: u8,
}

/// Telemetry returned after receiving and reassembling a one-way UDP diode bundle.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DiodeUdpReceiveStats {
    pub sequence_number: u64,
    pub total_data_chunks: u32,
    pub data_chunks_received: u32,
    pub parity_chunks_received: u32,
    pub chunks_recovered_via_fec: u32,
    pub duplicate_packets_ignored: u32,
}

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
    if file_bytes.len() > MAX_DIODE_PAYLOAD_BYTES {
        bail!(
            "Payload ({} bytes) exceeds the limit for one diode bundle ({MAX_DIODE_PAYLOAD_BYTES} bytes)",
            file_bytes.len(),
        );
    }

    let safe_name = sanitize_diode_entry_name(&manifest.filename);
    manifest.sequence_number = Some(sequence_number);
    manifest.channel_id = Some(channel_id.to_string());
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
    // The receiver would refuse it, and has no way to say so.
    if cur.get_ref().len() > MAX_DIODE_BUNDLE_BYTES {
        bail!("Diode bundle is larger than {MAX_DIODE_BUNDLE_BYTES} bytes with its manifest");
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
    let mut entries: BTreeMap<String, Vec<u8>> = BTreeMap::new();

    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        let name = entry
            .name()
            .map(|c| c.into_owned())
            .context("invalid UTF-8 entry name in diode bundle")?;
        if name.contains(['/', '\\']) || name == ".." {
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
        } else if entries.insert(name.clone(), buf).is_some() {
            bail!("Diode bundle repeats entry '{name}'");
        }
    }
    // The signed manifest decides which entry is the payload. An unsigned ZIP name must not be
    // able to rename it (`x.txt` to `x.hta`) or pass it off as the signature.
    let manifest_raw = manifest_bytes
        .ok_or_else(|| anyhow::anyhow!("Diode bundle missing manifest.signed.json"))?;
    let receipt: SignedReleaseReceipt =
        serde_json::from_slice(&manifest_raw).context("malformed manifest.signed.json")?;
    let payload_filename = sanitize_diode_entry_name(&receipt.manifest.filename);
    let payload_bytes = entries.remove(&payload_filename).ok_or_else(|| {
        anyhow::anyhow!("Diode bundle missing payload '{payload_filename}' named in its manifest")
    })?;
    let detached_sig_bytes = entries
        .remove(&format!("{payload_filename}.sig"))
        .map(|b| String::from_utf8_lossy(&b).trim().to_string());
    if let Some(extra) = entries.keys().next() {
        bail!("Diode bundle contains unexpected extra file entry '{extra}'");
    }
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

/// Encode a diode ZIP bundle into strictly one-way `GNTF` UDP frames with block-wise XOR Forward
/// Error Correction (FEC) parity packets.
///
/// Frame layout (`GNTF`, 32-byte header):
/// - `[0..4]`   magic `"GNTF"`
/// - `[4..12]`  `sequence_number` (u64 BE)
/// - `[12..16]` `total_bundle_bytes` (u32 BE)
/// - `[16..20]` `total_data_chunks` (u32 BE)
/// - `[20..24]` `fec_group_size` (u32 BE)
/// - `[24..28]` `index` (data chunk index if `flags == 0`, FEC group index if `flags == 1`)
/// - `[28]`     `flags` (`0` = data, `1` = XOR parity)
/// - `[29]`     reserved (`0`)
/// - `[30..32]` `payload_len` (u16 BE)
/// - `[32..]`   payload bytes
pub fn encode_diode_udp_fec_frames(
    sequence_number: u64,
    bundle_bytes: &[u8],
    fec_group_size: u32,
) -> Result<(Vec<Vec<u8>>, u32, u32)> {
    if bundle_bytes.is_empty() || bundle_bytes.len() > 8 * 1024 * 1024 {
        bail!("UDP diode bundle size must be 1..=8388608 bytes");
    }
    let group_size = fec_group_size.clamp(1, MAX_DIODE_FEC_GROUP_SIZE);
    let total_bundle_bytes = bundle_bytes.len() as u32;
    let total_data_chunks = bundle_bytes.len().div_ceil(DIODE_UDP_CHUNK_BYTES) as u32;
    let total_groups = total_data_chunks.div_ceil(group_size);
    let mut frames = Vec::with_capacity((total_data_chunks + total_groups) as usize);

    for group_idx in 0..total_groups {
        let start_chunk = group_idx * group_size;
        let end_chunk = ((group_idx + 1) * group_size).min(total_data_chunks);
        let mut parity = vec![0u8; DIODE_UDP_CHUNK_BYTES];
        let mut max_chunk_len = 0usize;

        for chunk_idx in start_chunk..end_chunk {
            let offset = (chunk_idx as usize) * DIODE_UDP_CHUNK_BYTES;
            let end = (offset + DIODE_UDP_CHUNK_BYTES).min(bundle_bytes.len());
            let slice = &bundle_bytes[offset..end];
            max_chunk_len = max_chunk_len.max(slice.len());
            for (p, &b) in parity.iter_mut().zip(slice.iter()) {
                *p ^= b;
            }

            let mut frame = Vec::with_capacity(DIODE_UDP_FEC_HEADER_LEN + slice.len());
            frame.extend_from_slice(DIODE_UDP_FEC_MAGIC);
            frame.extend_from_slice(&sequence_number.to_be_bytes());
            frame.extend_from_slice(&total_bundle_bytes.to_be_bytes());
            frame.extend_from_slice(&total_data_chunks.to_be_bytes());
            frame.extend_from_slice(&group_size.to_be_bytes());
            frame.extend_from_slice(&chunk_idx.to_be_bytes());
            frame.push(DIODE_UDP_FEC_FLAG_DATA);
            frame.push(0);
            frame.extend_from_slice(&(slice.len() as u16).to_be_bytes());
            frame.extend_from_slice(slice);
            frames.push(frame);
        }

        // Emit XOR parity frame for this group immediately after its data chunks.
        let mut parity_frame = Vec::with_capacity(DIODE_UDP_FEC_HEADER_LEN + max_chunk_len);
        parity_frame.extend_from_slice(DIODE_UDP_FEC_MAGIC);
        parity_frame.extend_from_slice(&sequence_number.to_be_bytes());
        parity_frame.extend_from_slice(&total_bundle_bytes.to_be_bytes());
        parity_frame.extend_from_slice(&total_data_chunks.to_be_bytes());
        parity_frame.extend_from_slice(&group_size.to_be_bytes());
        parity_frame.extend_from_slice(&group_idx.to_be_bytes());
        parity_frame.push(DIODE_UDP_FEC_FLAG_PARITY);
        parity_frame.push(0);
        parity_frame.extend_from_slice(&(max_chunk_len as u16).to_be_bytes());
        parity_frame.extend_from_slice(&parity[..max_chunk_len]);
        frames.push(parity_frame);
    }

    Ok((frames, total_data_chunks, total_groups))
}

/// Transmit a one-way FEC-protected diode bundle over UDP (zero ACK, zero return channel).
/// Recovers single-packet drops per FEC group and optional multi-pass optical burst drops.
pub async fn send_diode_bundle_udp_fec(
    target: SocketAddr,
    sequence_number: u64,
    bundle_bytes: &[u8],
    config: &DiodeFecConfig,
) -> Result<DiodeUdpSendStats> {
    let group_size = config.clamped_group_size();
    let repeat_count = config.clamped_repeat_count();
    let delay = Duration::from_micros(config.inter_packet_delay_us);

    let (frames, data_chunks, parity_chunks) =
        encode_diode_udp_fec_frames(sequence_number, bundle_bytes, group_size)?;
    let bind_addr: SocketAddr = if target.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let sock = UdpSocket::bind(bind_addr).await?;

    let mut total_sent = 0u32;
    for _pass in 0..repeat_count {
        for frame in &frames {
            sock.send_to(frame, target).await?;
            total_sent = total_sent.saturating_add(1);
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
        }
    }

    Ok(DiodeUdpSendStats {
        sequence_number,
        bundle_bytes: bundle_bytes.len(),
        data_chunks,
        parity_chunks,
        total_datagrams_sent: total_sent,
        fec_group_size: group_size,
        repeat_count,
    })
}

/// Attempt to reconstruct any single missing data chunk per FEC group from received XOR parity.
fn try_fec_recover(
    data_chunks: &mut BTreeMap<u32, Vec<u8>>,
    parity_chunks: &BTreeMap<u32, Vec<u8>>,
    total_data_chunks: u32,
    total_bundle_bytes: usize,
    fec_group_size: u32,
) -> u32 {
    if fec_group_size == 0 || total_data_chunks == 0 {
        return 0;
    }
    let total_groups = total_data_chunks.div_ceil(fec_group_size);
    let mut recovered = 0u32;

    for group_idx in 0..total_groups {
        let Some(parity) = parity_chunks.get(&group_idx) else {
            continue;
        };
        let start = group_idx * fec_group_size;
        let end = ((group_idx + 1) * fec_group_size).min(total_data_chunks);
        let mut missing_idx: Option<u32> = None;
        let mut missing_count = 0u32;
        for idx in start..end {
            if !data_chunks.contains_key(&idx) {
                missing_idx = Some(idx);
                missing_count += 1;
                if missing_count > 1 {
                    break;
                }
            }
        }
        if missing_count == 1 {
            if let Some(target_idx) = missing_idx {
                let mut rebuilt = parity.clone();
                for idx in start..end {
                    if idx == target_idx {
                        continue;
                    }
                    if let Some(existing) = data_chunks.get(&idx) {
                        if existing.len() > rebuilt.len() {
                            rebuilt.resize(existing.len(), 0);
                        }
                        for (dst, &src) in rebuilt.iter_mut().zip(existing.iter()) {
                            *dst ^= src;
                        }
                    }
                }
                let expected_len = if target_idx + 1 == total_data_chunks {
                    let rem = total_bundle_bytes % DIODE_UDP_CHUNK_BYTES;
                    if rem == 0 {
                        DIODE_UDP_CHUNK_BYTES
                    } else {
                        rem
                    }
                } else {
                    DIODE_UDP_CHUNK_BYTES
                };
                rebuilt.truncate(expected_len);
                data_chunks.insert(target_idx, rebuilt);
                recovered += 1;
            }
        }
    }

    recovered
}

/// Receive one complete diode bundle over strictly one-way UDP, automatically reconstructing lost
/// packets via `GNTF` XOR Forward Error Correction (also backwards-compatible with legacy `GNTD`).
pub async fn receive_diode_bundle_udp_fec(
    sock: &UdpSocket,
    timeout: Duration,
) -> Result<(Vec<u8>, DiodeUdpReceiveStats)> {
    let mut buf = vec![0u8; DIODE_UDP_FEC_HEADER_LEN + DIODE_UDP_CHUNK_BYTES + 64];
    let mut active_seq: Option<u64> = None;
    let mut expected_total_chunks: u32 = 0;
    let mut expected_bundle_bytes: Option<usize> = None;
    let mut fec_group_size: u32 = 0;
    let mut data_chunks: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
    let mut parity_chunks: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
    let mut data_chunks_received: u32 = 0;
    let mut parity_chunks_received: u32 = 0;
    let mut chunks_recovered_via_fec: u32 = 0;
    let mut duplicate_packets_ignored: u32 = 0;

    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            bail!(
                "Timed out waiting for complete FEC UDP diode bundle (have {}/{} chunks, {} parity)",
                data_chunks.len(),
                expected_total_chunks,
                parity_chunks.len()
            );
        }
        let n = tokio::time::timeout(deadline - now, sock.recv(&mut buf))
            .await
            .context("FEC UDP diode receive timed out")??;

        if n >= DIODE_UDP_FEC_HEADER_LEN && &buf[0..4] == DIODE_UDP_FEC_MAGIC {
            let seq = u64::from_be_bytes(buf[4..12].try_into().unwrap());
            let total_bytes_u32 = u32::from_be_bytes(buf[12..16].try_into().unwrap());
            let total_bytes = total_bytes_u32 as usize;
            let total_chunks = u32::from_be_bytes(buf[16..20].try_into().unwrap());
            let group_sz = u32::from_be_bytes(buf[20..24].try_into().unwrap());
            let idx = u32::from_be_bytes(buf[24..28].try_into().unwrap());
            let flags = buf[28];
            let plen_u16 = u16::from_be_bytes(buf[30..32].try_into().unwrap());
            let plen = plen_u16 as usize;

            if !crate::directional::validate_diode_fec_frame_header(
                n,
                total_bytes_u32,
                total_chunks,
                group_sz,
                idx,
                flags,
                plen_u16,
            ) {
                continue;
            }
            match active_seq {
                None => {
                    active_seq = Some(seq);
                    expected_total_chunks = total_chunks;
                    expected_bundle_bytes = Some(total_bytes);
                    fec_group_size = group_sz;
                }
                Some(s)
                    if s != seq
                        || total_chunks != expected_total_chunks
                        || expected_bundle_bytes != Some(total_bytes)
                        || group_sz != fec_group_size =>
                {
                    continue;
                }
                _ => {}
            }

            let payload = buf[DIODE_UDP_FEC_HEADER_LEN..DIODE_UDP_FEC_HEADER_LEN + plen].to_vec();
            if flags == DIODE_UDP_FEC_FLAG_DATA {
                if idx >= expected_total_chunks {
                    continue;
                }
                if let Entry::Vacant(slot) = data_chunks.entry(idx) {
                    slot.insert(payload);
                    data_chunks_received += 1;
                } else {
                    duplicate_packets_ignored += 1;
                }
            } else if flags == DIODE_UDP_FEC_FLAG_PARITY {
                let total_groups = expected_total_chunks.div_ceil(fec_group_size);
                if idx >= total_groups {
                    continue;
                }
                if let Entry::Vacant(slot) = parity_chunks.entry(idx) {
                    slot.insert(payload);
                    parity_chunks_received += 1;
                } else {
                    duplicate_packets_ignored += 1;
                }
            } else {
                continue;
            }

            if let Some(total_b) = expected_bundle_bytes {
                chunks_recovered_via_fec += try_fec_recover(
                    &mut data_chunks,
                    &parity_chunks,
                    expected_total_chunks,
                    total_b,
                    fec_group_size,
                );
            }
        } else if n >= DIODE_UDP_HEADER_LEN && &buf[0..4] == DIODE_UDP_MAGIC {
            // Backwards-compatible legacy GNTD frame without FEC.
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
                    expected_total_chunks = total;
                }
                Some(s) if s != seq || total != expected_total_chunks => continue,
                _ => {}
            }
            if let Entry::Vacant(slot) = data_chunks.entry(idx) {
                slot.insert(buf[DIODE_UDP_HEADER_LEN..DIODE_UDP_HEADER_LEN + plen].to_vec());
                data_chunks_received += 1;
            } else {
                duplicate_packets_ignored += 1;
            }
        } else {
            continue;
        }

        if expected_total_chunks > 0 && data_chunks.len() == expected_total_chunks as usize {
            let mut out = Vec::with_capacity(expected_bundle_bytes.unwrap_or(0));
            for i in 0..expected_total_chunks {
                if let Some(part) = data_chunks.get(&i) {
                    out.extend_from_slice(part);
                }
            }
            if let Some(total_b) = expected_bundle_bytes {
                out.truncate(total_b);
            }
            return Ok((
                out,
                DiodeUdpReceiveStats {
                    sequence_number: active_seq.unwrap(),
                    total_data_chunks: expected_total_chunks,
                    data_chunks_received,
                    parity_chunks_received,
                    chunks_recovered_via_fec,
                    duplicate_packets_ignored,
                },
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use serde_json::json;

    #[test]
    fn whatever_can_be_packed_can_be_received() {
        let key = AgencySigningKey::generate().unwrap();
        for name in [
            "report..final.txt",
            "..",
            "a/../b.txt",
            "отчёт.txt",
            "x.sig",
        ] {
            let manifest = sample_manifest(name, b"data");
            let packed = pack_diode_bundle(&key, "north", 1, manifest, b"data").unwrap();
            let received =
                verify_and_unpack_diode_bundle(&packed.bundle_bytes, key.public_key_pem());
            assert_eq!(received.unwrap().payload_bytes, b"data", "{name}");
        }
        let largest = vec![0u8; MAX_DIODE_PAYLOAD_BYTES];
        let manifest = sample_manifest("a.bin", &largest);
        let packed = pack_diode_bundle(&key, "north", 1, manifest.clone(), &largest).unwrap();
        verify_and_unpack_diode_bundle(&packed.bundle_bytes, key.public_key_pem()).unwrap();
        // A manifest too big for the room left is refused here, not by the receiver.
        let mut wordy = manifest;
        wordy.verdicts = json!("a".repeat(2 * 1024 * 1024));
        assert!(pack_diode_bundle(&key, "north", 1, wordy, &largest).is_err());
    }

    fn sample_manifest(filename: &str, bytes: &[u8]) -> ReleaseReceiptManifest {
        use sha2::{Digest, Sha256};
        let sha = hex::encode(Sha256::digest(bytes));
        ReleaseReceiptManifest {
            schema_version: "1.0".to_string(),
            transfer_id: "tx-diode-1".to_string(),
            sequence_number: None,
            channel_id: None,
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

    #[tokio::test]
    async fn diode_udp_fec_recovers_dropped_packets_across_multiple_groups() {
        let sender_key = AgencySigningKey::generate().unwrap();
        // ~9 KiB payload -> spans >= 8 data chunks -> >= 3 FEC groups with group_size = 3
        let payload: Vec<u8> = (0u32..9217).map(|i| ((i * 31 + 7) % 251) as u8).collect();
        let packed = pack_diode_bundle(
            &sender_key,
            "udp-fec-ch",
            99,
            sample_manifest("sensor_dump.bin", &payload),
            &payload,
        )
        .unwrap();

        let (frames, data_chunks, parity_chunks) =
            encode_diode_udp_fec_frames(99, &packed.bundle_bytes, 3).unwrap();
        assert!(data_chunks >= 8);
        assert!(parity_chunks >= 3);

        let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let rx_addr = rx.local_addr().unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        // Simulate a lossy optical diode dropping 1 data chunk from group 0 (chunk 1),
        // 1 from group 1 (chunk 4), and 1 from the final group (last data chunk) — zero ACKs!
        let dropped_data_indices = [1u32, 4u32, data_chunks - 1];
        let send_frames = frames.clone();
        let send_task = tokio::spawn(async move {
            for frame in &send_frames {
                let flags = frame[28];
                let idx = u32::from_be_bytes(frame[24..28].try_into().unwrap());
                if flags == DIODE_UDP_FEC_FLAG_DATA && dropped_data_indices.contains(&idx) {
                    continue; // Simulate dropped datagram on optical fiber
                }
                tx.send_to(frame, rx_addr).await.unwrap();
                // Also send a duplicate of chunk 0 to verify deduplication
                if flags == DIODE_UDP_FEC_FLAG_DATA && idx == 0 {
                    tx.send_to(frame, rx_addr).await.unwrap();
                }
            }
        });

        let (reassembled, stats) = receive_diode_bundle_udp_fec(&rx, Duration::from_secs(5))
            .await
            .unwrap();
        send_task.await.unwrap();

        assert_eq!(stats.sequence_number, 99);
        assert_eq!(stats.total_data_chunks, data_chunks);
        assert_eq!(stats.chunks_recovered_via_fec, 3);
        assert_eq!(stats.duplicate_packets_ignored, 1);
        assert_eq!(reassembled, packed.bundle_bytes);

        let verified =
            verify_and_unpack_diode_bundle(&reassembled, sender_key.public_key_pem()).unwrap();
        assert_eq!(verified.sequence_number, 99);
        assert_eq!(verified.payload_bytes, payload);
    }
}
