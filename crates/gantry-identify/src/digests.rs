use md5::Md5;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::ssdeep::compute_ssdeep;

const PREVIEW_LEN: usize = 64;
const DEFAULT_ENTROPY_BLOCKS: usize = 50;
const MIN_PARTITION_SIZE: usize = 256;

/// Cryptographic hashes, fuzzy hash, entropy statistics, and header previews for a file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileDigests {
    pub sha256: String,
    pub sha1: String,
    pub md5: String,
    pub ssdeep: String,
    pub entropy: f64,
    pub entropy_profile: Vec<f64>,
    pub size: u64,
    pub ascii: String,
    pub hex: String,
}

/// Compute Shannon entropy in `[0.0, 8.0]` for a byte slice.
pub fn compute_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    entropy_from_counts(&counts, data.len() as u64)
}

#[inline]
fn entropy_from_counts(counts: &[u64; 256], total: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let total_f = total as f64;
    let mut h = 0.0f64;
    for &c in counts {
        if c > 0 {
            let p = (c as f64) / total_f;
            h -= p * p.log2();
        }
    }
    if h == 0.0 || h.is_nan() {
        0.0
    } else {
        h.clamp(0.0, 8.0)
    }
}

/// Compute per-block Shannon entropy profile (up to `max_blocks` partitions, floor `256` bytes per block).
pub fn compute_entropy_profile(data: &[u8], max_blocks: usize) -> Vec<f64> {
    if data.is_empty() || max_blocks == 0 {
        return Vec::new();
    }
    let block_size = (data.len() / max_blocks).max(MIN_PARTITION_SIZE);
    if data.len() <= block_size {
        return vec![compute_entropy(data)];
    }
    data.chunks(block_size).map(compute_entropy).collect()
}

/// Convert the first `PREVIEW_LEN` bytes into dotted printable ASCII (`0x20..=0x7E` kept, else `.`).
pub fn dotdump_preview(data: &[u8]) -> String {
    let slice = &data[..data.len().min(PREVIEW_LEN)];
    slice
        .iter()
        .map(|&b| {
            if (0x20..=0x7E).contains(&b) {
                b as char
            } else {
                '.'
            }
        })
        .collect()
}

/// Compute all digests, fuzzy hash, Shannon entropy, entropy profile, and 64-byte previews in a single pass.
pub fn compute_digests(data: &[u8]) -> FileDigests {
    let mut sha256_h = Sha256::new();
    let mut sha1_h = Sha1::new();
    let mut md5_h = Md5::new();
    let mut counts = [0u64; 256];

    // Single pass in 64 KiB chunks feeding all cryptographic hashers + byte histogram
    for chunk in data.chunks(65_536) {
        sha256_h.update(chunk);
        sha1_h.update(chunk);
        md5_h.update(chunk);
        for &b in chunk {
            counts[b as usize] += 1;
        }
    }

    let preview = &data[..data.len().min(PREVIEW_LEN)];
    let entropy = entropy_from_counts(&counts, data.len() as u64);
    let entropy_profile = compute_entropy_profile(data, DEFAULT_ENTROPY_BLOCKS);

    FileDigests {
        sha256: hex::encode(sha256_h.finalize()),
        sha1: hex::encode(sha1_h.finalize()),
        md5: hex::encode(md5_h.finalize()),
        ssdeep: compute_ssdeep(data),
        entropy,
        entropy_profile,
        size: data.len() as u64,
        ascii: dotdump_preview(preview),
        hex: hex::encode(preview),
    }
}
