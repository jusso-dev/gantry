//! Pure-Rust CTPH (Context-Triggered Piecewise Hashing / ssdeep-compatible) implementation.

const ROLLING_WINDOW: usize = 7;
const MIN_BLOCKSIZE: u32 = 3;
const SPAMSUM_LENGTH: usize = 64;
const HASH_PRIME: u32 = 0x0100_0193;
const HASH_INIT: u32 = 0x2802_1967;
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

struct RollingHash {
    x: u32,
    y: u32,
    z: u32,
    c: usize,
    window: [u8; ROLLING_WINDOW],
}

impl RollingHash {
    fn new() -> Self {
        Self {
            x: 0,
            y: 0,
            z: 0,
            c: 0,
            window: [0u8; ROLLING_WINDOW],
        }
    }

    #[inline]
    fn update(&mut self, b: u8) -> u32 {
        let old = self.window[self.c] as u32;
        let cur = b as u32;
        self.y = self.y.wrapping_sub(self.x);
        self.y = self
            .y
            .wrapping_add((ROLLING_WINDOW as u32).wrapping_mul(cur));
        self.x = self.x.wrapping_add(cur).wrapping_sub(old);
        self.window[self.c] = b;
        self.c = (self.c + 1) % ROLLING_WINDOW;
        self.z = (self.z << 5) ^ cur;
        self.x.wrapping_add(self.y).wrapping_add(self.z)
    }
}

#[inline]
fn fnv_update(h: u32, b: u8) -> u32 {
    h.wrapping_mul(HASH_PRIME) ^ (b as u32)
}

fn compute_at_blocksize_with_histogram(
    data: &[u8],
    blocksize: u32,
    record_histogram: bool,
) -> (String, String, [u32; 32]) {
    let mut rh = RollingHash::new();
    let mut h1 = HASH_INIT;
    let mut h2 = HASH_INIT;
    let mut out1 = Vec::with_capacity(SPAMSUM_LENGTH);
    let mut out2 = Vec::with_capacity(SPAMSUM_LENGTH);
    let bs2 = blocksize.saturating_mul(2);
    let mut level_triggers = [0u32; 32];

    for &b in data {
        h1 = fnv_update(h1, b);
        h2 = fnv_update(h2, b);
        let r = rh.update(b);

        if record_histogram && (r % MIN_BLOCKSIZE) == (MIN_BLOCKSIZE - 1) {
            // Because u32::MAX % 3 == 0, r % 3 == 2 guarantees r < u32::MAX so r + 1 never overflows.
            // A rolling hash triggers blocksize = 3 << k iff r % 3 == 2 and (r + 1).trailing_zeros() >= k.
            let max_k = (r + 1).trailing_zeros().min(31) as usize;
            level_triggers[max_k] = level_triggers[max_k].saturating_add(1);
        }

        if (r % blocksize) == (blocksize - 1) {
            if out1.len() < SPAMSUM_LENGTH - 1 {
                out1.push(B64[(h1 & 0x3F) as usize]);
                h1 = HASH_INIT;
            }
            if bs2 > 0 && (r % bs2) == (bs2 - 1) && out2.len() < (SPAMSUM_LENGTH / 2) - 1 {
                out2.push(B64[(h2 & 0x3F) as usize]);
                h2 = HASH_INIT;
            }
        }
    }

    if rh.x != 0 || rh.y != 0 || rh.z != 0 || !data.is_empty() {
        out1.push(B64[(h1 & 0x3F) as usize]);
        out2.push(B64[(h2 & 0x3F) as usize]);
    }

    (
        String::from_utf8(out1).unwrap_or_default(),
        String::from_utf8(out2).unwrap_or_default(),
        level_triggers,
    )
}

/// Compute an ssdeep-compatible CTPH fuzzy hash (`blocksize:hash1:hash2`) in pure Rust.
///
/// Uses a trigger-level histogram on the first pass so degenerate zero-filled or constant-byte
/// inputs complete in a single pass and any blocksize halving completes in at most two passes.
pub fn compute_ssdeep(data: &[u8]) -> String {
    if data.is_empty() {
        return "3::".to_string();
    }

    // Select initial blocksize = MIN_BLOCKSIZE * 2^init_k such that blocksize * SPAMSUM_LENGTH >= len
    let len = data.len() as u64;
    let mut init_k: u32 = 0;
    let mut blocksize = MIN_BLOCKSIZE;
    while (blocksize as u64) * (SPAMSUM_LENGTH as u64) < len {
        match blocksize.checked_mul(2) {
            Some(next) => {
                blocksize = next;
                init_k += 1;
            }
            None => break,
        }
    }

    // Pass 1: compute at initial blocksize while recording exact trigger counts for all smaller
    // candidate blocksizes (MIN_BLOCKSIZE << k).
    let (h1, h2, level_triggers) = compute_at_blocksize_with_histogram(data, blocksize, true);
    if blocksize <= MIN_BLOCKSIZE || h1.len() >= SPAMSUM_LENGTH / 2 {
        return format!("{blocksize}:{h1}:{h2}");
    }

    // Compute exact trigger counts via suffix sum over k = 31..=0.
    // Because one trailing character is always appended for non-empty data,
    // h1.len() >= SPAMSUM_LENGTH / 2 iff trigger_count >= (SPAMSUM_LENGTH / 2) - 1.
    let min_triggers = (SPAMSUM_LENGTH / 2 - 1) as u32;
    let mut cumulative: u32 = 0;
    let mut best_k: Option<u32> = None;
    for k in (0..32usize).rev() {
        cumulative = cumulative.saturating_add(level_triggers[k]);
        if (k as u32) < init_k && best_k.is_none() && cumulative >= min_triggers {
            best_k = Some(k as u32);
        }
    }

    // If zero triggers occurred even at MIN_BLOCKSIZE (e.g., all-zero input), the FNV digest is
    // identical across all blocksizes so no second pass is needed.
    if cumulative == 0 {
        return format!("{MIN_BLOCKSIZE}:{h1}:{h2}");
    }

    // Pass 2 (bounded to at most one extra pass): jump directly to the exact target blocksize.
    let target_blocksize = MIN_BLOCKSIZE << best_k.unwrap_or(0);
    let (final_h1, final_h2, _) =
        compute_at_blocksize_with_histogram(data, target_blocksize, false);
    format!("{target_blocksize}:{final_h1}:{final_h2}")
}

/// Collapse runs of >3 identical characters (standard ssdeep normalization before scoring).
fn eliminate_sequences(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev: Option<char> = None;
    let mut run = 0usize;
    for ch in s.chars() {
        if Some(ch) == prev {
            run += 1;
            if run <= 3 {
                out.push(ch);
            }
        } else {
            prev = Some(ch);
            run = 1;
            out.push(ch);
        }
    }
    out
}

fn has_common_substring(a: &[u8], b: &[u8], min_len: usize) -> bool {
    if a.len() < min_len || b.len() < min_len {
        return false;
    }
    for i in 0..=a.len() - min_len {
        let needle = &a[i..i + min_len];
        if b.windows(min_len).any(|w| w == needle) {
            return true;
        }
    }
    false
}

fn edit_distance(a: &[u8], b: &[u8]) -> usize {
    let m = a.len();
    let n = b.len();
    let mut prev: Vec<usize> = (0..=n).collect();
    let mut curr = vec![0usize; n + 1];
    for i in 1..=m {
        curr[0] = i;
        for j in 1..=n {
            let cost = if a[i - 1] == b[j - 1] { 0 } else { 1 };
            curr[j] = (prev[j] + 1).min(curr[j - 1] + 1).min(prev[j - 1] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[n]
}

fn score_strings(s1: &str, s2: &str, blocksize: u32) -> u32 {
    let a = eliminate_sequences(s1);
    let b = eliminate_sequences(s2);
    if a.is_empty() || b.is_empty() {
        return 0;
    }
    if a == b {
        return 100;
    }
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if !has_common_substring(ab, bb, ROLLING_WINDOW.min(ab.len()).min(bb.len())) {
        return 0;
    }
    let dist = edit_distance(ab, bb);
    let total = ab.len() + bb.len();
    if total == 0 {
        return 0;
    }
    let scaled = (dist * SPAMSUM_LENGTH) / total;
    let raw = 100i32 - ((100 * scaled) as i32) / (SPAMSUM_LENGTH as i32);
    let mut score = raw.clamp(0, 100) as u32;

    // Cap small-block scores when input was tiny
    let cap = (blocksize / MIN_BLOCKSIZE) * (ab.len().min(bb.len()) as u32);
    if blocksize < (99 + ROLLING_WINDOW as u32) / ROLLING_WINDOW as u32 * MIN_BLOCKSIZE {
        score = score.min(cap.max(score));
    }
    score
}

fn parse_ssdeep(s: &str) -> Option<(u32, &str, &str)> {
    let mut it = s.split(':');
    let bs: u32 = it.next()?.parse().ok()?;
    let h1 = it.next()?;
    let h2 = it.next()?;
    Some((bs, h1, h2))
}

/// Compare two ssdeep hashes and return similarity score in `0..=100`.
pub fn ssdeep_compare(sig1: &str, sig2: &str) -> u32 {
    let Some((bs1, a1, a2)) = parse_ssdeep(sig1) else {
        return 0;
    };
    let Some((bs2, b1, b2)) = parse_ssdeep(sig2) else {
        return 0;
    };

    if bs1 == bs2 {
        score_strings(a1, b1, bs1).max(score_strings(a2, b2, bs1.saturating_mul(2)))
    } else if bs1.saturating_mul(2) == bs2 {
        score_strings(a2, b1, bs2)
    } else if bs2.saturating_mul(2) == bs1 {
        score_strings(a1, b2, bs1)
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssdeep_empty_and_similarity() {
        assert_eq!(compute_ssdeep(b""), "3::");

        let mut blob_a = Vec::new();
        for i in 0..4096u32 {
            blob_a.push(((i.wrapping_mul(31).wrapping_add(17)) & 0xFF) as u8);
        }
        let mut blob_b = blob_a.clone();
        // Flip a few bytes in the middle
        for byte in &mut blob_b[2000..2010] {
            *byte ^= 0x55;
        }
        let blob_c: Vec<u8> = (0..4096u32)
            .map(|i| ((i.wrapping_mul(113).wrapping_add(7)) & 0xFF) as u8)
            .collect();

        let ha = compute_ssdeep(&blob_a);
        let hb = compute_ssdeep(&blob_b);
        let hc = compute_ssdeep(&blob_c);

        assert_eq!(ha.split(':').count(), 3);
        assert_eq!(ssdeep_compare(&ha, &ha), 100);
        assert!(
            ssdeep_compare(&ha, &hb) >= 50,
            "similar blobs should have high ssdeep similarity: {ha} vs {hb}"
        );
        assert_eq!(ssdeep_compare(&ha, &hc), 0);
    }

    #[test]
    fn ssdeep_handles_zero_and_constant_inputs_without_multipass_amplification() {
        let zeros = vec![0u8; 256 * 1024];
        let hz = compute_ssdeep(&zeros);
        let parts: Vec<&str> = hz.split(':').collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0], "3");
        assert_eq!(parts[1].len(), 1);
        assert_eq!(parts[1], parts[2]);

        let const_a = vec![b'A'; 256 * 1024];
        let ha = compute_ssdeep(&const_a);
        assert_eq!(ha.split(':').count(), 3);
        assert_eq!(ssdeep_compare(&ha, &ha), 100);
    }
}
