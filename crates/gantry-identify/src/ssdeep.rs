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
        self.sum()
    }

    fn sum(&self) -> u32 {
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
    // Once a part is full, the character for the last trigger after that.
    let (mut last1, mut last2) = (None, None);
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
            let character = B64[(h1 & 0x3F) as usize];
            if out1.len() < SPAMSUM_LENGTH - 1 {
                out1.push(character);
                h1 = HASH_INIT;
            } else {
                last1 = Some(character);
            }
            if bs2 > 0 && (r % bs2) == (bs2 - 1) {
                let character = B64[(h2 & 0x3F) as usize];
                if out2.len() < (SPAMSUM_LENGTH / 2) - 1 {
                    out2.push(character);
                    h2 = HASH_INIT;
                } else {
                    last2 = Some(character);
                }
            }
        }
    }

    // What came after the last trigger. ssdeep leaves this out if the file ends in zeros.
    if rh.sum() != 0 {
        out1.push(B64[(h1 & 0x3F) as usize]);
        out2.push(B64[(h2 & 0x3F) as usize]);
    } else {
        out1.extend(last1);
        out2.extend(last2);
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

    // The largest blocksize up to the first one with enough triggers, not counting the character
    // for the end of the file. A trigger for one blocksize is one for all smaller ones.
    let min_triggers = (SPAMSUM_LENGTH / 2) as u32;
    let mut triggers: u32 = level_triggers[init_k as usize..].iter().sum();
    let mut best_k = init_k;
    while best_k > 0 && triggers < min_triggers {
        best_k -= 1;
        triggers += level_triggers[best_k as usize];
    }
    if best_k == init_k {
        return format!("{blocksize}:{h1}:{h2}");
    }

    // Pass 2 (bounded to at most one extra pass): jump directly to the exact target blocksize.
    let target_blocksize = MIN_BLOCKSIZE << best_k;
    let (final_h1, final_h2, _) =
        compute_at_blocksize_with_histogram(data, target_blocksize, false);
    format!("{target_blocksize}:{final_h1}:{final_h2}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The expected hashes are from `ppdeep`, which has the results of ssdeep.
    #[test]
    fn hashes_are_those_of_ssdeep() {
        // Bytes that look random.
        let noise = |length: usize, seed: u32| -> Vec<u8> {
            let mut state = seed;
            (0..length)
                .map(|_| {
                    state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                    (state >> 16) as u8
                })
                .collect()
        };
        let cases = [
            (Vec::new(), "3::"),
            (vec![0; 256 * 1024], "3::"),
            (vec![b'A'; 1000], "3:Wttkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkk4:Y2"),
            (noise(400, 1), "6:GQRn/tIVIYQKbKeoRdXQ76nufcAN5WKXGe+UT/Is3ylTr1kHhUNGWou5L3sDHIHj:P86KbKBvQ76nRA6He+nD7uIHj"),
            (noise(5000, 7), "96:mYTEhpuR3mgdXS1TX8dMxqg7EKR60xWFB4LRAexVCa+smjH1Qmf1e8xFyOD8y:jTEHgZraNfRwKZxmTym9e6X8y"),
            (noise(6000, 11), "96:2BtGCurKnVKJK0hR5MrIcLlwMxAI5LWuqFOJvwdiapERNPTUYOkZRXLtDR8+Mh3S:AkCurKVKE0hcrH5wod5LWuzXpOo7tDRH"),
            ([noise(300, 2), vec![0; 200]].concat(), "12:qs245/PmKV/Ov8qNlP3n5i19C4zASAGTlx:B5/P/FOlNBn5i1RNAGTl"),
        ];
        for (data, expected) in cases {
            assert_eq!(compute_ssdeep(&data), expected);
        }
    }

    #[test]
    fn a_file_of_one_byte_needs_at_most_two_passes() {
        let start = std::time::Instant::now();
        for byte in [0, b'A'] {
            compute_ssdeep(&vec![byte; 8 * 1024 * 1024]);
        }
        assert!(start.elapsed().as_secs() < 20);
    }
}
