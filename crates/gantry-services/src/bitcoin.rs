//! Tells Bitcoin addresses from other text of letters and digits by their checksum. A long
//! attachment written as text has several that only look like one.

use sha2::{Digest, Sha256};

pub(crate) fn is_address(text: &str) -> bool {
    match text.strip_prefix("bc1") {
        Some(data) => is_segwit(data),
        None => is_base58_check(text),
    }
}

/// The older addresses, which start with 1 or 3: a version, 20 bytes, and 4 bytes of a hash of both.
fn is_base58_check(text: &str) -> bool {
    const DIGITS: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut bytes = [0u8; 25];
    for c in text.bytes() {
        let Some(digit) = DIGITS.iter().position(|&d| d == c) else {
            return false;
        };
        let mut carry = digit as u32;
        for byte in bytes.iter_mut().rev() {
            carry += u32::from(*byte) * 58;
            *byte = carry as u8;
            carry >>= 8;
        }
        if carry != 0 {
            return false;
        }
    }
    let (content, checksum) = bytes.split_at(21);
    matches!(content[0], 0x00 | 0x05) && Sha256::digest(Sha256::digest(content))[..4] == *checksum
}

/// The newer ones, without `bc1` (BIP 173 and BIP 350).
fn is_segwit(data: &str) -> bool {
    const DIGITS: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    const GENERATOR: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut check = 1u32;
    let mut add = |value: u32| {
        let top = check >> 25;
        check = (check & 0x01ff_ffff) << 5 ^ value;
        for (i, part) in GENERATOR.iter().enumerate() {
            if top >> i & 1 == 1 {
                check ^= part;
            }
        }
    };
    // `bc`, as it counts towards the checksum.
    [3, 3, 0, 2, 3].into_iter().for_each(&mut add);
    for c in data.bytes() {
        let Some(value) = DIGITS.iter().position(|&d| d == c) else {
            return false;
        };
        add(value as u32);
    }
    // The first version of the checksum, and the one since Taproot.
    matches!(check, 1 | 0x2bc8_30a3)
}

#[cfg(test)]
mod tests {
    use super::is_address;

    #[test]
    fn only_addresses_with_a_right_checksum_count() {
        for address in [
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
            "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
        ] {
            assert!(is_address(address), "{address}");
            let mut wrong = address.to_string();
            let last = wrong.pop().unwrap();
            wrong.push(if last == '4' { '5' } else { '4' });
            assert!(!is_address(&wrong), "{wrong}");
        }
        // From the Base64 of a PDF.
        assert!(!is_address("3V46V1xPHm6qPN7v1whavDze3V"));
        assert!(!is_address("1111111111111111111114oLvT3"));
    }
}
