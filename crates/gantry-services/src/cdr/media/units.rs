//! The units that H.264 and H.265 video and pictures are made of. Those that hold no part of the picture
//! are left out: notes of the encoder or of whoever wants to hide something, captions, and filling.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Codec {
    H264,
    H265,
}

/// How the units of a stream are written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Units {
    pub codec: Codec,
    /// Bytes of the size in front of each.
    pub size_bytes: usize,
}

impl Units {
    /// From the box with the settings of a decoder, `avcC` or `hvcC`.
    pub fn of(kind: &[u8; 4], settings: &[u8]) -> Option<Self> {
        let (codec, at) = match kind {
            b"avcC" => (Codec::H264, 4),
            b"hvcC" => (Codec::H265, 21),
            _ => return None,
        };
        let size_bytes = usize::from(settings.get(at)? & 3) + 1;
        Some(Self { codec, size_bytes })
    }

    fn is_picture(self, unit: &[u8]) -> bool {
        let Some(first) = unit.first() else {
            return false;
        };
        match self.codec {
            // Slices, parameters, the ends of a sequence and stream, and extensions of them.
            Codec::H264 => matches!(first & 0x1F, 1..=5 | 7..=11 | 13..=15 | 19..=21),
            Codec::H265 => matches!((first >> 1) & 0x3F, 0..=37),
        }
    }

    /// Append the units of `sample` that are part of the picture to `out`. Returns how many bytes of
    /// others there were.
    pub fn copy(self, sample: &[u8], out: &mut Vec<u8>) -> Result<usize, String> {
        let broken = || "A picture of the video is damaged".to_string();
        let (mut at, mut left_out) = (0, 0);
        while at < sample.len() {
            let head = sample.get(at..at + self.size_bytes).ok_or_else(broken)?;
            let size = head.iter().fold(0, |n, b| n << 8 | usize::from(*b));
            let end = at + self.size_bytes + size;
            let whole = sample.get(at..end).ok_or_else(broken)?;
            match self.is_picture(&whole[self.size_bytes..]) {
                true => out.extend(whole),
                false => left_out += whole.len(),
            }
            at = end;
        }
        Ok(left_out)
    }

    /// The settings of the decoder without units that are not part of the picture, and without anything
    /// behind them.
    pub fn clean_settings(self, settings: &[u8]) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        let mut at;
        let unit = |at: &mut usize| -> Option<&[u8]> {
            let size = usize::from(u16::from_be_bytes(
                settings.get(*at..*at + 2)?.try_into().ok()?,
            ));
            let whole = settings.get(*at..*at + 2 + size)?;
            *at += 2 + size;
            Some(whole)
        };
        match self.codec {
            Codec::H264 => {
                out.extend(settings.get(..5)?);
                at = 5;
                for mask in [0x1F, 0xFF] {
                    let count = *settings.get(at)?;
                    out.push(count);
                    at += 1;
                    for _ in 0..count & mask {
                        out.extend(unit(&mut at)?);
                    }
                }
                // Profiles above Main add four bytes on the colours.
                if matches!(settings[1], 100 | 110 | 122 | 144 | 244) && settings.len() >= at + 4 {
                    out.extend(&settings[at..at + 3]);
                    out.push(0);
                }
            }
            Codec::H265 => {
                out.extend(settings.get(..22)?);
                let arrays = *settings.get(22)?;
                let (mut kept, count_at) = (0u8, out.len());
                out.push(0);
                at = 23;
                for _ in 0..arrays {
                    let kind = settings.get(at)? & 0x3F;
                    let start = at;
                    let count = u16::from_be_bytes(settings.get(at + 1..at + 3)?.try_into().ok()?);
                    at += 3;
                    for _ in 0..count {
                        unit(&mut at)?;
                    }
                    // The three kinds of parameters.
                    if (32..=34).contains(&kind) {
                        out.extend(&settings[start..at]);
                        kept += 1;
                    }
                }
                out[count_at] = kept;
            }
        }
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn units_that_are_no_part_of_the_picture_are_left_out() {
        let units = Units {
            codec: Codec::H264,
            size_bytes: 2,
        };
        // A note, a slice, and filling.
        let sample = [0, 3, 6, 5, 9, 0, 2, 0x65, 7, 0, 1, 12];
        let mut out = Vec::new();
        assert_eq!(units.copy(&sample, &mut out), Ok(8));
        assert_eq!(out, [0, 2, 0x65, 7]);
        assert!(units.copy(&[0, 9, 0x65], &mut out).is_err());
        let units = Units {
            codec: Codec::H265,
            size_bytes: 1,
        };
        let sample = [2, 39 << 1, 1, 2, 19 << 1, 1, 2, 62 << 1, 1];
        out.clear();
        assert_eq!(units.copy(&sample, &mut out), Ok(6));
        assert_eq!(out, [2, 19 << 1, 1]);
    }

    #[test]
    fn settings_of_a_decoder_end_where_they_say() {
        let units = Units::of(b"avcC", &[1, 66, 0, 30, 0xFF]).unwrap();
        assert_eq!(units.size_bytes, 4);
        let settings = [1, 66, 0, 30, 0xFF, 0xE1, 0, 2, 0x67, 9, 1, 0, 1, 0x68];
        let mut longer = settings.to_vec();
        longer.extend(b"something else");
        assert_eq!(units.clean_settings(&longer).unwrap(), settings);
        assert!(units.clean_settings(&settings[..9]).is_none());
    }
}
