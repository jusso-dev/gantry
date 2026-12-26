//! MP3 files without a tag have no signature. They are found by their frames, which follow each other.

/// What a frame of an MP3 file says about itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mp3Frame {
    /// Version, layer, and sampling rate, which stay the same in a file.
    pub kind: (u8, u8, u8),
    pub size: usize,
}

/// The header of a frame, if `data` starts with one.
pub fn mp3_frame(data: &[u8]) -> Option<Mp3Frame> {
    const RATES: [[u32; 15]; 5] = [
        [
            0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448,
        ],
        [
            0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384,
        ],
        [
            0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320,
        ],
        [
            0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256,
        ],
        [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160],
    ];
    let head = u32::from_be_bytes(data.get(..4)?.try_into().ok()?);
    let field = |from: u32, bits: u32| (head >> from & ((1 << bits) - 1)) as u8;
    let (version, layer) = (field(19, 2), field(17, 2));
    let (rate, sampling, padding) = (field(12, 4), field(10, 2), usize::from(field(9, 1)));
    if head >> 21 != 0x7FF || version == 1 || layer == 0 || matches!(rate, 0 | 15) || sampling == 3
    {
        return None;
    }
    let is_first = version == 3;
    let rates = match (is_first, layer) {
        (true, 3) => 0,
        (true, 2) => 1,
        (true, _) => 2,
        (false, 3) => 3,
        (false, _) => 4,
    };
    let bits = RATES[rates][usize::from(rate)] * 1000;
    let hertz =
        [44_100, 48_000, 32_000][usize::from(sampling)] >> [2, 0, 1, 0][usize::from(version)];
    let size = match (layer, is_first) {
        (3, _) => ((12 * bits / hertz) as usize + padding) * 4,
        (1, false) => (72 * bits / hertz) as usize + padding,
        _ => (144 * bits / hertz) as usize + padding,
    };
    Some(Mp3Frame {
        kind: (version, layer, sampling),
        size,
    })
}

/// Whether `data` starts with several frames of the same kind.
pub(crate) fn starts_with_frames(data: &[u8]) -> bool {
    const SURE: usize = 4;
    let (mut left, mut kind) = (data, None);
    for _ in 0..SURE {
        match mp3_frame(left).filter(|next| kind.is_none_or(|kind| kind == next.kind)) {
            Some(next) if next.size <= left.len() => {
                kind = Some(next.kind);
                left = &left[next.size..];
            }
            _ => return false,
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_have_the_length_that_their_header_gives() {
        let size = |head: [u8; 4]| mp3_frame(&head).map(|frame| frame.size);
        // MPEG 1 layer 3 with 128 kbit/s at 44.1 kHz, without and with padding.
        assert_eq!(size([0xFF, 0xFB, 0x90, 0x00]), Some(417));
        assert_eq!(size([0xFF, 0xFB, 0x92, 0x00]), Some(418));
        // MPEG 2 layer 3 with 64 kbit/s at 22.05 kHz.
        assert_eq!(size([0xFF, 0xF3, 0x80, 0x00]), Some(208));
        for wrong in [
            [0xFF, 0xFB, 0xF0, 0],
            [0xFF, 0xFB, 0x9C, 0],
            [0x49, 0x44, 0x33, 3],
        ] {
            assert_eq!(size(wrong), None);
        }
    }

    #[test]
    fn one_frame_is_not_enough() {
        let mut frame = vec![0xFF, 0xFB, 0x90, 0x00];
        frame.resize(417, 0);
        assert!(!starts_with_frames(&frame));
        assert!(starts_with_frames(&frame.repeat(4)));
    }
}
