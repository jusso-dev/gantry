//! Words and pictures in Windows drawings (EMF and WMF), which is what a chart or a diagram pasted
//! from another program often is.
//!
//! A drawing is a list of instructions. Some write text, letter by letter or a line at a time, and
//! some place a bitmap. Text written by the number of each glyph in a font is not read, because the
//! font is not in the file.

use crate::office_pictures::bitmap_file;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Drawing {
    /// The text of each instruction, on a line of its own.
    pub text: String,
    /// The same without the line breaks, because a word can take several instructions.
    pub joined: String,
    /// The pictures in it, each as a file.
    pub pictures: Vec<Vec<u8>>,
}

impl Drawing {
    fn write(&mut self, text: &str) {
        let text = text.trim_end_matches('\0');
        if !text.is_empty() {
            self.text.push_str(text);
            self.text.push('\n');
            self.joined.push_str(text);
        }
    }

    fn write_wide(&mut self, bytes: &[u8]) {
        let units = bytes.as_chunks::<2>().0.iter();
        let units: Vec<u16> = units.map(|unit| u16::from_le_bytes(*unit)).collect();
        self.write(&String::from_utf16_lossy(&units));
    }

    fn write_narrow(&mut self, bytes: &[u8]) {
        self.write(&bytes.iter().copied().map(char::from).collect::<String>());
    }
}

/// Little-endian numbers at a place in an instruction.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn u16(&self, at: usize) -> Option<usize> {
        let bytes = self.0.get(at..at.checked_add(2)?)?;
        Some(usize::from(u16::from_le_bytes(bytes.try_into().ok()?)))
    }

    fn u32(&self, at: usize) -> Option<usize> {
        let bytes = self.0.get(at..at.checked_add(4)?)?;
        usize::try_from(u32::from_le_bytes(bytes.try_into().ok()?)).ok()
    }

    fn bytes(&self, at: usize, len: usize) -> Option<&'a [u8]> {
        self.0.get(at..at.checked_add(len)?)
    }
}

/// Read a drawing, or return `None` if `bytes` is not one.
pub fn read_drawing(bytes: &[u8]) -> Option<Drawing> {
    let head = Fields(bytes);
    if head.u32(0) == Some(1) && bytes.get(40..44) == Some(b" EMF") {
        return Some(read_emf(bytes));
    }
    // Programs other than Office put a header with the size in front.
    let bytes = match bytes.strip_prefix(b"\xD7\xCD\xC6\x9A") {
        Some(rest) => rest.get(18..)?,
        None => bytes,
    };
    let head = Fields(bytes);
    let is_wmf = matches!(head.u16(0), Some(1 | 2))
        && head.u16(2) == Some(9)
        && matches!(head.u16(4), Some(0x0100 | 0x0300));
    is_wmf.then(|| read_wmf(&bytes[18.min(bytes.len())..]))
}

fn read_emf(bytes: &[u8]) -> Drawing {
    let mut drawing = Drawing::default();
    let mut at = 0;
    while let (Some(kind), Some(len)) = (Fields(bytes).u32(at), Fields(bytes).u32(at + 4)) {
        let Some(record) = bytes
            .get(at..at.saturating_add(len))
            .filter(|r| r.len() >= 8)
        else {
            break;
        };
        emf_record(kind, &Fields(record), &mut drawing);
        at += len;
    }
    drawing
}

fn emf_record(kind: usize, record: &Fields<'_>, drawing: &mut Drawing) -> Option<()> {
    const GLYPH_NUMBERS: usize = 0x10;
    match kind {
        // ExtTextOut, with one or two bytes for each letter.
        83 | 84 => {
            let (letters, start) = (record.u32(44)?, record.u32(48)?);
            if record.u32(52)? & GLYPH_NUMBERS != 0 {
                return None;
            }
            if kind == 83 {
                drawing.write_narrow(record.bytes(start, letters)?);
            } else {
                drawing.write_wide(record.bytes(start, letters.checked_mul(2)?)?);
            }
        }
        // SmallTextOut
        108 => {
            const NO_BOUNDS: usize = 0x100;
            const NARROW: usize = 0x200;
            let (letters, options) = (record.u32(16)?, record.u32(20)?);
            if options & GLYPH_NUMBERS != 0 {
                return None;
            }
            let start = if options & NO_BOUNDS == 0 { 52 } else { 36 };
            if options & NARROW != 0 {
                drawing.write_narrow(record.bytes(start, letters)?);
            } else {
                drawing.write_wide(record.bytes(start, letters.checked_mul(2)?)?);
            }
        }
        // A comment, where newer programs put instructions of their own kind.
        70 if record.bytes(12, 4)? == b"EMF+" => {
            emf_plus(record.bytes(16, record.u32(8)?.checked_sub(4)?)?, drawing);
        }
        // Instructions that place a bitmap. They differ in where they say where it is.
        76..=78 | 114 | 116 => emf_bitmap(record, 84, drawing)?,
        79 => emf_bitmap(record, 96, drawing)?,
        80 | 81 => emf_bitmap(record, 48, drawing)?,
        _ => {}
    }
    Some(())
}

/// The bitmap that the four numbers at `at` point to: its header and its dots.
fn emf_bitmap(record: &Fields<'_>, at: usize, drawing: &mut Drawing) -> Option<()> {
    let header = record.bytes(record.u32(at)?, record.u32(at + 4)?)?;
    let dots = record.bytes(record.u32(at + 8)?, record.u32(at + 12)?)?;
    let picture = bitmap_file(&[header, dots].concat())?;
    drawing.pictures.push(picture);
    Some(())
}

/// The instructions of EMF+, which can write text and hold a PNG or JPEG file.
fn emf_plus(bytes: &[u8], drawing: &mut Drawing) {
    const OBJECT: usize = 0x4008;
    const DRAW_STRING: usize = 0x401C;
    let mut at = 0;
    while let (Some(kind), Some(len)) = (Fields(bytes).u16(at), Fields(bytes).u32(at + 4)) {
        let Some(record) = bytes
            .get(at..at.saturating_add(len))
            .filter(|r| r.len() >= 12)
        else {
            break;
        };
        match kind {
            DRAW_STRING => {
                let record = Fields(record);
                let letters = record.u32(20).and_then(|n| n.checked_mul(2));
                if let Some(text) = letters.and_then(|len| record.bytes(40, len)) {
                    drawing.write_wide(text);
                }
            }
            OBJECT => {
                let starts = |w: &[u8]| {
                    w.starts_with(b"\x89PNG")
                        || w.starts_with(b"\xFF\xD8\xFF\xE0")
                        || w.starts_with(b"\xFF\xD8\xFF\xE1")
                };
                if let Some(start) = record.windows(4).position(starts) {
                    drawing.pictures.push(record[start..].to_vec());
                }
            }
            _ => {}
        }
        at += len;
    }
}

fn read_wmf(bytes: &[u8]) -> Drawing {
    let mut drawing = Drawing::default();
    let mut at = 0;
    while let (Some(words), Some(kind)) = (Fields(bytes).u32(at), Fields(bytes).u16(at + 4)) {
        // The length is in words of two bytes, and the shortest instruction has three.
        let len = words.saturating_mul(2);
        let Some(record) = bytes
            .get(at..at.saturating_add(len))
            .filter(|r| r.len() >= 6)
        else {
            break;
        };
        wmf_record(kind, &Fields(&record[6..]), &mut drawing);
        at += len;
    }
    drawing
}

fn wmf_record(kind: usize, record: &Fields<'_>, drawing: &mut Drawing) -> Option<()> {
    let mut place = |at: usize| {
        let picture = bitmap_file(record.0.get(at..)?)?;
        drawing.pictures.push(picture);
        Some(())
    };
    match kind {
        // TextOut and ExtTextOut
        0x0521 => drawing.write_narrow(record.bytes(2, record.u16(0)?)?),
        0x0A32 => {
            const HAS_BOX: usize = 0x06;
            let start = if record.u16(6)? & HAS_BOX != 0 { 16 } else { 8 };
            drawing.write_narrow(record.bytes(start, record.u16(4)?)?);
        }
        0x0F43 => place(22)?,
        0x0B41 => place(20)?,
        0x0940 => place(16)?,
        0x0D33 => place(18)?,
        _ => {}
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bitmap() -> Vec<u8> {
        let head = [40u32, 1, 1, 1 | 24 << 16, 0, 4, 0, 0, 0, 0];
        let mut out: Vec<u8> = head.iter().flat_map(|n| n.to_le_bytes()).collect();
        out.extend([1, 2, 3, 0]);
        out
    }

    fn wide(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn numbers(numbers: &[u32]) -> Vec<u8> {
        numbers.iter().flat_map(|n| n.to_le_bytes()).collect()
    }

    fn emf(records: &[(u32, Vec<u8>)]) -> Vec<u8> {
        let mut head = vec![0; 80];
        head[32..36].copy_from_slice(b" EMF");
        let mut out = Vec::new();
        for (kind, body) in [(1, head)].iter().chain(records) {
            out.extend(numbers(&[*kind, body.len() as u32 + 8]));
            out.extend(body);
        }
        out
    }

    #[test]
    fn words_and_pictures_in_an_emf_drawing_are_found() {
        let text = |kind: u32, options: u32, letters: u32, bytes: Vec<u8>| {
            let body = [
                numbers(&[0; 9]),
                numbers(&[letters, 76, options]),
                numbers(&[0; 5]),
                bytes,
            ];
            (kind, body.concat())
        };
        let image = bitmap();
        let place = [
            numbers(&[0; 10]),
            numbers(&[80, 40, 120, 4]),
            numbers(&[0; 4]),
            image.clone(),
        ];
        let plus_text = [
            vec![0x1C, 0x40, 0, 0],
            numbers(&[48, 36, 0, 0, 4, 0, 0, 0, 0]),
            wide("plus"),
        ];
        let plus_picture = [
            vec![8, 0x40, 0, 5],
            numbers(&[28, 16, 0, 0]),
            b"\x89PNGdata".to_vec(),
        ];
        let plus = [plus_text.concat(), plus_picture.concat()].concat();
        let comment = [numbers(&[plus.len() as u32 + 4]), b"EMF+".to_vec(), plus];
        let small = [numbers(&[0, 0, 5, 0x300, 0, 0, 0]), b"small".to_vec()];
        let drawing = read_drawing(&emf(&[
            text(84, 0, 3, wide("SEC")),
            text(83, 0, 3, b"RET".to_vec()),
            text(84, 0x10, 4, wide("1234")),
            (108, small.concat()),
            (81, place.concat()),
            (70, comment.concat()),
        ]))
        .unwrap();
        assert_eq!(drawing.text, "SEC\nRET\nsmall\nplus\n");
        assert_eq!(drawing.joined, "SECRETsmallplus");
        let expected = [bitmap_file(&image).unwrap(), b"\x89PNGdata".to_vec()];
        assert_eq!(drawing.pictures, expected);
    }

    #[test]
    fn words_and_pictures_in_a_wmf_drawing_are_found() {
        let record = |kind: u16, body: &[u8]| {
            let words = (body.len() as u32 + 6).div_ceil(2);
            let mut out = [&words.to_le_bytes()[..], &kind.to_le_bytes(), body].concat();
            out.resize(words as usize * 2, 0);
            out
        };
        let head = [1u16, 9, 0x300, 0, 0, 0, 0, 0, 0];
        let head: Vec<u8> = head.iter().flat_map(|n| n.to_le_bytes()).collect();
        let boxed = [&[0, 0, 0, 0, 3, 0, 2, 0][..], &[0; 8], b"RET"].concat();
        let wmf = [
            head,
            record(0x0521, b"\x03\0SEC\0"),
            record(0x0A32, &boxed),
            record(0x0F43, &[vec![0; 22], bitmap()].concat()),
        ]
        .concat();
        let placeable = [&b"\xD7\xCD\xC6\x9A"[..], &[0; 18], &wmf].concat();
        for bytes in [&wmf, &placeable] {
            let drawing = read_drawing(bytes).unwrap();
            assert_eq!(drawing.text, "SEC\nRET\n");
            assert_eq!(drawing.pictures, [bitmap_file(&bitmap()).unwrap()]);
        }
    }

    #[test]
    fn a_drawing_that_is_cut_short_is_read_as_far_as_it_goes() {
        assert_eq!(read_drawing(b"text"), None);
        let whole = emf(&[
            (83, vec![0xFF; 80]),
            (81, vec![0xFF; 80]),
            (70, vec![0xFF; 40]),
        ]);
        for len in 44..whole.len() {
            assert!(read_drawing(&whole[..len]).is_some());
        }
        let mut endless = emf(&[(84, vec![0; 80])]);
        endless[92..96].copy_from_slice(&0u32.to_le_bytes());
        assert!(read_drawing(&endless).is_some());
    }
}
