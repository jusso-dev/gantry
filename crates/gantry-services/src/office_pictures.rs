//! Pictures in legacy Office files (`.doc`, `.xls`, `.ppt`) and RTF, taken out as files of their own
//! so that they are read like any other.
//!
//! Pictures made of drawing instructions (EMF, WMF, and PICT) are left where they are.

use crate::xls::record;

/// The types of a stored picture (MS-ODRAW 2.2.23): JPEG, PNG, bitmap, TIFF, and JPEG for print.
const JPEG: u16 = 0xF01D;
const PNG: u16 = 0xF01E;
const BITMAP: u16 = 0xF01F;
const TIFF: u16 = 0xF029;
const PRINT_JPEG: u16 = 0xF02A;

/// Records of an Excel workbook that hold its pictures, and those of its page headers.
const DRAWING_GROUP: u16 = 0x00EB;
const HEADER_PICTURE: u16 = 0x0866;
const CONTINUE: u16 = 0x003C;

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(data.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

/// Every picture in a stream of a Word or PowerPoint file. Other parts of the file point at them, so
/// this looks at every position.
pub(crate) fn stored_pictures(stream: &[u8]) -> Vec<Vec<u8>> {
    let mut found = Vec::new();
    let mut at = 0;
    while at + 8 <= stream.len() {
        match stored_picture(&stream[at..]) {
            Some((picture, len)) => {
                found.push(picture);
                at += len;
            }
            None => at += 1,
        }
    }
    found
}

/// The picture whose record starts `data`, and the length of the record.
fn stored_picture(data: &[u8]) -> Option<(Vec<u8>, usize)> {
    let (options, kind) = (u16_at(data, 0)?, u16_at(data, 2)?);
    if options & 0xF != 0 || !matches!(kind, JPEG | PNG | BITMAP | TIFF | PRINT_JPEG) {
        return None;
    }
    // A picture that is cut short is still taken, so that it is reported as unreadable.
    let end = (u32_at(data, 4)? as usize)
        .saturating_add(8)
        .min(data.len());
    // One or two checksums and a tag come before the picture itself.
    let checksums = if options >> 4 & 1 == 1 { 32 } else { 16 };
    let picture = data.get(8 + checksums + 1..end)?;
    let picture = match kind {
        JPEG | PRINT_JPEG if picture.starts_with(b"\xFF\xD8") => picture.to_vec(),
        PNG if picture.starts_with(b"\x89PNG") => picture.to_vec(),
        TIFF if picture.starts_with(b"II*\0") || picture.starts_with(b"MM\0*") => picture.to_vec(),
        BITMAP => bitmap_file(picture)?,
        _ => return None,
    };
    Some((picture, end))
}

/// A bitmap as a `.bmp` file, which starts with a header that Office leaves out.
fn bitmap_file(bitmap: &[u8]) -> Option<Vec<u8>> {
    const BITFIELDS: u32 = 3;
    let header = u32_at(bitmap, 0)?;
    let (depth, colours, masks) = match header {
        // The oldest kind, with three bytes for each colour.
        12 => (u16_at(bitmap, 10)?, 0, 0),
        40 | 52 | 56 | 108 | 124 => {
            let has_masks = header == 40 && u32_at(bitmap, 16)? == BITFIELDS;
            let masks = if has_masks { 12 } else { 0 };
            (u16_at(bitmap, 14)?, u32_at(bitmap, 32)?, masks)
        }
        _ => return None,
    };
    let colours = match (colours, depth) {
        (0, 1 | 4 | 8) => 1 << depth,
        (0, _) => 0,
        (given, _) => given.min(256),
    };
    let colour_size = if header == 12 { 3 } else { 4 };
    let pixels = 14 + header + masks + colours * colour_size;
    let mut file = b"BM".to_vec();
    file.extend((bitmap.len() as u32).saturating_add(14).to_le_bytes());
    file.extend([0; 4]);
    file.extend(pixels.to_le_bytes());
    file.extend(bitmap);
    Some(file)
}

/// Every picture in the main stream of an Excel workbook, which cuts them into records of 8 KB.
pub(crate) fn workbook_pictures(stream: &[u8]) -> Vec<Vec<u8>> {
    let mut drawings = Vec::new();
    let mut continues = false;
    let mut at = 0;
    while let Some((kind, data)) = record(stream, at) {
        at += 4 + data.len();
        match kind {
            DRAWING_GROUP => drawings.extend(data),
            HEADER_PICTURE => drawings.extend(data.get(14..).unwrap_or_default()),
            CONTINUE if continues => drawings.extend(data),
            _ => {
                continues = false;
                continue;
            }
        }
        continues = true;
    }
    stored_pictures(&drawings)
}

/// Every picture in an RTF document.
pub(crate) fn rtf_pictures(text: &[u8]) -> Vec<Vec<u8>> {
    const WORD: &[u8] = b"\\pict";
    let mut found = Vec::new();
    let mut at = 0;
    while let Some(next) = text[at..].windows(WORD.len()).position(|w| w == WORD) {
        at += next + WORD.len();
        if !text.get(at).is_some_and(u8::is_ascii_alphabetic) {
            let (picture, len) = rtf_picture(&text[at..]);
            found.extend(picture);
            at += len;
        }
    }
    found
}

/// The picture in what follows `\pict`, and how much of the text it takes up.
fn rtf_picture(text: &[u8]) -> (Option<Vec<u8>>, usize) {
    #[derive(Clone, Copy)]
    enum Kind {
        File,
        Bitmap,
        Drawing,
    }
    let mut kind = Kind::File;
    let mut data = Vec::new();
    let mut half: Option<u8> = None;
    // Groups inside this one describe the picture, in hexadecimal digits too.
    let mut depth = 0;
    let mut at = 0;
    while let Some(&byte) = text.get(at) {
        at += 1;
        match byte {
            b'{' => depth += 1,
            b'}' if depth == 0 => break,
            b'}' => depth -= 1,
            b'\\' => {
                let letters = text[at..].iter().take_while(|b| b.is_ascii_alphabetic());
                let word = &text[at..at + letters.count()];
                // A symbol, such as `\*`, is one character long.
                at += word.len().max(1);
                let number = text.get(at..).unwrap_or_default().iter();
                let number = number
                    .take_while(|b| b.is_ascii_digit() || **b == b'-')
                    .count();
                let number = text.get(at..at + number).unwrap_or_default();
                if !word.is_empty() {
                    at += number.len();
                    at += usize::from(text.get(at) == Some(&b' '));
                }
                match word {
                    b"dibitmap" => kind = Kind::Bitmap,
                    b"emfblip" | b"wmetafile" | b"macpict" | b"pmmetafile" | b"wbitmap" => {
                        kind = Kind::Drawing;
                    }
                    // That many bytes follow as they are.
                    b"bin" => {
                        let len = std::str::from_utf8(number)
                            .ok()
                            .and_then(|n| n.parse().ok());
                        let end = at.saturating_add(len.unwrap_or(0)).min(text.len());
                        let bytes = text.get(at..end).unwrap_or_default();
                        if depth == 0 {
                            data.extend(bytes);
                        }
                        at += bytes.len();
                    }
                    _ => {}
                }
            }
            _ if depth == 0 => {
                if let Some(digit) = char::from(byte).to_digit(16) {
                    match half.take() {
                        Some(high) => data.push(high << 4 | digit as u8),
                        None => half = Some(digit as u8),
                    }
                }
            }
            _ => {}
        }
    }
    let picture = match kind {
        _ if data.is_empty() => None,
        Kind::File => Some(data),
        Kind::Bitmap => bitmap_file(&data),
        Kind::Drawing => None,
    };
    (picture, at.min(text.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PICTURE: &[u8] = b"\x89PNG and the rest";

    fn stored(options: u16, kind: u16, picture: &[u8]) -> Vec<u8> {
        let checksums = if options >> 4 & 1 == 1 { 32 } else { 16 };
        let body = [&vec![7; checksums][..], &[0xFF], picture].concat();
        let mut out = [options.to_le_bytes(), kind.to_le_bytes()].concat();
        out.extend((body.len() as u32).to_le_bytes());
        out.extend(body);
        out
    }

    #[test]
    fn stored_pictures_are_found_wherever_they_are() {
        let one = stored(0x6E00, PNG, PICTURE);
        let two = stored(0x6E10, PNG, PICTURE);
        let stream = [b"text \x1E\xF0".as_slice(), &one, b"x", &two, b"end"].concat();
        assert_eq!(stored_pictures(&stream), [PICTURE, PICTURE]);
        // One that is cut short is not lost.
        let cut = &one[..one.len() - 5];
        assert_eq!(stored_pictures(cut), [&PICTURE[..PICTURE.len() - 5]]);
        assert!(stored_pictures(&stored(0x6E00, PNG, b"something else")).is_empty());
        assert!(stored_pictures(&stored(0x3D40, 0xF01A, PICTURE)).is_empty());
    }

    #[test]
    fn a_picture_that_excel_cut_up_is_put_together() {
        let whole = stored(0x6E00, PNG, PICTURE);
        let record = |kind: u16, data: &[u8]| {
            let len = data.len() as u16;
            [&kind.to_le_bytes()[..], &len.to_le_bytes(), data].concat()
        };
        let stream = [
            record(0x0809, &[0; 16]),
            record(CONTINUE, b"of something else"),
            record(DRAWING_GROUP, &whole[..12]),
            record(DRAWING_GROUP, &whole[12..20]),
            record(CONTINUE, &whole[20..]),
            record(HEADER_PICTURE, &[&[0; 14][..], &whole].concat()),
        ];
        assert_eq!(workbook_pictures(&stream.concat()), [PICTURE, PICTURE]);
    }

    #[test]
    fn pictures_in_rtf_are_found() {
        let digits = hex::encode(PICTURE);
        let (start, end) = digits.split_at(7);
        let mut rtf = format!(
            r"{{\rtf1 \picture no {{\*\shppict{{\pict{{\*\picprop{{\sn 1234}}}}\picw10\pngblip
              {{\*\blipuid 0123456789abcdef}}{start}
              {end}}}}}{{\nonshppict{{\pict\wmetafile8 0100}}}}{{\pict\pngblip\bin{} ",
            PICTURE.len()
        )
        .into_bytes();
        rtf.extend(PICTURE);
        rtf.extend(b"}}");
        assert_eq!(rtf_pictures(&rtf), [PICTURE, PICTURE]);
        for odd in [
            r"{\rtf1{\pict",
            r"{\rtf1{\pict\",
            r"{\pict\bin999999999999 a}",
            r"{\pict\bin-1 a}",
        ] {
            rtf_pictures(odd.as_bytes());
        }
    }

    #[test]
    fn a_bitmap_gets_the_header_that_office_leaves_out() {
        // Two rows of two pixels, with a table of two colours.
        let mut bitmap = Vec::new();
        for part in [40u32, 2, 2, 1 | 1 << 16, 0, 8, 0, 0, 0, 0] {
            bitmap.extend(part.to_le_bytes());
        }
        bitmap.extend([0, 0, 0, 0, 255, 255, 255, 0]);
        bitmap.extend([0b0100_0000, 0, 0, 0, 0b1000_0000, 0, 0, 0]);
        let file = stored_pictures(&stored(0x7A80, BITMAP, &bitmap)).remove(0);
        let picture = image::load_from_memory(&file).unwrap().into_luma8();
        assert_eq!(picture.as_raw(), &[255, 0, 0, 255]);
        assert_eq!(bitmap_file(&[41, 0, 0, 0]), None);
    }
}
