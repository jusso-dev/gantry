//! Pictures in legacy Office files (`.doc`, `.xls`, `.ppt`) and RTF, taken out as files of their own
//! so that they are read like any other.
//!
//! Drawings (EMF and WMF) are taken out too, because Office compresses them.

use std::io::Read;
use std::ops::Range;

use crate::picture_text;
use crate::xls::record;

/// The types of a stored picture (MS-ODRAW 2.2.23): JPEG, PNG, bitmap, TIFF, and JPEG for print.
const JPEG: u16 = 0xF01D;
const PNG: u16 = 0xF01E;
const BITMAP: u16 = 0xF01F;
const TIFF: u16 = 0xF029;
const PRINT_JPEG: u16 = 0xF02A;
/// The same for drawings.
const EMF: u16 = 0xF01A;
const WMF: u16 = 0xF01B;
/// Most that one drawing may unpack to.
const MAX_DRAWING_BYTES: u64 = 32 * 1024 * 1024;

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

/// The pictures and drawings in a stream.
#[derive(Debug, Default)]
pub(crate) struct Pictures {
    /// Every drawing, and every picture if those can be read.
    pub files: Vec<Vec<u8>>,
    /// Where they all are, whether they can be read or not.
    pub places: Vec<Range<usize>>,
}

/// The pictures in a stream of a Word or PowerPoint file. Other parts of the file point at them, so
/// this looks at every position.
pub(crate) fn stored_pictures(stream: &[u8]) -> Pictures {
    let mut found = Pictures::default();
    let mut at = 0;
    while at + 8 <= stream.len() {
        match stored_picture(&stream[at..]) {
            Some((picture, len)) => {
                found.files.extend(picture);
                found.places.push(at..at + len);
                at += len;
            }
            None => at += 1,
        }
    }
    found
}

/// The picture whose record starts `data`, unless pictures cannot be read, and the length of the
/// record. `None` if there is no such record.
fn stored_picture(data: &[u8]) -> Option<(Option<Vec<u8>>, usize)> {
    let (options, kind) = (u16_at(data, 0)?, u16_at(data, 2)?);
    let is_picture = matches!(kind, JPEG | PNG | BITMAP | TIFF | PRINT_JPEG);
    let is_drawing = matches!(kind, EMF | WMF);
    if options & 0xF != 0 || !(is_drawing || is_picture) {
        return None;
    }
    // A picture that is cut short is still taken, so that it is reported as unreadable.
    let end = (u32_at(data, 4)? as usize)
        .saturating_add(8)
        .min(data.len());
    // One or two checksums and a tag come before the picture itself.
    let checksums = if options >> 4 & 1 == 1 { 32 } else { 16 };
    if is_drawing {
        return Some((Some(stored_drawing(data.get(8 + checksums..end)?)?), end));
    }
    let picture = data.get(8 + checksums + 1..end)?;
    let picture = match kind {
        JPEG | PRINT_JPEG if picture.starts_with(b"\xFF\xD8") => picture.to_vec(),
        PNG if picture.starts_with(b"\x89PNG") => picture.to_vec(),
        TIFF if picture.starts_with(b"II*\0") || picture.starts_with(b"MM\0*") => picture.to_vec(),
        BITMAP => bitmap_file(picture)?,
        _ => return None,
    };
    Some((picture_text::is_enabled().then_some(picture), end))
}

/// A drawing, which is nearly always compressed.
fn stored_drawing(data: &[u8]) -> Option<Vec<u8>> {
    const NOT_COMPRESSED: u8 = 0xFE;
    let (header, content) = data.split_at_checked(34)?;
    if header[32] == NOT_COMPRESSED {
        return Some(content.to_vec());
    }
    let mut out = Vec::new();
    let mut content = flate2::read::ZlibDecoder::new(content).take(MAX_DRAWING_BYTES);
    // What comes before any damage is still worth reading.
    let _ = content.read_to_end(&mut out);
    (!out.is_empty()).then_some(out)
}

/// A bitmap as a `.bmp` file, which starts with a header that Office leaves out.
pub(crate) fn bitmap_file(bitmap: &[u8]) -> Option<Vec<u8>> {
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

/// The same for the main stream of an Excel workbook, which cuts them into records of 8 KB.
pub(crate) fn workbook_pictures(stream: &[u8]) -> Pictures {
    let mut drawings = Vec::new();
    let mut places = Vec::new();
    let mut continues = false;
    let mut at = 0;
    while let Some((kind, data)) = record(stream, at) {
        let place = at + 4..at + 4 + data.len();
        at = place.end;
        match kind {
            DRAWING_GROUP => drawings.extend(data),
            HEADER_PICTURE => drawings.extend(data.get(14..).unwrap_or_default()),
            CONTINUE if continues => drawings.extend(data),
            _ => {
                continues = false;
                continue;
            }
        }
        places.push(place);
        continues = true;
    }
    let found = stored_pictures(&drawings);
    if found.places.is_empty() {
        places.clear();
    }
    Pictures {
        files: found.files,
        places,
    }
}

/// Every drawing in an RTF document, and every picture if those can be read.
pub(crate) fn rtf_pictures(text: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    const WORD: &[u8] = b"\\pict";
    let mut found = Vec::new();
    let mut at = 0;
    while let Some(next) = text[at..].windows(WORD.len()).position(|w| w == WORD) {
        at += next + WORD.len();
        if !text.get(at).is_some_and(u8::is_ascii_alphabetic) {
            let (picture, len) = rtf_picture(&text[at..])?;
            found.extend(picture);
            at += len;
        }
    }
    Ok(found)
}

/// The picture in what follows `\pict`, and how much of the text it takes up. It is an error if there
/// is anything among the hexadecimal digits that does not belong there: some programs skip it, and
/// others stop, so nobody can say what they show.
fn rtf_picture(text: &[u8]) -> Result<(Option<Vec<u8>>, usize), String> {
    #[derive(Clone, Copy)]
    enum Kind {
        File,
        Bitmap,
        Drawing,
        Other,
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
                    b"emfblip" | b"wmetafile" => kind = Kind::Drawing,
                    b"macpict" | b"pmmetafile" | b"wbitmap" => kind = Kind::Other,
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
                } else if !byte.is_ascii_whitespace() && byte != 0 {
                    return Err("a picture could not be read".to_string());
                }
            }
            _ => {}
        }
    }
    let picture = match kind {
        _ if data.is_empty() => None,
        Kind::Drawing => Some(data),
        Kind::Other => None,
        _ if !picture_text::is_enabled() => None,
        Kind::File => Some(data),
        Kind::Bitmap => bitmap_file(&data),
    };
    Ok((picture, at.min(text.len())))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PICTURE: &[u8] = b"\x89PNG and the rest";

    fn start() {
        picture_text::enable_without_models(std::time::Duration::from_secs(5));
    }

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
        start();
        let one = stored(0x6E00, PNG, PICTURE);
        let two = stored(0x6E10, PNG, PICTURE);
        let stream = [b"text \x1E\xF0".as_slice(), &one, b"x", &two, b"end"].concat();
        assert_eq!(stored_pictures(&stream).files, [PICTURE, PICTURE]);
        // One that is cut short is not lost.
        let cut = &one[..one.len() - 5];
        assert_eq!(stored_pictures(cut).files, [&PICTURE[..PICTURE.len() - 5]]);
        assert!(stored_pictures(&stored(0x6E00, PNG, b"something else"))
            .files
            .is_empty());
        assert!(stored_pictures(&stored(0x5420, 0xF01C, PICTURE))
            .files
            .is_empty());
    }

    #[test]
    fn a_picture_that_excel_cut_up_is_put_together() {
        start();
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
        assert_eq!(
            workbook_pictures(&stream.concat()).files,
            [PICTURE, PICTURE]
        );
    }

    #[test]
    fn pictures_in_rtf_are_found() {
        start();
        let digits = hex::encode(PICTURE);
        let (start, end) = digits.split_at(7);
        let mut rtf = format!(
            r"{{\rtf1 \picture no {{\*\shppict{{\pict{{\*\picprop{{\sn 1234}}}}\picw10\pngblip
              {{\*\blipuid 0123456789abcdef}}{start}
              {end}}}}}{{\nonshppict{{\pict\macpict 0100}}}}{{\pict\pngblip\bin{} ",
            PICTURE.len()
        )
        .into_bytes();
        rtf.extend(PICTURE);
        rtf.extend(b"}}");
        assert_eq!(rtf_pictures(&rtf).unwrap(), [PICTURE, PICTURE]);
        for odd in [
            r"{\rtf1{\pict",
            r"{\rtf1{\pict\",
            r"{\pict\bin999999999999 a}",
            r"{\pict\bin-1 a}",
        ] {
            let _ = rtf_pictures(odd.as_bytes());
        }
    }

    #[test]
    fn drawings_are_unpacked() {
        let mut packed = flate2::write::ZlibEncoder::new(Vec::new(), Default::default());
        std::io::Write::write_all(&mut packed, b"a drawing").unwrap();
        let with_header = |kind: u8, content: &[u8]| {
            let mut header = [0; 34];
            header[32] = kind;
            // `stored` adds the tag that pictures have and drawings do not.
            let mut out = stored(0x3D40, EMF, &[&header[..], content].concat());
            out.remove(24);
            let len = u32_at(&out, 4).unwrap() - 1;
            out[4..8].copy_from_slice(&len.to_le_bytes());
            out
        };
        let stream = [
            with_header(0, &packed.finish().unwrap()),
            with_header(0xFE, b"as it is"),
        ];
        let expected = [b"a drawing".to_vec(), b"as it is".to_vec()];
        assert_eq!(stored_pictures(&stream.concat()).files, expected);
        let rtf = br"{\rtf1{\pict\emfblip 6162}{\pict\wmetafile8 6364}{\pict\macpict 65}}";
        assert_eq!(rtf_pictures(rtf).unwrap(), [b"ab", b"cd"]);
        // What comes after this is shifted by half a byte for whoever skips it.
        assert!(rtf_pictures(br"{\rtf1{\pict\pngblip 61x2063}}").is_err());
    }

    #[test]
    fn a_bitmap_gets_the_header_that_office_leaves_out() {
        start();
        // Two rows of two pixels, with a table of two colours.
        let mut bitmap = Vec::new();
        for part in [40u32, 2, 2, 1 | 1 << 16, 0, 8, 0, 0, 0, 0] {
            bitmap.extend(part.to_le_bytes());
        }
        bitmap.extend([0, 0, 0, 0, 255, 255, 255, 0]);
        bitmap.extend([0b0100_0000, 0, 0, 0, 0b1000_0000, 0, 0, 0]);
        let file = stored_pictures(&stored(0x7A80, BITMAP, &bitmap))
            .files
            .remove(0);
        let picture = image::load_from_memory(&file).unwrap().into_luma8();
        assert_eq!(picture.as_raw(), &[255, 0, 0, 255]);
        assert_eq!(bitmap_file(&[41, 0, 0, 0]), None);
    }
}
