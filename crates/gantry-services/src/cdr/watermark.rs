use std::io::Cursor;

use anyhow::{anyhow, bail, Result};
use image::{DynamicImage, ExtendedColorType, Frame, ImageFormat, ImageReader, Limits, Rgba};
use lopdf::{dictionary, Dictionary, Document, Object, ObjectId, Stream};

const MAX_WATERMARK_LABEL_CHARS: usize = 96;
const DEFAULT_WATERMARK_LABEL: &str = "Sanitized by Gantry CDR";
const MAX_WATERMARK_IMAGE_DIM: u32 = 16_384;
const MAX_WATERMARK_IMAGE_PIXELS: u64 = super::image::MAX_IMAGE_PIXELS;
const MAX_WATERMARK_IMAGE_ALLOC: u64 = 210 * 1024 * 1024;
const WATERMARK_FONT_RESOURCE_NAME: &str = "GantryWmF1";

/// Sanitize a watermark provenance label to printable ASCII (`0x20..=0x7E`),
/// collapsed and trimmed to at most 96 characters.
fn sanitize_watermark_label(label: &str) -> String {
    let mut out = String::with_capacity(label.len().min(MAX_WATERMARK_LABEL_CHARS));
    let mut prev_space = false;
    for ch in label.chars() {
        if out.len() >= MAX_WATERMARK_LABEL_CHARS {
            break;
        }
        if ch.is_ascii_graphic() {
            out.push(ch);
            prev_space = false;
        } else if matches!(ch, ' ' | '\t' | '\r' | '\n') && !out.is_empty() && !prev_space {
            out.push(' ');
            prev_space = true;
        }
    }
    let trimmed = out.trim().to_string();
    if trimmed.is_empty() {
        DEFAULT_WATERMARK_LABEL.to_string()
    } else {
        trimmed
    }
}

/// Escape a printable ASCII string for a PDF literal string `(...)`.
fn escape_pdf_literal_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            c if (0x20..=0x7E).contains(&(c as u32)) => out.push(c),
            _ => {}
        }
    }
    out
}

/// Walk `/Parent` references up to 16 hops to locate an inherited `/Resources` dictionary.
fn find_inherited_resources(doc: &Document, page_id: ObjectId) -> Option<Dictionary> {
    let mut current_id = page_id;
    for _ in 0..16 {
        let parent_id = match doc.get_dictionary(current_id).ok()?.get(b"Parent").ok()? {
            Object::Reference(id) => *id,
            _ => return None,
        };
        let parent_dict = doc.get_dictionary(parent_id).ok()?;
        match parent_dict.get(b"Resources") {
            Ok(Object::Dictionary(d)) => return Some(d.clone()),
            Ok(Object::Reference(res_id)) => {
                if let Ok(d) = doc.get_dictionary(*res_id) {
                    return Some(d.clone());
                }
            }
            _ => {}
        }
        current_id = parent_id;
    }
    None
}

enum ResourcesTarget {
    Indirect(ObjectId),
    Inline,
    Missing,
}

enum ContentsTarget {
    Missing,
    IndirectArray(ObjectId),
    IndirectStream(ObjectId),
    InlineArray,
}

/// Apply a subtle bottom-left provenance text stamp on Page 1 of a PDF document using the
/// built-in PDF standard `/BaseFont /Helvetica` at 8pt light gray (`0.45 0.45 0.45 rg`).
///
/// Requires zero external fonts or FFI libraries and preserves existing page content and resources.
pub fn apply_pdf_watermark(pdf_bytes: &[u8], label: &str) -> Result<Vec<u8>> {
    if pdf_bytes.is_empty() {
        bail!("Cannot apply PDF watermark to empty input");
    }

    let mut doc = Document::load_mem(pdf_bytes)
        .map_err(|e| anyhow!("Failed to load PDF for watermarking: {e}"))?;
    if doc.is_encrypted() || doc.trailer.has(b"Encrypt") {
        bail!("Cannot apply PDF watermark to encrypted PDF");
    }

    let pages = doc.get_pages();
    let page_id = *pages
        .values()
        .next()
        .ok_or_else(|| anyhow!("PDF document contains no pages"))?;

    let clean_label = sanitize_watermark_label(label);
    let escaped = escape_pdf_literal_string(&clean_label);

    // Register built-in Type1 Helvetica font (no external font embedding required)
    let font_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica",
    });

    // Save/restore graphics state (`q`..`Q`), set light gray fill, draw 8pt Helvetica bottom-left
    let content_ops = format!(
        "q\n0.45 0.45 0.45 rg\nBT\n/{WATERMARK_FONT_RESOURCE_NAME} 8 Tf\n1 0 0 1 18 14 Tm\n({escaped}) Tj\nET\nQ\n"
    );
    let wm_stream_id = doc.add_object(Stream::new(dictionary! {}, content_ops.into_bytes()));

    // 1. Attach `/GantryWmF1` font to Page 1's `/Resources` -> `/Font`
    let res_target = match doc
        .get_dictionary(page_id)
        .map_err(|e| anyhow!("Invalid Page 1 dictionary: {e}"))?
        .get(b"Resources")
    {
        Ok(Object::Reference(res_id)) => ResourcesTarget::Indirect(*res_id),
        Ok(Object::Dictionary(_)) => ResourcesTarget::Inline,
        _ => ResourcesTarget::Missing,
    };

    match res_target {
        ResourcesTarget::Indirect(res_id) => {
            let font_dict_ref = doc
                .get_dictionary(res_id)
                .ok()
                .and_then(|d| d.get(b"Font").ok())
                .and_then(|o| match o {
                    Object::Reference(fid) => Some(*fid),
                    _ => None,
                });
            if let Some(fid) = font_dict_ref {
                doc.get_dictionary_mut(fid)
                    .map_err(|e| anyhow!("Invalid indirect /Font dictionary: {e}"))?
                    .set(WATERMARK_FONT_RESOURCE_NAME, font_id);
            } else {
                let res_dict = doc
                    .get_dictionary_mut(res_id)
                    .map_err(|e| anyhow!("Invalid indirect /Resources dictionary: {e}"))?;
                match res_dict.get_mut(b"Font") {
                    Ok(Object::Dictionary(fonts)) => {
                        fonts.set(WATERMARK_FONT_RESOURCE_NAME, font_id);
                    }
                    _ => {
                        res_dict.set(
                            "Font",
                            dictionary! { WATERMARK_FONT_RESOURCE_NAME => font_id },
                        );
                    }
                }
            }
        }
        ResourcesTarget::Inline => {
            let font_dict_ref = doc
                .get_dictionary(page_id)
                .ok()
                .and_then(|p| p.get(b"Resources").ok())
                .and_then(|r| match r {
                    Object::Dictionary(d) => d.get(b"Font").ok(),
                    _ => None,
                })
                .and_then(|o| match o {
                    Object::Reference(fid) => Some(*fid),
                    _ => None,
                });
            if let Some(fid) = font_dict_ref {
                doc.get_dictionary_mut(fid)
                    .map_err(|e| anyhow!("Invalid indirect /Font dictionary: {e}"))?
                    .set(WATERMARK_FONT_RESOURCE_NAME, font_id);
            } else {
                let page_dict = doc
                    .get_dictionary_mut(page_id)
                    .map_err(|e| anyhow!("Invalid Page 1 dictionary: {e}"))?;
                if let Ok(Object::Dictionary(res_dict)) = page_dict.get_mut(b"Resources") {
                    match res_dict.get_mut(b"Font") {
                        Ok(Object::Dictionary(fonts)) => {
                            fonts.set(WATERMARK_FONT_RESOURCE_NAME, font_id);
                        }
                        _ => {
                            res_dict.set(
                                "Font",
                                dictionary! { WATERMARK_FONT_RESOURCE_NAME => font_id },
                            );
                        }
                    }
                }
            }
        }
        ResourcesTarget::Missing => {
            let mut res_dict = find_inherited_resources(&doc, page_id).unwrap_or_default();
            let mut cloned_fonts = match res_dict.get(b"Font") {
                Ok(Object::Dictionary(d)) => d.clone(),
                Ok(Object::Reference(fid)) => doc
                    .get_dictionary(*fid)
                    .cloned()
                    .unwrap_or_else(|_| Dictionary::new()),
                _ => Dictionary::new(),
            };
            cloned_fonts.set(WATERMARK_FONT_RESOURCE_NAME, font_id);
            res_dict.set("Font", Object::Dictionary(cloned_fonts));
            doc.get_dictionary_mut(page_id)
                .map_err(|e| anyhow!("Invalid Page 1 dictionary: {e}"))?
                .set("Resources", Object::Dictionary(res_dict));
        }
    }

    // 2. Append watermark content stream to Page 1's `/Contents`
    let contents_target = match doc
        .get_dictionary(page_id)
        .map_err(|e| anyhow!("Invalid Page 1 dictionary: {e}"))?
        .get(b"Contents")
    {
        Ok(Object::Reference(cid)) => match doc.get_object(*cid) {
            Ok(Object::Array(_)) => ContentsTarget::IndirectArray(*cid),
            _ => ContentsTarget::IndirectStream(*cid),
        },
        Ok(Object::Array(_)) => ContentsTarget::InlineArray,
        _ => ContentsTarget::Missing,
    };

    match contents_target {
        ContentsTarget::Missing => {
            doc.get_dictionary_mut(page_id)
                .map_err(|e| anyhow!("Invalid Page 1 dictionary: {e}"))?
                .set("Contents", wm_stream_id);
        }
        ContentsTarget::IndirectArray(arr_id) => {
            if let Ok(Object::Array(arr)) = doc.get_object_mut(arr_id) {
                arr.push(Object::Reference(wm_stream_id));
            } else {
                bail!("Unexpected non-array indirect /Contents target");
            }
        }
        ContentsTarget::IndirectStream(stream_id) => {
            doc.get_dictionary_mut(page_id)
                .map_err(|e| anyhow!("Invalid Page 1 dictionary: {e}"))?
                .set(
                    "Contents",
                    Object::Array(vec![
                        Object::Reference(stream_id),
                        Object::Reference(wm_stream_id),
                    ]),
                );
        }
        ContentsTarget::InlineArray => {
            let page_dict = doc
                .get_dictionary_mut(page_id)
                .map_err(|e| anyhow!("Invalid Page 1 dictionary: {e}"))?;
            if let Ok(Object::Array(arr)) = page_dict.get_mut(b"Contents") {
                arr.push(Object::Reference(wm_stream_id));
            } else {
                bail!("Unexpected non-array inline /Contents target");
            }
        }
    }

    let mut out = Vec::new();
    doc.save_to(&mut out)
        .map_err(|e| anyhow!("Failed to serialize watermarked PDF: {e}"))?;
    Ok(out)
}

/// Pure-Rust 5x7 ASCII bitmap font table covering printable ASCII `0x20..=0x7E` (95 glyphs).
/// Each `[u8; 7]` stores 7 rows top-to-bottom; bit 4 is leftmost pixel and bit 0 is rightmost.
const FONT_5X7: [[u8; 7]; 95] = [
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], // 0x20 ' '
    [0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04], // 0x21 '!'
    [0x0A, 0x0A, 0x00, 0x00, 0x00, 0x00, 0x00], // 0x22 '"'
    [0x0A, 0x1F, 0x0A, 0x0A, 0x1F, 0x0A, 0x00], // 0x23 '#'
    [0x04, 0x0F, 0x14, 0x0E, 0x05, 0x1E, 0x04], // 0x24 '$'
    [0x19, 0x19, 0x02, 0x04, 0x08, 0x13, 0x13], // 0x25 '%'
    [0x0C, 0x12, 0x14, 0x08, 0x15, 0x12, 0x0D], // 0x26 '&'
    [0x04, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00], // 0x27 '\''
    [0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02], // 0x28 '('
    [0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08], // 0x29 ')'
    [0x00, 0x04, 0x15, 0x0E, 0x15, 0x04, 0x00], // 0x2A '*'
    [0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00], // 0x2B '+'
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x08], // 0x2C ','
    [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00], // 0x2D '-'
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04], // 0x2E '.'
    [0x01, 0x01, 0x02, 0x04, 0x08, 0x10, 0x10], // 0x2F '/'
    [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E], // 0x30 '0'
    [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E], // 0x31 '1'
    [0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F], // 0x32 '2'
    [0x1F, 0x02, 0x04, 0x02, 0x01, 0x11, 0x0E], // 0x33 '3'
    [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02], // 0x34 '4'
    [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E], // 0x35 '5'
    [0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E], // 0x36 '6'
    [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08], // 0x37 '7'
    [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E], // 0x38 '8'
    [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C], // 0x39 '9'
    [0x00, 0x00, 0x04, 0x00, 0x00, 0x04, 0x00], // 0x3A ':'
    [0x00, 0x00, 0x04, 0x00, 0x00, 0x04, 0x08], // 0x3B ';'
    [0x02, 0x04, 0x08, 0x10, 0x08, 0x04, 0x02], // 0x3C '<'
    [0x00, 0x00, 0x1F, 0x00, 0x1F, 0x00, 0x00], // 0x3D '='
    [0x08, 0x04, 0x02, 0x01, 0x02, 0x04, 0x08], // 0x3E '>'
    [0x0E, 0x11, 0x01, 0x02, 0x04, 0x00, 0x04], // 0x3F '?'
    [0x0E, 0x11, 0x17, 0x15, 0x17, 0x10, 0x0E], // 0x40 '@'
    [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11], // 0x41 'A'
    [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E], // 0x42 'B'
    [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E], // 0x43 'C'
    [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C], // 0x44 'D'
    [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F], // 0x45 'E'
    [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10], // 0x46 'F'
    [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F], // 0x47 'G'
    [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11], // 0x48 'H'
    [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E], // 0x49 'I'
    [0x07, 0x02, 0x02, 0x02, 0x02, 0x12, 0x0C], // 0x4A 'J'
    [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11], // 0x4B 'K'
    [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F], // 0x4C 'L'
    [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11], // 0x4D 'M'
    [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11], // 0x4E 'N'
    [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E], // 0x4F 'O'
    [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10], // 0x50 'P'
    [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D], // 0x51 'Q'
    [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11], // 0x52 'R'
    [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E], // 0x53 'S'
    [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04], // 0x54 'T'
    [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E], // 0x55 'U'
    [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04], // 0x56 'V'
    [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11], // 0x57 'W'
    [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11], // 0x58 'X'
    [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04], // 0x59 'Y'
    [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F], // 0x5A 'Z'
    [0x0E, 0x08, 0x08, 0x08, 0x08, 0x08, 0x0E], // 0x5B '['
    [0x10, 0x10, 0x08, 0x04, 0x02, 0x01, 0x01], // 0x5C '\'
    [0x0E, 0x02, 0x02, 0x02, 0x02, 0x02, 0x0E], // 0x5D ']'
    [0x04, 0x0A, 0x11, 0x00, 0x00, 0x00, 0x00], // 0x5E '^'
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F], // 0x5F '_'
    [0x08, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00], // 0x60 '`'
    [0x00, 0x00, 0x0E, 0x01, 0x0F, 0x11, 0x0F], // 0x61 'a'
    [0x10, 0x10, 0x1E, 0x11, 0x11, 0x11, 0x1E], // 0x62 'b'
    [0x00, 0x00, 0x0E, 0x10, 0x10, 0x11, 0x0E], // 0x63 'c'
    [0x01, 0x01, 0x0F, 0x11, 0x11, 0x11, 0x0F], // 0x64 'd'
    [0x00, 0x00, 0x0E, 0x11, 0x1F, 0x10, 0x0E], // 0x65 'e'
    [0x06, 0x08, 0x1C, 0x08, 0x08, 0x08, 0x08], // 0x66 'f'
    [0x00, 0x00, 0x0F, 0x11, 0x0F, 0x01, 0x0E], // 0x67 'g'
    [0x10, 0x10, 0x1E, 0x11, 0x11, 0x11, 0x11], // 0x68 'h'
    [0x04, 0x00, 0x0C, 0x04, 0x04, 0x04, 0x0E], // 0x69 'i'
    [0x02, 0x00, 0x06, 0x02, 0x02, 0x12, 0x0C], // 0x6A 'j'
    [0x10, 0x10, 0x12, 0x14, 0x18, 0x14, 0x12], // 0x6B 'k'
    [0x0C, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E], // 0x6C 'l'
    [0x00, 0x00, 0x1A, 0x15, 0x15, 0x11, 0x11], // 0x6D 'm'
    [0x00, 0x00, 0x1E, 0x11, 0x11, 0x11, 0x11], // 0x6E 'n'
    [0x00, 0x00, 0x0E, 0x11, 0x11, 0x11, 0x0E], // 0x6F 'o'
    [0x00, 0x00, 0x1E, 0x11, 0x1E, 0x10, 0x10], // 0x70 'p'
    [0x00, 0x00, 0x0F, 0x11, 0x0F, 0x01, 0x01], // 0x71 'q'
    [0x00, 0x00, 0x16, 0x19, 0x10, 0x10, 0x10], // 0x72 'r'
    [0x00, 0x00, 0x0F, 0x10, 0x0E, 0x01, 0x1E], // 0x73 's'
    [0x08, 0x08, 0x1C, 0x08, 0x08, 0x09, 0x06], // 0x74 't'
    [0x00, 0x00, 0x11, 0x11, 0x11, 0x13, 0x0D], // 0x75 'u'
    [0x00, 0x00, 0x11, 0x11, 0x11, 0x0A, 0x04], // 0x76 'v'
    [0x00, 0x00, 0x11, 0x11, 0x15, 0x15, 0x0A], // 0x77 'w'
    [0x00, 0x00, 0x11, 0x0A, 0x04, 0x0A, 0x11], // 0x78 'x'
    [0x00, 0x00, 0x11, 0x11, 0x0F, 0x01, 0x0E], // 0x79 'y'
    [0x00, 0x00, 0x1F, 0x02, 0x04, 0x08, 0x1F], // 0x7A 'z'
    [0x02, 0x04, 0x04, 0x08, 0x04, 0x04, 0x02], // 0x7B '{'
    [0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04], // 0x7C '|'
    [0x08, 0x04, 0x04, 0x02, 0x04, 0x04, 0x08], // 0x7D '}'
    [0x00, 0x00, 0x08, 0x15, 0x02, 0x00, 0x00], // 0x7E '~'
];

fn glyph_5x7(byte: u8) -> &'static [u8; 7] {
    if (0x20..=0x7E).contains(&byte) {
        &FONT_5X7[(byte - 0x20) as usize]
    } else {
        &FONT_5X7[0]
    }
}

fn blend_rgba(dst: Rgba<u8>, src: [u8; 4]) -> Rgba<u8> {
    let sa = src[3] as u16;
    let inv = 255u16 - sa;
    let r = ((src[0] as u16 * sa + dst[0] as u16 * inv + 127) / 255) as u8;
    let g = ((src[1] as u16 * sa + dst[1] as u16 * inv + 127) / 255) as u8;
    let b = ((src[2] as u16 * sa + dst[2] as u16 * inv + 127) / 255) as u8;
    let a = (sa + (dst[3] as u16 * inv + 127) / 255).min(255) as u8;
    Rgba([r, g, b, a])
}

/// Apply a subtle bottom-right semi-transparent provenance watermark bar to a raster image
/// using a built-in pure-Rust 5x7 ASCII bitmap font, then re-encode to the matching image format.
///
/// Supported MIME types: `image/png`, `image/jpeg`, `image/gif`, `image/bmp`, `image/webp`.
pub fn apply_image_watermark(img_bytes: &[u8], mime: &str, label: &str) -> Result<Vec<u8>> {
    if img_bytes.is_empty() {
        bail!("Cannot apply image watermark to empty input");
    }

    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_WATERMARK_IMAGE_DIM);
    limits.max_image_height = Some(MAX_WATERMARK_IMAGE_DIM);
    limits.max_alloc = Some(MAX_WATERMARK_IMAGE_ALLOC);

    let mut reader = ImageReader::new(Cursor::new(img_bytes))
        .with_guessed_format()
        .map_err(|e| anyhow!("Failed to sniff image format for watermarking: {e}"))?;
    reader.limits(limits);

    let dyn_img = reader
        .decode()
        .map_err(|e| anyhow!("Failed to decode image for watermarking: {e}"))?;

    let (w, h) = (dyn_img.width(), dyn_img.height());
    if w == 0
        || h == 0
        || w > MAX_WATERMARK_IMAGE_DIM
        || h > MAX_WATERMARK_IMAGE_DIM
        || (w as u64).saturating_mul(h as u64) > MAX_WATERMARK_IMAGE_PIXELS
    {
        bail!("Image dimensions {w}x{h} exceed watermark safety limits");
    }

    let mut rgba = dyn_img.into_rgba8();
    let clean_label = sanitize_watermark_label(label);

    let scale: u32 = if w >= 800 && h >= 400 { 2 } else { 1 };
    let glyph_w = 5 * scale;
    let glyph_h = 7 * scale;
    let char_pitch = 6 * scale;
    let pad_x = 4 * scale;
    let pad_y = 3 * scale;
    let margin = 4 * scale;

    let max_bar_w = w.saturating_sub(margin.saturating_mul(2));
    let bar_h = glyph_h + pad_y * 2;

    if max_bar_w >= glyph_w + pad_x * 2 && h >= bar_h + margin {
        let usable_text_w = max_bar_w - pad_x * 2;
        let max_chars = ((usable_text_w + scale) / char_pitch) as usize;
        let visible_bytes = &clean_label.as_bytes()[..clean_label.len().min(max_chars.max(1))];
        let text_w = (visible_bytes.len() as u32)
            .saturating_mul(char_pitch)
            .saturating_sub(scale);
        let bar_w = (text_w + pad_x * 2).min(w);
        let bar_x = w.saturating_sub(bar_w + margin);
        let bar_y = h.saturating_sub(bar_h + margin);

        // Draw semi-transparent dark backdrop rectangle
        for y in bar_y..(bar_y + bar_h).min(h) {
            for x in bar_x..(bar_x + bar_w).min(w) {
                let dst = *rgba.get_pixel(x, y);
                rgba.put_pixel(x, y, blend_rgba(dst, [18, 20, 24, 155]));
            }
        }

        // Render 5x7 ASCII glyphs in soft light gray
        let text_x0 = bar_x + pad_x;
        let text_y0 = bar_y + pad_y;
        for (idx, &ch_byte) in visible_bytes.iter().enumerate() {
            let glyph = glyph_5x7(ch_byte);
            let gx = text_x0 + (idx as u32) * char_pitch;
            for (row_idx, &row_bits) in glyph.iter().enumerate() {
                for col in 0..5u32 {
                    if (row_bits >> (4 - col)) & 1 != 0 {
                        for sy in 0..scale {
                            for sx in 0..scale {
                                let px = gx + col * scale + sx;
                                let py = text_y0 + (row_idx as u32) * scale + sy;
                                if px < w && py < h {
                                    let dst = *rgba.get_pixel(px, py);
                                    rgba.put_pixel(px, py, blend_rgba(dst, [242, 244, 248, 225]));
                                }
                            }
                        }
                    }
                }
            }
        }
    } else if w >= 2 && h >= 2 {
        // Tiny image fallback: subtle 2x2 corner provenance tint without panicking
        for y in h.saturating_sub(2)..h {
            for x in w.saturating_sub(2)..w {
                let dst = *rgba.get_pixel(x, y);
                rgba.put_pixel(x, y, blend_rgba(dst, [18, 20, 24, 140]));
            }
        }
    }

    let mut out = Cursor::new(Vec::new());
    match mime.trim().to_ascii_lowercase().as_str() {
        "image/png" => {
            DynamicImage::ImageRgba8(rgba)
                .write_to(&mut out, ImageFormat::Png)
                .map_err(|e| anyhow!("Failed to encode watermarked PNG: {e}"))?;
        }
        "image/jpeg" | "image/jpg" => {
            let rgb = DynamicImage::ImageRgba8(rgba).into_rgb8();
            let mut enc = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, 90);
            enc.encode_image(&rgb)
                .map_err(|e| anyhow!("Failed to encode watermarked JPEG: {e}"))?;
        }
        "image/gif" => {
            let mut enc = image::codecs::gif::GifEncoder::new_with_speed(&mut out, 30);
            enc.encode_frame(Frame::new(rgba))
                .map_err(|e| anyhow!("Failed to encode watermarked GIF: {e}"))?;
        }
        "image/bmp" => {
            DynamicImage::ImageRgba8(rgba)
                .into_rgb8()
                .write_to(&mut out, ImageFormat::Bmp)
                .map_err(|e| anyhow!("Failed to encode watermarked BMP: {e}"))?;
        }
        "image/webp" => {
            let enc = image::codecs::webp::WebPEncoder::new_lossless(&mut out);
            enc.encode(
                rgba.as_raw(),
                rgba.width(),
                rgba.height(),
                ExtendedColorType::Rgba8,
            )
            .map_err(|e| anyhow!("Failed to encode watermarked WebP: {e}"))?;
        }
        other => {
            bail!("Unsupported image MIME type for watermarking: {other}");
        }
    }

    Ok(out.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_clean_pdf() -> Vec<u8> {
        let mut doc = Document::with_version("1.7");
        let pages_id = doc.new_object_id();
        let font_id = doc.add_object(dictionary! {
            "Type" => "Font",
            "Subtype" => "Type1",
            "BaseFont" => "Helvetica",
        });
        let content_id = doc.add_object(Stream::new(
            dictionary! {},
            b"BT /F1 12 Tf 72 720 Td (Original Clean Text) Tj ET".to_vec(),
        ));
        let page_id = doc.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id,
            "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
            "Contents" => content_id,
            "Resources" => dictionary! {
                "Font" => dictionary! {
                    "F1" => font_id,
                },
            },
        });
        doc.objects.insert(
            pages_id,
            Object::Dictionary(dictionary! {
                "Type" => "Pages",
                "Kids" => vec![page_id.into()],
                "Count" => 1,
            }),
        );
        let catalog_id = doc.add_object(dictionary! {
            "Type" => "Catalog",
            "Pages" => pages_id,
        });
        doc.trailer.set("Root", catalog_id);

        let mut buf = Vec::new();
        doc.save_to(&mut buf).unwrap();
        buf
    }

    #[test]
    fn pdf_watermark_stamps_page1_and_remains_valid_clean_pdf() {
        let pdf = make_clean_pdf();
        let stamped = apply_pdf_watermark(&pdf, "Gantry CDR (2026) \\ Verified")
            .expect("pdf watermark should succeed");
        assert!(stamped.starts_with(b"%PDF-"));

        let parsed = Document::load_mem(&stamped).expect("watermarked PDF must parse cleanly");
        assert_eq!(parsed.get_pages().len(), 1);
        let page_id = *parsed.get_pages().values().next().unwrap();
        let page_dict = parsed.get_dictionary(page_id).unwrap();
        assert!(matches!(page_dict.get(b"Contents"), Ok(Object::Array(a)) if a.len() == 2));

        let raw_text = String::from_utf8_lossy(&stamped);
        assert!(raw_text.contains("GantryWmF1"));
        assert!(raw_text.contains("0.45 0.45 0.45 rg"));
        assert!(raw_text.contains("Original Clean Text"));
    }

    #[test]
    fn pdf_watermark_fails_closed_on_corrupt_or_empty_input() {
        assert!(apply_pdf_watermark(b"", "label").is_err());
        assert!(apply_pdf_watermark(b"not a pdf", "label").is_err());
    }

    #[test]
    fn image_watermark_renders_across_supported_formats_and_handles_tiny_images() {
        let img = image::RgbaImage::from_pixel(240, 120, image::Rgba([255, 255, 255, 255]));
        let mut png_buf = Cursor::new(Vec::new());
        DynamicImage::ImageRgba8(img)
            .write_to(&mut png_buf, ImageFormat::Png)
            .unwrap();
        let png_bytes = png_buf.into_inner();

        for mime in [
            "image/png",
            "image/jpeg",
            "image/gif",
            "image/bmp",
            "image/webp",
        ] {
            let out = apply_image_watermark(&png_bytes, mime, "Gantry CDR Clean")
                .unwrap_or_else(|e| panic!("watermark failed for {mime}: {e}"));
            let decoded = image::load_from_memory(&out)
                .unwrap_or_else(|e| panic!("decode failed for {mime}: {e}"));
            assert_eq!(decoded.width(), 240);
            assert_eq!(decoded.height(), 120);
            // Verify bottom-right watermark bar backdrop darkened pixels compared to pure white
            let rgba_out = decoded.to_rgba8();
            let px = rgba_out.get_pixel(230, 104);
            assert!(px[0] < 200 && px[1] < 200 && px[2] < 200);
        }

        // Tiny 4x4 image must not panic
        let tiny = image::RgbaImage::from_pixel(4, 4, image::Rgba([200, 200, 200, 255]));
        let mut tiny_buf = Cursor::new(Vec::new());
        DynamicImage::ImageRgba8(tiny)
            .write_to(&mut tiny_buf, ImageFormat::Png)
            .unwrap();
        let tiny_out = apply_image_watermark(&tiny_buf.into_inner(), "image/png", "Tiny")
            .expect("tiny image watermark should not fail");
        assert!(image::load_from_memory(&tiny_out).is_ok());

        // Unsupported MIME fails closed
        assert!(apply_image_watermark(&png_bytes, "image/tiff", "Test").is_err());
    }
}
