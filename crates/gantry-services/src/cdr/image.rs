use std::io::Cursor;
use std::time::Instant;

use gantry_models::{CdrAnalysisReport, CdrOutcome, CdrPolicy, PolicyAction, ProcessingResultCode};
use image::{ImageFormat, ImageReader, Limits};

use super::{make_item, sha256_hex, ReportCollector};

const MAX_IMAGE_DIM: u32 = 16_384;
const MAX_IMAGE_PIXELS: u64 = 64_000_000;
const MAX_IMAGE_ALLOC_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SupportedImageFormat {
    Jpeg,
    Png,
    Gif,
    Bmp,
    WebP,
}

impl SupportedImageFormat {
    pub(crate) const fn mime(self) -> &'static str {
        match self {
            Self::Jpeg => "image/jpeg",
            Self::Png => "image/png",
            Self::Gif => "image/gif",
            Self::Bmp => "image/bmp",
            Self::WebP => "image/webp",
        }
    }

    const fn image_crate_format(self) -> ImageFormat {
        match self {
            Self::Jpeg => ImageFormat::Jpeg,
            Self::Png => ImageFormat::Png,
            Self::Gif => ImageFormat::Gif,
            Self::Bmp => ImageFormat::Bmp,
            Self::WebP => ImageFormat::WebP,
        }
    }
}

pub(crate) fn detect_image_format(
    bytes: &[u8],
    file_type: &str,
) -> Option<(SupportedImageFormat, &'static str)> {
    if bytes.len() >= 4 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF {
        return Some((SupportedImageFormat::Jpeg, "signature match"));
    }
    if bytes.len() >= 8 && &bytes[..8] == b"\x89PNG\r\n\x1a\n" {
        return Some((SupportedImageFormat::Png, "signature match"));
    }
    if bytes.len() >= 6 && (&bytes[..6] == b"GIF87a" || &bytes[..6] == b"GIF89a") {
        return Some((SupportedImageFormat::Gif, "signature match"));
    }
    if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some((SupportedImageFormat::WebP, "signature match"));
    }
    if bytes.len() >= 26 && &bytes[..2] == b"BM" {
        return Some((SupportedImageFormat::Bmp, "signature match"));
    }
    match file_type {
        "image/jpeg" if bytes.starts_with(&[0xFF, 0xD8]) => {
            Some((SupportedImageFormat::Jpeg, "signature match"))
        }
        "image/png" => Some((SupportedImageFormat::Png, "extension / metadata")),
        "image/gif" => Some((SupportedImageFormat::Gif, "extension / metadata")),
        "image/bmp" => Some((SupportedImageFormat::Bmp, "extension / metadata")),
        "image/webp" => Some((SupportedImageFormat::WebP, "extension / metadata")),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn protect_image(
    bytes: &[u8],
    format: SupportedImageFormat,
    detection_method: &str,
    file_type: &str,
    original_filename: &str,
    safe_name: &str,
    original_sha256: &str,
    policy: &CdrPolicy,
    started: Instant,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    let mut collector = ReportCollector::new();

    // 1. Structural inspection per format (detects EXIF/XMP/tEXt/COM metadata & trailing polyglots)
    let stripped_structural = match format {
        SupportedImageFormat::Jpeg => inspect_and_strip_jpeg(bytes, policy, &mut collector),
        SupportedImageFormat::Png => inspect_and_strip_png(bytes, policy, &mut collector),
        SupportedImageFormat::Gif => inspect_and_strip_gif(bytes, policy, &mut collector),
        SupportedImageFormat::Bmp => inspect_and_strip_bmp(bytes, policy, &mut collector),
        SupportedImageFormat::WebP => inspect_and_strip_webp(bytes, policy, &mut collector),
    };

    if collector.disallowed {
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "image-cdr",
                file_type,
                original_filename,
                safe_name.to_string(),
                format.mime().to_string(),
                bytes.len(),
                0,
                original_sha256,
                String::new(),
                detection_method,
                started,
                Vec::new(),
                None,
            ),
            None,
        );
    }

    // 2. Check dimensions against safety limits before decoding full pixel buffer
    let candidate_for_decode = stripped_structural.as_deref().unwrap_or(bytes);
    if let Some((w, h)) = probe_dimensions(candidate_for_decode, format) {
        if w == 0
            || h == 0
            || w > MAX_IMAGE_DIM
            || h > MAX_IMAGE_DIM
            || (w as u64).saturating_mul(h as u64) > MAX_IMAGE_PIXELS
        {
            collector.record_issue(
                4004,
                "IMG-DIMLIMIT",
                "image.structure",
                format!("{}/dimensions", format.mime()),
                format!(
                    "Image dimensions {w}x{h} exceed safety limits (max {MAX_IMAGE_DIM}x{MAX_IMAGE_DIM}, {MAX_IMAGE_PIXELS} pixels)"
                ),
                "high",
                ProcessingResultCode::StructuralLimitExceeded,
            );
            return (
                collector.into_report(
                    CdrOutcome::Disallowed,
                    policy,
                    "image-cdr",
                    file_type,
                    original_filename,
                    safe_name.to_string(),
                    format.mime().to_string(),
                    bytes.len(),
                    0,
                    original_sha256,
                    String::new(),
                    detection_method,
                    started,
                    Vec::new(),
                    None,
                ),
                None,
            );
        }
    }

    // 3. Attempt full pixel decode via `image` crate.
    //    - If dirty (collector.modified) AND metadata/trailing are not explicitly Allowed,
    //      re-encode pixels cleanly into a fresh container (destroying hidden bitstream payloads / polyglots)
    //      and log RemedyItem 4003 (IMG-REENCODE).
    //    - If already clean (no metadata, no trailing data), pixel decode verifies validity and we return
    //      CdrOutcome::Clean with 0 items for strict idempotency on Pass 2!
    let should_reencode = collector.modified
        && policy.image.metadata != PolicyAction::Allow
        && policy.image.trailing_data != PolicyAction::Allow;

    let decoded = decode_image_bounded(candidate_for_decode, format);

    let final_output = match decoded {
        Ok(dyn_img) => {
            if should_reencode {
                if let Some(reencoded) = encode_clean_image(&dyn_img, format) {
                    collector.record_remedy(
                        4003,
                        "IMG-REENCODE",
                        "image.structure",
                        format.mime(),
                        format!(
                            "Decoded pixel buffer ({}x{}) and cleanly re-encoded as {}",
                            dyn_img.width(),
                            dyn_img.height(),
                            format.mime()
                        ),
                        "low",
                    );
                    Some(reencoded)
                } else {
                    stripped_structural
                }
            } else if collector.modified {
                stripped_structural
            } else {
                None
            }
        }
        Err(_) => {
            collector.record_issue(
                4004,
                "IMG-CORRUPT",
                "image.structure",
                format.mime(),
                format!("Corrupt or undecodable {} image bitstream", format.mime()),
                "high",
                ProcessingResultCode::Rejected,
            );
            return (
                collector.into_report(
                    CdrOutcome::Disallowed,
                    policy,
                    "image-cdr",
                    file_type,
                    original_filename,
                    safe_name.to_string(),
                    format.mime().to_string(),
                    bytes.len(),
                    0,
                    original_sha256,
                    String::new(),
                    detection_method,
                    started,
                    Vec::new(),
                    None,
                ),
                None,
            );
        }
    };

    let (outcome, final_bytes, sanitized_sha256) = if let Some(out) = final_output {
        let sha = sha256_hex(&out);
        (CdrOutcome::Sanitised, out, sha)
    } else {
        (
            CdrOutcome::Clean,
            bytes.to_vec(),
            original_sha256.to_string(),
        )
    };

    let report = collector.into_report(
        outcome,
        policy,
        "image-cdr",
        file_type,
        original_filename,
        safe_name.to_string(),
        format.mime().to_string(),
        bytes.len(),
        final_bytes.len(),
        original_sha256,
        sanitized_sha256,
        detection_method,
        started,
        Vec::new(),
        None,
    );
    (report, Some(final_bytes))
}

fn bounded_limits() -> Limits {
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_IMAGE_DIM);
    limits.max_image_height = Some(MAX_IMAGE_DIM);
    limits.max_alloc = Some(MAX_IMAGE_ALLOC_BYTES);
    limits
}

fn probe_dimensions(bytes: &[u8], format: SupportedImageFormat) -> Option<(u32, u32)> {
    let mut reader = ImageReader::with_format(Cursor::new(bytes), format.image_crate_format());
    reader.limits(bounded_limits());
    reader.into_dimensions().ok()
}

fn decode_image_bounded(
    bytes: &[u8],
    format: SupportedImageFormat,
) -> image::ImageResult<image::DynamicImage> {
    let mut reader = ImageReader::with_format(Cursor::new(bytes), format.image_crate_format());
    reader.limits(bounded_limits());
    reader.decode()
}

fn encode_clean_image(
    dyn_img: &image::DynamicImage,
    format: SupportedImageFormat,
) -> Option<Vec<u8>> {
    let mut out = Cursor::new(Vec::new());
    let res = match format {
        SupportedImageFormat::Jpeg => {
            let rgb = dyn_img.to_rgb8();
            let mut enc = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, 90);
            enc.encode_image(&rgb)
        }
        SupportedImageFormat::Png => dyn_img.write_to(&mut out, ImageFormat::Png),
        SupportedImageFormat::Gif => {
            let rgba = dyn_img.to_rgba8();
            let mut enc = image::codecs::gif::GifEncoder::new(&mut out);
            enc.encode_frame(image::Frame::new(rgba))
        }
        SupportedImageFormat::Bmp => dyn_img.to_rgb8().write_to(&mut out, ImageFormat::Bmp),
        SupportedImageFormat::WebP => {
            let rgba = dyn_img.to_rgba8();
            let enc = image::codecs::webp::WebPEncoder::new_lossless(&mut out);
            enc.encode(
                rgba.as_raw(),
                rgba.width(),
                rgba.height(),
                image::ExtendedColorType::Rgba8,
            )
        }
    };
    res.ok().map(|_| out.into_inner())
}

// ----------------------------------------------------------------------------
// Format-specific structural parsers (metadata + trailing polyglot detection)
// ----------------------------------------------------------------------------

fn inspect_and_strip_jpeg(
    bytes: &[u8],
    policy: &CdrPolicy,
    collector: &mut ReportCollector,
) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(bytes.len());
    if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        collector.record_issue(
            4004,
            "IMG-CORRUPT",
            "image.structure",
            "jpeg/header",
            "Invalid JPEG file: missing SOI (FF D8) marker",
            "high",
            ProcessingResultCode::Rejected,
        );
        return None;
    }

    out.extend_from_slice(&[0xFF, 0xD8]);
    let mut pos = 2usize;
    let mut saw_eoi = false;
    let mut saw_valid_jfif_app0 = false;
    let mut segment_count = 1usize;

    while pos < bytes.len() {
        if bytes[pos] != 0xFF {
            collector.record_issue(
                4004,
                "IMG-CORRUPT",
                "image.structure",
                format!("jpeg/offset:0x{pos:x}"),
                "Malformed JPEG bitstream: expected 0xFF marker prefix",
                "high",
                ProcessingResultCode::Rejected,
            );
            break;
        }
        while pos < bytes.len() && bytes[pos] == 0xFF {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }

        let marker = bytes[pos];
        pos += 1;
        segment_count += 1;

        if marker == 0xD9 {
            out.extend_from_slice(&[0xFF, 0xD9]);
            saw_eoi = true;
            if pos < bytes.len() {
                let trailing_len = bytes.len() - pos;
                let keep_trailing = !collector.apply(
                    policy.image.trailing_data,
                    4002,
                    "IMG-TRAILING",
                    "image.trailing_data",
                    format!("jpeg/offset:0x{pos:x}"),
                    format!(
                        "Trailing polyglot data ({trailing_len} byte(s)) appended after JPEG EOI (FF D9)"
                    ),
                    "high",
                );
                if keep_trailing && policy.image.trailing_data == PolicyAction::Allow {
                    out.extend_from_slice(&bytes[pos..]);
                }
            }
            break;
        }

        if marker == 0x01 || (0xD0..=0xD8).contains(&marker) {
            out.extend_from_slice(&[0xFF, marker]);
            continue;
        }

        if pos + 2 > bytes.len() {
            collector.record_issue(
                4004,
                "IMG-CORRUPT",
                "image.structure",
                format!("jpeg/marker:0xFF{marker:02X}"),
                "Truncated JPEG marker length header",
                "high",
                ProcessingResultCode::Rejected,
            );
            break;
        }
        let seg_len = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
        if seg_len < 2 || pos + seg_len > bytes.len() {
            collector.record_issue(
                4004,
                "IMG-CORRUPT",
                "image.structure",
                format!("jpeg/marker:0xFF{marker:02X}"),
                format!("Invalid JPEG segment length ({seg_len})"),
                "high",
                ProcessingResultCode::Rejected,
            );
            break;
        }

        let seg_data = &bytes[pos..pos + seg_len];
        pos += seg_len;

        // Flag non-standard or duplicate JPEG APP0 segments (e.g. extra APP0, JFXX, thumbnails)
        if marker == 0xE0 {
            let is_standard_jfif = !saw_valid_jfif_app0
                && seg_data.len() == 16
                && &seg_data[2..7] == b"JFIF\0"
                && seg_data[14] == 0
                && seg_data[15] == 0;
            if is_standard_jfif {
                saw_valid_jfif_app0 = true;
            } else {
                let strip = collector.apply(
                    policy.image.metadata,
                    4001,
                    "IMG-METADATA",
                    "image.metadata",
                    "jpeg/APP0",
                    format!("Non-standard or extra JPEG APP0 segment ({seg_len} bytes)"),
                    "medium",
                );
                if !strip && policy.image.metadata == PolicyAction::Allow {
                    out.extend_from_slice(&[0xFF, marker]);
                    out.extend_from_slice(seg_data);
                }
                continue;
            }
        }

        if (0xE1..=0xEF).contains(&marker) || marker == 0xFE {
            let (code, loc, desc, risk) = if marker == 0xE1 {
                (
                    "IMG-EXIF",
                    "jpeg/APP1".to_string(),
                    format!("JPEG APP1 (EXIF/XMP) metadata segment ({seg_len} bytes)"),
                    "medium",
                )
            } else if marker == 0xFE {
                (
                    "IMG-COM",
                    "jpeg/COM".to_string(),
                    format!("JPEG COM comment segment ({seg_len} bytes)"),
                    "medium",
                )
            } else {
                let app_n = marker - 0xE0;
                (
                    "IMG-METADATA",
                    format!("jpeg/APP{app_n}"),
                    format!("JPEG APP{app_n} ancillary metadata segment ({seg_len} bytes)"),
                    "low",
                )
            };

            let strip = collector.apply(
                policy.image.metadata,
                4001,
                code,
                "image.metadata",
                loc,
                desc,
                risk,
            );
            if !strip && policy.image.metadata == PolicyAction::Allow {
                out.extend_from_slice(&[0xFF, marker]);
                out.extend_from_slice(seg_data);
            }
            continue;
        }

        if matches!(
            marker,
            0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF
        ) && seg_data.len() >= 7
        {
            let height = u16::from_be_bytes([seg_data[3], seg_data[4]]) as u32;
            let width = u16::from_be_bytes([seg_data[5], seg_data[6]]) as u32;
            if width > MAX_IMAGE_DIM
                || height > MAX_IMAGE_DIM
                || (width as u64) * (height as u64) > MAX_IMAGE_PIXELS
            {
                collector.record_issue(
                    4004,
                    "IMG-DIMLIMIT",
                    "image.structure",
                    format!("jpeg/SOF{}", marker - 0xC0),
                    format!("JPEG frame dimensions {width}x{height} exceed limit"),
                    "high",
                    ProcessingResultCode::StructuralLimitExceeded,
                );
                return None;
            }
            collector.content_items.push(make_item(
                4003,
                "IMG-JPEG-SOF",
                "image.structure",
                format!("jpeg/SOF{}", marker - 0xC0),
                format!("Preserved JPEG frame ({width}x{height})"),
                "low",
                "inspected",
                1,
            ));
        }

        out.extend_from_slice(&[0xFF, marker]);
        out.extend_from_slice(seg_data);

        if marker == 0xDA {
            let scan_start = pos;
            while pos < bytes.len() {
                if bytes[pos] == 0xFF {
                    if pos + 1 >= bytes.len() {
                        pos += 1;
                        break;
                    }
                    let next = bytes[pos + 1];
                    if next == 0x00 || (0xD0..=0xD7).contains(&next) {
                        pos += 2;
                        continue;
                    }
                    if next == 0xFF {
                        pos += 1;
                        continue;
                    }
                    break;
                }
                pos += 1;
            }
            out.extend_from_slice(&bytes[scan_start..pos]);
        }
    }

    collector.object_count = segment_count;

    if !saw_eoi && !collector.disallowed {
        collector.record_issue(
            4004,
            "IMG-CORRUPT",
            "image.structure",
            "jpeg/eof",
            "Truncated JPEG file: missing EOI (FF D9) marker",
            "high",
            ProcessingResultCode::Rejected,
        );
        return None;
    }

    if collector.modified {
        Some(out)
    } else {
        None
    }
}

fn inspect_and_strip_png(
    bytes: &[u8],
    policy: &CdrPolicy,
    collector: &mut ReportCollector,
) -> Option<Vec<u8>> {
    const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    let mut out = Vec::with_capacity(bytes.len());

    if bytes.len() < 8 || &bytes[..8] != PNG_SIG {
        collector.record_issue(
            4004,
            "IMG-CORRUPT",
            "image.structure",
            "png/header",
            "Invalid PNG signature",
            "high",
            ProcessingResultCode::Rejected,
        );
        return None;
    }

    out.extend_from_slice(PNG_SIG);
    let mut pos = 8usize;
    let mut saw_ihdr = false;
    let mut saw_iend = false;
    let mut chunk_count = 0usize;

    while pos < bytes.len() {
        if pos + 12 > bytes.len() {
            collector.record_issue(
                4004,
                "IMG-CORRUPT",
                "image.structure",
                format!("png/offset:0x{pos:x}"),
                "Truncated PNG chunk header",
                "high",
                ProcessingResultCode::Rejected,
            );
            break;
        }

        let length =
            u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
                as usize;
        let chunk_type = &bytes[pos + 4..pos + 8];
        let Some(chunk_end) = pos.checked_add(12).and_then(|v| v.checked_add(length)) else {
            collector.record_issue(
                4004,
                "IMG-CORRUPT",
                "image.structure",
                format!("png/offset:0x{pos:x}"),
                "PNG chunk length overflow",
                "high",
                ProcessingResultCode::Rejected,
            );
            break;
        };
        if chunk_end > bytes.len() {
            collector.record_issue(
                4004,
                "IMG-CORRUPT",
                "image.structure",
                format!("png/offset:0x{pos:x}"),
                format!("Truncated PNG chunk payload (declared {length} bytes)"),
                "high",
                ProcessingResultCode::Rejected,
            );
            break;
        }

        let raw_chunk = &bytes[pos..chunk_end];
        let chunk_data = &bytes[pos + 8..pos + 8 + length];
        pos = chunk_end;
        chunk_count += 1;

        let is_preserved = matches!(
            chunk_type,
            b"IHDR"
                | b"PLTE"
                | b"IDAT"
                | b"IEND"
                | b"tRNS"
                | b"gAMA"
                | b"cHRM"
                | b"sRGB"
                | b"pHYs"
                | b"bKGD"
        );

        if chunk_type == b"IHDR" {
            saw_ihdr = true;
            if chunk_data.len() >= 8 {
                let width = u32::from_be_bytes([
                    chunk_data[0],
                    chunk_data[1],
                    chunk_data[2],
                    chunk_data[3],
                ]);
                let height = u32::from_be_bytes([
                    chunk_data[4],
                    chunk_data[5],
                    chunk_data[6],
                    chunk_data[7],
                ]);
                if width == 0
                    || height == 0
                    || width > MAX_IMAGE_DIM
                    || height > MAX_IMAGE_DIM
                    || (width as u64).saturating_mul(height as u64) > MAX_IMAGE_PIXELS
                {
                    collector.record_issue(
                        4004,
                        "IMG-DIMLIMIT",
                        "image.structure",
                        "png/IHDR",
                        format!("PNG dimensions {width}x{height} exceed safety limits"),
                        "high",
                        ProcessingResultCode::StructuralLimitExceeded,
                    );
                    return None;
                }
                collector.content_items.push(make_item(
                    4003,
                    "IMG-PNG-IHDR",
                    "image.structure",
                    "png/IHDR",
                    format!("Preserved PNG image header ({width}x{height})"),
                    "low",
                    "inspected",
                    1,
                ));
            }
        }

        if is_preserved {
            out.extend_from_slice(raw_chunk);
            if chunk_type == b"IEND" {
                saw_iend = true;
                if pos < bytes.len() {
                    let trailing_len = bytes.len() - pos;
                    let keep_trailing = !collector.apply(
                        policy.image.trailing_data,
                        4002,
                        "IMG-TRAILING",
                        "image.trailing_data",
                        format!("png/offset:0x{pos:x}"),
                        format!(
                            "Trailing polyglot data ({trailing_len} byte(s)) appended after PNG IEND chunk"
                        ),
                        "high",
                    );
                    if keep_trailing && policy.image.trailing_data == PolicyAction::Allow {
                        out.extend_from_slice(&bytes[pos..]);
                    }
                }
                break;
            }
            continue;
        }

        let type_str = String::from_utf8_lossy(chunk_type).into_owned();
        let (code, risk) = if chunk_type == b"eXIf" {
            ("IMG-EXIF", "medium")
        } else {
            ("IMG-METADATA", "low")
        };
        let strip = collector.apply(
            policy.image.metadata,
            4001,
            code,
            "image.metadata",
            format!("png/{type_str}"),
            format!("PNG ancillary/metadata chunk '{type_str}' ({length} bytes)"),
            risk,
        );
        if !strip && policy.image.metadata == PolicyAction::Allow {
            out.extend_from_slice(raw_chunk);
        }
    }

    collector.object_count = chunk_count.max(1);

    if (!saw_ihdr || !saw_iend) && !collector.disallowed {
        collector.record_issue(
            4004,
            "IMG-CORRUPT",
            "image.structure",
            "png/structure",
            "Malformed PNG: missing required IHDR or IEND chunk",
            "high",
            ProcessingResultCode::Rejected,
        );
        return None;
    }

    if collector.modified {
        Some(out)
    } else {
        None
    }
}

fn inspect_and_strip_gif(
    bytes: &[u8],
    policy: &CdrPolicy,
    collector: &mut ReportCollector,
) -> Option<Vec<u8>> {
    if bytes.len() < 14 || (&bytes[..6] != b"GIF87a" && &bytes[..6] != b"GIF89a") {
        collector.record_issue(
            4004,
            "IMG-CORRUPT",
            "image.structure",
            "gif/header",
            "Invalid GIF header",
            "high",
            ProcessingResultCode::Rejected,
        );
        return None;
    }

    let mut out = Vec::with_capacity(bytes.len());
    let packed = bytes[10];
    let has_gct = (packed & 0x80) != 0;
    let gct_size = if has_gct {
        3usize * (1usize << ((packed & 0x07) + 1))
    } else {
        0
    };
    let mut pos = 13 + gct_size;
    if pos > bytes.len() {
        collector.record_issue(
            4004,
            "IMG-CORRUPT",
            "image.structure",
            "gif/gct",
            "Truncated GIF global color table",
            "high",
            ProcessingResultCode::Rejected,
        );
        return None;
    }
    out.extend_from_slice(&bytes[..pos]);
    let mut blocks = 1usize;
    let mut saw_trailer = false;

    while pos < bytes.len() {
        let intro = bytes[pos];
        blocks += 1;
        match intro {
            0x3B => {
                // Trailer
                saw_trailer = true;
                out.push(0x3B);
                pos += 1;
                if pos < bytes.len() {
                    let trailing_len = bytes.len() - pos;
                    let keep = !collector.apply(
                        policy.image.trailing_data,
                        4002,
                        "IMG-TRAILING",
                        "image.trailing_data",
                        format!("gif/offset:0x{pos:x}"),
                        format!(
                            "Trailing polyglot data ({trailing_len} byte(s)) appended after GIF trailer (0x3B)"
                        ),
                        "high",
                    );
                    if keep && policy.image.trailing_data == PolicyAction::Allow {
                        out.extend_from_slice(&bytes[pos..]);
                    }
                }
                break;
            }
            0x21 => {
                // Extension block
                if pos + 2 > bytes.len() {
                    break;
                }
                let ext_start = pos;
                let label = bytes[pos + 1];
                pos += 2;
                // Skip sub-blocks
                while pos < bytes.len() {
                    let sub_len = bytes[pos] as usize;
                    pos += 1;
                    if sub_len == 0 {
                        break;
                    }
                    pos = pos.saturating_add(sub_len).min(bytes.len());
                }
                let ext_slice = &bytes[ext_start..pos];
                // Flag Comment (0xFE), PlainText (0x01), and Application (0xFF) extensions
                if matches!(label, 0xFE | 0x01 | 0xFF) {
                    let ext_kind = match label {
                        0xFE => "Comment",
                        0x01 => "PlainText",
                        _ => "Application",
                    };
                    let strip = collector.apply(
                        policy.image.metadata,
                        4001,
                        "IMG-METADATA",
                        "image.metadata",
                        format!("gif/ext:0x{label:02X}"),
                        format!(
                            "GIF {ext_kind} extension block (0x{label:02X}, {} bytes)",
                            ext_slice.len()
                        ),
                        "medium",
                    );
                    if !strip && policy.image.metadata == PolicyAction::Allow {
                        out.extend_from_slice(ext_slice);
                    }
                } else {
                    out.extend_from_slice(ext_slice);
                }
            }
            0x2C => {
                // Image Descriptor
                let img_start = pos;
                if pos + 10 > bytes.len() {
                    break;
                }
                let img_packed = bytes[pos + 9];
                let has_lct = (img_packed & 0x80) != 0;
                let lct_size = if has_lct {
                    3usize * (1usize << ((img_packed & 0x07) + 1))
                } else {
                    0
                };
                pos += 10 + lct_size;
                if pos >= bytes.len() {
                    break;
                }
                // LZW minimum code size
                pos += 1;
                while pos < bytes.len() {
                    let sub_len = bytes[pos] as usize;
                    pos += 1;
                    if sub_len == 0 {
                        break;
                    }
                    pos = pos.saturating_add(sub_len).min(bytes.len());
                }
                out.extend_from_slice(&bytes[img_start..pos]);
            }
            _ => {
                // Unknown trailing or malformed byte
                break;
            }
        }
    }

    collector.object_count = blocks;
    if !saw_trailer && !collector.disallowed {
        collector.record_issue(
            4004,
            "IMG-CORRUPT",
            "image.structure",
            "gif/eof",
            "Truncated GIF file: missing trailer (0x3B)",
            "high",
            ProcessingResultCode::Rejected,
        );
        return None;
    }
    if collector.modified {
        Some(out)
    } else {
        None
    }
}

fn inspect_and_strip_bmp(
    bytes: &[u8],
    policy: &CdrPolicy,
    collector: &mut ReportCollector,
) -> Option<Vec<u8>> {
    if bytes.len() < 26 || &bytes[..2] != b"BM" {
        collector.record_issue(
            4004,
            "IMG-CORRUPT",
            "image.structure",
            "bmp/header",
            "Invalid BMP file header",
            "high",
            ProcessingResultCode::Rejected,
        );
        return None;
    }

    let declared_size = u32::from_le_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]) as usize;
    let bf_off_bits = u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]) as usize;
    let bi_size = u32::from_le_bytes([bytes[14], bytes[15], bytes[16], bytes[17]]) as usize;
    collector.object_count = 2;

    let mut flagged_trailing = false;
    let mut truncated_slice: Option<Vec<u8>> = None;

    // 1. Detect hidden gap between BMP header/palette and pixel data (`bfOffBits`)
    if bytes.len() >= 54 && bi_size >= 40 {
        let bpp = u16::from_le_bytes([bytes[28], bytes[29]]) as usize;
        let compression = u32::from_le_bytes([bytes[30], bytes[31], bytes[32], bytes[33]]);
        let clr_used = u32::from_le_bytes([bytes[46], bytes[47], bytes[48], bytes[49]]) as usize;
        let palette_entries = if clr_used > 0 {
            clr_used
        } else if bpp <= 8 {
            1usize << bpp
        } else {
            0
        };
        let masks_bytes = if bi_size == 40 && (compression == 3 || compression == 6) {
            if compression == 6 {
                16
            } else {
                12
            }
        } else {
            0
        };
        let expected_hdr_end = 14usize
            .saturating_add(bi_size)
            .saturating_add(masks_bytes)
            .saturating_add(palette_entries.saturating_mul(4));
        if bf_off_bits > expected_hdr_end {
            let gap = bf_off_bits - expected_hdr_end;
            let _ = collector.apply(
                policy.image.trailing_data,
                4002,
                "IMG-TRAILING",
                "image.trailing_data",
                format!("bmp/gap:0x{expected_hdr_end:x}"),
                format!("Hidden BMP header-to-pixel gap ({gap} byte(s)) before pixel array"),
                "high",
            );
        }

        // 2. Detect inflated `bfSize` or trailing bytes beyond the uncompressed pixel array
        if matches!(compression, 0 | 3 | 6) && bpp > 0 {
            let width = i32::from_le_bytes([bytes[18], bytes[19], bytes[20], bytes[21]])
                .unsigned_abs() as usize;
            let height = i32::from_le_bytes([bytes[22], bytes[23], bytes[24], bytes[25]])
                .unsigned_abs() as usize;
            if width > 0
                && height > 0
                && width <= MAX_IMAGE_DIM as usize
                && height <= MAX_IMAGE_DIM as usize
            {
                let row_stride =
                    (width.saturating_mul(bpp).saturating_add(31) / 32).saturating_mul(4);
                let expected_end = bf_off_bits.saturating_add(row_stride.saturating_mul(height));
                if bytes.len() > expected_end
                    || declared_size > expected_end
                    || declared_size > bytes.len()
                {
                    flagged_trailing = true;
                    let extra = bytes
                        .len()
                        .saturating_sub(expected_end)
                        .max(declared_size.saturating_sub(expected_end));
                    let strip = collector.apply(
                        policy.image.trailing_data,
                        4002,
                        "IMG-TRAILING",
                        "image.trailing_data",
                        format!("bmp/offset:0x{expected_end:x}"),
                        format!(
                            "Inflated BMP bfSize or trailing data after pixel array ({extra} extra byte(s))"
                        ),
                        "high",
                    );
                    if strip && expected_end <= bytes.len() {
                        truncated_slice = Some(bytes[..expected_end].to_vec());
                    }
                }
            }
        }
    }

    // 3. Detect trailing bytes appended after declared `bfSize` (for non-v3 or compressed BMPs)
    if !flagged_trailing && declared_size >= 26 && declared_size < bytes.len() {
        let trailing_len = bytes.len() - declared_size;
        let strip = collector.apply(
            policy.image.trailing_data,
            4002,
            "IMG-TRAILING",
            "image.trailing_data",
            format!("bmp/offset:0x{declared_size:x}"),
            format!("Trailing polyglot data ({trailing_len} byte(s)) appended after BMP bfSize"),
            "high",
        );
        if strip {
            return Some(bytes[..declared_size].to_vec());
        }
    }
    truncated_slice
}

fn inspect_and_strip_webp(
    bytes: &[u8],
    policy: &CdrPolicy,
    collector: &mut ReportCollector,
) -> Option<Vec<u8>> {
    if bytes.len() < 12 || &bytes[..4] != b"RIFF" || &bytes[8..12] != b"WEBP" {
        collector.record_issue(
            4004,
            "IMG-CORRUPT",
            "image.structure",
            "webp/header",
            "Invalid WebP RIFF container header",
            "high",
            ProcessingResultCode::Rejected,
        );
        return None;
    }

    let riff_size = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
    let Some(riff_end_raw) = riff_size.checked_add(8) else {
        collector.record_issue(
            4004,
            "IMG-CORRUPT",
            "image.structure",
            "webp/header",
            "WebP RIFF size overflow",
            "high",
            ProcessingResultCode::Rejected,
        );
        return None;
    };
    if riff_end_raw > bytes.len() {
        collector.record_issue(
            4004,
            "IMG-CORRUPT",
            "image.structure",
            "webp/header",
            format!(
                "Truncated WebP RIFF payload (declared {riff_end_raw} bytes, file is {} bytes)",
                bytes.len()
            ),
            "high",
            ProcessingResultCode::Rejected,
        );
        return None;
    }
    let riff_end = riff_end_raw;

    let mut pos = 12usize;
    let mut chunks_kept: Vec<u8> = Vec::new();
    let mut chunk_count = 1usize;

    while pos + 8 <= riff_end {
        let fourcc = &bytes[pos..pos + 4];
        let chunk_size = u32::from_le_bytes([
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]) as usize;
        let padded = chunk_size.saturating_add(chunk_size % 2);
        let Some(chunk_end) = pos.checked_add(8).and_then(|v| v.checked_add(padded)) else {
            collector.record_issue(
                4004,
                "IMG-CORRUPT",
                "image.structure",
                format!("webp/offset:0x{pos:x}"),
                "WebP chunk size overflow",
                "high",
                ProcessingResultCode::Rejected,
            );
            return None;
        };
        if chunk_end > riff_end {
            collector.record_issue(
                4004,
                "IMG-CORRUPT",
                "image.structure",
                format!("webp/offset:0x{pos:x}"),
                "Truncated WebP RIFF chunk payload",
                "high",
                ProcessingResultCode::Rejected,
            );
            return None;
        }
        let raw_chunk = &bytes[pos..chunk_end];
        pos = chunk_end;
        chunk_count += 1;

        if matches!(fourcc, b"EXIF" | b"XMP " | b"ICCP") {
            let tag = String::from_utf8_lossy(fourcc).trim().to_string();
            let code = if fourcc == b"EXIF" {
                "IMG-EXIF"
            } else {
                "IMG-METADATA"
            };
            let strip = collector.apply(
                policy.image.metadata,
                4001,
                code,
                "image.metadata",
                format!("webp/{tag}"),
                format!("WebP '{tag}' metadata chunk ({chunk_size} bytes)"),
                "medium",
            );
            if !strip && policy.image.metadata == PolicyAction::Allow {
                chunks_kept.extend_from_slice(raw_chunk);
            }
            continue;
        }

        // Strict FourCC allowlist for image data chunks
        if !matches!(
            fourcc,
            b"VP8 " | b"VP8L" | b"VP8X" | b"ANIM" | b"ANMF" | b"ALPH"
        ) {
            let tag = String::from_utf8_lossy(fourcc).trim().to_string();
            let strip = collector.apply(
                policy.image.metadata,
                4001,
                "IMG-METADATA",
                "image.metadata",
                format!("webp/{tag}"),
                format!("WebP unknown/ancillary FourCC chunk '{tag}' ({chunk_size} bytes)"),
                "medium",
            );
            if !strip && policy.image.metadata == PolicyAction::Allow {
                chunks_kept.extend_from_slice(raw_chunk);
            }
            continue;
        }

        chunks_kept.extend_from_slice(raw_chunk);
    }

    collector.object_count = chunk_count;

    if riff_end < bytes.len() {
        let trailing_len = bytes.len() - riff_end;
        let _ = collector.apply(
            policy.image.trailing_data,
            4002,
            "IMG-TRAILING",
            "image.trailing_data",
            format!("webp/offset:0x{riff_end:x}"),
            format!(
                "Trailing polyglot data ({trailing_len} byte(s)) appended after WebP RIFF payload"
            ),
            "high",
        );
    }

    if collector.modified {
        // Rebuild valid RIFF header around kept chunks (subsequently re-encoded from pixels if valid)
        let mut out = Vec::with_capacity(12 + chunks_kept.len());
        out.extend_from_slice(b"RIFF");
        out.extend_from_slice(&((4 + chunks_kept.len()) as u32).to_le_bytes());
        out.extend_from_slice(b"WEBP");
        out.extend_from_slice(&chunks_kept);
        Some(out)
    } else {
        None
    }
}
