use crate::picture_text::to_grey;
use crate::qr_codes;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Seek, SeekFrom, Write};
use std::time::Instant;

use gantry_models::{CdrAnalysisReport, CdrOutcome, CdrPolicy, PolicyAction, ProcessingResultCode};
use image::{ImageFormat, ImageReader, Limits};

use super::{is_timed_out, make_item, sha256_hex, ReportCollector, MIN_EXPANSION_FLOOR_BYTES};

const MAX_IMAGE_DIM: u32 = 16_384;
/// Enough for the 48 and 50 megapixel cameras in phones.
pub(super) const MAX_IMAGE_PIXELS: u64 = 52_000_000;
const MAX_IMAGE_ALLOC_BYTES: u64 = 200 * 1024 * 1024;
const MAX_DETAILED_IMG_META_ITEMS: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SupportedImageFormat {
    Jpeg,
    Png,
    Gif,
    Bmp,
    WebP,
    Tiff,
    Ico,
    Pnm,
    Tga,
    Qoi,
}

impl SupportedImageFormat {
    pub(crate) const fn mime(self) -> &'static str {
        match self {
            Self::Jpeg => "image/jpeg",
            Self::Png => "image/png",
            Self::Gif => "image/gif",
            Self::Bmp => "image/bmp",
            Self::WebP => "image/webp",
            Self::Tiff => "image/tiff",
            Self::Ico => "image/x-icon",
            Self::Pnm => "image/x-portable-anymap",
            Self::Tga => "image/x-tga",
            Self::Qoi => "image/qoi",
        }
    }

    pub(crate) const fn image_crate_format(self) -> ImageFormat {
        match self {
            Self::Jpeg => ImageFormat::Jpeg,
            Self::Png => ImageFormat::Png,
            Self::Gif => ImageFormat::Gif,
            Self::Bmp => ImageFormat::Bmp,
            Self::WebP => ImageFormat::WebP,
            Self::Tiff => ImageFormat::Tiff,
            Self::Ico => ImageFormat::Ico,
            Self::Pnm => ImageFormat::Pnm,
            Self::Tga => ImageFormat::Tga,
            Self::Qoi => ImageFormat::Qoi,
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
    if bytes.len() >= 8 && (&bytes[..4] == b"II\x2A\x00" || &bytes[..4] == b"MM\x00\x2A") {
        return Some((SupportedImageFormat::Tiff, "signature match"));
    }
    if bytes.len() >= 22 && &bytes[..4] == b"\x00\x00\x01\x00" {
        let count = u16::from_le_bytes([bytes[4], bytes[5]]);
        if (1..=64).contains(&count) {
            return Some((SupportedImageFormat::Ico, "signature match"));
        }
    }
    if bytes.len() >= 22 && &bytes[..4] == b"qoif" {
        return Some((SupportedImageFormat::Qoi, "signature match"));
    }
    if bytes.len() >= 7
        && bytes[0] == b'P'
        && (b'1'..=b'7').contains(&bytes[1])
        && bytes[2].is_ascii_whitespace()
    {
        // Guard against plain text accidentally starting with "P1 " by verifying PNM dimensions or PAM header
        let is_pam = bytes[1] == b'7'
            && bytes[..bytes.len().min(64)]
                .windows(5)
                .any(|w| w == b"WIDTH");
        let is_classic_pnm = bytes[1] != b'7' && {
            let mut idx = 3usize;
            while idx < bytes.len().min(1024) && bytes[idx].is_ascii_whitespace() {
                idx += 1;
            }
            if idx < bytes.len() && bytes[idx] == b'#' {
                true
            } else {
                idx < bytes.len() && bytes[idx].is_ascii_digit()
            }
        };
        if is_pam || is_classic_pnm {
            return Some((SupportedImageFormat::Pnm, "signature match"));
        }
    }
    match file_type {
        "image/jpeg" if bytes.starts_with(&[0xFF, 0xD8]) => {
            Some((SupportedImageFormat::Jpeg, "signature match"))
        }
        "image/png" => Some((SupportedImageFormat::Png, "extension / metadata")),
        "image/gif" => Some((SupportedImageFormat::Gif, "extension / metadata")),
        "image/bmp" => Some((SupportedImageFormat::Bmp, "extension / metadata")),
        "image/webp" => Some((SupportedImageFormat::WebP, "extension / metadata")),
        "image/tiff" => Some((SupportedImageFormat::Tiff, "extension / metadata")),
        "image/icon" | "image/x-icon" => Some((SupportedImageFormat::Ico, "extension / metadata")),
        "image/qoi" => Some((SupportedImageFormat::Qoi, "extension / metadata")),
        "image/pnm"
        | "image/x-portable-anymap"
        | "image/x-portable-pixmap"
        | "image/x-portable-graymap"
        | "image/x-portable-bitmap" => Some((SupportedImageFormat::Pnm, "extension / metadata")),
        "image/tga" | "image/x-tga" => Some((SupportedImageFormat::Tga, "extension / metadata")),
        _ => None,
    }
}

/// Bounded in-memory writer implementing `Write + Seek` to enforce a strict output byte cap
/// during image re-encoding (preventing BMP RLE8 -> uncompressed BMP OOM amplification).
struct BoundedCursor {
    inner: Cursor<Vec<u8>>,
    limit: usize,
}

impl BoundedCursor {
    fn new(limit: usize) -> Self {
        Self {
            inner: Cursor::new(Vec::new()),
            limit,
        }
    }

    fn into_inner(self) -> Vec<u8> {
        self.inner.into_inner()
    }
}

impl Write for BoundedCursor {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let pos = self.inner.position() as usize;
        if pos.saturating_add(buf.len()) > self.limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "re-encoded image exceeds output byte cap",
            ));
        }
        self.inner.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

impl Seek for BoundedCursor {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        let next = self.inner.seek(pos)?;
        if next > self.limit as u64 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "re-encoded image seek exceeds output byte cap",
            ));
        }
        Ok(next)
    }
}

/// Aggregates repeated metadata segments/chunks/extensions by `(code, location)` so adversarial
/// images with thousands of tiny COM/comment/ancillary blocks cannot cause heap amplification.
struct MetaAggregator {
    entries: BTreeMap<(String, String), (String, &'static str, u32)>,
    overflow_count: u32,
}

impl MetaAggregator {
    fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            overflow_count: 0,
        }
    }

    fn record(&mut self, code: &str, location: String, desc: String, risk: &'static str) {
        let key = (code.to_string(), location);
        if let Some(entry) = self.entries.get_mut(&key) {
            entry.2 = entry.2.saturating_add(1);
        } else if self.entries.len() < MAX_DETAILED_IMG_META_ITEMS {
            self.entries.insert(key, (desc, risk, 1));
        } else {
            self.overflow_count = self.overflow_count.saturating_add(1);
        }
    }

    fn flush(&self, action: PolicyAction, fmt_label: &str, collector: &mut ReportCollector) {
        for ((code, loc), (desc, risk, count)) in &self.entries {
            let final_desc = if *count > 1 {
                format!("{desc} ({count} occurrences)")
            } else {
                desc.clone()
            };
            let _ = collector.apply_count(
                action,
                4001,
                code,
                "image.metadata",
                loc.as_str(),
                final_desc,
                risk,
                *count,
            );
        }
        if self.overflow_count > 0 {
            let _ = collector.apply_count(
                action,
                4001,
                "IMG-METADATA",
                "image.metadata",
                format!("{fmt_label}/metadata-overflow"),
                format!(
                    "Aggregated {} additional {fmt_label} metadata/ancillary segments",
                    self.overflow_count
                ),
                "medium",
                self.overflow_count,
            );
        }
    }
}

/// How serious it is that something follows a picture. Cameras fill up the last block with zeros.
fn padding_level(trailing: &[u8]) -> &'static str {
    if trailing.iter().all(|byte| *byte == 0) {
        "low"
    } else {
        "high"
    }
}

fn compute_bmp_output_budget(input_len: usize, policy: &CdrPolicy) -> u64 {
    let ratio = policy.sys.max_expansion_ratio.max(1.0);
    let ratio_cap = ((input_len as f64) * ratio).ceil();
    let ratio_u64 = if ratio_cap.is_finite() && ratio_cap >= 0.0 {
        (ratio_cap as u64).max(MIN_EXPANSION_FLOOR_BYTES)
    } else {
        policy.sys.max_stream_bytes
    };
    ratio_u64
        .min(policy.sys.max_stream_bytes)
        .min(MAX_IMAGE_ALLOC_BYTES)
}

fn estimate_uncompressed_bmp_bytes(w: u32, h: u32) -> u64 {
    let row_stride = (w as u64).saturating_mul(3).saturating_add(3) & !3u64;
    54u64.saturating_add(row_stride.saturating_mul(h as u64))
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

    // 1. Structural inspection per format (enforces max_object_count, timeout, metadata/trailing allowlists)
    let stripped_structural = match format {
        SupportedImageFormat::Jpeg => {
            inspect_and_strip_jpeg(bytes, policy, started, &mut collector)
        }
        SupportedImageFormat::Png => inspect_and_strip_png(bytes, policy, started, &mut collector),
        SupportedImageFormat::Gif => inspect_and_strip_gif(bytes, policy, started, &mut collector),
        SupportedImageFormat::Bmp => inspect_and_strip_bmp(bytes, policy, started, &mut collector),
        SupportedImageFormat::WebP => {
            inspect_and_strip_webp(bytes, policy, started, &mut collector)
        }
        SupportedImageFormat::Tiff => {
            inspect_and_strip_tiff(bytes, policy, started, &mut collector)
        }
        SupportedImageFormat::Ico => inspect_and_strip_ico(bytes, policy, &mut collector),
        SupportedImageFormat::Pnm => inspect_and_strip_pnm(bytes, policy, &mut collector),
        SupportedImageFormat::Tga => inspect_and_strip_tga(bytes, policy, &mut collector),
        SupportedImageFormat::Qoi => inspect_and_strip_qoi(bytes, policy, &mut collector),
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

    // 2. Check dimensions, pixel budget, and BMP expansion budget BEFORE decoding pixels
    let candidate_for_decode = stripped_structural.as_deref().unwrap_or(bytes);
    if let Some((w, h)) = probe_dimensions(candidate_for_decode, format) {
        if !validate_dimensions_and_budget(w, h, bytes.len(), format, policy, &mut collector) {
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

    if is_timed_out(started, policy) {
        collector.record_issue(
            9005,
            "SYS-TIMEOUT",
            "sys.limits",
            format.mime(),
            format!("Image CDR exceeded {}s timeout", policy.sys.timeout_secs),
            "high",
            ProcessingResultCode::TimeoutExceeded,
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

    // 2b. Read EXIF orientation from the original container BEFORE decoding so that stripping
    //     EXIF metadata never rotates portrait smartphone photos (e.g. EXIF Orientation=6) sideways.
    let exif_orientation = read_exif_orientation_bounded(bytes, format, policy);

    // 3. Always perform full pixel-buffer decode + clean re-encode (never pass through raw original bytes).
    //    - When `collector.modified` is true, log RemedyItem 4003 (`IMG-REENCODE`) and report `Sanitised`.
    //    - When `collector.modified` is false (already clean, e.g. Pass 2), still return the freshly
    //      pixel-re-encoded bytes while reporting `CdrOutcome::Clean` for strict Pass-2 idempotency.
    //    - Fail closed (`CdrOutcome::Disallowed`) if decoding or clean re-encoding fails.
    let decoded = decode_image_bounded(candidate_for_decode, format, policy);

    let mut dyn_img = match decoded {
        Ok(img) => img,
        Err(err) => {
            let is_too_big = matches!(err, image::ImageError::Limits(_));
            collector.record_issue(
                4004,
                if is_too_big {
                    "IMG-DIMLIMIT"
                } else {
                    "IMG-CORRUPT"
                },
                "image.structure",
                format.mime(),
                if is_too_big {
                    format!(
                        "The pixels of this {} image take more memory than the limit of {} MiB",
                        format.mime(),
                        max_pixel_bytes(policy) >> 20
                    )
                } else {
                    format!("Corrupt or undecodable {} image bitstream", format.mime())
                },
                "high",
                if is_too_big {
                    ProcessingResultCode::StructuralLimitExceeded
                } else {
                    ProcessingResultCode::Rejected
                },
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

    if let Some(orient) = exif_orientation {
        if orient != image::metadata::Orientation::NoTransforms {
            dyn_img.apply_orientation(orient);
        }
    }

    let codes = qr_codes::in_picture(&to_grey(dyn_img.clone()));
    if !codes.is_empty() {
        let is_covered = collector.apply(
            policy.image.qr_codes,
            4005,
            "IMG-QRCODE",
            "image.qr_codes",
            format.mime(),
            codes.describe(),
            "medium",
        );
        if is_covered && !qr_codes::cover(&mut dyn_img, &codes) {
            collector.record_issue(
                4005,
                "IMG-QRCODE",
                "image.qr_codes",
                format.mime(),
                "A QR code could not be painted over",
                "high",
                ProcessingResultCode::BlockedByCdr,
            );
        }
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
    }

    let (w, h) = (dyn_img.width(), dyn_img.height());
    if !validate_dimensions_and_budget(w, h, bytes.len(), format, policy, &mut collector) {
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

    let max_out_bytes = match format {
        SupportedImageFormat::Bmp => compute_bmp_output_budget(bytes.len(), policy) as usize,
        _ => max_pixel_bytes(policy) as usize,
    };

    let reencoded = match encode_clean_image(dyn_img, format, max_out_bytes) {
        Ok(buf) => buf,
        Err(reason) => {
            let (id, code, rc) = if reason.contains("output byte cap") {
                (
                    9003,
                    "SYS-STREAMBOMB",
                    ProcessingResultCode::ExceededArchiveExpansionFactor,
                )
            } else {
                (4004, "IMG-CORRUPT", ProcessingResultCode::Rejected)
            };
            collector.record_issue(
                id,
                code,
                "image.structure",
                format.mime(),
                format!(
                    "Failed to cleanly re-encode {} pixels: {reason}",
                    format.mime()
                ),
                "high",
                rc,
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

    let outcome = if collector.modified {
        collector.record_remedy(
            4003,
            "IMG-REENCODE",
            "image.structure",
            format.mime(),
            format!(
                "Decoded pixel buffer ({w}x{h}) and cleanly re-encoded as {}",
                format.mime()
            ),
            "low",
        );
        CdrOutcome::Sanitised
    } else {
        CdrOutcome::Clean
    };

    let sanitized_sha256 = sha256_hex(&reencoded);
    let report = collector.into_report(
        outcome,
        policy,
        "image-cdr",
        file_type,
        original_filename,
        safe_name.to_string(),
        format.mime().to_string(),
        bytes.len(),
        reencoded.len(),
        original_sha256,
        sanitized_sha256,
        detection_method,
        started,
        Vec::new(),
        None,
    );
    (report, Some(reencoded))
}

fn validate_dimensions_and_budget(
    w: u32,
    h: u32,
    input_len: usize,
    format: SupportedImageFormat,
    policy: &CdrPolicy,
    collector: &mut ReportCollector,
) -> bool {
    let pixels = (w as u64).saturating_mul(h as u64);
    if w == 0 || h == 0 || w > MAX_IMAGE_DIM || h > MAX_IMAGE_DIM || pixels > MAX_IMAGE_PIXELS {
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
        return false;
    }

    let decoded_rgba_bytes = pixels.saturating_mul(4);
    let max_pixel_alloc = max_pixel_bytes(policy);
    if decoded_rgba_bytes > max_pixel_alloc {
        collector.record_issue(
            9003,
            "SYS-STREAMBOMB",
            "sys.limits",
            format!("{}/dimensions", format.mime()),
            format!(
                "Decoded pixel buffer ({decoded_rgba_bytes} bytes for {w}x{h}) exceeds memory budget ({max_pixel_alloc} bytes)"
            ),
            "high",
            ProcessingResultCode::StructuralLimitExceeded,
        );
        return false;
    }

    if format == SupportedImageFormat::Bmp {
        let uncompressed_bmp = estimate_uncompressed_bmp_bytes(w, h);
        let bmp_budget = compute_bmp_output_budget(input_len, policy);
        if uncompressed_bmp > bmp_budget {
            collector.record_issue(
                9003,
                "SYS-STREAMBOMB",
                "sys.limits",
                "image/bmp/expansion",
                format!(
                    "BMP uncompressed pixel size ({uncompressed_bmp} bytes for {w}x{h}) exceeds expansion budget ({bmp_budget} bytes from {input_len}-byte input)"
                ),
                "high",
                ProcessingResultCode::ExceededArchiveExpansionFactor,
            );
            return false;
        }
    }

    true
}

/// The most memory that the pixels of one picture may take. They take far more than the file does,
/// so this is a multiple of what the policy allows for a compressed stream.
fn max_pixel_bytes(policy: &CdrPolicy) -> u64 {
    let allowed = policy.sys.max_stream_bytes.saturating_mul(4);
    MAX_IMAGE_ALLOC_BYTES.min(allowed.max(16 * 1024 * 1024))
}

fn bounded_limits(policy: Option<&CdrPolicy>) -> Limits {
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_IMAGE_DIM);
    limits.max_image_height = Some(MAX_IMAGE_DIM);
    let alloc_cap = match policy {
        Some(policy) => max_pixel_bytes(policy),
        None => MAX_IMAGE_ALLOC_BYTES,
    };
    limits.max_alloc = Some(alloc_cap);
    limits
}

fn probe_dimensions(bytes: &[u8], format: SupportedImageFormat) -> Option<(u32, u32)> {
    let mut reader = ImageReader::with_format(Cursor::new(bytes), format.image_crate_format());
    reader.limits(bounded_limits(None));
    reader.into_dimensions().ok()
}

fn read_exif_orientation_bounded(
    bytes: &[u8],
    format: SupportedImageFormat,
    policy: &CdrPolicy,
) -> Option<image::metadata::Orientation> {
    use image::ImageDecoder as _;
    let mut reader = ImageReader::with_format(Cursor::new(bytes), format.image_crate_format());
    reader.limits(bounded_limits(Some(policy)));
    let mut decoder = reader.into_decoder().ok()?;
    decoder.orientation().ok()
}

fn decode_image_bounded(
    bytes: &[u8],
    format: SupportedImageFormat,
    policy: &CdrPolicy,
) -> image::ImageResult<image::DynamicImage> {
    let mut reader = ImageReader::with_format(Cursor::new(bytes), format.image_crate_format());
    reader.limits(bounded_limits(Some(policy)));
    reader.decode()
}

/// Consume `dyn_img` by value (zero pixel-buffer cloning) and encode cleanly into a bounded
/// output buffer using fast GIF NeuQuant speed (30).
fn encode_clean_image(
    dyn_img: image::DynamicImage,
    format: SupportedImageFormat,
    max_out_bytes: usize,
) -> Result<Vec<u8>, String> {
    let mut out = BoundedCursor::new(max_out_bytes);
    let res = match format {
        SupportedImageFormat::Jpeg => {
            let is_gray = !dyn_img.color().has_color();
            let mut enc = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, 90);
            // Keep grayscale as one component. A PDF that embeds the image declares its colour
            // space separately, and three components under `/DeviceGray` are unreadable.
            if is_gray {
                enc.encode_image(&dyn_img.into_luma8())
            } else {
                enc.encode_image(&dyn_img.into_rgb8())
            }
        }
        SupportedImageFormat::Png => dyn_img.write_to(&mut out, ImageFormat::Png),
        SupportedImageFormat::Gif => {
            let rgba = dyn_img.into_rgba8();
            let mut enc = image::codecs::gif::GifEncoder::new_with_speed(&mut out, 30);
            enc.encode_frame(image::Frame::new(rgba))
        }
        SupportedImageFormat::Bmp => dyn_img.into_rgb8().write_to(&mut out, ImageFormat::Bmp),
        SupportedImageFormat::WebP => {
            let rgba = dyn_img.into_rgba8();
            let enc = image::codecs::webp::WebPEncoder::new_lossless(&mut out);
            enc.encode(
                rgba.as_raw(),
                rgba.width(),
                rgba.height(),
                image::ExtendedColorType::Rgba8,
            )
        }
        SupportedImageFormat::Tiff => {
            if dyn_img.color().has_alpha() {
                dyn_img.into_rgba8().write_to(&mut out, ImageFormat::Tiff)
            } else {
                dyn_img.into_rgb8().write_to(&mut out, ImageFormat::Tiff)
            }
        }
        SupportedImageFormat::Ico => {
            let rgba = dyn_img.into_rgba8();
            if rgba.width() > 256 || rgba.height() > 256 {
                return Err("ICO image exceeds maximum 256x256 icon dimensions".to_string());
            }
            rgba.write_to(&mut out, ImageFormat::Ico)
        }
        SupportedImageFormat::Pnm => {
            if dyn_img.color().has_alpha() {
                dyn_img.into_rgba8().write_to(&mut out, ImageFormat::Pnm)
            } else {
                dyn_img.into_rgb8().write_to(&mut out, ImageFormat::Pnm)
            }
        }
        SupportedImageFormat::Tga => {
            if dyn_img.color().has_alpha() {
                dyn_img.into_rgba8().write_to(&mut out, ImageFormat::Tga)
            } else {
                dyn_img.into_rgb8().write_to(&mut out, ImageFormat::Tga)
            }
        }
        SupportedImageFormat::Qoi => {
            if dyn_img.color().has_alpha() {
                dyn_img.into_rgba8().write_to(&mut out, ImageFormat::Qoi)
            } else {
                dyn_img.into_rgb8().write_to(&mut out, ImageFormat::Qoi)
            }
        }
    };
    res.map(|_| out.into_inner()).map_err(|e| e.to_string())
}

// ----------------------------------------------------------------------------
// Format-specific structural parsers (metadata + trailing polyglot detection)
// ----------------------------------------------------------------------------

/// Inspect a TIFF container's IFD chain for metadata tags (EXIF, GPS, XMP, IPTC, ICC,
/// Software/Artist/ImageDescription/DateTime) and unreferenced trailing polyglot payloads.
fn inspect_and_strip_tiff(
    bytes: &[u8],
    policy: &CdrPolicy,
    started: Instant,
    collector: &mut ReportCollector,
) -> Option<Vec<u8>> {
    if bytes.len() < 8 {
        collector.record_issue(
            4004,
            "IMG-CORRUPT",
            "image.structure",
            "image/tiff",
            "Truncated TIFF header (< 8 bytes)",
            "high",
            ProcessingResultCode::Rejected,
        );
        return None;
    }

    let little_endian = match &bytes[..4] {
        b"II\x2A\x00" => true,
        b"MM\x00\x2A" => false,
        _ => {
            collector.record_issue(
                4004,
                "IMG-CORRUPT",
                "image.structure",
                "image/tiff",
                "Invalid TIFF byte-order magic header",
                "high",
                ProcessingResultCode::Rejected,
            );
            return None;
        }
    };

    let read_u16 = |off: usize| -> Option<u16> {
        let s: [u8; 2] = bytes.get(off..off + 2)?.try_into().ok()?;
        Some(if little_endian {
            u16::from_le_bytes(s)
        } else {
            u16::from_be_bytes(s)
        })
    };
    let read_u32 = |off: usize| -> Option<u32> {
        let s: [u8; 4] = bytes.get(off..off + 4)?.try_into().ok()?;
        Some(if little_endian {
            u32::from_le_bytes(s)
        } else {
            u32::from_be_bytes(s)
        })
    };

    let mut ifd_offset = read_u32(4).unwrap_or(0) as usize;
    let mut visited_ifds: BTreeSet<usize> = BTreeSet::new();
    let mut highest_referenced_end: usize = 8;
    let mut meta_tags_found: u32 = 0;
    let mut total_entries: usize = 0;
    let mut page_count: u32 = 0;

    while ifd_offset != 0 {
        if is_timed_out(started, policy) {
            collector.record_issue(
                9005,
                "SYS-TIMEOUT",
                "sys.limits",
                "image/tiff",
                format!(
                    "TIFF inspection exceeded {}s timeout",
                    policy.sys.timeout_secs
                ),
                "high",
                ProcessingResultCode::TimeoutExceeded,
            );
            return None;
        }
        if !visited_ifds.insert(ifd_offset) || visited_ifds.len() > 64 {
            collector.record_issue(
                4004,
                "IMG-CORRUPT",
                "image.structure",
                "image/tiff",
                "Cyclic or excessive TIFF IFD chain rejected",
                "high",
                ProcessingResultCode::Rejected,
            );
            return None;
        }
        let Some(entry_count) = read_u16(ifd_offset) else {
            collector.record_issue(
                4004,
                "IMG-CORRUPT",
                "image.structure",
                "image/tiff",
                "TIFF IFD offset points past EOF",
                "high",
                ProcessingResultCode::Rejected,
            );
            return None;
        };
        let entries_start = ifd_offset + 2;
        let ifd_end = entries_start
            .saturating_add((entry_count as usize).saturating_mul(12))
            .saturating_add(4);
        if ifd_end > bytes.len() {
            collector.record_issue(
                4004,
                "IMG-CORRUPT",
                "image.structure",
                "image/tiff",
                "TIFF IFD table truncated past EOF",
                "high",
                ProcessingResultCode::Rejected,
            );
            return None;
        }
        highest_referenced_end = highest_referenced_end.max(ifd_end);
        total_entries = total_entries.saturating_add(entry_count as usize);
        if total_entries > policy.sys.max_object_count {
            collector.record_issue(
                9004,
                "SYS-OBJLIMIT",
                "sys.limits",
                "image/tiff",
                "TIFF IFD tag count exceeded policy limit",
                "high",
                ProcessingResultCode::StructuralLimitExceeded,
            );
            return None;
        }

        let mut is_thumbnail = false;
        let mut strip_offsets: Vec<usize> = Vec::new();
        let mut strip_counts: Vec<usize> = Vec::new();
        for i in 0..(entry_count as usize) {
            let eoff = entries_start + i * 12;
            let tag = read_u16(eoff).unwrap_or(0);
            let field_type = read_u16(eoff + 2).unwrap_or(0);
            let count = read_u32(eoff + 4).unwrap_or(0) as usize;
            let val_or_off = read_u32(eoff + 8).unwrap_or(0) as usize;

            let unit_size: usize = match field_type {
                1 | 2 | 6 | 7 => 1,
                3 | 8 => 2,
                4 | 9 | 11 => 4,
                5 | 10 | 12 => 8,
                _ => 1,
            };
            let byte_len = count.saturating_mul(unit_size);
            if byte_len > 4 {
                highest_referenced_end =
                    highest_referenced_end.max(val_or_off.saturating_add(byte_len));
            }
            // Track strip/tile payload extents so trailing polyglot blobs beyond pixel strips are caught.
            if tag == 273 || tag == 324 {
                if count == 1 {
                    strip_offsets.push(val_or_off);
                } else if byte_len <= 16_384 {
                    for k in 0..count {
                        let off_pos = val_or_off.saturating_add(k * unit_size);
                        if unit_size == 4 {
                            if let Some(v) = read_u32(off_pos) {
                                strip_offsets.push(v as usize);
                            }
                        } else if unit_size == 2 {
                            if let Some(v) = read_u16(off_pos) {
                                strip_offsets.push(v as usize);
                            }
                        }
                    }
                }
            } else if tag == 279 || tag == 325 {
                if count == 1 {
                    strip_counts.push(val_or_off);
                } else if byte_len <= 16_384 {
                    for k in 0..count {
                        let off_pos = val_or_off.saturating_add(k * unit_size);
                        if unit_size == 4 {
                            if let Some(v) = read_u32(off_pos) {
                                strip_counts.push(v as usize);
                            }
                        } else if unit_size == 2 {
                            if let Some(v) = read_u16(off_pos) {
                                strip_counts.push(v as usize);
                            }
                        }
                    }
                }
            }

            // NewSubfileType bit 0 marks a reduced-size copy of another page.
            if tag == 254 {
                let flags = if little_endian || unit_size == 4 {
                    val_or_off
                } else {
                    val_or_off >> 16
                };
                is_thumbnail = flags & 1 == 1;
            }

            // Sensitive metadata / non-pixel TIFF tags:
            // 270 ImageDescription, 271 Make, 272 Model, 305 Software, 306 DateTime,
            // 315 Artist, 316 HostComputer, 700 XMP, 33432 Copyright, 33723 IPTC,
            // 34377 Photoshop, 34665 ExifIFD, 34675 ICCProfile, 34853 GPSInfoIFD
            if matches!(
                tag,
                270 | 271
                    | 272
                    | 305
                    | 306
                    | 315
                    | 316
                    | 700
                    | 33432
                    | 33723
                    | 34377
                    | 34665
                    | 34675
                    | 34853
            ) {
                meta_tags_found = meta_tags_found.saturating_add(1);
            }
        }
        for (off, cnt) in strip_offsets.iter().zip(strip_counts.iter()) {
            highest_referenced_end = highest_referenced_end.max(off.saturating_add(*cnt));
        }

        if !is_thumbnail {
            page_count += 1;
        }
        ifd_offset = read_u32(ifd_end - 4).unwrap_or(0) as usize;
    }

    // Re-encoding keeps the first page only. Refuse, rather than hand back a scanned document with
    // its other pages missing.
    if page_count > 1 {
        collector.record_issue(
            4005,
            "IMG-MULTIPAGE",
            "image.structure",
            "image/tiff",
            format!("TIFF has {page_count} pages, which cannot be rebuilt without losing all but the first; convert it to PDF"),
            "low",
            ProcessingResultCode::BlockedByCdr,
        );
        return None;
    }

    collector.object_count = total_entries.max(1);

    if meta_tags_found > 0 {
        collector.apply_count(
            policy.image.metadata,
            4001,
            "IMG-META",
            "image.metadata",
            "image/tiff/ifd",
            "Stripped TIFF metadata tags (EXIF/GPS/XMP/IPTC/ICC/Software) via full pixel re-encode",
            "low",
            meta_tags_found,
        );
    }

    if highest_referenced_end < bytes.len() {
        let trailing = bytes.len() - highest_referenced_end;
        collector.apply(
            policy.image.trailing_data,
            4002,
            "IMG-TRAILING",
            "image.trailing_data",
            "image/tiff/eof",
            format!("Stripped {trailing} unreferenced trailing bytes after TIFF payload"),
            "high",
        );
    }

    None
}

fn inspect_and_strip_jpeg(
    bytes: &[u8],
    policy: &CdrPolicy,
    started: Instant,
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
    let mut meta_agg = MetaAggregator::new();

    while pos < bytes.len() {
        if segment_count.is_multiple_of(1024) && is_timed_out(started, policy) {
            collector.record_issue(
                9005,
                "SYS-TIMEOUT",
                "sys.limits",
                "image/jpeg",
                format!("JPEG CDR exceeded {}s timeout", policy.sys.timeout_secs),
                "high",
                ProcessingResultCode::TimeoutExceeded,
            );
            return None;
        }
        if segment_count > policy.sys.max_object_count {
            collector.object_count = segment_count;
            collector.record_issue(
                9004,
                "SYS-OBJLIMIT",
                "sys.limits",
                "image/jpeg",
                format!(
                    "JPEG segment count ({segment_count}) exceeds policy max_object_count ({})",
                    policy.sys.max_object_count
                ),
                "high",
                ProcessingResultCode::StructuralLimitExceeded,
            );
            return None;
        }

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
                    padding_level(&bytes[pos..]),
                );
                if keep_trailing && policy.image.trailing_data == PolicyAction::Allow {
                    out.extend_from_slice(&bytes[pos..]);
                }
            }
            break;
        }

        if (0xD0..=0xD8).contains(&marker) {
            out.extend_from_slice(&[0xFF, marker]);
            continue;
        }

        if marker == 0x01 {
            // Standalone TEM marker is non-standard in JFIF/Exif images
            meta_agg.record(
                "IMG-METADATA",
                "jpeg/TEM".to_string(),
                "Non-standard JPEG TEM (0xFF01) marker".to_string(),
                "medium",
            );
            if policy.image.metadata == PolicyAction::Disallow {
                break;
            }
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
                meta_agg.record(
                    "IMG-METADATA",
                    "jpeg/APP0".to_string(),
                    format!("Non-standard or extra JPEG APP0 segment ({seg_len} bytes)"),
                    "medium",
                );
                if policy.image.metadata == PolicyAction::Disallow {
                    break;
                }
                if policy.image.metadata == PolicyAction::Allow {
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

            meta_agg.record(code, loc, desc, risk);
            if policy.image.metadata == PolicyAction::Disallow {
                break;
            }
            // The Adobe segment says how colours are encoded, so the decoder needs it. The clean
            // file is encoded afresh from pixels and does not contain it.
            let is_adobe_transform = marker == 0xEE && seg_data[2..].starts_with(b"Adobe");
            if policy.image.metadata == PolicyAction::Allow || is_adobe_transform {
                out.extend_from_slice(&[0xFF, marker]);
                out.extend_from_slice(seg_data);
            }
            continue;
        }

        // Strict JPEG structural marker allowlist (strip unknown/reserved JPG/DHP/EXP markers)
        let is_allowed_structural = matches!(
            marker,
            0xE0 | 0xC0..=0xC4 | 0xC5..=0xC7 | 0xC9..=0xCF | 0xDA | 0xDB | 0xDC | 0xDD
        );
        if !is_allowed_structural {
            meta_agg.record(
                "IMG-METADATA",
                format!("jpeg/marker:0xFF{marker:02X}"),
                format!("Non-standard JPEG marker segment 0xFF{marker:02X} ({seg_len} bytes)"),
                "medium",
            );
            if policy.image.metadata == PolicyAction::Disallow {
                break;
            }
            if policy.image.metadata == PolicyAction::Allow {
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

    meta_agg.flush(policy.image.metadata, "jpeg", collector);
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
    started: Instant,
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
    let mut meta_agg = MetaAggregator::new();

    while pos < bytes.len() {
        if chunk_count.is_multiple_of(1024) && is_timed_out(started, policy) {
            collector.record_issue(
                9005,
                "SYS-TIMEOUT",
                "sys.limits",
                "image/png",
                format!("PNG CDR exceeded {}s timeout", policy.sys.timeout_secs),
                "high",
                ProcessingResultCode::TimeoutExceeded,
            );
            return None;
        }
        if chunk_count >= policy.sys.max_object_count {
            collector.object_count = chunk_count.saturating_add(1);
            collector.record_issue(
                9004,
                "SYS-OBJLIMIT",
                "sys.limits",
                "image/png",
                format!(
                    "PNG chunk count exceeds policy max_object_count ({})",
                    policy.sys.max_object_count
                ),
                "high",
                ProcessingResultCode::StructuralLimitExceeded,
            );
            return None;
        }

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
                        padding_level(&bytes[pos..]),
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
        meta_agg.record(
            code,
            format!("png/{type_str}"),
            format!("PNG ancillary/metadata chunk '{type_str}' ({length} bytes)"),
            risk,
        );
        if policy.image.metadata == PolicyAction::Disallow {
            break;
        }
        if policy.image.metadata == PolicyAction::Allow {
            out.extend_from_slice(raw_chunk);
        }
    }

    meta_agg.flush(policy.image.metadata, "png", collector);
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
    started: Instant,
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

    // Validate Logical Screen Descriptor dimensions up front
    let lsd_w = u16::from_le_bytes([bytes[6], bytes[7]]) as u32;
    let lsd_h = u16::from_le_bytes([bytes[8], bytes[9]]) as u32;
    if lsd_w == 0
        || lsd_h == 0
        || lsd_w > MAX_IMAGE_DIM
        || lsd_h > MAX_IMAGE_DIM
        || (lsd_w as u64).saturating_mul(lsd_h as u64) > MAX_IMAGE_PIXELS
    {
        collector.record_issue(
            4004,
            "IMG-DIMLIMIT",
            "image.structure",
            "gif/lsd",
            format!("GIF logical screen dimensions {lsd_w}x{lsd_h} exceed safety limits"),
            "high",
            ProcessingResultCode::StructuralLimitExceeded,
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
    let mut frame_count = 0usize;
    let mut cumulative_pixels = 0u64;
    let mut meta_agg = MetaAggregator::new();

    while pos < bytes.len() {
        if blocks.is_multiple_of(1024) && is_timed_out(started, policy) {
            collector.record_issue(
                9005,
                "SYS-TIMEOUT",
                "sys.limits",
                "image/gif",
                format!("GIF CDR exceeded {}s timeout", policy.sys.timeout_secs),
                "high",
                ProcessingResultCode::TimeoutExceeded,
            );
            return None;
        }
        if blocks > policy.sys.max_object_count {
            collector.object_count = blocks;
            collector.record_issue(
                9004,
                "SYS-OBJLIMIT",
                "sys.limits",
                "image/gif",
                format!(
                    "GIF block count ({blocks}) exceeds policy max_object_count ({})",
                    policy.sys.max_object_count
                ),
                "high",
                ProcessingResultCode::StructuralLimitExceeded,
            );
            return None;
        }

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
                        padding_level(&bytes[pos..]),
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
                let mut sub_blocks = 0usize;
                let mut first_sub_len = 0usize;
                while pos < bytes.len() {
                    let sub_len = bytes[pos] as usize;
                    pos += 1;
                    if sub_len == 0 {
                        break;
                    }
                    if sub_blocks == 0 {
                        first_sub_len = sub_len;
                    }
                    sub_blocks += 1;
                    if sub_blocks > policy.sys.max_object_count {
                        collector.record_issue(
                            9004,
                            "SYS-OBJLIMIT",
                            "sys.limits",
                            "image/gif",
                            "GIF extension sub-block count exceeds policy max_object_count",
                            "high",
                            ProcessingResultCode::StructuralLimitExceeded,
                        );
                        return None;
                    }
                    pos = pos.saturating_add(sub_len).min(bytes.len());
                }
                let ext_slice = &bytes[ext_start..pos];

                // Strict extension allowlist: ONLY canonical 4-byte Graphic Control Extension
                // (0x21 0xF9 0x04 <4 bytes> 0x00) is preserved. Every other extension label
                // (Comment 0xFE, PlainText 0x01, Application 0xFF, and ANY unknown label) is flagged.
                let is_canonical_gce = label == 0xF9
                    && sub_blocks == 1
                    && first_sub_len == 4
                    && ext_slice.len() == 8
                    && ext_slice[7] == 0x00;
                if is_canonical_gce {
                    out.extend_from_slice(ext_slice);
                } else {
                    let ext_kind = match label {
                        0xFE => "Comment",
                        0x01 => "PlainText",
                        0xFF => "Application",
                        0xF9 => "Non-canonical GCE",
                        _ => "Unknown",
                    };
                    meta_agg.record(
                        "IMG-METADATA",
                        format!("gif/ext:0x{label:02X}"),
                        format!(
                            "GIF {ext_kind} extension block (0x{label:02X}, {} bytes)",
                            ext_slice.len()
                        ),
                        "medium",
                    );
                    if policy.image.metadata == PolicyAction::Disallow {
                        break;
                    }
                    if policy.image.metadata == PolicyAction::Allow {
                        out.extend_from_slice(ext_slice);
                    }
                }
            }
            0x2C => {
                // Image Descriptor — strictly validate sub-frame dimensions (fixes X-7a676fdbaf)
                let img_start = pos;
                if pos + 10 > bytes.len() {
                    break;
                }
                let frame_w = u16::from_le_bytes([bytes[pos + 5], bytes[pos + 6]]) as u32;
                let frame_h = u16::from_le_bytes([bytes[pos + 7], bytes[pos + 8]]) as u32;
                let frame_pixels = (frame_w as u64).saturating_mul(frame_h as u64);
                cumulative_pixels = cumulative_pixels.saturating_add(frame_pixels);
                if frame_w == 0
                    || frame_h == 0
                    || frame_w > MAX_IMAGE_DIM
                    || frame_h > MAX_IMAGE_DIM
                    || frame_pixels > MAX_IMAGE_PIXELS
                    || cumulative_pixels > MAX_IMAGE_PIXELS
                {
                    collector.record_issue(
                        4004,
                        "IMG-DIMLIMIT",
                        "image.structure",
                        format!("gif/frame:{frame_count}"),
                        format!(
                            "GIF sub-frame dimensions {frame_w}x{frame_h} (cumulative {cumulative_pixels} px) exceed safety limits"
                        ),
                        "high",
                        ProcessingResultCode::StructuralLimitExceeded,
                    );
                    return None;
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
                let mut sub_blocks = 0usize;
                while pos < bytes.len() {
                    let sub_len = bytes[pos] as usize;
                    pos += 1;
                    if sub_len == 0 {
                        break;
                    }
                    sub_blocks += 1;
                    if sub_blocks > policy.sys.max_object_count {
                        collector.record_issue(
                            9004,
                            "SYS-OBJLIMIT",
                            "sys.limits",
                            "image/gif",
                            "GIF image sub-block count exceeds policy max_object_count",
                            "high",
                            ProcessingResultCode::StructuralLimitExceeded,
                        );
                        return None;
                    }
                    pos = pos.saturating_add(sub_len).min(bytes.len());
                }

                frame_count += 1;
                if frame_count == 1 {
                    out.extend_from_slice(&bytes[img_start..pos]);
                } else {
                    // Single-frame pixel decode does not decode extra 0x2C frames; flag & strip
                    // extra unvalidated frames so payloads cannot smuggle in secondary frames.
                    let strip_extra = collector.apply(
                        policy.image.trailing_data,
                        4002,
                        "IMG-TRAILING",
                        "image.trailing_data",
                        format!("gif/frame:{frame_count}"),
                        format!("Extra unvalidated GIF image frame #{frame_count} stripped during single-frame re-encode"),
                        "medium",
                    );
                    if collector.disallowed {
                        break;
                    }
                    if !strip_extra && policy.image.trailing_data == PolicyAction::Allow {
                        out.extend_from_slice(&bytes[img_start..pos]);
                    }
                }
            }
            _ => {
                // Unknown trailing or malformed byte
                collector.record_issue(
                    4004,
                    "IMG-CORRUPT",
                    "image.structure",
                    format!("gif/offset:0x{pos:x}"),
                    format!("Malformed GIF block introducer 0x{intro:02X}"),
                    "high",
                    ProcessingResultCode::Rejected,
                );
                return None;
            }
        }
    }

    meta_agg.flush(policy.image.metadata, "gif", collector);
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

/// Scan a BMP RLE8 (`compression == 1`) or RLE4 (`compression == 2`) bitstream from `start`
/// to find the exact byte offset immediately following the RLE End-of-Bitmap marker (`0x00 0x01`).
fn find_bmp_rle_end(
    bytes: &[u8],
    start: usize,
    is_rle4: bool,
    started: Instant,
    policy: &CdrPolicy,
) -> Result<usize, &'static str> {
    let mut pos = start;
    let mut steps = 0usize;
    while pos + 1 < bytes.len() {
        steps = steps.saturating_add(1);
        if steps.is_multiple_of(4096) && is_timed_out(started, policy) {
            return Err("timeout scanning BMP RLE stream");
        }
        let b0 = bytes[pos];
        let b1 = bytes[pos + 1];
        pos += 2;
        if b0 == 0 {
            match b1 {
                0 => {
                    // End of line
                }
                1 => {
                    // End of bitmap
                    return Ok(pos);
                }
                2 => {
                    // Delta: 2 bytes dx, dy
                    if pos + 2 > bytes.len() {
                        return Err("truncated BMP RLE delta escape");
                    }
                    pos += 2;
                }
                n => {
                    // Absolute mode: `n` pixels padded to 16-bit word boundary
                    let raw_bytes = if is_rle4 {
                        (n as usize).div_ceil(2)
                    } else {
                        n as usize
                    };
                    let padded = raw_bytes + (raw_bytes % 2);
                    if pos.saturating_add(padded) > bytes.len() {
                        return Err("truncated BMP RLE absolute run");
                    }
                    pos += padded;
                }
            }
        }
    }
    Err("missing BMP RLE End-of-Bitmap marker (00 01)")
}

fn inspect_and_strip_bmp(
    bytes: &[u8],
    policy: &CdrPolicy,
    started: Instant,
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

    // Reject legacy OS/2 BITMAPCOREHEADER (`bi_size < 40`) and truncated DIB headers fail-closed
    if bi_size < 40 || bytes.len() < 54 || 14usize.saturating_add(bi_size) > bytes.len() {
        collector.record_issue(
            4004,
            "IMG-CORRUPT",
            "image.structure",
            "bmp/dib_header",
            format!("Unsupported or truncated BMP DIB header (biSize={bi_size})"),
            "high",
            ProcessingResultCode::Rejected,
        );
        return None;
    }

    let width = i32::from_le_bytes([bytes[18], bytes[19], bytes[20], bytes[21]]).unsigned_abs();
    let height = i32::from_le_bytes([bytes[22], bytes[23], bytes[24], bytes[25]]).unsigned_abs();
    if !validate_dimensions_and_budget(
        width,
        height,
        bytes.len(),
        SupportedImageFormat::Bmp,
        policy,
        collector,
    ) {
        return None;
    }

    let bpp = u16::from_le_bytes([bytes[28], bytes[29]]) as usize;
    let compression = u32::from_le_bytes([bytes[30], bytes[31], bytes[32], bytes[33]]);
    let clr_used = u32::from_le_bytes([bytes[46], bytes[47], bytes[48], bytes[49]]) as usize;

    // Flag non-canonical unused palette on >8-bit BMPs (24/32-bit BMPs do not use a palette)
    if bpp > 8 && clr_used > 0 {
        let _ = collector.apply(
            policy.image.trailing_data,
            4002,
            "IMG-TRAILING",
            "image.trailing_data",
            "bmp/palette",
            format!("Unused BMP color palette ({clr_used} entries) on {bpp}-bit image"),
            "high",
        );
        if collector.disallowed {
            return None;
        }
    }

    let palette_entries = if bpp <= 8 {
        if clr_used > 0 {
            clr_used.min(1usize << bpp)
        } else {
            1usize << bpp
        }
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

    if bf_off_bits < expected_hdr_end || bf_off_bits > bytes.len() {
        collector.record_issue(
            4004,
            "IMG-CORRUPT",
            "image.structure",
            "bmp/bfOffBits",
            format!(
                "Invalid BMP bfOffBits ({bf_off_bits}, expected >= {expected_hdr_end} and <= {})",
                bytes.len()
            ),
            "high",
            ProcessingResultCode::Rejected,
        );
        return None;
    }

    let mut flagged_trailing = false;
    let mut truncated_slice: Option<Vec<u8>> = None;

    // 1. Detect hidden gap between BMP header/palette and pixel data (`bfOffBits`)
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
        if collector.disallowed {
            return None;
        }
    }

    // 2. Detect trailing bytes after RLE8/RLE4 EOF marker (fixes F-4ceb90e7a0 RLE trailing bypass)
    if compression == 1 || compression == 2 {
        match find_bmp_rle_end(bytes, bf_off_bits, compression == 2, started, policy) {
            Ok(rle_end) => {
                if bytes.len() > rle_end || declared_size > rle_end || declared_size > bytes.len() {
                    flagged_trailing = true;
                    let extra = bytes
                        .len()
                        .saturating_sub(rle_end)
                        .max(declared_size.saturating_sub(rle_end));
                    let strip = collector.apply(
                        policy.image.trailing_data,
                        4002,
                        "IMG-TRAILING",
                        "image.trailing_data",
                        format!("bmp/rle_eof:0x{rle_end:x}"),
                        format!(
                            "Trailing data after BMP RLE End-of-Bitmap marker ({extra} extra byte(s))"
                        ),
                        "high",
                    );
                    if strip && rle_end <= bytes.len() {
                        let mut trimmed = bytes[..rle_end].to_vec();
                        trimmed[2..6].copy_from_slice(&(rle_end as u32).to_le_bytes());
                        truncated_slice = Some(trimmed);
                    }
                }
            }
            Err(reason) => {
                collector.record_issue(
                    4004,
                    "IMG-CORRUPT",
                    "image.structure",
                    "bmp/rle",
                    format!("Malformed BMP RLE stream: {reason}"),
                    "high",
                    ProcessingResultCode::Rejected,
                );
                return None;
            }
        }
    } else if matches!(compression, 0 | 3 | 6) && bpp > 0 {
        // 3. Detect inflated `bfSize` or trailing bytes beyond the uncompressed pixel array
        let row_stride =
            ((width as usize).saturating_mul(bpp).saturating_add(31) / 32).saturating_mul(4);
        let expected_end = bf_off_bits.saturating_add(row_stride.saturating_mul(height as usize));
        if bytes.len() > expected_end || declared_size > expected_end || declared_size > bytes.len()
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

    // 4. Detect trailing bytes appended after declared `bfSize`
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
    started: Instant,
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
    let mut seen_singleton_chunks: BTreeSet<[u8; 4]> = BTreeSet::new();
    let mut meta_agg = MetaAggregator::new();

    let mut animation_frames = 0u32;
    while pos + 8 <= riff_end {
        if chunk_count.is_multiple_of(1024) && is_timed_out(started, policy) {
            collector.record_issue(
                9005,
                "SYS-TIMEOUT",
                "sys.limits",
                "image/webp",
                format!("WebP CDR exceeded {}s timeout", policy.sys.timeout_secs),
                "high",
                ProcessingResultCode::TimeoutExceeded,
            );
            return None;
        }
        if chunk_count > policy.sys.max_object_count {
            collector.object_count = chunk_count;
            collector.record_issue(
                9004,
                "SYS-OBJLIMIT",
                "sys.limits",
                "image/webp",
                format!(
                    "WebP chunk count ({chunk_count}) exceeds policy max_object_count ({})",
                    policy.sys.max_object_count
                ),
                "high",
                ProcessingResultCode::StructuralLimitExceeded,
            );
            return None;
        }

        let fourcc_arr: [u8; 4] = [bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]];
        let fourcc = &fourcc_arr;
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
            meta_agg.record(
                code,
                format!("webp/{tag}"),
                format!("WebP '{tag}' metadata chunk ({chunk_size} bytes)"),
                "medium",
            );
            if policy.image.metadata == PolicyAction::Disallow {
                break;
            }
            if policy.image.metadata == PolicyAction::Allow {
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
            meta_agg.record(
                "IMG-METADATA",
                format!("webp/{tag}"),
                format!("WebP unknown/ancillary FourCC chunk '{tag}' ({chunk_size} bytes)"),
                "medium",
            );
            if policy.image.metadata == PolicyAction::Disallow {
                break;
            }
            if policy.image.metadata == PolicyAction::Allow {
                chunks_kept.extend_from_slice(raw_chunk);
            }
            continue;
        }

        if fourcc == b"ANMF" {
            animation_frames += 1;
            if animation_frames == 2 {
                collector.record_remedy(
                    4003,
                    "IMG-ANIMATION",
                    "image.structure",
                    "webp/ANMF",
                    "Animated WebP reduced to its first frame",
                    "low",
                );
            }
        }

        // Reject duplicate singleton WebP chunks (e.g. duplicate VP8/VP8L/VP8X/ALPH/ANIM)
        if matches!(fourcc, b"VP8 " | b"VP8L" | b"VP8X" | b"ANIM" | b"ALPH")
            && !seen_singleton_chunks.insert(fourcc_arr)
        {
            let tag = String::from_utf8_lossy(fourcc).trim().to_string();
            let strip_dup = collector.apply(
                policy.image.trailing_data,
                4002,
                "IMG-TRAILING",
                "image.trailing_data",
                format!("webp/dup:{tag}"),
                format!("Duplicate WebP '{tag}' image chunk stripped"),
                "high",
            );
            if collector.disallowed {
                break;
            }
            if !strip_dup && policy.image.trailing_data == PolicyAction::Allow {
                chunks_kept.extend_from_slice(raw_chunk);
            }
            continue;
        }

        chunks_kept.extend_from_slice(raw_chunk);
    }

    meta_agg.flush(policy.image.metadata, "webp", collector);
    collector.object_count = chunk_count;

    // Flag any 1-7 byte tail gap remaining inside RIFF container after last chunk (`pos != riff_end`)
    if !collector.disallowed && pos != riff_end {
        let gap = riff_end - pos;
        let _ = collector.apply(
            policy.image.trailing_data,
            4002,
            "IMG-TRAILING",
            "image.trailing_data",
            format!("webp/riff_gap:0x{pos:x}"),
            format!("Hidden WebP RIFF tail gap ({gap} byte(s)) inside RIFF container"),
            "high",
        );
    }

    if !collector.disallowed && riff_end < bytes.len() {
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

/// Inspect MS Windows ICO container for invalid directory bounds, extra icons/gaps, and trailing polyglots.
fn inspect_and_strip_ico(
    bytes: &[u8],
    policy: &CdrPolicy,
    collector: &mut ReportCollector,
) -> Option<Vec<u8>> {
    if bytes.len() < 22 || &bytes[..4] != b"\x00\x00\x01\x00" {
        collector.record_issue(
            4004,
            "IMG-CORRUPT",
            "image.structure",
            "ico/header",
            "Invalid or truncated ICO header",
            "high",
            ProcessingResultCode::Rejected,
        );
        return None;
    }
    let count = u16::from_le_bytes([bytes[4], bytes[5]]) as usize;
    if count == 0 || count > 64 {
        collector.record_issue(
            4004,
            "IMG-CORRUPT",
            "image.structure",
            "ico/header",
            format!("Invalid ICO directory entry count ({count})"),
            "high",
            ProcessingResultCode::Rejected,
        );
        return None;
    }
    let dir_end = 6usize.saturating_add(count.saturating_mul(16));
    if dir_end > bytes.len() {
        collector.record_issue(
            4004,
            "IMG-CORRUPT",
            "image.structure",
            "ico/directory",
            "Truncated ICO entry directory",
            "high",
            ProcessingResultCode::Rejected,
        );
        return None;
    }
    let mut max_end = dir_end;
    for i in 0..count {
        let base = 6 + i * 16;
        let size = u32::from_le_bytes([
            bytes[base + 8],
            bytes[base + 9],
            bytes[base + 10],
            bytes[base + 11],
        ]) as usize;
        let offset = u32::from_le_bytes([
            bytes[base + 12],
            bytes[base + 13],
            bytes[base + 14],
            bytes[base + 15],
        ]) as usize;
        let Some(end) = offset.checked_add(size) else {
            collector.record_issue(
                4004,
                "IMG-CORRUPT",
                "image.structure",
                format!("ico/entry[{i}]"),
                "ICO entry offset/size overflow",
                "high",
                ProcessingResultCode::Rejected,
            );
            return None;
        };
        if offset < dir_end || end > bytes.len() {
            collector.record_issue(
                4004,
                "IMG-CORRUPT",
                "image.structure",
                format!("ico/entry[{i}]"),
                "ICO entry points outside container bounds",
                "high",
                ProcessingResultCode::Rejected,
            );
            return None;
        }
        max_end = max_end.max(end);
    }
    collector.object_count = count;
    if max_end < bytes.len() {
        let trailing = bytes.len() - max_end;
        let _ = collector.apply(
            policy.image.trailing_data,
            4002,
            "IMG-TRAILING",
            "image.trailing_data",
            format!("ico/offset:0x{max_end:x}"),
            format!("Trailing data ({trailing} byte(s)) appended after ICO image entries"),
            "high",
        );
        if !collector.disallowed && collector.modified {
            return Some(bytes[..max_end].to_vec());
        }
    }
    None
}

/// Inspect PNM/PBM/PGM/PPM/PAM header for `#` metadata comments.
fn inspect_and_strip_pnm(
    bytes: &[u8],
    policy: &CdrPolicy,
    collector: &mut ReportCollector,
) -> Option<Vec<u8>> {
    if bytes.len() < 7 || bytes[0] != b'P' || !(b'1'..=b'7').contains(&bytes[1]) {
        collector.record_issue(
            4004,
            "IMG-CORRUPT",
            "image.structure",
            "pnm/header",
            "Invalid PNM/PAM magic header",
            "high",
            ProcessingResultCode::Rejected,
        );
        return None;
    }
    let header_scan = &bytes[..bytes.len().min(4096)];
    let mut comment_lines = 0u32;
    for line in header_scan.split(|&b| b == b'\n') {
        let trimmed = line.strip_suffix(b"\r").unwrap_or(line);
        if trimmed.starts_with(b"#") {
            comment_lines += 1;
        }
        if bytes[1] == b'7' && trimmed == b"ENDHDR" {
            break;
        }
    }
    if comment_lines > 0 {
        let _ = collector.apply_count(
            policy.image.metadata,
            4001,
            "IMG-METADATA",
            "image.metadata",
            "pnm/comments",
            format!("PNM header comment line(s) stripped ({comment_lines})"),
            "medium",
            comment_lines,
        );
    }
    None
}

/// Inspect TGA header for Image ID metadata and TGA 2.0 extension/developer metadata footers.
fn inspect_and_strip_tga(
    bytes: &[u8],
    policy: &CdrPolicy,
    collector: &mut ReportCollector,
) -> Option<Vec<u8>> {
    if bytes.len() < 18 {
        collector.record_issue(
            4004,
            "IMG-CORRUPT",
            "image.structure",
            "tga/header",
            "Truncated TGA header (< 18 bytes)",
            "high",
            ProcessingResultCode::Rejected,
        );
        return None;
    }
    let id_len = bytes[0] as usize;
    let img_type = bytes[2];
    if !matches!(img_type, 1 | 2 | 3 | 9 | 10 | 11) {
        collector.record_issue(
            4004,
            "IMG-CORRUPT",
            "image.structure",
            "tga/header",
            format!("Unsupported or corrupt TGA image type ({img_type})"),
            "high",
            ProcessingResultCode::Rejected,
        );
        return None;
    }
    if id_len > 0 {
        let _ = collector.apply(
            policy.image.metadata,
            4001,
            "IMG-METADATA",
            "image.metadata",
            "tga/image_id",
            format!("TGA Image ID metadata block ({id_len} byte(s)) stripped"),
            "medium",
        );
        if collector.disallowed {
            return None;
        }
    }
    if bytes.len() >= 26 && &bytes[bytes.len() - 18..] == b"TRUEVISION-XFILE.\0" {
        let footer = &bytes[bytes.len() - 26..];
        let ext_offset = u32::from_le_bytes([footer[0], footer[1], footer[2], footer[3]]);
        let dev_offset = u32::from_le_bytes([footer[4], footer[5], footer[6], footer[7]]);
        if ext_offset != 0 || dev_offset != 0 {
            let _ = collector.apply(
                policy.image.metadata,
                4001,
                "IMG-METADATA",
                "image.metadata",
                "tga/footer_ext",
                "TGA 2.0 extension/developer metadata area stripped",
                "medium",
            );
        }
    }
    None
}

/// Inspect QOI container for trailing bytes appended after the 8-byte end-of-stream marker.
fn inspect_and_strip_qoi(
    bytes: &[u8],
    policy: &CdrPolicy,
    collector: &mut ReportCollector,
) -> Option<Vec<u8>> {
    if bytes.len() < 22 || &bytes[..4] != b"qoif" {
        collector.record_issue(
            4004,
            "IMG-CORRUPT",
            "image.structure",
            "qoi/header",
            "Invalid or truncated QOI header",
            "high",
            ProcessingResultCode::Rejected,
        );
        return None;
    }
    const QOI_END: [u8; 8] = [0, 0, 0, 0, 0, 0, 0, 1];
    if let Some(rel) = bytes[14..].windows(8).position(|w| w == QOI_END) {
        let end_pos = 14 + rel + 8;
        if end_pos < bytes.len() {
            let trailing = bytes.len() - end_pos;
            let _ = collector.apply(
                policy.image.trailing_data,
                4002,
                "IMG-TRAILING",
                "image.trailing_data",
                format!("qoi/offset:0x{end_pos:x}"),
                format!("Trailing data ({trailing} byte(s)) appended after QOI end marker"),
                "high",
            );
            if !collector.disallowed && collector.modified {
                return Some(bytes[..end_pos].to_vec());
            }
        }
    }
    None
}
