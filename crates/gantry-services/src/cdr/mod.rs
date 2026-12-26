mod archive;
mod archive_ext;
mod calendar_text;
mod csv_rtf;
mod email;
mod epub;
pub mod file_name;
mod html_svg;
mod image;
mod markdown;
mod media;
pub use media::recording_notes;
mod model;
mod odf;
mod ole2;
mod ooxml;
pub(crate) use ooxml::decode_xml_bytes;
mod pdf;
mod text_encoding;
pub mod watermark;
mod xml_json;

pub(crate) use image::{
    detect_image_format as detect_picture_format, SupportedImageFormat as PictureFormat,
};

pub(crate) use email::looks_like_eml;
pub use email::{
    collect_mime_leaves, decode_encoded_words, extract_mime_parts, replace_mime_leaves,
    LeafReplacement, MimeLeaf, MimePart, MimePartKind,
};
pub(crate) use html_svg::{parse_start_tag, ParsedStartTag};
pub(crate) use ole2::decode_compressed_rtf;
pub use watermark::{apply_image_watermark, apply_pdf_watermark};

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::io::Read;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use gantry_identify::open_zip_validated;
use gantry_models::{
    compute_complexity_level, ArchiveManifest, ArchiveMemberReport, CdrAnalysisReport, CdrOutcome,
    CdrPolicy, CdrReportItem, PolicyAction, ProcessingResultCode, ServiceSpec, ServiceStage,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The size in policies in which nobody chose another.
const USUAL_INPUT: usize = 100 << 20;
static LARGEST_FILE: AtomicUsize = AtomicUsize::new(USUAL_INPUT);

/// Set the size up to which this server takes files.
pub fn set_largest_file(bytes: usize) {
    LARGEST_FILE.store(bytes, Ordering::Relaxed);
}

/// The size up to which this server takes files.
pub fn largest_file() -> usize {
    LARGEST_FILE.load(Ordering::Relaxed)
}

/// The size in policies in which nobody chose another, for a part of a file and for all of them.
const USUAL_PART: u64 = 50 << 20;
const USUAL_TOTAL: u64 = 500 << 20;

/// The most that a part of a document or an archive may have once it is unpacked. One that hardly
/// grows, such as a video, is no bomb, whatever its size.
pub(crate) fn largest_part(policy: &CdrPolicy, packed: u64) -> u64 {
    match policy.sys.max_stream_bytes {
        USUAL_PART => USUAL_PART.max(packed.saturating_add(packed / 8)),
        chosen => chosen,
    }
}

/// The most that all parts of a file may have once they are unpacked.
pub(crate) fn largest_total(policy: &CdrPolicy) -> u64 {
    match policy.archive.max_uncompressed_bytes {
        USUAL_TOTAL => USUAL_TOTAL.max(2 * largest_file() as u64),
        chosen => chosen,
    }
}

/// How long cleaning a file may take. If nobody chose another time, large files get more.
pub fn seconds_to_clean(policy: &CdrPolicy, size: usize) -> u64 {
    const USUAL: u64 = 30;
    match policy.sys.timeout_secs {
        USUAL => USUAL + (size as u64 >> 20),
        chosen => chosen,
    }
}

/// The size up to which a policy takes files. If nobody chose one, that is what the server takes.
pub fn largest_input(policy: &CdrPolicy) -> usize {
    match policy.sys.max_input_bytes {
        USUAL_INPUT => largest_file(),
        chosen => chosen,
    }
}

use crate::hidden_orders::{hidden_orders, without_hidden_orders};
use crate::qr_codes::shortened;
use crate::sdk::{
    heuristic_def, section_heuristic, service_spec, GantryService, ResultBuilder, SectionBuilder,
    ServiceOutput, ServiceRequest,
};

const SERVICE_NAME: &str = "CdrSanitizer";
const SERVICE_VERSION: &str = "0.3.0";
/// Maximum retained `CdrReportItem` entries per report bucket to prevent memory exhaustion.
pub(crate) const MAX_REPORT_ITEMS: usize = 512;
/// What a file can unpack to at any ratio. Pictures without compression and tables that repeat
/// themselves reach high ratios in ordinary files: a white page is 1000 times smaller. This much
/// takes no more than a moment to unpack.
pub(crate) const MIN_EXPANSION_FLOOR_BYTES: u64 = 16 * 1024 * 1024;

/// Single threat element stripped or neutralized during Content Disarm & Reconstruction (CDR).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisarmedElement {
    pub code: String,
    pub location: String,
    pub description: String,
    pub severity: String,
}

/// Legacy/compact result of running Gantry's pure-Rust CDR sanitizer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdrReport {
    pub supported: bool,
    pub modified: bool,
    #[serde(default)]
    pub disallowed: bool,
    pub engine: String,
    pub sanitized_filename: String,
    pub mime: String,
    pub original_size: usize,
    pub sanitized_size: usize,
    pub disarmed_items: Vec<DisarmedElement>,
    #[serde(skip_serializing, default)]
    pub sanitized_bytes: Vec<u8>,
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn make_item(
    item_id: u32,
    code: impl Into<String>,
    category: impl Into<String>,
    location: impl Into<String>,
    description: impl Into<String>,
    risk_level: impl Into<String>,
    action_taken: impl Into<String>,
    instance_count: u32,
) -> CdrReportItem {
    CdrReportItem {
        item_id,
        code: code.into(),
        category: category.into(),
        location: location.into(),
        description: description.into(),
        risk_level: risk_level.into(),
        action_taken: action_taken.into(),
        instance_count: instance_count.max(1),
    }
}

pub(crate) fn applied_policy_source(policy: &CdrPolicy) -> &'static str {
    if policy.name.eq_ignore_ascii_case("default") {
        "default"
    } else if policy.name.eq_ignore_ascii_case("fallback") {
        "fallback"
    } else if policy.name.eq_ignore_ascii_case("dynamic") {
        "dynamic"
    } else {
        "named"
    }
}

pub(crate) fn is_timed_out(started: Instant, policy: &CdrPolicy) -> bool {
    if policy.sys.timeout_secs == 0 {
        return true;
    }
    started.elapsed() >= Duration::from_secs(policy.sys.timeout_secs)
}

pub(crate) struct ReportCollector {
    pub content_items: Vec<CdrReportItem>,
    pub sanitisation_items: Vec<CdrReportItem>,
    pub allowed_items: Vec<CdrReportItem>,
    pub remedy_items: Vec<CdrReportItem>,
    pub issue_items: Vec<CdrReportItem>,
    pub disallowed: bool,
    pub modified: bool,
    pub result_code_override: Option<ProcessingResultCode>,
    pub object_count: usize,
}

impl ReportCollector {
    pub(crate) fn new() -> Self {
        Self {
            content_items: Vec::new(),
            sanitisation_items: Vec::new(),
            allowed_items: Vec::new(),
            remedy_items: Vec::new(),
            issue_items: Vec::new(),
            disallowed: false,
            modified: false,
            result_code_override: None,
            object_count: 1,
        }
    }

    /// Evaluate a policy action and record the item in the appropriate report bucket.
    /// Returns `true` if the caller should strip/neutralize the construct.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn apply(
        &mut self,
        action: PolicyAction,
        item_id: u32,
        code: &str,
        category: &str,
        location: impl Into<String>,
        description: impl Into<String>,
        risk_level: &str,
    ) -> bool {
        self.apply_count(
            action,
            item_id,
            code,
            category,
            location,
            description,
            risk_level,
            1,
        )
    }

    fn push_capped(bucket: &mut Vec<CdrReportItem>, item: CdrReportItem) {
        if bucket.len() < MAX_REPORT_ITEMS {
            bucket.push(item);
        } else if let Some(existing) = bucket.iter_mut().rev().find(|it| it.code == item.code) {
            existing.instance_count = existing.instance_count.saturating_add(item.instance_count);
        } else if let Some(last) = bucket.last_mut() {
            last.instance_count = last.instance_count.saturating_add(item.instance_count);
        }
    }

    fn compact_bucket(mut bucket: Vec<CdrReportItem>) -> Vec<CdrReportItem> {
        if bucket.len() <= MAX_REPORT_ITEMS {
            return bucket;
        }
        let overflow = bucket.split_off(MAX_REPORT_ITEMS);
        for item in overflow {
            Self::push_capped(&mut bucket, item);
        }
        bucket
    }

    pub(crate) fn push_content_item(&mut self, item: CdrReportItem) {
        Self::push_capped(&mut self.content_items, item);
    }

    pub(crate) fn push_sanitisation_item(&mut self, item: CdrReportItem) {
        Self::push_capped(&mut self.sanitisation_items, item);
    }

    pub(crate) fn push_allowed_item(&mut self, item: CdrReportItem) {
        Self::push_capped(&mut self.allowed_items, item);
    }

    pub(crate) fn push_remedy_item(&mut self, item: CdrReportItem) {
        Self::push_capped(&mut self.remedy_items, item);
    }

    pub(crate) fn push_issue_item(&mut self, item: CdrReportItem) {
        Self::push_capped(&mut self.issue_items, item);
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn apply_count(
        &mut self,
        action: PolicyAction,
        item_id: u32,
        code: &str,
        category: &str,
        location: impl Into<String>,
        description: impl Into<String>,
        risk_level: &str,
        instance_count: u32,
    ) -> bool {
        let loc = location.into();
        let desc = description.into();
        match action {
            PolicyAction::Sanitise => {
                self.modified = true;
                Self::push_capped(
                    &mut self.sanitisation_items,
                    make_item(
                        item_id,
                        code,
                        category,
                        loc,
                        desc,
                        risk_level,
                        "sanitised",
                        instance_count,
                    ),
                );
                true
            }
            PolicyAction::Allow => {
                let item = make_item(
                    item_id,
                    code,
                    category,
                    loc,
                    desc,
                    risk_level,
                    "allowed",
                    instance_count,
                );
                Self::push_capped(&mut self.allowed_items, item.clone());
                Self::push_capped(&mut self.content_items, item);
                false
            }
            PolicyAction::Disallow => {
                self.disallowed = true;
                if self.result_code_override.is_none() {
                    self.result_code_override = Some(ProcessingResultCode::BlockedByCdr);
                }
                Self::push_capped(
                    &mut self.issue_items,
                    make_item(
                        item_id,
                        code,
                        category,
                        loc,
                        desc,
                        risk_level,
                        "disallowed",
                        instance_count,
                    ),
                );
                false
            }
        }
    }

    pub(crate) fn record_remedy(
        &mut self,
        item_id: u32,
        code: &str,
        category: &str,
        location: impl Into<String>,
        description: impl Into<String>,
        risk_level: &str,
    ) {
        self.modified = true;
        Self::push_capped(
            &mut self.remedy_items,
            make_item(
                item_id,
                code,
                category,
                location,
                description,
                risk_level,
                "remedied",
                1,
            ),
        );
    }

    /// Tell which QR codes were left in a picture inside a document.
    pub(crate) fn note_allowed_qr_codes(&mut self, picture: &CdrAnalysisReport, place: &str) {
        for item in picture.allowed_items.iter().filter(|i| i.item_id == 4005) {
            let mut item = item.clone();
            item.location = format!("{place}::{}", item.location);
            Self::push_capped(&mut self.allowed_items, item);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_issue(
        &mut self,
        item_id: u32,
        code: &str,
        category: &str,
        location: impl Into<String>,
        description: impl Into<String>,
        risk_level: &str,
        result_code: ProcessingResultCode,
    ) {
        self.disallowed = true;
        self.result_code_override = Some(result_code);
        Self::push_capped(
            &mut self.issue_items,
            make_item(
                item_id,
                code,
                category,
                location,
                description,
                risk_level,
                "disallowed",
                1,
            ),
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn into_report(
        self,
        outcome: CdrOutcome,
        policy: &CdrPolicy,
        engine: &str,
        file_type: &str,
        original_filename: &str,
        sanitized_filename: String,
        mime: String,
        original_size: usize,
        sanitized_size: usize,
        original_sha256: &str,
        sanitized_sha256: String,
        detection_method: &str,
        started: Instant,
        archive_members: Vec<ArchiveMemberReport>,
        archive_manifest: Option<ArchiveManifest>,
    ) -> CdrAnalysisReport {
        let rc = match outcome {
            CdrOutcome::Clean => ProcessingResultCode::NoThreatDetected,
            CdrOutcome::Sanitised => ProcessingResultCode::Sanitised,
            CdrOutcome::Unsupported => ProcessingResultCode::UnsupportedFileType,
            CdrOutcome::Disallowed => self
                .result_code_override
                .unwrap_or(ProcessingResultCode::BlockedByCdr),
        };
        CdrAnalysisReport {
            outcome,
            policy_name: policy.name.clone(),
            engine: engine.to_string(),
            file_type: file_type.to_string(),
            original_filename: original_filename.to_string(),
            sanitized_filename,
            mime,
            original_size,
            sanitized_size,
            original_sha256: original_sha256.to_string(),
            sanitized_sha256,
            elapsed_ms: started.elapsed().as_millis() as u64,
            complexity_level: compute_complexity_level(self.object_count.max(1)),
            file_type_detection_method: detection_method.to_string(),
            applied_policy_source: applied_policy_source(policy).to_string(),
            result_code: rc.code(),
            result_label: rc.label().to_string(),
            content_items: Self::compact_bucket(self.content_items),
            sanitisation_items: Self::compact_bucket(self.sanitisation_items),
            allowed_items: Self::compact_bucket(self.allowed_items),
            remedy_items: Self::compact_bucket(self.remedy_items),
            issue_items: Self::compact_bucket(self.issue_items),
            archive_members,
            archive_manifest,
        }
    }
}

/// Text with everything but plain letters, digits, `-`, `_`, `.`, and `~` as `%` and two digits, as
/// addresses and the names in headers have it.
pub fn percent_encoded(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

pub(crate) fn sanitize_filename_component(filename: &str) -> String {
    file_name::safe_name(filename, "file.bin")
}

pub(crate) fn default_mime_for_type(file_type: &str, filename: &str) -> String {
    let lower_name = filename.to_ascii_lowercase();
    if lower_name.ends_with(".docx") || lower_name.ends_with(".docm") {
        return "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            .to_string();
    }
    if lower_name.ends_with(".dotx") || lower_name.ends_with(".dotm") {
        return "application/vnd.openxmlformats-officedocument.wordprocessingml.template"
            .to_string();
    }
    if lower_name.ends_with(".xlsx") || lower_name.ends_with(".xlsm") {
        return "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet".to_string();
    }
    if lower_name.ends_with(".xltx") || lower_name.ends_with(".xltm") {
        return "application/vnd.openxmlformats-officedocument.spreadsheetml.template".to_string();
    }
    if lower_name.ends_with(".pptx") || lower_name.ends_with(".pptm") {
        return "application/vnd.openxmlformats-officedocument.presentationml.presentation"
            .to_string();
    }
    if lower_name.ends_with(".potx") || lower_name.ends_with(".potm") {
        return "application/vnd.openxmlformats-officedocument.presentationml.template".to_string();
    }
    if lower_name.ends_with(".ppsx") || lower_name.ends_with(".ppsm") {
        return "application/vnd.openxmlformats-officedocument.presentationml.slideshow"
            .to_string();
    }
    if lower_name.ends_with(".vsdx")
        || lower_name.ends_with(".vsdm")
        || file_type == "document/office/visio"
    {
        return "application/vnd.ms-visio.drawing.main+xml".to_string();
    }
    if lower_name.ends_with(".vstx") || lower_name.ends_with(".vstm") {
        return "application/vnd.ms-visio.template.main+xml".to_string();
    }
    if lower_name.ends_with(".vssx") || lower_name.ends_with(".vssm") {
        return "application/vnd.ms-visio.stencil.main+xml".to_string();
    }
    if lower_name.ends_with(".epub") || file_type == "document/epub" {
        return "application/epub+zip".to_string();
    }
    if lower_name.ends_with(".msg") || file_type == "document/email/msg" {
        return "application/vnd.ms-outlook".to_string();
    }
    if lower_name.ends_with(".doc") {
        return "application/msword".to_string();
    }
    if lower_name.ends_with(".xls") {
        return "application/vnd.ms-excel".to_string();
    }
    if lower_name.ends_with(".ppt") {
        return "application/vnd.ms-powerpoint".to_string();
    }
    if lower_name.ends_with(".ics") || lower_name.ends_with(".ical") || file_type == "text/calendar"
    {
        return "text/calendar".to_string();
    }
    if lower_name.ends_with(".vcf") || lower_name.ends_with(".vcard") || file_type == "text/vcard" {
        return "text/vcard".to_string();
    }
    if lower_name.ends_with(".md")
        || lower_name.ends_with(".markdown")
        || file_type == "text/markdown"
    {
        return "text/markdown".to_string();
    }
    if lower_name.ends_with(".txt") || lower_name.ends_with(".log") || file_type == "text/plain" {
        return "text/plain".to_string();
    }
    if lower_name.ends_with(".ico") || file_type == "image/icon" || file_type == "image/x-icon" {
        return "image/x-icon".to_string();
    }
    if lower_name.ends_with(".qoi") || file_type == "image/qoi" {
        return "image/qoi".to_string();
    }
    if lower_name.ends_with(".pnm")
        || lower_name.ends_with(".pbm")
        || lower_name.ends_with(".pgm")
        || lower_name.ends_with(".ppm")
        || lower_name.ends_with(".pam")
        || file_type == "image/pnm"
    {
        return "image/x-portable-anymap".to_string();
    }
    if lower_name.ends_with(".tga") || file_type == "image/tga" || file_type == "image/x-tga" {
        return "image/x-tga".to_string();
    }
    if lower_name.ends_with(".7z") || file_type == "archive/7-zip" {
        return "application/x-7z-compressed".to_string();
    }
    if lower_name.ends_with(".bz2")
        || lower_name.ends_with(".tbz2")
        || lower_name.ends_with(".tbz")
        || file_type == "archive/bzip2"
    {
        return "application/x-bzip2".to_string();
    }
    if lower_name.ends_with(".xz") || lower_name.ends_with(".txz") || file_type == "archive/xz" {
        return "application/x-xz".to_string();
    }
    if lower_name.ends_with(".zst") || lower_name.ends_with(".tzst") || file_type == "archive/zstd"
    {
        return "application/zstd".to_string();
    }
    if lower_name.ends_with(".pdf") || file_type == "document/pdf" {
        return "application/pdf".to_string();
    }
    if lower_name.ends_with(".svg") || file_type.starts_with("image/svg") {
        return "image/svg+xml".to_string();
    }
    if lower_name.ends_with(".html") || lower_name.ends_with(".htm") || file_type == "code/html" {
        return "text/html".to_string();
    }
    if lower_name.ends_with(".jpg") || lower_name.ends_with(".jpeg") || file_type == "image/jpeg" {
        return "image/jpeg".to_string();
    }
    if lower_name.ends_with(".png") || file_type == "image/png" {
        return "image/png".to_string();
    }
    if lower_name.ends_with(".gif") || file_type == "image/gif" {
        return "image/gif".to_string();
    }
    if lower_name.ends_with(".bmp") || file_type == "image/bmp" {
        return "image/bmp".to_string();
    }
    if lower_name.ends_with(".webp") || file_type == "image/webp" {
        return "image/webp".to_string();
    }
    if lower_name.ends_with(".tif") || lower_name.ends_with(".tiff") || file_type == "image/tiff" {
        return "image/tiff".to_string();
    }
    if lower_name.ends_with(".xml")
        || matches!(file_type, "text/xml" | "application/xml" | "code/xml")
    {
        return "application/xml".to_string();
    }
    if lower_name.ends_with(".json") || matches!(file_type, "text/json" | "application/json") {
        return "application/json".to_string();
    }
    if lower_name.ends_with(".zip") || file_type == "archive/zip" {
        return "application/zip".to_string();
    }
    if lower_name.ends_with(".tar.gz")
        || lower_name.ends_with(".tgz")
        || file_type == "archive/gzip"
    {
        return "application/gzip".to_string();
    }
    if lower_name.ends_with(".tar") || file_type == "archive/tar" {
        return "application/x-tar".to_string();
    }
    if lower_name.ends_with(".eml") || file_type == "document/email" {
        return "message/rfc822".to_string();
    }
    if lower_name.ends_with(".csv") || file_type == "text/csv" {
        return "text/csv".to_string();
    }
    if lower_name.ends_with(".rtf") || matches!(file_type, "document/rtf" | "document/office/rtf") {
        return "application/rtf".to_string();
    }
    if lower_name.ends_with(".odt")
        || matches!(file_type, "document/odt/text" | "document/office/odt")
    {
        return "application/vnd.oasis.opendocument.text".to_string();
    }
    if lower_name.ends_with(".ods")
        || matches!(
            file_type,
            "document/odt/spreadsheet" | "document/office/ods"
        )
    {
        return "application/vnd.oasis.opendocument.spreadsheet".to_string();
    }
    if lower_name.ends_with(".odp")
        || matches!(
            file_type,
            "document/odt/presentation" | "document/office/odp"
        )
    {
        return "application/vnd.oasis.opendocument.presentation".to_string();
    }
    "application/octet-stream".to_string()
}

/// Detect ZIP containers including those with prepended SFX/polyglot stubs or trailing padding
/// without swallowing parse errors (malformed/padded ZIP candidates must route to ZIP/OOXML/ODF
/// CDR engines and fail closed as `CdrOutcome::Disallowed`).
pub(crate) fn looks_like_zip(bytes: &[u8]) -> bool {
    if bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || bytes.starts_with(b"PK\x07\x08")
    {
        return true;
    }
    if bytes.len() < 22 {
        return false;
    }
    // ZIP EOCD is at least 22 bytes and comment length is at most 65,535 bytes.
    const MAX_EOCD_TAIL: usize = 65_558;
    let tail_start = bytes.len().saturating_sub(MAX_EOCD_TAIL);
    if bytes[tail_start..].windows(4).any(|w| w == b"PK\x05\x06") {
        return true;
    }
    // Catch SFX/polyglot ZIPs where >64 KiB of trailing padding pushed PK\x05\x06 outside tail.
    if let Some(lfh_pos) = bytes.windows(4).position(|w| w == b"PK\x03\x04") {
        if bytes[lfh_pos + 4..].windows(4).any(|w| w == b"PK\x05\x06") {
            return true;
        }
    }
    false
}

/// What stands in for a drawing in a document: a picture that says that it was removed, and that
/// the sender can be asked for it in another form.
pub(crate) const DRAWING_REMOVED: &[u8] = include_bytes!("drawing_removed.png");

/// Whether this is a drawing of a kind that is common in documents but cannot be rebuilt: WMF, EMF,
/// the same compressed, or LibreOffice's own.
pub(crate) fn is_vector_drawing(name_lower: &str, bytes: &[u8]) -> bool {
    [".wmf", ".emf", ".wmz", ".emz", ".svm"]
        .iter()
        .any(|ending| name_lower.ends_with(ending))
        || bytes.starts_with(b"VCLMTF")
        || gantry_identify::identify_binary(bytes)
            .is_some_and(|found| matches!(found.file_type.as_str(), "image/wmf" | "image/emf"))
}

/// Whether a formula asks another program for data, as in `cmd|'/c calc'!A1`. A `|` in a piece of
/// text or in the name of a sheet does not.
pub(crate) fn formula_uses_dde(formula: &str) -> bool {
    let mut quote = None;
    formula.chars().any(|c| match quote {
        // Two quotes in a row stand for one, which this takes for an empty text in between.
        Some(end) => {
            if c == end {
                quote = None;
            }
            false
        }
        None if matches!(c, '"' | '\'') => {
            quote = Some(c);
            false
        }
        None => c == '|',
    })
}

/// Codes for what rebuilding changes in nearly every harmless file: metadata, comments, internal
/// links, fonts, and pictures that are saved again. They are listed in the report but do not score,
/// unless something could not be made safe and the file was blocked.
const ROUTINE_REMOVALS: &[&str] = &[
    "ODF-IMAGE",
    "IMG-COM",
    "IMG-EXIF",
    "IMG-METADATA",
    "IMG-REENCODE",
    "ODF-META",
    "ODF-SETTINGS",
    "OLE2-META",
    "OLE2-REBUILT",
    "OOXML-COMMENTS",
    "OOXML-CUSTOMXML",
    "OOXML-FONT",
    "OOXML-IMAGE",
    "OOXML-INTLINK",
    "OOXML-META",
    "OOXML-SIG",
    "OOXML-TRACKED",
    "PDF-GOTO",
    "PDF-IMAGE",
    "PDF-META",
    "PDF-PRUNE",
    "PDF-SIG",
    "RTF-META",
    "TXT-ENCODING",
];

/// A PDF or ZIP that starts with something else.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Preceded<'a> {
    /// The PDF, without what comes before it.
    pub pdf: Option<&'a [u8]>,
    /// Whether the whole can be opened as a ZIP.
    pub is_zip: bool,
}

/// Look for a PDF or ZIP behind other bytes. PDF readers find the start of a PDF anywhere in the
/// first kilobyte and ZIP programs find an archive from its end. Rebuilding does as they do and
/// drops what comes first, so anything that inspects a file has to look here too.
pub fn preceded_document(bytes: &[u8]) -> Preceded<'_> {
    let starts_as_zip = bytes.starts_with(b"PK\x03\x04");
    Preceded {
        pdf: pdf::find_pdf_header(bytes)
            .filter(|&at| at > 0 && !starts_as_zip)
            .map(|at| &bytes[at..]),
        is_zip: !starts_as_zip
            && looks_like_zip(bytes)
            && zip::ZipArchive::new(std::io::Cursor::new(bytes)).is_ok(),
    }
}

/// Check whether a validated ZIP buffer has trailing bytes after the EOCD comment end.
pub(crate) fn zip_has_trailing_after_eocd(bytes: &[u8]) -> bool {
    if bytes.len() < 22 {
        return false;
    }
    const MAX_EOCD_TAIL: usize = 65_558;
    let tail_start = bytes.len().saturating_sub(MAX_EOCD_TAIL);
    let tail = &bytes[tail_start..];
    if let Some(rel) = tail.windows(4).rposition(|w| w == b"PK\x05\x06") {
        let eocd_pos = tail_start + rel;
        if eocd_pos + 22 <= bytes.len() {
            let comment_len =
                u16::from_le_bytes([bytes[eocd_pos + 20], bytes[eocd_pos + 21]]) as usize;
            return eocd_pos + 22 + comment_len < bytes.len();
        }
    }
    false
}

/// Canonicalize a relative ZIP/OPC/ODF path for format detection and reference matching
/// (normalizes `\`, strips leading `/`, collapses `.` and empty `//` segments, lowercases).
pub(crate) fn canonicalize_zip_rel_path(raw: &str) -> String {
    let replaced = raw.replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for seg in replaced.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        parts.push(seg);
    }
    parts.join("/").to_ascii_lowercase()
}

/// Detect unsafe ZIP entry paths (Zip Slip): rejects empty names, leading `/` or `\`,
/// ASCII control characters / NUL bytes, Windows drive prefixes anywhere (`C:`, `/C:/`, `a/C:`),
/// traversal (`..`), current-dir (`.`), and empty (`//`) segments.
///
/// Permits a single trailing `/` on standard ZIP directory entries (e.g. `word/`), while
/// rejecting double slashes (`word//`) and backslash directory separators (`word\`).
pub(crate) fn is_zip_slip_path(name: &str) -> bool {
    gantry_models::is_zip_slip_path_bytes(name.as_bytes())
}

fn matches_any_ext(lower_name: &str, exts: &[&str]) -> bool {
    exts.iter().any(|ext| lower_name.ends_with(ext))
}

fn bytes_contain_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return false;
    }
    haystack
        .windows(needle_lower.len())
        .any(|w| w.eq_ignore_ascii_case(needle_lower))
}

fn has_embedded_html_or_svg_sig(bytes: &[u8]) -> bool {
    let prefix = &bytes[..bytes.len().min(65_536)];
    bytes_contain_ascii_ci(prefix, b"<!doctype html")
        || bytes_contain_ascii_ci(prefix, b"<html")
        || bytes_contain_ascii_ci(prefix, b"<script")
        || bytes_contain_ascii_ci(prefix, b"<svg")
        || bytes_contain_ascii_ci(prefix, b"<iframe")
}

fn is_active_non_image_ext(lower_name: &str) -> bool {
    matches_any_ext(
        lower_name,
        &[
            ".pdf", ".html", ".htm", ".svg", ".svgz", ".xhtml", ".xml", ".rtf", ".eml", ".csv",
            ".tsv", ".zip", ".apk", ".jar", ".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm",
            ".dotx", ".dotm", ".xltx", ".xltm", ".potx", ".potm", ".ppsx", ".ppsm", ".vsdx",
            ".vsdm", ".vstx", ".vstm", ".vssx", ".vssm", ".epub", ".odt", ".ods", ".odp", ".ott",
            ".ots", ".otp", ".doc", ".xls", ".ppt", ".msg", ".7z", ".bz2", ".xz", ".zst", ".ics",
            ".vcf",
        ],
    )
}

fn is_active_non_zip_ext(lower_name: &str) -> bool {
    matches_any_ext(
        lower_name,
        &[
            ".pdf", ".html", ".htm", ".svg", ".svgz", ".xhtml", ".rtf", ".eml", ".csv", ".tsv",
        ],
    )
}

fn is_raster_image_ext(lower_name: &str) -> bool {
    matches_any_ext(
        lower_name,
        &[
            ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".tif", ".tiff", ".ico", ".qoi",
            ".pnm", ".pbm", ".pgm", ".ppm", ".pam", ".tga",
        ],
    )
}

fn is_explicit_csv_or_tsv(file_type: &str, lower_name: &str) -> bool {
    matches!(
        file_type,
        "text/csv" | "document/csv" | "text/tab-separated-values"
    ) || lower_name.ends_with(".csv")
        || lower_name.ends_with(".tsv")
}

#[allow(clippy::too_many_arguments)]
fn reject_polyglot(
    bytes: &[u8],
    file_type: &str,
    filename: &str,
    safe_name: &str,
    original_sha256: &str,
    policy: &CdrPolicy,
    started: Instant,
    reason: &str,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    refuse(
        ("SYS-POLYGLOT", "sys.structure", 9006),
        bytes,
        file_type,
        filename,
        safe_name,
        original_sha256,
        policy,
        started,
        reason,
    )
}

/// The report on a file that is not released, for what the catalogue has under a code, a category, and
/// a number.
#[allow(clippy::too_many_arguments)]
fn refuse(
    (code, category, id): (&str, &str, u32),
    bytes: &[u8],
    file_type: &str,
    filename: &str,
    safe_name: &str,
    original_sha256: &str,
    policy: &CdrPolicy,
    started: Instant,
    reason: &str,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    let mut collector = ReportCollector::new();
    collector.record_issue(
        id,
        code,
        category,
        safe_name,
        reason,
        "high",
        ProcessingResultCode::BlockedByCdr,
    );
    (
        collector.into_report(
            CdrOutcome::Disallowed,
            policy,
            "cdr-guard",
            file_type,
            filename,
            safe_name.to_string(),
            default_mime_for_type(file_type, filename),
            bytes.len(),
            0,
            original_sha256,
            String::new(),
            "polyglot guard",
            started,
            Vec::new(),
            None,
        ),
        None,
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ZipKindProbe {
    Ooxml,
    Odf,
    Epub,
    GenericArchive,
    TooManyEntries(usize),
    Invalid,
}

fn probe_zip_container_kind(bytes: &[u8], max_entries: usize) -> ZipKindProbe {
    let Ok(mut archive) = open_zip_validated(bytes) else {
        return ZipKindProbe::Invalid;
    };
    if archive.len() > max_entries {
        return ZipKindProbe::TooManyEntries(archive.len());
    }
    let mut mimetype_index: Option<usize> = None;
    for i in 0..archive.len() {
        if let Ok(raw) = archive.by_index_raw(i) {
            if let Ok(raw_name) = raw.name() {
                let norm = canonicalize_zip_rel_path(&raw_name);
                if norm == "[content_types].xml" {
                    return ZipKindProbe::Ooxml;
                }
                if norm == "mimetype" && mimetype_index.is_none() && !raw.encrypted() {
                    mimetype_index = Some(i);
                }
            }
        }
    }
    if let Some(idx) = mimetype_index {
        if let Ok(mut entry) = archive.by_index(idx) {
            let mut buf = Vec::new();
            if entry.by_ref().take(257).read_to_end(&mut buf).is_ok() && buf.len() <= 256 {
                if buf.starts_with(b"application/vnd.oasis.opendocument.") {
                    return ZipKindProbe::Odf;
                }
                if buf.starts_with(b"application/epub+zip") {
                    return ZipKindProbe::Epub;
                }
            }
        }
    }
    ZipKindProbe::GenericArchive
}

/// Enterprise policy-driven Content Disarm & Reconstruction entrypoint.
///
/// Supports 5 pure-Rust zero-FFI spec-driven CDR engines:
/// 1. `ooxml-cdr` (DOCX/DOCM/XLSX/XLSM/PPTX/PPTM via `zip` + `quick-xml`)
/// 2. `pdf-cdr` (PDF object-graph rebuilder via `lopdf` with malformed fallback)
/// 3. `html-svg-cdr` (HTML & SVG scripts, frames, event handlers, URIs, XML entities)
/// 4. `image-cdr` (JPEG, PNG, GIF, BMP, WebP pixel decode + clean re-encode)
/// 5. `archive-cdr` (Recursive ZIP unpacking, Zip Slip handling, placeholders, `manifest.json`)
///
/// Returns the report, and the rebuilt file only when the outcome is `Clean` or `Sanitised`.
pub fn protect_bytes(
    bytes: &[u8],
    file_type: &str,
    filename: &str,
    policy: &CdrPolicy,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    let mut nested_archives = 0usize;
    let mut shared_uncompressed = 0u64;
    let mut policy = policy.clone();
    policy.sys.timeout_secs = seconds_to_clean(&policy, bytes.len());
    let (report, out) = protect_bytes_with_budget(
        bytes,
        file_type,
        filename,
        &policy,
        0,
        &mut nested_archives,
        &mut shared_uncompressed,
        Instant::now(),
    );
    let is_released = matches!(report.outcome, CdrOutcome::Clean | CdrOutcome::Sanitised);
    (report, out.filter(|_| is_released))
}

pub(crate) fn protect_bytes_with_depth(
    bytes: &[u8],
    file_type: &str,
    filename: &str,
    policy: &CdrPolicy,
    depth: u32,
    nested_archives: &mut usize,
    started: Instant,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    let mut shared_uncompressed = 0u64;
    protect_bytes_with_budget(
        bytes,
        file_type,
        filename,
        policy,
        depth,
        nested_archives,
        &mut shared_uncompressed,
        started,
    )
}

/// Clean a file, then refuse to release it if the engine that cleaned it does not suit its name.
///
/// Every file, attachment and archive member passes through here, so this holds however an engine
/// was chosen below.
#[allow(clippy::too_many_arguments)]
pub(crate) fn protect_bytes_with_budget(
    bytes: &[u8],
    file_type: &str,
    filename: &str,
    policy: &CdrPolicy,
    depth: u32,
    nested_archives: &mut usize,
    shared_uncompressed: &mut u64,
    started: Instant,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    let refuse_orders = |original_sha256: &str, why: &str| {
        refuse(
            ("TEXT-AI-ORDERS", "text.hidden_ai_instructions", 7001),
            bytes,
            file_type,
            filename,
            &sanitize_filename_component(filename),
            original_sha256,
            policy,
            started,
            why,
        )
    };
    let mut clean = |bytes: &[u8], file_type: &str| {
        clean_with_matching_engine(
            bytes,
            file_type,
            filename,
            policy,
            depth,
            nested_archives,
            shared_uncompressed,
            started,
        )
    };
    let (mut report, mut out) = clean(bytes, file_type);
    // Cleaning shows the text that Word hides, and what the style sheet of a page does, and then it is too
    // late to tell which it was.
    let engines = ["ooxml-cdr", "odf-cdr", "epub-cdr", "html-svg-cdr"];
    if out.is_some() && engines.contains(&report.engine.as_str()) {
        match without_orders(bytes, &report.engine, file_type, filename, policy) {
            Ok(None) => {}
            Ok(Some((bytes, item))) => {
                let (next, next_out) = clean(&bytes, file_type);
                (report, out) = (after(report, next), next_out);
                report.sanitisation_items.push(item);
            }
            Err(why) => return refuse_orders(&report.original_sha256, &why),
        }
    }
    let is_page = file_name::opens_as_web_page(filename) || file_name::opens_as_svg(filename);
    let mut may_hide_orders = true;
    for _ in 0..3 {
        // Without its control characters, `<scr\0ipt>` is a tag, and text can start like an email. So
        // what comes out gets the checks that a new file does, unless the name settles what it is.
        for _ in 0..3 {
            let is_text = matches!(report.engine.as_str(), "text-cdr" | "html-svg-cdr");
            let text = out
                .as_ref()
                .filter(|_| report.outcome == CdrOutcome::Sanitised);
            let Some(text) = text.filter(|_| is_text && !is_page) else {
                break;
            };
            let kind = gantry_identify::identify_bytes_with_name(text, Some(filename)).file_type;
            let (next, next_out) = clean(text, &kind);
            // A page without its markup can leave a few words, under a name that is not for text.
            let is_settled = next.outcome == CdrOutcome::Clean
                || (next.outcome == CdrOutcome::Unsupported && kind == "text/plain");
            if is_settled {
                break;
            }
            (report, out) = (after(report, next), next_out);
        }
        let released = matches!(report.outcome, CdrOutcome::Clean | CdrOutcome::Sanitised);
        let Some(cleaned) = out.as_ref().filter(|_| released) else {
            may_hide_orders = false;
            break;
        };
        let (engine, name) = (&report.engine, &report.sanitized_filename);
        match without_orders(cleaned, engine, &report.file_type, name, policy) {
            Ok(None) => {
                may_hide_orders = false;
                break;
            }
            // What is next to a part that was cut out can become something else, such as a tag. So only
            // what comes out of an engine is delivered, and never what was changed after it.
            Ok(Some((less, item))) => {
                let (next, next_out) = clean(&less, &report.file_type);
                (report, out) = (after(report, next), next_out);
                report.sanitisation_items.push(item);
            }
            Err(why) => return refuse_orders(&report.original_sha256, &why),
        }
    }
    if may_hide_orders {
        let why = "Rejected hidden instructions for an AI, because they show up again and again";
        return refuse_orders(&report.original_sha256, why);
    }
    let released = matches!(report.outcome, CdrOutcome::Clean | CdrOutcome::Sanitised);
    let suits = |name: &str| file_name::engine_suits_name(&report.engine, &report.mime, name);
    // Removing part of a page or table can join up the rest into the start of a PDF.
    let became_pdf = matches!(report.engine.as_str(), "html-svg-cdr" | "csv-cdr")
        && out
            .as_deref()
            .is_some_and(|out| pdf::find_pdf_header(out).is_some());
    // Characters that a reader does not see can hide a script from the checks before cleaning.
    let is_script = |bytes: &[u8]| {
        is_program(&gantry_identify::identify_bytes_with_name(bytes, Some(filename)).file_type)
    };
    let became_program = report.engine == "text-cdr"
        && report.outcome == CdrOutcome::Sanitised
        && out.as_deref().is_some_and(is_script)
        && !is_script(bytes);
    // One in a picture can be painted over, but not one that is made of text or table cells.
    let has_drawn_code = policy.image.qr_codes != PolicyAction::Allow
        && matches!(report.engine.as_str(), "text-cdr" | "html-svg-cdr")
        && out.as_deref().is_some_and(|out| {
            let page = String::from_utf8_lossy(out);
            !crate::qr_codes::in_html(&page).is_empty()
        });
    let why = if !released {
        return (report, out);
    } else if has_drawn_code {
        "Rejected QR code: it is drawn with characters or table cells, so it cannot be painted over"
            .to_string()
    } else if became_pdf {
        "Rejected cross-format polyglot: the cleaned content could also be read as a PDF"
            .to_string()
    } else if became_program {
        "Rejected hidden script: without its invisible characters, this text is a script"
            .to_string()
    } else if !suits(filename) || !suits(&report.sanitized_filename) {
        format!(
            "Rejected mismatched file name: the content was cleaned by {}, but a file with this name opens as something else",
            report.engine
        )
    } else {
        return (report, out);
    };
    reject_polyglot(
        bytes,
        file_type,
        filename,
        &sanitize_filename_component(filename),
        &report.original_sha256,
        policy,
        started,
        &why,
    )
}

/// The report on a file that was cleaned a second time, with what was done the first time.
fn after(first: CdrAnalysisReport, mut next: CdrAnalysisReport) -> CdrAnalysisReport {
    next.original_size = first.original_size;
    next.original_sha256 = first.original_sha256;
    next.sanitisation_items.extend(first.sanitisation_items);
    next.remedy_items.extend(first.remedy_items);
    if next.outcome == CdrOutcome::Clean {
        next.outcome = CdrOutcome::Sanitised;
        next.result_code = ProcessingResultCode::Sanitised.code();
        next.result_label = ProcessingResultCode::Sanitised.label().to_string();
    }
    next
}

/// The file without what it tells an AI in text that nobody sees, and a line for the report. `None` if
/// there is no such text. Fails if the policy does not want such files, or if some of it is left.
fn without_orders(
    bytes: &[u8],
    engine: &str,
    file_type: &str,
    filename: &str,
    policy: &CdrPolicy,
) -> Result<Option<(Vec<u8>, CdrReportItem)>, String> {
    let file_type = match engine {
        // Members of an archive are looked at one by one.
        "archive-cdr" | "image-cdr" => return Ok(None),
        "email-cdr" => "document/email",
        "ooxml-cdr" | "odf-cdr" | "epub-cdr" => "document/office",
        _ => file_type,
    };
    if policy.text.hidden_ai_instructions == PolicyAction::Allow {
        return Ok(None);
    }
    let Some(orders) = hidden_orders(bytes, file_type) else {
        return Ok(None);
    };
    let orders = shortened(&orders);
    if policy.text.hidden_ai_instructions == PolicyAction::Disallow {
        return Err(format!(
            "Rejected hidden instructions for an AI: \"{orders}\""
        ));
    }
    let out = without_hidden_orders(bytes, file_type).ok_or_else(|| {
        format!("Rejected hidden instructions for an AI that cannot be taken out: \"{orders}\"")
    })?;
    let item = make_item(
        7001,
        "TEXT-AI-ORDERS",
        "text.hidden_ai_instructions",
        filename,
        format!("Took out hidden instructions for an AI: \"{orders}\""),
        "high",
        "sanitised",
        1,
    );
    Ok(Some((out, item)))
}

/// Whether files of this type run when they are opened.
fn is_program(file_type: &str) -> bool {
    file_type.starts_with("executable/")
        || matches!(
            file_type,
            "shortcut/windows"
                | "java/class"
                | "android/dex"
                | "code/powershell"
                | "code/batch"
                | "code/vbs"
                | "code/shell"
                | "code/javascript"
        )
}

/// The report on a text file whose text was converted to UTF-8 before it was cleaned.
fn as_converted(
    mut report: CdrAnalysisReport,
    out: Option<Vec<u8>>,
    original_size: usize,
    original_sha256: String,
    character_set: &str,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    report.original_size = original_size;
    report.original_sha256 = original_sha256;
    let is_released = matches!(report.outcome, CdrOutcome::Clean | CdrOutcome::Sanitised);
    let Some(mut out) = out.filter(|_| is_released) else {
        return (report, None);
    };
    // Without this mark, Excel and browsers read accented letters as if the text were still in
    // Windows-1252.
    const MARK: &[u8] = b"\xEF\xBB\xBF";
    let takes_mark =
        matches!(report.mime.as_str(), "text/plain" | "text/html") || report.engine == "csv-cdr";
    if takes_mark && !out.is_ascii() && !out.starts_with(MARK) {
        out.splice(..0, MARK.iter().copied());
    }
    report.sanitized_size = out.len();
    report.sanitized_sha256 = sha256_hex(&out);
    report.outcome = CdrOutcome::Sanitised;
    report.result_code = ProcessingResultCode::Sanitised.code();
    report.result_label = ProcessingResultCode::Sanitised.label().to_string();
    report.remedy_items.push(make_item(
        6036,
        "TXT-ENCODING",
        "text.structure",
        &report.sanitized_filename,
        format!("Text saved as {character_set} was converted to UTF-8"),
        "low",
        "remedied",
        1,
    ));
    (report, Some(out))
}

#[allow(clippy::too_many_arguments)]
fn clean_with_matching_engine(
    bytes: &[u8],
    file_type: &str,
    filename: &str,
    policy: &CdrPolicy,
    depth: u32,
    nested_archives: &mut usize,
    shared_uncompressed: &mut u64,
    started: Instant,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    let safe_name = sanitize_filename_component(filename);
    let lower_name = safe_name.to_ascii_lowercase();
    let original_sha256 = sha256_hex(bytes);

    // Per-file resource limit guards
    // An empty archive member or attachment (`__init__.py`, `.gitkeep`) holds nothing to disarm.
    if bytes.is_empty() && depth > 0 {
        let report = ReportCollector::new().into_report(
            CdrOutcome::Clean,
            policy,
            "empty-file",
            file_type,
            filename,
            safe_name,
            default_mime_for_type(file_type, filename),
            0,
            0,
            &original_sha256,
            original_sha256.clone(),
            "empty input",
            started,
            Vec::new(),
            None,
        );
        return (report, Some(Vec::new()));
    }
    if bytes.is_empty() {
        let mut collector = ReportCollector::new();
        collector.record_issue(
            9002,
            "SYS-ZEROBYTES",
            "sys.limits",
            &safe_name,
            "Rejected zero-byte input file",
            "medium",
            ProcessingResultCode::Rejected,
        );
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "cdr-guard",
                file_type,
                filename,
                safe_name.clone(),
                default_mime_for_type(file_type, filename),
                0,
                0,
                &original_sha256,
                String::new(),
                "input validation",
                started,
                Vec::new(),
                None,
            ),
            None,
        );
    }

    if bytes.len() > largest_input(policy) {
        let mut collector = ReportCollector::new();
        collector.record_issue(
            9001,
            "SYS-TOOLARGE",
            "sys.limits",
            &safe_name,
            format!(
                "Input size ({} bytes) exceeds policy limit ({} bytes)",
                bytes.len(),
                largest_input(policy)
            ),
            "high",
            ProcessingResultCode::StructuralLimitExceeded,
        );
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "cdr-guard",
                file_type,
                filename,
                safe_name.clone(),
                default_mime_for_type(file_type, filename),
                bytes.len(),
                0,
                &original_sha256,
                String::new(),
                "input validation",
                started,
                Vec::new(),
                None,
            ),
            None,
        );
    }

    if is_timed_out(started, policy) {
        let mut collector = ReportCollector::new();
        collector.record_issue(
            9005,
            "SYS-TIMEOUT",
            "sys.limits",
            &safe_name,
            format!(
                "Per-file CDR wall-clock timeout ({}s) exceeded",
                policy.sys.timeout_secs
            ),
            "high",
            ProcessingResultCode::TimeoutExceeded,
        );
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "cdr-guard",
                file_type,
                filename,
                safe_name.clone(),
                default_mime_for_type(file_type, filename),
                bytes.len(),
                0,
                &original_sha256,
                String::new(),
                "input validation",
                started,
                Vec::new(),
                None,
            ),
            None,
        );
    }

    if let Some(media) = media::kind_of(bytes) {
        // Browsers open a file with such a name as a page, whatever it starts with.
        if is_active_non_zip_ext(&lower_name) {
            return reject_polyglot(
                bytes,
                file_type,
                filename,
                &safe_name,
                &original_sha256,
                policy,
                started,
                "Rejected mismatched file name: the content is video, sound, or a picture",
            );
        }
        return media::protect_media(
            bytes,
            media,
            file_type,
            filename,
            &safe_name,
            &original_sha256,
            policy,
            started,
        );
    }

    // Models are found by what is in them. Some are ZIP archives.
    let model = if model::is_model(file_type) {
        Some(file_type.to_string())
    } else {
        gantry_identify::identify_model(bytes).map(|found| found.file_type)
    };
    if let Some(model) = model {
        if is_active_non_zip_ext(&lower_name) || is_raster_image_ext(&lower_name) {
            return reject_polyglot(
                bytes,
                file_type,
                filename,
                &safe_name,
                &original_sha256,
                policy,
                started,
                "Rejected mismatched file name: the content is an AI model",
            );
        }
        return model::protect_model(
            bytes,
            &model,
            filename,
            &safe_name,
            &original_sha256,
            policy,
            started,
        );
    }

    let ext_is_ooxml = matches_any_ext(
        &lower_name,
        &[
            ".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm", ".dotx", ".dotm", ".xltx",
            ".xltm", ".potx", ".potm", ".ppsx", ".ppsm", ".vsdx", ".vsdm", ".vstx", ".vstm",
            ".vssx", ".vssm",
        ],
    );
    let ext_is_odf = matches_any_ext(
        &lower_name,
        &[".odt", ".ods", ".odp", ".ott", ".ots", ".otp"],
    );
    let ext_is_epub = lower_name.ends_with(".epub") || file_type == "document/epub";
    let ext_is_zip = matches_any_ext(&lower_name, &[".zip", ".apk", ".jar"]);
    let is_ole2_magic = ole2::is_ole2_bytes(bytes);
    let ft_is_ooxml = file_type.starts_with("document/office/")
        && !matches!(
            file_type,
            "document/office/rtf"
                | "document/office/ole"
                | "document/office/passwordprotected"
                | "document/office/odt"
                | "document/office/ods"
                | "document/office/odp"
        )
        && !is_ole2_magic;
    let ft_is_odf = file_type.starts_with("document/odt/")
        || matches!(
            file_type,
            "document/office/odt" | "document/office/ods" | "document/office/odp"
        );
    let ft_is_zip = matches!(file_type, "archive/zip" | "archive/apk" | "archive/jar");
    let has_zip_sig = looks_like_zip(bytes);

    // Handle OLE2/CFB compound documents (legacy .doc/.xls/.ppt, Outlook .msg, and MS-OFFCRYPTO
    // encrypted .docx/.xlsx/.pptx) BEFORE ZIP/OOXML extension dispatch so encrypted OOXML files
    // wrapped in OLE2 fail closed with PasswordProtectedDocument (15).
    if is_ole2_magic && !has_zip_sig {
        return ole2::protect_ole2_with_budget(
            bytes,
            file_type,
            filename,
            &safe_name,
            &original_sha256,
            policy,
            depth,
            nested_archives,
            shared_uncompressed,
            started,
        );
    }

    let is_zip_candidate = has_zip_sig
        || ext_is_ooxml
        || ext_is_odf
        || ext_is_epub
        || ext_is_zip
        || ft_is_ooxml
        || ft_is_odf
        || ft_is_zip;

    if is_zip_candidate {
        // Fail closed on cross-format polyglots (e.g. ZIP/ODT/OOXML masquerading as PDF/HTML/SVG/image)
        if is_active_non_zip_ext(&lower_name) {
            return reject_polyglot(
                bytes,
                file_type,
                filename,
                &safe_name,
                &original_sha256,
                policy,
                started,
                "Rejected cross-format polyglot: ZIP container signature with conflicting active filename extension",
            );
        }
        if image::detect_image_format(bytes, "").is_some()
            && (file_type.starts_with("image/") || is_raster_image_ext(&lower_name))
        {
            return reject_polyglot(
                bytes,
                file_type,
                filename,
                &safe_name,
                &original_sha256,
                policy,
                started,
                "Rejected cross-format polyglot: raster image header combined with embedded ZIP container",
            );
        }

        let probe_limit = policy.sys.max_object_count;
        match probe_zip_container_kind(bytes, probe_limit) {
            ZipKindProbe::Ooxml => {
                let mut nested_ooxml = 0usize;
                return ooxml::protect_ooxml_with_budget(
                    bytes,
                    file_type,
                    filename,
                    &safe_name,
                    &original_sha256,
                    policy,
                    0,
                    &mut nested_ooxml,
                    shared_uncompressed,
                    started,
                );
            }
            ZipKindProbe::Odf => {
                return odf::protect_odf_with_budget(
                    bytes,
                    file_type,
                    filename,
                    &safe_name,
                    &original_sha256,
                    policy,
                    shared_uncompressed,
                    started,
                );
            }
            ZipKindProbe::Epub => {
                return epub::protect_epub_with_budget(
                    bytes,
                    file_type,
                    filename,
                    &safe_name,
                    &original_sha256,
                    policy,
                    shared_uncompressed,
                    started,
                );
            }
            ZipKindProbe::TooManyEntries(count) => {
                let mut collector = ReportCollector::new();
                collector.object_count = count;
                collector.record_issue(
                    9004,
                    "SYS-ZIP-LIMIT",
                    "sys.limits",
                    &safe_name,
                    format!(
                        "ZIP container entry count ({count}) exceeds policy safety limit ({probe_limit})"
                    ),
                    "high",
                    ProcessingResultCode::StructuralLimitExceeded,
                );
                return (
                    collector.into_report(
                        CdrOutcome::Disallowed,
                        policy,
                        "cdr-guard",
                        file_type,
                        filename,
                        safe_name,
                        default_mime_for_type(file_type, filename),
                        bytes.len(),
                        0,
                        &original_sha256,
                        String::new(),
                        "signature match",
                        started,
                        Vec::new(),
                        None,
                    ),
                    None,
                );
            }
            ZipKindProbe::Invalid | ZipKindProbe::GenericArchive => {
                if ext_is_ooxml || ft_is_ooxml {
                    let mut nested_ooxml = 0usize;
                    return ooxml::protect_ooxml_with_budget(
                        bytes,
                        file_type,
                        filename,
                        &safe_name,
                        &original_sha256,
                        policy,
                        0,
                        &mut nested_ooxml,
                        shared_uncompressed,
                        started,
                    );
                }
                if ext_is_odf || ft_is_odf {
                    return odf::protect_odf_with_budget(
                        bytes,
                        file_type,
                        filename,
                        &safe_name,
                        &original_sha256,
                        policy,
                        shared_uncompressed,
                        started,
                    );
                }
                if ext_is_epub {
                    return epub::protect_epub_with_budget(
                        bytes,
                        file_type,
                        filename,
                        &safe_name,
                        &original_sha256,
                        policy,
                        shared_uncompressed,
                        started,
                    );
                }
                return archive::protect_archive(
                    bytes,
                    file_type,
                    filename,
                    &safe_name,
                    &original_sha256,
                    policy,
                    depth,
                    nested_archives,
                    shared_uncompressed,
                    started,
                );
            }
        }
    }

    if archive_ext::is_7z_bytes(bytes, file_type, &lower_name) {
        if is_active_non_zip_ext(&lower_name) || is_raster_image_ext(&lower_name) {
            return reject_polyglot(
                bytes,
                file_type,
                filename,
                &safe_name,
                &original_sha256,
                policy,
                started,
                "Rejected cross-format polyglot: 7z archive signature with conflicting non-archive extension",
            );
        }
        return archive_ext::protect_7z_archive(
            bytes,
            file_type,
            filename,
            &safe_name,
            &original_sha256,
            policy,
            depth,
            nested_archives,
            shared_uncompressed,
            started,
        );
    }

    if let Some(is_gzipped) = archive::detect_tar_archive_kind(bytes, file_type, &lower_name) {
        if is_active_non_zip_ext(&lower_name) || is_raster_image_ext(&lower_name) {
            return reject_polyglot(
                bytes,
                file_type,
                filename,
                &safe_name,
                &original_sha256,
                policy,
                started,
                "Rejected cross-format polyglot: TAR/GZIP archive signature with conflicting non-archive filename extension",
            );
        }
        return archive::protect_tar_archive(
            bytes,
            is_gzipped,
            file_type,
            filename,
            &safe_name,
            &original_sha256,
            policy,
            depth,
            nested_archives,
            shared_uncompressed,
            started,
        );
    }

    if let Some(codec) = archive_ext::detect_stream_codec(bytes, file_type, &lower_name) {
        if is_active_non_zip_ext(&lower_name) || is_raster_image_ext(&lower_name) {
            return reject_polyglot(
                bytes,
                file_type,
                filename,
                &safe_name,
                &original_sha256,
                policy,
                started,
                "Rejected cross-format polyglot: compressed archive signature with conflicting non-archive filename extension",
            );
        }
        return archive_ext::protect_compressed_stream(
            bytes,
            codec,
            file_type,
            filename,
            &safe_name,
            &original_sha256,
            policy,
            depth,
            nested_archives,
            shared_uncompressed,
            started,
        );
    }

    let img_ft_hint =
        if lower_name.ends_with(".tga") && (file_type.is_empty() || file_type == "unknown") {
            "image/tga"
        } else {
            file_type
        };
    if let Some((img_fmt, det_method)) = image::detect_image_format(bytes, img_ft_hint) {
        let conflicting_ft = matches!(
            file_type,
            "document/pdf"
                | "code/html"
                | "document/email"
                | "document/rtf"
                | "document/office/rtf"
                | "text/csv"
                | "document/csv"
                | "text/tab-separated-values"
        ) || file_type.starts_with("image/svg")
            || file_type.starts_with("document/office/")
            || file_type.starts_with("document/odt/");
        if is_active_non_image_ext(&lower_name)
            || conflicting_ft
            || pdf::find_pdf_header(bytes).is_some()
            || has_embedded_html_or_svg_sig(bytes)
        {
            return reject_polyglot(
                bytes,
                file_type,
                filename,
                &safe_name,
                &original_sha256,
                policy,
                started,
                "Rejected cross-format polyglot: raster image header with conflicting extension, type, or embedded PDF/HTML/SVG signature",
            );
        }
        return image::protect_image(
            bytes,
            img_fmt,
            det_method,
            file_type,
            filename,
            &safe_name,
            &original_sha256,
            policy,
            started,
        );
    }

    let pdf_header_found = pdf::find_pdf_header(bytes).is_some();
    let is_pdf = file_type == "document/pdf" || lower_name.ends_with(".pdf") || pdf_header_found;

    if is_pdf {
        let pdf_conflicts_ext = matches_any_ext(
            &lower_name,
            &[
                ".html", ".htm", ".svg", ".svgz", ".csv", ".tsv", ".rtf", ".eml",
            ],
        );
        let pdf_conflicts_ft = matches!(
            file_type,
            "code/html"
                | "text/csv"
                | "document/csv"
                | "text/tab-separated-values"
                | "document/email"
                | "document/rtf"
                | "document/office/rtf"
        ) || file_type.starts_with("image/svg");
        if pdf_header_found && (pdf_conflicts_ext || pdf_conflicts_ft) {
            return reject_polyglot(
                bytes,
                file_type,
                filename,
                &safe_name,
                &original_sha256,
                policy,
                started,
                "Rejected cross-format polyglot: embedded %PDF- header conflicts with declared document/markup type or extension",
            );
        }
        let det_method = if pdf_header_found {
            "signature match"
        } else {
            "extension / metadata"
        };
        return pdf::protect_pdf(
            bytes,
            file_type,
            filename,
            &safe_name,
            &original_sha256,
            det_method,
            policy,
            started,
        );
    }

    // A file named `.csv` opens in a spreadsheet whatever its first bytes are, so its cells must
    // always be checked for formulas.
    let is_csv_by_name = is_explicit_csv_or_tsv(file_type, &lower_name);
    if is_csv_by_name && csv_rtf::looks_like_rtf(bytes) {
        return reject_polyglot(
            bytes,
            file_type,
            filename,
            &safe_name,
            &original_sha256,
            policy,
            started,
            "Rejected cross-format polyglot: explicit CSV/TSV input starts with an RTF header",
        );
    }

    // From here on the formats are text, so one file can pass for several of them. The name decides
    // which engine may take it: content that starts like an email is still a web page in `a.html`.
    let suits_name =
        |engine: &str, mime: &str| file_name::engine_suits_name(engine, mime, filename);

    // Email and RTF say which character set each piece of text is in, and are read byte by byte.
    let is_email = suits_name("email-cdr", "")
        && (email::looks_like_eml(bytes)
            || file_type == "document/email"
            || lower_name.ends_with(".eml"));
    if !is_email && !csv_rtf::looks_like_rtf(bytes) {
        if let Some((text, character_set)) = text_encoding::to_utf8(bytes) {
            let (report, out) = clean_with_matching_engine(
                text.as_bytes(),
                file_type,
                filename,
                policy,
                depth,
                nested_archives,
                shared_uncompressed,
                started,
            );
            return as_converted(report, out, bytes.len(), original_sha256, character_set);
        }
    }

    if suits_name("rtf-cdr", "")
        && (csv_rtf::looks_like_rtf(bytes)
            || matches!(file_type, "document/rtf" | "document/office/rtf")
            || lower_name.ends_with(".rtf"))
    {
        return csv_rtf::protect_rtf(
            bytes,
            file_type,
            filename,
            &safe_name,
            &original_sha256,
            policy,
            started,
        );
    }

    if !is_csv_by_name
        && suits_name("ics-cdr", "")
        && calendar_text::looks_like_ics(bytes, file_type, &lower_name)
    {
        return calendar_text::protect_ics(
            bytes,
            file_type,
            filename,
            &safe_name,
            &original_sha256,
            policy,
            started,
        );
    }

    if !is_csv_by_name
        && suits_name("vcf-cdr", "")
        && calendar_text::looks_like_vcf(bytes, file_type, &lower_name)
    {
        return calendar_text::protect_vcf(
            bytes,
            file_type,
            filename,
            &safe_name,
            &original_sha256,
            policy,
            started,
        );
    }

    if !is_csv_by_name && is_email {
        return email::protect_eml(
            bytes,
            file_type,
            filename,
            &safe_name,
            &original_sha256,
            policy,
            depth,
            nested_archives,
            started,
        );
    }

    // Check explicit CSV/TSV types BEFORE loose HTML/SVG content heuristics so an attacker
    // cannot bypass CSV formula neutralization by embedding `<html>` or `<svg>` inside a cell.
    if is_csv_by_name {
        if html_svg::looks_like_html(bytes) || html_svg::looks_like_svg(bytes) {
            return reject_polyglot(
                bytes,
                file_type,
                filename,
                &safe_name,
                &original_sha256,
                policy,
                started,
                "Rejected cross-format polyglot: explicit CSV/TSV input contains active HTML/SVG markup",
            );
        }
        if csv_rtf::looks_like_csv(bytes, file_type, &lower_name) {
            return csv_rtf::protect_csv(
                bytes,
                file_type,
                filename,
                &safe_name,
                &original_sha256,
                policy,
                started,
            );
        }
    }

    // Markdown may contain HTML, but the HTML engine does not know Markdown link syntax.
    let is_markdown = file_type == "text/markdown"
        || lower_name.ends_with(".md")
        || lower_name.ends_with(".markdown");
    if is_markdown && suits_name("text-cdr", "") && std::str::from_utf8(bytes).is_ok() {
        return calendar_text::protect_plain_text(
            bytes,
            file_type,
            filename,
            &safe_name,
            &original_sha256,
            policy,
            started,
        );
    }

    // SVG is cleaned as XML, which keeps text that an HTML parser would run. A web page that merely
    // contains an `<svg>` element must therefore be cleaned as HTML.
    let is_web_page = file_name::opens_as_web_page(filename)
        || (file_type == "code/html" && !file_name::opens_as_svg(filename));
    let is_svg_content = html_svg::looks_like_svg(bytes);
    // Without a name that says so, only a file that starts as SVG is treated as SVG: a browser that
    // has to guess would show anything else as a web page.
    let says_svg = file_name::opens_as_svg(filename) || lower_name.ends_with(".xml");
    let is_svg = !is_web_page
        && suits_name("html-svg-cdr", "image/svg+xml")
        && (file_name::opens_as_svg(filename)
            || (file_type.starts_with("image/svg") || is_svg_content)
                && (says_svg || html_svg::starts_as_svg(bytes)));

    if is_svg {
        let det_method = if is_svg_content {
            "content heuristic"
        } else {
            "extension / metadata"
        };
        return html_svg::protect_html_svg(
            bytes,
            file_type,
            filename,
            &safe_name,
            &original_sha256,
            true,
            det_method,
            policy,
            started,
        );
    }

    let is_explicit_xml = lower_name.ends_with(".xml")
        || (matches!(file_type, "text/xml" | "application/xml" | "code/xml")
            && xml_json::looks_like_xml(bytes));
    let is_html_content = !is_explicit_xml && (is_svg_content || html_svg::looks_like_html(bytes));
    let is_html = suits_name("html-svg-cdr", "text/html") && (is_web_page || is_html_content);

    if is_html {
        let det_method = if is_html_content {
            "content heuristic"
        } else {
            "extension / metadata"
        };
        let as_page = |bytes: &[u8]| {
            html_svg::protect_html_svg(
                bytes,
                file_type,
                filename,
                &safe_name,
                &original_sha256,
                false,
                det_method,
                policy,
                started,
            )
        };
        // Text with a tag in it still opens as text. What is cut out can join up into a tag, so this
        // comes first.
        if !is_web_page && file_name::is_plain_text(&lower_name, false) {
            let (first, text) = calendar_text::protect_plain_text(
                bytes,
                file_type,
                filename,
                &safe_name,
                &original_sha256,
                policy,
                started,
            );
            if let Some(text) = text.filter(|_| first.outcome == CdrOutcome::Sanitised) {
                let (report, out) = as_page(&text);
                return (after(first, report), out);
            }
        }
        return as_page(bytes);
    }

    if suits_name("xml-cdr", "")
        && (xml_json::looks_like_xml(bytes)
            || matches!(file_type, "text/xml" | "application/xml" | "code/xml")
            || lower_name.ends_with(".xml"))
    {
        return xml_json::protect_xml(
            bytes,
            file_type,
            filename,
            &safe_name,
            &original_sha256,
            policy,
            started,
        );
    }

    if suits_name("json-cdr", "") && xml_json::looks_like_json(file_type, &lower_name) {
        return xml_json::protect_json(
            bytes,
            file_type,
            filename,
            &safe_name,
            &original_sha256,
            policy,
            started,
        );
    }

    if csv_rtf::looks_like_csv(bytes, file_type, &lower_name) {
        return csv_rtf::protect_csv(
            bytes,
            file_type,
            filename,
            &safe_name,
            &original_sha256,
            policy,
            started,
        );
    }

    if calendar_text::is_plain_text_or_markdown(file_type, &lower_name) {
        return calendar_text::protect_plain_text(
            bytes,
            file_type,
            filename,
            &safe_name,
            &original_sha256,
            policy,
            started,
        );
    }

    let collector = ReportCollector::new();
    let report = collector.into_report(
        CdrOutcome::Unsupported,
        policy,
        "passthrough",
        file_type,
        filename,
        safe_name,
        default_mime_for_type(file_type, filename),
        bytes.len(),
        0,
        &original_sha256,
        String::new(),
        "unrecognised",
        started,
        Vec::new(),
        None,
    );
    (report, None)
}

/// Disarm active content in supported document, image, web, and archive formats using pure-Rust
/// structural CDR with the default enterprise policy.
pub fn disarm_bytes(bytes: &[u8], file_type: &str, filename: &str) -> CdrReport {
    let policy = CdrPolicy::preset_default();
    let (analysis, out_bytes) = protect_bytes(bytes, file_type, filename, &policy);

    let mut disarmed_items = Vec::with_capacity(
        analysis.sanitisation_items.len()
            + analysis.remedy_items.len()
            + analysis.issue_items.len(),
    );
    for item in analysis
        .sanitisation_items
        .iter()
        .chain(analysis.remedy_items.iter())
        .chain(analysis.issue_items.iter())
    {
        disarmed_items.push(DisarmedElement {
            code: item.code.clone(),
            location: item.location.clone(),
            description: item.description.clone(),
            severity: item.risk_level.clone(),
        });
    }

    let is_disallowed = analysis.outcome == CdrOutcome::Disallowed;
    let sanitized_bytes = if is_disallowed || analysis.outcome == CdrOutcome::Unsupported {
        Vec::new()
    } else {
        out_bytes.unwrap_or_default()
    };
    let sanitized_size = sanitized_bytes.len();

    CdrReport {
        supported: analysis.outcome != CdrOutcome::Unsupported,
        modified: analysis.outcome == CdrOutcome::Sanitised,
        disallowed: is_disallowed,
        engine: analysis.engine,
        sanitized_filename: analysis.sanitized_filename,
        mime: analysis.mime,
        original_size: analysis.original_size,
        sanitized_size,
        disarmed_items,
        sanitized_bytes,
    }
}

// ============================================================================
// CdrSanitizerService (GantryService impl)
// ============================================================================

/// Async CDR execution callback hook allowing callers (e.g. `gantry-server`) to route
/// `CdrSanitizerService` execution through the out-of-process `--cdr-sandbox` worker.
pub type CdrExecutionFuture =
    Pin<Box<dyn Future<Output = anyhow::Result<(CdrAnalysisReport, Option<Vec<u8>>)>> + Send>>;
pub type CdrExecutionRunner =
    Arc<dyn Fn(Vec<u8>, String, String, CdrPolicy) -> CdrExecutionFuture + Send + Sync>;

/// Post-stage Content Disarm & Reconstruction (CDR) service.
#[derive(Clone)]
pub struct CdrSanitizerService {
    policy: CdrPolicy,
    runner: Option<CdrExecutionRunner>,
}

impl fmt::Debug for CdrSanitizerService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CdrSanitizerService")
            .field("policy", &self.policy.name)
            .field("sandbox_runner", &self.runner.is_some())
            .finish()
    }
}

impl Default for CdrSanitizerService {
    fn default() -> Self {
        Self::new()
    }
}

impl CdrSanitizerService {
    pub fn new() -> Self {
        Self {
            policy: CdrPolicy::preset_default(),
            runner: None,
        }
    }

    pub fn with_policy(policy: CdrPolicy) -> Self {
        Self {
            policy,
            runner: None,
        }
    }

    pub fn with_runner(policy: CdrPolicy, runner: CdrExecutionRunner) -> Self {
        Self {
            policy,
            runner: Some(runner),
        }
    }
}

#[derive(Debug, Serialize)]
struct DisarmedTableRow<'a> {
    item_id: u32,
    code: &'a str,
    severity: &'a str,
    location: &'a str,
    description: &'a str,
}

#[async_trait]
impl GantryService for CdrSanitizerService {
    fn spec(&self) -> ServiceSpec {
        service_spec(
            SERVICE_NAME,
            SERVICE_VERSION,
            "Makes a clean copy of documents, pictures, video, sound, emails, AI models, and archives.",
            "Sanitization",
            ServiceStage::Post,
            "document/office/.*|document/odt/.*|document/pdf|document/rtf|document/email|text/csv|code/html|image/svg.*|image/jpeg|image/png|image/gif|image/bmp|image/webp|image/heif|image/avif|video/mp4|video/quicktime|audio/mp4|audio/mpeg|audio/wav|archive/zip|archive/apk|archive/jar|model/.*",
            Some("empty|metadata/.*"),
            60,
            false,
            Vec::new(),
            vec![
                heuristic_def(
                    SERVICE_NAME,
                    "CDR-1",
                    "Macro / Active Content Disarmed",
                    "CDR stripped macros, ActiveX, DDE links, auto-execution actions, image polyglots, or active document constructs.",
                    ".*",
                    200,
                    Some(200),
                    &["T1204.002"],
                ),
                heuristic_def(
                    SERVICE_NAME,
                    "CDR-2",
                    "External Link / OLE / Embedded Object Disarmed",
                    "CDR stripped external relationships, embedded OLE packages, embedded files, metadata, or active frames.",
                    ".*",
                    150,
                    Some(150),
                    &["T1221"],
                ),
                heuristic_def(
                    SERVICE_NAME,
                    "CDR-3",
                    "Script / JavaScript Disarmed",
                    "CDR neutralized embedded JavaScript, script blocks, DOM event handlers, or executable URI schemes.",
                    ".*",
                    200,
                    Some(200),
                    &["T1059.007"],
                ),
            ],
        )
    }

    async fn execute(&self, req: &ServiceRequest) -> anyhow::Result<ServiceOutput> {
        if req.file_bytes.is_empty() {
            return Ok(ServiceOutput::default());
        }

        // Never honor untrusted per-submission `service_params["policy"]` overrides;
        // always enforce the server-configured CDR policy.
        let mut policy = self.policy.clone();
        let mut passwords: Vec<String> = Vec::new();
        if let Some(p) = req.param_str("password") {
            let trimmed = p.trim();
            if !trimmed.is_empty() && trimmed.len() <= 256 {
                passwords.push(trimmed.to_string());
            }
        }
        if let Some(arr) = req.temp_data.get("passwords").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(s) = item.as_str() {
                    let trimmed = s.trim();
                    if !trimmed.is_empty()
                        && trimmed.len() <= 256
                        && !passwords.iter().any(|existing| existing == trimmed)
                        && passwords.len() < 8
                    {
                        passwords.push(trimmed.to_string());
                    }
                }
            }
        }
        policy.decryption_passwords = passwords;
        let bytes = req.file_bytes.clone();
        let file_type = req.file_info.file_type.clone();
        let file_name = req.file_name.clone();

        let (analysis, out_bytes) = if let Some(ref runner) = self.runner {
            runner(bytes.as_ref().clone(), file_type, file_name, policy).await?
        } else {
            tokio::task::spawn_blocking(move || {
                protect_bytes(&bytes, &file_type, &file_name, &policy)
            })
            .await
            .map_err(|err| anyhow::anyhow!("CDR blocking task panicked: {err}"))?
        };

        if matches!(
            analysis.outcome,
            CdrOutcome::Unsupported | CdrOutcome::Clean
        ) {
            return Ok(ServiceOutput::default());
        }

        let mut out = ResultBuilder::new();
        let all_items: Vec<&CdrReportItem> = analysis
            .sanitisation_items
            .iter()
            .chain(analysis.remedy_items.iter())
            .chain(analysis.issue_items.iter())
            .collect();

        out.add_temp_data("cdr.engine", serde_json::json!(analysis.engine));
        out.add_temp_data("cdr.outcome", serde_json::json!(analysis.outcome.as_str()));
        out.add_temp_data("cdr.policy", serde_json::json!(analysis.policy_name));
        out.add_temp_data("cdr.result_code", serde_json::json!(analysis.result_code));
        out.add_temp_data("cdr.disarmed_count", serde_json::json!(all_items.len()));

        if let Some(sanitized_bytes) = out_bytes {
            if analysis.outcome == CdrOutcome::Sanitised {
                let artifact_name = format!("sanitized_{}", analysis.sanitized_filename);
                out.add_supplementary(
                    artifact_name.clone(),
                    sanitized_bytes,
                    format!(
                        "CDR sanitized copy produced by {} ({} element(s) disarmed)",
                        analysis.engine,
                        all_items.len()
                    ),
                );
                out.add_temp_data("cdr.sanitized_filename", serde_json::json!(artifact_name));
            }
        }

        let rows: Vec<DisarmedTableRow<'_>> = all_items
            .iter()
            .map(|el| DisarmedTableRow {
                item_id: el.item_id,
                code: &el.code,
                severity: &el.risk_level,
                location: &el.location,
                description: &el.description,
            })
            .collect();

        let mut cdr1_sigs: BTreeMap<String, u32> = BTreeMap::new();
        let mut cdr2_sigs: BTreeMap<String, u32> = BTreeMap::new();
        let mut cdr3_sigs: BTreeMap<String, u32> = BTreeMap::new();

        // Issue items record blocked/high-risk content; only remedies and sanitisations of
        // routine document hygiene are exempt from scoring below.
        let issue_ptrs: std::collections::HashSet<*const CdrReportItem> = analysis
            .issue_items
            .iter()
            .map(|i| i as *const CdrReportItem)
            .collect();

        for item in &all_items {
            let is_issue = issue_ptrs.contains(&(*item as *const CdrReportItem));
            if item.risk_level == "low" || ROUTINE_REMOVALS.contains(&item.code.as_str()) {
                if is_issue {
                    *cdr2_sigs.entry(item.code.clone()).or_insert(0) += 1;
                }
                continue;
            }
            match item.code.as_str() {
                "OOXML-VBA"
                | "OOXML-XLM"
                | "OOXML-ACTIVEX"
                | "OOXML-DDE"
                | "OOXML-ZIPSLIP"
                | "OOXML-ZIPBOMB"
                | "PDF-OPENACTION"
                | "PDF-AA"
                | "PDF-LAUNCH"
                | "PDF-XFA"
                | "PDF-ACROFORM"
                | "PDF-ENCRYPTED"
                | "SVG-XXE"
                | "SVG-FOREIGNOBJECT"
                | "IMG-TRAILING"
                | "IMG-CORRUPT"
                | "IMG-DIMLIMIT"
                | "ARCH-EXEC"
                | "ARCH-ZIPSLIP"
                | "ARCH-ZIPSLIP-NORM"
                | "ARCH-ZIPSLIP-DENY"
                | "ARCH-ZIPBOMB"
                | "ARCH-DISALLOWED"
                | "ARCH-MEMBER-DROPPED"
                | "ARCH-PLACEHOLDER" => {
                    *cdr1_sigs.entry(item.code.clone()).or_insert(0) += 1;
                }
                "OOXML-EXTREL"
                | "OOXML-EXTLINK"
                | "OOXML-OLE"
                | "OOXML-REL-STRIP"
                | "OOXML-CONTENTTYPE"
                | "OOXML-DUPENTRY"
                | "OOXML-HIDDEN"
                | "OOXML-FIELD"
                | "OOXML-NONSPEC"
                | "OOXML-EMBED-RECURSE"
                | "PDF-EMBEDDED"
                | "PDF-RICHMEDIA"
                | "PDF-ACTION"
                | "PDF-POLYGLOT"
                | "PDF-URI"
                | "PDF-REPAIR"
                | "ODF-EXTLINK"
                | "ODF-OBJECT"
                | "RTF-LINK"
                | "HTML-IFRAME"
                | "HTML-OBJECT"
                | "HTML-EMBED"
                | "HTML-APPLET"
                | "ARCH-DUPENTRY"
                | "ARCH-MAXDEPTH"
                | "ARCH-MAXFILES"
                | "ARCH-LIMIT"
                | "ARCH-MANIFEST" => {
                    *cdr2_sigs.entry(item.code.clone()).or_insert(0) += 1;
                }
                "PDF-JS" | "PDF-HEXNAME" | "HTML-SCRIPT" | "HTML-EVENT" | "HTML-URI" => {
                    *cdr3_sigs.entry(item.code.clone()).or_insert(0) += 1;
                }
                _ => {
                    *cdr1_sigs.entry(item.code.clone()).or_insert(0) += 1;
                }
            }
        }

        let mut table_sec = SectionBuilder::new(format!(
            "CDR Sanitization Report ({} — {} — {} element(s))",
            analysis.engine,
            analysis.outcome.as_str(),
            all_items.len()
        ))
        .table(&rows)
        .tag(
            "file.behavior",
            format!("cdr_{}:{}", analysis.outcome.as_str(), analysis.engine),
        );

        let mut heuristics = Vec::new();
        if !cdr1_sigs.is_empty() {
            heuristics.push((
                "CDR-1",
                "Macro / Active Content Disarmed",
                200,
                &["T1204.002"][..],
                cdr1_sigs,
                "CDR stripped or blocked macros, ActiveX, DDE links, polyglots, or automatic execution triggers.",
            ));
        }
        if !cdr2_sigs.is_empty() {
            heuristics.push((
                "CDR-2",
                "External Link / OLE / Embedded Object Disarmed",
                150,
                &["T1221"][..],
                cdr2_sigs,
                "CDR stripped external relationships, embedded OLE/files, metadata, or active containers.",
            ));
        }
        if !cdr3_sigs.is_empty() {
            heuristics.push((
                "CDR-3",
                "Script / JavaScript Disarmed",
                200,
                &["T1059.007"][..],
                cdr3_sigs,
                "CDR neutralized embedded JavaScript, script blocks, DOM event handlers, or executable URIs.",
            ));
        }

        let mut iter = heuristics.into_iter();
        if let Some((hid, hname, score, attacks, sigs, desc)) = iter.next() {
            table_sec =
                table_sec.heuristic(section_heuristic(hid, hname, score, attacks, sigs, desc));
        }
        for (hid, hname, score, attacks, sigs, desc) in iter {
            let sub = SectionBuilder::new(format!("{hname} ({hid})"))
                .text(desc)
                .heuristic(section_heuristic(hid, hname, score, attacks, sigs, desc));
            table_sec = table_sec.subsection(sub);
        }

        out.add_section(table_sec);
        Ok(out.build())
    }
}
