use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::Instant;

use async_trait::async_trait;
use gantry_identify::identify_bytes_with_name;
use gantry_models::{
    ArchiveMemberReport, CdrAnalysisReport, CdrOutcome, CdrPolicy, CdrReportItem, PolicyAction,
    ServiceSpec, ServiceStage,
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::sdk::{
    heuristic_def, section_heuristic, service_spec, GantryService, ResultBuilder, SectionBuilder,
    ServiceOutput, ServiceRequest,
};

const SERVICE_NAME: &str = "CdrSanitizer";
const SERVICE_VERSION: &str = "0.2.0";

const MAX_OOXML_ENTRIES: usize = 2_048;
const MAX_OOXML_UNCOMPRESSED_BYTES: u64 = 128 * 1024 * 1024; // 128 MiB
const MAX_OOXML_ENTRY_BYTES: u64 = 32 * 1024 * 1024; // 32 MiB
const MAX_OOXML_COMPRESSION_RATIO: f64 = 100.0;

/// Single threat element stripped or neutralized during Content Disarm & Reconstruction (CDR).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisarmedElement {
    pub code: String,     // e.g. "OOXML-VBA", "OOXML-EXTREL", "PDF-JS", "HTML-SCRIPT"
    pub location: String, // e.g. "word/vbaProject.bin", "page/action", "<script>"
    pub description: String,
    pub severity: String, // "high" | "medium" | "low"
}

/// Legacy/compact result of running Gantry's pure-Rust CDR sanitizer (or optional Dangerzone CLI hook).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdrReport {
    pub supported: bool,
    pub modified: bool,
    pub engine: String, // "ooxml-cdr" | "pdf-cdr" | "html-svg-cdr" | "image-cdr" | "archive-cdr" | "dangerzone-cli" | "passthrough"
    pub sanitized_filename: String,
    pub mime: String,
    pub original_size: usize,
    pub sanitized_size: usize,
    pub disarmed_items: Vec<DisarmedElement>,
    #[serde(skip_serializing, default)]
    pub sanitized_bytes: Vec<u8>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn make_item(
    code: impl Into<String>,
    category: impl Into<String>,
    location: impl Into<String>,
    description: impl Into<String>,
    risk_level: impl Into<String>,
    action_taken: impl Into<String>,
) -> CdrReportItem {
    CdrReportItem {
        code: code.into(),
        category: category.into(),
        location: location.into(),
        description: description.into(),
        risk_level: risk_level.into(),
        action_taken: action_taken.into(),
    }
}

/// Optional Dangerzone pixel-rendering CLI hook (`GANTRY_DANGERZONE_CMD`).
///
/// When `GANTRY_DANGERZONE_CMD` is set to an existing executable (e.g. `dangerzone-cli` or a wrapper
/// script accepting `<input_path> --output-filename <output_pdf>`), attempts pixel-based CDR and
/// returns a `dangerzone-cli` report on success. Always returns `None` when unset, missing, or
/// unsuccessful so callers fall back cleanly to pure-Rust structural CDR.
fn try_dangerzone_cli(bytes: &[u8], filename: &str) -> Option<CdrReport> {
    let cmd = std::env::var("GANTRY_DANGERZONE_CMD").ok()?;
    let cmd_trimmed = cmd.trim();
    if cmd_trimmed.is_empty() {
        return None;
    }

    let binary_path = resolve_executable(cmd_trimmed)?;

    let unique = format!(
        "gantry-dz-{}-{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    );
    let work_dir = std::env::temp_dir().join(unique);
    if std::fs::create_dir_all(&work_dir).is_err() {
        return None;
    }

    let safe_base = sanitize_filename_component(filename);
    let in_path = work_dir.join(&safe_base);
    let stem = Path::new(&safe_base)
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("document");
    let out_name = format!("{stem}.safe.pdf");
    let out_path = work_dir.join(&out_name);

    let result = (|| -> Option<CdrReport> {
        std::fs::write(&in_path, bytes).ok()?;
        let status = Command::new(&binary_path)
            .arg(&in_path)
            .arg("--output-filename")
            .arg(&out_path)
            .status()
            .ok()?;
        if !status.success() {
            return None;
        }
        let pdf_bytes = std::fs::read(&out_path).ok()?;
        if !pdf_bytes.starts_with(b"%PDF-") {
            return None;
        }
        Some(CdrReport {
            supported: true,
            modified: true,
            engine: "dangerzone-cli".to_string(),
            sanitized_filename: out_name,
            mime: "application/pdf".to_string(),
            original_size: bytes.len(),
            sanitized_size: pdf_bytes.len(),
            disarmed_items: vec![DisarmedElement {
                code: "CDR-PIXEL".to_string(),
                location: safe_base,
                description: "Document flattened to raw pixels and reconstructed as a clean PDF via Dangerzone CLI.".to_string(),
                severity: "medium".to_string(),
            }],
            sanitized_bytes: pdf_bytes,
        })
    })();

    let _ = std::fs::remove_dir_all(&work_dir);
    result
}

fn resolve_executable(cmd: &str) -> Option<PathBuf> {
    let p = Path::new(cmd);
    if p.components().count() > 1 {
        return if p.is_file() {
            Some(p.to_path_buf())
        } else {
            None
        };
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(cmd);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn sanitize_filename_component(filename: &str) -> String {
    let base = Path::new(filename)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file.bin");
    let clean: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if clean.is_empty() || clean == "." || clean == ".." {
        "file.bin".to_string()
    } else {
        clean
    }
}

fn default_mime_for_type(file_type: &str, filename: &str) -> String {
    let lower_name = filename.to_ascii_lowercase();
    if lower_name.ends_with(".docx") || lower_name.ends_with(".docm") {
        return "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            .to_string();
    }
    if lower_name.ends_with(".xlsx") || lower_name.ends_with(".xlsm") {
        return "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet".to_string();
    }
    if lower_name.ends_with(".pptx") || lower_name.ends_with(".pptm") {
        return "application/vnd.openxmlformats-officedocument.presentationml.presentation"
            .to_string();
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
    if lower_name.ends_with(".zip") || file_type == "archive/zip" {
        return "application/zip".to_string();
    }
    "application/octet-stream".to_string()
}

fn is_jpeg_bytes(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF
}

fn is_png_bytes(bytes: &[u8]) -> bool {
    bytes.len() >= 8 && &bytes[..8] == b"\x89PNG\r\n\x1a\n"
}

fn looks_like_svg(bytes: &[u8]) -> bool {
    let sample = &bytes[..bytes.len().min(4096)];
    if sample.contains(&0) {
        return false;
    }
    let lower = String::from_utf8_lossy(sample).to_ascii_lowercase();
    lower.contains("<svg")
}

fn looks_like_html(bytes: &[u8]) -> bool {
    let sample = &bytes[..bytes.len().min(4096)];
    if sample.contains(&0) {
        return false;
    }
    let lower = String::from_utf8_lossy(sample).to_ascii_lowercase();
    lower.contains("<!doctype html")
        || lower.contains("<html")
        || lower.contains("<body")
        || lower.contains("<script")
        || lower.contains("<iframe")
}

/// Enterprise policy-driven Content Disarm & Reconstruction entrypoint.
///
/// Supports 5 pure-Rust zero-FFI CDR engines:
/// 1. `ooxml-cdr` (DOCX/DOCM/XLSX/XLSM/PPTX/PPTM)
/// 2. `pdf-cdr` (PDF with `#XX` hex obfuscation, AcroForm/XFA, actions, metadata, links)
/// 3. `html-svg-cdr` (HTML & SVG scripts, frames, event handlers, URIs, XML entities)
/// 4. `image-cdr` (JPEG & PNG structural metadata and trailing polyglot stripping)
/// 5. `archive-cdr` (Recursive ZIP unpacking, inner CDR sanitization, executable filtering, repacking)
///
/// Returns `(CdrAnalysisReport, Option<Vec<u8>>)` where the byte payload is `None` when
/// `report.outcome == CdrOutcome::Disallowed`.
pub fn protect_bytes(
    bytes: &[u8],
    file_type: &str,
    filename: &str,
    policy: &CdrPolicy,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    protect_bytes_with_depth(bytes, file_type, filename, policy, 0)
}

fn protect_bytes_with_depth(
    bytes: &[u8],
    file_type: &str,
    filename: &str,
    policy: &CdrPolicy,
    depth: u32,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    let started = Instant::now();
    let safe_name = sanitize_filename_component(filename);
    let lower_name = safe_name.to_ascii_lowercase();
    let original_sha256 = sha256_hex(bytes);

    let is_zip = bytes.starts_with(b"PK\x03\x04");
    let is_ooxml_candidate = is_zip
        && (file_type.starts_with("document/office/")
            || file_type == "archive/zip"
            || lower_name.ends_with(".docx")
            || lower_name.ends_with(".docm")
            || lower_name.ends_with(".xlsx")
            || lower_name.ends_with(".xlsm")
            || lower_name.ends_with(".pptx")
            || lower_name.ends_with(".pptm")
            || lower_name.ends_with(".dotm")
            || lower_name.ends_with(".xltm")
            || lower_name.ends_with(".ppsm")
            || lower_name.ends_with(".dotx")
            || lower_name.ends_with(".xltx")
            || lower_name.ends_with(".ppsx"));

    if is_ooxml_candidate && zip_contains_content_types(bytes) {
        return protect_ooxml(
            bytes,
            file_type,
            filename,
            &safe_name,
            &original_sha256,
            policy,
            started,
        );
    }

    if is_zip {
        return protect_archive(
            bytes,
            file_type,
            filename,
            &safe_name,
            &original_sha256,
            policy,
            depth,
            started,
        );
    }

    if is_jpeg_bytes(bytes) || (file_type == "image/jpeg" && bytes.starts_with(&[0xFF, 0xD8])) {
        return protect_jpeg(
            bytes,
            file_type,
            filename,
            &safe_name,
            &original_sha256,
            policy,
            started,
        );
    }

    if is_png_bytes(bytes) {
        return protect_png(
            bytes,
            file_type,
            filename,
            &safe_name,
            &original_sha256,
            policy,
            started,
        );
    }

    let is_pdf = file_type == "document/pdf"
        || lower_name.ends_with(".pdf")
        || find_pdf_header(bytes).is_some();

    if is_pdf {
        return protect_pdf(
            bytes,
            file_type,
            filename,
            &safe_name,
            &original_sha256,
            policy,
            started,
        );
    }

    let is_svg =
        file_type.starts_with("image/svg") || lower_name.ends_with(".svg") || looks_like_svg(bytes);

    if is_svg {
        return protect_html_svg(
            bytes,
            file_type,
            filename,
            &safe_name,
            &original_sha256,
            true,
            policy,
            started,
        );
    }

    let is_html = file_type == "code/html"
        || lower_name.ends_with(".html")
        || lower_name.ends_with(".htm")
        || looks_like_html(bytes);

    if is_html {
        return protect_html_svg(
            bytes,
            file_type,
            filename,
            &safe_name,
            &original_sha256,
            false,
            policy,
            started,
        );
    }

    let report = CdrAnalysisReport {
        outcome: CdrOutcome::Unsupported,
        policy_name: policy.name.clone(),
        engine: "passthrough".to_string(),
        file_type: file_type.to_string(),
        original_filename: filename.to_string(),
        sanitized_filename: safe_name,
        mime: default_mime_for_type(file_type, filename),
        original_size: bytes.len(),
        sanitized_size: bytes.len(),
        original_sha256: original_sha256.clone(),
        sanitized_sha256: original_sha256,
        elapsed_ms: started.elapsed().as_millis() as u64,
        content_items: Vec::new(),
        sanitisation_items: Vec::new(),
        remedy_items: Vec::new(),
        issue_items: Vec::new(),
        archive_members: Vec::new(),
    };
    (report, Some(bytes.to_vec()))
}

/// Disarm active content in supported document, image, web, and archive formats using pure-Rust
/// structural CDR with the default enterprise policy (plus optional `GANTRY_DANGERZONE_CMD` hook).
pub fn disarm_bytes(bytes: &[u8], file_type: &str, filename: &str) -> CdrReport {
    let safe_name = sanitize_filename_component(filename);
    let lower_name = safe_name.to_ascii_lowercase();

    let is_zip = bytes.starts_with(b"PK\x03\x04");
    let is_ooxml_candidate = is_zip
        && (file_type.starts_with("document/office/")
            || file_type == "archive/zip"
            || lower_name.ends_with(".docx")
            || lower_name.ends_with(".docm")
            || lower_name.ends_with(".xlsx")
            || lower_name.ends_with(".xlsm")
            || lower_name.ends_with(".pptx")
            || lower_name.ends_with(".pptm")
            || lower_name.ends_with(".dotm")
            || lower_name.ends_with(".xltm")
            || lower_name.ends_with(".ppsm")
            || lower_name.ends_with(".dotx")
            || lower_name.ends_with(".xltx")
            || lower_name.ends_with(".ppsx"));

    let is_pdf = file_type == "document/pdf"
        || lower_name.ends_with(".pdf")
        || find_pdf_header(bytes).is_some();

    // Check optional Dangerzone external CLI hook for document types when explicitly configured.
    if (is_ooxml_candidate || is_pdf) && std::env::var_os("GANTRY_DANGERZONE_CMD").is_some() {
        if let Some(dz_report) = try_dangerzone_cli(bytes, &safe_name) {
            return dz_report;
        }
    }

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

    let sanitized_bytes = out_bytes.unwrap_or_else(|| bytes.to_vec());
    let sanitized_size = sanitized_bytes.len();

    CdrReport {
        supported: analysis.outcome != CdrOutcome::Unsupported,
        modified: analysis.outcome == CdrOutcome::Sanitised,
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
// 1. OOXML Structural CDR (Policy-driven pure-Rust ZIP & XML rewriter)
// ============================================================================

struct OoxmlPatterns {
    rel_tag: Regex,
    override_tag: Regex,
    dde_block: Regex,
    dde_self: Regex,
    ext_link_block: Regex,
    ext_link_self: Regex,
    attached_template: Regex,
    ole_block: Regex,
    ole_self: Regex,
    control_block: Regex,
    control_self: Regex,
    word_instr_text: Regex,
    word_fld_simple: Regex,
    excel_formula: Regex,
}

fn ooxml_patterns() -> &'static OoxmlPatterns {
    static P: OnceLock<OoxmlPatterns> = OnceLock::new();
    P.get_or_init(|| OoxmlPatterns {
        rel_tag: Regex::new(
            r#"(?is)<(?:[a-z0-9_]+:)?Relationship\b[^>]*(?:/>|>[\s\S]*?</(?:[a-z0-9_]+:)?Relationship\s*>)"#,
        )
        .unwrap(),
        override_tag: Regex::new(
            r#"(?is)<(?:[a-z0-9_]+:)?Override\b[^>]*(?:/>|>[\s\S]*?</(?:[a-z0-9_]+:)?Override\s*>)"#,
        )
        .unwrap(),
        dde_block: Regex::new(
            r#"(?is)<(?:[a-z0-9_]+:)?ddeLink\b[^>]*>[\s\S]*?</(?:[a-z0-9_]+:)?ddeLink\s*>"#,
        )
        .unwrap(),
        dde_self: Regex::new(r#"(?is)<(?:[a-z0-9_]+:)?ddeLink\b[^>]*/>"#).unwrap(),
        ext_link_block: Regex::new(
            r#"(?is)<(?:[a-z0-9_]+:)?(?:externalLink|externalReferences)\b[^>]*>[\s\S]*?</(?:[a-z0-9_]+:)?(?:externalLink|externalReferences)\s*>"#,
        )
        .unwrap(),
        ext_link_self: Regex::new(
            r#"(?is)<(?:[a-z0-9_]+:)?(?:externalLink|externalReference)\b[^>]*/>"#,
        )
        .unwrap(),
        attached_template: Regex::new(
            r#"(?is)<(?:[a-z0-9_]+:)?attachedTemplate\b[^>]*(?:/>|>[\s\S]*?</(?:[a-z0-9_]+:)?attachedTemplate\s*>)"#,
        )
        .unwrap(),
        ole_block: Regex::new(
            r#"(?is)<(?:[a-z0-9_]+:)?(?:OLEObject|oleObj|oleObject)\b[^>]*>[\s\S]*?</(?:[a-z0-9_]+:)?(?:OLEObject|oleObj|oleObject)\s*>"#,
        )
        .unwrap(),
        ole_self: Regex::new(
            r#"(?is)<(?:[a-z0-9_]+:)?(?:OLEObject|oleObj|oleObject)\b[^>]*/>"#,
        )
        .unwrap(),
        control_block: Regex::new(
            r#"(?is)<(?:[a-z0-9_]+:)?control\b[^>]*>[\s\S]*?</(?:[a-z0-9_]+:)?control\s*>"#,
        )
        .unwrap(),
        control_self: Regex::new(r#"(?is)<(?:[a-z0-9_]+:)?control\b[^>]*/>"#).unwrap(),
        word_instr_text: Regex::new(
            r#"(?is)(<w:instrText\b[^>]*>)([\s\S]*?)(</w:instrText\s*>)"#,
        )
        .unwrap(),
        word_fld_simple: Regex::new(
            r#"(?is)<w:fldSimple\b[^>]*w:instr\s*=\s*["']([^"']*)["'][^>]*(?:/>|>[\s\S]*?</w:fldSimple\s*>)"#,
        )
        .unwrap(),
        excel_formula: Regex::new(r#"(?is)(<f\b[^>]*>)([\s\S]*?)(</f\s*>)"#).unwrap(),
    })
}

fn zip_contains_content_types(bytes: &[u8]) -> bool {
    let Ok(mut archive) = ZipArchive::new(Cursor::new(bytes)) else {
        return false;
    };
    let check_len = archive.len().min(MAX_OOXML_ENTRIES);
    for i in 0..check_len {
        if let Ok(entry) = archive.by_index(i) {
            if entry.name().eq_ignore_ascii_case("[Content_Types].xml") {
                return true;
            }
        }
    }
    false
}

fn is_zip_slip_path(name: &str) -> bool {
    if name.is_empty()
        || name.starts_with('/')
        || name.starts_with('\\')
        || name.contains('\0')
        || name.contains(":\\")
    {
        return true;
    }
    name.split(['/', '\\']).any(|seg| seg == "..")
}

#[derive(Debug, Clone, Copy)]
enum OoxmlRuleKind {
    Macros,
    ActiveX,
    EmbeddedFiles,
    ExternalLinks,
    DdeConnections,
    Metadata,
}

impl OoxmlRuleKind {
    fn action(self, policy: &CdrPolicy) -> PolicyAction {
        match self {
            Self::Macros => policy.ooxml.macros,
            Self::ActiveX => policy.ooxml.activex,
            Self::EmbeddedFiles => policy.ooxml.embedded_files,
            Self::ExternalLinks => policy.ooxml.external_links,
            Self::DdeConnections => policy.ooxml.dde_connections,
            Self::Metadata => policy.ooxml.metadata,
        }
    }

    const fn category(self) -> &'static str {
        match self {
            Self::Macros => "ooxml.macros",
            Self::ActiveX => "ooxml.activex",
            Self::EmbeddedFiles => "ooxml.embedded_files",
            Self::ExternalLinks => "ooxml.external_links",
            Self::DdeConnections => "ooxml.dde_connections",
            Self::Metadata => "ooxml.metadata",
        }
    }
}

struct ReportCollector {
    content_items: Vec<CdrReportItem>,
    sanitisation_items: Vec<CdrReportItem>,
    remedy_items: Vec<CdrReportItem>,
    issue_items: Vec<CdrReportItem>,
    disallowed: bool,
    modified: bool,
}

impl ReportCollector {
    fn new() -> Self {
        Self {
            content_items: Vec::new(),
            sanitisation_items: Vec::new(),
            remedy_items: Vec::new(),
            issue_items: Vec::new(),
            disallowed: false,
            modified: false,
        }
    }

    /// Evaluate a policy action and record the item in the appropriate report bucket.
    /// Returns `true` if the caller should strip/neutralize the construct.
    fn apply(
        &mut self,
        action: PolicyAction,
        code: &str,
        category: &str,
        location: impl Into<String>,
        description: impl Into<String>,
        risk_level: &str,
    ) -> bool {
        match action {
            PolicyAction::Sanitise => {
                self.modified = true;
                self.sanitisation_items.push(make_item(
                    code,
                    category,
                    location,
                    description,
                    risk_level,
                    "sanitised",
                ));
                true
            }
            PolicyAction::Allow => {
                self.content_items.push(make_item(
                    code,
                    category,
                    location,
                    description,
                    risk_level,
                    "allowed",
                ));
                false
            }
            PolicyAction::Disallow => {
                self.disallowed = true;
                self.issue_items.push(make_item(
                    code,
                    category,
                    location,
                    description,
                    risk_level,
                    "disallowed",
                ));
                false
            }
        }
    }
}

fn classify_ooxml_part(
    path_lower: &str,
    data: &[u8],
) -> Option<(OoxmlRuleKind, &'static str, &'static str, &'static str)> {
    let fname = path_lower.rsplit('/').next().unwrap_or(path_lower);

    if fname == "vbaproject.bin"
        || fname == "vbadata.xml"
        || fname == "vbaprojectsignature.bin"
        || path_lower.contains("/vbaproject")
    {
        return Some((
            OoxmlRuleKind::Macros,
            "OOXML-VBA",
            "high",
            "Embedded VBA macro project part",
        ));
    }

    if path_lower.contains("/activex/") || path_lower.starts_with("activex/") {
        return Some((
            OoxmlRuleKind::ActiveX,
            "OOXML-ACTIVEX",
            "high",
            "ActiveX control part",
        ));
    }

    if path_lower.contains("/embeddings/")
        || path_lower.starts_with("embeddings/")
        || fname.starts_with("oleobject")
    {
        return Some((
            OoxmlRuleKind::EmbeddedFiles,
            "OOXML-OLE",
            "high",
            "Embedded OLE object / package",
        ));
    }

    if path_lower.starts_with("xl/macrosheets/")
        || path_lower.contains("/macrosheets/")
        || path_lower.starts_with("xl/dialogsheets/")
        || path_lower.contains("/dialogsheets/")
    {
        return Some((
            OoxmlRuleKind::Macros,
            "OOXML-XLM",
            "high",
            "Excel 4.0 XLM macro or dialog sheet",
        ));
    }

    if path_lower.starts_with("xl/externallinks/")
        || path_lower == "xl/connections.xml"
        || path_lower.starts_with("xl/querytables/")
    {
        return Some((
            OoxmlRuleKind::ExternalLinks,
            "OOXML-EXTLINK",
            "medium",
            "External data connection or external link part",
        ));
    }

    if path_lower == "docprops/core.xml"
        || path_lower == "docprops/app.xml"
        || path_lower == "docprops/custom.xml"
        || path_lower.starts_with("docprops/thumbnail.")
    {
        return Some((
            OoxmlRuleKind::Metadata,
            "OOXML-META",
            "low",
            "Office document metadata / author properties part",
        ));
    }

    if path_lower.starts_with("customxml/") || path_lower.contains("/customxml/") {
        let lower_content =
            String::from_utf8_lossy(&data[..data.len().min(65_536)]).to_ascii_lowercase();
        let has_external_payload = lower_content.contains("datamashup")
            || lower_content.contains("http://")
            || lower_content.contains("https://")
            || lower_content.contains("ms-msdt:")
            || lower_content.contains("mhtml:")
            || lower_content.contains("file://")
            || lower_content.contains("\\\\")
            || lower_content.contains("targetmode=\"external\"");
        if has_external_payload {
            return Some((
                OoxmlRuleKind::ExternalLinks,
                "OOXML-CUSTOMXML",
                "medium",
                "customXml part containing external payload or DataMashup",
            ));
        }
    }

    None
}

fn rewrite_ooxml_rels(
    path: &str,
    xml: &str,
    removed_parts_lower: &BTreeSet<String>,
    policy: &CdrPolicy,
    collector: &mut ReportCollector,
) -> (String, bool) {
    let pat = ooxml_patterns();
    let mut changed = false;

    let rewritten = pat
        .rel_tag
        .replace_all(xml, |caps: &regex::Captures<'_>| {
            let tag = caps.get(0).map(|m| m.as_str()).unwrap_or("");
            let lower = tag.to_ascii_lowercase();

            if lower.contains("targetmode=\"external\"") || lower.contains("targetmode='external'")
            {
                let target_hint = extract_xml_attr(tag, "Target").unwrap_or_default();
                let desc = if target_hint.is_empty() {
                    "External relationship (TargetMode=\"External\")".to_string()
                } else {
                    format!("External relationship (TargetMode=\"External\", Target={target_hint})")
                };
                if collector.apply(
                    policy.ooxml.external_links,
                    "OOXML-EXTREL",
                    OoxmlRuleKind::ExternalLinks.category(),
                    path,
                    desc,
                    "high",
                ) {
                    changed = true;
                    return String::new();
                }
                return tag.to_string();
            }

            let target_removed = extract_xml_attr(tag, "Target")
                .map(|t| {
                    let t_norm = t
                        .trim_start_matches('/')
                        .trim_start_matches("../")
                        .to_ascii_lowercase();
                    removed_parts_lower
                        .iter()
                        .any(|r| r == &t_norm || r.ends_with(&format!("/{t_norm}")))
                })
                .unwrap_or(false);

            if target_removed {
                changed = true;
                collector.modified = true;
                let target_hint = extract_xml_attr(tag, "Target").unwrap_or_default();
                collector.remedy_items.push(make_item(
                    "OOXML-REL-STRIP",
                    "ooxml.structure",
                    path,
                    format!(
                        "Removed dangling OOXML relationship referencing stripped part '{}'",
                        if target_hint.is_empty() {
                            "active part"
                        } else {
                            &target_hint
                        }
                    ),
                    "low",
                    "remedied",
                ));
                return String::new();
            }

            let rule_match: Option<(OoxmlRuleKind, &str)> = if lower.contains("vbaproject")
                || lower.contains("wordvbadata")
                || lower.contains("xlmacrosheet")
                || lower.contains("xlintlmacrosheet")
                || lower.contains("xldialogsheet")
            {
                Some((OoxmlRuleKind::Macros, "OOXML-VBA"))
            } else if lower.contains("activex") || lower.contains("/relationships/control") {
                Some((OoxmlRuleKind::ActiveX, "OOXML-ACTIVEX"))
            } else if lower.contains("oleobject") || lower.contains("/relationships/package") {
                Some((OoxmlRuleKind::EmbeddedFiles, "OOXML-OLE"))
            } else if lower.contains("/relationships/externallink")
                || lower.contains("/relationships/connections")
                || lower.contains("/relationships/querytable")
            {
                Some((OoxmlRuleKind::ExternalLinks, "OOXML-EXTLINK"))
            } else {
                None
            };

            if let Some((rule, code)) = rule_match {
                let target_hint = extract_xml_attr(tag, "Target").unwrap_or_default();
                let desc = format!(
                    "Active OOXML relationship referencing '{}'",
                    if target_hint.is_empty() {
                        "active part"
                    } else {
                        &target_hint
                    }
                );
                if collector.apply(
                    rule.action(policy),
                    code,
                    rule.category(),
                    path,
                    desc,
                    "medium",
                ) {
                    changed = true;
                    return String::new();
                }
            }

            tag.to_string()
        })
        .into_owned();

    (rewritten, changed)
}

fn rewrite_ooxml_content_types(
    xml: &str,
    removed_parts_lower: &BTreeSet<String>,
    policy: &CdrPolicy,
    collector: &mut ReportCollector,
) -> (String, bool) {
    let pat = ooxml_patterns();
    let mut changed = false;

    // 1. Remove <Override> entries referencing removed parts or sanitised active content types.
    let step1 = pat
        .override_tag
        .replace_all(xml, |caps: &regex::Captures<'_>| {
            let tag = caps.get(0).map(|m| m.as_str()).unwrap_or("");
            let lower = tag.to_ascii_lowercase();

            let part_removed = extract_xml_attr(tag, "PartName")
                .map(|p| {
                    let norm = p.trim_start_matches('/').to_ascii_lowercase();
                    removed_parts_lower.contains(&norm)
                })
                .unwrap_or(false);

            let bad_ct_sanitise = (policy.ooxml.macros == PolicyAction::Sanitise
                && (lower.contains("vbaproject")
                    || lower.contains("vbadata")
                    || lower.contains("macrosheet")
                    || lower.contains("dialogsheet")))
                || (policy.ooxml.activex == PolicyAction::Sanitise && lower.contains("activex"))
                || (policy.ooxml.embedded_files == PolicyAction::Sanitise
                    && lower.contains("oleobject"))
                || (policy.ooxml.external_links == PolicyAction::Sanitise
                    && (lower.contains("externallink") || lower.contains("connections+xml")));

            if part_removed || bad_ct_sanitise {
                changed = true;
                collector.modified = true;
                let part_name =
                    extract_xml_attr(tag, "PartName").unwrap_or_else(|| "unknown".into());
                collector.remedy_items.push(make_item(
                    "OOXML-CONTENTTYPE",
                    "ooxml.structure",
                    "[Content_Types].xml",
                    format!("Dropped Content_Types override for removed part {part_name}"),
                    "low",
                    "remedied",
                ));
                return String::new();
            }

            tag.to_string()
        })
        .into_owned();

    // 2. Downgrade macro-enabled main document ContentTypes per `policy.ooxml.macros`.
    let replacements: &[(&str, &str)] = &[
        (
            "application/vnd.ms-word.document.macroEnabled.main+xml",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
        ),
        (
            "application/vnd.ms-word.template.macroEnabledTemplate.main+xml",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.template.main+xml",
        ),
        (
            "application/vnd.ms-excel.sheet.macroEnabled.main+xml",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
        ),
        (
            "application/vnd.ms-excel.template.macroEnabled.main+xml",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.template.main+xml",
        ),
        (
            "application/vnd.ms-powerpoint.presentation.macroEnabled.main+xml",
            "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml",
        ),
        (
            "application/vnd.ms-powerpoint.template.macroEnabled.main+xml",
            "application/vnd.openxmlformats-officedocument.presentationml.template.main+xml",
        ),
        (
            "application/vnd.ms-powerpoint.slideshow.macroEnabled.main+xml",
            "application/vnd.openxmlformats-officedocument.presentationml.slideshow.main+xml",
        ),
    ];

    let mut out = step1;
    let out_lower = out.to_ascii_lowercase();
    for &(from, to) in replacements {
        if out_lower.contains(&from.to_ascii_lowercase()) {
            match policy.ooxml.macros {
                PolicyAction::Sanitise => {
                    if let Some(updated) = replace_ascii_case_insensitive(&out, from, to) {
                        out = updated;
                        changed = true;
                        collector.modified = true;
                        collector.remedy_items.push(make_item(
                            "OOXML-CONTENTTYPE",
                            OoxmlRuleKind::Macros.category(),
                            "[Content_Types].xml",
                            format!("Downgraded macro-enabled content type '{from}' to '{to}'"),
                            "medium",
                            "remedied",
                        ));
                    }
                }
                PolicyAction::Disallow => {
                    collector.disallowed = true;
                    collector.issue_items.push(make_item(
                        "OOXML-VBA",
                        OoxmlRuleKind::Macros.category(),
                        "[Content_Types].xml",
                        format!("Macro-enabled content type '{from}' disallowed by policy"),
                        "high",
                        "disallowed",
                    ));
                }
                PolicyAction::Allow => {
                    collector.content_items.push(make_item(
                        "OOXML-CONTENTTYPE",
                        OoxmlRuleKind::Macros.category(),
                        "[Content_Types].xml",
                        format!("Macro-enabled content type '{from}' allowed by policy"),
                        "low",
                        "allowed",
                    ));
                }
            }
        }
    }

    (out, changed)
}

fn rewrite_ooxml_xml_part(
    path: &str,
    xml: &str,
    policy: &CdrPolicy,
    collector: &mut ReportCollector,
) -> (String, bool) {
    let pat = ooxml_patterns();
    let mut cur = xml.to_string();
    let mut changed = false;

    if (pat.dde_block.is_match(&cur) || pat.dde_self.is_match(&cur))
        && collector.apply(
            policy.ooxml.dde_connections,
            "OOXML-DDE",
            OoxmlRuleKind::DdeConnections.category(),
            path,
            "<ddeLink> DDE element",
            "high",
        )
    {
        cur = pat.dde_block.replace_all(&cur, "").into_owned();
        cur = pat.dde_self.replace_all(&cur, "").into_owned();
        changed = true;
    }

    if (pat.ext_link_block.is_match(&cur) || pat.ext_link_self.is_match(&cur))
        && collector.apply(
            policy.ooxml.external_links,
            "OOXML-EXTLINK",
            OoxmlRuleKind::ExternalLinks.category(),
            path,
            "<externalLink> / <externalReferences> element",
            "high",
        )
    {
        cur = pat.ext_link_block.replace_all(&cur, "").into_owned();
        cur = pat.ext_link_self.replace_all(&cur, "").into_owned();
        changed = true;
    }

    if pat.attached_template.is_match(&cur)
        && collector.apply(
            policy.ooxml.external_links,
            "OOXML-EXTREL",
            OoxmlRuleKind::ExternalLinks.category(),
            path,
            "<attachedTemplate> remote template reference",
            "high",
        )
    {
        cur = pat.attached_template.replace_all(&cur, "").into_owned();
        changed = true;
    }

    if (pat.ole_block.is_match(&cur) || pat.ole_self.is_match(&cur))
        && collector.apply(
            policy.ooxml.embedded_files,
            "OOXML-OLE",
            OoxmlRuleKind::EmbeddedFiles.category(),
            path,
            "Embedded <OLEObject> XML reference",
            "high",
        )
    {
        cur = pat.ole_block.replace_all(&cur, "").into_owned();
        cur = pat.ole_self.replace_all(&cur, "").into_owned();
        changed = true;
    }

    if (pat.control_block.is_match(&cur) || pat.control_self.is_match(&cur))
        && collector.apply(
            policy.ooxml.activex,
            "OOXML-ACTIVEX",
            OoxmlRuleKind::ActiveX.category(),
            path,
            "Embedded ActiveX <control> XML reference",
            "high",
        )
    {
        cur = pat.control_block.replace_all(&cur, "").into_owned();
        cur = pat.control_self.replace_all(&cur, "").into_owned();
        changed = true;
    }

    if pat.word_fld_simple.is_match(&cur) {
        let mut fld_hits: Vec<OoxmlRuleKind> = Vec::new();
        let next_fld = pat
            .word_fld_simple
            .replace_all(&cur, |caps: &regex::Captures<'_>| {
                let full = caps.get(0).map(|m| m.as_str()).unwrap_or("");
                let instr = caps
                    .get(1)
                    .map(|m| m.as_str())
                    .unwrap_or("")
                    .to_ascii_uppercase();
                let kind = if instr.contains("DDEAUTO") || instr.contains("DDE") {
                    Some(OoxmlRuleKind::DdeConnections)
                } else if instr.contains("INCLUDEPICTURE")
                    || instr.contains("INCLUDETEXT")
                    || instr.contains("IMPORT")
                {
                    Some(OoxmlRuleKind::ExternalLinks)
                } else if instr.contains("MACROBUTTON") {
                    Some(OoxmlRuleKind::Macros)
                } else {
                    None
                };
                if let Some(k) = kind {
                    fld_hits.push(k);
                    if k.action(policy) == PolicyAction::Sanitise {
                        return String::new();
                    }
                }
                full.to_string()
            })
            .into_owned();

        if !fld_hits.is_empty() {
            for kind in fld_hits {
                let code = match kind {
                    OoxmlRuleKind::DdeConnections => "OOXML-DDE",
                    OoxmlRuleKind::ExternalLinks => "OOXML-EXTLINK",
                    _ => "OOXML-VBA",
                };
                if collector.apply(
                    kind.action(policy),
                    code,
                    kind.category(),
                    path,
                    "Weaponized Word fldSimple active field",
                    "high",
                ) {
                    changed = true;
                }
            }
            if next_fld != cur {
                cur = next_fld;
            }
        }
    }

    let mut instr_hits: Vec<OoxmlRuleKind> = Vec::new();
    let next_instr = pat
        .word_instr_text
        .replace_all(&cur, |caps: &regex::Captures<'_>| {
            let open = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            let inner = caps.get(2).map(|m| m.as_str()).unwrap_or("");
            let close = caps.get(3).map(|m| m.as_str()).unwrap_or("");
            let upper = inner.to_ascii_uppercase();
            let kind = if upper.contains("DDEAUTO") || upper.contains("DDE ") {
                Some(OoxmlRuleKind::DdeConnections)
            } else if upper.contains("INCLUDEPICTURE") || upper.contains("INCLUDETEXT") {
                Some(OoxmlRuleKind::ExternalLinks)
            } else if upper.contains("MACROBUTTON") {
                Some(OoxmlRuleKind::Macros)
            } else {
                None
            };
            if let Some(k) = kind {
                instr_hits.push(k);
                if k.action(policy) == PolicyAction::Sanitise {
                    return format!("{open}{close}");
                }
            }
            format!("{open}{inner}{close}")
        })
        .into_owned();
    if !instr_hits.is_empty() {
        for kind in instr_hits {
            let code = match kind {
                OoxmlRuleKind::DdeConnections => "OOXML-DDE",
                OoxmlRuleKind::ExternalLinks => "OOXML-EXTLINK",
                _ => "OOXML-VBA",
            };
            if collector.apply(
                kind.action(policy),
                code,
                kind.category(),
                path,
                "Dangerous Word DDE / external field instruction",
                "high",
            ) {
                changed = true;
            }
        }
        if next_instr != cur {
            cur = next_instr;
        }
    }

    if path.to_ascii_lowercase().contains("xl/worksheets/") {
        let mut formula_hits: Vec<OoxmlRuleKind> = Vec::new();
        let next_f = pat
            .excel_formula
            .replace_all(&cur, |caps: &regex::Captures<'_>| {
                let open = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                let inner = caps.get(2).map(|m| m.as_str()).unwrap_or("");
                let close = caps.get(3).map(|m| m.as_str()).unwrap_or("");
                let upper = inner.to_ascii_uppercase();
                let kind = if inner.contains('|')
                    || upper.contains("CALL(")
                    || upper.contains("REGISTER.ID(")
                    || upper.contains("EXEC(")
                    || upper.contains("CMD.EXE")
                {
                    Some(OoxmlRuleKind::DdeConnections)
                } else if upper.contains("WEBSERVICE(") {
                    Some(OoxmlRuleKind::ExternalLinks)
                } else {
                    None
                };
                if let Some(k) = kind {
                    formula_hits.push(k);
                    if k.action(policy) == PolicyAction::Sanitise {
                        return format!("{open}{close}");
                    }
                }
                format!("{open}{inner}{close}")
            })
            .into_owned();
        if !formula_hits.is_empty() {
            for kind in formula_hits {
                let code = match kind {
                    OoxmlRuleKind::ExternalLinks => "OOXML-EXTLINK",
                    _ => "OOXML-DDE",
                };
                if collector.apply(
                    kind.action(policy),
                    code,
                    kind.category(),
                    path,
                    "Dangerous Excel DDE / external formula",
                    "high",
                ) {
                    changed = true;
                }
            }
            if next_f != cur {
                cur = next_f;
            }
        }
    }

    (cur, changed)
}

fn extract_xml_attr(tag: &str, attr_name: &str) -> Option<String> {
    let lower_tag = tag.to_ascii_lowercase();
    let needle = format!("{}=", attr_name.to_ascii_lowercase());
    let idx = lower_tag.find(&needle)?;
    let rest = &tag[idx + needle.len()..];
    let rest = rest.trim_start();
    let quote = rest.bytes().next()?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let after = &rest[1..];
    let end = after.find(quote as char)?;
    Some(after[..end].to_string())
}

fn replace_ascii_case_insensitive(
    haystack: &str,
    needle: &str,
    replacement: &str,
) -> Option<String> {
    let h_lower = haystack.to_ascii_lowercase();
    let n_lower = needle.to_ascii_lowercase();
    if !h_lower.contains(&n_lower) {
        return None;
    }
    let mut out = String::with_capacity(haystack.len());
    let mut cursor = 0usize;
    while let Some(rel) = h_lower[cursor..].find(&n_lower) {
        let start = cursor + rel;
        out.push_str(&haystack[cursor..start]);
        out.push_str(replacement);
        cursor = start + needle.len();
    }
    out.push_str(&haystack[cursor..]);
    Some(out)
}

fn clean_ooxml_filename_and_mime(
    filename: &str,
    has_word: bool,
    has_xl: bool,
    has_ppt: bool,
    strip_macro_ext: bool,
) -> (String, String, bool) {
    let renames: &[(&str, &str, &str)] = &[
        (
            ".docm",
            ".docx",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        ),
        (
            ".xlsm",
            ".xlsx",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        ),
        (
            ".pptm",
            ".pptx",
            "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        ),
        (
            ".dotm",
            ".dotx",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.template",
        ),
        (
            ".xltm",
            ".xltx",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.template",
        ),
        (
            ".ppsm",
            ".ppsx",
            "application/vnd.openxmlformats-officedocument.presentationml.slideshow",
        ),
    ];

    let lower = filename.to_ascii_lowercase();
    if strip_macro_ext {
        for &(from_ext, to_ext, mime) in renames {
            if lower.ends_with(from_ext) {
                let stem = &filename[..filename.len() - from_ext.len()];
                return (format!("{stem}{to_ext}"), mime.to_string(), true);
            }
        }
    }

    let mime = if has_word || lower.ends_with(".docx") || lower.ends_with(".docm") {
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    } else if has_xl || lower.ends_with(".xlsx") || lower.ends_with(".xlsm") {
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    } else if has_ppt || lower.ends_with(".pptx") || lower.ends_with(".pptm") {
        "application/vnd.openxmlformats-officedocument.presentationml.presentation"
    } else {
        "application/zip"
    };
    (filename.to_string(), mime.to_string(), false)
}

#[allow(clippy::too_many_arguments)]
fn protect_ooxml(
    bytes: &[u8],
    file_type: &str,
    original_filename: &str,
    safe_name: &str,
    original_sha256: &str,
    policy: &CdrPolicy,
    started: Instant,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    let Ok(mut archive) = ZipArchive::new(Cursor::new(bytes)) else {
        let report = CdrAnalysisReport {
            outcome: CdrOutcome::Unsupported,
            policy_name: policy.name.clone(),
            engine: "passthrough".to_string(),
            file_type: file_type.to_string(),
            original_filename: original_filename.to_string(),
            sanitized_filename: safe_name.to_string(),
            mime: "application/octet-stream".to_string(),
            original_size: bytes.len(),
            sanitized_size: bytes.len(),
            original_sha256: original_sha256.to_string(),
            sanitized_sha256: original_sha256.to_string(),
            elapsed_ms: started.elapsed().as_millis() as u64,
            content_items: Vec::new(),
            sanitisation_items: Vec::new(),
            remedy_items: Vec::new(),
            issue_items: Vec::new(),
            archive_members: Vec::new(),
        };
        return (report, Some(bytes.to_vec()));
    };

    if archive.len() > MAX_OOXML_ENTRIES {
        let report = CdrAnalysisReport {
            outcome: CdrOutcome::Disallowed,
            policy_name: policy.name.clone(),
            engine: "ooxml-cdr".to_string(),
            file_type: file_type.to_string(),
            original_filename: original_filename.to_string(),
            sanitized_filename: safe_name.to_string(),
            mime: default_mime_for_type(file_type, safe_name),
            original_size: bytes.len(),
            sanitized_size: 0,
            original_sha256: original_sha256.to_string(),
            sanitized_sha256: String::new(),
            elapsed_ms: started.elapsed().as_millis() as u64,
            content_items: Vec::new(),
            sanitisation_items: Vec::new(),
            remedy_items: Vec::new(),
            issue_items: vec![make_item(
                "OOXML-ZIPBOMB",
                "ooxml.structure",
                safe_name,
                format!(
                    "Rejected OOXML archive exceeding entry count limit ({} > {MAX_OOXML_ENTRIES})",
                    archive.len()
                ),
                "high",
                "disallowed",
            )],
            archive_members: Vec::new(),
        };
        return (report, None);
    }

    let mut collector = ReportCollector::new();
    let mut removed_parts_lower: BTreeSet<String> = BTreeSet::new();
    let mut seen_names_lower: BTreeSet<String> = BTreeSet::new();
    let mut kept_entries: Vec<(String, Vec<u8>)> = Vec::new();
    let mut total_uncompressed: u64 = 0;
    let mut has_word = false;
    let mut has_xl = false;
    let mut has_ppt = false;

    for i in 0..archive.len() {
        let Ok(mut entry) = archive.by_index(i) else {
            continue;
        };
        let name = entry.name().to_string();

        if entry.is_dir() {
            continue;
        }

        if is_zip_slip_path(&name) {
            collector.modified = true;
            collector.remedy_items.push(make_item(
                "OOXML-ZIPSLIP",
                "ooxml.structure",
                name,
                "Stripped ZIP entry with path traversal or absolute path",
                "high",
                "remedied",
            ));
            continue;
        }

        let name_lower = name.to_ascii_lowercase();
        if !seen_names_lower.insert(name_lower.clone()) {
            collector.modified = true;
            collector.remedy_items.push(make_item(
                "OOXML-DUPENTRY",
                "ooxml.structure",
                name,
                "Dropped duplicate ZIP entry name",
                "medium",
                "remedied",
            ));
            continue;
        }

        let declared_size = entry.size();
        let compressed_size = entry.compressed_size();
        if declared_size > MAX_OOXML_ENTRY_BYTES
            || (compressed_size > 0
                && declared_size > 1_048_576
                && (declared_size as f64 / compressed_size as f64) > MAX_OOXML_COMPRESSION_RATIO)
            || total_uncompressed.saturating_add(declared_size) > MAX_OOXML_UNCOMPRESSED_BYTES
        {
            collector.disallowed = true;
            collector.issue_items.push(make_item(
                "OOXML-ZIPBOMB",
                "ooxml.structure",
                name,
                "Aborted OOXML reconstruction: ZIP bomb / expansion limit exceeded",
                "high",
                "disallowed",
            ));
            let report = CdrAnalysisReport {
                outcome: CdrOutcome::Disallowed,
                policy_name: policy.name.clone(),
                engine: "ooxml-cdr".to_string(),
                file_type: file_type.to_string(),
                original_filename: original_filename.to_string(),
                sanitized_filename: safe_name.to_string(),
                mime: default_mime_for_type(file_type, safe_name),
                original_size: bytes.len(),
                sanitized_size: 0,
                original_sha256: original_sha256.to_string(),
                sanitized_sha256: String::new(),
                elapsed_ms: started.elapsed().as_millis() as u64,
                content_items: collector.content_items,
                sanitisation_items: collector.sanitisation_items,
                remedy_items: collector.remedy_items,
                issue_items: collector.issue_items,
                archive_members: Vec::new(),
            };
            return (report, None);
        }

        let mut buf = Vec::new();
        let read_limit = MAX_OOXML_ENTRY_BYTES + 1;
        if entry
            .by_ref()
            .take(read_limit)
            .read_to_end(&mut buf)
            .is_err()
        {
            continue;
        }
        if (buf.len() as u64) > MAX_OOXML_ENTRY_BYTES
            || total_uncompressed.saturating_add(buf.len() as u64) > MAX_OOXML_UNCOMPRESSED_BYTES
        {
            collector.disallowed = true;
            collector.issue_items.push(make_item(
                "OOXML-ZIPBOMB",
                "ooxml.structure",
                name,
                "Aborted OOXML reconstruction: uncompressed stream limit exceeded",
                "high",
                "disallowed",
            ));
            let report = CdrAnalysisReport {
                outcome: CdrOutcome::Disallowed,
                policy_name: policy.name.clone(),
                engine: "ooxml-cdr".to_string(),
                file_type: file_type.to_string(),
                original_filename: original_filename.to_string(),
                sanitized_filename: safe_name.to_string(),
                mime: default_mime_for_type(file_type, safe_name),
                original_size: bytes.len(),
                sanitized_size: 0,
                original_sha256: original_sha256.to_string(),
                sanitized_sha256: String::new(),
                elapsed_ms: started.elapsed().as_millis() as u64,
                content_items: collector.content_items,
                sanitisation_items: collector.sanitisation_items,
                remedy_items: collector.remedy_items,
                issue_items: collector.issue_items,
                archive_members: Vec::new(),
            };
            return (report, None);
        }
        total_uncompressed = total_uncompressed.saturating_add(buf.len() as u64);

        if name_lower.starts_with("word/") {
            has_word = true;
        } else if name_lower.starts_with("xl/") {
            has_xl = true;
        } else if name_lower.starts_with("ppt/") {
            has_ppt = true;
        }

        if let Some((rule, code, sev, desc)) = classify_ooxml_part(&name_lower, &buf) {
            if collector.apply(rule.action(policy), code, rule.category(), &name, desc, sev) {
                removed_parts_lower.insert(name_lower);
                continue;
            }
        }

        kept_entries.push((name, buf));
    }

    // Second pass: rewrite *.rels, [Content_Types].xml, and Office XML parts
    let mut final_entries: Vec<(String, Vec<u8>)> = Vec::with_capacity(kept_entries.len());
    for (name, data) in kept_entries {
        let lower = name.to_ascii_lowercase();
        if lower == "[content_types].xml" {
            let text = String::from_utf8_lossy(&data);
            let (rewritten, changed) =
                rewrite_ooxml_content_types(&text, &removed_parts_lower, policy, &mut collector);
            if changed {
                final_entries.push((name, rewritten.into_bytes()));
            } else {
                final_entries.push((name, data));
            }
        } else if lower.ends_with(".rels") {
            let text = String::from_utf8_lossy(&data);
            let (rewritten, changed) =
                rewrite_ooxml_rels(&name, &text, &removed_parts_lower, policy, &mut collector);
            if changed {
                final_entries.push((name, rewritten.into_bytes()));
            } else {
                final_entries.push((name, data));
            }
        } else if lower.ends_with(".xml") {
            let text = String::from_utf8_lossy(&data);
            let (rewritten, changed) = rewrite_ooxml_xml_part(&name, &text, policy, &mut collector);
            if changed {
                final_entries.push((name, rewritten.into_bytes()));
            } else {
                final_entries.push((name, data));
            }
        } else {
            final_entries.push((name, data));
        }
    }

    collector.content_items.push(make_item(
        "OOXML-PARTS",
        "ooxml.structure",
        safe_name,
        format!(
            "Inspected OOXML container ({} kept part(s), {} removed part(s))",
            final_entries.len(),
            removed_parts_lower.len()
        ),
        "low",
        "inspected",
    ));

    let strip_macro_ext = policy.ooxml.macros == PolicyAction::Sanitise;
    let (sanitized_filename, mime, renamed) =
        clean_ooxml_filename_and_mime(safe_name, has_word, has_xl, has_ppt, strip_macro_ext);
    if renamed {
        collector.modified = true;
    }

    if collector.disallowed {
        let report = CdrAnalysisReport {
            outcome: CdrOutcome::Disallowed,
            policy_name: policy.name.clone(),
            engine: "ooxml-cdr".to_string(),
            file_type: file_type.to_string(),
            original_filename: original_filename.to_string(),
            sanitized_filename: safe_name.to_string(),
            mime,
            original_size: bytes.len(),
            sanitized_size: 0,
            original_sha256: original_sha256.to_string(),
            sanitized_sha256: String::new(),
            elapsed_ms: started.elapsed().as_millis() as u64,
            content_items: collector.content_items,
            sanitisation_items: collector.sanitisation_items,
            remedy_items: collector.remedy_items,
            issue_items: collector.issue_items,
            archive_members: Vec::new(),
        };
        return (report, None);
    }

    if !collector.modified {
        let report = CdrAnalysisReport {
            outcome: CdrOutcome::Clean,
            policy_name: policy.name.clone(),
            engine: "ooxml-cdr".to_string(),
            file_type: file_type.to_string(),
            original_filename: original_filename.to_string(),
            sanitized_filename,
            mime,
            original_size: bytes.len(),
            sanitized_size: bytes.len(),
            original_sha256: original_sha256.to_string(),
            sanitized_sha256: original_sha256.to_string(),
            elapsed_ms: started.elapsed().as_millis() as u64,
            content_items: collector.content_items,
            sanitisation_items: collector.sanitisation_items,
            remedy_items: collector.remedy_items,
            issue_items: collector.issue_items,
            archive_members: Vec::new(),
        };
        return (report, Some(bytes.to_vec()));
    }

    // Reconstruct clean ZIP container
    let mut out_cursor = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut out_cursor);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for (name, data) in &final_entries {
            if zw.start_file(name, opts).is_ok() {
                let _ = zw.write_all(data);
            }
        }
        let _ = zw.finish();
    }
    let out_bytes = out_cursor.into_inner();
    let sanitized_sha256 = sha256_hex(&out_bytes);

    let report = CdrAnalysisReport {
        outcome: CdrOutcome::Sanitised,
        policy_name: policy.name.clone(),
        engine: "ooxml-cdr".to_string(),
        file_type: file_type.to_string(),
        original_filename: original_filename.to_string(),
        sanitized_filename,
        mime,
        original_size: bytes.len(),
        sanitized_size: out_bytes.len(),
        original_sha256: original_sha256.to_string(),
        sanitized_sha256,
        elapsed_ms: started.elapsed().as_millis() as u64,
        content_items: collector.content_items,
        sanitisation_items: collector.sanitisation_items,
        remedy_items: collector.remedy_items,
        issue_items: collector.issue_items,
        archive_members: Vec::new(),
    };
    (report, Some(out_bytes))
}

// ============================================================================
// 2. PDF Structural CDR (Policy-driven #XX normalization + active token removal)
// ============================================================================

#[derive(Debug, Clone, Copy)]
enum PdfRuleKind {
    JavaScript,
    Actions,
    AcroForm,
    EmbeddedFiles,
    ExternalLinks,
    Metadata,
}

impl PdfRuleKind {
    fn action(self, policy: &CdrPolicy) -> PolicyAction {
        match self {
            Self::JavaScript => policy.pdf.javascript,
            Self::Actions => policy.pdf.actions,
            Self::AcroForm => policy.pdf.acroform,
            Self::EmbeddedFiles => policy.pdf.embedded_files,
            Self::ExternalLinks => policy.pdf.external_links,
            Self::Metadata => policy.pdf.metadata,
        }
    }

    const fn category(self) -> &'static str {
        match self {
            Self::JavaScript => "pdf.javascript",
            Self::Actions => "pdf.actions",
            Self::AcroForm => "pdf.acroform",
            Self::EmbeddedFiles => "pdf.embedded_files",
            Self::ExternalLinks => "pdf.external_links",
            Self::Metadata => "pdf.metadata",
        }
    }

    const fn risk_level(self) -> &'static str {
        match self {
            Self::JavaScript | Self::Actions | Self::EmbeddedFiles => "high",
            Self::AcroForm | Self::ExternalLinks => "medium",
            Self::Metadata => "low",
        }
    }
}

struct PdfTokenDef {
    name: &'static str,
    code: &'static str,
    description: &'static str,
    rule: PdfRuleKind,
}

const TRACKED_PDF_NAMES: &[PdfTokenDef] = &[
    PdfTokenDef {
        name: "JavaScript",
        code: "PDF-JS",
        description: "JavaScript action or dictionary",
        rule: PdfRuleKind::JavaScript,
    },
    PdfTokenDef {
        name: "JS",
        code: "PDF-JS",
        description: "Embedded JavaScript payload",
        rule: PdfRuleKind::JavaScript,
    },
    PdfTokenDef {
        name: "OpenAction",
        code: "PDF-OPENACTION",
        description: "Automatic OpenAction trigger",
        rule: PdfRuleKind::Actions,
    },
    PdfTokenDef {
        name: "AA",
        code: "PDF-AA",
        description: "Additional-Actions automatic trigger",
        rule: PdfRuleKind::Actions,
    },
    PdfTokenDef {
        name: "Launch",
        code: "PDF-LAUNCH",
        description: "External command / application Launch action",
        rule: PdfRuleKind::Actions,
    },
    PdfTokenDef {
        name: "SubmitForm",
        code: "PDF-ACTION",
        description: "Remote SubmitForm exfiltration action",
        rule: PdfRuleKind::Actions,
    },
    PdfTokenDef {
        name: "GoToR",
        code: "PDF-ACTION",
        description: "Remote GoToR cross-document action",
        rule: PdfRuleKind::Actions,
    },
    PdfTokenDef {
        name: "GoToE",
        code: "PDF-ACTION",
        description: "Embedded GoToE target action",
        rule: PdfRuleKind::Actions,
    },
    PdfTokenDef {
        name: "ImportData",
        code: "PDF-ACTION",
        description: "External ImportData action",
        rule: PdfRuleKind::Actions,
    },
    PdfTokenDef {
        name: "AcroForm",
        code: "PDF-ACROFORM",
        description: "Interactive AcroForm dictionary",
        rule: PdfRuleKind::AcroForm,
    },
    PdfTokenDef {
        name: "XFA",
        code: "PDF-XFA",
        description: "Dynamic XFA XML form script",
        rule: PdfRuleKind::AcroForm,
    },
    PdfTokenDef {
        name: "RichMedia",
        code: "PDF-RICHMEDIA",
        description: "RichMedia / Flash embedded annotation",
        rule: PdfRuleKind::EmbeddedFiles,
    },
    PdfTokenDef {
        name: "EmbeddedFile",
        code: "PDF-EMBEDDED",
        description: "Embedded file stream",
        rule: PdfRuleKind::EmbeddedFiles,
    },
    PdfTokenDef {
        name: "EmbeddedFiles",
        code: "PDF-EMBEDDED",
        description: "Embedded files name tree",
        rule: PdfRuleKind::EmbeddedFiles,
    },
    PdfTokenDef {
        name: "URI",
        code: "PDF-URI",
        description: "External URI hyperlink action",
        rule: PdfRuleKind::ExternalLinks,
    },
    PdfTokenDef {
        name: "Info",
        code: "PDF-META",
        description: "PDF document information metadata dictionary",
        rule: PdfRuleKind::Metadata,
    },
    PdfTokenDef {
        name: "Metadata",
        code: "PDF-META",
        description: "PDF XMP metadata stream reference",
        rule: PdfRuleKind::Metadata,
    },
];

fn find_pdf_header(bytes: &[u8]) -> Option<usize> {
    let limit = bytes.len().min(1024);
    bytes[..limit].windows(5).position(|w| w == b"%PDF-")
}

fn is_pdf_whitespace(b: u8) -> bool {
    matches!(b, 0x00 | 0x09 | 0x0A | 0x0C | 0x0D | 0x20)
}

fn is_pdf_delimiter(b: u8) -> bool {
    matches!(
        b,
        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
    )
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_pdf_name_bytes(raw: &[u8]) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(raw.len());
    let mut decoded_any = false;
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'#' && i + 2 < raw.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(raw[i + 1]), hex_nibble(raw[i + 2])) {
                let ch = (hi << 4) | lo;
                if (0x21..=0x7E).contains(&ch) && !is_pdf_delimiter(ch) {
                    out.push(ch);
                    decoded_any = true;
                    i += 3;
                    continue;
                }
            }
        }
        out.push(raw[i]);
        i += 1;
    }
    (out, decoded_any)
}

fn match_tracked_pdf_name(decoded: &[u8]) -> Option<&'static PdfTokenDef> {
    TRACKED_PDF_NAMES
        .iter()
        .find(|&def| decoded == def.name.as_bytes())
}

/// Split raw PDF bytes into `(is_stream, slice)` segments so binary stream contents
/// (`stream\r?\n ... endstream`) are preserved verbatim without corrupting Flate/image data.
fn split_pdf_segments(data: &[u8]) -> Vec<(bool, &[u8])> {
    let mut segments = Vec::new();
    let mut pos = 0usize;

    while pos < data.len() {
        let mut found_stream = None;
        let mut scan = pos;
        while scan + 6 <= data.len() {
            if &data[scan..scan + 6] == b"stream" {
                let prev_ok = scan == 0
                    || is_pdf_whitespace(data[scan - 1])
                    || is_pdf_delimiter(data[scan - 1]);
                let after = scan + 6;
                let eol_len = if after + 1 < data.len() && &data[after..after + 2] == b"\r\n" {
                    Some(2)
                } else if after < data.len() && data[after] == b'\n' {
                    Some(1)
                } else {
                    None
                };
                if prev_ok {
                    if let Some(el) = eol_len {
                        found_stream = Some((scan, after + el));
                        break;
                    }
                }
            }
            scan += 1;
        }

        let Some((_kw_start, stream_body_start)) = found_stream else {
            segments.push((false, &data[pos..]));
            break;
        };

        let endstream_rel = data[stream_body_start..]
            .windows(9)
            .position(|w| w == b"endstream");

        let Some(rel) = endstream_rel else {
            segments.push((false, &data[pos..]));
            break;
        };

        let stream_end = stream_body_start + rel;
        segments.push((false, &data[pos..stream_body_start]));
        segments.push((true, &data[stream_body_start..stream_end]));
        pos = stream_end;
    }

    segments
}

/// Normalize `#XX` hex-escaped PDF names in non-stream syntax.
fn normalize_pdf_hex_names(seg: &[u8], collector: &mut ReportCollector) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(seg.len());
    let mut modified = false;
    let mut i = 0;

    while i < seg.len() {
        if seg[i] == b'%' {
            while i < seg.len() && seg[i] != b'\n' && seg[i] != b'\r' {
                out.push(seg[i]);
                i += 1;
            }
            continue;
        }
        if seg[i] == b'(' {
            let end = skip_pdf_literal_string(seg, i);
            out.extend_from_slice(&seg[i..end]);
            i = end;
            continue;
        }
        if seg[i] == b'/' {
            let name_start = i + 1;
            let mut j = name_start;
            while j < seg.len() && !is_pdf_whitespace(seg[j]) && !is_pdf_delimiter(seg[j]) {
                j += 1;
            }
            let raw_name = &seg[name_start..j];
            let (decoded, had_hex) = decode_pdf_name_bytes(raw_name);
            if had_hex && match_tracked_pdf_name(&decoded).is_some() {
                modified = true;
                collector.modified = true;
                let raw_s = String::from_utf8_lossy(raw_name);
                let dec_s = String::from_utf8_lossy(&decoded);
                collector.remedy_items.push(make_item(
                    "PDF-HEXNAME",
                    "pdf.obfuscation",
                    "pdf/name",
                    format!("Normalized hex-obfuscated PDF name /{raw_s} -> /{dec_s}"),
                    "high",
                    "remedied",
                ));
                out.push(b'/');
                out.extend_from_slice(&decoded);
            } else {
                out.extend_from_slice(&seg[i..j]);
            }
            i = j;
            continue;
        }
        out.push(seg[i]);
        i += 1;
    }

    (out, modified)
}

fn skip_pdf_literal_string(data: &[u8], start: usize) -> usize {
    let mut i = start + 1;
    let mut depth = 1usize;
    while i < data.len() && depth > 0 {
        match data[i] {
            b'\\' => {
                i += 2;
                continue;
            }
            b'(' => depth += 1,
            b')' => depth -= 1,
            _ => {}
        }
        i += 1;
    }
    i.min(data.len())
}

fn skip_pdf_ws_and_comments(data: &[u8], mut i: usize) -> usize {
    while i < data.len() {
        if is_pdf_whitespace(data[i]) {
            i += 1;
        } else if data[i] == b'%' {
            while i < data.len() && data[i] != b'\n' && data[i] != b'\r' {
                i += 1;
            }
        } else {
            break;
        }
    }
    i
}

/// Skip one complete PDF object value starting at `pos` (dict, array, literal/hex string,
/// indirect reference `N G R`, name, or scalar token).
fn skip_pdf_value(data: &[u8], start: usize) -> usize {
    let i = skip_pdf_ws_and_comments(data, start);
    if i >= data.len() {
        return i;
    }

    if (i + 1 < data.len() && &data[i..i + 2] == b">>") || data[i] == b']' {
        return start;
    }

    if i + 1 < data.len() && &data[i..i + 2] == b"<<" {
        let mut p = i + 2;
        let mut depth = 1usize;
        while p < data.len() && depth > 0 {
            if data[p] == b'(' {
                p = skip_pdf_literal_string(data, p);
            } else if p + 1 < data.len() && &data[p..p + 2] == b"<<" {
                depth += 1;
                p += 2;
            } else if p + 1 < data.len() && &data[p..p + 2] == b">>" {
                depth -= 1;
                p += 2;
            } else {
                p += 1;
            }
        }
        return p;
    }

    if data[i] == b'<' {
        let mut p = i + 1;
        while p < data.len() && data[p] != b'>' {
            p += 1;
        }
        return (p + 1).min(data.len());
    }

    if data[i] == b'(' {
        return skip_pdf_literal_string(data, i);
    }

    if data[i] == b'[' {
        let mut p = i + 1;
        let mut depth = 1usize;
        while p < data.len() && depth > 0 {
            match data[p] {
                b'(' => p = skip_pdf_literal_string(data, p),
                b'[' => {
                    depth += 1;
                    p += 1;
                }
                b']' => {
                    depth -= 1;
                    p += 1;
                }
                _ => p += 1,
            }
        }
        return p;
    }

    if data[i] == b'/' {
        let mut p = i + 1;
        while p < data.len() && !is_pdf_whitespace(data[p]) && !is_pdf_delimiter(data[p]) {
            p += 1;
        }
        return p;
    }

    let mut p1 = i;
    while p1 < data.len() && !is_pdf_whitespace(data[p1]) && !is_pdf_delimiter(data[p1]) {
        p1 += 1;
    }
    let tok1 = &data[i..p1];
    if tok1.iter().all(|b| b.is_ascii_digit()) && !tok1.is_empty() {
        let s2 = skip_pdf_ws_and_comments(data, p1);
        let mut p2 = s2;
        while p2 < data.len() && !is_pdf_whitespace(data[p2]) && !is_pdf_delimiter(data[p2]) {
            p2 += 1;
        }
        let tok2 = &data[s2..p2];
        if tok2.iter().all(|b| b.is_ascii_digit()) && !tok2.is_empty() {
            let s3 = skip_pdf_ws_and_comments(data, p2);
            if s3 < data.len()
                && data[s3] == b'R'
                && (s3 + 1 == data.len()
                    || is_pdf_whitespace(data[s3 + 1])
                    || is_pdf_delimiter(data[s3 + 1]))
            {
                return s3 + 1;
            }
        }
    }

    p1
}

/// Scan a normalized non-stream PDF segment for any tracked PDF tokens whose policy rule is
/// `PolicyAction::Disallow`, ensuring nested tokens inside skipped dictionaries (e.g.
/// `/OpenAction << /S /JavaScript /JS (...) >>`) can never bypass a `Disallow` rule.
fn scan_pdf_disallowed_tokens(seg: &[u8], policy: &CdrPolicy, collector: &mut ReportCollector) {
    let mut i = 0usize;
    while i < seg.len() {
        if seg[i] == b'%' {
            while i < seg.len() && seg[i] != b'\n' && seg[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        if seg[i] == b'(' {
            i = skip_pdf_literal_string(seg, i);
            continue;
        }
        if seg[i] == b'/' {
            let start = i + 1;
            let mut j = start;
            while j < seg.len() && !is_pdf_whitespace(seg[j]) && !is_pdf_delimiter(seg[j]) {
                j += 1;
            }
            let (decoded, _) = decode_pdf_name_bytes(&seg[start..j]);
            if let Some(def) = match_tracked_pdf_name(&decoded) {
                if def.rule.action(policy) == PolicyAction::Disallow {
                    collector.disallowed = true;
                    collector.issue_items.push(make_item(
                        def.code,
                        def.rule.category(),
                        format!("pdf/{}", def.name),
                        format!("Disallowed /{} ({}) per policy", def.name, def.description),
                        def.rule.risk_level(),
                        "disallowed",
                    ));
                }
            }
            i = j;
            continue;
        }
        i += 1;
    }
}

/// Policy-driven neutralization of tracked PDF keys and action targets in a non-stream segment.
fn sanitize_pdf_segment(
    seg: &[u8],
    policy: &CdrPolicy,
    record_non_sanitise: bool,
    collector: &mut ReportCollector,
) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(seg.len());
    let mut modified = false;
    let mut i = 0usize;
    let mut prev_name: Option<Vec<u8>> = None;

    while i < seg.len() {
        if seg[i] == b'%' {
            while i < seg.len() && seg[i] != b'\n' && seg[i] != b'\r' {
                out.push(seg[i]);
                i += 1;
            }
            continue;
        }

        if seg[i] == b'(' {
            let end = skip_pdf_literal_string(seg, i);
            out.extend_from_slice(&seg[i..end]);
            prev_name = None;
            i = end;
            continue;
        }

        if seg[i] == b'/' {
            let name_start = i + 1;
            let mut j = name_start;
            while j < seg.len() && !is_pdf_whitespace(seg[j]) && !is_pdf_delimiter(seg[j]) {
                j += 1;
            }
            let raw_name = &seg[name_start..j];
            let (decoded, _) = decode_pdf_name_bytes(raw_name);

            if let Some(def) = match_tracked_pdf_name(&decoded) {
                let action = def.rule.action(policy);
                let is_action_value =
                    matches!(prev_name.as_deref(), Some(b"S" | b"Subtype" | b"Type"));

                match action {
                    PolicyAction::Sanitise => {
                        modified = true;
                        collector.modified = true;
                        if is_action_value {
                            out.extend_from_slice(b"/Disarmed");
                            collector.sanitisation_items.push(make_item(
                                def.code,
                                def.rule.category(),
                                format!("pdf/action/{}", def.name),
                                format!(
                                    "Neutralized /{} action target ({})",
                                    def.name, def.description
                                ),
                                def.rule.risk_level(),
                                "sanitised",
                            ));
                            prev_name = Some(b"Disarmed".to_vec());
                            i = j;
                        } else {
                            let val_end = skip_pdf_value(seg, j);
                            collector.sanitisation_items.push(make_item(
                                def.code,
                                def.rule.category(),
                                format!("pdf/key/{}", def.name),
                                format!("Removed /{} entry ({})", def.name, def.description),
                                def.rule.risk_level(),
                                "sanitised",
                            ));
                            if !out.last().copied().map(is_pdf_whitespace).unwrap_or(true) {
                                out.push(b' ');
                            }
                            prev_name = None;
                            i = val_end;
                        }
                        continue;
                    }
                    PolicyAction::Allow => {
                        if record_non_sanitise {
                            collector.content_items.push(make_item(
                                def.code,
                                def.rule.category(),
                                format!("pdf/{}", def.name),
                                format!("Allowed /{} ({}) per policy", def.name, def.description),
                                def.rule.risk_level(),
                                "allowed",
                            ));
                        }
                    }
                    PolicyAction::Disallow => {
                        // Already recorded by `scan_pdf_disallowed_tokens` before sanitization so
                        // nested tokens inside skipped dictionaries are also caught without duplicates.
                    }
                }
            }

            out.extend_from_slice(&seg[i..j]);
            prev_name = Some(decoded);
            i = j;
            continue;
        }

        if !is_pdf_whitespace(seg[i]) {
            if is_pdf_delimiter(seg[i]) {
                prev_name = None;
                out.push(seg[i]);
                i += 1;
            } else {
                let start = i;
                while i < seg.len() && !is_pdf_whitespace(seg[i]) && !is_pdf_delimiter(seg[i]) {
                    i += 1;
                }
                out.extend_from_slice(&seg[start..i]);
                prev_name = None;
            }
            continue;
        }

        out.push(seg[i]);
        i += 1;
    }

    (out, modified)
}

/// Verification pass confirming zero sanitised-category PDF tokens remain in non-stream syntax.
fn find_remaining_sanitised_pdf_tokens(data: &[u8], policy: &CdrPolicy) -> Vec<String> {
    let mut found = Vec::new();
    for (is_stream, seg) in split_pdf_segments(data) {
        if is_stream {
            continue;
        }
        let mut i = 0;
        while i < seg.len() {
            if seg[i] == b'%' {
                while i < seg.len() && seg[i] != b'\n' && seg[i] != b'\r' {
                    i += 1;
                }
                continue;
            }
            if seg[i] == b'(' {
                i = skip_pdf_literal_string(seg, i);
                continue;
            }
            if seg[i] == b'/' {
                let start = i + 1;
                let mut j = start;
                while j < seg.len() && !is_pdf_whitespace(seg[j]) && !is_pdf_delimiter(seg[j]) {
                    j += 1;
                }
                let (decoded, _) = decode_pdf_name_bytes(&seg[start..j]);
                if let Some(def) = match_tracked_pdf_name(&decoded) {
                    if def.rule.action(policy) == PolicyAction::Sanitise {
                        found.push(format!("/{}", def.name));
                    }
                }
                i = j;
                continue;
            }
            i += 1;
        }
    }
    found
}

#[allow(clippy::too_many_arguments)]
fn protect_pdf(
    bytes: &[u8],
    file_type: &str,
    original_filename: &str,
    safe_name: &str,
    original_sha256: &str,
    policy: &CdrPolicy,
    started: Instant,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    let mut collector = ReportCollector::new();

    let working = if let Some(offset) = find_pdf_header(bytes) {
        if offset > 0 {
            collector.modified = true;
            collector.remedy_items.push(make_item(
                "PDF-POLYGLOT",
                "pdf.structure",
                "pdf/header",
                format!("Stripped {offset} leading polyglot bytes before %PDF- header"),
                "medium",
                "remedied",
            ));
            &bytes[offset..]
        } else {
            bytes
        }
    } else {
        bytes
    };

    if working.starts_with(b"%PDF-") {
        let ver_end = working
            .iter()
            .take(16)
            .position(|&b| b == b'\r' || b == b'\n')
            .unwrap_or_else(|| working.len().min(8));
        let header_line = String::from_utf8_lossy(&working[..ver_end]);
        collector.content_items.push(make_item(
            "PDF-HEADER",
            "pdf.structure",
            "pdf/header",
            format!("Detected PDF document header '{header_line}'"),
            "low",
            "inspected",
        ));
    }

    // Pass 1: Normalize hex-escaped names + apply policy to tracked keys/actions
    let mut rebuilt = Vec::with_capacity(working.len());
    let mut stream_count = 0usize;
    for (is_stream, seg) in split_pdf_segments(working) {
        if is_stream {
            stream_count += 1;
            rebuilt.extend_from_slice(seg);
        } else {
            let (norm, _) = normalize_pdf_hex_names(seg, &mut collector);
            scan_pdf_disallowed_tokens(&norm, policy, &mut collector);
            let (clean, _) = sanitize_pdf_segment(&norm, policy, true, &mut collector);
            rebuilt.extend_from_slice(&clean);
        }
    }

    if stream_count > 0 {
        collector.content_items.push(make_item(
            "PDF-STREAMS",
            "pdf.structure",
            "pdf/streams",
            format!("Preserved {stream_count} binary content stream(s)"),
            "low",
            "inspected",
        ));
    }

    if collector.disallowed {
        let report = CdrAnalysisReport {
            outcome: CdrOutcome::Disallowed,
            policy_name: policy.name.clone(),
            engine: "pdf-cdr".to_string(),
            file_type: file_type.to_string(),
            original_filename: original_filename.to_string(),
            sanitized_filename: safe_name.to_string(),
            mime: "application/pdf".to_string(),
            original_size: bytes.len(),
            sanitized_size: 0,
            original_sha256: original_sha256.to_string(),
            sanitized_sha256: String::new(),
            elapsed_ms: started.elapsed().as_millis() as u64,
            content_items: collector.content_items,
            sanitisation_items: collector.sanitisation_items,
            remedy_items: collector.remedy_items,
            issue_items: collector.issue_items,
            archive_members: Vec::new(),
        };
        return (report, None);
    }

    // Verification & fallback sweep pass (up to 3 rounds to guarantee zero surviving sanitised tokens)
    for _ in 0..3 {
        let remaining = find_remaining_sanitised_pdf_tokens(&rebuilt, policy);
        if remaining.is_empty() {
            break;
        }
        let mut next = Vec::with_capacity(rebuilt.len());
        for (is_stream, seg) in split_pdf_segments(&rebuilt) {
            if is_stream {
                next.extend_from_slice(seg);
            } else {
                let (clean, _) = sanitize_pdf_segment(seg, policy, false, &mut collector);
                next.extend_from_slice(&clean);
            }
        }
        rebuilt = next;
    }

    debug_assert!(
        find_remaining_sanitised_pdf_tokens(&rebuilt, policy).is_empty(),
        "PDF CDR verification pass must leave zero sanitised-category tokens"
    );

    let (outcome, out_bytes, sanitized_sha256) = if collector.modified {
        let sha = sha256_hex(&rebuilt);
        (CdrOutcome::Sanitised, rebuilt, sha)
    } else {
        (
            CdrOutcome::Clean,
            bytes.to_vec(),
            original_sha256.to_string(),
        )
    };

    let report = CdrAnalysisReport {
        outcome,
        policy_name: policy.name.clone(),
        engine: "pdf-cdr".to_string(),
        file_type: file_type.to_string(),
        original_filename: original_filename.to_string(),
        sanitized_filename: safe_name.to_string(),
        mime: "application/pdf".to_string(),
        original_size: bytes.len(),
        sanitized_size: out_bytes.len(),
        original_sha256: original_sha256.to_string(),
        sanitized_sha256,
        elapsed_ms: started.elapsed().as_millis() as u64,
        content_items: collector.content_items,
        sanitisation_items: collector.sanitisation_items,
        remedy_items: collector.remedy_items,
        issue_items: collector.issue_items,
        archive_members: Vec::new(),
    };
    (report, Some(out_bytes))
}

// ============================================================================
// 3. HTML / SVG Structural CDR (Policy-driven multi-pass sanitizer)
// ============================================================================

struct HtmlSvgPatterns {
    script_pair: Regex,
    script_unclosed: Regex,
    iframe_pair: Regex,
    iframe_single: Regex,
    object_pair: Regex,
    object_single: Regex,
    embed_tag: Regex,
    applet_pair: Regex,
    applet_single: Regex,
    foreign_object_pair: Regex,
    foreign_object_single: Regex,
    doctype_entity: Regex,
    event_handler: Regex,
    dangerous_uri_attr: Regex,
    dangerous_uri_inline: Regex,
}

fn html_svg_patterns() -> &'static HtmlSvgPatterns {
    static P: OnceLock<HtmlSvgPatterns> = OnceLock::new();
    P.get_or_init(|| HtmlSvgPatterns {
        script_pair: Regex::new(r#"(?is)<script\b[^>]*>[\s\S]*?</script\s*>"#).unwrap(),
        script_unclosed: Regex::new(r#"(?is)<script\b[^>]*>[\s\S]*$"#).unwrap(),
        iframe_pair: Regex::new(r#"(?is)<iframe\b[^>]*>[\s\S]*?</iframe\s*>"#).unwrap(),
        iframe_single: Regex::new(r#"(?is)<iframe\b[^>]*/?>"#).unwrap(),
        object_pair: Regex::new(r#"(?is)<object\b[^>]*>[\s\S]*?</object\s*>"#).unwrap(),
        object_single: Regex::new(r#"(?is)<object\b[^>]*/?>"#).unwrap(),
        embed_tag: Regex::new(r#"(?is)<embed\b[^>]*/?>(?:</embed\s*>)?"#).unwrap(),
        applet_pair: Regex::new(r#"(?is)<applet\b[^>]*>[\s\S]*?</applet\s*>"#).unwrap(),
        applet_single: Regex::new(r#"(?is)<applet\b[^>]*/?>"#).unwrap(),
        foreign_object_pair: Regex::new(
            r#"(?is)<(?:[a-z0-9_]+:)?foreignObject\b[^>]*>[\s\S]*?</(?:[a-z0-9_]+:)?foreignObject\s*>"#,
        )
        .unwrap(),
        foreign_object_single: Regex::new(r#"(?is)<(?:[a-z0-9_]+:)?foreignObject\b[^>]*/?>"#)
            .unwrap(),
        doctype_entity: Regex::new(r#"(?is)<!DOCTYPE\b[^>]*\[[\s\S]*?\]\s*>"#).unwrap(),
        event_handler: Regex::new(
            r#"(?is)\s+\bon[a-z]+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'=<>`]+)"#,
        )
        .unwrap(),
        dangerous_uri_attr: Regex::new(
            r#"(?is)(\b(?:href|xlink:href|src|action|formaction|data|poster)\s*=\s*)(?:"\s*(?:javascript|vbscript|data\s*:\s*text/html)\s*:?[^"]*"|'\s*(?:javascript|vbscript|data\s*:\s*text/html)\s*:?[^']*'|(?:javascript|vbscript)\s*:[^\s>]+)"#,
        )
        .unwrap(),
        dangerous_uri_inline: Regex::new(r#"(?i)\b(?:javascript|vbscript)\s*:"#).unwrap(),
    })
}

#[allow(clippy::too_many_arguments)]
fn protect_html_svg(
    bytes: &[u8],
    file_type: &str,
    original_filename: &str,
    safe_name: &str,
    original_sha256: &str,
    is_svg: bool,
    policy: &CdrPolicy,
    started: Instant,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    let pat = html_svg_patterns();
    let original = String::from_utf8_lossy(bytes).into_owned();
    let mut cur = original;
    let mut collector = ReportCollector::new();
    let mime = if is_svg {
        "image/svg+xml".to_string()
    } else {
        "text/html".to_string()
    };

    // Multi-pass loop prevents nested-tag reconstruction bypasses (e.g. `<scr<script></script>ipt>`)
    for pass in 0..4 {
        let before = cur.clone();
        let record_non_sanitise = pass == 0;

        if pat.doctype_entity.is_match(&cur) {
            let cnt = pat.doctype_entity.find_iter(&cur).count();
            let act = policy.html_svg.xml_entities;
            if (act == PolicyAction::Sanitise || record_non_sanitise)
                && collector.apply(
                    act,
                    "SVG-XXE",
                    "html_svg.xml_entities",
                    "<!DOCTYPE>",
                    format!("XML DTD internal subset declaration(s) ({cnt})"),
                    "high",
                )
            {
                cur = pat.doctype_entity.replace_all(&cur, "").into_owned();
            }
        }

        if pat.script_pair.is_match(&cur) || pat.script_unclosed.is_match(&cur) {
            let cnt = pat.script_pair.find_iter(&cur).count()
                + pat.script_unclosed.find_iter(&cur).count();
            let act = policy.html_svg.scripts;
            if (act == PolicyAction::Sanitise || record_non_sanitise)
                && collector.apply(
                    act,
                    "HTML-SCRIPT",
                    "html_svg.scripts",
                    "<script>",
                    format!("<script> executable block(s) ({cnt})"),
                    "high",
                )
            {
                cur = pat.script_pair.replace_all(&cur, "").into_owned();
                cur = pat.script_unclosed.replace_all(&cur, "").into_owned();
            }
        }

        if pat.iframe_pair.is_match(&cur) || pat.iframe_single.is_match(&cur) {
            let act = policy.html_svg.embedded_objects;
            if (act == PolicyAction::Sanitise || record_non_sanitise)
                && collector.apply(
                    act,
                    "HTML-IFRAME",
                    "html_svg.embedded_objects",
                    "<iframe>",
                    "<iframe> active frame element",
                    "high",
                )
            {
                cur = pat.iframe_pair.replace_all(&cur, "").into_owned();
                cur = pat.iframe_single.replace_all(&cur, "").into_owned();
            }
        }

        if pat.object_pair.is_match(&cur) || pat.object_single.is_match(&cur) {
            let act = policy.html_svg.embedded_objects;
            if (act == PolicyAction::Sanitise || record_non_sanitise)
                && collector.apply(
                    act,
                    "HTML-OBJECT",
                    "html_svg.embedded_objects",
                    "<object>",
                    "<object> embedded plugin element",
                    "high",
                )
            {
                cur = pat.object_pair.replace_all(&cur, "").into_owned();
                cur = pat.object_single.replace_all(&cur, "").into_owned();
            }
        }

        if pat.embed_tag.is_match(&cur) {
            let act = policy.html_svg.embedded_objects;
            if (act == PolicyAction::Sanitise || record_non_sanitise)
                && collector.apply(
                    act,
                    "HTML-EMBED",
                    "html_svg.embedded_objects",
                    "<embed>",
                    "<embed> active resource element",
                    "high",
                )
            {
                cur = pat.embed_tag.replace_all(&cur, "").into_owned();
            }
        }

        if pat.applet_pair.is_match(&cur) || pat.applet_single.is_match(&cur) {
            let act = policy.html_svg.embedded_objects;
            if (act == PolicyAction::Sanitise || record_non_sanitise)
                && collector.apply(
                    act,
                    "HTML-APPLET",
                    "html_svg.embedded_objects",
                    "<applet>",
                    "Legacy <applet> executable element",
                    "high",
                )
            {
                cur = pat.applet_pair.replace_all(&cur, "").into_owned();
                cur = pat.applet_single.replace_all(&cur, "").into_owned();
            }
        }

        if pat.foreign_object_pair.is_match(&cur) || pat.foreign_object_single.is_match(&cur) {
            let act = policy.html_svg.embedded_objects;
            if (act == PolicyAction::Sanitise || record_non_sanitise)
                && collector.apply(
                    act,
                    "SVG-FOREIGNOBJECT",
                    "html_svg.embedded_objects",
                    "<foreignObject>",
                    "SVG <foreignObject> embedded HTML container",
                    "high",
                )
            {
                cur = pat.foreign_object_pair.replace_all(&cur, "").into_owned();
                cur = pat.foreign_object_single.replace_all(&cur, "").into_owned();
            }
        }

        if pat.event_handler.is_match(&cur) {
            let cnt = pat.event_handler.find_iter(&cur).count();
            let act = policy.html_svg.event_handlers;
            if (act == PolicyAction::Sanitise || record_non_sanitise)
                && collector.apply(
                    act,
                    "HTML-EVENT",
                    "html_svg.event_handlers",
                    "on* attribute",
                    format!("Inline DOM event handler attribute(s) ({cnt})"),
                    "high",
                )
            {
                cur = pat.event_handler.replace_all(&cur, "").into_owned();
            }
        }

        if pat.dangerous_uri_attr.is_match(&cur) {
            let cnt = pat.dangerous_uri_attr.find_iter(&cur).count();
            let act = policy.html_svg.external_uris;
            if (act == PolicyAction::Sanitise || record_non_sanitise)
                && collector.apply(
                    act,
                    "HTML-URI",
                    "html_svg.external_uris",
                    "uri attribute",
                    format!("Executable javascript:/vbscript:/data: URI attribute(s) ({cnt})"),
                    "high",
                )
            {
                cur = pat
                    .dangerous_uri_attr
                    .replace_all(&cur, "${1}\"#disarmed\"")
                    .into_owned();
            }
        }

        if pat.dangerous_uri_inline.is_match(&cur) {
            let cnt = pat.dangerous_uri_inline.find_iter(&cur).count();
            let act = policy.html_svg.external_uris;
            if (act == PolicyAction::Sanitise || record_non_sanitise)
                && collector.apply(
                    act,
                    "HTML-URI",
                    "html_svg.external_uris",
                    "uri",
                    format!("Executable javascript:/vbscript: URI reference(s) ({cnt})"),
                    "high",
                )
            {
                cur = pat
                    .dangerous_uri_inline
                    .replace_all(&cur, "disarmed:")
                    .into_owned();
            }
        }

        if cur == before {
            break;
        }
    }

    if collector.disallowed {
        let report = CdrAnalysisReport {
            outcome: CdrOutcome::Disallowed,
            policy_name: policy.name.clone(),
            engine: "html-svg-cdr".to_string(),
            file_type: file_type.to_string(),
            original_filename: original_filename.to_string(),
            sanitized_filename: safe_name.to_string(),
            mime,
            original_size: bytes.len(),
            sanitized_size: 0,
            original_sha256: original_sha256.to_string(),
            sanitized_sha256: String::new(),
            elapsed_ms: started.elapsed().as_millis() as u64,
            content_items: collector.content_items,
            sanitisation_items: collector.sanitisation_items,
            remedy_items: collector.remedy_items,
            issue_items: collector.issue_items,
            archive_members: Vec::new(),
        };
        return (report, None);
    }

    let (outcome, out_bytes, sanitized_sha256) = if collector.modified {
        let b = cur.into_bytes();
        let sha = sha256_hex(&b);
        (CdrOutcome::Sanitised, b, sha)
    } else {
        (
            CdrOutcome::Clean,
            bytes.to_vec(),
            original_sha256.to_string(),
        )
    };

    let report = CdrAnalysisReport {
        outcome,
        policy_name: policy.name.clone(),
        engine: "html-svg-cdr".to_string(),
        file_type: file_type.to_string(),
        original_filename: original_filename.to_string(),
        sanitized_filename: safe_name.to_string(),
        mime,
        original_size: bytes.len(),
        sanitized_size: out_bytes.len(),
        original_sha256: original_sha256.to_string(),
        sanitized_sha256,
        elapsed_ms: started.elapsed().as_millis() as u64,
        content_items: collector.content_items,
        sanitisation_items: collector.sanitisation_items,
        remedy_items: collector.remedy_items,
        issue_items: collector.issue_items,
        archive_members: Vec::new(),
    };
    (report, Some(out_bytes))
}

// ============================================================================
// 4. Pure-Rust Image CDR (`image-cdr`: JPEG & PNG structural sanitizer)
// ============================================================================

#[allow(clippy::too_many_arguments)]
fn protect_jpeg(
    bytes: &[u8],
    file_type: &str,
    original_filename: &str,
    safe_name: &str,
    original_sha256: &str,
    policy: &CdrPolicy,
    started: Instant,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    let mut collector = ReportCollector::new();
    let mut out = Vec::with_capacity(bytes.len());

    if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        collector.disallowed = true;
        collector.issue_items.push(make_item(
            "IMG-CORRUPT",
            "image.structure",
            "jpeg/header",
            "Invalid JPEG file: missing SOI (FF D8) marker",
            "high",
            "disallowed",
        ));
        return (
            CdrAnalysisReport {
                outcome: CdrOutcome::Disallowed,
                policy_name: policy.name.clone(),
                engine: "image-cdr".to_string(),
                file_type: file_type.to_string(),
                original_filename: original_filename.to_string(),
                sanitized_filename: safe_name.to_string(),
                mime: "image/jpeg".to_string(),
                original_size: bytes.len(),
                sanitized_size: 0,
                original_sha256: original_sha256.to_string(),
                sanitized_sha256: String::new(),
                elapsed_ms: started.elapsed().as_millis() as u64,
                content_items: collector.content_items,
                sanitisation_items: collector.sanitisation_items,
                remedy_items: collector.remedy_items,
                issue_items: collector.issue_items,
                archive_members: Vec::new(),
            },
            None,
        );
    }

    // Write SOI (FF D8)
    out.extend_from_slice(&[0xFF, 0xD8]);
    let mut pos = 2usize;
    let mut saw_eoi = false;

    while pos < bytes.len() {
        // Expect marker prefix 0xFF (skip padding 0xFF bytes per JPEG spec)
        if bytes[pos] != 0xFF {
            collector.disallowed = true;
            collector.issue_items.push(make_item(
                "IMG-CORRUPT",
                "image.structure",
                format!("jpeg/offset:0x{pos:x}"),
                "Malformed JPEG bitstream: expected 0xFF marker prefix",
                "high",
                "disallowed",
            ));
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

        // EOI (End of Image: FF D9)
        if marker == 0xD9 {
            out.extend_from_slice(&[0xFF, 0xD9]);
            saw_eoi = true;
            if pos < bytes.len() {
                let trailing_len = bytes.len() - pos;
                let keep_trailing = !collector.apply(
                    policy.image.trailing_data,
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

        // Standalone markers with no length field (TEM, RST0..RST7, SOI)
        if marker == 0x01 || (0xD0..=0xD8).contains(&marker) {
            out.extend_from_slice(&[0xFF, marker]);
            continue;
        }

        // Markers with 2-byte big-endian length (includes the 2 length bytes)
        if pos + 2 > bytes.len() {
            collector.disallowed = true;
            collector.issue_items.push(make_item(
                "IMG-CORRUPT",
                "image.structure",
                format!("jpeg/marker:0xFF{marker:02X}"),
                "Truncated JPEG marker length header",
                "high",
                "disallowed",
            ));
            break;
        }
        let seg_len = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
        if seg_len < 2 || pos + seg_len > bytes.len() {
            collector.disallowed = true;
            collector.issue_items.push(make_item(
                "IMG-CORRUPT",
                "image.structure",
                format!("jpeg/marker:0xFF{marker:02X}"),
                format!("Invalid JPEG segment length ({seg_len})"),
                "high",
                "disallowed",
            ));
            break;
        }

        let seg_data = &bytes[pos..pos + seg_len];
        pos += seg_len;

        // Metadata markers: APP1 (EXIF/XMP), APP2..APP15 (ICC/IPTC/Adobe/etc.), COM (comment)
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

        // Start of Frame (SOF0..SOF3, SOF5..SOF7, SOF9..SOF11, SOF13..SOF15) -> log dimensions
        if matches!(
            marker,
            0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF
        ) && seg_data.len() >= 7
        {
            let height = u16::from_be_bytes([seg_data[3], seg_data[4]]);
            let width = u16::from_be_bytes([seg_data[5], seg_data[6]]);
            collector.content_items.push(make_item(
                "IMG-JPEG-SOF",
                "image.structure",
                format!("jpeg/SOF{}", marker - 0xC0),
                format!("Preserved JPEG frame ({width}x{height})"),
                "low",
                "inspected",
            ));
        }

        // Keep safe image-critical segments (APP0 JFIF, DQT, DHT, SOF*, DRI, DNL, DHP, EXP, SOS)
        out.extend_from_slice(&[0xFF, marker]);
        out.extend_from_slice(seg_data);

        // If Start of Scan (SOS: FF DA), copy byte-stuffed entropy scan data up to next real marker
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
                        // Byte-stuffed 0xFF or in-scan RSTn marker
                        pos += 2;
                        continue;
                    }
                    if next == 0xFF {
                        // Fill byte before next marker
                        pos += 1;
                        continue;
                    }
                    // Found the next real JPEG marker (e.g. EOI FF D9 or progressive scan marker)
                    break;
                }
                pos += 1;
            }
            out.extend_from_slice(&bytes[scan_start..pos]);
        }
    }

    if !saw_eoi && !collector.disallowed {
        collector.disallowed = true;
        collector.issue_items.push(make_item(
            "IMG-CORRUPT",
            "image.structure",
            "jpeg/eof",
            "Truncated JPEG file: missing EOI (FF D9) marker",
            "high",
            "disallowed",
        ));
    }

    if collector.disallowed {
        return (
            CdrAnalysisReport {
                outcome: CdrOutcome::Disallowed,
                policy_name: policy.name.clone(),
                engine: "image-cdr".to_string(),
                file_type: file_type.to_string(),
                original_filename: original_filename.to_string(),
                sanitized_filename: safe_name.to_string(),
                mime: "image/jpeg".to_string(),
                original_size: bytes.len(),
                sanitized_size: 0,
                original_sha256: original_sha256.to_string(),
                sanitized_sha256: String::new(),
                elapsed_ms: started.elapsed().as_millis() as u64,
                content_items: collector.content_items,
                sanitisation_items: collector.sanitisation_items,
                remedy_items: collector.remedy_items,
                issue_items: collector.issue_items,
                archive_members: Vec::new(),
            },
            None,
        );
    }

    let (outcome, final_bytes, sanitized_sha256) = if collector.modified {
        let sha = sha256_hex(&out);
        (CdrOutcome::Sanitised, out, sha)
    } else {
        (
            CdrOutcome::Clean,
            bytes.to_vec(),
            original_sha256.to_string(),
        )
    };

    let report = CdrAnalysisReport {
        outcome,
        policy_name: policy.name.clone(),
        engine: "image-cdr".to_string(),
        file_type: file_type.to_string(),
        original_filename: original_filename.to_string(),
        sanitized_filename: safe_name.to_string(),
        mime: "image/jpeg".to_string(),
        original_size: bytes.len(),
        sanitized_size: final_bytes.len(),
        original_sha256: original_sha256.to_string(),
        sanitized_sha256,
        elapsed_ms: started.elapsed().as_millis() as u64,
        content_items: collector.content_items,
        sanitisation_items: collector.sanitisation_items,
        remedy_items: collector.remedy_items,
        issue_items: collector.issue_items,
        archive_members: Vec::new(),
    };
    (report, Some(final_bytes))
}

#[allow(clippy::too_many_arguments)]
fn protect_png(
    bytes: &[u8],
    file_type: &str,
    original_filename: &str,
    safe_name: &str,
    original_sha256: &str,
    policy: &CdrPolicy,
    started: Instant,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    let mut collector = ReportCollector::new();
    let mut out = Vec::with_capacity(bytes.len());

    if bytes.len() < 8 || &bytes[..8] != PNG_SIG {
        collector.disallowed = true;
        collector.issue_items.push(make_item(
            "IMG-CORRUPT",
            "image.structure",
            "png/header",
            "Invalid PNG signature",
            "high",
            "disallowed",
        ));
        return (
            CdrAnalysisReport {
                outcome: CdrOutcome::Disallowed,
                policy_name: policy.name.clone(),
                engine: "image-cdr".to_string(),
                file_type: file_type.to_string(),
                original_filename: original_filename.to_string(),
                sanitized_filename: safe_name.to_string(),
                mime: "image/png".to_string(),
                original_size: bytes.len(),
                sanitized_size: 0,
                original_sha256: original_sha256.to_string(),
                sanitized_sha256: String::new(),
                elapsed_ms: started.elapsed().as_millis() as u64,
                content_items: collector.content_items,
                sanitisation_items: collector.sanitisation_items,
                remedy_items: collector.remedy_items,
                issue_items: collector.issue_items,
                archive_members: Vec::new(),
            },
            None,
        );
    }

    out.extend_from_slice(PNG_SIG);
    let mut pos = 8usize;
    let mut saw_ihdr = false;
    let mut saw_iend = false;

    while pos < bytes.len() {
        if pos + 12 > bytes.len() {
            collector.disallowed = true;
            collector.issue_items.push(make_item(
                "IMG-CORRUPT",
                "image.structure",
                format!("png/offset:0x{pos:x}"),
                "Truncated PNG chunk header",
                "high",
                "disallowed",
            ));
            break;
        }

        let length =
            u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
                as usize;
        let chunk_type = &bytes[pos + 4..pos + 8];
        let Some(chunk_end) = pos.checked_add(12).and_then(|v| v.checked_add(length)) else {
            collector.disallowed = true;
            collector.issue_items.push(make_item(
                "IMG-CORRUPT",
                "image.structure",
                format!("png/offset:0x{pos:x}"),
                "PNG chunk length overflow",
                "high",
                "disallowed",
            ));
            break;
        };
        if chunk_end > bytes.len() {
            collector.disallowed = true;
            collector.issue_items.push(make_item(
                "IMG-CORRUPT",
                "image.structure",
                format!("png/offset:0x{pos:x}"),
                format!("Truncated PNG chunk payload (declared {length} bytes)"),
                "high",
                "disallowed",
            ));
            break;
        }

        let raw_chunk = &bytes[pos..chunk_end];
        let chunk_data = &bytes[pos + 8..pos + 8 + length];
        pos = chunk_end;

        let is_preserved = matches!(
            chunk_type,
            b"IHDR" | b"PLTE" | b"IDAT" | b"IEND" | b"tRNS" | b"gAMA" | b"cHRM" | b"sRGB" | b"pHYs"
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
                collector.content_items.push(make_item(
                    "IMG-PNG-IHDR",
                    "image.structure",
                    "png/IHDR",
                    format!("Preserved PNG image header ({width}x{height})"),
                    "low",
                    "inspected",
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

    if (!saw_ihdr || !saw_iend) && !collector.disallowed {
        collector.disallowed = true;
        collector.issue_items.push(make_item(
            "IMG-CORRUPT",
            "image.structure",
            "png/structure",
            "Malformed PNG: missing required IHDR or IEND chunk",
            "high",
            "disallowed",
        ));
    }

    if collector.disallowed {
        return (
            CdrAnalysisReport {
                outcome: CdrOutcome::Disallowed,
                policy_name: policy.name.clone(),
                engine: "image-cdr".to_string(),
                file_type: file_type.to_string(),
                original_filename: original_filename.to_string(),
                sanitized_filename: safe_name.to_string(),
                mime: "image/png".to_string(),
                original_size: bytes.len(),
                sanitized_size: 0,
                original_sha256: original_sha256.to_string(),
                sanitized_sha256: String::new(),
                elapsed_ms: started.elapsed().as_millis() as u64,
                content_items: collector.content_items,
                sanitisation_items: collector.sanitisation_items,
                remedy_items: collector.remedy_items,
                issue_items: collector.issue_items,
                archive_members: Vec::new(),
            },
            None,
        );
    }

    let (outcome, final_bytes, sanitized_sha256) = if collector.modified {
        let sha = sha256_hex(&out);
        (CdrOutcome::Sanitised, out, sha)
    } else {
        (
            CdrOutcome::Clean,
            bytes.to_vec(),
            original_sha256.to_string(),
        )
    };

    let report = CdrAnalysisReport {
        outcome,
        policy_name: policy.name.clone(),
        engine: "image-cdr".to_string(),
        file_type: file_type.to_string(),
        original_filename: original_filename.to_string(),
        sanitized_filename: safe_name.to_string(),
        mime: "image/png".to_string(),
        original_size: bytes.len(),
        sanitized_size: final_bytes.len(),
        original_sha256: original_sha256.to_string(),
        sanitized_sha256,
        elapsed_ms: started.elapsed().as_millis() as u64,
        content_items: collector.content_items,
        sanitisation_items: collector.sanitisation_items,
        remedy_items: collector.remedy_items,
        issue_items: collector.issue_items,
        archive_members: Vec::new(),
    };
    (report, Some(final_bytes))
}

// ============================================================================
// 5. Pure-Rust Recursive Archive CDR (`archive-cdr`)
// ============================================================================

fn is_executable_member(file_type: &str, member_path: &str) -> bool {
    if file_type.starts_with("executable/") {
        return true;
    }
    let lower = member_path.to_ascii_lowercase();
    const EXEC_EXTS: &[&str] = &[
        ".exe", ".dll", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".hta", ".msi",
        ".pif", ".lnk", ".elf", ".so", ".dylib",
    ];
    EXEC_EXTS.iter().any(|ext| lower.ends_with(ext))
}

fn replace_member_basename(member_path: &str, new_basename: &str) -> String {
    if let Some((dir, _)) = member_path.rsplit_once('/') {
        format!("{dir}/{new_basename}")
    } else {
        new_basename.to_string()
    }
}

#[allow(clippy::too_many_arguments)]
fn protect_archive(
    bytes: &[u8],
    file_type: &str,
    original_filename: &str,
    safe_name: &str,
    original_sha256: &str,
    policy: &CdrPolicy,
    depth: u32,
    started: Instant,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    if !policy.archive.recursive_cdr {
        let report = CdrAnalysisReport {
            outcome: CdrOutcome::Clean,
            policy_name: policy.name.clone(),
            engine: "archive-cdr".to_string(),
            file_type: file_type.to_string(),
            original_filename: original_filename.to_string(),
            sanitized_filename: safe_name.to_string(),
            mime: "application/zip".to_string(),
            original_size: bytes.len(),
            sanitized_size: bytes.len(),
            original_sha256: original_sha256.to_string(),
            sanitized_sha256: original_sha256.to_string(),
            elapsed_ms: started.elapsed().as_millis() as u64,
            content_items: vec![make_item(
                "ARCH-DISABLED",
                "archive.recursive_cdr",
                safe_name,
                "Recursive archive CDR disabled by policy; archive passed through unmodified",
                "low",
                "allowed",
            )],
            sanitisation_items: Vec::new(),
            remedy_items: Vec::new(),
            issue_items: Vec::new(),
            archive_members: Vec::new(),
        };
        return (report, Some(bytes.to_vec()));
    }

    if depth >= policy.archive.max_depth {
        let report = CdrAnalysisReport {
            outcome: CdrOutcome::Disallowed,
            policy_name: policy.name.clone(),
            engine: "archive-cdr".to_string(),
            file_type: file_type.to_string(),
            original_filename: original_filename.to_string(),
            sanitized_filename: safe_name.to_string(),
            mime: "application/zip".to_string(),
            original_size: bytes.len(),
            sanitized_size: 0,
            original_sha256: original_sha256.to_string(),
            sanitized_sha256: String::new(),
            elapsed_ms: started.elapsed().as_millis() as u64,
            content_items: Vec::new(),
            sanitisation_items: Vec::new(),
            remedy_items: Vec::new(),
            issue_items: vec![make_item(
                "ARCH-MAXDEPTH",
                "archive.max_depth",
                safe_name,
                format!(
                    "Nested archive exceeded maximum recursion depth ({depth} >= {})",
                    policy.archive.max_depth
                ),
                "medium",
                "disallowed",
            )],
            archive_members: Vec::new(),
        };
        return (report, None);
    }

    let Ok(mut archive) = ZipArchive::new(Cursor::new(bytes)) else {
        let report = CdrAnalysisReport {
            outcome: CdrOutcome::Disallowed,
            policy_name: policy.name.clone(),
            engine: "archive-cdr".to_string(),
            file_type: file_type.to_string(),
            original_filename: original_filename.to_string(),
            sanitized_filename: safe_name.to_string(),
            mime: "application/zip".to_string(),
            original_size: bytes.len(),
            sanitized_size: 0,
            original_sha256: original_sha256.to_string(),
            sanitized_sha256: String::new(),
            elapsed_ms: started.elapsed().as_millis() as u64,
            content_items: Vec::new(),
            sanitisation_items: Vec::new(),
            remedy_items: Vec::new(),
            issue_items: vec![make_item(
                "ARCH-CORRUPT",
                "archive.structure",
                safe_name,
                "Unable to parse ZIP archive for recursive CDR",
                "high",
                "disallowed",
            )],
            archive_members: Vec::new(),
        };
        return (report, None);
    };

    let mut collector = ReportCollector::new();
    let mut seen_names_lower: BTreeSet<String> = BTreeSet::new();
    let mut rebuilt_entries: Vec<(String, Vec<u8>)> = Vec::new();
    let mut archive_members: Vec<ArchiveMemberReport> = Vec::new();
    let mut total_uncompressed: u64 = 0;
    let mut file_count: usize = 0;

    for i in 0..archive.len() {
        let Ok(mut entry) = archive.by_index(i) else {
            continue;
        };
        let name = entry.name().to_string();

        if entry.is_dir() {
            continue;
        }

        if is_zip_slip_path(&name) {
            collector.modified = true;
            collector.remedy_items.push(make_item(
                "ARCH-ZIPSLIP",
                "archive.structure",
                name,
                "Stripped archive member with path traversal or absolute path",
                "high",
                "remedied",
            ));
            continue;
        }

        let name_lower = name.to_ascii_lowercase();
        if !seen_names_lower.insert(name_lower) {
            collector.modified = true;
            collector.remedy_items.push(make_item(
                "ARCH-DUPENTRY",
                "archive.structure",
                name,
                "Dropped duplicate archive member name",
                "medium",
                "remedied",
            ));
            continue;
        }

        file_count += 1;
        if file_count > policy.archive.max_files {
            collector.disallowed = true;
            collector.issue_items.push(make_item(
                "ARCH-MAXFILES",
                "archive.max_files",
                name,
                format!(
                    "Archive exceeded maximum file count ({file_count} > {})",
                    policy.archive.max_files
                ),
                "high",
                "disallowed",
            ));
            break;
        }

        let declared_size = entry.size();
        let compressed_size = entry.compressed_size();
        if declared_size > MAX_OOXML_ENTRY_BYTES
            || (compressed_size > 0
                && declared_size > 1_048_576
                && (declared_size as f64 / compressed_size as f64) > MAX_OOXML_COMPRESSION_RATIO)
            || total_uncompressed.saturating_add(declared_size) > MAX_OOXML_UNCOMPRESSED_BYTES
        {
            collector.disallowed = true;
            collector.issue_items.push(make_item(
                "ARCH-ZIPBOMB",
                "archive.structure",
                name,
                "Aborted recursive archive CDR: ZIP bomb / expansion limit exceeded",
                "high",
                "disallowed",
            ));
            break;
        }

        let mut member_bytes = Vec::new();
        let read_limit = MAX_OOXML_ENTRY_BYTES + 1;
        if entry
            .by_ref()
            .take(read_limit)
            .read_to_end(&mut member_bytes)
            .is_err()
        {
            continue;
        }
        if (member_bytes.len() as u64) > MAX_OOXML_ENTRY_BYTES
            || total_uncompressed.saturating_add(member_bytes.len() as u64)
                > MAX_OOXML_UNCOMPRESSED_BYTES
        {
            collector.disallowed = true;
            collector.issue_items.push(make_item(
                "ARCH-ZIPBOMB",
                "archive.structure",
                name,
                "Aborted recursive archive CDR: uncompressed stream limit exceeded",
                "high",
                "disallowed",
            ));
            break;
        }
        total_uncompressed = total_uncompressed.saturating_add(member_bytes.len() as u64);

        let ident = identify_bytes_with_name(&member_bytes, Some(&name));

        if is_executable_member(&ident.file_type, &name) {
            match policy.archive.strip_executables {
                PolicyAction::Sanitise => {
                    collector.modified = true;
                    collector.sanitisation_items.push(make_item(
                        "ARCH-EXEC",
                        "archive.strip_executables",
                        &name,
                        format!(
                            "Stripped executable archive member '{}' ({})",
                            name, ident.file_type
                        ),
                        "high",
                        "sanitised",
                    ));
                    archive_members.push(ArchiveMemberReport {
                        path: name,
                        file_type: ident.file_type,
                        engine: "archive-cdr".to_string(),
                        outcome: CdrOutcome::Sanitised,
                        sanitised_count: 1,
                        issue_count: 0,
                    });
                    continue;
                }
                PolicyAction::Disallow => {
                    collector.issue_items.push(make_item(
                        "ARCH-EXEC",
                        "archive.strip_executables",
                        &name,
                        format!(
                            "Disallowed executable archive member '{}' ({})",
                            name, ident.file_type
                        ),
                        "high",
                        "disallowed",
                    ));
                    archive_members.push(ArchiveMemberReport {
                        path: name.clone(),
                        file_type: ident.file_type,
                        engine: "archive-cdr".to_string(),
                        outcome: CdrOutcome::Disallowed,
                        sanitised_count: 0,
                        issue_count: 1,
                    });
                    match policy.archive.on_disallowed_member {
                        PolicyAction::Disallow => {
                            collector.disallowed = true;
                        }
                        PolicyAction::Sanitise => {
                            collector.modified = true;
                            collector.sanitisation_items.push(make_item(
                                "ARCH-MEMBER-DROPPED",
                                "archive.on_disallowed_member",
                                &name,
                                format!("Dropped disallowed executable member '{name}'"),
                                "high",
                                "sanitised",
                            ));
                        }
                        PolicyAction::Allow => {
                            rebuilt_entries.push((name, member_bytes));
                        }
                    }
                    continue;
                }
                PolicyAction::Allow => {
                    collector.content_items.push(make_item(
                        "ARCH-EXEC",
                        "archive.strip_executables",
                        &name,
                        format!(
                            "Allowed executable archive member '{}' ({}) per policy",
                            name, ident.file_type
                        ),
                        "medium",
                        "allowed",
                    ));
                    archive_members.push(ArchiveMemberReport {
                        path: name.clone(),
                        file_type: ident.file_type,
                        engine: "archive-cdr".to_string(),
                        outcome: CdrOutcome::Clean,
                        sanitised_count: 0,
                        issue_count: 0,
                    });
                    rebuilt_entries.push((name, member_bytes));
                    continue;
                }
            }
        }

        let (child_report, child_bytes_opt) =
            protect_bytes_with_depth(&member_bytes, &ident.file_type, &name, policy, depth + 1);

        archive_members.push(ArchiveMemberReport {
            path: name.clone(),
            file_type: ident.file_type.clone(),
            engine: child_report.engine.clone(),
            outcome: child_report.outcome,
            sanitised_count: child_report.sanitisation_items.len(),
            issue_count: child_report.issue_items.len(),
        });

        for nested in child_report.archive_members {
            archive_members.push(ArchiveMemberReport {
                path: format!("{name}/{}", nested.path),
                file_type: nested.file_type,
                engine: nested.engine,
                outcome: nested.outcome,
                sanitised_count: nested.sanitised_count,
                issue_count: nested.issue_count,
            });
        }

        for mut item in child_report.sanitisation_items {
            item.location = format!("{name}::{}", item.location);
            collector.sanitisation_items.push(item);
        }
        for mut item in child_report.remedy_items {
            item.location = format!("{name}::{}", item.location);
            collector.remedy_items.push(item);
        }
        for mut item in child_report.issue_items {
            item.location = format!("{name}::{}", item.location);
            collector.issue_items.push(item);
        }

        match child_report.outcome {
            CdrOutcome::Disallowed => match policy.archive.on_disallowed_member {
                PolicyAction::Disallow => {
                    collector.disallowed = true;
                    collector.issue_items.push(make_item(
                        "ARCH-DISALLOWED",
                        "archive.on_disallowed_member",
                        &name,
                        format!("Archive blocked because member '{name}' was disallowed"),
                        "high",
                        "disallowed",
                    ));
                }
                PolicyAction::Sanitise => {
                    collector.modified = true;
                    collector.sanitisation_items.push(make_item(
                        "ARCH-MEMBER-DROPPED",
                        "archive.on_disallowed_member",
                        &name,
                        format!("Dropped disallowed member '{name}' and kept remaining archive"),
                        "high",
                        "sanitised",
                    ));
                }
                PolicyAction::Allow => {
                    collector.content_items.push(make_item(
                        "ARCH-MEMBER-ALLOWED",
                        "archive.on_disallowed_member",
                        &name,
                        format!("Retained disallowed member '{name}' unmodified per policy"),
                        "medium",
                        "allowed",
                    ));
                    rebuilt_entries.push((name, member_bytes));
                }
            },
            CdrOutcome::Sanitised => {
                collector.modified = true;
                let updated_path = replace_member_basename(&name, &child_report.sanitized_filename);
                let out_member = child_bytes_opt.unwrap_or(member_bytes);
                rebuilt_entries.push((updated_path, out_member));
            }
            CdrOutcome::Clean | CdrOutcome::Unsupported => {
                rebuilt_entries.push((name, member_bytes));
            }
        }
    }

    collector.content_items.push(make_item(
        "ARCH-SUMMARY",
        "archive.structure",
        safe_name,
        format!(
            "Recursively inspected {} archive member(s) at depth {depth}",
            archive_members.len()
        ),
        "low",
        "inspected",
    ));

    if collector.disallowed {
        let report = CdrAnalysisReport {
            outcome: CdrOutcome::Disallowed,
            policy_name: policy.name.clone(),
            engine: "archive-cdr".to_string(),
            file_type: file_type.to_string(),
            original_filename: original_filename.to_string(),
            sanitized_filename: safe_name.to_string(),
            mime: "application/zip".to_string(),
            original_size: bytes.len(),
            sanitized_size: 0,
            original_sha256: original_sha256.to_string(),
            sanitized_sha256: String::new(),
            elapsed_ms: started.elapsed().as_millis() as u64,
            content_items: collector.content_items,
            sanitisation_items: collector.sanitisation_items,
            remedy_items: collector.remedy_items,
            issue_items: collector.issue_items,
            archive_members,
        };
        return (report, None);
    }

    if !collector.modified {
        let report = CdrAnalysisReport {
            outcome: CdrOutcome::Clean,
            policy_name: policy.name.clone(),
            engine: "archive-cdr".to_string(),
            file_type: file_type.to_string(),
            original_filename: original_filename.to_string(),
            sanitized_filename: safe_name.to_string(),
            mime: "application/zip".to_string(),
            original_size: bytes.len(),
            sanitized_size: bytes.len(),
            original_sha256: original_sha256.to_string(),
            sanitized_sha256: original_sha256.to_string(),
            elapsed_ms: started.elapsed().as_millis() as u64,
            content_items: collector.content_items,
            sanitisation_items: collector.sanitisation_items,
            remedy_items: collector.remedy_items,
            issue_items: collector.issue_items,
            archive_members,
        };
        return (report, Some(bytes.to_vec()));
    }

    // Repack clean reconstructed ZIP container
    let mut out_cursor = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut out_cursor);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for (member_path, data) in &rebuilt_entries {
            if zw.start_file(member_path, opts).is_ok() {
                let _ = zw.write_all(data);
            }
        }
        let _ = zw.finish();
    }
    let out_zip = out_cursor.into_inner();
    let sanitized_sha256 = sha256_hex(&out_zip);

    let report = CdrAnalysisReport {
        outcome: CdrOutcome::Sanitised,
        policy_name: policy.name.clone(),
        engine: "archive-cdr".to_string(),
        file_type: file_type.to_string(),
        original_filename: original_filename.to_string(),
        sanitized_filename: safe_name.to_string(),
        mime: "application/zip".to_string(),
        original_size: bytes.len(),
        sanitized_size: out_zip.len(),
        original_sha256: original_sha256.to_string(),
        sanitized_sha256,
        elapsed_ms: started.elapsed().as_millis() as u64,
        content_items: collector.content_items,
        sanitisation_items: collector.sanitisation_items,
        remedy_items: collector.remedy_items,
        issue_items: collector.issue_items,
        archive_members,
    };
    (report, Some(out_zip))
}

// ============================================================================
// 6. CdrSanitizerService (GantryService impl)
// ============================================================================

/// Post-stage Content Disarm & Reconstruction (CDR) service.
///
/// Strips active content across OOXML, PDF, HTML, SVG, JPEG/PNG images, and recursive ZIP archives,
/// attaching the clean reconstructed file as a supplementary artifact.
#[derive(Debug, Default, Clone)]
pub struct CdrSanitizerService;

impl CdrSanitizerService {
    pub fn new() -> Self {
        Self
    }
}

#[derive(Debug, Serialize)]
struct DisarmedTableRow<'a> {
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
            "Pure-Rust Content Disarm & Reconstruction (CDR) sanitizer for OOXML, PDF, HTML, SVG, JPEG/PNG images, and recursive ZIP archives.",
            "Sanitization",
            ServiceStage::Post,
            "document/office/.*|document/pdf|code/html|image/svg.*|image/jpeg|image/png|archive/zip",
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

        let policy = match req
            .service_params
            .get("policy")
            .and_then(|v| v.as_str())
            .map(|s| s.to_ascii_lowercase())
            .as_deref()
        {
            Some("strict") => CdrPolicy::preset_strict(),
            Some("permissive") => CdrPolicy::preset_permissive(),
            _ => CdrPolicy::preset_default(),
        };

        let (analysis, out_bytes) = protect_bytes(
            &req.file_bytes,
            &req.file_info.file_type,
            &req.file_name,
            &policy,
        );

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
                code: &el.code,
                severity: &el.risk_level,
                location: &el.location,
                description: &el.description,
            })
            .collect();

        let mut cdr1_sigs: BTreeMap<String, u32> = BTreeMap::new();
        let mut cdr2_sigs: BTreeMap<String, u32> = BTreeMap::new();
        let mut cdr3_sigs: BTreeMap<String, u32> = BTreeMap::new();

        for item in &all_items {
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
                | "SVG-XXE"
                | "SVG-FOREIGNOBJECT"
                | "CDR-PIXEL"
                | "IMG-TRAILING"
                | "IMG-CORRUPT"
                | "ARCH-EXEC"
                | "ARCH-ZIPSLIP"
                | "ARCH-ZIPBOMB"
                | "ARCH-DISALLOWED"
                | "ARCH-MEMBER-DROPPED" => {
                    *cdr1_sigs.entry(item.code.clone()).or_insert(0) += 1;
                }
                "OOXML-EXTREL" | "OOXML-EXTLINK" | "OOXML-OLE" | "OOXML-CUSTOMXML"
                | "OOXML-REL-STRIP" | "OOXML-CONTENTTYPE" | "OOXML-DUPENTRY" | "OOXML-META"
                | "PDF-EMBEDDED" | "PDF-RICHMEDIA" | "PDF-ACTION" | "PDF-POLYGLOT" | "PDF-URI"
                | "PDF-META" | "HTML-IFRAME" | "HTML-OBJECT" | "HTML-EMBED" | "HTML-APPLET"
                | "IMG-EXIF" | "IMG-COM" | "IMG-METADATA" | "ARCH-DUPENTRY" | "ARCH-MAXDEPTH"
                | "ARCH-MAXFILES" => {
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
