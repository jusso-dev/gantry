use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use async_trait::async_trait;
use gantry_models::{ServiceSpec, ServiceStage};
use regex::Regex;
use serde::{Deserialize, Serialize};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::sdk::{
    heuristic_def, section_heuristic, service_spec, GantryService, ResultBuilder, SectionBuilder,
    ServiceOutput, ServiceRequest,
};

const SERVICE_NAME: &str = "CdrSanitizer";
const SERVICE_VERSION: &str = "0.1.0";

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

/// Result of running Gantry's pure-Rust CDR sanitizer (or optional Dangerzone CLI hook).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdrReport {
    pub supported: bool,
    pub modified: bool,
    pub engine: String, // "ooxml-cdr" | "pdf-cdr" | "html-svg-cdr" | "dangerzone-cli" | "passthrough"
    pub sanitized_filename: String,
    pub mime: String,
    pub original_size: usize,
    pub sanitized_size: usize,
    pub disarmed_items: Vec<DisarmedElement>,
    #[serde(skip_serializing, default)]
    pub sanitized_bytes: Vec<u8>,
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
    "application/octet-stream".to_string()
}

/// Disarm active content in supported document and web formats using pure-Rust structural CDR
/// (OOXML, PDF, HTML, SVG), with an optional `GANTRY_DANGERZONE_CMD` pixel-rendering hook.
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

    let is_svg =
        file_type.starts_with("image/svg") || lower_name.ends_with(".svg") || looks_like_svg(bytes);

    let is_html = file_type == "code/html"
        || lower_name.ends_with(".html")
        || lower_name.ends_with(".htm")
        || (!is_svg && looks_like_html(bytes));

    // Check optional Dangerzone external CLI hook for document types when explicitly configured.
    if (is_ooxml_candidate || is_pdf) && std::env::var_os("GANTRY_DANGERZONE_CMD").is_some() {
        if let Some(dz_report) = try_dangerzone_cli(bytes, &safe_name) {
            return dz_report;
        }
    }

    if is_ooxml_candidate && zip_contains_content_types(bytes) {
        return disarm_ooxml(bytes, &safe_name);
    }

    if is_pdf {
        return disarm_pdf(bytes, &safe_name);
    }

    if is_svg {
        return disarm_html_svg(bytes, &safe_name, true);
    }

    if is_html {
        return disarm_html_svg(bytes, &safe_name, false);
    }

    CdrReport {
        supported: false,
        modified: false,
        engine: "passthrough".to_string(),
        sanitized_filename: safe_name,
        mime: default_mime_for_type(file_type, filename),
        original_size: bytes.len(),
        sanitized_size: bytes.len(),
        disarmed_items: Vec::new(),
        sanitized_bytes: bytes.to_vec(),
    }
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

// ============================================================================
// 1. OOXML Structural CDR (DocBleach-inspired pure-Rust ZIP rewriter)
// ============================================================================

struct OoxmlPatterns {
    rel_tag: Regex,
    override_tag: Regex,
    dde_or_ext_block: Regex,
    dde_or_ext_self: Regex,
    attached_template: Regex,
    ole_or_control_block: Regex,
    ole_or_control_self: Regex,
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
        dde_or_ext_block: Regex::new(
            r#"(?is)<(?:[a-z0-9_]+:)?(?:ddeLink|externalLink|externalReferences)\b[^>]*>[\s\S]*?</(?:[a-z0-9_]+:)?(?:ddeLink|externalLink|externalReferences)\s*>"#,
        )
        .unwrap(),
        dde_or_ext_self: Regex::new(
            r#"(?is)<(?:[a-z0-9_]+:)?(?:ddeLink|externalLink|externalReference)\b[^>]*/>"#,
        )
        .unwrap(),
        attached_template: Regex::new(
            r#"(?is)<(?:[a-z0-9_]+:)?attachedTemplate\b[^>]*(?:/>|>[\s\S]*?</(?:[a-z0-9_]+:)?attachedTemplate\s*>)"#,
        )
        .unwrap(),
        ole_or_control_block: Regex::new(
            r#"(?is)<(?:[a-z0-9_]+:)?(?:OLEObject|oleObj|oleObject|control)\b[^>]*>[\s\S]*?</(?:[a-z0-9_]+:)?(?:OLEObject|oleObj|oleObject|control)\s*>"#,
        )
        .unwrap(),
        ole_or_control_self: Regex::new(
            r#"(?is)<(?:[a-z0-9_]+:)?(?:OLEObject|oleObj|oleObject|control)\b[^>]*/>"#,
        )
        .unwrap(),
        word_instr_text: Regex::new(
            r#"(?is)(<w:instrText\b[^>]*>)([\s\S]*?)(</w:instrText\s*>)"#,
        )
        .unwrap(),
        word_fld_simple: Regex::new(
            r#"(?is)<w:fldSimple\b[^>]*w:instr\s*=\s*["'][^"']*(?:DDEAUTO|DDE|INCLUDEPICTURE|INCLUDETEXT|IMPORT|MACROBUTTON)[^"']*["'][^>]*(?:/>|>[\s\S]*?</w:fldSimple\s*>)"#,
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

fn classify_removed_ooxml_part(
    path_lower: &str,
    data: &[u8],
) -> Option<(&'static str, &'static str, &'static str)> {
    let fname = path_lower.rsplit('/').next().unwrap_or(path_lower);

    if fname == "vbaproject.bin"
        || fname == "vbadata.xml"
        || fname == "vbaprojectsignature.bin"
        || path_lower.contains("/vbaproject")
    {
        return Some((
            "OOXML-VBA",
            "high",
            "Removed embedded VBA macro project part",
        ));
    }

    if path_lower.contains("/activex/") || path_lower.starts_with("activex/") {
        return Some(("OOXML-ACTIVEX", "high", "Removed ActiveX control part"));
    }

    if path_lower.contains("/embeddings/")
        || path_lower.starts_with("embeddings/")
        || fname.starts_with("oleobject")
    {
        return Some(("OOXML-OLE", "high", "Removed embedded OLE object / package"));
    }

    if path_lower.starts_with("xl/macrosheets/")
        || path_lower.contains("/macrosheets/")
        || path_lower.starts_with("xl/dialogsheets/")
        || path_lower.contains("/dialogsheets/")
    {
        return Some((
            "OOXML-XLM",
            "high",
            "Removed Excel 4.0 XLM macro or dialog sheet",
        ));
    }

    if path_lower.starts_with("xl/externallinks/")
        || path_lower == "xl/connections.xml"
        || path_lower.starts_with("xl/querytables/")
    {
        return Some((
            "OOXML-EXTLINK",
            "medium",
            "Removed external data connection or external link part",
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
                "OOXML-CUSTOMXML",
                "medium",
                "Removed customXml part containing external payload or DataMashup",
            ));
        }
    }

    None
}

fn rewrite_ooxml_rels(
    path: &str,
    xml: &str,
    removed_parts_lower: &BTreeSet<String>,
    items: &mut Vec<DisarmedElement>,
) -> (String, bool) {
    let pat = ooxml_patterns();
    let mut modified = false;

    let rewritten = pat
        .rel_tag
        .replace_all(xml, |caps: &regex::Captures<'_>| {
            let tag = caps.get(0).map(|m| m.as_str()).unwrap_or("");
            let lower = tag.to_ascii_lowercase();

            if lower.contains("targetmode=\"external\"") || lower.contains("targetmode='external'") {
                modified = true;
                let target_hint = extract_xml_attr(tag, "Target").unwrap_or_default();
                items.push(DisarmedElement {
                    code: "OOXML-EXTREL".to_string(),
                    location: path.to_string(),
                    description: if target_hint.is_empty() {
                        "Stripped external relationship (TargetMode=\"External\")".to_string()
                    } else {
                        format!(
                            "Stripped external relationship (TargetMode=\"External\", Target={target_hint})"
                        )
                    },
                    severity: "high".to_string(),
                });
                return String::new();
            }

            let bad_rel = lower.contains("vbaproject")
                || lower.contains("wordvbadata")
                || lower.contains("xlmacrosheet")
                || lower.contains("xlintlmacrosheet")
                || lower.contains("xldialogsheet")
                || lower.contains("oleobject")
                || lower.contains("/relationships/control")
                || lower.contains("/relationships/package")
                || lower.contains("/relationships/externallink")
                || lower.contains("/relationships/connections")
                || lower.contains("/relationships/querytable")
                || lower.contains("activex");

            let target_removed = extract_xml_attr(tag, "Target")
                .map(|t| {
                    let t_norm = t.trim_start_matches('/').trim_start_matches("../").to_ascii_lowercase();
                    removed_parts_lower.iter().any(|r| r == &t_norm || r.ends_with(&format!("/{t_norm}")))
                })
                .unwrap_or(false);

            if bad_rel || target_removed {
                modified = true;
                let target_hint = extract_xml_attr(tag, "Target").unwrap_or_default();
                items.push(DisarmedElement {
                    code: "OOXML-REL-STRIP".to_string(),
                    location: path.to_string(),
                    description: format!(
                        "Removed dangerous/dangling OOXML relationship referencing '{}'",
                        if target_hint.is_empty() { "active part" } else { &target_hint }
                    ),
                    severity: "medium".to_string(),
                });
                return String::new();
            }

            tag.to_string()
        })
        .into_owned();

    (rewritten, modified)
}

fn rewrite_ooxml_content_types(
    xml: &str,
    removed_parts_lower: &BTreeSet<String>,
    items: &mut Vec<DisarmedElement>,
) -> (String, bool) {
    let pat = ooxml_patterns();
    let mut modified = false;

    // 1. Remove <Override> entries referencing removed parts or dangerous content types.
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

            let bad_ct = lower.contains("vbaproject")
                || lower.contains("vbadata")
                || lower.contains("activex")
                || lower.contains("oleobject")
                || lower.contains("macrosheet")
                || lower.contains("dialogsheet")
                || lower.contains("externallink")
                || lower.contains("connections+xml");

            if part_removed || bad_ct {
                modified = true;
                let part_name =
                    extract_xml_attr(tag, "PartName").unwrap_or_else(|| "unknown".into());
                items.push(DisarmedElement {
                    code: "OOXML-CONTENTTYPE".to_string(),
                    location: "[Content_Types].xml".to_string(),
                    description: format!(
                        "Dropped Content_Types override for removed part {part_name}"
                    ),
                    severity: "low".to_string(),
                });
                return String::new();
            }

            tag.to_string()
        })
        .into_owned();

    // 2. Downgrade macro-enabled main document ContentTypes to clean OOXML equivalents.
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
    for &(from, to) in replacements {
        if let Some(updated) = replace_ascii_case_insensitive(&out, from, to) {
            out = updated;
            modified = true;
            items.push(DisarmedElement {
                code: "OOXML-CONTENTTYPE".to_string(),
                location: "[Content_Types].xml".to_string(),
                description: format!("Downgraded macro-enabled content type '{from}' to '{to}'"),
                severity: "medium".to_string(),
            });
        }
    }

    (out, modified)
}

fn rewrite_ooxml_xml_part(
    path: &str,
    xml: &str,
    items: &mut Vec<DisarmedElement>,
) -> (String, bool) {
    let pat = ooxml_patterns();
    let mut cur = xml.to_string();
    let mut modified = false;

    if pat.dde_or_ext_block.is_match(&cur) {
        cur = pat.dde_or_ext_block.replace_all(&cur, "").into_owned();
        modified = true;
        items.push(DisarmedElement {
            code: "OOXML-DDE".to_string(),
            location: path.to_string(),
            description: "Stripped <ddeLink> / <externalLink> element block".to_string(),
            severity: "high".to_string(),
        });
    }

    if pat.dde_or_ext_self.is_match(&cur) {
        cur = pat.dde_or_ext_self.replace_all(&cur, "").into_owned();
        modified = true;
        items.push(DisarmedElement {
            code: "OOXML-DDE".to_string(),
            location: path.to_string(),
            description: "Stripped self-closing <ddeLink> / <externalLink> element".to_string(),
            severity: "high".to_string(),
        });
    }

    if pat.attached_template.is_match(&cur) {
        cur = pat.attached_template.replace_all(&cur, "").into_owned();
        modified = true;
        items.push(DisarmedElement {
            code: "OOXML-EXTREL".to_string(),
            location: path.to_string(),
            description: "Stripped <attachedTemplate> remote template reference".to_string(),
            severity: "high".to_string(),
        });
    }

    if pat.ole_or_control_block.is_match(&cur) || pat.ole_or_control_self.is_match(&cur) {
        cur = pat.ole_or_control_block.replace_all(&cur, "").into_owned();
        cur = pat.ole_or_control_self.replace_all(&cur, "").into_owned();
        modified = true;
        items.push(DisarmedElement {
            code: "OOXML-OLE".to_string(),
            location: path.to_string(),
            description: "Stripped embedded OLEObject / ActiveX control XML reference".to_string(),
            severity: "high".to_string(),
        });
    }

    if pat.word_fld_simple.is_match(&cur) {
        cur = pat.word_fld_simple.replace_all(&cur, "").into_owned();
        modified = true;
        items.push(DisarmedElement {
            code: "OOXML-DDE".to_string(),
            location: path.to_string(),
            description: "Removed weaponized Word fldSimple DDE/external field".to_string(),
            severity: "high".to_string(),
        });
    }

    let mut dde_instr_hit = false;
    let next = pat
        .word_instr_text
        .replace_all(&cur, |caps: &regex::Captures<'_>| {
            let open = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            let inner = caps.get(2).map(|m| m.as_str()).unwrap_or("");
            let close = caps.get(3).map(|m| m.as_str()).unwrap_or("");
            let upper = inner.to_ascii_uppercase();
            if upper.contains("DDEAUTO")
                || upper.contains("DDE ")
                || upper.contains("INCLUDEPICTURE")
                || upper.contains("INCLUDETEXT")
                || upper.contains("MACROBUTTON")
            {
                dde_instr_hit = true;
                format!("{open}{close}")
            } else {
                format!("{open}{inner}{close}")
            }
        })
        .into_owned();
    if dde_instr_hit {
        cur = next;
        modified = true;
        items.push(DisarmedElement {
            code: "OOXML-DDE".to_string(),
            location: path.to_string(),
            description: "Cleared dangerous Word DDE / INCLUDEPICTURE field instruction"
                .to_string(),
            severity: "high".to_string(),
        });
    }

    if path.to_ascii_lowercase().contains("xl/worksheets/") {
        let mut formula_hit = false;
        let next_f = pat
            .excel_formula
            .replace_all(&cur, |caps: &regex::Captures<'_>| {
                let open = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                let inner = caps.get(2).map(|m| m.as_str()).unwrap_or("");
                let close = caps.get(3).map(|m| m.as_str()).unwrap_or("");
                let upper = inner.to_ascii_uppercase();
                if inner.contains('|')
                    || upper.contains("WEBSERVICE(")
                    || upper.contains("CALL(")
                    || upper.contains("REGISTER.ID(")
                    || upper.contains("EXEC(")
                    || upper.contains("CMD.EXE")
                {
                    formula_hit = true;
                    format!("{open}{close}")
                } else {
                    format!("{open}{inner}{close}")
                }
            })
            .into_owned();
        if formula_hit {
            cur = next_f;
            modified = true;
            items.push(DisarmedElement {
                code: "OOXML-DDE".to_string(),
                location: path.to_string(),
                description: "Neutralized dangerous Excel DDE / external formula".to_string(),
                severity: "high".to_string(),
            });
        }
    }

    (cur, modified)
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
    for &(from_ext, to_ext, mime) in renames {
        if lower.ends_with(from_ext) {
            let stem = &filename[..filename.len() - from_ext.len()];
            return (format!("{stem}{to_ext}"), mime.to_string(), true);
        }
    }

    let mime = if has_word || lower.ends_with(".docx") {
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    } else if has_xl || lower.ends_with(".xlsx") {
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    } else if has_ppt || lower.ends_with(".pptx") {
        "application/vnd.openxmlformats-officedocument.presentationml.presentation"
    } else {
        "application/zip"
    };
    (filename.to_string(), mime.to_string(), false)
}

fn disarm_ooxml(bytes: &[u8], filename: &str) -> CdrReport {
    let Ok(mut archive) = ZipArchive::new(Cursor::new(bytes)) else {
        return CdrReport {
            supported: false,
            modified: false,
            engine: "passthrough".to_string(),
            sanitized_filename: filename.to_string(),
            mime: "application/octet-stream".to_string(),
            original_size: bytes.len(),
            sanitized_size: bytes.len(),
            disarmed_items: Vec::new(),
            sanitized_bytes: bytes.to_vec(),
        };
    };

    if archive.len() > MAX_OOXML_ENTRIES {
        return CdrReport {
            supported: true,
            modified: false,
            engine: "ooxml-cdr".to_string(),
            sanitized_filename: filename.to_string(),
            mime: default_mime_for_type("document/office/unknown", filename),
            original_size: bytes.len(),
            sanitized_size: bytes.len(),
            disarmed_items: vec![DisarmedElement {
                code: "OOXML-ZIPBOMB".to_string(),
                location: filename.to_string(),
                description: format!(
                    "Rejected OOXML archive exceeding entry count limit ({} > {MAX_OOXML_ENTRIES})",
                    archive.len()
                ),
                severity: "high".to_string(),
            }],
            sanitized_bytes: bytes.to_vec(),
        };
    }

    let mut items = Vec::new();
    let mut removed_parts_lower: BTreeSet<String> = BTreeSet::new();
    let mut seen_names_lower: BTreeSet<String> = BTreeSet::new();
    let mut kept_entries: Vec<(String, Vec<u8>)> = Vec::new();
    let mut total_uncompressed: u64 = 0;
    let mut modified = false;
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
            modified = true;
            items.push(DisarmedElement {
                code: "OOXML-ZIPSLIP".to_string(),
                location: name,
                description: "Stripped ZIP entry with path traversal or absolute path".to_string(),
                severity: "high".to_string(),
            });
            continue;
        }

        let name_lower = name.to_ascii_lowercase();
        if !seen_names_lower.insert(name_lower.clone()) {
            modified = true;
            items.push(DisarmedElement {
                code: "OOXML-DUPENTRY".to_string(),
                location: name,
                description: "Dropped duplicate ZIP entry name".to_string(),
                severity: "medium".to_string(),
            });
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
            return CdrReport {
                supported: true,
                modified: false,
                engine: "ooxml-cdr".to_string(),
                sanitized_filename: filename.to_string(),
                mime: default_mime_for_type("document/office/unknown", filename),
                original_size: bytes.len(),
                sanitized_size: bytes.len(),
                disarmed_items: vec![DisarmedElement {
                    code: "OOXML-ZIPBOMB".to_string(),
                    location: name,
                    description:
                        "Aborted OOXML reconstruction: ZIP bomb / expansion limit exceeded"
                            .to_string(),
                    severity: "high".to_string(),
                }],
                sanitized_bytes: bytes.to_vec(),
            };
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
            return CdrReport {
                supported: true,
                modified: false,
                engine: "ooxml-cdr".to_string(),
                sanitized_filename: filename.to_string(),
                mime: default_mime_for_type("document/office/unknown", filename),
                original_size: bytes.len(),
                sanitized_size: bytes.len(),
                disarmed_items: vec![DisarmedElement {
                    code: "OOXML-ZIPBOMB".to_string(),
                    location: name,
                    description: "Aborted OOXML reconstruction: uncompressed stream limit exceeded"
                        .to_string(),
                    severity: "high".to_string(),
                }],
                sanitized_bytes: bytes.to_vec(),
            };
        }
        total_uncompressed = total_uncompressed.saturating_add(buf.len() as u64);

        if name_lower.starts_with("word/") {
            has_word = true;
        } else if name_lower.starts_with("xl/") {
            has_xl = true;
        } else if name_lower.starts_with("ppt/") {
            has_ppt = true;
        }

        if let Some((code, sev, desc)) = classify_removed_ooxml_part(&name_lower, &buf) {
            modified = true;
            removed_parts_lower.insert(name_lower);
            items.push(DisarmedElement {
                code: code.to_string(),
                location: name,
                description: desc.to_string(),
                severity: sev.to_string(),
            });
            continue;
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
                rewrite_ooxml_content_types(&text, &removed_parts_lower, &mut items);
            if changed {
                modified = true;
                final_entries.push((name, rewritten.into_bytes()));
            } else {
                final_entries.push((name, data));
            }
        } else if lower.ends_with(".rels") {
            let text = String::from_utf8_lossy(&data);
            let (rewritten, changed) =
                rewrite_ooxml_rels(&name, &text, &removed_parts_lower, &mut items);
            if changed {
                modified = true;
                final_entries.push((name, rewritten.into_bytes()));
            } else {
                final_entries.push((name, data));
            }
        } else if lower.ends_with(".xml") {
            let text = String::from_utf8_lossy(&data);
            let (rewritten, changed) = rewrite_ooxml_xml_part(&name, &text, &mut items);
            if changed {
                modified = true;
                final_entries.push((name, rewritten.into_bytes()));
            } else {
                final_entries.push((name, data));
            }
        } else {
            final_entries.push((name, data));
        }
    }

    let (sanitized_filename, mime, renamed) =
        clean_ooxml_filename_and_mime(filename, has_word, has_xl, has_ppt);
    if renamed {
        modified = true;
    }

    if !modified {
        return CdrReport {
            supported: true,
            modified: false,
            engine: "ooxml-cdr".to_string(),
            sanitized_filename,
            mime,
            original_size: bytes.len(),
            sanitized_size: bytes.len(),
            disarmed_items: items,
            sanitized_bytes: bytes.to_vec(),
        };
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

    CdrReport {
        supported: true,
        modified: true,
        engine: "ooxml-cdr".to_string(),
        sanitized_filename,
        mime,
        original_size: bytes.len(),
        sanitized_size: out_bytes.len(),
        disarmed_items: items,
        sanitized_bytes: out_bytes,
    }
}

// ============================================================================
// 2. PDF Structural CDR (Binary-safe #XX normalization + active token removal + verify)
// ============================================================================

const DANGEROUS_PDF_NAMES: &[(&str, &str, &str)] = &[
    ("JavaScript", "PDF-JS", "JavaScript action or dictionary"),
    ("JS", "PDF-JS", "Embedded JavaScript payload"),
    (
        "OpenAction",
        "PDF-OPENACTION",
        "Automatic OpenAction trigger",
    ),
    ("AA", "PDF-AA", "Additional-Actions automatic trigger"),
    (
        "Launch",
        "PDF-LAUNCH",
        "External command / application Launch action",
    ),
    (
        "RichMedia",
        "PDF-RICHMEDIA",
        "RichMedia / Flash embedded annotation",
    ),
    ("EmbeddedFile", "PDF-EMBEDDED", "Embedded file stream"),
    ("EmbeddedFiles", "PDF-EMBEDDED", "Embedded files name tree"),
    (
        "SubmitForm",
        "PDF-ACTION",
        "Remote SubmitForm exfiltration action",
    ),
    ("GoToR", "PDF-ACTION", "Remote GoToR cross-document action"),
    ("ImportData", "PDF-ACTION", "External ImportData action"),
    ("XFA", "PDF-XFA", "Dynamic XFA XML form script"),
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

fn match_dangerous_pdf_name(decoded: &[u8]) -> Option<(&'static str, &'static str, &'static str)> {
    for &(name, code, desc) in DANGEROUS_PDF_NAMES {
        if decoded == name.as_bytes() {
            return Some((name, code, desc));
        }
    }
    None
}

/// Split raw PDF bytes into `(is_stream, slice)` segments so binary stream contents
/// (`stream\r?\n ... endstream`) are preserved verbatim without corrupting Flate/image data.
fn split_pdf_segments(data: &[u8]) -> Vec<(bool, &[u8])> {
    let mut segments = Vec::new();
    let mut pos = 0usize;

    while pos < data.len() {
        // Find next `stream` keyword preceded by whitespace/delimiter and followed by \n or \r\n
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

        // Find matching `endstream`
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
fn normalize_pdf_hex_names(seg: &[u8], items: &mut Vec<DisarmedElement>) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(seg.len());
    let mut modified = false;
    let mut i = 0;

    while i < seg.len() {
        if seg[i] == b'%' {
            // Copy comment through end of line untouched
            while i < seg.len() && seg[i] != b'\n' && seg[i] != b'\r' {
                out.push(seg[i]);
                i += 1;
            }
            continue;
        }
        if seg[i] == b'(' {
            // Copy literal string untouched (respecting escapes & balanced parens)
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
            if had_hex && match_dangerous_pdf_name(&decoded).is_some() {
                modified = true;
                let raw_s = String::from_utf8_lossy(raw_name);
                let dec_s = String::from_utf8_lossy(&decoded);
                items.push(DisarmedElement {
                    code: "PDF-HEXNAME".to_string(),
                    location: "pdf/name".to_string(),
                    description: format!("Normalized hex-obfuscated PDF name /{raw_s} -> /{dec_s}"),
                    severity: "high".to_string(),
                });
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

    // Stop if we hit a closing delimiter of enclosing container
    if (i + 1 < data.len() && &data[i..i + 2] == b">>") || data[i] == b']' {
        return start;
    }

    // Nested dictionary << ... >>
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

    // Hex string <...>
    if data[i] == b'<' {
        let mut p = i + 1;
        while p < data.len() && data[p] != b'>' {
            p += 1;
        }
        return (p + 1).min(data.len());
    }

    // Literal string (...)
    if data[i] == b'(' {
        return skip_pdf_literal_string(data, i);
    }

    // Array [...]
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

    // Name /...
    if data[i] == b'/' {
        let mut p = i + 1;
        while p < data.len() && !is_pdf_whitespace(data[p]) && !is_pdf_delimiter(data[p]) {
            p += 1;
        }
        return p;
    }

    // Scalar or indirect reference `N G R`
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

/// Remove/neutralize dangerous PDF keys and action targets in a non-stream segment.
fn sanitize_pdf_segment(seg: &[u8], items: &mut Vec<DisarmedElement>) -> (Vec<u8>, bool) {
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

            if let Some((canonical, code, desc)) = match_dangerous_pdf_name(&decoded) {
                modified = true;
                let is_action_value =
                    matches!(prev_name.as_deref(), Some(b"S" | b"Subtype" | b"Type"));

                if is_action_value {
                    // Replace action target e.g. `/S /JavaScript` -> `/S /Disarmed`
                    out.extend_from_slice(b"/Disarmed");
                    items.push(DisarmedElement {
                        code: code.to_string(),
                        location: format!("pdf/action/{canonical}"),
                        description: format!("Neutralized /{canonical} action target ({desc})"),
                        severity: "high".to_string(),
                    });
                    prev_name = Some(b"Disarmed".to_vec());
                    i = j;
                } else {
                    // Dictionary key (e.g. `/OpenAction 2 0 R`, `/JS (alert(1))`, `/JavaScript << ... >>`):
                    // remove the key and its associated PDF value cleanly.
                    let val_end = skip_pdf_value(seg, j);
                    items.push(DisarmedElement {
                        code: code.to_string(),
                        location: format!("pdf/key/{canonical}"),
                        description: format!("Removed /{canonical} entry ({desc})"),
                        severity: "high".to_string(),
                    });
                    // Keep a separating space so adjacent tokens never merge.
                    if !out.last().copied().map(is_pdf_whitespace).unwrap_or(true) {
                        out.push(b' ');
                    }
                    prev_name = None;
                    i = val_end;
                }
                continue;
            }

            out.extend_from_slice(&seg[i..j]);
            prev_name = Some(decoded);
            i = j;
            continue;
        }

        if !is_pdf_whitespace(seg[i]) {
            // Track non-name tokens so `prev_name` only reflects an immediately preceding PDF Name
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

/// Verification pass confirming zero active PDF tokens remain in non-stream syntax.
fn find_remaining_pdf_active_tokens(data: &[u8]) -> Vec<String> {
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
                if let Some((canonical, _, _)) = match_dangerous_pdf_name(&decoded) {
                    found.push(format!("/{canonical}"));
                }
                i = j;
                continue;
            }
            i += 1;
        }
    }
    found
}

fn disarm_pdf(bytes: &[u8], filename: &str) -> CdrReport {
    let mut items = Vec::new();
    let mut modified = false;

    let working = if let Some(offset) = find_pdf_header(bytes) {
        if offset > 0 {
            modified = true;
            items.push(DisarmedElement {
                code: "PDF-POLYGLOT".to_string(),
                location: "pdf/header".to_string(),
                description: format!(
                    "Stripped {offset} leading polyglot bytes before %PDF- header"
                ),
                severity: "medium".to_string(),
            });
            &bytes[offset..]
        } else {
            bytes
        }
    } else {
        bytes
    };

    // Pass 1: Normalize hex-escaped names + neutralize active keys/actions in non-stream segments
    let mut rebuilt = Vec::with_capacity(working.len());
    for (is_stream, seg) in split_pdf_segments(working) {
        if is_stream {
            rebuilt.extend_from_slice(seg);
        } else {
            let (norm, norm_mod) = normalize_pdf_hex_names(seg, &mut items);
            if norm_mod {
                modified = true;
            }
            let (clean, clean_mod) = sanitize_pdf_segment(&norm, &mut items);
            if clean_mod {
                modified = true;
            }
            rebuilt.extend_from_slice(&clean);
        }
    }

    // Verification & fallback sweep pass (up to 3 rounds to guarantee zero surviving active tokens)
    for _ in 0..3 {
        let remaining = find_remaining_pdf_active_tokens(&rebuilt);
        if remaining.is_empty() {
            break;
        }
        let mut next = Vec::with_capacity(rebuilt.len());
        for (is_stream, seg) in split_pdf_segments(&rebuilt) {
            if is_stream {
                next.extend_from_slice(seg);
            } else {
                let (clean, clean_mod) = sanitize_pdf_segment(seg, &mut items);
                if clean_mod {
                    modified = true;
                }
                next.extend_from_slice(&clean);
            }
        }
        rebuilt = next;
    }

    debug_assert!(
        find_remaining_pdf_active_tokens(&rebuilt).is_empty(),
        "PDF CDR verification pass must leave zero active tokens"
    );

    let sanitized_bytes = if modified { rebuilt } else { bytes.to_vec() };
    let sanitized_size = sanitized_bytes.len();

    CdrReport {
        supported: true,
        modified,
        engine: "pdf-cdr".to_string(),
        sanitized_filename: filename.to_string(),
        mime: "application/pdf".to_string(),
        original_size: bytes.len(),
        sanitized_size,
        disarmed_items: items,
        sanitized_bytes,
    }
}

// ============================================================================
// 3. HTML / SVG Structural CDR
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
            r#"(?is)(\b(?:href|xlink:href|src|action|formaction|data|poster)\s*=\s*)(?:"\s*(?:javascript|vbscript)\s*:[^"]*"|'\s*(?:javascript|vbscript)\s*:[^']*'|(?:javascript|vbscript)\s*:[^\s>]+)"#,
        )
        .unwrap(),
        dangerous_uri_inline: Regex::new(r#"(?i)\b(?:javascript|vbscript)\s*:"#).unwrap(),
    })
}

fn disarm_html_svg(bytes: &[u8], filename: &str, is_svg: bool) -> CdrReport {
    let pat = html_svg_patterns();
    let original = String::from_utf8_lossy(bytes).into_owned();
    let mut cur = original.clone();
    let mut items = Vec::new();
    let mut modified = false;

    // Multi-pass loop prevents nested-tag reconstruction bypasses (e.g. `<scr<script></script>ipt>`)
    for _ in 0..4 {
        let before = cur.clone();

        if pat.doctype_entity.is_match(&cur) {
            let cnt = pat.doctype_entity.find_iter(&cur).count();
            cur = pat.doctype_entity.replace_all(&cur, "").into_owned();
            modified = true;
            items.push(DisarmedElement {
                code: "SVG-XXE".to_string(),
                location: "<!DOCTYPE>".to_string(),
                description: format!("Stripped {cnt} XML DTD internal subset declaration(s)"),
                severity: "high".to_string(),
            });
        }

        if pat.script_pair.is_match(&cur) || pat.script_unclosed.is_match(&cur) {
            let cnt = pat.script_pair.find_iter(&cur).count()
                + pat.script_unclosed.find_iter(&cur).count();
            cur = pat.script_pair.replace_all(&cur, "").into_owned();
            cur = pat.script_unclosed.replace_all(&cur, "").into_owned();
            modified = true;
            items.push(DisarmedElement {
                code: "HTML-SCRIPT".to_string(),
                location: "<script>".to_string(),
                description: format!("Stripped {cnt} <script> block(s)"),
                severity: "high".to_string(),
            });
        }

        if pat.iframe_pair.is_match(&cur) || pat.iframe_single.is_match(&cur) {
            cur = pat.iframe_pair.replace_all(&cur, "").into_owned();
            cur = pat.iframe_single.replace_all(&cur, "").into_owned();
            modified = true;
            items.push(DisarmedElement {
                code: "HTML-IFRAME".to_string(),
                location: "<iframe>".to_string(),
                description: "Stripped <iframe> active frame element".to_string(),
                severity: "high".to_string(),
            });
        }

        if pat.object_pair.is_match(&cur) || pat.object_single.is_match(&cur) {
            cur = pat.object_pair.replace_all(&cur, "").into_owned();
            cur = pat.object_single.replace_all(&cur, "").into_owned();
            modified = true;
            items.push(DisarmedElement {
                code: "HTML-OBJECT".to_string(),
                location: "<object>".to_string(),
                description: "Stripped <object> embedded plugin element".to_string(),
                severity: "high".to_string(),
            });
        }

        if pat.embed_tag.is_match(&cur) {
            cur = pat.embed_tag.replace_all(&cur, "").into_owned();
            modified = true;
            items.push(DisarmedElement {
                code: "HTML-EMBED".to_string(),
                location: "<embed>".to_string(),
                description: "Stripped <embed> active resource element".to_string(),
                severity: "high".to_string(),
            });
        }

        if pat.applet_pair.is_match(&cur) || pat.applet_single.is_match(&cur) {
            cur = pat.applet_pair.replace_all(&cur, "").into_owned();
            cur = pat.applet_single.replace_all(&cur, "").into_owned();
            modified = true;
            items.push(DisarmedElement {
                code: "HTML-APPLET".to_string(),
                location: "<applet>".to_string(),
                description: "Stripped legacy <applet> executable element".to_string(),
                severity: "high".to_string(),
            });
        }

        if pat.foreign_object_pair.is_match(&cur) || pat.foreign_object_single.is_match(&cur) {
            cur = pat.foreign_object_pair.replace_all(&cur, "").into_owned();
            cur = pat.foreign_object_single.replace_all(&cur, "").into_owned();
            modified = true;
            items.push(DisarmedElement {
                code: "SVG-FOREIGNOBJECT".to_string(),
                location: "<foreignObject>".to_string(),
                description: "Stripped SVG <foreignObject> embedded HTML container".to_string(),
                severity: "high".to_string(),
            });
        }

        if pat.event_handler.is_match(&cur) {
            let cnt = pat.event_handler.find_iter(&cur).count();
            cur = pat.event_handler.replace_all(&cur, "").into_owned();
            modified = true;
            items.push(DisarmedElement {
                code: "HTML-EVENT".to_string(),
                location: "on* attribute".to_string(),
                description: format!("Stripped {cnt} inline DOM event handler attribute(s)"),
                severity: "high".to_string(),
            });
        }

        if pat.dangerous_uri_attr.is_match(&cur) {
            let cnt = pat.dangerous_uri_attr.find_iter(&cur).count();
            cur = pat
                .dangerous_uri_attr
                .replace_all(&cur, "${1}\"#disarmed\"")
                .into_owned();
            modified = true;
            items.push(DisarmedElement {
                code: "HTML-URI".to_string(),
                location: "uri attribute".to_string(),
                description: format!("Neutralized {cnt} javascript:/vbscript: URI attribute(s)"),
                severity: "high".to_string(),
            });
        }

        if pat.dangerous_uri_inline.is_match(&cur) {
            let cnt = pat.dangerous_uri_inline.find_iter(&cur).count();
            cur = pat
                .dangerous_uri_inline
                .replace_all(&cur, "disarmed:")
                .into_owned();
            modified = true;
            items.push(DisarmedElement {
                code: "HTML-URI".to_string(),
                location: "uri".to_string(),
                description: format!(
                    "Neutralized {cnt} remaining javascript:/vbscript: URI reference(s)"
                ),
                severity: "high".to_string(),
            });
        }

        if cur == before {
            break;
        }
    }

    let sanitized_bytes = if modified {
        cur.into_bytes()
    } else {
        bytes.to_vec()
    };
    let sanitized_size = sanitized_bytes.len();

    CdrReport {
        supported: true,
        modified,
        engine: "html-svg-cdr".to_string(),
        sanitized_filename: filename.to_string(),
        mime: if is_svg {
            "image/svg+xml".to_string()
        } else {
            "text/html".to_string()
        },
        original_size: bytes.len(),
        sanitized_size,
        disarmed_items: items,
        sanitized_bytes,
    }
}

// ============================================================================
// 4. CdrSanitizerService (GantryService impl)
// ============================================================================

/// Post-stage Content Disarm & Reconstruction (CDR) service.
///
/// Strips active content (VBA macros, XLM sheets, ActiveX, OLE embeddings, external relationships,
/// DDE links, PDF JavaScript/actions, HTML/SVG scripts and event handlers) and attaches the clean
/// reconstructed document as a supplementary artifact.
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
            "Pure-Rust Content Disarm & Reconstruction (CDR) sanitizer for OOXML, PDF, HTML, and SVG documents.",
            "Sanitization",
            ServiceStage::Post,
            "document/office/.*|document/pdf|code/html|image/svg.*|archive/zip",
            Some("empty|metadata/.*"),
            60,
            false,
            Vec::new(),
            vec![
                heuristic_def(
                    SERVICE_NAME,
                    "CDR-1",
                    "Macro / Active Content Disarmed",
                    "CDR stripped macros, ActiveX, DDE links, auto-execution actions, or active document constructs.",
                    "document/.*",
                    200,
                    Some(200),
                    &["T1204.002"],
                ),
                heuristic_def(
                    SERVICE_NAME,
                    "CDR-2",
                    "External Link / OLE / Embedded Object Disarmed",
                    "CDR stripped external relationships, embedded OLE packages, embedded files, or active frames.",
                    "document/.*",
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

        let report = disarm_bytes(&req.file_bytes, &req.file_info.file_type, &req.file_name);
        if !report.supported || !report.modified {
            return Ok(ServiceOutput::default());
        }

        let mut out = ResultBuilder::new();
        let artifact_name = format!("sanitized_{}", report.sanitized_filename);
        out.add_supplementary(
            artifact_name.clone(),
            report.sanitized_bytes.clone(),
            format!(
                "CDR sanitized copy produced by {} ({} element(s) disarmed)",
                report.engine,
                report.disarmed_items.len()
            ),
        );

        out.add_temp_data("cdr.engine", serde_json::json!(report.engine));
        out.add_temp_data(
            "cdr.disarmed_count",
            serde_json::json!(report.disarmed_items.len()),
        );
        out.add_temp_data("cdr.sanitized_filename", serde_json::json!(artifact_name));

        let rows: Vec<DisarmedTableRow<'_>> = report
            .disarmed_items
            .iter()
            .map(|el| DisarmedTableRow {
                code: &el.code,
                severity: &el.severity,
                location: &el.location,
                description: &el.description,
            })
            .collect();

        let mut cdr1_sigs: BTreeMap<String, u32> = BTreeMap::new();
        let mut cdr2_sigs: BTreeMap<String, u32> = BTreeMap::new();
        let mut cdr3_sigs: BTreeMap<String, u32> = BTreeMap::new();

        for item in &report.disarmed_items {
            match item.code.as_str() {
                "OOXML-VBA" | "OOXML-XLM" | "OOXML-ACTIVEX" | "OOXML-DDE" | "OOXML-ZIPSLIP"
                | "OOXML-ZIPBOMB" | "PDF-OPENACTION" | "PDF-AA" | "PDF-LAUNCH" | "PDF-XFA"
                | "SVG-XXE" | "SVG-FOREIGNOBJECT" | "CDR-PIXEL" => {
                    *cdr1_sigs.entry(item.code.clone()).or_insert(0) += 1;
                }
                "OOXML-EXTREL" | "OOXML-EXTLINK" | "OOXML-OLE" | "OOXML-CUSTOMXML"
                | "OOXML-REL-STRIP" | "OOXML-CONTENTTYPE" | "OOXML-DUPENTRY" | "PDF-EMBEDDED"
                | "PDF-RICHMEDIA" | "PDF-ACTION" | "PDF-POLYGLOT" | "HTML-IFRAME"
                | "HTML-OBJECT" | "HTML-EMBED" | "HTML-APPLET" => {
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
            "CDR Sanitization Report ({} — {} element(s) disarmed)",
            report.engine,
            report.disarmed_items.len()
        ))
        .table(&rows)
        .tag("file.behavior", format!("cdr_disarmed:{}", report.engine));

        let mut heuristics = Vec::new();
        if !cdr1_sigs.is_empty() {
            heuristics.push((
                "CDR-1",
                "Macro / Active Content Disarmed",
                200,
                &["T1204.002"][..],
                cdr1_sigs,
                "CDR stripped macros, ActiveX, DDE links, or automatic execution triggers.",
            ));
        }
        if !cdr2_sigs.is_empty() {
            heuristics.push((
                "CDR-2",
                "External Link / OLE / Embedded Object Disarmed",
                150,
                &["T1221"][..],
                cdr2_sigs,
                "CDR stripped external relationships, embedded OLE/files, or active containers.",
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
