use std::collections::BTreeMap;

use async_trait::async_trait;
use gantry_identify::compute_entropy;
use gantry_models::{ServiceSpec, ServiceStage};

use crate::sdk::{
    heuristic_def, section_heuristic, service_spec, GantryService, ResultBuilder, SectionBuilder,
    ServiceOutput, ServiceRequest,
};

const SERVICE_NAME: &str = "Characterize";
const SERVICE_VERSION: &str = "0.1.0";

/// Number of block-entropy buckets emitted for the `GRAPH_DATA` colormap (20..=32 range).
const ENTROPY_BUCKETS: usize = 24;
const HIGH_ENTROPY_THRESHOLD: f64 = 7.2;

/// Core static analysis service producing metadata characterization, block-entropy colormap,
/// byte distribution anomalies, high-entropy packing detection, and extension masquerading alerts.
#[derive(Debug, Default, Clone)]
pub struct CharacterizeService;

impl CharacterizeService {
    pub fn new() -> Self {
        Self
    }
}

fn compute_fixed_buckets(data: &[u8], num_buckets: usize) -> Vec<f64> {
    if data.is_empty() || num_buckets == 0 {
        return Vec::new();
    }
    let len = data.len();
    let count = num_buckets.min(len);
    let mut values = Vec::with_capacity(count);
    for i in 0..count {
        let start = i * len / count;
        let end = ((i + 1) * len / count).max(start + 1).min(len);
        let e = compute_entropy(&data[start..end]);
        values.push((e * 1000.0).round() / 1000.0);
    }
    values
}

fn is_inherently_compressed_type(file_type: &str) -> bool {
    // The numbers of an AI model look random.
    let is_media = ["audio/", "video/", "font/", "model/"]
        .iter()
        .any(|kind| file_type.starts_with(kind));
    is_media
        || matches!(
            file_type,
            "archive/zip"
            | "archive/gzip"
            | "archive/7-zip"
            | "archive/rar"
            | "archive/bzip2"
            | "archive/xz"
            | "archive/apk"
            | "archive/jar"
            | "image/png"
            | "image/jpeg"
            | "image/gif"
            | "image/webp"
            // PDF content, image and font streams are Flate/DCT/JPX compressed; an image-heavy
            // PDF routinely exceeds 7.9 bits/byte. Encrypted PDFs are flagged by CDR instead.
            | "document/pdf"
            | "document/office/word"
            | "document/office/excel"
            | "document/office/powerpoint"
            | "document/office/visio"
            | "document/odt/text"
            | "document/odt/spreadsheet"
            | "document/odt/presentation"
            | "document/epub"
            | "archive/zstd"
            | "archive/cabinet"
            | "image/tiff"
            | "image/avif"
            | "image/heif"
            | "image/icon"
            | "image/jp2"
            | "archive/lz4"
            | "archive/lzip"
            | "archive/lzma"
            | "archive/rpm"
            | "archive/dmg"
        )
}

fn expected_type_prefixes_for_ext(ext: &str) -> Option<&'static [&'static str]> {
    match ext {
        "pdf" => Some(&["document/pdf"]),
        "doc" => Some(&[
            "document/office/word",
            "document/office/ole",
            "document/office/rtf",
        ]),
        "xls" => Some(&["document/office/excel", "document/office/ole"]),
        "ppt" => Some(&["document/office/powerpoint", "document/office/ole"]),
        "docx" => Some(&["document/office/word", "archive/zip"]),
        "xlsx" => Some(&["document/office/excel", "archive/zip"]),
        "pptx" => Some(&["document/office/powerpoint", "archive/zip"]),
        "rtf" => Some(&["document/office/rtf"]),
        "zip" => Some(&["archive/zip"]),
        "gz" | "tgz" => Some(&["archive/gzip"]),
        "tar" => Some(&["archive/tar"]),
        "7z" => Some(&["archive/7-zip"]),
        "rar" => Some(&["archive/rar"]),
        "png" => Some(&["image/png"]),
        "jpg" | "jpeg" => Some(&["image/jpeg"]),
        "gif" => Some(&["image/gif"]),
        "exe" | "scr" | "com" => Some(&["executable/windows/pe"]),
        "dll" => Some(&["executable/windows/dll", "executable/windows/pe"]),
        "elf" => Some(&["executable/linux/"]),
        // On a Mac, extensions of Python and many other programs are called this too.
        "so" => Some(&["executable/linux/", "executable/mach-o"]),
        // Which language a text is in is a guess, and often there are several in one file.
        "txt" | "log" | "csv" | "md" | "html" | "htm" | "js" | "ps1" | "py" | "sh" | "bat"
        | "cmd" | "vbs" | "json" | "xml" => Some(&["text/", "code/", "image/svg"]),
        _ => None,
    }
}

fn contains_bidi_control(s: &str) -> bool {
    s.chars().any(|c| {
        matches!(
            c,
            '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
        )
    })
}

fn detect_masquerading(file_name: &str, detected_type: &str) -> Vec<String> {
    let mut findings = Vec::new();
    let trimmed = file_name.trim();
    if trimmed.is_empty() {
        return findings;
    }

    // Unicode BiDi override / embedding / isolate spoofing (e.g. U+202E RLO, U+2066..U+2069)
    if contains_bidi_control(trimmed) {
        findings.push(format!(
            "Filename contains Unicode BiDi control character(s) used for extension spoofing: {trimmed}"
        ));
    }

    // Normalize trailing dots and whitespace (Windows silently strips trailing dots/spaces)
    let normalized = trimmed.trim_end_matches(|c: char| c == '.' || c.is_whitespace());
    if normalized.is_empty() {
        return findings;
    }

    // Deceptive double extension (e.g., invoice.pdf.exe or invoice.pdf.exe.)
    let lower = normalized.to_ascii_lowercase();
    let parts: Vec<&str> = lower.split('.').filter(|p| !p.is_empty()).collect();
    if parts.len() >= 3 {
        let last = parts[parts.len() - 1];
        let prev = parts[parts.len() - 2];
        let decoy_exts = [
            "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "png",
        ];
        let exec_exts = [
            "exe", "scr", "com", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "hta",
            "pif", "cpl", "msi", "jar", "lnk", "url",
        ];
        if decoy_exts.contains(&prev) && exec_exts.contains(&last) {
            findings.push(format!(
                "Deceptive double extension detected (.{prev}.{last}) in filename '{trimmed}'"
            ));
        }
    }

    // Extension vs detected file_type mismatch
    if detected_type != "unknown" && detected_type != "empty" {
        if let Some((_, ext)) = lower.rsplit_once('.') {
            if let Some(expected) = expected_type_prefixes_for_ext(ext) {
                let matches = expected.iter().any(|p| detected_type.starts_with(p));
                if !matches {
                    findings.push(format!(
                        "Extension '.{ext}' contradicts detected file type '{detected_type}' (expected one of: {})",
                        expected.join(", ")
                    ));
                }
            }
        }
    }

    findings
}

#[async_trait]
impl GantryService for CharacterizeService {
    fn spec(&self) -> ServiceSpec {
        service_spec(
            SERVICE_NAME,
            SERVICE_VERSION,
            "Characterizes file metadata, Shannon entropy distribution histogram, byte distribution anomalies, and extension/type masquerading.",
            "Static Analysis",
            ServiceStage::Core,
            ".*",
            Some("empty|metadata/.*"),
            30,
            false,
            Vec::new(),
            vec![
                heuristic_def(
                    SERVICE_NAME,
                    "CHAR-1",
                    "High File Entropy",
                    "File Shannon entropy is >= 7.2, indicating likely packing, compression, or encryption.",
                    "*",
                    150,
                    Some(150),
                    &["T1027"],
                ),
                heuristic_def(
                    SERVICE_NAME,
                    "CHAR-2",
                    "File Extension / Type Masquerading",
                    "Filename extension contradicts detected file magic/type or uses double-extension / RLO spoofing.",
                    "*",
                    300,
                    Some(300),
                    &["T1036"],
                ),
            ],
        )
    }

    async fn execute(&self, req: &ServiceRequest) -> anyhow::Result<ServiceOutput> {
        let data = req.file_bytes.as_slice();
        if data.is_empty() {
            return Ok(ServiceOutput::default());
        }

        let mut out = ResultBuilder::new();
        let entropy = compute_entropy(data);
        let entropy_rounded = (entropy * 10000.0).round() / 10000.0;

        // Byte distribution metrics
        let mut counts = [0u64; 256];
        let mut printable_ascii = 0u64;
        let mut high_bytes = 0u64;
        for &b in data {
            counts[b as usize] += 1;
            if (0x20..=0x7E).contains(&b) || b == b'\n' || b == b'\r' || b == b'\t' {
                printable_ascii += 1;
            }
            if b >= 0x80 {
                high_bytes += 1;
            }
        }
        let total = data.len() as f64;
        let null_ratio = counts[0] as f64 / total;
        let ascii_ratio = printable_ascii as f64 / total;
        let high_byte_ratio = high_bytes as f64 / total;
        let unique_bytes = counts.iter().filter(|&&c| c > 0).count();

        let mut anomalies = Vec::new();
        if data.len() >= 512 && null_ratio > 0.80 {
            anomalies.push(format!(
                "Excessive null-byte padding ({:.1}% null bytes)",
                null_ratio * 100.0
            ));
        }
        if data.len() >= 256 && unique_bytes == 256 && entropy >= 7.8 {
            anomalies
                .push("Near-uniform 256-byte distribution (encrypted/random data)".to_string());
        }
        if data.len() >= 256 && unique_bytes <= 2 {
            anomalies.push(format!(
                "Extremely low byte diversity (only {unique_bytes} unique byte values)"
            ));
        }

        let kv = serde_json::json!({
            "file_name": req.file_name,
            "size": data.len(),
            "file_type": req.file_info.file_type,
            "mime": req.file_info.mime.clone().unwrap_or_else(|| "application/octet-stream".to_string()),
            "magic": req.file_info.magic,
            "md5": req.file_info.md5,
            "sha1": req.file_info.sha1,
            "sha256": req.file_info.sha256,
            "ssdeep": req.file_info.ssdeep,
            "entropy": entropy_rounded,
            "unique_bytes": unique_bytes,
            "printable_ascii_ratio": ((ascii_ratio * 1000.0).round() / 1000.0),
            "null_byte_ratio": ((null_ratio * 1000.0).round() / 1000.0),
            "high_byte_ratio": ((high_byte_ratio * 1000.0).round() / 1000.0),
            "byte_anomalies": anomalies,
        });

        out.add_section(SectionBuilder::new("File Metadata & Characterization").key_value(&kv));

        // Block-entropy GRAPH_DATA histogram (24 buckets across file)
        let buckets = compute_fixed_buckets(data, ENTROPY_BUCKETS);
        let mut entropy_sec = SectionBuilder::new(format!(
            "Block Entropy Distribution ({} buckets, overall {:.3})",
            buckets.len(),
            entropy
        ))
        .graph_data([0.0, 8.0], buckets);

        // CHAR-1: High Shannon entropy (>= 7.2) on non-inherently-compressed files
        if entropy >= HIGH_ENTROPY_THRESHOLD
            && data.len() >= 256
            && !is_inherently_compressed_type(&req.file_info.file_type)
        {
            let mut sigs = BTreeMap::new();
            sigs.insert("high_entropy".to_string(), 1);
            entropy_sec = entropy_sec
                .heuristic(section_heuristic(
                    "CHAR-1",
                    "High File Entropy",
                    150,
                    &["T1027"],
                    sigs,
                    format!(
                        "Overall Shannon entropy {entropy:.3} >= {HIGH_ENTROPY_THRESHOLD} suggests packing or encryption."
                    ),
                ))
                .tag("technique.obfuscation", "high_entropy")
                .tag("file.behavior", "packed_or_encrypted");
        }
        out.add_section(entropy_sec);

        // CHAR-2: Extension vs detected type mismatch / masquerading
        let masq_findings = detect_masquerading(&req.file_name, &req.file_info.file_type);
        if !masq_findings.is_empty() {
            let mut sigs = BTreeMap::new();
            sigs.insert("extension_mismatch".to_string(), masq_findings.len() as u32);
            out.add_section(
                SectionBuilder::new("File Masquerading / Extension Mismatch")
                    .text(masq_findings.join("\n"))
                    .heuristic(section_heuristic(
                        "CHAR-2",
                        "File Extension / Type Masquerading",
                        300,
                        &["T1036"],
                        sigs,
                        "Filename extension contradicts detected file content or uses spoofing tricks.",
                    ))
                    .tag("file.name.anomaly", req.file_name.clone())
                    .tag("file.behavior", "masquerading"),
            );
        }

        Ok(out.build())
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    #[test]
    fn detect_masquerading_catches_trailing_dots_and_bidi_controls() {
        let trailing_dot = detect_masquerading("invoice.pdf.", "executable/windows/pe32");
        assert!(
            !trailing_dot.is_empty(),
            "trailing dot must not bypass extension mismatch"
        );

        let double_ext_dot = detect_masquerading("invoice.pdf.exe...", "executable/windows/pe32");
        assert!(
            !double_ext_dot.is_empty(),
            "trailing dots must not bypass double-extension check"
        );

        let bidi_lri = detect_masquerading("report\u{2066}fdp.exe", "executable/windows/pe32");
        assert!(
            bidi_lri.iter().any(|m| m.contains("BiDi")),
            "Unicode BiDi isolate controls must be flagged"
        );

        let legit = detect_masquerading("invoice.pdf", "document/pdf");
        assert!(legit.is_empty());
    }
}
