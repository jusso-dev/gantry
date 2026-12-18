use std::collections::BTreeMap;
use std::io::{Cursor, Read};
use std::sync::OnceLock;

use async_trait::async_trait;
use gantry_models::{ServiceSpec, ServiceStage};
use regex::Regex;
use serde::Serialize;

use crate::sdk::{
    heuristic_def, section_heuristic, service_spec, GantryService, ResultBuilder, SectionBuilder,
    ServiceOutput, ServiceRequest,
};

const SERVICE_NAME: &str = "ScriptDocAnalyzer";
const SERVICE_VERSION: &str = "0.1.0";

#[derive(Debug, Serialize)]
struct IndicatorRow {
    indicator: String,
    count: usize,
    category: String,
    sample: String,
}

/// Core static analysis service inspecting PDFs, HTML/JavaScript, PowerShell/Batch/Shell/Python
/// scripts, and OLE/OOXML/RTF Office documents for active content, obfuscation, and macros.
#[derive(Debug, Default, Clone)]
pub struct ScriptDocAnalyzerService;

impl ScriptDocAnalyzerService {
    pub fn new() -> Self {
        Self
    }
}

struct DocPatterns {
    pdf_uri: Regex,
    hidden_iframe: Regex,
    script_src: Regex,
    ps_enc: Regex,
    curl_bash: Regex,
    nc_exec: Regex,
    python_exec: Regex,
    ooxml_ext_rel: Regex,
}

fn doc_patterns() -> &'static DocPatterns {
    static P: OnceLock<DocPatterns> = OnceLock::new();
    P.get_or_init(|| DocPatterns {
        pdf_uri: Regex::new(r#"/URI\s*\((https?://[^)\s]{4,})\)"#).unwrap(),
        hidden_iframe: Regex::new(
            r#"(?is)<iframe[^>]*(?:display\s*:\s*none|visibility\s*:\s*hidden|width\s*=\s*["']?0["']?|height\s*=\s*["']?0["']?)[^>]*>"#,
        )
        .unwrap(),
        script_src: Regex::new(r#"(?i)<script[^>]+src\s*=\s*['"]([^'"]+)['"]"#).unwrap(),
        ps_enc: Regex::new(r#"(?i)(?:^|\s)-(?:enc|encodedcommand)\s+[A-Za-z0-9+/]{12,}"#).unwrap(),
        curl_bash: Regex::new(r#"(?i)(?:curl|wget)\s+[^\n|]{3,160}\|\s*(?:ba)?sh"#).unwrap(),
        nc_exec: Regex::new(r#"(?i)\bnc(?:at)?\s+-[a-z]*e\s+"#).unwrap(),
        python_exec: Regex::new(
            r#"(?i)(?:os\.system\s*\(|subprocess\.(?:Popen|call|run)\s*\(|exec\s*\(\s*base64|eval\s*\(\s*compile)"#,
        )
        .unwrap(),
        ooxml_ext_rel: Regex::new(r#"(?i)TargetMode\s*=\s*["']External["'][^>]*Target\s*=\s*["']([^"']+)["']|Target\s*=\s*["']([^"']+)["'][^>]*TargetMode\s*=\s*["']External["']"#).unwrap(),
    })
}

fn count_case_sensitive(haystack: &str, needle: &str) -> usize {
    haystack.matches(needle).count()
}

fn count_case_insensitive(haystack_lower: &str, needle_lower: &str) -> usize {
    haystack_lower.matches(needle_lower).count()
}

fn snippet_around(haystack: &str, needle_lower: &str) -> String {
    let lower = haystack.to_ascii_lowercase();
    let Some(idx) = lower.find(needle_lower) else {
        return String::new();
    };
    let start = idx.saturating_sub(24);
    let end = (idx + needle_lower.len() + 64).min(haystack.len());
    // Ensure valid UTF-8 char boundaries
    let mut s = start;
    while s > 0 && !haystack.is_char_boundary(s) {
        s -= 1;
    }
    let mut e = end;
    while e < haystack.len() && !haystack.is_char_boundary(e) {
        e += 1;
    }
    haystack[s..e]
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn analyze_pdf(data: &[u8], out: &mut ResultBuilder) {
    let text = String::from_utf8_lossy(data);
    let keywords: &[(&str, bool, &str)] = &[
        ("/JavaScript", true, "active_script"),
        ("/JS", true, "active_script"),
        ("/OpenAction", true, "auto_action"),
        ("/AA", true, "auto_action"),
        ("/Launch", true, "external_launch"),
        ("/EmbeddedFile", true, "embedded_file"),
        ("/RichMedia", true, "rich_media"),
        ("/AcroForm", false, "form"),
        ("/XFA", true, "xfa_script"),
        ("/URI", false, "external_uri"),
    ];

    let mut rows = Vec::new();
    let mut active_hits = 0usize;
    let mut sigs = BTreeMap::new();

    for &(kw, is_active, cat) in keywords {
        let count = count_case_sensitive(&text, kw);
        if count > 0 {
            if is_active {
                active_hits += count;
                sigs.insert(kw.trim_start_matches('/').to_string(), count as u32);
            }
            rows.push(IndicatorRow {
                indicator: kw.to_string(),
                count,
                category: cat.to_string(),
                sample: snippet_around(&text, &kw.to_ascii_lowercase()),
            });
        }
    }

    let mut uris = Vec::new();
    for cap in doc_patterns().pdf_uri.captures_iter(&text) {
        let u = cap.get(1).unwrap().as_str().to_string();
        if !uris.contains(&u) {
            uris.push(u);
        }
    }

    if rows.is_empty() && uris.is_empty() {
        return;
    }

    let mut sec = SectionBuilder::new(format!(
        "PDF Active Content Analysis ({} indicators)",
        rows.len()
    ))
    .table(&rows);

    for u in &uris {
        sec = sec.tag("network.static.uri", u.clone());
    }

    if active_hits > 0 {
        sec = sec
            .heuristic(section_heuristic(
                "SCR-1",
                "Suspicious PDF Active Content",
                350,
                &["T1204"],
                sigs,
                "PDF document contains JavaScript, automatic actions, launch commands, or embedded files.",
            ))
            .tag("file.behavior", "pdf_active_content");
    }

    out.add_section(sec);
}

fn analyze_html_js(text: &str, out: &mut ResultBuilder) {
    let lower = text.to_ascii_lowercase();
    let patterns = doc_patterns();
    let mut rows = Vec::new();
    let mut sigs = BTreeMap::new();
    let mut external_scripts = Vec::new();

    let js_checks: &[(&str, &str, &str)] = &[
        ("eval(", "eval(", "js_obfuscation"),
        ("unescape(", "unescape(", "js_obfuscation"),
        (
            "String.fromCharCode",
            "string.fromcharcode",
            "js_obfuscation",
        ),
        ("atob(", "atob(", "js_decoding"),
        ("document.write(", "document.write(", "dom_injection"),
        ("ActiveXObject", "activexobject", "activex_exec"),
        ("WScript.Shell", "wscript.shell", "wsh_exec"),
        ("createObjectURL", "createobjecturl", "html_smuggling"),
    ];

    for &(label, needle, cat) in js_checks {
        let cnt = count_case_insensitive(&lower, needle);
        if cnt > 0 {
            sigs.insert(label.to_string(), cnt as u32);
            rows.push(IndicatorRow {
                indicator: label.to_string(),
                count: cnt,
                category: cat.to_string(),
                sample: snippet_around(text, needle),
            });
        }
    }

    let iframe_hits: Vec<_> = patterns.hidden_iframe.find_iter(text).collect();
    if !iframe_hits.is_empty() {
        sigs.insert("hidden_iframe".to_string(), iframe_hits.len() as u32);
        rows.push(IndicatorRow {
            indicator: "hidden <iframe>".to_string(),
            count: iframe_hits.len(),
            category: "html_evasion".to_string(),
            sample: iframe_hits[0].as_str().chars().take(100).collect(),
        });
    }

    for cap in patterns.script_src.captures_iter(text) {
        let src = cap.get(1).unwrap().as_str().to_string();
        if !external_scripts.contains(&src) {
            external_scripts.push(src);
        }
    }
    if !external_scripts.is_empty() {
        rows.push(IndicatorRow {
            indicator: "<script src=...>".to_string(),
            count: external_scripts.len(),
            category: "external_script".to_string(),
            sample: external_scripts.join(", "),
        });
    }

    if sigs.is_empty() {
        if !rows.is_empty() {
            let mut sec = SectionBuilder::new("HTML / JavaScript External References").table(&rows);
            for s in &external_scripts {
                if s.starts_with("http://") || s.starts_with("https://") {
                    sec = sec.tag("network.static.uri", s.clone());
                }
            }
            out.add_section(sec);
        }
        return;
    }

    let mut sec = SectionBuilder::new(format!(
        "Obfuscated JavaScript / HTML Indicators ({})",
        rows.len()
    ))
    .table(&rows)
    .heuristic(section_heuristic(
        "SCR-2",
        "Obfuscated JavaScript / HTML",
        350,
        &["T1059.007"],
        sigs,
        "HTML/JavaScript contains dynamic evaluation, decoding, DOM injection, or hidden iframe indicators.",
    ))
    .tag("file.behavior", "obfuscated_javascript");

    for s in &external_scripts {
        if s.starts_with("http://") || s.starts_with("https://") {
            sec = sec.tag("network.static.uri", s.clone());
        }
    }
    out.add_section(sec);
}

fn analyze_scripts(text: &str, out: &mut ResultBuilder) {
    let lower = text.to_ascii_lowercase();
    let patterns = doc_patterns();
    let mut rows = Vec::new();
    let mut sigs = BTreeMap::new();
    let mut ps_tags = Vec::new();

    if let Some(m) = patterns.ps_enc.find(text) {
        sigs.insert("ps_encoded_command".to_string(), 1);
        ps_tags.push("EncodedCommand".to_string());
        rows.push(IndicatorRow {
            indicator: "-EncodedCommand / -enc".to_string(),
            count: patterns.ps_enc.find_iter(text).count(),
            category: "powershell_obfuscation".to_string(),
            sample: m.as_str().chars().take(100).collect(),
        });
    }

    let script_checks: &[(&str, &str, &str, bool)] = &[
        (
            "Invoke-Expression",
            "invoke-expression",
            "powershell_exec",
            true,
        ),
        ("IEX", "iex ", "powershell_exec", true),
        ("IEX(", "iex(", "powershell_exec", true),
        (
            "DownloadString",
            "downloadstring",
            "powershell_download",
            true,
        ),
        ("DownloadFile", "downloadfile", "powershell_download", true),
        (
            "FromBase64String",
            "frombase64string",
            "powershell_decode",
            true,
        ),
        (
            "Net.WebClient",
            "net.webclient",
            "powershell_download",
            true,
        ),
        (
            "-WindowStyle Hidden",
            "-windowstyle hidden",
            "powershell_evasion",
            true,
        ),
        (
            "-ExecutionPolicy Bypass",
            "-executionpolicy bypass",
            "powershell_evasion",
            true,
        ),
        ("/dev/tcp/", "/dev/tcp/", "shell_reverse_shell", false),
        ("bash -i", "bash -i", "shell_reverse_shell", false),
        (
            "certutil -urlcache",
            "certutil -urlcache",
            "batch_lolbin",
            false,
        ),
        (
            "bitsadmin /transfer",
            "bitsadmin /transfer",
            "batch_lolbin",
            false,
        ),
        ("mshta http", "mshta http", "batch_lolbin", false),
    ];

    for &(label, needle, cat, is_ps) in script_checks {
        let cnt = count_case_insensitive(&lower, needle);
        if cnt > 0 {
            sigs.insert(label.to_string(), cnt as u32);
            if is_ps {
                ps_tags.push(label.to_string());
            }
            rows.push(IndicatorRow {
                indicator: label.to_string(),
                count: cnt,
                category: cat.to_string(),
                sample: snippet_around(text, needle),
            });
        }
    }

    if let Some(m) = patterns.curl_bash.find(text) {
        let cnt = patterns.curl_bash.find_iter(text).count();
        sigs.insert("curl_pipe_shell".to_string(), cnt as u32);
        rows.push(IndicatorRow {
            indicator: "curl/wget | sh/bash".to_string(),
            count: cnt,
            category: "shell_dropper".to_string(),
            sample: m.as_str().chars().take(100).collect(),
        });
    }

    if let Some(m) = patterns.nc_exec.find(text) {
        let cnt = patterns.nc_exec.find_iter(text).count();
        sigs.insert("netcat_exec".to_string(), cnt as u32);
        rows.push(IndicatorRow {
            indicator: "nc -e".to_string(),
            count: cnt,
            category: "shell_reverse_shell".to_string(),
            sample: m.as_str().chars().take(100).collect(),
        });
    }

    if let Some(m) = patterns.python_exec.find(text) {
        let cnt = patterns.python_exec.find_iter(text).count();
        sigs.insert("python_suspicious_exec".to_string(), cnt as u32);
        rows.push(IndicatorRow {
            indicator: "Python os.system / subprocess / exec(base64)".to_string(),
            count: cnt,
            category: "python_exec".to_string(),
            sample: m.as_str().chars().take(100).collect(),
        });
    }

    if sigs.is_empty() {
        return;
    }

    let mut sec = SectionBuilder::new(format!(
        "Suspicious Script Execution Indicators ({})",
        rows.len()
    ))
    .table(&rows)
    .heuristic(section_heuristic(
        "SCR-3",
        "Suspicious Shell / PowerShell / Python Execution",
        450,
        &["T1059.001"],
        sigs,
        "Script invokes obfuscated PowerShell, remote download cradle, reverse shell, or dynamic command execution.",
    ))
    .tag("file.behavior", "suspicious_script_execution");

    for t in ps_tags {
        sec = sec.tag("file.powershell.cmdlet", t);
    }
    out.add_section(sec);
}

fn analyze_office(data: &[u8], out: &mut ResultBuilder) {
    let mut scan_blobs: Vec<(String, String)> = Vec::new();
    let mut external_links = Vec::new();
    let mut has_vba_project = false;

    // If OOXML (ZIP, including prepended SFX/polyglot stubs), inspect archive entries for vbaProject.bin, activeX, external rels
    if crate::cdr::looks_like_zip(data) {
        if let Ok(mut archive) = zip::ZipArchive::new(Cursor::new(data)) {
            let n = archive.len().min(100);
            for i in 0..n {
                let Ok(mut entry) = archive.by_index(i) else {
                    continue;
                };
                let Ok(raw_name) = entry.name() else {
                    continue;
                };
                let name = raw_name.into_owned();
                let lower_name = name.to_ascii_lowercase();
                if lower_name.contains("vbaproject.bin") {
                    has_vba_project = true;
                }
                let interesting = lower_name.ends_with(".rels")
                    || lower_name.ends_with(".xml")
                    || lower_name.contains("vbaproject.bin");
                if !interesting {
                    continue;
                }
                let mut buf = Vec::new();
                if entry
                    .by_ref()
                    .take(2 * 1024 * 1024)
                    .read_to_end(&mut buf)
                    .is_ok()
                {
                    let text = String::from_utf8_lossy(&buf).into_owned();
                    if lower_name.ends_with(".rels") {
                        for cap in doc_patterns().ooxml_ext_rel.captures_iter(&text) {
                            if let Some(target) = cap.get(1).or_else(|| cap.get(2)) {
                                let t = target.as_str().to_string();
                                if !external_links.contains(&t) {
                                    external_links.push(t);
                                }
                            }
                        }
                    }
                    scan_blobs.push((name, text));
                }
            }
        }
    }

    // Always also inspect raw bytes (for OLE2, RTF, or flat macro test buffers)
    scan_blobs.push((
        "raw_document".to_string(),
        String::from_utf8_lossy(data).into_owned(),
    ));

    let office_checks: &[(&str, &str, &str)] = &[
        ("VBA", "vba", "vba_macro"),
        ("AutoOpen", "autoopen", "macro_autoexec"),
        ("Auto_Open", "auto_open", "macro_autoexec"),
        ("Document_Open", "document_open", "macro_autoexec"),
        ("Workbook_Open", "workbook_open", "macro_autoexec"),
        (
            "CreateObject(\"WScript.Shell\")",
            "createobject(\"wscript.shell\")",
            "macro_exec",
        ),
        ("WScript.Shell", "wscript.shell", "macro_exec"),
        ("DDEAUTO", "ddeauto", "dde_exec"),
        ("\\objdata", "\\objdata", "rtf_embedded_object"),
    ];

    let mut rows = Vec::new();
    let mut sigs = BTreeMap::new();
    let mut seen_labels = Vec::new();

    if has_vba_project {
        sigs.insert("vbaProject.bin".to_string(), 1);
        rows.push(IndicatorRow {
            indicator: "vbaProject.bin".to_string(),
            count: 1,
            category: "vba_macro".to_string(),
            sample: "Embedded OOXML VBA macro project".to_string(),
        });
    }

    for link in &external_links {
        sigs.insert("external_template".to_string(), external_links.len() as u32);
        rows.push(IndicatorRow {
            indicator: "External OOXML Relationship".to_string(),
            count: 1,
            category: "template_injection".to_string(),
            sample: link.clone(),
        });
    }

    for (_src, text) in &scan_blobs {
        let lower = text.to_ascii_lowercase();
        for &(label, needle, cat) in office_checks {
            if seen_labels.contains(&label) {
                continue;
            }
            let cnt = count_case_insensitive(&lower, needle);
            if cnt > 0 {
                seen_labels.push(label);
                sigs.insert(label.to_string(), cnt as u32);
                rows.push(IndicatorRow {
                    indicator: label.to_string(),
                    count: cnt,
                    category: cat.to_string(),
                    sample: snippet_around(text, needle),
                });
            }
        }
    }

    if sigs.is_empty() {
        return;
    }

    let mut sec = SectionBuilder::new(format!(
        "Office Macro / DDE Indicators ({})",
        rows.len()
    ))
    .table(&rows)
    .heuristic(section_heuristic(
        "SCR-4",
        "Office Macro / DDE Indicators",
        500,
        &["T1566.001"],
        sigs,
        "Office document contains VBA macros, auto-execution triggers, WScript.Shell invocation, DDE, or external template links.",
    ))
    .tag("file.behavior", "office_macro_or_dde");

    for label in &seen_labels {
        sec = sec.tag("file.ole.macro.suspicious_string", (*label).to_string());
    }
    for link in &external_links {
        sec = sec.tag("network.static.uri", link.clone());
    }

    out.add_section(sec);
}

#[async_trait]
impl GantryService for ScriptDocAnalyzerService {
    fn spec(&self) -> ServiceSpec {
        service_spec(
            SERVICE_NAME,
            SERVICE_VERSION,
            "Inspects PDFs, HTML/JavaScript, PowerShell/Batch/Shell/Python scripts, and Office OLE/OOXML documents for active content, obfuscation, and macro/DDE indicators.",
            "Static Analysis",
            ServiceStage::Core,
            "code/.*|document/pdf|document/office/.*|text/.*|archive/apk|archive/jar",
            Some("empty|metadata/.*"),
            45,
            false,
            Vec::new(),
            vec![
                heuristic_def(
                    SERVICE_NAME,
                    "SCR-1",
                    "Suspicious PDF Active Content",
                    "PDF contains /JavaScript, /JS, /OpenAction, /AA, /Launch, /EmbeddedFile, or /RichMedia.",
                    "document/pdf",
                    350,
                    Some(350),
                    &["T1204"],
                ),
                heuristic_def(
                    SERVICE_NAME,
                    "SCR-2",
                    "Obfuscated JavaScript / HTML",
                    "HTML/JS uses eval, unescape, String.fromCharCode, atob, document.write, or hidden iframes.",
                    "code/.*",
                    350,
                    Some(350),
                    &["T1059.007"],
                ),
                heuristic_def(
                    SERVICE_NAME,
                    "SCR-3",
                    "Suspicious Shell / PowerShell / Python Execution",
                    "Script contains encoded PowerShell, download cradles, reverse shells, or dangerous command execution.",
                    "code/.*|text/.*",
                    450,
                    Some(450),
                    &["T1059.001"],
                ),
                heuristic_def(
                    SERVICE_NAME,
                    "SCR-4",
                    "Office Macro / DDE Indicators",
                    "Office document contains VBA macros, auto-execution hooks, WScript.Shell, DDEAUTO, or external templates.",
                    "document/office/.*",
                    500,
                    Some(500),
                    &["T1566.001"],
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
        let ftype = req.file_info.file_type.as_str();

        if ftype == "document/pdf" || data.starts_with(b"%PDF-") {
            analyze_pdf(data, &mut out);
        } else if ftype.starts_with("document/office/")
            || ftype == "archive/apk"
            || ftype == "archive/jar"
            || data.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1])
            || crate::cdr::looks_like_zip(data)
        {
            analyze_office(data, &mut out);
        } else {
            let text = String::from_utf8_lossy(data);
            let is_html_js = ftype == "code/html"
                || ftype == "code/javascript"
                || text.to_ascii_lowercase().contains("<script")
                || text.to_ascii_lowercase().contains("<iframe");
            if is_html_js {
                analyze_html_js(&text, &mut out);
            }
            analyze_scripts(&text, &mut out);
        }

        Ok(out.build())
    }
}
