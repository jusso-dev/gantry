//! Pure-Rust CDR engines for iCalendar (`.ics`), vCard (`.vcf`), and Plain Text / Markdown
//! (`.txt`, `.md`) with Trojan Source BiDi, Unicode Tag steganography, ANSI escape, and active
//! URI/attachment sanitization.

use std::time::Instant;

use gantry_models::{CdrAnalysisReport, CdrOutcome, CdrPolicy, PolicyAction, ProcessingResultCode};

use super::{make_item, sha256_hex, ReportCollector};

pub(crate) fn looks_like_ics(bytes: &[u8], file_type: &str, lower_name: &str) -> bool {
    if file_type == "text/calendar" || lower_name.ends_with(".ics") || lower_name.ends_with(".ical")
    {
        return true;
    }
    let slice = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let trimmed = slice
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map(|i| &slice[i..])
        .unwrap_or(&[]);
    trimmed.len() >= 15 && trimmed[..15].eq_ignore_ascii_case(b"BEGIN:VCALENDAR")
}

pub(crate) fn looks_like_vcf(bytes: &[u8], file_type: &str, lower_name: &str) -> bool {
    if file_type == "text/vcard" || lower_name.ends_with(".vcf") || lower_name.ends_with(".vcard") {
        return true;
    }
    let slice = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let trimmed = slice
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map(|i| &slice[i..])
        .unwrap_or(&[]);
    trimmed.len() >= 11 && trimmed[..11].eq_ignore_ascii_case(b"BEGIN:VCARD")
}

pub(crate) fn is_plain_text_or_markdown(file_type: &str, lower_name: &str) -> bool {
    if file_type.starts_with("code/") || file_type.starts_with("executable/") {
        return false;
    }
    file_type == "text/markdown"
        || lower_name.ends_with(".txt")
        || lower_name.ends_with(".md")
        || lower_name.ends_with(".markdown")
        || lower_name.ends_with(".log")
}

/// True for Unicode Bidirectional override/isolate characters (Trojan Source, CVE-2021-42574).
fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

/// True for zero-width / invisible covert-channel & Unicode Tag block characters (`U+E0000..=U+E007F`).
fn is_invisible_stego_char(c: char) -> bool {
    matches!(
        c,
        '\u{200B}'..='\u{200D}'
            | '\u{2060}'..='\u{2064}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// Strip ANSI/VT100 CSI (`ESC [ ...`), OSC (`ESC ] ... BEL/ST`), and raw dangerous control chars.
fn strip_ansi_and_invisible(input: &str) -> (String, u32, u32, u32) {
    let mut out = String::with_capacity(input.len());
    let mut bidi_count = 0u32;
    let mut invisible_count = 0u32;
    let mut ansi_ctrl_count = 0u32;

    let chars: Vec<char> = input.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '\x1B' {
            ansi_ctrl_count += 1;
            i += 1;
            if i < chars.len() {
                match chars[i] {
                    '[' => {
                        // CSI sequence: ESC [ <params> <final 0x40..=0x7E>
                        i += 1;
                        while i < chars.len() && !('@'..='~').contains(&chars[i]) {
                            i += 1;
                        }
                        if i < chars.len() {
                            i += 1;
                        }
                    }
                    ']' => {
                        // OSC sequence: ESC ] ... (BEL or ESC \)
                        i += 1;
                        while i < chars.len() {
                            if chars[i] == '\x07' {
                                i += 1;
                                break;
                            }
                            if chars[i] == '\x1B' && i + 1 < chars.len() && chars[i + 1] == '\\' {
                                i += 2;
                                break;
                            }
                            i += 1;
                        }
                    }
                    _ => {
                        i += 1;
                    }
                }
            }
            continue;
        }
        if is_bidi_control(ch) {
            bidi_count += 1;
            i += 1;
            continue;
        }
        if is_invisible_stego_char(ch) {
            invisible_count += 1;
            i += 1;
            continue;
        }
        if ch.is_control() && !matches!(ch, '\t' | '\n' | '\r') {
            ansi_ctrl_count += 1;
            i += 1;
            continue;
        }
        out.push(ch);
        i += 1;
    }
    (out, bidi_count, invisible_count, ansi_ctrl_count)
}

/// Unfold RFC 5545 / RFC 6350 folded lines (CRLF/LF followed by single space or HTAB).
fn unfold_rfc_lines(text: &str) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for raw in text.split('\n') {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if (line.starts_with(' ') || line.starts_with('\t')) && !lines.is_empty() {
            if let Some(prev) = lines.last_mut() {
                prev.push_str(&line[1..]);
            }
        } else if !line.is_empty() {
            lines.push(line.to_string());
        }
    }
    lines
}

fn rfc_prop_name_upper(line: &str) -> String {
    let before_colon = line.split(':').next().unwrap_or("");
    let before_semi = before_colon.split(';').next().unwrap_or("");
    // Strip optional vCard group prefix (`item1.URL` -> `URL`)
    let prop = before_semi.rsplit('.').next().unwrap_or(before_semi);
    prop.trim().to_ascii_uppercase()
}

fn contains_exec_uri(val: &str) -> bool {
    let compact: String = val
        .chars()
        .filter(|c| !c.is_whitespace() && !c.is_control())
        .collect::<String>()
        .to_ascii_lowercase();
    compact.contains("javascript:")
        || compact.contains("vbscript:")
        || compact.contains("data:text/html")
        || compact.contains("data:image/svg")
        || compact.contains("file://")
}

/// Sanitize RFC 5545 iCalendar (`.ics`) files.
#[allow(clippy::too_many_arguments)]
pub(crate) fn protect_ics(
    bytes: &[u8],
    file_type: &str,
    original_filename: &str,
    safe_name: &str,
    original_sha256: &str,
    policy: &CdrPolicy,
    started: Instant,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    let mut collector = ReportCollector::new();
    let stripped_bom = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let Ok(raw_text) = std::str::from_utf8(stripped_bom) else {
        collector.record_issue(
            6010,
            "ICS-MALFORMED",
            "ics.structure",
            safe_name,
            "iCalendar input is not valid UTF-8",
            "high",
            ProcessingResultCode::Rejected,
        );
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "ics-cdr",
                file_type,
                original_filename,
                safe_name.to_string(),
                "text/calendar".to_string(),
                bytes.len(),
                0,
                original_sha256,
                String::new(),
                "signature match",
                started,
                Vec::new(),
                None,
            ),
            None,
        );
    };

    let (clean_text, bidi_n, inv_n, ctrl_n) = strip_ansi_and_invisible(raw_text);
    if bidi_n + inv_n + ctrl_n > 0 {
        let _ = collector.apply_count(
            PolicyAction::Sanitise,
            6011,
            "ICS-CTRL-BIDI",
            "ics.structure",
            safe_name,
            "Stripped Unicode BiDi/invisible/control characters from iCalendar",
            "high",
            bidi_n + inv_n + ctrl_n,
        );
    }

    let lines = unfold_rfc_lines(&clean_text);
    if !lines
        .first()
        .is_some_and(|l| l.eq_ignore_ascii_case("BEGIN:VCALENDAR"))
        || !lines
            .last()
            .is_some_and(|l| l.eq_ignore_ascii_case("END:VCALENDAR"))
    {
        collector.record_issue(
            6010,
            "ICS-MALFORMED",
            "ics.structure",
            safe_name,
            "Malformed iCalendar: missing BEGIN:VCALENDAR / END:VCALENDAR envelope",
            "high",
            ProcessingResultCode::Rejected,
        );
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "ics-cdr",
                file_type,
                original_filename,
                safe_name.to_string(),
                "text/calendar".to_string(),
                bytes.len(),
                0,
                original_sha256,
                String::new(),
                "signature match",
                started,
                Vec::new(),
                None,
            ),
            None,
        );
    }

    collector.object_count = lines.len().max(1);
    let mut out_lines: Vec<String> = Vec::with_capacity(lines.len());
    let mut in_valarm = false;
    let mut valarm_buf: Vec<String> = Vec::new();
    let mut valarm_is_procedure = false;

    for line in lines {
        let prop = rfc_prop_name_upper(&line);
        let value = line.split_once(':').map(|(_, v)| v).unwrap_or("");

        if line.eq_ignore_ascii_case("BEGIN:VALARM") {
            in_valarm = true;
            valarm_buf.clear();
            valarm_is_procedure = false;
            valarm_buf.push(line);
            continue;
        }
        if in_valarm {
            if prop == "ACTION" && value.trim().eq_ignore_ascii_case("PROCEDURE") {
                valarm_is_procedure = true;
            }
            if line.eq_ignore_ascii_case("END:VALARM") {
                valarm_buf.push(line);
                in_valarm = false;
                if valarm_is_procedure {
                    let strip = collector.apply(
                        policy.html_svg.scripts,
                        6012,
                        "ICS-VALARM-PROCEDURE",
                        "ics.active_content",
                        "VALARM/ACTION:PROCEDURE",
                        "Stripped executable VALARM ACTION:PROCEDURE block from iCalendar",
                        "high",
                    );
                    if collector.disallowed {
                        return (
                            collector.into_report(
                                CdrOutcome::Disallowed,
                                policy,
                                "ics-cdr",
                                file_type,
                                original_filename,
                                safe_name.to_string(),
                                "text/calendar".to_string(),
                                bytes.len(),
                                0,
                                original_sha256,
                                String::new(),
                                "signature match",
                                started,
                                Vec::new(),
                                None,
                            ),
                            None,
                        );
                    }
                    if !strip {
                        out_lines.extend(valarm_buf.drain(..));
                    } else {
                        valarm_buf.clear();
                    }
                } else {
                    out_lines.extend(valarm_buf.drain(..));
                }
            } else if prop != "ATTACH" {
                valarm_buf.push(line);
            } else {
                let _ = collector.apply(
                    policy.ooxml.embedded_files,
                    6013,
                    "ICS-ATTACH",
                    "ics.attachments",
                    "VALARM/ATTACH",
                    "Stripped ATTACH property inside VALARM",
                    "high",
                );
            }
            continue;
        }

        // Strip embedded/external ATTACH payloads
        if prop == "ATTACH" {
            let strip = collector.apply(
                policy.ooxml.embedded_files,
                6013,
                "ICS-ATTACH",
                "ics.attachments",
                "VCALENDAR/ATTACH",
                "Stripped ATTACH property from iCalendar",
                "high",
            );
            if collector.disallowed {
                return (
                    collector.into_report(
                        CdrOutcome::Disallowed,
                        policy,
                        "ics-cdr",
                        file_type,
                        original_filename,
                        safe_name.to_string(),
                        "text/calendar".to_string(),
                        bytes.len(),
                        0,
                        original_sha256,
                        String::new(),
                        "signature match",
                        started,
                        Vec::new(),
                        None,
                    ),
                    None,
                );
            }
            if strip {
                continue;
            }
        }

        // Strip HTML alt descriptions (common Outlook/calendar XSS vector)
        if prop == "X-ALT-DESC" {
            let strip = collector.apply(
                policy.html_svg.scripts,
                6014,
                "ICS-HTML-ALT",
                "ics.active_content",
                "VCALENDAR/X-ALT-DESC",
                "Stripped X-ALT-DESC HTML description payload from iCalendar",
                "high",
            );
            if collector.disallowed {
                return (
                    collector.into_report(
                        CdrOutcome::Disallowed,
                        policy,
                        "ics-cdr",
                        file_type,
                        original_filename,
                        safe_name.to_string(),
                        "text/calendar".to_string(),
                        bytes.len(),
                        0,
                        original_sha256,
                        String::new(),
                        "signature match",
                        started,
                        Vec::new(),
                        None,
                    ),
                    None,
                );
            }
            if strip {
                continue;
            }
        }

        // Strip executable URIs anywhere, and external URL/IMAGE/SOURCE/CONFERENCE properties
        if contains_exec_uri(value) {
            let strip = collector.apply(
                policy.html_svg.external_uris,
                6015,
                "ICS-EXEC-URI",
                "ics.active_content",
                &prop,
                format!("Stripped executable URI in iCalendar property '{prop}'"),
                "high",
            );
            if collector.disallowed {
                return (
                    collector.into_report(
                        CdrOutcome::Disallowed,
                        policy,
                        "ics-cdr",
                        file_type,
                        original_filename,
                        safe_name.to_string(),
                        "text/calendar".to_string(),
                        bytes.len(),
                        0,
                        original_sha256,
                        String::new(),
                        "signature match",
                        started,
                        Vec::new(),
                        None,
                    ),
                    None,
                );
            }
            if strip {
                continue;
            }
        }

        if matches!(prop.as_str(), "URL" | "IMAGE" | "SOURCE" | "CONFERENCE") {
            let strip = collector.apply(
                policy.ooxml.external_links,
                6016,
                "ICS-EXT-URI",
                "ics.external_links",
                &prop,
                format!("Stripped external URI property '{prop}' from iCalendar"),
                "medium",
            );
            if collector.disallowed {
                return (
                    collector.into_report(
                        CdrOutcome::Disallowed,
                        policy,
                        "ics-cdr",
                        file_type,
                        original_filename,
                        safe_name.to_string(),
                        "text/calendar".to_string(),
                        bytes.len(),
                        0,
                        original_sha256,
                        String::new(),
                        "signature match",
                        started,
                        Vec::new(),
                        None,
                    ),
                    None,
                );
            }
            if strip {
                continue;
            }
        }

        // Strip vendor X-* metadata/tracking headers when metadata stripping is enabled
        if prop.starts_with("X-") {
            let strip = collector.apply(
                policy.ooxml.metadata,
                6017,
                "ICS-XMETA",
                "ics.metadata",
                &prop,
                format!("Stripped vendor metadata header '{prop}' from iCalendar"),
                "low",
            );
            if collector.disallowed {
                return (
                    collector.into_report(
                        CdrOutcome::Disallowed,
                        policy,
                        "ics-cdr",
                        file_type,
                        original_filename,
                        safe_name.to_string(),
                        "text/calendar".to_string(),
                        bytes.len(),
                        0,
                        original_sha256,
                        String::new(),
                        "signature match",
                        started,
                        Vec::new(),
                        None,
                    ),
                    None,
                );
            }
            if strip {
                continue;
            }
        }

        out_lines.push(line);
    }

    let mut rebuilt = out_lines.join("\r\n");
    rebuilt.push_str("\r\n");
    let out_bytes = rebuilt.into_bytes();

    let outcome = if collector.modified {
        CdrOutcome::Sanitised
    } else {
        CdrOutcome::Clean
    };
    let out_sha = sha256_hex(&out_bytes);
    (
        collector.into_report(
            outcome,
            policy,
            "ics-cdr",
            file_type,
            original_filename,
            safe_name.to_string(),
            "text/calendar".to_string(),
            bytes.len(),
            out_bytes.len(),
            original_sha256,
            out_sha,
            "signature match",
            started,
            Vec::new(),
            None,
        ),
        Some(out_bytes),
    )
}

/// Sanitize RFC 6350 / 2426 vCard (`.vcf`) files.
#[allow(clippy::too_many_arguments)]
pub(crate) fn protect_vcf(
    bytes: &[u8],
    file_type: &str,
    original_filename: &str,
    safe_name: &str,
    original_sha256: &str,
    policy: &CdrPolicy,
    started: Instant,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    let mut collector = ReportCollector::new();
    let stripped_bom = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let Ok(raw_text) = std::str::from_utf8(stripped_bom) else {
        collector.record_issue(
            6020,
            "VCF-MALFORMED",
            "vcf.structure",
            safe_name,
            "vCard input is not valid UTF-8",
            "high",
            ProcessingResultCode::Rejected,
        );
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "vcf-cdr",
                file_type,
                original_filename,
                safe_name.to_string(),
                "text/vcard".to_string(),
                bytes.len(),
                0,
                original_sha256,
                String::new(),
                "signature match",
                started,
                Vec::new(),
                None,
            ),
            None,
        );
    };

    let (clean_text, bidi_n, inv_n, ctrl_n) = strip_ansi_and_invisible(raw_text);
    if bidi_n + inv_n + ctrl_n > 0 {
        let _ = collector.apply_count(
            PolicyAction::Sanitise,
            6021,
            "VCF-CTRL-BIDI",
            "vcf.structure",
            safe_name,
            "Stripped Unicode BiDi/invisible/control characters from vCard",
            "high",
            bidi_n + inv_n + ctrl_n,
        );
    }

    let lines = unfold_rfc_lines(&clean_text);
    if !lines
        .first()
        .is_some_and(|l| l.eq_ignore_ascii_case("BEGIN:VCARD"))
        || !lines
            .last()
            .is_some_and(|l| l.eq_ignore_ascii_case("END:VCARD"))
    {
        collector.record_issue(
            6020,
            "VCF-MALFORMED",
            "vcf.structure",
            safe_name,
            "Malformed vCard: missing BEGIN:VCARD / END:VCARD envelope",
            "high",
            ProcessingResultCode::Rejected,
        );
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "vcf-cdr",
                file_type,
                original_filename,
                safe_name.to_string(),
                "text/vcard".to_string(),
                bytes.len(),
                0,
                original_sha256,
                String::new(),
                "signature match",
                started,
                Vec::new(),
                None,
            ),
            None,
        );
    }

    collector.object_count = lines.len().max(1);
    let mut out_lines: Vec<String> = Vec::with_capacity(lines.len());

    for line in lines {
        let prop = rfc_prop_name_upper(&line);
        let value = line.split_once(':').map(|(_, v)| v).unwrap_or("");

        // Strip embedded binary / remote media properties (SSRF & polyglot vector)
        if matches!(prop.as_str(), "PHOTO" | "LOGO" | "SOUND" | "KEY") {
            let strip = collector.apply(
                policy.ooxml.embedded_files,
                6022,
                "VCF-MEDIA",
                "vcf.embedded_media",
                &prop,
                format!("Stripped embedded/remote media property '{prop}' from vCard"),
                "high",
            );
            if collector.disallowed {
                return (
                    collector.into_report(
                        CdrOutcome::Disallowed,
                        policy,
                        "vcf-cdr",
                        file_type,
                        original_filename,
                        safe_name.to_string(),
                        "text/vcard".to_string(),
                        bytes.len(),
                        0,
                        original_sha256,
                        String::new(),
                        "signature match",
                        started,
                        Vec::new(),
                        None,
                    ),
                    None,
                );
            }
            if strip {
                continue;
            }
        }

        if contains_exec_uri(value) {
            let strip = collector.apply(
                policy.html_svg.external_uris,
                6023,
                "VCF-EXEC-URI",
                "vcf.active_content",
                &prop,
                format!("Stripped executable URI in vCard property '{prop}'"),
                "high",
            );
            if collector.disallowed {
                return (
                    collector.into_report(
                        CdrOutcome::Disallowed,
                        policy,
                        "vcf-cdr",
                        file_type,
                        original_filename,
                        safe_name.to_string(),
                        "text/vcard".to_string(),
                        bytes.len(),
                        0,
                        original_sha256,
                        String::new(),
                        "signature match",
                        started,
                        Vec::new(),
                        None,
                    ),
                    None,
                );
            }
            if strip {
                continue;
            }
        }

        if matches!(
            prop.as_str(),
            "URL" | "FBURL" | "CALURI" | "CALADRURI" | "SOURCE"
        ) {
            let strip = collector.apply(
                policy.ooxml.external_links,
                6024,
                "VCF-EXT-URI",
                "vcf.external_links",
                &prop,
                format!("Stripped external URI property '{prop}' from vCard"),
                "medium",
            );
            if collector.disallowed {
                return (
                    collector.into_report(
                        CdrOutcome::Disallowed,
                        policy,
                        "vcf-cdr",
                        file_type,
                        original_filename,
                        safe_name.to_string(),
                        "text/vcard".to_string(),
                        bytes.len(),
                        0,
                        original_sha256,
                        String::new(),
                        "signature match",
                        started,
                        Vec::new(),
                        None,
                    ),
                    None,
                );
            }
            if strip {
                continue;
            }
        }

        if prop.starts_with("X-") {
            let strip = collector.apply(
                policy.ooxml.metadata,
                6025,
                "VCF-XMETA",
                "vcf.metadata",
                &prop,
                format!("Stripped vendor metadata property '{prop}' from vCard"),
                "low",
            );
            if collector.disallowed {
                return (
                    collector.into_report(
                        CdrOutcome::Disallowed,
                        policy,
                        "vcf-cdr",
                        file_type,
                        original_filename,
                        safe_name.to_string(),
                        "text/vcard".to_string(),
                        bytes.len(),
                        0,
                        original_sha256,
                        String::new(),
                        "signature match",
                        started,
                        Vec::new(),
                        None,
                    ),
                    None,
                );
            }
            if strip {
                continue;
            }
        }

        out_lines.push(line);
    }

    let mut rebuilt = out_lines.join("\r\n");
    rebuilt.push_str("\r\n");
    let out_bytes = rebuilt.into_bytes();

    let outcome = if collector.modified {
        CdrOutcome::Sanitised
    } else {
        CdrOutcome::Clean
    };
    let out_sha = sha256_hex(&out_bytes);
    (
        collector.into_report(
            outcome,
            policy,
            "vcf-cdr",
            file_type,
            original_filename,
            safe_name.to_string(),
            "text/vcard".to_string(),
            bytes.len(),
            out_bytes.len(),
            original_sha256,
            out_sha,
            "signature match",
            started,
            Vec::new(),
            None,
        ),
        Some(out_bytes),
    )
}

/// Sanitize Plain Text / Markdown (`.txt`, `.md`, `.log`) against Trojan Source Unicode BiDi
/// overrides, invisible Unicode Tag/zero-width covert channels, ANSI terminal escape injection,
/// and Markdown active HTML/JavaScript links.
#[allow(clippy::too_many_arguments)]
pub(crate) fn protect_plain_text(
    bytes: &[u8],
    file_type: &str,
    original_filename: &str,
    safe_name: &str,
    original_sha256: &str,
    policy: &CdrPolicy,
    started: Instant,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    let mut collector = ReportCollector::new();
    let is_md = file_type == "text/markdown"
        || safe_name.to_ascii_lowercase().ends_with(".md")
        || safe_name.to_ascii_lowercase().ends_with(".markdown");
    let mime = if is_md { "text/markdown" } else { "text/plain" };

    let Ok(raw_text) = std::str::from_utf8(bytes) else {
        collector.record_issue(
            6030,
            "TXT-INVALID-UTF8",
            "text.structure",
            safe_name,
            "Text/Markdown file is not valid UTF-8",
            "high",
            ProcessingResultCode::Rejected,
        );
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "text-cdr",
                file_type,
                original_filename,
                safe_name.to_string(),
                mime.to_string(),
                bytes.len(),
                0,
                original_sha256,
                String::new(),
                "extension / metadata",
                started,
                Vec::new(),
                None,
            ),
            None,
        );
    };

    let (mut cleaned, bidi_n, inv_n, ansi_n) = strip_ansi_and_invisible(raw_text);
    if bidi_n > 0 {
        let _ = collector.apply_count(
            PolicyAction::Sanitise,
            6031,
            "TXT-BIDI-TROJAN",
            "text.unicode_safety",
            safe_name,
            format!("Stripped {bidi_n} Unicode Bidirectional override/isolate character(s) (Trojan Source)"),
            "high",
            bidi_n,
        );
    }
    if inv_n > 0 {
        let _ = collector.apply_count(
            PolicyAction::Sanitise,
            6032,
            "TXT-INVISIBLE-STEGO",
            "text.unicode_safety",
            safe_name,
            format!("Stripped {inv_n} zero-width / Unicode Tag invisible character(s)"),
            "medium",
            inv_n,
        );
    }
    if ansi_n > 0 {
        let _ = collector.apply_count(
            PolicyAction::Sanitise,
            6033,
            "TXT-ANSI-ESCAPE",
            "text.control_chars",
            safe_name,
            format!("Stripped {ansi_n} ANSI terminal escape / control sequence(s)"),
            "high",
            ansi_n,
        );
    }

    // For Markdown, neutralize `javascript:` / `vbscript:` / `data:text/html` links and raw `<script>` tags
    if is_md {
        let lower = cleaned.to_ascii_lowercase();
        if lower.contains("javascript:")
            || lower.contains("vbscript:")
            || lower.contains("data:text/html")
            || lower.contains("<script")
            || lower.contains("<iframe")
        {
            let mut safe_lines = Vec::new();
            let mut stripped_md = 0u32;
            for line in cleaned.split('\n') {
                let ll = line.to_ascii_lowercase();
                if ll.contains("<script") || ll.contains("</script") || ll.contains("<iframe") {
                    stripped_md += 1;
                    continue;
                }
                let mut l = line.to_string();
                for pat in ["javascript:", "vbscript:", "data:text/html"] {
                    while let Some(pos) = l.to_ascii_lowercase().find(pat) {
                        l.replace_range(pos..pos + pat.len(), "blocked:");
                        stripped_md += 1;
                    }
                }
                safe_lines.push(l);
            }
            if stripped_md > 0 {
                let _ = collector.apply_count(
                    policy.html_svg.external_uris,
                    6034,
                    "MD-ACTIVE-LINK",
                    "html.javascript_uris",
                    safe_name,
                    format!(
                        "Neutralized {stripped_md} active HTML/script/URI payload(s) in Markdown"
                    ),
                    "high",
                    stripped_md,
                );
                if collector.disallowed {
                    return (
                        collector.into_report(
                            CdrOutcome::Disallowed,
                            policy,
                            "text-cdr",
                            file_type,
                            original_filename,
                            safe_name.to_string(),
                            mime.to_string(),
                            bytes.len(),
                            0,
                            original_sha256,
                            String::new(),
                            "extension / metadata",
                            started,
                            Vec::new(),
                            None,
                        ),
                        None,
                    );
                }
                cleaned = safe_lines.join("\n");
            }
        }
    }

    let out_bytes = cleaned.into_bytes();
    let outcome = if collector.modified {
        collector.push_remedy_item(make_item(
            6035,
            "TXT-REBUILT",
            "text.structure",
            safe_name,
            "Rebuilt clean UTF-8 text document",
            "low",
            "remedied",
            1,
        ));
        CdrOutcome::Sanitised
    } else {
        CdrOutcome::Clean
    };
    let out_sha = sha256_hex(&out_bytes);
    (
        collector.into_report(
            outcome,
            policy,
            "text-cdr",
            file_type,
            original_filename,
            safe_name.to_string(),
            mime.to_string(),
            bytes.len(),
            out_bytes.len(),
            original_sha256,
            out_sha,
            "extension / metadata",
            started,
            Vec::new(),
            None,
        ),
        Some(out_bytes),
    )
}
