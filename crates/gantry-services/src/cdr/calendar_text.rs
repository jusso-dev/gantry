//! Pure-Rust CDR engines for iCalendar (`.ics`), vCard (`.vcf`), and Plain Text / Markdown
//! (`.txt`, `.md`) with Trojan Source BiDi, Unicode Tag steganography, ANSI escape, and active
//! URI/attachment sanitization.

use std::time::Instant;

use gantry_models::{CdrAnalysisReport, CdrOutcome, CdrPolicy, PolicyAction, ProcessingResultCode};

use super::{file_name, make_item, markdown, sha256_hex, ReportCollector};
use crate::visible_text::is_invisible;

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
    let is_code = file_type.starts_with("code/") && file_type != "code/json";
    if is_code || file_type.starts_with("executable/") {
        return false;
    }
    file_type == "text/markdown" || file_name::is_plain_text(lower_name, file_type == "text/plain")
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

/// Whether nobody sees `c`, so that it can hide something. A soft hyphen shows at the end of a line,
/// and the selectors for emoji and for Mongolian letters change what comes before them.
fn is_invisible_stego_char(c: char) -> bool {
    is_invisible(c)
        && !is_bidi_control(c)
        && !is_variation_selector(c)
        && !matches!(c, '\0' | '\u{AD}' | '\u{180B}'..='\u{180F}')
}

fn is_variation_selector(c: char) -> bool {
    matches!(c, '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}')
}

/// Strip ANSI/VT100 CSI (`ESC [ ...`), OSC (`ESC ] ... BEL/ST`), and raw dangerous control chars. There is
/// nothing left to strip from what comes out.
pub(super) fn strip_ansi_and_invisible(input: &str) -> (String, u32, u32, u32) {
    let is_kept = |c: char| {
        !(c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
            && !is_bidi_control(c)
            && !is_invisible_stego_char(c)
            && !is_variation_selector(c)
    };
    if input.chars().all(is_kept) {
        return (input.to_string(), 0, 0, 0);
    }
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
                        // CSI sequence: ESC [ <params 0x20..=0x3F> <final 0x40..=0x7E>
                        i += 1;
                        while i < chars.len() && (' '..='?').contains(&chars[i]) {
                            i += 1;
                        }
                        if i < chars.len() && ('@'..='~').contains(&chars[i]) {
                            i += 1;
                        }
                    }
                    ']' => {
                        // OSC sequence: ESC ] ... (BEL or ESC \). Without an end in its line, only
                        // its start goes, so that it does not take the rest of the text with it.
                        i += 1;
                        let ends = |c: &char| matches!(c, '\x07' | '\x1B' | '\n' | '\r');
                        let end = chars[i..].iter().position(ends).map(|n| i + n);
                        match end.map(|end| (end, chars[end], chars.get(end + 1))) {
                            Some((end, '\x07', _)) => i = end + 1,
                            Some((end, '\x1B', Some('\\'))) => i = end + 2,
                            _ => {}
                        }
                    }
                    // The second character of a short sequence, but never the end of a line.
                    ' '..='~' => {
                        i += 1;
                    }
                    _ => {}
                }
            }
            continue;
        }
        if is_bidi_control(ch) {
            bidi_count += 1;
            i += 1;
            continue;
        }
        // Zero-width joiners shape Persian and Indic text and hold emoji sequences together, so
        // keep one that sits between two non-ASCII characters which are kept too.
        let joins_text = matches!(ch, '\u{200C}' | '\u{200D}')
            && [out.chars().next_back(), chars.get(i + 1).copied()]
                .into_iter()
                .all(|c| {
                    c.is_some_and(|c| {
                        !c.is_ascii()
                            && !c.is_control()
                            && !is_invisible_stego_char(c)
                            && !is_bidi_control(c)
                    })
                });
        if joins_text {
            out.push(ch);
            i += 1;
            continue;
        }
        // One after another selects nothing, but a row of them can hold a message.
        let is_extra =
            is_variation_selector(ch) && out.chars().next_back().is_none_or(is_variation_selector);
        if is_invisible_stego_char(ch) || is_extra {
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

/// Value of a content line: the text after the first colon that is not inside a quoted parameter.
fn rfc_prop_value(line: &str) -> &str {
    let mut in_quotes = false;
    for (i, b) in line.bytes().enumerate() {
        match b {
            b'"' => in_quotes = !in_quotes,
            b':' if !in_quotes => return &line[i + 1..],
            _ => {}
        }
    }
    ""
}

/// Decide whether one iCalendar property is removed. A property can carry a URI in its parameters
/// (`ALTREP="javascript:..."`) as well as its value, so the whole line is checked. The caller must
/// stop if this leaves `collector.disallowed` set.
fn should_strip_ics_property(
    collector: &mut ReportCollector,
    policy: &CdrPolicy,
    prop: &str,
    line: &str,
    scope: &str,
) -> bool {
    let mut strip = false;
    let mut check = |action, id, code: &str, cat: &str, desc: String, risk: &str| {
        if !strip && !collector.disallowed {
            strip = collector.apply(action, id, code, cat, format!("{scope}/{prop}"), desc, risk);
        }
    };
    if prop == "ATTACH" {
        check(
            policy.ooxml.embedded_files,
            6013,
            "ICS-ATTACH",
            "ics.attachments",
            format!("Stripped ATTACH property from {scope}"),
            "high",
        );
    }
    if prop == "X-ALT-DESC" {
        check(
            policy.html_svg.scripts,
            6014,
            "ICS-HTML-ALT",
            "ics.active_content",
            "Stripped X-ALT-DESC HTML description payload from iCalendar".to_string(),
            "high",
        );
    }
    if contains_exec_uri(line) {
        check(
            policy.html_svg.external_uris,
            6015,
            "ICS-EXEC-URI",
            "ics.active_content",
            format!("Stripped executable URI in iCalendar property '{prop}'"),
            "high",
        );
    }
    if matches!(prop, "URL" | "IMAGE" | "SOURCE" | "CONFERENCE") {
        check(
            policy.ooxml.external_links,
            6016,
            "ICS-EXT-URI",
            "ics.external_links",
            format!("Stripped external URI property '{prop}' from iCalendar"),
            "medium",
        );
    }
    if prop.starts_with("X-") {
        check(
            policy.ooxml.metadata,
            6017,
            "ICS-XMETA",
            "ics.metadata",
            format!("Stripped vendor metadata header '{prop}' from iCalendar"),
            "low",
        );
    }
    strip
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
    // Lines of the alarm being read. It is kept or dropped as a whole once its action is known.
    let mut alarm: Option<Vec<String>> = None;
    let mut alarm_runs_program = false;

    for line in lines {
        let prop = rfc_prop_name_upper(&line);
        if line.eq_ignore_ascii_case("BEGIN:VALARM") {
            alarm = Some(vec![line]);
            alarm_runs_program = false;
            continue;
        }
        if line.eq_ignore_ascii_case("END:VALARM") {
            if let Some(mut lines) = alarm.take() {
                lines.push(line);
                let strip = alarm_runs_program
                    && collector.apply(
                        policy.html_svg.scripts,
                        6012,
                        "ICS-VALARM-PROCEDURE",
                        "ics.active_content",
                        "VALARM/ACTION:PROCEDURE",
                        "Stripped executable VALARM ACTION:PROCEDURE block from iCalendar",
                        "high",
                    );
                if collector.disallowed {
                    break;
                }
                if !strip {
                    out_lines.append(&mut lines);
                }
                continue;
            }
        }
        if alarm.is_some()
            && prop == "ACTION"
            && rfc_prop_value(&line)
                .trim()
                .eq_ignore_ascii_case("PROCEDURE")
        {
            alarm_runs_program = true;
        }
        let scope = if alarm.is_some() {
            "VALARM"
        } else {
            "VCALENDAR"
        };
        let strip = should_strip_ics_property(&mut collector, policy, &prop, &line, scope);
        if collector.disallowed {
            break;
        }
        if strip {
            continue;
        }
        match alarm.as_mut() {
            Some(lines) => lines.push(line),
            None => out_lines.push(line),
        }
    }
    // An alarm that never ends swallows everything after it, including the end of the calendar.
    if alarm.is_some() && !collector.disallowed {
        collector.record_issue(
            6010,
            "ICS-MALFORMED",
            "ics.structure",
            safe_name,
            "Malformed iCalendar: VALARM block is not closed",
            "high",
            ProcessingResultCode::Rejected,
        );
    }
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

        if contains_exec_uri(&line) {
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

    // Kept, because it tells older programs that the text is UTF-8.
    const MARK: &[u8] = b"\xEF\xBB\xBF";
    let unmarked = bytes.strip_prefix(MARK).unwrap_or(bytes);
    let Ok(raw_text) = std::str::from_utf8(unmarked) else {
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

    if is_md {
        let (safe_text, stripped_md) = markdown::without_active_markup(&cleaned);
        if stripped_md > 0 {
            let strip = collector.apply_count(
                policy.html_svg.external_uris,
                6034,
                "MD-ACTIVE-LINK",
                "html.javascript_uris",
                safe_name,
                format!("Neutralized {stripped_md} active HTML/script/URI payload(s) in Markdown"),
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
            if strip {
                cleaned = safe_text;
            }
        }
    }

    let mut out_bytes = cleaned.into_bytes();
    if unmarked.len() != bytes.len() {
        out_bytes.splice(..0, MARK.iter().copied());
    }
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

#[cfg(test)]
mod tests {
    use super::strip_ansi_and_invisible;

    /// Files are cleaned again until nothing changes, so one that needs many rounds would take long.
    #[test]
    fn nothing_is_left_to_strip_the_second_time() {
        const LETTERS: [char; 12] = [
            'a', '[', ']', '\\', '\n', '\x07', '\x1B', '\u{85}', 'é', '\u{200D}', '\u{FE0F}',
            '\u{202E}',
        ];
        for length in 1..=5u32 {
            for mut n in 0..LETTERS.len().pow(length) {
                let mut text = String::new();
                for _ in 0..length {
                    text.push(LETTERS[n % LETTERS.len()]);
                    n /= LETTERS.len();
                }
                let once = strip_ansi_and_invisible(&text).0;
                assert_eq!(
                    strip_ansi_and_invisible(&once),
                    (once.clone(), 0, 0, 0),
                    "{text:?}"
                );
                assert_eq!(
                    once.matches('\n').count(),
                    text.matches('\n').count(),
                    "{text:?}"
                );
            }
        }
        // Emoji and Persian words keep the characters that join them.
        for kept in ["👨\u{200D}👩\u{200D}👧", "می\u{200C}خواهم", "❤\u{FE0F}"] {
            assert_eq!(strip_ansi_and_invisible(kept).0, kept);
        }
    }

    #[test]
    fn many_codes_without_an_end_do_not_take_long() {
        for code in ["\x1B]", "\x1B[", "\x1B", "\x1B]a", "\x1B[1;"] {
            let started = std::time::Instant::now();
            strip_ansi_and_invisible(&code.repeat(1_000_000));
            assert!(started.elapsed().as_secs() < 20, "{code:?}");
        }
    }
}
