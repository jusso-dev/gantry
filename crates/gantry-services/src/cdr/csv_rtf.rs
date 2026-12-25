use std::time::Instant;

use gantry_models::{CdrAnalysisReport, CdrOutcome, CdrPolicy, PolicyAction, ProcessingResultCode};

use super::calendar_text::strip_ansi_and_invisible;
use super::text_encoding::{decode_utf16_strict, detect_bomless_utf16};
use super::{is_timed_out, make_item, protect_bytes_with_depth, sha256_hex, ReportCollector};

const MAX_RTF_DEPTH: usize = 64;

/// Dangerous RTF destination groups stripped completely (both `{\dest ...}` and `{\*\dest ...}`).
const DANGEROUS_RTF_DESTINATIONS: &[&str] = &[
    "object",
    "objdata",
    "objclass",
    "objocx",
    "objhtml",
    "objupdate",
    "objautlink",
    "objlink",
    "objemb",
    "objicemb",
    "objpub",
    "objsub",
    "field",
    "fldinst",
    "datafield",
    "formfield",
    "datastore",
    "themedata",
    "colorschememapping",
    "xmlnstbl",
    "mmathpr",
    "template",
    "oleclsid",
    "linkval",
    "hyperlink",
];

/// Those of them that Word puts in every file it saves.
const ROUTINE_RTF_DESTINATIONS: &[&str] = &[
    "colorschememapping",
    "datastore",
    "mmathpr",
    "themedata",
    "xmlnstbl",
];

/// Standalone raw RTF control words stripped if encountered outside a stripped destination group
/// (includes every entry of `DANGEROUS_RTF_DESTINATIONS` so root-group placement cannot bypass stripping).
const DANGEROUS_RTF_CONTROL_WORDS: &[&str] = &[
    "dde",
    "ddeauto",
    "include",
    "import",
    "object",
    "objdata",
    "objclass",
    "objocx",
    "objhtml",
    "objupdate",
    "objautlink",
    "objlink",
    "objemb",
    "objicemb",
    "objpub",
    "objsub",
    "field",
    "fldinst",
    "datafield",
    "formfield",
    "datastore",
    "themedata",
    "colorschememapping",
    "xmlnstbl",
    "mmathpr",
    "template",
    "oleclsid",
    "linkval",
    "hyperlink",
    "bin",
];

// ============================================================================
// CSV Content Disarm & Reconstruction (Formula / DDE Injection Neutralization)
// ============================================================================

/// Detect whether the input should be routed through the CSV CDR sanitizer.
///
/// NOTE: Does NOT reject inputs containing NUL bytes (`0x00`) when file_type or extension
/// identifies CSV/TSV so UTF-16 and NUL-padded CSVs enter `protect_csv` and are decoded/sanitized
/// or rejected fail-closed rather than passing through as `Unsupported`.
pub(crate) fn looks_like_csv(bytes: &[u8], file_type: &str, lower_name: &str) -> bool {
    if bytes.is_empty() {
        return false;
    }
    // Reject obvious binary/container signatures even if renamed to .csv
    if bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"%PDF-")
        || bytes.starts_with(b"\x89PNG\r\n\x1a\n")
        || bytes.starts_with(&[0xFF, 0xD8, 0xFF])
        || looks_like_rtf(bytes)
    {
        return false;
    }
    matches!(
        file_type,
        "text/csv" | "document/csv" | "text/tab-separated-values"
    ) || lower_name.ends_with(".csv")
        || lower_name.ends_with(".tsv")
}

#[derive(Debug, Clone)]
struct CsvCell {
    value: String,
    was_quoted: bool,
}

/// True when a value starting with `+` or `-` can only be a number, an amount of money or a phone
/// number: `-123.45`, `-1,234.56`, `-$5.00`, `+61 412 345 678`, `-0.5e-3`, or a lone `-`.
/// It holds no letters, operators or `!`, so it cannot call a function or reach another program.
fn is_plain_signed_number(trimmed: &str) -> bool {
    let Some(rest) = trimmed.strip_prefix(['+', '-']) else {
        return false;
    };
    if rest.is_empty() {
        return true;
    }
    let mantissa = match rest.split_once(['e', 'E']) {
        Some((m, exp)) => {
            let digits = exp.strip_prefix(['+', '-']).unwrap_or(exp);
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            m
        }
        None => rest,
    };
    mantissa.contains(|c: char| c.is_ascii_digit())
        && mantissa.chars().all(|c| {
            c.is_ascii_digit()
                || matches!(
                    c,
                    ' ' | ',' | '.' | '-' | '(' | ')' | '%' | '$' | '€' | '£' | '¥'
                )
        })
}

/// Detect spreadsheet formula / DDE injection triggers (`=`, `+`, `-`, `@`, `|`, `\t`, `\r`, `\n`,
/// ASCII control characters, Unicode whitespace, or BOMs preceding triggers) while allowing
/// benign signed numbers such as `-123.45` or `+42`.
fn is_dangerous_csv_cell(val: &str) -> bool {
    let is_filler = |c: char| c.is_whitespace() || c.is_control() || c == '\u{FEFF}';
    let trimmed = val.trim_start_matches(is_filler);
    // A cell with only a tab or a space in it holds nothing to run.
    let (Some(raw_first), Some(first)) = (val.chars().next(), trimmed.chars().next()) else {
        return false;
    };
    if matches!(raw_first, '\t' | '\r' | '\n' | '=' | '@' | '|')
        || raw_first.is_control()
        || raw_first == '\u{FEFF}'
    {
        return true;
    }
    match first {
        '=' | '@' | '|' | '\t' | '\r' | '\n' => true,
        // Spreadsheets in East Asian locales accept the fullwidth forms too.
        '＝' | '＠' | '＋' | '－' => true,
        '+' | '-' => !is_plain_signed_number(trimmed.trim_end_matches(is_filler)),
        _ => false,
    }
}

/// Offsets inside a cell where a formula would start if the file were split differently.
///
/// Spreadsheets choose their own separator, often from the user's regional settings. Where that is
/// a semicolon, `a,b;=cmd|...` holds a live formula even though every other cell uses commas.
///
/// A formula needs a function call, a DDE command, or a link to another file to do any harm, so
/// ordinary text such as `Smith; +61 400 000 000` is left alone. `risky_later` says whether later
/// cells in the row have one of those, because split differently they are part of the same cell.
/// `next` is the cell after this one.
fn formulas_after_other_separators(
    value: &str,
    separator: u8,
    risky_later: bool,
    next: Option<&str>,
) -> Vec<usize> {
    let mut starts = Vec::new();
    for other in [',', ';', '\t', '|'] {
        if other == separator as char {
            continue;
        }
        let splits = [other, '\n', '\r'];
        for (at, _) in value.match_indices(splits) {
            let mut cells = value[at + 1..].splitn(2, splits);
            let cell = cells.next().unwrap_or_default();
            let runs_on = cells.next().is_none();
            let shown = cell.trim_start_matches(|c: char| c == '"' || c.is_whitespace());
            let is_formula = shown.starts_with(['=', '＝']);
            let is_dangerous = is_dangerous_csv_cell(shown)
                && (is_formula || is_risky(cell) || (runs_on && risky_later));
            if is_dangerous || (runs_on && carries_on(shown, separator, next)) {
                starts.push(at + 1);
            }
        }
    }
    starts.sort_unstable();
    starts.dedup();
    starts
}

/// Whether the separator after `number` could be read as part of a formula instead.
///
/// Where the decimal sign is a comma, `-5,0*cmd|...` is one cell that starts with -5.0, although
/// neither half looks like a formula when split at the comma. White space is allowed too, so a tab
/// can do the same.
fn carries_on(number: &str, separator: u8, next: Option<&str>) -> bool {
    let Some(next) = next.filter(|_| matches!(separator, b',' | b'\t')) else {
        return false;
    };
    let number = number.trim_matches(|c: char| c.is_whitespace() || c.is_control());
    if !is_plain_signed_number(number) || !is_risky(next) {
        return false;
    }
    let next = next.trim_start();
    let rest = next.trim_start_matches(|c: char| c.is_ascii_digit() || c == '%' || c == ' ');
    rest.starts_with(['*', '/', '^', '&', '<', '>'])
        || (rest.len() < next.len() && rest.starts_with(['+', '-', '=']))
}

fn is_risky(cell: &str) -> bool {
    cell.contains(['(', '|', '!'])
}

/// Decode CSV bytes supporting UTF-8 (with/without BOM), UTF-16LE/BE (with/without BOM),
/// and stripping embedded NUL bytes. Returns `(decoded_text, had_utf8_bom, encoding_normalized, nul_stripped)`.
fn decode_csv_input(bytes: &[u8]) -> Result<(String, bool, bool, usize), &'static str> {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let mut s = decode_utf16_strict(&bytes[2..], true)?;
        let nul_count = s.matches('\0').count();
        if nul_count > 0 {
            s = s.replace('\0', "");
        }
        return Ok((s, false, true, nul_count));
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let mut s = decode_utf16_strict(&bytes[2..], false)?;
        let nul_count = s.matches('\0').count();
        if nul_count > 0 {
            s = s.replace('\0', "");
        }
        return Ok((s, false, true, nul_count));
    }
    if let Some(little_endian) = detect_bomless_utf16(bytes) {
        let mut s = decode_utf16_strict(bytes, little_endian)?;
        let nul_count = s.matches('\0').count();
        if nul_count > 0 {
            s = s.replace('\0', "");
        }
        return Ok((s, false, true, nul_count));
    }

    let (had_bom, text_bytes) = if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        (true, &bytes[3..])
    } else {
        (false, bytes)
    };

    if text_bytes.contains(&0) {
        let stripped: Vec<u8> = text_bytes.iter().copied().filter(|&b| b != 0).collect();
        let nul_count = text_bytes.len() - stripped.len();
        let s =
            String::from_utf8(stripped).map_err(|_| "invalid UTF-8 byte sequences in CSV input")?;
        return Ok((s, had_bom, false, nul_count));
    }

    let s =
        std::str::from_utf8(text_bytes).map_err(|_| "invalid UTF-8 byte sequences in CSV input")?;
    Ok((s.to_string(), had_bom, false, 0))
}

/// Inspect the first line of CSV text for an Excel `sep=<char>` delimiter directive
/// (e.g. `sep=;`, `"sep=;"`, `SEP=\t`).
/// Returns `Ok(Some((delimiter_byte, rest_of_text)))`, `Ok(None)`, or `Err(reason)` if malformed.
fn parse_excel_sep_directive(text: &str) -> Result<Option<(u8, &str)>, &'static str> {
    let (first_line, rest) = match text.find('\n') {
        Some(nl) => {
            let line = text[..nl].strip_suffix('\r').unwrap_or(&text[..nl]);
            (line, &text[nl + 1..])
        }
        None => {
            let line = text.strip_suffix('\r').unwrap_or(text);
            (line, "")
        }
    };
    let trimmed = first_line
        .trim_start_matches('\u{FEFF}')
        .trim_matches(|c: char| c == ' ');
    let unquoted = if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };
    if unquoted
        .get(..4)
        .is_some_and(|start| start.eq_ignore_ascii_case("sep="))
    {
        let delim_part = &unquoted[4..];
        let b = delim_part.as_bytes();
        if b.len() == 1 && !matches!(b[0], b'"' | b'\r' | b'\n' | 0) {
            return Ok(Some((b[0], rest)));
        }
        return Err("invalid Excel sep= delimiter directive in CSV input");
    }
    Ok(None)
}

/// Detect alternate single-byte delimiters (`;`, `\t`, `|`) in `.csv` files when `,` is absent
/// from the first non-empty line outside quotes.
fn detect_csv_delimiter(text: &str, is_tsv: bool) -> u8 {
    if is_tsv {
        return b'\t';
    }
    // Rows can also end in a lone carriage return, as `parse_csv_records` allows.
    let first_line = text
        .split(['\n', '\r'])
        // Cleaning removes control characters, so a row must count as blank with or without them. A
        // row of tabs is not blank: it says what the separator is.
        .find(|l| {
            l.chars()
                .any(|c| c == '\t' || !(c == ' ' || c.is_control()))
        })
        .unwrap_or("");
    let mut in_quotes = false;
    let mut comma_count = 0usize;
    let mut semi_count = 0usize;
    let mut tab_count = 0usize;
    let mut pipe_count = 0usize;
    for &b in first_line.as_bytes() {
        if b == b'"' {
            in_quotes = !in_quotes;
        } else if !in_quotes {
            match b {
                b',' => comma_count += 1,
                b';' => semi_count += 1,
                b'\t' => tab_count += 1,
                b'|' => pipe_count += 1,
                _ => {}
            }
        }
    }
    if comma_count > 0 {
        b','
    } else if semi_count > 0 {
        b';'
    } else if tab_count > 0 {
        b'\t'
    } else if pipe_count > 0 {
        b'|'
    } else {
        b','
    }
}

/// Strict RFC 4180 CSV/TSV parser respecting `max_cells` and per-file timeout.
fn parse_csv_records(
    input: &str,
    delimiter: u8,
    max_cells: usize,
    started: Instant,
    policy: &CdrPolicy,
) -> Result<(Vec<Vec<CsvCell>>, &'static str, bool), CsvParseError> {
    let bytes = input.as_bytes();
    let line_ending = if bytes.windows(2).any(|w| w == b"\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let trailing_newline = input.ends_with('\n');

    let mut records: Vec<Vec<CsvCell>> = Vec::new();
    let mut current_row: Vec<CsvCell> = Vec::new();
    let mut total_cells = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        if total_cells.is_multiple_of(1024) && is_timed_out(started, policy) {
            return Err(CsvParseError::Timeout);
        }

        total_cells = total_cells.saturating_add(1);
        if total_cells > max_cells {
            return Err(CsvParseError::CellLimit(total_cells));
        }

        let cell = if bytes[i] == b'"' {
            i += 1;
            let mut val = Vec::new();
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == b'"' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                        val.push(b'"');
                        i += 2;
                    } else {
                        i += 1;
                        closed = true;
                        break;
                    }
                } else {
                    val.push(bytes[i]);
                    i += 1;
                }
            }
            if !closed {
                return Err(CsvParseError::Malformed("unclosed quoted CSV field"));
            }
            if i < bytes.len() && bytes[i] != delimiter && bytes[i] != b'\r' && bytes[i] != b'\n' {
                return Err(CsvParseError::Malformed(
                    "unexpected characters after closing quote in CSV field",
                ));
            }
            let s = String::from_utf8(val)
                .map_err(|_| CsvParseError::Malformed("invalid UTF-8 in quoted CSV field"))?;
            CsvCell {
                value: s,
                was_quoted: true,
            }
        } else {
            let start = i;
            while i < bytes.len() && bytes[i] != delimiter && bytes[i] != b'\r' && bytes[i] != b'\n'
            {
                if bytes[i] == b'"' {
                    return Err(CsvParseError::Malformed(
                        "unescaped quote inside unquoted CSV field",
                    ));
                }
                i += 1;
            }
            CsvCell {
                value: input[start..i].to_string(),
                was_quoted: false,
            }
        };

        current_row.push(cell);

        if i < bytes.len() && bytes[i] == delimiter {
            i += 1;
            // Trailing delimiter at end of line or EOF implies an empty final field on this row
            if i == bytes.len() || bytes[i] == b'\r' || bytes[i] == b'\n' {
                total_cells = total_cells.saturating_add(1);
                if total_cells > max_cells {
                    return Err(CsvParseError::CellLimit(total_cells));
                }
                current_row.push(CsvCell {
                    value: String::new(),
                    was_quoted: false,
                });
                if i < bytes.len() {
                    if bytes[i] == b'\r' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                records.push(std::mem::take(&mut current_row));
            }
        } else if i < bytes.len() && bytes[i] == b'\r' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                i += 2;
            } else {
                i += 1;
            }
            records.push(std::mem::take(&mut current_row));
        } else if i < bytes.len() && bytes[i] == b'\n' {
            i += 1;
            records.push(std::mem::take(&mut current_row));
        }
    }

    if !current_row.is_empty() {
        records.push(current_row);
    }

    Ok((records, line_ending, trailing_newline))
}

enum CsvParseError {
    Malformed(&'static str),
    CellLimit(usize),
    Timeout,
}

fn serialize_csv_records(
    records: &[Vec<CsvCell>],
    delimiter: u8,
    line_ending: &str,
    trailing_newline: bool,
    had_utf8_bom: bool,
) -> Vec<u8> {
    let delim_char = delimiter as char;
    let mut out = String::new();
    if had_utf8_bom {
        out.push('\u{FEFF}');
    }
    for (r_idx, row) in records.iter().enumerate() {
        if r_idx > 0 {
            out.push_str(line_ending);
        }
        for (c_idx, cell) in row.iter().enumerate() {
            if c_idx > 0 {
                out.push(delim_char);
            }
            let needs_quotes = cell.was_quoted
                || cell.value.contains(delim_char)
                || cell.value.contains('"')
                || cell.value.contains('\n')
                || cell.value.contains('\r');
            if needs_quotes {
                out.push('"');
                for ch in cell.value.chars() {
                    if ch == '"' {
                        out.push_str("\"\"");
                    } else {
                        out.push(ch);
                    }
                }
                out.push('"');
            } else {
                out.push_str(&cell.value);
            }
        }
    }
    if trailing_newline && !records.is_empty() {
        out.push_str(line_ending);
    }
    out.into_bytes()
}

/// Pure-Rust RFC 4180 CSV Content Disarm & Reconstruction engine.
///
/// Neutralizes spreadsheet formula / DDE injection cells (`=`, `+`, `-`, `@`, `\t`, `\r`)
/// by prefixing `'` (`6005` `CSV-FORMULA`) while preserving plain signed numeric values.
/// Strictly Pass-1 → Pass-2 idempotent and fail-closed on malformed quotes or cell-count bombs.
#[allow(clippy::too_many_arguments)]
pub(crate) fn protect_csv(
    bytes: &[u8],
    file_type: &str,
    filename: &str,
    safe_name: &str,
    original_sha256: &str,
    policy: &CdrPolicy,
    started: Instant,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    let mut collector = ReportCollector::new();
    let lower_name = safe_name.to_ascii_lowercase();
    let is_tsv = lower_name.ends_with(".tsv") || file_type == "text/tab-separated-values";
    let output_delimiter = if is_tsv { b'\t' } else { b',' };
    let mime = if is_tsv {
        "text/tab-separated-values".to_string()
    } else {
        "text/csv".to_string()
    };

    // Decoding can reveal another kind of file, so what comes out gets every check that a new file
    // does. It has no NUL bytes left, so it is not decoded a second time.
    let mut unseen = 0;
    let decoded = decode_csv_input(bytes).and_then(|mut decoded| {
        // A terminal acts on some characters, and others hide text or change its order.
        let (clean, bidi, invisible, control) = strip_ansi_and_invisible(&decoded.0);
        unseen = bidi + invisible + control;
        let before = std::mem::replace(&mut decoded.0, clean);
        // The check of text that was only decoded strips it too.
        let new_text = match &decoded {
            (_, _, encoding_changed, nuls) if *encoding_changed || *nuls > 0 => &before,
            (clean, ..) if unseen > 0 => clean,
            _ => return Ok(decoded),
        };
        if new_text.is_empty() {
            return Ok(decoded);
        }
        let (report, _) = protect_bytes_with_depth(
            new_text.as_bytes(),
            file_type,
            filename,
            policy,
            0,
            &mut 0,
            started,
        );
        match (report.outcome, report.engine.as_str()) {
            (CdrOutcome::Clean | CdrOutcome::Sanitised, "csv-cdr") => Ok(decoded),
            _ => Err("not acceptable as CSV text once decoded"),
        }
    });
    let (decoded_text, had_bom, encoding_normalized, nul_stripped) = match decoded {
        Ok(v) => v,
        Err(reason) => {
            collector.record_issue(
                6005,
                "CSV-MALFORMED",
                "csv.formula_injection",
                safe_name,
                format!("Rejected CSV input: {reason}"),
                "high",
                ProcessingResultCode::Rejected,
            );
            return (
                collector.into_report(
                    CdrOutcome::Disallowed,
                    policy,
                    "csv-cdr",
                    file_type,
                    filename,
                    safe_name.to_string(),
                    mime,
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
    };

    if encoding_normalized {
        collector.record_remedy(
            6005,
            "CSV-ENCODING",
            "csv.formula_injection",
            safe_name,
            "Transcoded UTF-16 CSV input to canonical UTF-8 for formula inspection",
            "medium",
        );
    }
    if nul_stripped > 0 {
        collector.record_remedy(
            6005,
            "CSV-NUL",
            "csv.formula_injection",
            safe_name,
            format!("Stripped {nul_stripped} embedded NUL byte(s) from CSV input"),
            "medium",
        );
    }

    if unseen > 0 {
        let _ = collector.apply_count(
            PolicyAction::Sanitise,
            6005,
            "CSV-CTRL-BIDI",
            "csv.control_chars",
            safe_name,
            format!(
                "Stripped {unseen} terminal escape, direction, or invisible character(s) from CSV"
            ),
            "high",
            unseen,
        );
    }

    let (parse_delimiter, text, stripped_sep) = match parse_excel_sep_directive(&decoded_text) {
        Ok(Some((sep_delim, rest))) => {
            let action = policy.ooxml.dde_connections;
            let strip = collector.apply(
                action,
                6005,
                "CSV-FORMULA",
                "csv.formula_injection",
                format!("{safe_name} (R1)"),
                format!(
                    "Stripped Excel 'sep={}' delimiter directive and normalized CSV delimiter",
                    sep_delim as char
                ),
                "high",
            );
            if collector.disallowed {
                return (
                    collector.into_report(
                        CdrOutcome::Disallowed,
                        policy,
                        "csv-cdr",
                        file_type,
                        filename,
                        safe_name.to_string(),
                        mime,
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
                (sep_delim, rest, true)
            } else {
                (sep_delim, decoded_text.as_str(), false)
            }
        }
        Ok(None) => {
            let detected = detect_csv_delimiter(&decoded_text, is_tsv);
            (detected, decoded_text.as_str(), false)
        }
        Err(reason) => {
            collector.record_issue(
                6005,
                "CSV-MALFORMED",
                "csv.formula_injection",
                safe_name,
                format!("Rejected malformed CSV document: {reason}"),
                "high",
                ProcessingResultCode::Rejected,
            );
            return (
                collector.into_report(
                    CdrOutcome::Disallowed,
                    policy,
                    "csv-cdr",
                    file_type,
                    filename,
                    safe_name.to_string(),
                    mime,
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
    };
    let final_delimiter = if stripped_sep {
        output_delimiter
    } else {
        parse_delimiter
    };

    let (mut records, line_ending, trailing_newline) = match parse_csv_records(
        text,
        parse_delimiter,
        policy.sys.max_element_count(),
        started,
        policy,
    ) {
        Ok(parsed) => parsed,
        Err(CsvParseError::Malformed(reason)) => {
            collector.record_issue(
                6005,
                "CSV-MALFORMED",
                "csv.formula_injection",
                safe_name,
                format!("Rejected malformed RFC 4180 CSV document: {reason}"),
                "high",
                ProcessingResultCode::Rejected,
            );
            return (
                collector.into_report(
                    CdrOutcome::Disallowed,
                    policy,
                    "csv-cdr",
                    file_type,
                    filename,
                    safe_name.to_string(),
                    mime,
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
        Err(CsvParseError::CellLimit(count)) => {
            collector.object_count = count;
            collector.record_issue(
                9004,
                "SYS-OBJLIMIT",
                "sys.limits",
                safe_name,
                format!(
                    "The table has more cells than the limit of {}",
                    policy.sys.max_element_count()
                ),
                "high",
                ProcessingResultCode::StructuralLimitExceeded,
            );
            return (
                collector.into_report(
                    CdrOutcome::Disallowed,
                    policy,
                    "csv-cdr",
                    file_type,
                    filename,
                    safe_name.to_string(),
                    mime,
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
        Err(CsvParseError::Timeout) => {
            collector.record_issue(
                9005,
                "SYS-TIMEOUT",
                "sys.limits",
                safe_name,
                format!("CSV CDR exceeded {}s timeout", policy.sys.timeout_secs),
                "high",
                ProcessingResultCode::TimeoutExceeded,
            );
            return (
                collector.into_report(
                    CdrOutcome::Disallowed,
                    policy,
                    "csv-cdr",
                    file_type,
                    filename,
                    safe_name.to_string(),
                    mime,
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
    };

    let cell_count: usize = records.iter().map(Vec::len).sum();
    collector.object_count = cell_count.max(1);

    // Each cell's row, column, and value with its formulas made harmless.
    let mut dangerous_cells: Vec<(usize, usize, String)> = Vec::new();
    for (r_idx, row) in records.iter().enumerate() {
        let last_risky = row.iter().rposition(|cell| is_risky(&cell.value));
        for (c_idx, cell) in row.iter().enumerate() {
            let is_sylk_header =
                r_idx == 0 && c_idx == 0 && (cell.value == "ID" || cell.value.starts_with("ID;"));
            let risky_later = last_risky.is_some_and(|last| last > c_idx);
            let next = row.get(c_idx + 1).map(|cell| cell.value.as_str());
            let mut fixed = cell.value.clone();
            if is_sylk_header || carries_on(&fixed, final_delimiter, next) {
                fixed.insert(0, '\'');
            }
            // A quote further in can make the text before it look like a formula, so look again
            // until nothing is found. Each round adds a quote, and a quoted formula is not found.
            for _ in 0..=fixed.len() {
                let mut starts =
                    formulas_after_other_separators(&fixed, final_delimiter, risky_later, next);
                if is_dangerous_csv_cell(&fixed) {
                    starts.insert(0, 0);
                }
                if starts.is_empty() {
                    break;
                }
                for start in starts.into_iter().rev() {
                    fixed.insert(start, '\'');
                }
            }
            if fixed != cell.value {
                dangerous_cells.push((r_idx, c_idx, fixed));
            }
        }
    }

    if !dangerous_cells.is_empty() {
        let cnt = dangerous_cells.len() as u32;
        let sample_locs: String = dangerous_cells
            .iter()
            .take(5)
            .map(|(r, c, _)| format!("R{}C{}", r + 1, c + 1))
            .collect::<Vec<_>>()
            .join(", ");
        let action = policy.ooxml.dde_connections;
        if collector.apply_count(
            action,
            6005,
            "CSV-FORMULA",
            "csv.formula_injection",
            format!("{safe_name} ({sample_locs})"),
            format!("Neutralized {cnt} CSV spreadsheet formula / DDE injection cell(s)"),
            "high",
            cnt,
        ) {
            for (r_idx, c_idx, fixed) in dangerous_cells {
                records[r_idx][c_idx].value = fixed;
            }
        }
    }

    if collector.disallowed {
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "csv-cdr",
                file_type,
                filename,
                safe_name.to_string(),
                mime,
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

    if !collector.modified {
        return (
            collector.into_report(
                CdrOutcome::Clean,
                policy,
                "csv-cdr",
                file_type,
                filename,
                safe_name.to_string(),
                mime,
                bytes.len(),
                bytes.len(),
                original_sha256,
                original_sha256.to_string(),
                "extension / metadata",
                started,
                Vec::new(),
                None,
            ),
            Some(bytes.to_vec()),
        );
    }

    let rebuilt = serialize_csv_records(
        &records,
        final_delimiter,
        line_ending,
        trailing_newline,
        had_bom,
    );
    let sanitized_sha256 = sha256_hex(&rebuilt);
    let report = collector.into_report(
        CdrOutcome::Sanitised,
        policy,
        "csv-cdr",
        file_type,
        filename,
        safe_name.to_string(),
        mime,
        bytes.len(),
        rebuilt.len(),
        original_sha256,
        sanitized_sha256,
        "extension / metadata",
        started,
        Vec::new(),
        None,
    );
    (report, Some(rebuilt))
}

// ============================================================================
// RTF Content Disarm & Reconstruction (Strict Brace-Depth-Bounded Parser)
// ============================================================================

/// Detect whether `bytes` begins with an RTF document header matching Microsoft Word's
/// case-insensitive `{\rt` magic prefix (after optional ASCII whitespace).
pub(crate) fn looks_like_rtf(bytes: &[u8]) -> bool {
    let trimmed = skip_ascii_ws(bytes);
    trimmed.len() >= 4
        && trimmed[0] == b'{'
        && trimmed[1] == b'\\'
        && trimmed[2..4].eq_ignore_ascii_case(b"rt")
}

fn skip_ascii_ws(mut bytes: &[u8]) -> &[u8] {
    while let Some(&first) = bytes.first() {
        if matches!(first, b' ' | b'\t' | b'\r' | b'\n') {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    bytes
}

struct RtfGroupFrame {
    /// Byte offset in `out` where this group's opening `{` was written so any dangerous
    /// destination discovered anywhere inside the group can roll back and drop the entire group.
    out_start: usize,
    ignorable: bool,
    saw_content: bool,
}

/// Parse an RTF control word starting at `pos` where `bytes[pos] == b'\\'`.
/// Returns `(word_lower, optional_numeric_param, end_offset_after_optional_space)`.
/// End a control word left open at the end of `out`. Removing a token joins the text on either
/// side of it, so `\ob` + `ject` would otherwise become a live `\object`. RTF readers consume this
/// one space as part of the control word.
fn terminate_open_control_word(out: &mut Vec<u8>) {
    let mut i = out.len();
    while i > 0 && out[i - 1].is_ascii_digit() {
        i -= 1;
    }
    if i > 0 && i < out.len() && out[i - 1] == b'-' {
        i -= 1;
    }
    let word_end = i;
    while i > 0 && out[i - 1].is_ascii_alphabetic() {
        i -= 1;
    }
    let escapes = out[..i].iter().rev().take_while(|&&b| b == b'\\').count();
    if i < word_end && escapes % 2 == 1 {
        out.push(b' ');
    }
}

fn parse_rtf_control_word(bytes: &[u8], pos: usize) -> Option<(String, Option<i64>, usize)> {
    let mut i = pos + 1;
    let name_start = i;
    while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
        i += 1;
        if i - name_start > 64 {
            return None;
        }
    }
    if i == name_start {
        return None;
    }
    let word = std::str::from_utf8(&bytes[name_start..i])
        .ok()?
        .to_ascii_lowercase();

    let num_start = i;
    if i < bytes.len() && bytes[i] == b'-' {
        i += 1;
    }
    let digits_start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
        if i - digits_start > 18 {
            return None;
        }
    }
    let param = if i > digits_start {
        std::str::from_utf8(&bytes[num_start..i])
            .ok()
            .and_then(|s| s.parse::<i64>().ok())
    } else {
        i = num_start;
        None
    };

    if i < bytes.len() && bytes[i] == b' ' {
        i += 1;
    }
    Some((word, param, i))
}

/// Instructions that load something or start a program. What such a field shows is dropped with it.
const BLOCKED_FLDINST_TOKENS: &[&str] = &[
    "DATABASE",
    "DDE",
    "DDEAUTO",
    "EMBED",
    "IMPORT",
    "INCLUDEPICTURE",
    "INCLUDETEXT",
    "LINK",
    "OBJDATA",
];

/// The part of a field that a reader sees.
struct RtfFieldText {
    /// What the field is for, such as `HYPERLINK` or `PAGE`.
    kind: String,
    /// Where that text starts, and the brace that closes the group it is in.
    start: usize,
    close: usize,
    /// How many groups are open at the start, within the field.
    open_groups: usize,
    /// What follows the whole field.
    end: usize,
}

/// Given the position after `\field` in a `{\field ...}` group, find the text that the field shows.
///
/// That is `{\fldrslt ...}` for nearly every kind. A button that runs a macro has it in the
/// instruction, after the name of the macro. Returns `None` for fields that load something and for
/// damaged ones, so that the caller strips the entire group.
fn find_rtf_field_text(
    bytes: &[u8],
    after_field_word: usize,
    max_stream_bytes: u64,
) -> Option<RtfFieldText> {
    let mut pos = after_field_word;
    let mut depth: usize = 1; // already inside `{\field ...}`
    let mut instruction: Option<(usize, usize)> = None;
    let mut result: Option<(usize, usize)> = None;
    // The child group that is open: whether it is the instruction, and where its content starts.
    let mut child: Option<(bool, usize)> = None;
    // The letters of the instruction, where they are, and how deep.
    let mut letters: Vec<(char, usize, usize)> = Vec::new();

    while depth > 0 {
        let in_instruction = depth >= 2 && matches!(child, Some((true, _)));
        match *bytes.get(pos)? {
            0 => return None,
            b'{' => {
                depth += 1;
                if depth > MAX_RTF_DEPTH {
                    return None;
                }
                if depth == 2 {
                    // `{\*\fldinst ...}`, `{\fldinst ...}`, or `{\fldrslt ...}`
                    let mut word = pos + 1;
                    if bytes[word..].starts_with(b"\\*") {
                        word += 2;
                    }
                    child = match parse_rtf_control_word(bytes, word) {
                        Some((w, _, end)) if w == "fldinst" => Some((true, end)),
                        Some((w, _, end)) if w == "fldrslt" => Some((false, end)),
                        _ => None,
                    };
                }
                pos += 1;
            }
            b'}' => {
                if depth == 2 {
                    match child.take() {
                        Some((true, start)) => instruction = instruction.or(Some((start, pos))),
                        Some((false, start)) => result = result.or(Some((start, pos))),
                        None => {}
                    }
                }
                depth -= 1;
                pos += 1;
            }
            b'\\' => match *bytes.get(pos + 1)? {
                b'\'' => pos += 4,
                next if next.is_ascii_alphabetic() => {
                    let (word, param, end) = parse_rtf_control_word(bytes, pos)?;
                    pos = end;
                    if word == "bin" {
                        let len = u64::try_from(param.unwrap_or(0)).ok()?;
                        if len > max_stream_bytes {
                            return None;
                        }
                        pos = pos.checked_add(len as usize)?;
                    }
                }
                _ => pos += 2,
            },
            letter => {
                if in_instruction && instruction.is_none() {
                    letters.push((letter as char, pos, depth - 2));
                }
                pos += 1;
            }
        }
    }

    let (_, instruction_close) = instruction?;
    let text: String = letters.iter().map(|(letter, ..)| *letter).collect();
    let text = text.to_ascii_uppercase();
    let kind: String = text
        .trim_start()
        .chars()
        .take_while(char::is_ascii_alphabetic)
        .take(32)
        .collect();
    let field = |start: usize, close: usize, open_groups: usize| {
        Some(RtfFieldText {
            kind: if kind.is_empty() {
                "FIELD".to_string()
            } else {
                kind.clone()
            },
            start,
            close,
            open_groups,
            end: pos,
        })
    };
    if kind == "MACROBUTTON" {
        // The name of the macro is the second word, and the rest is on the button.
        let mut words = 0;
        let mut in_word = false;
        let shown = letters.iter().position(|(letter, ..)| {
            let starts = !letter.is_ascii_whitespace() && !in_word;
            in_word = !letter.is_ascii_whitespace();
            words += usize::from(starts);
            words == 3
        });
        let (_, start, open) = letters[shown?];
        return field(start, instruction_close, open);
    }
    // Any address can have these words in it, but only its text is kept.
    let mut tokens = text.split(|c: char| !c.is_ascii_alphanumeric());
    if kind != "HYPERLINK" && tokens.any(|token| BLOCKED_FLDINST_TOKENS.contains(&token)) {
        return None;
    }
    let (start, close) = result?;
    field(start, close, 0)
}

/// Pure-Rust RTF Content Disarm & Reconstruction engine.
///
/// Enforces a strict brace-depth-bounded parser (max nesting depth 64; rejects unbalanced braces,
/// invalid `\bin` lengths, trailing polyglot payloads, or non-RTF prefixes with `6007` `RTF-MALFORMED`).
/// Strips active/embedded RTF destination groups (`\object`, `\objdata`, `\field`, `\fldinst`,
/// `\datastore`, `\themedata`, `\colorschememapping`, `\xmlnstbl`, `\mmathPr`, `\template`, `\info`
/// per metadata policy) and raw dangerous control words (`\dde`, `\ddeauto`, `\include`, `\import`)
/// recording `6006` `RTF-ACTIVE`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn protect_rtf(
    bytes: &[u8],
    file_type: &str,
    filename: &str,
    safe_name: &str,
    original_sha256: &str,
    policy: &CdrPolicy,
    started: Instant,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    let mut collector = ReportCollector::new();
    let mime = "application/rtf".to_string();

    let trimmed = skip_ascii_ws(bytes);
    if !looks_like_rtf(trimmed) {
        collector.record_issue(
            6007,
            "RTF-MALFORMED",
            "rtf.structure",
            safe_name,
            "Invalid RTF header: document must begin with '{\\rtf'",
            "high",
            ProcessingResultCode::Rejected,
        );
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "rtf-cdr",
                file_type,
                filename,
                safe_name.to_string(),
                mime,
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

    // Fail closed on non-standard Word-quirk `{\rt` headers missing `f` (e.g. `{\rt1`),
    // and normalize uppercase `{\RTF` headers to canonical lowercase `{\rtf`.
    let has_ci_rtf_prefix = trimmed.len() >= 5 && trimmed[..5].eq_ignore_ascii_case(b"{\\rtf");
    if !has_ci_rtf_prefix {
        collector.record_issue(
            6007,
            "RTF-MALFORMED",
            "rtf.structure",
            safe_name,
            "Rejected non-standard RTF header prefix ('{\\rt' without '{\\rtf')",
            "high",
            ProcessingResultCode::Rejected,
        );
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "rtf-cdr",
                file_type,
                filename,
                safe_name.to_string(),
                mime,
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

    let normalized_header_owned: Option<Vec<u8>> = if !trimmed.starts_with(b"{\\rtf") {
        collector.record_remedy(
            6007,
            "RTF-HEADER",
            "rtf.structure",
            safe_name,
            "Normalized non-canonical uppercase RTF header prefix to lowercase '{\\rtf'",
            "medium",
        );
        let mut v = trimmed.to_vec();
        v[2] = b'r';
        v[3] = b't';
        v[4] = b'f';
        Some(v)
    } else {
        None
    };
    let trimmed: &[u8] = normalized_header_owned.as_deref().unwrap_or(trimmed);

    let mut out = Vec::with_capacity(trimmed.len());
    let mut stack: Vec<RtfGroupFrame> = Vec::with_capacity(16);
    let mut skip_depth: usize = 0;
    let mut pos = 0usize;
    let mut group_count = 0usize;
    let mut token_count = 0usize;
    let mut root_closed = false;
    let mut prev_out_len = 0usize;
    // For each field whose text is being rebuilt, where that ends and what follows the field.
    let mut field_ends: Vec<(usize, usize)> = Vec::new();

    while pos < trimmed.len() {
        // The last token was dropped if it added nothing.
        if pos > 0 && skip_depth == 0 && out.len() <= prev_out_len {
            terminate_open_control_word(&mut out);
        }
        prev_out_len = out.len();
        token_count = token_count.saturating_add(1);
        if token_count.is_multiple_of(4096) && is_timed_out(started, policy) {
            collector.record_issue(
                9005,
                "SYS-TIMEOUT",
                "sys.limits",
                safe_name,
                format!("RTF CDR exceeded {}s timeout", policy.sys.timeout_secs),
                "high",
                ProcessingResultCode::TimeoutExceeded,
            );
            break;
        }

        let b = trimmed[pos];

        if b == 0 && skip_depth == 0 {
            collector.record_issue(
                6007,
                "RTF-MALFORMED",
                "rtf.structure",
                format!("{safe_name}@0x{pos:x}"),
                "Malformed RTF: unexpected embedded NUL byte",
                "high",
                ProcessingResultCode::Rejected,
            );
            break;
        }

        if root_closed {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                out.push(b);
                pos += 1;
                continue;
            }
            collector.record_issue(
                6007,
                "RTF-MALFORMED",
                "rtf.structure",
                format!("{safe_name}@0x{pos:x}"),
                "Malformed RTF: unexpected trailing data after root group closing brace",
                "high",
                ProcessingResultCode::Rejected,
            );
            break;
        }

        if b == b'{' {
            group_count = group_count.saturating_add(1);
            if group_count > policy.sys.max_object_count {
                collector.record_issue(
                    9004,
                    "SYS-OBJLIMIT",
                    "sys.limits",
                    safe_name,
                    format!(
                        "RTF group count ({group_count}) exceeds policy max_object_count ({})",
                        policy.sys.max_object_count
                    ),
                    "high",
                    ProcessingResultCode::StructuralLimitExceeded,
                );
                break;
            }

            let next_depth = stack.len() + skip_depth + 1;
            if next_depth > MAX_RTF_DEPTH {
                collector.record_issue(
                    6007,
                    "RTF-MALFORMED",
                    "rtf.structure",
                    format!("{safe_name}@0x{pos:x}"),
                    format!("RTF brace nesting depth exceeded maximum ({MAX_RTF_DEPTH})"),
                    "high",
                    ProcessingResultCode::StructuralLimitExceeded,
                );
                break;
            }

            if skip_depth > 0 {
                skip_depth += 1;
            } else {
                let out_start = out.len();
                out.push(b'{');
                stack.push(RtfGroupFrame {
                    out_start,
                    ignorable: false,
                    saw_content: false,
                });
            }
            pos += 1;
            continue;
        }

        if b == b'}' {
            if skip_depth > 0 {
                skip_depth -= 1;
                if stack.is_empty() && skip_depth == 0 {
                    root_closed = true;
                }
            } else if stack.pop().is_some() {
                out.push(b'}');
                if stack.is_empty() {
                    root_closed = true;
                }
            } else {
                collector.record_issue(
                    6007,
                    "RTF-MALFORMED",
                    "rtf.structure",
                    format!("{safe_name}@0x{pos:x}"),
                    "Malformed RTF: unbalanced closing brace '}'",
                    "high",
                    ProcessingResultCode::Rejected,
                );
                break;
            }
            let after = field_ends.pop_if(|(close, _)| *close == pos);
            pos = after.map_or(pos + 1, |(_, end)| end);
            continue;
        }

        if b == b'\\' {
            if pos + 1 >= trimmed.len() {
                collector.record_issue(
                    6007,
                    "RTF-MALFORMED",
                    "rtf.structure",
                    format!("{safe_name}@0x{pos:x}"),
                    "Malformed RTF: truncated escape sequence at EOF",
                    "high",
                    ProcessingResultCode::Rejected,
                );
                break;
            }
            let next = trimmed[pos + 1];

            // Ignorable destination marker `\*` — collapse duplicates at group head and reject
            // misplaced `\*` after content so `{\*\*\template ...}` cannot evade stripping.
            if next == b'*' {
                if skip_depth == 0 {
                    if let Some(frame) = stack.last_mut() {
                        if !frame.saw_content {
                            if !frame.ignorable {
                                frame.ignorable = true;
                                out.extend_from_slice(b"\\*");
                            } else {
                                collector.record_remedy(
                                    6006,
                                    "RTF-ACTIVE",
                                    "rtf.active_content",
                                    format!("{safe_name}@0x{pos:x}"),
                                    "Collapsed duplicate '\\*' ignorable destination marker",
                                    "medium",
                                );
                            }
                        } else {
                            collector.record_issue(
                                6007,
                                "RTF-MALFORMED",
                                "rtf.structure",
                                format!("{safe_name}@0x{pos:x}"),
                                "Malformed RTF: misplaced '\\*' ignorable destination marker after group content",
                                "high",
                                ProcessingResultCode::Rejected,
                            );
                            break;
                        }
                    }
                }
                pos += 2;
                continue;
            }

            // Hex escape `\'hh`
            if next == b'\'' {
                if pos + 4 > trimmed.len()
                    || !trimmed[pos + 2].is_ascii_hexdigit()
                    || !trimmed[pos + 3].is_ascii_hexdigit()
                {
                    collector.record_issue(
                        6007,
                        "RTF-MALFORMED",
                        "rtf.structure",
                        format!("{safe_name}@0x{pos:x}"),
                        "Malformed RTF: invalid \\'hh hex escape sequence",
                        "high",
                        ProcessingResultCode::Rejected,
                    );
                    break;
                }
                if skip_depth == 0 {
                    if let Some(frame) = stack.last_mut() {
                        frame.saw_content = true;
                    }
                    out.extend_from_slice(&trimmed[pos..pos + 4]);
                }
                pos += 4;
                continue;
            }

            // Control word `\word[param][ ]`
            if next.is_ascii_alphabetic() {
                let Some((word_lower, param, end_pos)) = parse_rtf_control_word(trimmed, pos)
                else {
                    collector.record_issue(
                        6007,
                        "RTF-MALFORMED",
                        "rtf.structure",
                        format!("{safe_name}@0x{pos:x}"),
                        "Malformed RTF: excessively long or invalid control word",
                        "high",
                        ProcessingResultCode::Rejected,
                    );
                    break;
                };

                // Handle `\binN` binary byte runs cleanly so braces inside binary streams never desync parser
                let bin_len: usize = if word_lower == "bin" {
                    let n = param.unwrap_or(0);
                    if n < 0
                        || (n as u64) > policy.sys.max_stream_bytes
                        || end_pos.saturating_add(n as usize) > trimmed.len()
                    {
                        collector.record_issue(
                            6007,
                            "RTF-MALFORMED",
                            "rtf.structure",
                            format!("{safe_name}@0x{pos:x}"),
                            format!("Malformed RTF: invalid or out-of-bounds \\bin{n} length"),
                            "high",
                            ProcessingResultCode::Rejected,
                        );
                        break;
                    }
                    n as usize
                } else {
                    0
                };
                let token_end = end_pos + bin_len;

                if skip_depth > 0 {
                    pos = token_end;
                    continue;
                }

                // Strip the entire enclosing non-root group whenever any dangerous destination
                // keyword (or `\info` under metadata stripping) appears ANYWHERE inside the group,
                // preventing bypasses via preceding `\b`, symbols, or duplicate `\*`.
                if stack.len() > 1 {
                    let is_info_dest = word_lower == "info";
                    let is_hyperlink_dest = word_lower == "hyperlink";
                    let is_dangerous_dest =
                        DANGEROUS_RTF_DESTINATIONS.contains(&word_lower.as_str());

                    if is_hyperlink_dest {
                        if collector.apply(
                            policy.ooxml.external_links,
                            6006,
                            "RTF-LINK",
                            "rtf.active_content",
                            "rtf/group/hyperlink",
                            "Stripped RTF \\hyperlink destination group",
                            "medium",
                        ) {
                            if let Some(frame) = stack.pop() {
                                out.truncate(frame.out_start);
                            }
                            skip_depth = 1;
                            pos = token_end;
                            continue;
                        }
                        if collector.disallowed {
                            break;
                        }
                    } else if word_lower == "field" {
                        if let Some(field) =
                            find_rtf_field_text(trimmed, token_end, policy.sys.max_stream_bytes)
                        {
                            let kind = &field.kind;
                            let (action, code, level) = match kind.as_str() {
                                "HYPERLINK" => (policy.ooxml.external_links, "RTF-LINK", "medium"),
                                "MACROBUTTON" => (policy.ooxml.macros, "RTF-ACTIVE", "high"),
                                // Page numbers, dates, and so on, which every long document has.
                                _ => (policy.ooxml.field_codes, "RTF-FIELD", "low"),
                            };
                            if collector.apply(
                                action,
                                6006,
                                code,
                                "rtf.active_content",
                                format!("rtf/group/field/{kind}"),
                                format!(
                                    "Flattened RTF \\field ({kind}) stripping \\fldinst while preserving visible \\fldrslt text"
                                ),
                                level,
                            ) {
                                if let Some(frame) = stack.pop() {
                                    out.truncate(frame.out_start);
                                }
                                // Carry on with the text that it shows, which is rebuilt like the
                                // rest, and pass over what follows it in the field.
                                for _ in 0..=field.open_groups {
                                    stack.push(RtfGroupFrame {
                                        out_start: out.len(),
                                        ignorable: false,
                                        saw_content: true,
                                    });
                                    out.push(b'{');
                                }
                                field_ends.push((field.close, field.end));
                                pos = field.start;
                                continue;
                            }
                            if collector.disallowed {
                                break;
                            }
                        } else {
                            // The instruction may be DDE, so the stricter of the two switches applies.
                            let dde = policy.ooxml.dde_connections;
                            let action = if dde == PolicyAction::Allow {
                                policy.ooxml.embedded_files
                            } else if policy.ooxml.embedded_files == PolicyAction::Disallow {
                                PolicyAction::Disallow
                            } else {
                                dde
                            };
                            if collector.apply(
                                action,
                                6006,
                                "RTF-ACTIVE",
                                "rtf.active_content",
                                "rtf/group/field",
                                "Stripped active/embedded RTF destination group '{\\field ...}'",
                                "high",
                            ) {
                                if let Some(frame) = stack.pop() {
                                    out.truncate(frame.out_start);
                                }
                                skip_depth = 1;
                                pos = token_end;
                                continue;
                            }
                            if collector.disallowed {
                                break;
                            }
                        }
                    } else if is_dangerous_dest {
                        let action = policy.ooxml.embedded_files;
                        let ignorable = stack.last().map(|f| f.ignorable).unwrap_or(false);
                        let desc = if ignorable {
                            format!(
                                "Stripped active/embedded RTF ignorable destination group '{{\\*\\{word_lower} ...}}'"
                            )
                        } else {
                            format!(
                                "Stripped active/embedded RTF destination group '{{\\{word_lower} ...}}'"
                            )
                        };
                        if collector.apply(
                            action,
                            6006,
                            if ROUTINE_RTF_DESTINATIONS.contains(&word_lower.as_str()) {
                                "RTF-META"
                            } else {
                                "RTF-ACTIVE"
                            },
                            "rtf.active_content",
                            format!("rtf/group/{word_lower}"),
                            desc,
                            "high",
                        ) {
                            if let Some(frame) = stack.pop() {
                                out.truncate(frame.out_start);
                            }
                            skip_depth = 1;
                            pos = token_end;
                            continue;
                        }
                        if collector.disallowed {
                            break;
                        }
                    } else if is_info_dest && policy.ooxml.metadata != PolicyAction::Allow {
                        if collector.apply(
                            policy.ooxml.metadata,
                            6006,
                            "RTF-META",
                            "rtf.active_content",
                            "rtf/group/info",
                            "Stripped RTF \\info document metadata group",
                            "medium",
                        ) {
                            if let Some(frame) = stack.pop() {
                                out.truncate(frame.out_start);
                            }
                            skip_depth = 1;
                            pos = token_end;
                            continue;
                        }
                        if collector.disallowed {
                            break;
                        }
                    }
                }

                // Not a stripped destination group: check raw dangerous control words (including root group)
                if let Some(frame) = stack.last_mut() {
                    frame.saw_content = true;
                }

                if word_lower == "info" && policy.ooxml.metadata != PolicyAction::Allow {
                    if collector.apply(
                        policy.ooxml.metadata,
                        6006,
                        "RTF-META",
                        "rtf.active_content",
                        "rtf/control/info",
                        "Stripped RTF \\info control word",
                        "medium",
                    ) {
                        pos = token_end;
                        continue;
                    }
                    if collector.disallowed {
                        break;
                    }
                } else if DANGEROUS_RTF_CONTROL_WORDS.contains(&word_lower.as_str()) {
                    let action = if matches!(word_lower.as_str(), "dde" | "ddeauto") {
                        policy.ooxml.dde_connections
                    } else if word_lower == "hyperlink" {
                        policy.ooxml.external_links
                    } else {
                        policy.ooxml.embedded_files
                    };
                    if collector.apply(
                        action,
                        6006,
                        "RTF-ACTIVE",
                        "rtf.active_content",
                        format!("rtf/control/{word_lower}"),
                        format!("Stripped dangerous RTF control word '\\{word_lower}'"),
                        "high",
                    ) {
                        pos = token_end;
                        continue;
                    }
                    if collector.disallowed {
                        break;
                    }
                }

                out.extend_from_slice(&trimmed[pos..token_end]);
                pos = token_end;
                continue;
            }

            // Control symbol (`\\`, `\{`, `\}`, `\~`, `\-`, `\_`, `\r`, `\n`, etc.)
            if skip_depth == 0 {
                if let Some(frame) = stack.last_mut() {
                    frame.saw_content = true;
                }
                out.extend_from_slice(&trimmed[pos..pos + 2]);
            }
            pos += 2;
            continue;
        }

        // Plain byte (whitespace or text)
        if skip_depth == 0 {
            if !matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                if let Some(frame) = stack.last_mut() {
                    frame.saw_content = true;
                }
            }
            out.push(b);
        }
        pos += 1;
    }

    collector.object_count = group_count.max(1);

    if !collector.disallowed && (!stack.is_empty() || skip_depth > 0 || !root_closed) {
        collector.record_issue(
            6007,
            "RTF-MALFORMED",
            "rtf.structure",
            safe_name,
            "Malformed RTF: unbalanced or unclosed brace groups at EOF",
            "high",
            ProcessingResultCode::Rejected,
        );
    }

    if collector.disallowed {
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "rtf-cdr",
                file_type,
                filename,
                safe_name.to_string(),
                mime,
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

    if !collector.modified {
        return (
            collector.into_report(
                CdrOutcome::Clean,
                policy,
                "rtf-cdr",
                file_type,
                filename,
                safe_name.to_string(),
                mime,
                bytes.len(),
                bytes.len(),
                original_sha256,
                original_sha256.to_string(),
                "signature match",
                started,
                Vec::new(),
                None,
            ),
            Some(bytes.to_vec()),
        );
    }

    // Ensure preserved output still starts with canonical lowercase `{\rtf` (fail-closed safety invariant)
    if !skip_ascii_ws(&out).starts_with(b"{\\rtf") {
        collector.record_issue(
            6007,
            "RTF-MALFORMED",
            "rtf.structure",
            safe_name,
            "RTF reconstruction produced invalid RTF header",
            "high",
            ProcessingResultCode::Rejected,
        );
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "rtf-cdr",
                file_type,
                filename,
                safe_name.to_string(),
                mime,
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

    collector.content_items.push(make_item(
        6006,
        "RTF-GROUPS",
        "rtf.structure",
        safe_name,
        format!("Inspected {group_count} RTF brace group(s)"),
        "low",
        "inspected",
        group_count as u32,
    ));

    let sanitized_sha256 = sha256_hex(&out);
    let report = collector.into_report(
        CdrOutcome::Sanitised,
        policy,
        "rtf-cdr",
        file_type,
        filename,
        safe_name.to_string(),
        mime,
        bytes.len(),
        out.len(),
        original_sha256,
        sanitized_sha256,
        "signature match",
        started,
        Vec::new(),
        None,
    );
    (report, Some(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cells_with_only_blanks_are_not_formulas() {
        for blank in ["", " ", "\t", "\r", "\n \t", "\u{8}", "\u{feff}"] {
            assert!(!is_dangerous_csv_cell(blank), "{blank:?}");
            for formula in ["=1+1", "@SUM(1)", "+a", "|x"] {
                assert!(
                    is_dangerous_csv_cell(&format!("{blank}{formula}")),
                    "{blank:?}{formula}"
                );
            }
        }
        assert!(is_dangerous_csv_cell("\tx") && !is_dangerous_csv_cell(" x"));
    }

    #[test]
    fn csv_neutralizes_formulas_preserves_signed_numbers_and_is_idempotent() {
        let csv = b"Name,Amount,Delta,Payload,TabPayload,Quoted\r\n\
Alice,-123.45,+42,=CMD|' /C calc'!A0,\"\t=1+1\",\"+2+3+cmd|' /C calc'!A0\"\r\n\
Bob,100.00,-0.5e-2,@SUM(1+1),safe,\"-1+cmd|' /C whoami'!A0\"\r\n";

        assert!(looks_like_csv(csv, "text/csv", "report.csv"));
        let policy = CdrPolicy::preset_default();
        let sha1 = sha256_hex(csv);
        let (rep1, out1) = protect_csv(
            csv,
            "text/csv",
            "report.csv",
            "report.csv",
            &sha1,
            &policy,
            Instant::now(),
        );
        assert_eq!(rep1.outcome, CdrOutcome::Sanitised);
        assert_eq!(rep1.sanitisation_items.len(), 1);
        assert_eq!(rep1.sanitisation_items[0].item_id, 6005);
        assert_eq!(rep1.sanitisation_items[0].instance_count, 5);

        let clean = out1.expect("sanitized csv");
        let clean_str = std::str::from_utf8(&clean).unwrap();
        assert!(clean_str.contains(",-123.45,+42,"));
        assert!(clean_str.contains(",-0.5e-2,"));
        assert!(clean_str.contains("'=CMD|"));
        assert!(clean_str.contains("'@SUM(1+1)"));
        assert!(clean_str.contains("\"'\t'=1+1\""));

        // Pass 2 must be Clean
        let sha2 = sha256_hex(&clean);
        let (rep2, out2) = protect_csv(
            &clean,
            "text/csv",
            "report.csv",
            "report.csv",
            &sha2,
            &policy,
            Instant::now(),
        );
        assert_eq!(rep2.outcome, CdrOutcome::Clean);
        assert!(rep2.sanitisation_items.is_empty());
        assert!(rep2.issue_items.is_empty());
        assert_eq!(out2.as_deref(), Some(clean.as_slice()));
    }

    #[test]
    fn csv_fails_closed_on_unclosed_quote_and_cell_limit() {
        let bad_csv = b"a,b\n\"unclosed,val";
        let policy = CdrPolicy::preset_default();
        let sha = sha256_hex(bad_csv);
        let (rep, out) = protect_csv(
            bad_csv,
            "text/csv",
            "bad.csv",
            "bad.csv",
            &sha,
            &policy,
            Instant::now(),
        );
        assert_eq!(rep.outcome, CdrOutcome::Disallowed);
        assert!(out.is_none());

        let mut tiny_policy = CdrPolicy::preset_default();
        tiny_policy.sys.max_object_count = 3;
        let big_csv = b"a,b,c,d\n".repeat(tiny_policy.sys.max_element_count() / 4 + 1);
        let sha_big = sha256_hex(&big_csv);
        let (rep_lim, out_lim) = protect_csv(
            &big_csv,
            "text/csv",
            "big.csv",
            "big.csv",
            &sha_big,
            &tiny_policy,
            Instant::now(),
        );
        assert_eq!(rep_lim.outcome, CdrOutcome::Disallowed);
        assert!(out_lim.is_none());
        assert!(rep_lim.issue_items.iter().any(|i| i.item_id == 9004));
    }

    #[test]
    fn rtf_strips_active_groups_and_control_words_idempotently() {
        let rtf = br"{\rtf1\ansi\deff0 {\fonttbl{\f0 Arial;}}{\info{\author Alice}}{\object\objemb{\*\objclass Package}{\*\objdata 01050000}}{\field{\*\fldinst DDEAUTO cmd /c calc}{\fldrslt Click}}{\*\datastore deadbeef} Hello \ddeauto World}";
        assert!(looks_like_rtf(rtf));

        let policy = CdrPolicy::preset_default();
        let sha1 = sha256_hex(rtf);
        let (rep1, out1) = protect_rtf(
            rtf,
            "document/rtf",
            "doc.rtf",
            "doc.rtf",
            &sha1,
            &policy,
            Instant::now(),
        );
        assert_eq!(rep1.outcome, CdrOutcome::Sanitised);
        assert!(rep1.sanitisation_items.iter().any(|i| i.item_id == 6006));

        let clean = out1.expect("sanitized rtf");
        let clean_str = String::from_utf8_lossy(&clean);
        assert!(clean_str.starts_with("{\\rtf1"));
        assert!(clean_str.contains("\\fonttbl"));
        assert!(clean_str.contains("Hello"));
        assert!(clean_str.contains("World"));
        assert!(!clean_str.contains("\\object"));
        assert!(!clean_str.contains("\\objdata"));
        assert!(!clean_str.contains("\\field"));
        assert!(!clean_str.contains("\\datastore"));
        assert!(!clean_str.contains("\\ddeauto"));
        assert!(!clean_str.contains("\\info"));

        // Pass 2 must be Clean
        let sha2 = sha256_hex(&clean);
        let (rep2, out2) = protect_rtf(
            &clean,
            "document/rtf",
            "doc.rtf",
            "doc.rtf",
            &sha2,
            &policy,
            Instant::now(),
        );
        assert_eq!(rep2.outcome, CdrOutcome::Clean);
        assert!(rep2.sanitisation_items.is_empty());
        assert!(rep2.issue_items.is_empty());
        assert_eq!(out2.as_deref(), Some(clean.as_slice()));
    }

    #[test]
    fn rtf_flattens_hyperlink_field_preserving_fldrslt_while_stripping_dde() {
        let rtf = br#"{\rtf1\ansi See the {\field{\*\fldinst HYPERLINK "https://evil.example/a"}{\fldrslt {\ul published portal}}} and {\field{\*\fldinst DDEAUTO cmd /c calc}{\fldrslt ClickMe}}.}"#;
        let policy = CdrPolicy::preset_default();
        let sha = sha256_hex(rtf);
        let (rep, out) = protect_rtf(
            rtf,
            "document/rtf",
            "links.rtf",
            "links.rtf",
            &sha,
            &policy,
            Instant::now(),
        );
        assert_eq!(rep.outcome, CdrOutcome::Sanitised);
        let clean = out.expect("sanitized rtf");
        let clean_str = String::from_utf8_lossy(&clean);
        assert!(clean_str.contains("published portal"));
        assert!(!clean_str.contains("evil.example"));
        assert!(!clean_str.contains("\\fldinst"));
        assert!(!clean_str.contains("\\field"));
        assert!(!clean_str.contains("DDEAUTO"));
        assert!(!clean_str.contains("ClickMe"));

        // Pass 2 must be Clean & byte-identical
        let sha2 = sha256_hex(&clean);
        let (rep2, out2) = protect_rtf(
            &clean,
            "document/rtf",
            "links.rtf",
            "links.rtf",
            &sha2,
            &policy,
            Instant::now(),
        );
        assert_eq!(rep2.outcome, CdrOutcome::Clean);
        assert_eq!(out2.as_deref(), Some(clean.as_slice()));
    }

    #[test]
    fn what_an_rtf_field_shows_is_kept_unless_the_field_loads_something() {
        let policy = CdrPolicy::preset_default();
        let rebuilt = |field: &str| {
            let rtf = format!("{{\\rtf1\\ansi before {field} after}}");
            let protect = |rtf: &[u8]| {
                let sha = sha256_hex(rtf);
                protect_rtf(
                    rtf,
                    "document/rtf",
                    "a.rtf",
                    "a.rtf",
                    &sha,
                    &policy,
                    Instant::now(),
                )
            };
            let (report, clean) = protect(rtf.as_bytes());
            let clean = clean.unwrap_or_else(|| panic!("{field}: {:?}", report.issue_items));
            // There is nothing left to do the second time.
            let again = protect(&clean);
            assert_eq!(again.0.outcome, CdrOutcome::Clean, "{field}");
            let items = report.sanitisation_items.into_iter();
            let codes: Vec<String> = items.map(|item| item.code).collect();
            let clean = String::from_utf8(clean).unwrap();
            for gone in [
                "fldinst",
                "\\\\field",
                "datafield",
                "objdata",
                "example.org",
                "cmd",
            ] {
                assert!(!clean.contains(gone), "{gone}: {clean}");
            }
            assert!(
                clean.contains("before") && clean.contains("after}"),
                "{clean}"
            );
            (clean, codes.join(" "))
        };
        for (field, shown, code) in [
            (
                // As Word writes it.
                "{\\field\\fldedit{\\*\\fldinst {\\hich\\f1  HYPERLINK \"}{\\b0 https://example.org/link/import}{\" }{{\\*\\datafield 00d0c9ea}}}{\\fldrslt {\\ul the {\\*\\bkmkstart a}page{\\*\\bkmkend a}}}}",
                vec!["\\ul the ", "page"],
                "RTF-LINK",
            ),
            (
                "{\\field{\\*\\fldinst DOCVARIABLE name}{\\fldrslt Hon. J. Citizen}}",
                vec!["{Hon. J. Citizen}"],
                "RTF-FIELD",
            ),
            (
                // Contents, which are a field for each line in one for all of them.
                "{\\field{\\*\\fldinst TOC \\\\o}{\\fldrslt Chapter 1\\tab {\\field{\\*\\fldinst PAGEREF a}{\\fldrslt 12}}\\par Annex}}",
                vec!["Chapter 1\\tab {12}\\par Annex"],
                "RTF-FIELD RTF-FIELD",
            ),
            (
                "{\\field{\\*\\fldinst {\\b MACROBUTTON Start Enter {\\i your} text}}{\\fldrslt }}",
                vec!["Enter {\\i your} text"],
                "RTF-ACTIVE",
            ),
            (
                "{\\field{\\*\\fldinst REF a}{\\fldrslt see {\\object{\\*\\objdata 0105}}this}}",
                vec!["see", "this"],
                "RTF-FIELD RTF-ACTIVE",
            ),
        ] {
            let (clean, codes) = rebuilt(field);
            for part in shown {
                assert!(clean.contains(part), "{part}: {clean}");
            }
            assert_eq!(codes, code, "{field}");
        }
        for field in [
            "{\\field{\\*\\fldinst DDE a}{\\fldrslt hidden}}",
            "{\\field{\\*\\fldinst IF 1 = 1 {\\field{\\*\\fldinst DDEAUTO cmd}}}{\\fldrslt hidden}}",
            "{\\field{\\*\\fldinst INCLUDEPICTURE \"https://example.org/a\"}{\\fldrslt hidden}}",
            "{\\field{\\fldrslt hidden}}",
        ] {
            let (clean, codes) = rebuilt(field);
            assert!(!clean.contains("hidden"), "{clean}");
            assert_eq!(codes, "RTF-ACTIVE", "{field}");
        }
    }

    #[test]
    fn rtf_fails_closed_on_unbalanced_or_deeply_nested_input() {
        let policy = CdrPolicy::preset_default();

        // Unbalanced braces
        let unbal = br"{\rtf1\ansi Hello {unclosed";
        let sha1 = sha256_hex(unbal);
        let (rep1, out1) = protect_rtf(
            unbal,
            "document/rtf",
            "unbal.rtf",
            "unbal.rtf",
            &sha1,
            &policy,
            Instant::now(),
        );
        assert_eq!(rep1.outcome, CdrOutcome::Disallowed);
        assert!(out1.is_none());
        assert!(rep1.issue_items.iter().any(|i| i.item_id == 6007));

        // Excessive nesting depth (> 64)
        let mut deep = Vec::from(&b"{\\rtf1"[..]);
        deep.extend(std::iter::repeat_n(b'{', 70));
        deep.extend_from_slice(b"x");
        deep.extend(std::iter::repeat_n(b'}', 70));
        deep.push(b'}');
        let sha2 = sha256_hex(&deep);
        let (rep2, out2) = protect_rtf(
            &deep,
            "document/rtf",
            "deep.rtf",
            "deep.rtf",
            &sha2,
            &policy,
            Instant::now(),
        );
        assert_eq!(rep2.outcome, CdrOutcome::Disallowed);
        assert!(out2.is_none());
        assert!(rep2.issue_items.iter().any(|i| i.item_id == 6007));
    }
}
