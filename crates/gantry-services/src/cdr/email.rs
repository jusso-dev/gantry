use std::collections::BTreeSet;
use std::time::Instant;

use base64::Engine as _;
use gantry_identify::identify_bytes_with_name;
use gantry_models::{
    ArchiveMemberReport, CdrAnalysisReport, CdrOutcome, CdrPolicy, PolicyAction,
    ProcessingResultCode,
};

use super::{
    is_timed_out, make_item, protect_bytes_with_depth, sanitize_filename_component, sha256_hex,
    ReportCollector,
};

const MAX_MIME_PARTS: usize = 64;
const MAX_HEADER_LINES: usize = 512;
const MAX_HEADER_BYTES: usize = 256 * 1024;
const DETECTION_PEEK_BYTES: usize = 4096;

/// Sensitive or tracking headers stripped from RFC 5322 email containers (`6001` `EML-HEADER`).
const STRIPPED_HEADERS: &[&str] = &[
    "x-originating-ip",
    "x-mailer",
    "x-php-originating-script",
    "return-receipt-to",
    "disposition-notification-to",
    "received",
    "x-sender-ip",
    "x-source-ip",
    "x-forwarded-for",
    "x-real-ip",
    "x-confirm-reading-to",
];

/// Standard RFC 5322 headers required for heuristic EML detection.
const STANDARD_DETECTION_HEADERS: &[&str] = &["from", "to", "subject", "date", "mime-version"];

#[derive(Debug, Clone)]
struct ParsedHeader {
    name: String,
    value: String,
}

#[derive(Debug, Clone)]
struct ParsedMessage<'a> {
    headers: Vec<ParsedHeader>,
    body: &'a [u8],
}

/// Find the header/body separator (`\r\n\r\n` or `\n\n`) and return `(header_end, body_start)`.
fn find_header_body_split(bytes: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                return Some((i, i + 2));
            }
            if i + 2 < bytes.len() && bytes[i + 1] == b'\r' && bytes[i + 2] == b'\n' {
                return Some((i, i + 3));
            }
        } else if bytes[i] == b'\r'
            && i + 3 < bytes.len()
            && bytes[i + 1] == b'\n'
            && bytes[i + 2] == b'\r'
            && bytes[i + 3] == b'\n'
        {
            return Some((i, i + 4));
        }
        i += 1;
    }
    None
}

fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| (0x21..=0x7E).contains(&b) && b != b':')
}

/// Validate and parse RFC 5322 headers (handling folded continuation lines).
fn parse_headers(header_bytes: &[u8]) -> Result<Vec<ParsedHeader>, &'static str> {
    if header_bytes.is_empty() {
        return Err("empty RFC 5322 header block");
    }
    if header_bytes.len() > MAX_HEADER_BYTES {
        return Err("RFC 5322 header block exceeds size limit");
    }
    if header_bytes
        .iter()
        .any(|&b| b == 0 || (b < 0x20 && !matches!(b, b'\r' | b'\n' | b'\t')))
    {
        return Err("invalid control characters in RFC 5322 header block");
    }
    let header_str = std::str::from_utf8(header_bytes)
        .map_err(|_| "non-UTF-8 bytes in RFC 5322 header block")?;

    let mut headers: Vec<ParsedHeader> = Vec::new();
    let mut line_count = 0usize;

    for raw_line in header_str.split('\n') {
        line_count += 1;
        if line_count > MAX_HEADER_LINES {
            return Err("RFC 5322 header line count exceeds limit");
        }
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            return Err("unexpected blank line in header block");
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            let Some(last) = headers.last_mut() else {
                return Err("folded continuation line without preceding header");
            };
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                if !last.value.is_empty() {
                    last.value.push(' ');
                }
                last.value.push_str(trimmed);
            }
            continue;
        }
        let Some((raw_name, raw_val)) = line.split_once(':') else {
            return Err("malformed RFC 5322 header line missing ':'");
        };
        if !is_valid_header_name(raw_name) {
            return Err("invalid RFC 5322 header field name");
        }
        headers.push(ParsedHeader {
            name: raw_name.to_string(),
            value: raw_val.trim().to_string(),
        });
    }

    if headers.is_empty() {
        return Err("no RFC 5322 headers found");
    }
    Ok(headers)
}

fn parse_message(bytes: &[u8]) -> Result<ParsedMessage<'_>, &'static str> {
    let (hdr_end, body_start) =
        find_header_body_split(bytes).ok_or("missing RFC 5322 header/body separator")?;
    let headers = parse_headers(&bytes[..hdr_end])?;
    Ok(ParsedMessage {
        headers,
        body: &bytes[body_start..],
    })
}

/// Detect whether `bytes` looks like an RFC 5322 `.eml` email message.
///
/// Requires a valid ASCII/UTF-8 header block before `\r\n\r\n` or `\n\n` and at least
/// 2 standard RFC 5322 headers (`From:`, `To:`, `Subject:`, `Date:`, `MIME-Version:`)
/// within the first 4 KiB.
pub(crate) fn looks_like_eml(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let Some((hdr_end, _)) = find_header_body_split(bytes) else {
        return false;
    };
    if hdr_end == 0 || hdr_end > MAX_HEADER_BYTES {
        return false;
    }
    let header_bytes = &bytes[..hdr_end];
    if parse_headers(header_bytes).is_err() {
        return false;
    }

    let peek_end = hdr_end.min(DETECTION_PEEK_BYTES);
    let Ok(peek_str) = std::str::from_utf8(&bytes[..peek_end]) else {
        // Handle multi-byte UTF-8 boundary cleanly by validating full header_bytes above
        // and scanning lines that start within the first 4 KiB.
        return count_standard_headers_in_prefix(header_bytes, DETECTION_PEEK_BYTES) >= 2;
    };
    let mut found: BTreeSet<String> = BTreeSet::new();
    for raw_line in peek_str.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.starts_with(' ') || line.starts_with('\t') {
            continue;
        }
        if let Some((name, _)) = line.split_once(':') {
            let lower = name.to_ascii_lowercase();
            if STANDARD_DETECTION_HEADERS.contains(&lower.as_str()) {
                found.insert(lower);
                if found.len() >= 2 {
                    return true;
                }
            }
        }
    }
    false
}

fn count_standard_headers_in_prefix(header_bytes: &[u8], limit: usize) -> usize {
    let Ok(header_str) = std::str::from_utf8(header_bytes) else {
        return 0;
    };
    let mut found: BTreeSet<String> = BTreeSet::new();
    let mut offset = 0usize;
    for raw_line in header_str.split('\n') {
        if offset >= limit {
            break;
        }
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if !line.starts_with(' ') && !line.starts_with('\t') {
            if let Some((name, _)) = line.split_once(':') {
                let lower = name.to_ascii_lowercase();
                if STANDARD_DETECTION_HEADERS.contains(&lower.as_str()) {
                    found.insert(lower);
                }
            }
        }
        offset = offset.saturating_add(raw_line.len() + 1);
    }
    found.len()
}

fn find_header<'a>(headers: &'a [ParsedHeader], name_lower: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name_lower))
        .map(|h| h.value.as_str())
}

/// Parse a MIME header value such as `multipart/mixed; boundary="abc"; name="foo.txt"`
/// into `(main_value_lower, Vec<(param_key_lower, param_value)>)`.
fn parse_mime_header_params(raw: &str) -> (String, Vec<(String, String)>) {
    let mut parts: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut escaped = false;

    for ch in raw.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if in_quotes {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
                current.push(ch);
            } else {
                current.push(ch);
            }
        } else if ch == '"' {
            in_quotes = true;
            current.push(ch);
        } else if ch == ';' {
            parts.push(std::mem::take(&mut current));
        } else {
            current.push(ch);
        }
    }
    parts.push(current);

    let main = parts
        .first()
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let mut params = Vec::new();
    for seg in parts.iter().skip(1) {
        if let Some((k, v)) = seg.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let mut val = v.trim().to_string();
            if val.len() >= 2 && val.starts_with('"') && val.ends_with('"') {
                val = val[1..val.len() - 1].to_string();
            }
            if !key.is_empty() {
                params.push((key, val));
            }
        }
    }
    (main, params)
}

fn get_param<'a>(params: &'a [(String, String)], key_lower: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(k, _)| k == key_lower)
        .map(|(_, v)| v.as_str())
}

fn decode_transfer_encoding(body: &[u8], encoding: &str) -> Result<Vec<u8>, &'static str> {
    match encoding.trim().to_ascii_lowercase().as_str() {
        "" | "7bit" | "8bit" | "binary" => Ok(body.to_vec()),
        "base64" => {
            let compact: Vec<u8> = body
                .iter()
                .copied()
                .filter(|b| !b.is_ascii_whitespace())
                .collect();
            if compact.is_empty() {
                return Ok(Vec::new());
            }
            base64::engine::general_purpose::STANDARD
                .decode(&compact)
                .map_err(|_| "invalid base64 MIME body encoding")
        }
        "quoted-printable" => Ok(decode_quoted_printable(body)),
        _ => Err("unsupported Content-Transfer-Encoding"),
    }
}

fn decode_quoted_printable(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0usize;
    while i < input.len() {
        if input[i] == b'=' {
            if i + 2 < input.len() && input[i + 1] == b'\r' && input[i + 2] == b'\n' {
                i += 3;
                continue;
            }
            if i + 1 < input.len() && input[i + 1] == b'\n' {
                i += 2;
                continue;
            }
            if i + 2 < input.len() {
                if let (Some(hi), Some(lo)) = (hex_val(input[i + 1]), hex_val(input[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(input[i]);
        i += 1;
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn encode_base64_wrapped(bytes: &[u8]) -> Vec<u8> {
    let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
    let mut out = Vec::with_capacity(encoded.len() + (encoded.len() / 76) * 2 + 2);
    for (idx, chunk) in encoded.as_bytes().chunks(76).enumerate() {
        if idx > 0 {
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(chunk);
    }
    out
}

fn encode_quoted_printable(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() + 32);
    let mut line_len = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\r' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
            out.extend_from_slice(b"\r\n");
            line_len = 0;
            i += 2;
            continue;
        }
        if b == b'\n' {
            out.extend_from_slice(b"\r\n");
            line_len = 0;
            i += 1;
            continue;
        }
        let needs_escape = b == b'='
            || !(0x20..=0x7E).contains(&b)
            || ((b == b' ' || b == b'\t')
                && (i + 1 == bytes.len() || bytes[i + 1] == b'\r' || bytes[i + 1] == b'\n'));
        if needs_escape {
            if line_len + 3 > 75 {
                out.extend_from_slice(b"=\r\n");
                line_len = 0;
            }
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            out.push(b'=');
            out.push(HEX[(b >> 4) as usize]);
            out.push(HEX[(b & 0x0F) as usize]);
            line_len += 3;
        } else {
            if line_len + 1 > 75 {
                out.extend_from_slice(b"=\r\n");
                line_len = 0;
            }
            out.push(b);
            line_len += 1;
        }
        i += 1;
    }
    out
}

fn reencode_body_for_cte(bytes: &[u8], cte: &str) -> (Vec<u8>, Option<&'static str>) {
    match cte.trim().to_ascii_lowercase().as_str() {
        "base64" => (encode_base64_wrapped(bytes), None),
        "quoted-printable" => (encode_quoted_printable(bytes), None),
        "7bit" | "8bit" | "binary" | "" => (bytes.to_vec(), None),
        _ => (encode_base64_wrapped(bytes), Some("base64")),
    }
}

fn sanitize_header_value(val: &str) -> String {
    val.chars()
        .map(|c| {
            if c == '\r' || c == '\n' || c == '\0' {
                ' '
            } else {
                c
            }
        })
        .collect::<String>()
        .trim()
        .to_string()
}

fn set_or_replace_header(headers: &mut Vec<ParsedHeader>, name: &str, value: String) {
    let clean_val = sanitize_header_value(&value);
    if let Some(existing) = headers
        .iter_mut()
        .find(|h| h.name.eq_ignore_ascii_case(name))
    {
        existing.value = clean_val;
    } else {
        headers.push(ParsedHeader {
            name: name.to_string(),
            value: clean_val,
        });
    }
}

fn serialize_message(headers: &[ParsedHeader], body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + headers.len() * 48 + 4);
    for h in headers {
        out.extend_from_slice(h.name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(sanitize_header_value(&h.value).as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

/// Split a `multipart/*` body cleanly by RFC 2046 `--{boundary}` / `--{boundary}--` markers.
fn split_multipart_body<'a>(
    body: &'a [u8],
    boundary: &str,
) -> Result<(Vec<u8>, Vec<&'a [u8]>), &'static str> {
    if boundary.is_empty()
        || boundary.len() > 128
        || boundary.bytes().any(|b| !(0x20..=0x7E).contains(&b))
    {
        return Err("invalid or empty MIME multipart boundary");
    }

    let delim = format!("--{boundary}");
    let close_delim = format!("--{boundary}--");
    let delim_bytes = delim.as_bytes();
    let close_bytes = close_delim.as_bytes();

    // Walk line-by-line keeping byte offsets so binary parts remain intact.
    let mut line_spans: Vec<(usize, usize, usize)> = Vec::new(); // (line_start, content_end, next_start)
    let mut pos = 0usize;
    while pos < body.len() {
        let start = pos;
        while pos < body.len() && body[pos] != b'\n' {
            pos += 1;
        }
        let next = if pos < body.len() && body[pos] == b'\n' {
            pos + 1
        } else {
            pos
        };
        let mut content_end = pos;
        if content_end > start && body[content_end - 1] == b'\r' {
            content_end -= 1;
        }
        line_spans.push((start, content_end, next));
        pos = next;
    }

    let mut preamble = Vec::new();
    let mut parts: Vec<&'a [u8]> = Vec::new();
    let mut current_start: Option<usize> = None;
    let mut saw_close = false;

    for &(line_start, content_end, next_start) in &line_spans {
        let line = &body[line_start..content_end];
        let line_trimmed = trim_trailing_lwsp(line);
        if line_trimmed == close_bytes {
            if let Some(pstart) = current_start {
                let pend = strip_single_trailing_crlf(body, pstart, line_start);
                parts.push(&body[pstart..pend]);
            }
            saw_close = true;
            break;
        }
        if line_trimmed == delim_bytes {
            if let Some(pstart) = current_start {
                let pend = strip_single_trailing_crlf(body, pstart, line_start);
                parts.push(&body[pstart..pend]);
            } else if line_start > 0 {
                let pend = strip_single_trailing_crlf(body, 0, line_start);
                preamble.extend_from_slice(&body[..pend]);
            }
            current_start = Some(next_start);
        }
    }

    if !saw_close {
        return Err("unterminated MIME multipart container (missing closing boundary)");
    }
    if parts.is_empty() {
        return Err("MIME multipart container contains no parts");
    }
    Ok((preamble, parts))
}

fn trim_trailing_lwsp(mut s: &[u8]) -> &[u8] {
    while let Some(&last) = s.last() {
        if last == b' ' || last == b'\t' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn strip_single_trailing_crlf(buf: &[u8], start: usize, end: usize) -> usize {
    if end >= start + 2 && buf[end - 2] == b'\r' && buf[end - 1] == b'\n' {
        end - 2
    } else if end > start && buf[end - 1] == b'\n' {
        end - 1
    } else {
        end
    }
}

fn make_attachment_placeholder(original_name: &str, reason: &str) -> Vec<u8> {
    format!(
        "Gantry CDR Placeholder\r\nOriginal attachment: {original_name}\r\nOutcome: disallowed\r\nReason: {reason}\r\n"
    )
    .into_bytes()
}

fn infer_extension_for_mime(mime: &str) -> &'static str {
    match mime {
        "text/html" => "html",
        "image/svg+xml" => "svg",
        "application/pdf" => "pdf",
        "image/jpeg" => "jpg",
        "image/png" => "png",
        "image/gif" => "gif",
        "image/bmp" => "bmp",
        "image/webp" => "webp",
        "application/zip" => "zip",
        "text/csv" => "csv",
        "application/rtf" | "text/rtf" => "rtf",
        "message/rfc822" => "eml",
        _ => "bin",
    }
}

struct MimeContext<'a> {
    policy: &'a CdrPolicy,
    nested_archives: &'a mut usize,
    started: Instant,
    total_parts: usize,
    collector: &'a mut ReportCollector,
    archive_members: &'a mut Vec<ArchiveMemberReport>,
}

/// Recursively sanitize a MIME entity (either top-level email or nested multipart body part).
/// Returns `Ok((rebuilt_bytes, entity_modified))` or `Err(())` if disallowed/malformed.
fn process_mime_entity(
    raw_entity: &[u8],
    location_prefix: &str,
    is_top_level: bool,
    depth: u32,
    ctx: &mut MimeContext<'_>,
) -> Result<(Vec<u8>, bool), ()> {
    if is_timed_out(ctx.started, ctx.policy) {
        ctx.collector.record_issue(
            9005,
            "SYS-TIMEOUT",
            "sys.limits",
            location_prefix,
            format!(
                "Email CDR exceeded {}s timeout",
                ctx.policy.sys.timeout_secs
            ),
            "high",
            ProcessingResultCode::TimeoutExceeded,
        );
        return Err(());
    }

    if depth > ctx.policy.archive.max_depth {
        ctx.collector.record_issue(
            6004,
            "EML-MALFORMED",
            "email.structure",
            location_prefix,
            format!(
                "MIME nesting depth ({depth}) exceeded maximum ({})",
                ctx.policy.archive.max_depth
            ),
            "high",
            ProcessingResultCode::ExceededArchiveDepth,
        );
        return Err(());
    }

    let parsed = match parse_message(raw_entity) {
        Ok(m) => m,
        Err(err) => {
            ctx.collector.record_issue(
                6004,
                "EML-MALFORMED",
                "email.structure",
                location_prefix,
                format!("Malformed RFC 5322 / MIME entity: {err}"),
                "high",
                ProcessingResultCode::Rejected,
            );
            return Err(());
        }
    };

    ctx.collector.object_count = ctx.collector.object_count.saturating_add(1);

    let mut entity_modified = false;
    let mut kept_headers: Vec<ParsedHeader> = Vec::with_capacity(parsed.headers.len());

    // Scrub sensitive / tracking headers on the top-level message (and nested message/rfc822).
    for hdr in &parsed.headers {
        let lower = hdr.name.to_ascii_lowercase();
        if is_top_level && STRIPPED_HEADERS.contains(&lower.as_str()) {
            ctx.collector.modified = true;
            entity_modified = true;
            ctx.collector.sanitisation_items.push(make_item(
                6001,
                "EML-HEADER",
                "email.headers",
                format!("{location_prefix}/header/{}", hdr.name),
                format!("Stripped sensitive/tracking email header '{}'", hdr.name),
                "medium",
                "sanitised",
                1,
            ));
            continue;
        }
        kept_headers.push(hdr.clone());
    }

    let ct_raw = find_header(&kept_headers, "content-type").unwrap_or("text/plain");
    let (content_type, ct_params) = parse_mime_header_params(ct_raw);
    let content_type = if content_type.is_empty() {
        "text/plain".to_string()
    } else {
        content_type
    };

    let cd_raw = find_header(&kept_headers, "content-disposition").unwrap_or("");
    let (disposition, cd_params) = parse_mime_header_params(cd_raw);
    let cte = find_header(&kept_headers, "content-transfer-encoding")
        .unwrap_or("")
        .trim()
        .to_string();

    // 1. Multipart container
    if content_type.starts_with("multipart/") {
        let Some(boundary) = get_param(&ct_params, "boundary").filter(|b| !b.is_empty()) else {
            ctx.collector.record_issue(
                6004,
                "EML-MALFORMED",
                "email.structure",
                location_prefix,
                "MIME multipart Content-Type missing boundary parameter",
                "high",
                ProcessingResultCode::Rejected,
            );
            return Err(());
        };

        if depth.saturating_add(1) > ctx.policy.archive.max_depth {
            ctx.collector.record_issue(
                6004,
                "EML-MALFORMED",
                "email.structure",
                location_prefix,
                format!(
                    "Nested MIME multipart depth ({}) exceeds policy max_depth ({})",
                    depth + 1,
                    ctx.policy.archive.max_depth
                ),
                "high",
                ProcessingResultCode::ExceededArchiveDepth,
            );
            return Err(());
        }

        let (preamble, parts) = match split_multipart_body(parsed.body, boundary) {
            Ok(split) => split,
            Err(err) => {
                ctx.collector.record_issue(
                    6004,
                    "EML-MALFORMED",
                    "email.structure",
                    location_prefix,
                    format!("Malformed MIME multipart body: {err}"),
                    "high",
                    ProcessingResultCode::Rejected,
                );
                return Err(());
            }
        };

        if parts.len() > MAX_MIME_PARTS
            || ctx.total_parts.saturating_add(parts.len()) > MAX_MIME_PARTS
        {
            ctx.collector.record_issue(
                6004,
                "EML-MALFORMED",
                "email.structure",
                location_prefix,
                format!(
                    "MIME part count ({}) exceeds safety limit ({MAX_MIME_PARTS})",
                    ctx.total_parts.saturating_add(parts.len())
                ),
                "high",
                ProcessingResultCode::ExceededArchiveFileNumber,
            );
            return Err(());
        }
        ctx.total_parts = ctx.total_parts.saturating_add(parts.len());

        let mut rebuilt_parts: Vec<Vec<u8>> = Vec::with_capacity(parts.len());
        let mut any_part_modified = false;

        for (idx, part_bytes) in parts.iter().enumerate() {
            let part_loc = format!("{location_prefix}/part[{}]", idx + 1);
            let (child_bytes, child_mod) =
                process_mime_entity(part_bytes, &part_loc, false, depth + 1, ctx)?;
            if child_mod {
                any_part_modified = true;
            }
            rebuilt_parts.push(child_bytes);
        }

        if !entity_modified && !any_part_modified {
            return Ok((raw_entity.to_vec(), false));
        }

        let mut body_out = Vec::with_capacity(parsed.body.len() + 256);
        if !preamble.is_empty() {
            body_out.extend_from_slice(&preamble);
            body_out.extend_from_slice(b"\r\n");
        }
        for part in &rebuilt_parts {
            body_out.extend_from_slice(b"--");
            body_out.extend_from_slice(boundary.as_bytes());
            body_out.extend_from_slice(b"\r\n");
            body_out.extend_from_slice(part);
            body_out.extend_from_slice(b"\r\n");
        }
        body_out.extend_from_slice(b"--");
        body_out.extend_from_slice(boundary.as_bytes());
        body_out.extend_from_slice(b"--\r\n");

        return Ok((serialize_message(&kept_headers, &body_out), true));
    }

    // Determine whether this leaf entity is an inline HTML/SVG body or an attachment/binary part.
    let explicit_attachment = disposition == "attachment";
    let is_html_or_svg = content_type == "text/html" || content_type == "image/svg+xml";
    let is_plain_text = content_type == "text/plain";

    // 2. Inline HTML or SVG body part
    if is_html_or_svg && !explicit_attachment {
        let decoded = match decode_transfer_encoding(parsed.body, &cte) {
            Ok(d) => d,
            Err(err) => {
                ctx.collector.record_issue(
                    6004,
                    "EML-MALFORMED",
                    "email.structure",
                    location_prefix,
                    format!("Failed to decode HTML/SVG MIME body: {err}"),
                    "high",
                    ProcessingResultCode::Rejected,
                );
                return Err(());
            }
        };

        let is_svg = content_type == "image/svg+xml";
        let part_ft = if is_svg { "image/svg" } else { "code/html" };
        let part_name = if is_svg { "body.svg" } else { "body.html" };
        let part_sha = sha256_hex(&decoded);

        let (html_rep, html_out) = super::html_svg::protect_html_svg(
            &decoded,
            part_ft,
            part_name,
            part_name,
            &part_sha,
            is_svg,
            "mime content-type",
            ctx.policy,
            ctx.started,
        );

        match html_rep.outcome {
            CdrOutcome::Disallowed => {
                ctx.collector.record_issue(
                    6002,
                    "EML-HTML",
                    "email.html_body",
                    location_prefix,
                    format!("Email {content_type} body disallowed by HTML/SVG CDR policy"),
                    "high",
                    ProcessingResultCode::BlockedByCdr,
                );
                for mut item in html_rep.issue_items {
                    item.location = format!("{location_prefix}::{}", item.location);
                    ctx.collector.issue_items.push(item);
                }
                return Err(());
            }
            CdrOutcome::Sanitised => {
                ctx.collector.modified = true;
                let item_cnt = html_rep.sanitisation_items.len().max(1) as u32;
                ctx.collector.sanitisation_items.push(make_item(
                    6002,
                    "EML-HTML",
                    "email.html_body",
                    location_prefix,
                    format!(
                        "Sanitized active content in email {content_type} body ({item_cnt} finding(s))"
                    ),
                    "high",
                    "sanitised",
                    item_cnt,
                ));
                for mut item in html_rep.sanitisation_items {
                    item.location = format!("{location_prefix}::{}", item.location);
                    ctx.collector.sanitisation_items.push(item);
                }
                let sanitized_body = html_out.unwrap_or(decoded);
                let (reencoded, new_cte) = reencode_body_for_cte(&sanitized_body, &cte);
                if let Some(cte_name) = new_cte {
                    set_or_replace_header(
                        &mut kept_headers,
                        "Content-Transfer-Encoding",
                        cte_name.to_string(),
                    );
                }
                return Ok((serialize_message(&kept_headers, &reencoded), true));
            }
            CdrOutcome::Clean | CdrOutcome::Unsupported => {
                if entity_modified {
                    return Ok((serialize_message(&kept_headers, parsed.body), true));
                }
                return Ok((raw_entity.to_vec(), false));
            }
        }
    }

    // 3. Inline plain text body (untouched for fidelity and Pass-2 idempotency)
    if is_plain_text && !explicit_attachment {
        if entity_modified {
            return Ok((serialize_message(&kept_headers, parsed.body), true));
        }
        return Ok((raw_entity.to_vec(), false));
    }

    // 4. Attachment or non-plain-text binary/document/nested-email part
    let raw_att_name = get_param(&cd_params, "filename")
        .or_else(|| get_param(&ct_params, "name"))
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("attachment.{}", infer_extension_for_mime(&content_type)));
    let safe_att_name = sanitize_filename_component(&raw_att_name);

    let decoded = match decode_transfer_encoding(parsed.body, &cte) {
        Ok(d) => d,
        Err(err) => {
            ctx.collector.record_issue(
                6004,
                "EML-MALFORMED",
                "email.structure",
                format!("{location_prefix}/{safe_att_name}"),
                format!("Failed to decode attachment '{safe_att_name}': {err}"),
                "high",
                ProcessingResultCode::Rejected,
            );
            return Err(());
        }
    };

    if decoded.len() as u64 > ctx.policy.sys.max_stream_bytes {
        ctx.collector.record_issue(
            6004,
            "EML-MALFORMED",
            "email.structure",
            format!("{location_prefix}/{safe_att_name}"),
            format!(
                "Decoded attachment '{}' ({} bytes) exceeds stream limit ({})",
                safe_att_name,
                decoded.len(),
                ctx.policy.sys.max_stream_bytes
            ),
            "high",
            ProcessingResultCode::StructuralLimitExceeded,
        );
        return Err(());
    }

    let ident = identify_bytes_with_name(&decoded, Some(&safe_att_name));
    let (child_report, child_bytes_opt) = protect_bytes_with_depth(
        &decoded,
        &ident.file_type,
        &safe_att_name,
        ctx.policy,
        depth + 1,
        ctx.nested_archives,
        ctx.started,
    );

    ctx.archive_members.push(ArchiveMemberReport {
        path: safe_att_name.clone(),
        file_type: ident.file_type.clone(),
        engine: child_report.engine.clone(),
        outcome: child_report.outcome,
        sanitised_count: child_report.sanitisation_items.len(),
        issue_count: child_report.issue_items.len(),
    });

    match child_report.outcome {
        CdrOutcome::Sanitised => {
            ctx.collector.modified = true;
            ctx.collector.sanitisation_items.push(make_item(
                6003,
                "EML-ATTACH",
                "email.attachments",
                format!("{location_prefix}/{safe_att_name}"),
                format!(
                    "Recursively disarmed email attachment '{}' via {}",
                    safe_att_name, child_report.engine
                ),
                "high",
                "sanitised",
                1,
            ));
            for mut item in child_report.sanitisation_items {
                item.location = format!("{safe_att_name}::{}", item.location);
                ctx.collector.sanitisation_items.push(item);
            }
            for mut item in child_report.remedy_items {
                item.location = format!("{safe_att_name}::{}", item.location);
                ctx.collector.remedy_items.push(item);
            }

            let final_att_bytes = child_bytes_opt.unwrap_or(decoded);
            let final_att_name = sanitize_filename_component(&child_report.sanitized_filename);
            let final_mime = if !child_report.mime.is_empty() {
                child_report.mime
            } else {
                content_type
            };
            let disp_kind = if disposition.is_empty() {
                "attachment"
            } else {
                disposition.as_str()
            };

            set_or_replace_header(
                &mut kept_headers,
                "Content-Type",
                format!("{final_mime}; name=\"{final_att_name}\""),
            );
            set_or_replace_header(
                &mut kept_headers,
                "Content-Disposition",
                format!("{disp_kind}; filename=\"{final_att_name}\""),
            );
            set_or_replace_header(
                &mut kept_headers,
                "Content-Transfer-Encoding",
                "base64".to_string(),
            );
            let encoded = encode_base64_wrapped(&final_att_bytes);
            Ok((serialize_message(&kept_headers, &encoded), true))
        }
        CdrOutcome::Disallowed => {
            let allow_placeholder = ctx.policy.archive.write_placeholders
                && ctx.policy.archive.on_disallowed_member != PolicyAction::Disallow;
            if allow_placeholder {
                ctx.collector.modified = true;
                let reason = if !child_report.result_label.is_empty() {
                    format!("Attachment disallowed ({})", child_report.result_label)
                } else {
                    "Attachment disallowed by CDR policy".to_string()
                };
                let ph_name = format!("{safe_att_name}.txt");
                ctx.collector.sanitisation_items.push(make_item(
                    6003,
                    "EML-ATTACH",
                    "email.attachments",
                    format!("{location_prefix}/{safe_att_name}"),
                    format!(
                        "Replaced disallowed email attachment '{safe_att_name}' with placeholder '{ph_name}'"
                    ),
                    "high",
                    "sanitised",
                    1,
                ));
                let ph_body = make_attachment_placeholder(&safe_att_name, &reason);
                set_or_replace_header(
                    &mut kept_headers,
                    "Content-Type",
                    format!("text/plain; charset=\"utf-8\"; name=\"{ph_name}\""),
                );
                set_or_replace_header(
                    &mut kept_headers,
                    "Content-Disposition",
                    format!("attachment; filename=\"{ph_name}\""),
                );
                set_or_replace_header(
                    &mut kept_headers,
                    "Content-Transfer-Encoding",
                    "8bit".to_string(),
                );
                Ok((serialize_message(&kept_headers, &ph_body), true))
            } else {
                ctx.collector.record_issue(
                    6003,
                    "EML-ATTACH",
                    "email.attachments",
                    format!("{location_prefix}/{safe_att_name}"),
                    format!(
                        "Email blocked because attachment '{safe_att_name}' was disallowed by policy"
                    ),
                    "high",
                    ProcessingResultCode::BlockedByCdr,
                );
                for mut item in child_report.issue_items {
                    item.location = format!("{safe_att_name}::{}", item.location);
                    ctx.collector.issue_items.push(item);
                }
                Err(())
            }
        }
        CdrOutcome::Clean | CdrOutcome::Unsupported => {
            if entity_modified {
                Ok((serialize_message(&kept_headers, parsed.body), true))
            } else {
                Ok((raw_entity.to_vec(), false))
            }
        }
    }
}

/// Pure-Rust RFC 5322 / MIME email Content Disarm & Reconstruction engine.
///
/// Scrubs sensitive tracking headers (`6001`), sanitizes HTML/SVG body parts (`6002`),
/// recursively disarms or placeholders attachments (`6003`), and fails closed on
/// malformed or overly nested MIME containers (`6004`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn protect_eml(
    bytes: &[u8],
    file_type: &str,
    filename: &str,
    safe_name: &str,
    original_sha256: &str,
    policy: &CdrPolicy,
    depth: u32,
    nested_archives: &mut usize,
    started: Instant,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    let mut collector = ReportCollector::new();
    let mut archive_members: Vec<ArchiveMemberReport> = Vec::new();
    let mime = "message/rfc822".to_string();

    if depth > policy.archive.max_depth {
        collector.record_issue(
            6004,
            "EML-MALFORMED",
            "email.structure",
            safe_name,
            format!(
                "Nested email exceeded maximum recursion depth ({depth} > {})",
                policy.archive.max_depth
            ),
            "high",
            ProcessingResultCode::ExceededArchiveDepth,
        );
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "email-cdr",
                file_type,
                filename,
                safe_name.to_string(),
                mime,
                bytes.len(),
                0,
                original_sha256,
                String::new(),
                "content heuristic",
                started,
                archive_members,
                None,
            ),
            None,
        );
    }

    let result = {
        let mut ctx = MimeContext {
            policy,
            nested_archives,
            started,
            total_parts: 0,
            collector: &mut collector,
            archive_members: &mut archive_members,
        };
        process_mime_entity(bytes, "eml", true, depth, &mut ctx)
    };

    match result {
        Err(()) => (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "email-cdr",
                file_type,
                filename,
                safe_name.to_string(),
                mime,
                bytes.len(),
                0,
                original_sha256,
                String::new(),
                "content heuristic",
                started,
                archive_members,
                None,
            ),
            None,
        ),
        Ok((rebuilt_bytes, modified)) => {
            if collector.disallowed {
                return (
                    collector.into_report(
                        CdrOutcome::Disallowed,
                        policy,
                        "email-cdr",
                        file_type,
                        filename,
                        safe_name.to_string(),
                        mime,
                        bytes.len(),
                        0,
                        original_sha256,
                        String::new(),
                        "content heuristic",
                        started,
                        archive_members,
                        None,
                    ),
                    None,
                );
            }

            let (outcome, final_bytes, sanitized_sha256) = if modified || collector.modified {
                let sha = sha256_hex(&rebuilt_bytes);
                (CdrOutcome::Sanitised, rebuilt_bytes, sha)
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
                "email-cdr",
                file_type,
                filename,
                safe_name.to_string(),
                mime,
                bytes.len(),
                final_bytes.len(),
                original_sha256,
                sanitized_sha256,
                "content heuristic",
                started,
                archive_members,
                None,
            );
            (report, Some(final_bytes))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_valid_eml_and_rejects_non_eml() {
        let eml = b"From: alice@example.com\r\nTo: bob@example.com\r\nSubject: Hello\r\n\r\nHi Bob";
        assert!(looks_like_eml(eml));
        assert!(!looks_like_eml(b"<html><body>Not an email</body></html>"));
        assert!(!looks_like_eml(b"From: only-one-header\r\n\r\nbody"));
        assert!(!looks_like_eml(b"From: a@b\r\nTo: c@d\r\nno separator"));
    }

    #[test]
    fn strips_sensitive_headers_sanitizes_html_and_attachments_idempotently() {
        let dirty_html_att = base64::engine::general_purpose::STANDARD
            .encode(b"<html><script>alert(1)</script><p>Report</p></html>");
        let eml = format!(
            "Received: from internal.corp (10.0.0.5)\r\n\
             \tby mail.example.com; Mon, 01 Jan 2026 00:00:00 +0000\r\n\
             X-Originating-IP: [192.168.1.42]\r\n\
             X-Mailer: SecretMailer 1.0\r\n\
             From: alice@example.com\r\n\
             To: bob@example.com\r\n\
             Subject: Quarterly Update\r\n\
             Date: Mon, 01 Jan 2026 00:00:00 +0000\r\n\
             MIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=\"BND123\"\r\n\
             \r\n\
             --BND123\r\n\
             Content-Type: text/html; charset=\"utf-8\"\r\n\
             Content-Transfer-Encoding: 8bit\r\n\
             \r\n\
             <html><body><script>evil()</script><p>Hello Bob</p></body></html>\r\n\
             --BND123\r\n\
             Content-Type: text/html; name=\"brief.html\"\r\n\
             Content-Disposition: attachment; filename=\"brief.html\"\r\n\
             Content-Transfer-Encoding: base64\r\n\
             \r\n\
             {dirty_html_att}\r\n\
             --BND123--\r\n"
        );

        let policy = CdrPolicy::preset_default();
        let sha1 = sha256_hex(eml.as_bytes());
        let mut nested = 0usize;
        let (rep1, out1) = protect_eml(
            eml.as_bytes(),
            "document/email",
            "update.eml",
            "update.eml",
            &sha1,
            &policy,
            0,
            &mut nested,
            Instant::now(),
        );
        assert_eq!(rep1.outcome, CdrOutcome::Sanitised);
        assert!(rep1.sanitisation_items.iter().any(|i| i.item_id == 6001));
        assert!(rep1.sanitisation_items.iter().any(|i| i.item_id == 6002));
        assert!(rep1.sanitisation_items.iter().any(|i| i.item_id == 6003));

        let clean = out1.expect("sanitized eml bytes");
        let clean_str = String::from_utf8_lossy(&clean);
        assert!(!clean_str.contains("X-Originating-IP"));
        assert!(!clean_str.contains("X-Mailer"));
        assert!(!clean_str.contains("Received:"));
        assert!(!clean_str.contains("<script>"));
        assert!(clean_str.contains("Hello Bob"));

        // Pass 2 idempotency check
        let sha2 = sha256_hex(&clean);
        let mut nested2 = 0usize;
        let (rep2, out2) = protect_eml(
            &clean,
            "document/email",
            "update.eml",
            "update.eml",
            &sha2,
            &policy,
            0,
            &mut nested2,
            Instant::now(),
        );
        assert_eq!(rep2.outcome, CdrOutcome::Clean);
        assert!(rep2.sanitisation_items.is_empty());
        assert!(rep2.issue_items.is_empty());
        assert_eq!(out2.as_deref(), Some(clean.as_slice()));
    }

    #[test]
    fn replaces_disallowed_attachment_with_placeholder_and_passes_pass2_clean() {
        let encrypted_pdf = b"%PDF-1.7\n1 0 obj << /Encrypt 2 0 R >> endobj\n%%EOF\n";
        let att_b64 = base64::engine::general_purpose::STANDARD.encode(encrypted_pdf);
        let eml = format!(
            "From: alice@example.com\r\n\
             To: bob@example.com\r\n\
             Subject: Locked PDF\r\n\
             MIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=\"B1\"\r\n\
             \r\n\
             --B1\r\n\
             Content-Type: application/pdf; name=\"locked.pdf\"\r\n\
             Content-Disposition: attachment; filename=\"locked.pdf\"\r\n\
             Content-Transfer-Encoding: base64\r\n\
             \r\n\
             {att_b64}\r\n\
             --B1--\r\n"
        );

        let policy = CdrPolicy::preset_default();
        let sha1 = sha256_hex(eml.as_bytes());
        let mut nested = 0usize;
        let (rep1, out1) = protect_eml(
            eml.as_bytes(),
            "document/email",
            "locked.eml",
            "locked.eml",
            &sha1,
            &policy,
            0,
            &mut nested,
            Instant::now(),
        );
        assert_eq!(rep1.outcome, CdrOutcome::Sanitised);
        let clean = out1.expect("rebuilt eml with placeholder");
        let clean_str = String::from_utf8_lossy(&clean);
        assert!(clean_str.contains("locked.pdf.txt"));
        assert!(clean_str.contains("Gantry CDR Placeholder"));

        // Pass 2 must be Clean
        let sha2 = sha256_hex(&clean);
        let mut nested2 = 0usize;
        let (rep2, _) = protect_eml(
            &clean,
            "document/email",
            "locked.eml",
            "locked.eml",
            &sha2,
            &policy,
            0,
            &mut nested2,
            Instant::now(),
        );
        assert_eq!(rep2.outcome, CdrOutcome::Clean);
        assert!(rep2.sanitisation_items.is_empty());
        assert!(rep2.issue_items.is_empty());
    }

    #[test]
    fn fails_closed_on_malformed_multipart_and_excessive_depth() {
        let bad = b"From: a@b\r\nTo: c@d\r\nContent-Type: multipart/mixed; boundary=\"X\"\r\n\r\n--X\r\nContent-Type: text/plain\r\n\r\nno closing boundary";
        let policy = CdrPolicy::preset_default();
        let sha = sha256_hex(bad);
        let mut nested = 0usize;
        let (rep, out) = protect_eml(
            bad,
            "document/email",
            "bad.eml",
            "bad.eml",
            &sha,
            &policy,
            0,
            &mut nested,
            Instant::now(),
        );
        assert_eq!(rep.outcome, CdrOutcome::Disallowed);
        assert!(out.is_none());
        assert!(rep.issue_items.iter().any(|i| i.item_id == 6004));

        // Depth exceeded
        let ok_eml = b"From: a@b\r\nTo: c@d\r\nSubject: Hi\r\n\r\nHello";
        let sha_ok = sha256_hex(ok_eml);
        let (rep_d, out_d) = protect_eml(
            ok_eml,
            "document/email",
            "deep.eml",
            "deep.eml",
            &sha_ok,
            &policy,
            policy.archive.max_depth + 1,
            &mut nested,
            Instant::now(),
        );
        assert_eq!(rep_d.outcome, CdrOutcome::Disallowed);
        assert!(out_d.is_none());
        assert!(rep_d.issue_items.iter().any(|i| i.item_id == 6004));
    }
}
