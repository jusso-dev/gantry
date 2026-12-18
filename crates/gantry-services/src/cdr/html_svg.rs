use std::borrow::Cow;
use std::sync::OnceLock;
use std::time::Instant;

use gantry_models::{CdrAnalysisReport, CdrOutcome, CdrPolicy, PolicyAction, ProcessingResultCode};
use regex::{Captures, Regex};

use super::{sha256_hex, ReportCollector};

const MAX_SANITISE_PASSES: usize = 16;

struct HtmlSvgPatterns {
    doctype_any: Regex,
    xml_stylesheet: Regex,
    script_pair: Regex,
    script_unclosed: Regex,
    handler_pair: Regex,
    handler_single: Regex,
    style_pair: Regex,
    style_unclosed: Regex,
    iframe_pair: Regex,
    iframe_single: Regex,
    object_pair: Regex,
    object_single: Regex,
    embed_tag: Regex,
    applet_pair: Regex,
    applet_single: Regex,
    foreign_object_pair: Regex,
    foreign_object_single: Regex,
    svg_active_pair: Regex,
    svg_active_single: Regex,
    base_tag: Regex,
    meta_refresh: Regex,
    event_handler: Regex,
    srcdoc_attr: Regex,
    style_attr: Regex,
    uri_attr: Regex,
    dangerous_uri_inline: Regex,
    tag_counter: Regex,
}

fn html_svg_patterns() -> &'static HtmlSvgPatterns {
    static P: OnceLock<HtmlSvgPatterns> = OnceLock::new();
    P.get_or_init(|| HtmlSvgPatterns {
        // Matches ALL <!DOCTYPE ...> declarations including internal DTD subsets `[...]` and external SYSTEM/PUBLIC
        doctype_any: Regex::new(r#"(?is)<!DOCTYPE\b(?:[^>\[]|\[[\s\S]*?\])*>"#).unwrap(),
        xml_stylesheet: Regex::new(r#"(?is)<\?xml-stylesheet\b[\s\S]*?\?>"#).unwrap(),
        // Namespaced & plain <script> blocks
        script_pair: Regex::new(
            r#"(?is)<(?:[a-z0-9_-]+:)?script\b[^>]*>[\s\S]*?</(?:[a-z0-9_-]+:)?script\s*>"#,
        )
        .unwrap(),
        script_unclosed: Regex::new(r#"(?is)<(?:[a-z0-9_-]+:)?script\b[^>]*>[\s\S]*$"#).unwrap(),
        // SVG <handler> script blocks
        handler_pair: Regex::new(
            r#"(?is)<(?:[a-z0-9_-]+:)?handler\b[^>]*>[\s\S]*?</(?:[a-z0-9_-]+:)?handler\s*>"#,
        )
        .unwrap(),
        handler_single: Regex::new(r#"(?is)<(?:[a-z0-9_-]+:)?handler\b[^>]*/?>"#).unwrap(),
        // <style> blocks
        style_pair: Regex::new(
            r#"(?is)<(?:[a-z0-9_-]+:)?style\b[^>]*>[\s\S]*?</(?:[a-z0-9_-]+:)?style\s*>"#,
        )
        .unwrap(),
        style_unclosed: Regex::new(r#"(?is)<(?:[a-z0-9_-]+:)?style\b[^>]*>[\s\S]*$"#).unwrap(),
        // Namespaced & plain <iframe>, <object>, <embed>, <applet>, <foreignObject>
        iframe_pair: Regex::new(
            r#"(?is)<(?:[a-z0-9_-]+:)?iframe\b[^>]*>[\s\S]*?</(?:[a-z0-9_-]+:)?iframe\s*>"#,
        )
        .unwrap(),
        iframe_single: Regex::new(r#"(?is)<(?:[a-z0-9_-]+:)?iframe\b[^>]*/?>"#).unwrap(),
        object_pair: Regex::new(
            r#"(?is)<(?:[a-z0-9_-]+:)?object\b[^>]*>[\s\S]*?</(?:[a-z0-9_-]+:)?object\s*>"#,
        )
        .unwrap(),
        object_single: Regex::new(r#"(?is)<(?:[a-z0-9_-]+:)?object\b[^>]*/?>"#).unwrap(),
        embed_tag: Regex::new(
            r#"(?is)<(?:[a-z0-9_-]+:)?embed\b[^>]*/?>(?:</(?:[a-z0-9_-]+:)?embed\s*>)?"#,
        )
        .unwrap(),
        applet_pair: Regex::new(
            r#"(?is)<(?:[a-z0-9_-]+:)?applet\b[^>]*>[\s\S]*?</(?:[a-z0-9_-]+:)?applet\s*>"#,
        )
        .unwrap(),
        applet_single: Regex::new(r#"(?is)<(?:[a-z0-9_-]+:)?applet\b[^>]*/?>"#).unwrap(),
        foreign_object_pair: Regex::new(
            r#"(?is)<(?:[a-z0-9_-]+:)?foreignObject\b[^>]*>[\s\S]*?</(?:[a-z0-9_-]+:)?foreignObject\s*>"#,
        )
        .unwrap(),
        foreign_object_single: Regex::new(r#"(?is)<(?:[a-z0-9_-]+:)?foreignObject\b[^>]*/?>"#)
            .unwrap(),
        // SVG SMIL & active external/reference elements
        svg_active_pair: Regex::new(
            r#"(?is)<(?:[a-z0-9_-]+:)?(animate|set|animateTransform|animateMotion|use|feImage)\b[^>]*>[\s\S]*?</(?:[a-z0-9_-]+:)?(?:animate|set|animateTransform|animateMotion|use|feImage)\s*>"#,
        )
        .unwrap(),
        svg_active_single: Regex::new(
            r#"(?is)<(?:[a-z0-9_-]+:)?(?:animate|set|animateTransform|animateMotion|use|feImage)\b[^>]*/?>"#,
        )
        .unwrap(),
        base_tag: Regex::new(
            r#"(?is)<(?:[a-z0-9_-]+:)?base\b[^>]*/?>(?:</(?:[a-z0-9_-]+:)?base\s*>)?"#,
        )
        .unwrap(),
        meta_refresh: Regex::new(
            r#"(?is)<(?:[a-z0-9_-]+:)?meta\b[^>]*\bhttp-equiv\s*=\s*(?:"[^"]*refresh[^"]*"|'[^']*refresh[^']*'|refresh\b)[^>]*/?>"#,
        )
        .unwrap(),
        // Event handlers preceded by whitespace, slash (`<svg/onload=...>`), or closing quote (`src="x"onerror=...`)
        event_handler: Regex::new(
            r#"(?is)(?:(?P<keep>["'])|[\s/]+)\bon[a-z]{2,}\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'=<>`/]+)"#,
        )
        .unwrap(),
        // `srcdoc` attribute
        srcdoc_attr: Regex::new(
            r#"(?is)(?:(?P<keep>["'])|[\s/]+)\bsrcdoc\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'=<>`/]+)"#,
        )
        .unwrap(),
        // Inline `style` attribute (inspected dynamically for expression/javascript/url)
        style_attr: Regex::new(
            r#"(?is)(?P<sep>(?P<keep>["'])|[\s/]+)\bstyle\s*=\s*(?:"(?P<dq>[^"]*)"|'(?P<sq>[^']*)'|(?P<uq>[^\s"'=<>`/]+))"#,
        )
        .unwrap(),
        // URI-bearing attributes (quoted or unquoted); decoded & inspected dynamically
        uri_attr: Regex::new(
            r#"(?is)(?P<prefix>(?:["']|[\s/]+)(?:(?:[a-z0-9_-]+:)?href|src|action|formaction|data|poster|from|to|values|by|background|cite|codebase)\s*=\s*)(?:"(?P<dq>[^"]*)"|'(?P<sq>[^']*)'|(?P<uq>[^\s"'=<>`]+))"#,
        )
        .unwrap(),
        dangerous_uri_inline: Regex::new(r#"(?i)\b(?:javascript|vbscript)\s*:"#).unwrap(),
        tag_counter: Regex::new(r#"<[a-zA-Z!]"#).unwrap(),
    })
}

/// Decode text bytes with UTF-16LE / UTF-16BE BOM detection and transcoding to UTF-8.
/// Returns `(decoded_text, was_utf16)`.
pub(crate) fn decode_text_with_utf16_bom(bytes: &[u8]) -> (Cow<'_, str>, bool) {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        (Cow::Owned(String::from_utf16_lossy(&units)), true)
    } else if bytes.starts_with(&[0xFE, 0xFF]) {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes(*c))
            .collect();
        (Cow::Owned(String::from_utf16_lossy(&units)), true)
    } else if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        (String::from_utf8_lossy(&bytes[3..]), false)
    } else {
        (String::from_utf8_lossy(bytes), false)
    }
}

pub(crate) fn looks_like_svg(bytes: &[u8]) -> bool {
    let (text, was_utf16) = decode_text_with_utf16_bom(bytes);
    if !was_utf16 && bytes.contains(&0) {
        return false;
    }
    let lower = text.to_ascii_lowercase();
    lower.contains("<svg") || lower.contains(":svg")
}

pub(crate) fn looks_like_html(bytes: &[u8]) -> bool {
    let (text, was_utf16) = decode_text_with_utf16_bom(bytes);
    if !was_utf16 && bytes.contains(&0) {
        return false;
    }
    let lower = text.to_ascii_lowercase();
    lower.contains("<!doctype html")
        || lower.contains("<html")
        || lower.contains("<body")
        || lower.contains("<script")
        || lower.contains("<iframe")
        || lower.contains(":script")
        || lower.contains(":iframe")
}

/// Decode numeric (`&#106;`, `&#x6a;`, HTML5 optional semicolon) and named HTML/XML entities
/// relevant to scheme/style obfuscation.
fn decode_html_entities(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;

    while i < len {
        if bytes[i] == b'&' {
            if i + 1 < len && bytes[i + 1] == b'#' {
                let mut j = i + 2;
                let is_hex = j < len && (bytes[j] == b'x' || bytes[j] == b'X');
                if is_hex {
                    j += 1;
                }
                let digits_start = j;
                while j < len
                    && ((is_hex && bytes[j].is_ascii_hexdigit())
                        || (!is_hex && bytes[j].is_ascii_digit()))
                {
                    j += 1;
                }
                if j > digits_start {
                    let digits = &input[digits_start..j];
                    let trimmed = digits.trim_start_matches('0');
                    let parsed = if trimmed.is_empty() {
                        Some(0u32)
                    } else if is_hex {
                        u32::from_str_radix(trimmed, 16).ok()
                    } else {
                        trimmed.parse::<u32>().ok()
                    };
                    if let Some(cp) = parsed {
                        if let Some(ch) = char::from_u32(cp) {
                            out.push(ch);
                            if j < len && bytes[j] == b';' {
                                j += 1;
                            }
                            i = j;
                            continue;
                        }
                    }
                }
            } else {
                // Named entity up to `;` (bounded to 16 ASCII letters)
                let mut j = i + 1;
                while j < len && j - (i + 1) < 16 && bytes[j].is_ascii_alphabetic() {
                    j += 1;
                }
                if j < len && bytes[j] == b';' {
                    let name = input[i + 1..j].to_ascii_lowercase();
                    let decoded = match name.as_str() {
                        "colon" => Some(':'),
                        "tab" => Some('\t'),
                        "newline" => Some('\n'),
                        "amp" => Some('&'),
                        "lt" => Some('<'),
                        "gt" => Some('>'),
                        "quot" => Some('"'),
                        "apos" => Some('\''),
                        "sol" => Some('/'),
                        "bsol" => Some('\\'),
                        "lpar" => Some('('),
                        "rpar" => Some(')'),
                        _ => None,
                    };
                    if let Some(ch) = decoded {
                        out.push(ch);
                        i = j + 1;
                        continue;
                    }
                }
            }
        }
        // Safe UTF-8 character advance
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn normalize_uri_for_scheme_check(raw: &str) -> String {
    let decoded = decode_html_entities(raw);
    decoded
        .chars()
        .filter(|&c| (c as u32) > 0x20)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn is_dangerous_uri(raw: &str) -> bool {
    let norm = normalize_uri_for_scheme_check(raw);
    norm.starts_with("javascript:")
        || norm.starts_with("vbscript:")
        || norm.starts_with("livescript:")
        || norm.starts_with("data:text/html")
        || norm.starts_with("data:image/svg+xml")
        || norm.starts_with("data:application/xhtml+xml")
        || norm.starts_with("data:text/xml")
        || norm.starts_with("data:text/javascript")
        || norm.starts_with("data:application/javascript")
}

fn is_dangerous_style(raw: &str) -> bool {
    let decoded = decode_html_entities(raw);
    // Strip CSS `/* ... */` comments and decode CSS hex escapes like `\75 rl(`
    let mut cleaned = String::with_capacity(decoded.len());
    let chars: Vec<char> = decoded.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '/' && i + 1 < chars.len() && chars[i + 1] == '*' {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            i = (i + 2).min(chars.len());
            continue;
        }
        if chars[i] == '\\' && i + 1 < chars.len() {
            i += 1;
            let mut hex_digits = String::new();
            while i < chars.len() && hex_digits.len() < 6 && chars[i].is_ascii_hexdigit() {
                hex_digits.push(chars[i]);
                i += 1;
            }
            if !hex_digits.is_empty() {
                if let Ok(cp) = u32::from_str_radix(&hex_digits, 16) {
                    if let Some(ch) = char::from_u32(cp) {
                        cleaned.push(ch);
                    }
                }
                if i < chars.len() && chars[i].is_ascii_whitespace() {
                    i += 1;
                }
                continue;
            }
            if i < chars.len() {
                cleaned.push(chars[i]);
                i += 1;
            }
            continue;
        }
        cleaned.push(chars[i]);
        i += 1;
    }

    let compact: String = cleaned
        .chars()
        .filter(|&c| (c as u32) > 0x20)
        .map(|c| c.to_ascii_lowercase())
        .collect();

    compact.contains("expression(")
        || compact.contains("javascript:")
        || compact.contains("vbscript:")
        || compact.contains("url(")
        || compact.contains("@import")
        || compact.contains("behavior:")
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn protect_html_svg(
    bytes: &[u8],
    file_type: &str,
    original_filename: &str,
    safe_name: &str,
    original_sha256: &str,
    is_svg: bool,
    detection_method: &str,
    policy: &CdrPolicy,
    started: Instant,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    let pat = html_svg_patterns();
    let (decoded_text, was_utf16) = decode_text_with_utf16_bom(bytes);
    let mut cur = decoded_text.into_owned();
    let mut collector = ReportCollector::new();
    collector.object_count = pat.tag_counter.find_iter(&cur).count().max(1);
    let mime = if is_svg {
        "image/svg+xml".to_string()
    } else {
        "text/html".to_string()
    };

    // Iterative convergence loop (up to 16 passes) stops deeply nested tag reconstruction bypasses
    // (e.g. `<scr<scr<script></script>ipt>ipt>`); fails closed if still mutating after max passes.
    let mut converged = false;
    for pass in 0..MAX_SANITISE_PASSES {
        let before = cur.clone();
        let record_non_sanitise = pass == 0;

        // 1. ALL <!DOCTYPE ...> declarations (internal DTD subsets AND external SYSTEM/PUBLIC)
        if pat.doctype_any.is_match(&cur) {
            let cnt = pat.doctype_any.find_iter(&cur).count() as u32;
            let act = policy.html_svg.xml_entities;
            if (act == PolicyAction::Sanitise || record_non_sanitise)
                && collector.apply_count(
                    act,
                    3005,
                    "SVG-XXE",
                    "html_svg.xml_entities",
                    "<!DOCTYPE>",
                    format!("XML/HTML DOCTYPE declaration(s) ({cnt})"),
                    "high",
                    cnt,
                )
            {
                cur = pat.doctype_any.replace_all(&cur, "").into_owned();
            }
        }

        // 2. <?xml-stylesheet ...?> processing instructions
        if pat.xml_stylesheet.is_match(&cur) {
            let cnt = pat.xml_stylesheet.find_iter(&cur).count() as u32;
            let act = policy.html_svg.xml_entities;
            if (act == PolicyAction::Sanitise || record_non_sanitise)
                && collector.apply_count(
                    act,
                    3005,
                    "SVG-XXE",
                    "html_svg.xml_entities",
                    "<?xml-stylesheet?>",
                    format!("XML stylesheet processing instruction(s) ({cnt})"),
                    "high",
                    cnt,
                )
            {
                cur = pat.xml_stylesheet.replace_all(&cur, "").into_owned();
            }
        }

        // 3. <script> and namespaced <svg:script> / <xhtml:script>
        if pat.script_pair.is_match(&cur) || pat.script_unclosed.is_match(&cur) {
            let cnt = (pat.script_pair.find_iter(&cur).count()
                + pat.script_unclosed.find_iter(&cur).count()) as u32;
            let act = policy.html_svg.scripts;
            if (act == PolicyAction::Sanitise || record_non_sanitise)
                && collector.apply_count(
                    act,
                    3001,
                    "HTML-SCRIPT",
                    "html_svg.scripts",
                    "<script>",
                    format!("<script> executable block(s) ({cnt})"),
                    "high",
                    cnt,
                )
            {
                cur = pat.script_pair.replace_all(&cur, "").into_owned();
                cur = pat.script_unclosed.replace_all(&cur, "").into_owned();
            }
        }

        // 4. SVG <handler> script blocks
        if pat.handler_pair.is_match(&cur) || pat.handler_single.is_match(&cur) {
            let act = policy.html_svg.scripts;
            if (act == PolicyAction::Sanitise || record_non_sanitise)
                && collector.apply(
                    act,
                    3001,
                    "HTML-SCRIPT",
                    "html_svg.scripts",
                    "<handler>",
                    "SVG <handler> executable script element",
                    "high",
                )
            {
                cur = pat.handler_pair.replace_all(&cur, "").into_owned();
                cur = pat.handler_single.replace_all(&cur, "").into_owned();
            }
        }

        // 5. <style> blocks
        if pat.style_pair.is_match(&cur) || pat.style_unclosed.is_match(&cur) {
            let act = policy.html_svg.scripts;
            if (act == PolicyAction::Sanitise || record_non_sanitise)
                && collector.apply(
                    act,
                    3001,
                    "HTML-STYLE",
                    "html_svg.scripts",
                    "<style>",
                    "<style> stylesheet block",
                    "medium",
                )
            {
                cur = pat.style_pair.replace_all(&cur, "").into_owned();
                cur = pat.style_unclosed.replace_all(&cur, "").into_owned();
            }
        }

        // 6. <iframe>, <object>, <embed>, <applet>, <foreignObject>, SVG SMIL/use/feImage
        if pat.iframe_pair.is_match(&cur) || pat.iframe_single.is_match(&cur) {
            let act = policy.html_svg.embedded_objects;
            if (act == PolicyAction::Sanitise || record_non_sanitise)
                && collector.apply(
                    act,
                    3002,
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
                    3002,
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
                    3002,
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
                    3002,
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
                    3002,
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

        if pat.svg_active_pair.is_match(&cur) || pat.svg_active_single.is_match(&cur) {
            let act = policy.html_svg.embedded_objects;
            if (act == PolicyAction::Sanitise || record_non_sanitise)
                && collector.apply(
                    act,
                    3002,
                    "SVG-ACTIVE",
                    "html_svg.embedded_objects",
                    "SVG SMIL/use/feImage",
                    "SVG active SMIL (<animate>/<set>/<animateTransform>), <use>, or <feImage> element",
                    "high",
                )
            {
                cur = pat.svg_active_pair.replace_all(&cur, "").into_owned();
                cur = pat.svg_active_single.replace_all(&cur, "").into_owned();
            }
        }

        // 7. <base> and <meta http-equiv="refresh">
        if pat.base_tag.is_match(&cur) {
            let act = policy.html_svg.external_uris;
            if (act == PolicyAction::Sanitise || record_non_sanitise)
                && collector.apply(
                    act,
                    3004,
                    "HTML-BASE",
                    "html_svg.external_uris",
                    "<base>",
                    "<base> URI base override element",
                    "high",
                )
            {
                cur = pat.base_tag.replace_all(&cur, "").into_owned();
            }
        }

        if pat.meta_refresh.is_match(&cur) {
            let act = policy.html_svg.external_uris;
            if (act == PolicyAction::Sanitise || record_non_sanitise)
                && collector.apply(
                    act,
                    3004,
                    "HTML-META-REFRESH",
                    "html_svg.external_uris",
                    "<meta http-equiv=\"refresh\">",
                    "<meta http-equiv=\"refresh\"> redirect element",
                    "high",
                )
            {
                cur = pat.meta_refresh.replace_all(&cur, "").into_owned();
            }
        }

        // 8. Inline DOM event handlers (including slash- and quote-adjacent forms)
        if pat.event_handler.is_match(&cur) {
            let cnt = pat.event_handler.find_iter(&cur).count() as u32;
            let act = policy.html_svg.event_handlers;
            if (act == PolicyAction::Sanitise || record_non_sanitise)
                && collector.apply_count(
                    act,
                    3003,
                    "HTML-EVENT",
                    "html_svg.event_handlers",
                    "on* attribute",
                    format!("Inline DOM event handler attribute(s) ({cnt})"),
                    "high",
                    cnt,
                )
            {
                cur = pat.event_handler.replace_all(&cur, "$keep").into_owned();
            }
        }

        // 9. `srcdoc` attributes
        if pat.srcdoc_attr.is_match(&cur) {
            let cnt = pat.srcdoc_attr.find_iter(&cur).count() as u32;
            let act = policy.html_svg.embedded_objects;
            if (act == PolicyAction::Sanitise || record_non_sanitise)
                && collector.apply_count(
                    act,
                    3002,
                    "HTML-SRCDOC",
                    "html_svg.embedded_objects",
                    "srcdoc attribute",
                    format!("Inline srcdoc attribute(s) ({cnt})"),
                    "high",
                    cnt,
                )
            {
                cur = pat.srcdoc_attr.replace_all(&cur, "$keep").into_owned();
            }
        }

        // 10. Dangerous inline `style="..."` attributes (`expression(`, `javascript:`, `url(`)
        {
            let mut bad_style_cnt = 0u32;
            for caps in pat.style_attr.captures_iter(&cur) {
                let val = caps
                    .name("dq")
                    .or_else(|| caps.name("sq"))
                    .or_else(|| caps.name("uq"))
                    .map(|m| m.as_str())
                    .unwrap_or("");
                if is_dangerous_style(val) {
                    bad_style_cnt += 1;
                }
            }
            if bad_style_cnt > 0 {
                let act = policy.html_svg.scripts;
                if (act == PolicyAction::Sanitise || record_non_sanitise)
                    && collector.apply_count(
                        act,
                        3001,
                        "HTML-STYLE",
                        "html_svg.scripts",
                        "style attribute",
                        format!("Dangerous inline style attribute(s) ({bad_style_cnt})"),
                        "high",
                        bad_style_cnt,
                    )
                {
                    cur = pat
                        .style_attr
                        .replace_all(&cur, |caps: &Captures<'_>| {
                            let val = caps
                                .name("dq")
                                .or_else(|| caps.name("sq"))
                                .or_else(|| caps.name("uq"))
                                .map(|m| m.as_str())
                                .unwrap_or("");
                            if is_dangerous_style(val) {
                                caps.name("keep")
                                    .map(|m| m.as_str())
                                    .unwrap_or("")
                                    .to_string()
                            } else {
                                caps.get(0).map(|m| m.as_str()).unwrap_or("").to_string()
                            }
                        })
                        .into_owned();
                }
            }
        }

        // 11. URI attributes with entity decoding + ASCII control/whitespace stripping
        {
            let mut bad_uri_cnt = 0u32;
            for caps in pat.uri_attr.captures_iter(&cur) {
                let val = caps
                    .name("dq")
                    .or_else(|| caps.name("sq"))
                    .or_else(|| caps.name("uq"))
                    .map(|m| m.as_str())
                    .unwrap_or("");
                if is_dangerous_uri(val) {
                    bad_uri_cnt += 1;
                }
            }
            if bad_uri_cnt > 0 {
                let act = policy.html_svg.external_uris;
                if (act == PolicyAction::Sanitise || record_non_sanitise)
                    && collector.apply_count(
                        act,
                        3004,
                        "HTML-URI",
                        "html_svg.external_uris",
                        "uri attribute",
                        format!(
                            "Executable javascript:/vbscript:/data: URI attribute(s) ({bad_uri_cnt})"
                        ),
                        "high",
                        bad_uri_cnt,
                    )
                {
                    cur = pat
                        .uri_attr
                        .replace_all(&cur, |caps: &Captures<'_>| {
                            let val = caps
                                .name("dq")
                                .or_else(|| caps.name("sq"))
                                .or_else(|| caps.name("uq"))
                                .map(|m| m.as_str())
                                .unwrap_or("");
                            if is_dangerous_uri(val) {
                                let prefix =
                                    caps.name("prefix").map(|m| m.as_str()).unwrap_or("");
                                format!("{prefix}\"#disarmed\"")
                            } else {
                                caps.get(0).map(|m| m.as_str()).unwrap_or("").to_string()
                            }
                        })
                        .into_owned();
                }
            }
        }

        // 12. Remaining inline javascript:/vbscript: references
        if pat.dangerous_uri_inline.is_match(&cur) {
            let cnt = pat.dangerous_uri_inline.find_iter(&cur).count() as u32;
            let act = policy.html_svg.external_uris;
            if (act == PolicyAction::Sanitise || record_non_sanitise)
                && collector.apply_count(
                    act,
                    3004,
                    "HTML-URI",
                    "html_svg.external_uris",
                    "uri",
                    format!("Executable javascript:/vbscript: URI reference(s) ({cnt})"),
                    "high",
                    cnt,
                )
            {
                cur = pat
                    .dangerous_uri_inline
                    .replace_all(&cur, "disarmed:")
                    .into_owned();
            }
        }

        if cur == before {
            converged = true;
            break;
        }
    }

    if !converged && !collector.disallowed {
        collector.record_issue(
            3001,
            "HTML-NESTING",
            "html_svg.scripts",
            safe_name,
            format!(
                "HTML/SVG sanitization did not converge within {MAX_SANITISE_PASSES} passes (adversarial nesting)"
            ),
            "high",
            ProcessingResultCode::StructuralLimitExceeded,
        );
    }

    if collector.disallowed {
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "html-svg-cdr",
                file_type,
                original_filename,
                safe_name.to_string(),
                mime,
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

    let (outcome, out_bytes, sanitized_sha256) = if collector.modified || was_utf16 {
        let b = cur.into_bytes();
        let sha = sha256_hex(&b);
        (
            if collector.modified {
                CdrOutcome::Sanitised
            } else {
                CdrOutcome::Clean
            },
            b,
            sha,
        )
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
        "html-svg-cdr",
        file_type,
        original_filename,
        safe_name.to_string(),
        mime,
        bytes.len(),
        out_bytes.len(),
        original_sha256,
        sanitized_sha256,
        detection_method,
        started,
        Vec::new(),
        None,
    );
    (report, Some(out_bytes))
}
