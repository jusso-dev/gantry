use std::sync::OnceLock;
use std::time::Instant;

use gantry_models::{CdrAnalysisReport, CdrOutcome, CdrPolicy, PolicyAction};
use regex::Regex;

use super::{sha256_hex, ReportCollector};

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
    tag_counter: Regex,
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
        tag_counter: Regex::new(r#"<[a-zA-Z!]"#).unwrap(),
    })
}

pub(crate) fn looks_like_svg(bytes: &[u8]) -> bool {
    let sample = &bytes[..bytes.len().min(4096)];
    if sample.contains(&0) {
        return false;
    }
    let lower = String::from_utf8_lossy(sample).to_ascii_lowercase();
    lower.contains("<svg")
}

pub(crate) fn looks_like_html(bytes: &[u8]) -> bool {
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
    let original = String::from_utf8_lossy(bytes).into_owned();
    let mut cur = original;
    let mut collector = ReportCollector::new();
    collector.object_count = pat.tag_counter.find_iter(&cur).count().max(1);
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
            let cnt = pat.doctype_entity.find_iter(&cur).count() as u32;
            let act = policy.html_svg.xml_entities;
            if (act == PolicyAction::Sanitise || record_non_sanitise)
                && collector.apply_count(
                    act,
                    3005,
                    "SVG-XXE",
                    "html_svg.xml_entities",
                    "<!DOCTYPE>",
                    format!("XML DTD internal subset declaration(s) ({cnt})"),
                    "high",
                    cnt,
                )
            {
                cur = pat.doctype_entity.replace_all(&cur, "").into_owned();
            }
        }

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
                cur = pat.event_handler.replace_all(&cur, "").into_owned();
            }
        }

        if pat.dangerous_uri_attr.is_match(&cur) {
            let cnt = pat.dangerous_uri_attr.find_iter(&cur).count() as u32;
            let act = policy.html_svg.external_uris;
            if (act == PolicyAction::Sanitise || record_non_sanitise)
                && collector.apply_count(
                    act,
                    3004,
                    "HTML-URI",
                    "html_svg.external_uris",
                    "uri attribute",
                    format!("Executable javascript:/vbscript:/data: URI attribute(s) ({cnt})"),
                    "high",
                    cnt,
                )
            {
                cur = pat
                    .dangerous_uri_attr
                    .replace_all(&cur, "${1}\"#disarmed\"")
                    .into_owned();
            }
        }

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
            break;
        }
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
