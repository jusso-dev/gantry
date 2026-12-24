//! Markdown may hold HTML, and some programs show it as it is. Each tag is read here the way a
//! browser reads it, whatever comes before it, because programs disagree about where code, comments
//! and tags begin.

use std::sync::OnceLock;

use regex::{Captures, Regex};

use super::html_svg::{is_dangerous_style, is_script_uri};

/// Elements that run something, load something, or change how the text after them is read.
const ACTIVE: &[&str] = &[
    "animate",
    "animatemotion",
    "animatetransform",
    "applet",
    "base",
    "embed",
    "frame",
    "frameset",
    "iframe",
    "link",
    "math",
    "meta",
    "object",
    "portal",
    "script",
    "set",
    "style",
    "svg",
    "template",
];

/// How much of the text may be looked at for every byte of it, so that tags without an end cannot
/// make this slow. An ordinary document needs less than one.
const MAX_EFFORT: usize = 8;

/// Make tags that could run something plain text, and stop links that do. Returns how many.
pub(super) fn without_active_markup(text: &str) -> (String, u32) {
    let (text, scripts) = without_scripts(text);
    let (text, links) = without_script_links(&text);
    let bytes = text.as_bytes();
    let mut effort = bytes.len().saturating_mul(MAX_EFFORT);
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    let mut tags = 0u32;
    for (at, _) in text.match_indices('<') {
        let rest = &bytes[at + 1..];
        if !rest.first().is_some_and(u8::is_ascii_alphabetic) {
            continue;
        }
        let (is_active, length) = read_tag(&text[at + 1..], effort);
        effort = effort.saturating_sub(length);
        if is_active {
            out.push_str(&text[copied..at]);
            out.push_str("&lt;");
            copied = at + 1;
            tags = tags.saturating_add(1);
        }
    }
    out.push_str(&text[copied..]);
    (out, tags.saturating_add(links).saturating_add(scripts))
}

/// Scripts written on one line go altogether. Of others only the tags are changed, because a guide
/// that mentions `<script>` in one place and `</script>` in another would lose all in between.
fn without_scripts(text: &str) -> (String, u32) {
    static TAG: OnceLock<Regex> = OnceLock::new();
    let tag = TAG.get_or_init(|| {
        Regex::new(r"(?i)<script(?:\s[^<>]*)?>|</script\s*>").expect("static regex")
    });
    let mut out = String::with_capacity(text.len());
    let mut count = 0u32;
    for line in text.split_inclusive('\n') {
        let mut copied = 0;
        let mut open = None;
        for found in tag.find_iter(line) {
            if !found.as_str().starts_with("</") {
                open = open.or(Some(found.start()));
            } else if let Some(start) = open.take() {
                out.push_str(&line[copied..start]);
                copied = found.end();
                count = count.saturating_add(1);
            }
        }
        out.push_str(&line[copied..]);
    }
    (out, count)
}

/// Links and link definitions, whose target may be on the next line.
fn without_script_links(text: &str) -> (String, u32) {
    static TARGET: OnceLock<Regex> = OnceLock::new();
    let target = TARGET.get_or_init(|| {
        Regex::new(r"(\]\(\s*|\]:\s*)(?:<([^<>\n]*)|((?:[^\s<>()]|\([^\s<>()]*\))+))")
            .expect("static regex")
    });
    let mut count = 0u32;
    let cleaned = target.replace_all(text, |found: &Captures<'_>| {
        let (angle, address) = match (found.get(2), found.get(3)) {
            (Some(address), _) => ("<", address.as_str()),
            (_, address) => ("", address.map_or("", |a| a.as_str())),
        };
        // A backslash in front of a character stands for that character.
        if !is_script_uri(address) && !is_script_uri(&address.replace('\\', "")) {
            return found[0].to_string();
        }
        count = count.saturating_add(1);
        format!("{}{angle}#blocked", &found[1])
    });
    (cleaned.into_owned(), count)
}

/// Read the tag after a `<` as the HTML standard says to, and tell whether it could run something
/// and how many bytes it has. A tag that is too long to read counts as active.
fn read_tag(tag: &str, effort: usize) -> (bool, usize) {
    let bytes = tag.as_bytes();
    let is_space = |b: u8| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0C);
    let until = |from: usize, stop: &dyn Fn(u8) -> bool| {
        let length = bytes[from..].iter().take(effort).position(|b| stop(*b));
        length.map_or(bytes.len().min(from.saturating_add(effort)), |n| from + n)
    };
    let mut at = until(0, &|b| is_space(b) || matches!(b, b'/' | b'>'));
    let name = tag[..floor(tag, at)].to_ascii_lowercase();
    // `<javascript:x()>` is a link in Markdown.
    if ACTIVE.contains(&name.as_str()) || is_script_uri(&name) {
        return (true, at);
    }
    loop {
        at = until(at, &|b| !is_space(b) && b != b'/');
        if at >= effort {
            return (true, at);
        }
        if at >= bytes.len() || bytes[at] == b'>' {
            return (false, at);
        }
        let start = at;
        // An equals sign at the start belongs to the name.
        at = until(at + 1, &|b| is_space(b) || matches!(b, b'/' | b'>' | b'='));
        let name = tag[floor(tag, start)..floor(tag, at)].to_ascii_lowercase();
        let after = until(at, &|b| !is_space(b));
        let mut value = "";
        let has_value = bytes.get(after) == Some(&b'=');
        if has_value {
            let start = until(after + 1, &|b| !is_space(b));
            let quote = bytes
                .get(start)
                .copied()
                .filter(|b| matches!(b, b'"' | b'\''));
            let (from, to) = match quote {
                Some(quote) => (start + 1, until(start + 1, &|b| b == quote)),
                None => (start, until(start, &|b| is_space(b) || b == b'>')),
            };
            value = &tag[floor(tag, from)..floor(tag, to)];
            at = (to + usize::from(quote.is_some())).min(bytes.len());
        }
        let runs = has_value && name.starts_with("on");
        let is_style = name == "style" && is_dangerous_style(value);
        if runs || is_style || name == "srcdoc" || is_script_uri(value) {
            return (true, at);
        }
    }
}

/// The start of the character at `at`, for the places where a tag was too long to read.
fn floor(text: &str, at: usize) -> usize {
    text.floor_char_boundary(at)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_markup_becomes_text() {
        for (from, to) in [
            ("<img src=x onerror=a()>", "&lt;img src=x onerror=a()>"),
            (
                "<img\nsrc=x\nonerror\n=\na()>",
                "&lt;img\nsrc=x\nonerror\n=\na()>",
            ),
            ("<img a='>' onerror=a()>", "&lt;img a='>' onerror=a()>"),
            ("<img src='x'onerror=a()>", "&lt;img src='x'onerror=a()>"),
            ("<x/onclick=a()>", "&lt;x/onclick=a()>"),
            (
                "<a title=\"<img src=x onerror=a()>\">",
                "<a title=\"&lt;img src=x onerror=a()>\">",
            ),
            (
                "<a href='java\nscript:a()'>b</a>",
                "&lt;a href='java\nscript:a()'>b</a>",
            ),
            (
                "<a href=\"&#106;avascript:a()\">",
                "&lt;a href=\"&#106;avascript:a()\">",
            ),
            (
                "<button formaction=javascript:a()>",
                "&lt;button formaction=javascript:a()>",
            ),
            ("a <SCRIPT>a()</SCRIPT> b", "a  b"),
            ("<script>\na()\n</script>", "&lt;script>\na()\n</script>"),
            (
                "Use `<script>` or `<iframe>`.",
                "Use `&lt;script>` or `&lt;iframe>`.",
            ),
            ("[a](javascript:b('c'))", "[a](#blocked)"),
            ("<svg/onload=a()>", "&lt;svg/onload=a()>"),
            (
                "<set attributeName=onmouseover to=a()>",
                "&lt;set attributeName=onmouseover to=a()>",
            ),
            ("<p srcdoc='x'>", "&lt;p srcdoc='x'>"),
            ("<img src=x onerror=a()", "&lt;img src=x onerror=a()"),
            ("<javascript:a()>", "&lt;javascript:a()>"),
            ("[a](javascript:b)", "[a](#blocked)"),
            ("[a](\n javascript:b)", "[a](\n #blocked)"),
            ("[a](java\\script\\:b)", "[a](#blocked)"),
            ("[a](<java\tscript:b>)", "[a](<#blocked>)"),
            ("[a]:\n  <javascript:b>", "[a]:\n  <#blocked>"),
            ("[a]: javascript&colon;b", "[a]: #blocked"),
        ] {
            let (cleaned, count) = without_active_markup(from);
            assert_eq!(cleaned, to);
            assert!(count > 0, "{from}");
            assert_eq!(without_active_markup(&cleaned), (cleaned, 0));
        }
    }

    #[test]
    fn ordinary_markdown_is_left_alone() {
        for text in [
            "# Title\n\nSome *text* with [a link](https://example.com \"title\") & <https://example.com>.\n",
            "<p align=\"center\"><img src=\"a.png\" width=\"40%\" alt=\"on and off\"></p>\n",
            "<details open>\n<summary>More</summary>\n\n- [x] done\n</details>\n",
            "`Vec<String>` and `HashMap<K, V>`; if a <b && c> d {}\n",
            "```c\nfor (int i = 0; i<n; i++) { a->b = one; }\n```\n",
            "<!-- a comment --> 1 < 2, a<3 and </b>\n",
            "[1]: https://example.com/javascript:void\n",
            "<img src=\"data:image/png;base64,QUJD\">\n",
            "x <y only if z> w\n",
            "<b style=\"color: red\">caf\u{e9}</b> <caf\u{e9}>",
            "<",
            "",
        ] {
            assert_eq!(without_active_markup(text), (text.to_string(), 0));
        }
    }

    #[test]
    fn tags_without_an_end_do_not_take_long() {
        let started = std::time::Instant::now();
        for text in [
            "<script>",
            "<script></script>",
            "<a ",
            "<a b='",
            "<a b=\"\u{e9}",
            "[a](",
            "]:\n",
            "<a/",
        ] {
            without_active_markup(&text.repeat(200_000));
        }
        assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
    }
}
