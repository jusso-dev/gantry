//! Text as a reader sees it, for checks that look for words and numbers.
//!
//! `PROT<b>ECTED</b>` and `&#80;ROTECTED` both read as `PROTECTED` in a browser or mail program,
//! but searching the file itself finds neither.

/// Elements that start a new line. The rest run on, so text either side of them forms one word.
const LINE_ELEMENTS: &[&str] = &[
    "address",
    "article",
    "aside",
    "blockquote",
    "body",
    "br",
    "caption",
    "center",
    "dd",
    "div",
    "dl",
    "dt",
    "fieldset",
    "figcaption",
    "figure",
    "footer",
    "form",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "head",
    "header",
    "hr",
    "html",
    "legend",
    "li",
    "main",
    "nav",
    "ol",
    "option",
    "p",
    "pre",
    "section",
    "select",
    "table",
    "tbody",
    "td",
    "textarea",
    "tfoot",
    "th",
    "thead",
    "title",
    "tr",
    "ul",
];

/// Remove characters that take up no space, such as a zero-width space in the middle of a word.
/// Returns `None` if there are none.
pub fn without_invisible_characters(text: &str) -> Option<String> {
    text.contains(is_invisible)
        .then(|| text.replace(is_invisible, ""))
}

fn is_invisible(c: char) -> bool {
    matches!(c, '\u{AD}' | '\u{34F}' | '\u{61C}' | '\u{180E}' | '\u{200B}'..='\u{200F}'
        | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{FE00}'..='\u{FE0F}' | '\u{FEFF}')
}

/// The text of a web page or HTML email with its markup removed and character codes decoded.
/// Returns `None` if `source` has neither.
///
/// Attributes and comments are left out, so search `source` as well.
pub fn visible_html_text(source: &str) -> Option<String> {
    let bytes = source.as_bytes();
    let is_tag = |i: usize| {
        bytes
            .get(i + 1)
            .is_some_and(|&next| next.is_ascii_alphabetic() || matches!(next, b'/' | b'!' | b'?'))
    };
    let mut out = String::with_capacity(source.len());
    let mut changed = false;
    let mut i = 0;
    while let Some(next) = source[i..].find(['<', '&']) {
        out.push_str(&source[i..i + next]);
        i += next;
        if bytes[i] == b'&' {
            if let Some((decoded, len)) = character_reference(&source[i..]) {
                out.extend(decoded.filter(|&c| !is_invisible(c)));
                changed = true;
                i += len;
            } else {
                out.push('&');
                i += 1;
            }
            continue;
        }
        if !is_tag(i) {
            out.push('<');
            i += 1;
            continue;
        }
        changed = true;
        if source[i..].starts_with("<!--") {
            // `<!-->` is a complete comment.
            i = source[i + 2..]
                .find("-->")
                .map_or(source.len(), |end| i + 2 + end + 3);
            continue;
        }
        let name_start = if bytes[i + 1] == b'/' { i + 2 } else { i + 1 };
        let name_len = source[name_start..]
            .find(|c: char| !c.is_ascii_alphanumeric())
            .unwrap_or(source.len() - name_start);
        let name = source[name_start..name_start + name_len].to_ascii_lowercase();
        let closing = name_start == i + 2;
        i = tag_end(bytes, name_start + name_len);
        if !closing && matches!(name.as_str(), "script" | "style") {
            i = find_closing(source, i, &name);
        } else if LINE_ELEMENTS.binary_search(&name.as_str()).is_ok() {
            out.push('\n');
        }
    }
    out.push_str(&source[i..]);
    changed.then_some(out)
}

/// Where a tag ends, given a position after its name. `>` inside a quoted value does not end it.
fn tag_end(bytes: &[u8], mut i: usize) -> usize {
    let mut quote = None;
    while let Some(&b) = bytes.get(i) {
        i += 1;
        match quote {
            Some(open) if b == open => quote = None,
            Some(_) => {}
            // A quote only opens a value directly after `=`.
            None if matches!(b, b'"' | b'\'') => {
                let before = bytes[..i - 1]
                    .iter()
                    .rev()
                    .find(|b| !b.is_ascii_whitespace());
                if before == Some(&b'=') {
                    quote = Some(b);
                }
            }
            None if b == b'>' => break,
            None => {}
        }
    }
    i
}

/// The position of the `</name` that ends a script or style sheet, or the end of the text.
fn find_closing(source: &str, from: usize, name: &str) -> usize {
    let mut i = from;
    while let Some(next) = source[i..].find("</") {
        i += next;
        let after = source.as_bytes().get(i + 2..i + 2 + name.len());
        if after.is_some_and(|tag| tag.eq_ignore_ascii_case(name.as_bytes())) {
            return i;
        }
        i += 2;
    }
    source.len()
}

/// Decode the character reference at the start of `text`, returning it and its length.
fn character_reference(text: &str) -> Option<(impl Iterator<Item = char>, usize)> {
    let body = &text[1..];
    let decoded = |c: char, len: usize| Some((std::iter::once(c), len));
    if let Some(number) = body.strip_prefix('#') {
        let (digits, radix, prefix) = match number.strip_prefix(['x', 'X']) {
            Some(hex) => (hex, 16, 3),
            None => (number, 10, 2),
        };
        let len = digits
            .find(|c: char| !c.is_digit(radix))
            .unwrap_or(digits.len());
        let code = u32::from_str_radix(&digits[..len], radix).ok()?;
        let semicolon = usize::from(digits[len..].starts_with(';'));
        return decoded(char::from_u32(code)?, prefix + len + semicolon);
    }
    let len = body.find(|c: char| !c.is_ascii_alphanumeric())?;
    if !body[len..].starts_with(';') {
        return None;
    }
    let c = match &body[..len] {
        "amp" | "AMP" => '&',
        "lt" | "LT" => '<',
        "gt" | "GT" => '>',
        "quot" | "QUOT" => '"',
        "apos" => '\'',
        "nbsp" | "NonBreakingSpace" | "ensp" | "emsp" | "thinsp" | "hairsp" | "numsp"
        | "puncsp" | "Tab" => ' ',
        "NewLine" => '\n',
        "shy" | "zwj" | "zwnj" | "lrm" | "rlm" | "ZeroWidthSpace" | "NoBreak" => '\u{200B}',
        "sol" => '/',
        "bsol" => '\\',
        "colon" => ':',
        "semi" => ';',
        "comma" => ',',
        "period" => '.',
        "equals" => '=',
        "lowbar" | "UnderBar" => '_',
        "hyphen" | "dash" | "ndash" | "mdash" => '-',
        "lpar" => '(',
        "rpar" => ')',
        "lsqb" | "lbrack" => '[',
        "rsqb" | "rbrack" => ']',
        "commat" => '@',
        "num" => '#',
        _ => return None,
    };
    decoded(c, len + 2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_elements_are_sorted_for_searching() {
        assert!(LINE_ELEMENTS.is_sorted());
    }

    #[test]
    fn markup_and_character_codes_read_as_they_look() {
        for source in [
            "PROT<b>ECTED</b>",
            "<p><span class=\"a>b\">PRO</span><i>TECTED</i></p>",
            "PRO<!-- x > y -->TECTED",
            "PRO<style>b{}</style>TECTED",
            "PRO<script>if(a</b/)x</SCRIPT >TECTED",
            "PRO<wbr/>TECTED",
            "&#80;ROTECTED",
            "&#x50ROTECTED",
            "PRO&#8203;TECTED",
            "PRO&shy;TECTED",
            "PRO<a title='&'>TECTED</a>",
            "PRO<b don't>TECTED",
        ] {
            let text = visible_html_text(source).expect(source);
            assert_eq!(text.trim(), "PROTECTED", "{source}");
        }
        assert_eq!(
            visible_html_text("<td>12</td><td>34</td>a&nbsp;b").unwrap(),
            "\n12\n\n34\na b"
        );
        for source in ["a < b & c", "AT&T", "I <3 you", ""] {
            assert_eq!(visible_html_text(source), None, "{source}");
        }
        for source in [
            "<", "&", "&#", "&#x", "<!--", "</", "<a", "<a b='", "<script>", "é<é&é",
        ] {
            let _ = visible_html_text(source);
        }
    }

    #[test]
    fn invisible_characters_are_removed() {
        assert_eq!(
            without_invisible_characters("PRO\u{200B}TEC\u{AD}TED").as_deref(),
            Some("PROTECTED")
        );
        assert_eq!(without_invisible_characters("PROTECTED"), None);
    }
}
