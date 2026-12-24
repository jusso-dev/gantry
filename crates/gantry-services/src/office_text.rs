//! Text that an Office file shows but does not keep as the text of an element.

use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion};
use regex::Regex;
use std::sync::OnceLock;

/// Whether a program shows the value of this attribute as text, going by the names without their
/// prefixes. Most attributes are settings, and some list choices that a document does not use.
pub fn is_shown_attribute(element: &str, attribute: &str) -> bool {
    match element {
        // A watermark in Word, which is an old kind of WordArt.
        "textpath" => attribute == "string",
        // What a picture or shape is described as.
        "docPr" | "cNvPr" => matches!(attribute, "descr" | "title"),
        "shape" => attribute == "alt",
        // Bullets and numbers in front of a paragraph.
        "lvlText" => attribute == "val",
        "list-level-style-number" | "outline-level-style" => {
            matches!(attribute, "num-prefix" | "num-suffix")
        }
        // Fields that LibreOffice fills in when it opens the file.
        "user-field-decl" | "variable-set" | "hidden-text" => attribute == "string-value",
        "conditional-text" => {
            matches!(attribute, "string-value-if-true" | "string-value-if-false")
        }
        // Tabs, tables, and named cells of a workbook, and the sections of a presentation.
        "sheet" | "table" | "tableColumn" | "definedName" | "section" => attribute == "name",
        // The box that appears when a cell is selected, or is given a wrong value.
        "dataValidation" => {
            matches!(attribute, "prompt" | "promptTitle" | "error" | "errorTitle")
        }
        // Text around a number, and the values in a pivot table.
        "numFmt" => attribute == "formatCode",
        "s" => attribute == "v",
        _ => attribute == "tooltip",
    }
}

/// The letter that Word's `sym` element stands for. Fonts of symbols have pictures in its place.
pub fn letter_by_number(element: &BytesStart<'_>) -> Option<char> {
    let mut letter = None;
    for attr in element.attributes().flatten() {
        let value = attr.normalized_value(XmlVersion::default()).ok()?;
        match attr.key.local_name().as_ref() {
            "char" => letter = u32::from_str_radix(&value, 16).ok(),
            "font" => {
                let font = value.to_ascii_lowercase();
                let pictures = ["symbol", "dings", "marlett", "mt extra"];
                if pictures.iter().any(|name| font.contains(name)) {
                    return None;
                }
            }
            _ => {}
        }
    }
    // The first 256 are often moved to where fonts keep letters of their own.
    let letter = letter.map(|n| if n >> 8 == 0xF0 { n & 0xFF } else { n })?;
    char::from_u32(letter).filter(|c| !c.is_control())
}

/// The XML of a Word part without the runs that Word hides, or `None` if it has none. Hidden letters
/// can break up a word.
pub fn without_hidden_runs(xml: &str) -> Option<String> {
    static RUN: OnceLock<Regex> = OnceLock::new();
    static RUN_END: OnceLock<Regex> = OnceLock::new();
    static HIDDEN: OnceLock<Regex> = OnceLock::new();
    if !xml.contains("vanish") {
        return None;
    }
    let run = RUN.get_or_init(|| {
        Regex::new(r"(?s)<(?:\w+:)?r(?:\s[^>]*)?>.*?</(?:\w+:)?r>").expect("run regex")
    });
    let hidden = HIDDEN.get_or_init(|| {
        Regex::new(r"<(?:\w+:)?vanish(?:\s*/?>|\s+[^>]*?=\s*.(?:1|true|on)\b)")
            .expect("hidden regex")
    });
    // Only up to the last end tag: in a damaged part, looking for the end of every run after that
    // would take a search of the whole rest each time.
    let run_end = RUN_END.get_or_init(|| Regex::new(r"</(?:\w+:)?r>").expect("run end regex"));
    let end = run_end.find_iter(xml).last()?.end();
    let (runs, rest) = xml.split_at(end);
    let shown = run.replace_all(runs, |run: &regex::Captures<'_>| {
        if hidden.is_match(&run[0]) {
            String::new()
        } else {
            run[0].to_string()
        }
    });
    (shown.len() < runs.len()).then(|| shown.into_owned() + rest)
}

/// The page headers and footers of a workbook as they are printed, one for each line of `text` that
/// holds formatting codes. Excel runs them into the words, as in `&C&"Arial,Bold"&14SECRET`.
pub fn excel_page_headers(text: &str) -> String {
    let lines = text.lines().filter(|line| line.contains('&'));
    lines.map(|line| without_codes(line) + "\n").collect()
}

fn without_codes(line: &str) -> String {
    let mut out = String::new();
    let mut rest = line;
    while let Some((before, after)) = rest.split_once('&') {
        out.push_str(before);
        let Some(code) = after.chars().next() else {
            return out;
        };
        rest = &after[code.len_utf8()..];
        match code {
            '&' => out.push('&'),
            // A font.
            '"' => rest = rest.split_once('"').map_or("", |(_, rest)| rest),
            // Its size.
            '0'..='9' => rest = rest.trim_start_matches(|c: char| c.is_ascii_digit()),
            // Its colour, as `FF0000` or as `01+000`.
            'K' => {
                let is_colour = |c: &str| {
                    c.bytes()
                        .all(|b| b.is_ascii_hexdigit() || matches!(b, b'+' | b'-'))
                };
                if let Some(colour) = rest.get(..6).filter(|colour| is_colour(colour)) {
                    rest = &rest[colour.len()..];
                }
            }
            // The left, middle, and right of the page.
            'L' | 'C' | 'R' => out.push('\n'),
            // The page number, the date, and the like.
            'P' | 'N' | 'D' | 'T' | 'Z' | 'F' | 'A' | 'G' => out.push(' '),
            // Bold, underlined, and the like.
            'B' | 'I' | 'U' | 'E' | 'S' | 'X' | 'Y' | 'O' | 'H' => {}
            other => {
                out.push('&');
                out.push(other);
            }
        }
    }
    out + rest
}

/// The same for the XML of a sheet.
pub(crate) fn sheet_page_headers(xml: &str) -> String {
    let mut reader = Reader::from_str(xml);
    let mut header: Option<String> = None;
    let mut out = String::new();
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) if is_page_header(e.local_name().as_ref()) => {
                header = Some(String::new());
            }
            Ok(Event::Text(text)) => {
                if let Some(header) = &mut header {
                    header.push_str(&text.xml_content(XmlVersion::default()));
                }
            }
            Ok(Event::GeneralRef(name)) => {
                let resolved = match name.as_ref() {
                    "amp" => Some('&'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    _ => name.resolve_char_ref().ok().flatten(),
                };
                if let Some(header) = &mut header {
                    header.extend(resolved);
                }
            }
            Ok(Event::End(_)) => {
                let header = header.take().unwrap_or_default();
                out.push_str(&excel_page_headers(&header));
            }
            Ok(Event::Eof) | Err(_) => return out,
            _ => {}
        }
    }
}

fn is_page_header(element: &str) -> bool {
    matches!(
        element,
        "oddHeader" | "evenHeader" | "firstHeader" | "oddFooter" | "evenFooter" | "firstFooter"
    )
}

/// A calendar or a contact card with its long lines whole. They are cut anywhere, and go on after a
/// space. Returns `None` if `text` is not one.
pub fn whole_card_lines(text: &str) -> Option<String> {
    let start = text.trim_start().get(..7)?;
    start.eq_ignore_ascii_case("BEGIN:V").then(|| {
        let text = text.replace("\r\n", "\n");
        text.replace("\n ", "").replace("\n\t", "")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidden_runs_are_left_out_and_a_damaged_part_is_not_slow() {
        let shown = "<w:r><w:t>SEC</w:t></w:r>";
        let hidden = "<w:r><w:rPr><w:vanish/></w:rPr><w:t>x</w:t></w:r>";
        let rest = "<w:r><w:t>RET";
        assert_eq!(
            without_hidden_runs(&format!("{shown}{hidden}{shown}{rest}")),
            Some(format!("{shown}{shown}{rest}"))
        );
        assert_eq!(without_hidden_runs(&format!("{shown}<w:vanish/>")), None);
        let started = std::time::Instant::now();
        let damaged = format!("{hidden}{}", "<w:r>".repeat(400_000));
        assert!(without_hidden_runs(&damaged).is_some());
        assert!(started.elapsed().as_secs() < 30, "{:?}", started.elapsed());
    }

    #[test]
    fn page_headers_are_read_as_printed() {
        for (codes, printed) in [
            ("&C&BSECRET", "\nSECRET"),
            (
                "&L&D&C&\"Arial,Bold\"&14SECRET&RPage &P of &N",
                "\n \nSECRET\nPage   of  ",
            ),
            ("&C&KFF0000SECRET", "\nSECRET"),
            ("&C&K01+000SECRET", "\nSECRET"),
            ("&CSEC&BRET", "\nSECRET"),
            ("R&&D &", "R&D "),
            ("&\"no end", ""),
            ("&Kred é", "red é"),
            ("AT&é", "AT&é"),
        ] {
            assert_eq!(excel_page_headers(codes), format!("{printed}\n"), "{codes}");
        }
        assert_eq!(excel_page_headers("no codes\n"), "");
    }
}
