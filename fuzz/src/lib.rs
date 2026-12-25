//! Helpers shared by the fuzz targets.

use std::io::{Cursor, Read};

use mail_parser::{MessageParser, PartKind};
use scraper::Html;

/// File names the first input byte chooses between. `make_seeds.py` uses the same order.
pub const NAMES: [&str; 27] = [
    "a.docx", "a.docm", "a.xlsx", "a.pptx", "a.odt", "a.pdf", "a.rtf", "a.eml", "a.csv", "a.html",
    "a.svg", "a.zip", "a.jpg", "a.png", "a.gif", "a.bmp", "a.webp", "a.bin", "a.xhtml", "a.xml",
    "a.bat", "a.txt", "a.json", "a.lnk", "a.url", "a.iso", "a.one",
];

/// Let the QR library panic, which the code that calls it expects. Any other panic still ends the
/// run.
pub fn let_qr_library_panic() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let end_the_run = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let place = info.location().map(|l| l.file()).unwrap_or_default();
            if !place.contains("/rqrr-") {
                end_the_run(info);
            }
        }));
    });
}

/// Split fuzzer input into a file name and the file's content.
pub fn named_file(data: &[u8]) -> Option<(&'static str, &[u8])> {
    let_qr_library_panic();
    let (first, content) = data.split_first()?;
    Some((NAMES[usize::from(*first) % NAMES.len()], content))
}

/// Why a file that is about to be delivered is still dangerous, if it is.
///
/// Deliberately separate from the CDR code, with other people's parsers for web pages and email, so
/// that both would have to be wrong for something to be missed.
pub fn active_content(name: &str, bytes: &[u8], depth: u32) -> Option<String> {
    if depth > 6 {
        return None;
    }
    if name.ends_with(".bat") {
        return Some("commands, or at least a name that runs them".to_string());
    }
    if let Ok(mut archive) = zip::ZipArchive::new(Cursor::new(bytes)) {
        for i in 0..archive.len() {
            let Ok(mut entry) = archive.by_index(i) else {
                continue;
            };
            let name = entry.name().map(|n| n.to_string()).unwrap_or_default();
            let lower = name.to_ascii_lowercase();
            if ["vbaproject", "activex", "oleobject"]
                .iter()
                .any(|bad| lower.contains(bad))
            {
                return Some(format!("archive entry {name}"));
            }
            let mut content = Vec::new();
            if entry
                .by_ref()
                .take(8 << 20)
                .read_to_end(&mut content)
                .is_ok()
            {
                if let Some(found) = active_content(&lower, &content, depth + 1) {
                    return Some(format!("{name}: {found}"));
                }
            }
        }
        return None;
    }
    if bytes.starts_with(b"%PDF-") {
        let doc = lopdf::Document::load_mem(bytes).ok()?;
        return doc
            .objects
            .values()
            .find_map(|object| active_pdf(object, 0));
    }
    let text = String::from_utf8_lossy(bytes).to_ascii_lowercase();
    if name.ends_with(".csv") {
        // Whichever separator the spreadsheet uses, no cell may hold a formula that does anything.
        return [',', ';', '\t'].iter().find_map(|separator| {
            cells(&text, *separator)
                .into_iter()
                // Three quotes: the cell is quoted, and what it shows starts with a quote.
                .filter(|cell| !cell.starts_with("\"\"\""))
                .map(|cell| cell.trim_start_matches(|c: char| c == '"' || c.is_whitespace()))
                .filter(|cell| cell.starts_with(['=', '+', '-', '@']) && cell.contains(['(', '|']))
                // Digits and brackets alone cannot call anything.
                .filter(|cell| cell.contains(|c: char| c.is_alphabetic()))
                .find(|cell| !ends_as_number(cell))
                .map(|cell| format!("formula {cell:?} when split on {separator:?}"))
        });
    }
    if name.ends_with(".eml") {
        let message = MessageParser::new().parse(bytes)?;
        return message.parts().find_map(|part| match part.kind() {
            PartKind::Html => active_html(&part.text()?),
            PartKind::Binary | PartKind::InlineBinary => {
                let name = part.attachment_name()?.to_ascii_lowercase();
                active_content(&name, &part.decoded(), depth + 1)
            }
            _ => None,
        });
    }
    let has = |tags: &[&str]| tags.iter().any(|tag| text.contains(tag));
    let named = |exts: &[&str]| exts.iter().any(|ext| name.ends_with(ext));
    // Browsers read these as XML, where different text is live.
    if named(&[".svg", ".xml", ".xhtml"]) {
        return active_xml(bytes);
    }
    // Word shows markup in an RTF file as text, and so does whatever opens a text file.
    if named(&[".rtf", ".txt"]) {
        return None;
    }
    // Old Word files hold their text as it is, and nothing takes them for a page because of it.
    let is_ole2 = bytes.starts_with(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1");
    let is_page = has(&["<html", "<!doctype html"]) && !named(&[".json"]) && !is_ole2;
    if named(&[".html", ".htm"]) || is_page {
        return active_html(&String::from_utf8_lossy(bytes));
    }
    None
}

/// Anything in a PDF object, or in the objects written inside it, that runs or opens something.
fn active_pdf(object: &lopdf::Object, depth: u32) -> Option<String> {
    const KEYS: [&[u8]; 6] = [
        b"JavaScript",
        b"JS",
        b"Launch",
        b"OpenAction",
        b"AA",
        b"EmbeddedFile",
    ];
    // An action names its kind in `/S`.
    const ACTIONS: [&[u8]; 4] = [b"JavaScript", b"Launch", b"SubmitForm", b"ImportData"];
    if depth > 32 {
        return None;
    }
    let dict = match object {
        lopdf::Object::Dictionary(dict) => dict,
        lopdf::Object::Stream(stream) => &stream.dict,
        lopdf::Object::Array(items) => {
            return items.iter().find_map(|item| active_pdf(item, depth + 1))
        }
        _ => return None,
    };
    let named = |name: &[u8]| format!("PDF /{}", String::from_utf8_lossy(name));
    if let Some(key) = KEYS.iter().find(|key| dict.has(key)) {
        return Some(named(key));
    }
    let action = dict.get(b"S").and_then(lopdf::Object::as_name).ok();
    if let Some(action) = action.filter(|action| ACTIONS.contains(action)) {
        return Some(named(action));
    }
    dict.iter()
        .find_map(|(_, value)| active_pdf(value, depth + 1))
}

/// Split a table the way a spreadsheet does: a cell that starts with a quote runs to the closing one.
fn cells(text: &str, separator: char) -> Vec<&str> {
    let mut cells = Vec::new();
    let (mut start, mut quoted, mut fresh) = (0, false, true);
    for (at, c) in text.char_indices() {
        if c == '"' && (fresh || quoted) {
            quoted = !quoted;
        } else if !quoted && (c == separator || c == '\n' || c == '\r') {
            cells.push(&text[start..at]);
            start = at + c.len_utf8();
            fresh = true;
            continue;
        }
        fresh = false;
    }
    cells.push(&text[start..]);
    cells
}

/// True when a sign is followed by at most a number and then by a separator that cannot continue it. A
/// spreadsheet rejects that as a formula and shows it as text. Only a decimal comma can continue a
/// number, and only if an operator comes after its digits.
fn ends_as_number(cell: &str) -> bool {
    let number = |c: char| c.is_ascii_digit() || c.is_whitespace() || c.is_control();
    let Some(rest) = cell.strip_prefix(['+', '-']) else {
        return false;
    };
    let mut rest = rest.trim_start_matches(number);
    if let Some(fraction) = rest.strip_prefix('.') {
        rest = fraction.trim_start_matches(number);
    }
    // `1.5e-3`, in text that is already in lower case.
    if let Some(exponent) = rest.strip_prefix('e') {
        let digits = exponent.strip_prefix(['+', '-']).unwrap_or(exponent);
        if digits.starts_with(|c: char| c.is_ascii_digit()) {
            rest = digits.trim_start_matches(number);
        }
    }
    let Some(after) = rest.strip_prefix(',') else {
        return rest.starts_with(';');
    };
    !after
        .trim_start_matches(|c| number(c) || c == '%')
        .starts_with(['*', '/', '^', '&', '<', '>', '+', '-', '='])
}

/// Anything in a web page that runs code, as a browser would read the page.
fn active_html(html: &str) -> Option<String> {
    let page = Html::parse_document(html);
    page.tree.values().find_map(|node| {
        let element = node.as_element()?;
        active_element(element.name(), element.attrs())
    })
}

/// The same for XML. A browser runs whatever comes before the first syntax error, so an error only
/// ends the search.
fn active_xml(bytes: &[u8]) -> Option<String> {
    xml::EventReader::new(bytes)
        .into_iter()
        .map_while(Result::ok)
        .find_map(|event| match event {
            xml::reader::XmlEvent::StartElement {
                name, attributes, ..
            } => {
                let namespace = name.namespace.as_deref().unwrap_or("");
                if !namespace.ends_with("/xhtml") && !namespace.ends_with("/svg") {
                    return None;
                }
                active_element(
                    &name.local_name.to_ascii_lowercase(),
                    attributes
                        .iter()
                        .map(|a| (a.name.local_name.as_str(), a.value.as_str())),
                )
            }
            _ => None,
        })
}

fn active_element<'a>(
    tag: &str,
    mut attributes: impl Iterator<Item = (&'a str, &'a str)>,
) -> Option<String> {
    if ["script", "iframe", "object", "embed", "applet"].contains(&tag) {
        return Some(format!("<{tag}>"));
    }
    attributes.find_map(|(attribute, value)| {
        let is_handler = !value.trim().is_empty() && HANDLERS.contains(&attribute);
        let is_link = ["href", "src", "action", "formaction", "data"].contains(&attribute);
        // Browsers ignore white space and control characters in the scheme.
        let target: String = value
            .chars()
            .filter(|c| !c.is_whitespace() && !c.is_control())
            .take(11)
            .collect();
        (is_handler || is_link && target.eq_ignore_ascii_case("javascript:"))
            .then(|| format!("<{tag} {attribute}={value:?}>"))
    })
}

/// Event handlers that browsers know. A name outside this list, such as `onlmad`, does nothing.
const HANDLERS: &[&str] = &[
    "onabort",
    "onafterprint",
    "onanimationcancel",
    "onanimationend",
    "onanimationiteration",
    "onanimationstart",
    "onauxclick",
    "onbeforecopy",
    "onbeforecut",
    "onbeforeinput",
    "onbeforematch",
    "onbeforepaste",
    "onbeforeprint",
    "onbeforetoggle",
    "onbeforeunload",
    "onbegin",
    "onblur",
    "oncancel",
    "oncanplay",
    "oncanplaythrough",
    "onchange",
    "onclick",
    "onclose",
    "oncommand",
    "oncontentvisibilityautostatechange",
    "oncontextlost",
    "oncontextmenu",
    "oncontextrestored",
    "oncopy",
    "oncuechange",
    "oncut",
    "ondblclick",
    "ondrag",
    "ondragend",
    "ondragenter",
    "ondragleave",
    "ondragover",
    "ondragstart",
    "ondrop",
    "ondurationchange",
    "onemptied",
    "onend",
    "onended",
    "onerror",
    "onfocus",
    "onfocusin",
    "onfocusout",
    "onformdata",
    "onfullscreenchange",
    "ongotpointercapture",
    "onhashchange",
    "oninput",
    "oninvalid",
    "onkeydown",
    "onkeypress",
    "onkeyup",
    "onlanguagechange",
    "onload",
    "onloadeddata",
    "onloadedmetadata",
    "onloadstart",
    "onlostpointercapture",
    "onmessage",
    "onmessageerror",
    "onmousedown",
    "onmouseenter",
    "onmouseleave",
    "onmousemove",
    "onmouseout",
    "onmouseover",
    "onmouseup",
    "onmousewheel",
    "onoffline",
    "ononline",
    "onpagehide",
    "onpagereveal",
    "onpageshow",
    "onpageswap",
    "onpaste",
    "onpause",
    "onplay",
    "onplaying",
    "onpointercancel",
    "onpointerdown",
    "onpointerenter",
    "onpointerleave",
    "onpointermove",
    "onpointerout",
    "onpointerover",
    "onpointerrawupdate",
    "onpointerup",
    "onpopstate",
    "onprogress",
    "onratechange",
    "onrejectionhandled",
    "onrepeat",
    "onreset",
    "onresize",
    "onscroll",
    "onscrollend",
    "onscrollsnapchange",
    "onscrollsnapchanging",
    "onsearch",
    "onsecuritypolicyviolation",
    "onseeked",
    "onseeking",
    "onselect",
    "onselectionchange",
    "onselectstart",
    "onslotchange",
    "onstalled",
    "onstorage",
    "onsubmit",
    "onsuspend",
    "ontimeupdate",
    "ontoggle",
    "ontouchcancel",
    "ontouchend",
    "ontouchmove",
    "ontouchstart",
    "ontransitioncancel",
    "ontransitionend",
    "ontransitionrun",
    "ontransitionstart",
    "onunhandledrejection",
    "onunload",
    "onvolumechange",
    "onwaiting",
    "onwebkitanimationend",
    "onwebkitanimationiteration",
    "onwebkitanimationstart",
    "onwebkitfullscreenchange",
    "onwebkitfullscreenerror",
    "onwebkittransitionend",
    "onwheel",
    "onzoom",
];
