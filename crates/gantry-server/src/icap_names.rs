//! Which file names an HTTP message gives its body, and how a browser would treat it.
//!
//! A sender controls the URL, `Content-Type` and `Content-Disposition`, and programs disagree on
//! which one wins. The body is only released when its cleaning suits every reading.

use gantry_models::{CdrAnalysisReport, CdrOutcome};
use gantry_services::cdr::file_name;

/// How one HTTP message or multipart part names its body.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct BodyNames {
    /// The name to clean the body under.
    pub filename: String,
    /// The CDR type for the declared `Content-Type`, when that says something specific.
    pub file_type: Option<&'static str>,
    /// Every other name or treatment that the cleaned body must also be safe for.
    pub also: Vec<String>,
    /// Whether `filename` is what the body will be stored under, and not just the program it was
    /// sent to.
    pub names_file: bool,
    /// Set when the headers contradict each other, so no reading can be trusted.
    pub conflict: Option<&'static str>,
}

impl BodyNames {
    /// The reason a cleaned body still must not be released, if there is one.
    pub fn refusal(&self, report: &CdrAnalysisReport) -> Option<String> {
        if let Some(conflict) = self.conflict {
            return Some(conflict.to_string());
        }
        if !matches!(report.outcome, CdrOutcome::Clean | CdrOutcome::Sanitised) {
            return None;
        }
        self.also
            .iter()
            .find(|name| !file_name::engine_suits_name(&report.engine, &report.mime, name))
            .map(|name| {
                format!(
                    "The body was cleaned by {}, but it can also be opened as '{name}', which that does not make safe",
                    report.engine
                )
            })
    }
}

/// Extension and CDR type for a declared `Content-Type`.
pub(crate) fn classify_content_type(ct_header: &str) -> Option<(&'static str, &'static str)> {
    let mime = ct_header
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match mime.as_str() {
        "text/html" | "application/xhtml+xml" => Some(("html", "code/html")),
        "image/svg+xml" => Some(("svg", "image/svg")),
        "application/pdf" => Some(("pdf", "document/pdf")),
        "text/csv" | "application/csv" | "text/x-csv" => Some(("csv", "text/csv")),
        "text/tab-separated-values" | "text/tsv" => Some(("tsv", "text/tab-separated-values")),
        "application/rtf" | "text/rtf" => Some(("rtf", "document/rtf")),
        "message/rfc822" => Some(("eml", "document/email")),
        "image/png" => Some(("png", "image/png")),
        "image/jpeg" | "image/jpg" => Some(("jpg", "image/jpeg")),
        "image/gif" => Some(("gif", "image/gif")),
        "image/bmp" | "image/x-ms-bmp" => Some(("bmp", "image/bmp")),
        "image/webp" => Some(("webp", "image/webp")),
        "application/zip" | "application/x-zip-compressed" => Some(("zip", "archive/zip")),
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document" => {
            Some(("docx", "document/office/word"))
        }
        "application/vnd.ms-word.document.macroenabled.12" => {
            Some(("docm", "document/office/word"))
        }
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" => {
            Some(("xlsx", "document/office/excel"))
        }
        "application/vnd.ms-excel.sheet.macroenabled.12" => Some(("xlsm", "document/office/excel")),
        "application/vnd.openxmlformats-officedocument.presentationml.presentation" => {
            Some(("pptx", "document/office/powerpoint"))
        }
        "application/vnd.ms-powerpoint.presentation.macroenabled.12" => {
            Some(("pptm", "document/office/powerpoint"))
        }
        "application/vnd.oasis.opendocument.text" => Some(("odt", "document/odt/text")),
        "application/vnd.oasis.opendocument.spreadsheet" => {
            Some(("ods", "document/odt/spreadsheet"))
        }
        "application/vnd.oasis.opendocument.presentation" => {
            Some(("odp", "document/odt/presentation"))
        }
        "text/xml" | "application/xml" => Some(("xml", "application/xml")),
        m if m.ends_with("+xml") => Some(("xml", "application/xml")),
        "application/json" | "text/json" => Some(("json", "application/json")),
        m if m.ends_with("+json") => Some(("json", "application/json")),
        "text/markdown" => Some(("md", "text/markdown")),
        "text/calendar" => Some(("ics", "text/calendar")),
        "text/vcard" | "text/x-vcard" => Some(("vcf", "text/vcard")),
        "text/plain" => Some(("txt", "text/plain")),
        _ => None,
    }
}

/// Why the character set that the headers declare cannot be trusted to give the text that was
/// inspected. A browser believes the header rather than the page.
fn charset_conflict(content_type: &str, body: &[u8]) -> Option<&'static str> {
    let (ext, _) = classify_content_type(content_type)?;
    let is_text = matches!(ext, "csv" | "tsv" | "txt" | "json" | "md" | "ics" | "vcf");
    if !shown_as_markup(ext) && (!is_text || std::str::from_utf8(body).is_ok()) {
        return None;
    }
    let is_read = |name: &str| {
        let name = name.trim().trim_matches(['"', '\'']).to_ascii_lowercase();
        matches!(
            name.as_str(),
            "" | "utf-8"
                | "utf8"
                | "us-ascii"
                | "ascii"
                | "iso-8859-1"
                | "latin1"
                | "windows-1252"
                | "cp1252"
                | "utf-16"
                | "utf-16le"
                | "utf-16be"
        )
    };
    split_params(content_type)
        .iter()
        .any(|(key, value)| key == "charset" && !is_read(value))
        .then_some("The message declares a character set that Gantry does not read")
}

/// Types that a browser interprets as markup when it shows the body.
fn shown_as_markup(ext: &str) -> bool {
    matches!(ext, "html" | "svg" | "xml")
}

/// True when a browser ignores the declared type and guesses one from the first bytes.
fn browser_guesses_type(content_type: Option<&str>) -> bool {
    let mime = content_type
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    !mime.contains('/')
        || matches!(
            mime.as_str(),
            "*/*" | "unknown/unknown" | "application/unknown"
        )
}

/// Every value of a header, with values that continue on the next line joined up.
fn header_values(block: &str, name_lower: &str) -> Vec<String> {
    let mut values: Vec<String> = Vec::new();
    let mut in_header = false;
    for line in block.lines() {
        if line.trim().is_empty() {
            break;
        }
        if line.starts_with([' ', '\t']) {
            if let (true, Some(last)) = (in_header, values.last_mut()) {
                last.push(' ');
                last.push_str(line.trim());
            }
            continue;
        }
        in_header = false;
        if let Some((key, value)) = line.split_once(':') {
            if key.trim().eq_ignore_ascii_case(name_lower) {
                in_header = true;
                values.push(value.trim().to_string());
            }
        }
    }
    values
}

/// Split `attachment; filename="a;b.txt"` at the semicolons that are outside quotes.
fn split_params(value: &str) -> Vec<(String, String)> {
    let mut parts = vec![String::new()];
    let (mut quoted, mut escaped) = (false, false);
    for ch in value.chars() {
        let part = parts.last_mut().expect("starts with one part");
        if escaped {
            part.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            ';' if !quoted => parts.push(String::new()),
            _ => part.push(ch),
        }
    }
    parts
        .iter()
        .map(|part| match part.split_once('=') {
            Some((key, val)) => (key.trim().to_ascii_lowercase(), val.trim().to_string()),
            None => (part.trim().to_ascii_lowercase(), String::new()),
        })
        .collect()
}

pub(crate) fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = bytes
            .get(i + 1..i + 3)
            .filter(|h| bytes[i] == b'%' && h.iter().all(u8::is_ascii_hexdigit))
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match hex {
            Some(byte) => {
                out.push(byte);
                i += 3;
            }
            None => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Decode an RFC 5987 value such as `UTF-8''report%201.csv`.
fn decode_extended(value: &str) -> String {
    percent_decode(value.splitn(3, '\'').nth(2).unwrap_or(value))
}

/// Every name a `Content-Disposition` value could give, the one most browsers pick first.
fn disposition_names(params: &[(String, String)]) -> Vec<String> {
    let get = |key: &str| -> Vec<&String> {
        params
            .iter()
            .filter(|(k, _)| k == key)
            .map(|(_, v)| v)
            .collect()
    };
    let mut names: Vec<String> = get("filename*")
        .into_iter()
        .map(|v| decode_extended(v))
        .collect();

    // Some browsers join `filename*0`, `filename*1` and so on.
    let mut joined = String::new();
    let mut extended = false;
    for n in 0..64 {
        if let Some(v) = get(&format!("filename*{n}*")).first() {
            extended = true;
            joined.push_str(v);
        } else if let Some(v) = get(&format!("filename*{n}")).first() {
            joined.push_str(v);
        } else {
            break;
        }
    }
    if extended {
        joined = decode_extended(&joined);
    }
    names.push(joined);

    for value in get("filename") {
        let decoded = gantry_services::cdr::decode_encoded_words(value);
        // Browsers differ on whether they decode `%2E` here.
        names.push(decoded.clone());
        names.push(percent_decode(&decoded));
    }
    names.retain(|n| !n.trim().is_empty());
    let mut seen = std::collections::BTreeSet::new();
    names.retain(|n| seen.insert(n.clone()));
    names
}

/// The last part of the path in a request line, if it looks like a file name.
fn name_in_url(request_header: &str) -> Option<String> {
    let target = request_header.lines().next()?.split_whitespace().nth(1)?;
    let path = target.split(['?', '#']).next().unwrap_or(target);
    // In `http://example.com` the host is not a file name.
    let path = match path.split_once("://") {
        Some((_, rest)) => rest.split_once('/').map_or("", |(_, p)| p),
        None => path,
    };
    let name = percent_decode(path.rsplit('/').next()?.trim());
    (name.contains('.') && !name.trim().is_empty()).then_some(name)
}

fn with_extension(name: &str, ext: &str) -> String {
    let stem = name.rsplit_once('.').map_or(name, |(stem, _)| stem);
    format!("{}.{ext}", if stem.is_empty() { "payload" } else { stem })
}

/// Name a body after the URL that sent it. A URL often names a page or program on the server
/// (`/report.aspx`) and not the file, so the declared type decides unless the URL could be saved as
/// something that runs.
fn name_from_url(name: &str, ext: Option<&str>) -> String {
    let Some(ext) = ext else {
        return name.to_string();
    };
    if shown_as_markup(ext) {
        // Sites do serve pages from `/search.py`, and a browser shows those in place.
        let keep = (file_name::runs_code(name) && !file_name::is_server_script(name))
            || (ext == "svg" && file_name::opens_as_web_page(name));
        return if keep {
            name.to_string()
        } else {
            with_extension(name, ext)
        };
    }
    if file_name::is_known(name) {
        name.to_string()
    } else {
        with_extension(name, ext)
    }
}

/// Work out the names for the body of a whole HTTP request or response.
pub(crate) fn names_for_message(
    req_hdr: Option<&[u8]>,
    res_hdr: Option<&[u8]>,
    is_respmod: bool,
    body: &[u8],
) -> BodyNames {
    let to_text = |h: Option<&[u8]>| h.map(|h| String::from_utf8_lossy(h).into_owned());
    let (req, res) = (to_text(req_hdr), to_text(res_hdr));
    let own = if is_respmod { &res } else { &req };
    let own = own.as_deref().unwrap_or("");

    let method = req.as_deref().unwrap_or("").split_whitespace().next();
    // A form or API call sends its body to a program, whose name says nothing about the body.
    let to_program = !is_respmod && matches!(method, Some("POST" | "PATCH"));
    let url_name = req.as_deref().and_then(name_in_url).map(|name| {
        if to_program && file_name::runs_code(&name) {
            "payload.bin".to_string()
        } else {
            name
        }
    });
    let mut names = names_from_block(own, url_name, is_respmod.then_some(body));
    names.names_file |= !to_program;
    names.conflict = names.conflict.or_else(|| {
        let types = header_values(own, "content-type");
        types.iter().find_map(|t| charset_conflict(t, body))
    });
    names
}

/// True when a multipart part names a file, in any of the ways a server may read.
pub(crate) fn has_filename_param(raw_headers: &[u8]) -> bool {
    let block = String::from_utf8_lossy(raw_headers);
    header_values(&block, "content-disposition")
        .iter()
        .any(|d| {
            split_params(d)
                .iter()
                .any(|(k, _)| k.starts_with("filename"))
        })
}

/// Work out the names for one part of a multipart upload.
pub(crate) fn names_for_part(raw_headers: &[u8], body: &[u8]) -> BodyNames {
    let block = String::from_utf8_lossy(raw_headers);
    let mut names = names_from_block(&block, None, None);
    if let Some(ext) = names.filename.strip_prefix("payload.") {
        names.filename = format!("upload.{ext}");
    }
    names.conflict = names.conflict.or_else(|| {
        let types = header_values(&block, "content-type");
        types.iter().find_map(|t| charset_conflict(t, body))
    });
    names
}

/// `shown_body` is the body when a browser may show it, and `None` for uploads.
fn names_from_block(block: &str, url_name: Option<String>, shown_body: Option<&[u8]>) -> BodyNames {
    let mut names = BodyNames::default();
    let types = header_values(block, "content-type");
    let dispositions = header_values(block, "content-disposition");
    if types.iter().any(|t| !t.eq_ignore_ascii_case(&types[0])) {
        names.conflict = Some("The message declares more than one Content-Type");
    }
    if dispositions.iter().any(|d| *d != dispositions[0]) {
        names.conflict = Some("The message declares more than one Content-Disposition");
    }

    let content_type = types.first().map(String::as_str);
    let mut declared = content_type.and_then(classify_content_type);
    if let Some(body) = shown_body {
        if browser_guesses_type(content_type) && starts_like_markup(body) {
            declared = Some(("html", "code/html"));
        }
    }
    let ext = declared.map(|(ext, _)| ext);
    names.file_type = declared.and_then(|(_, ft)| (ft != "text/plain").then_some(ft));

    let params = dispositions
        .first()
        .map(|d| split_params(d))
        .unwrap_or_default();
    let is_download = params.first().is_some_and(|(kind, _)| kind == "attachment");
    let mut given = disposition_names(&params);
    names.names_file = !given.is_empty();
    names.filename = if given.is_empty() {
        match (url_name, ext) {
            (Some(name), _) if is_download => name,
            (Some(name), ext) => name_from_url(&name, ext),
            (None, Some(ext)) => format!("payload.{ext}"),
            (None, None) => "payload.bin".to_string(),
        }
    } else {
        given.remove(0)
    };
    names.also = given;

    // A browser shows these in place whatever the name is.
    if let Some(ext) = ext.filter(|ext| shown_as_markup(ext) && !is_download) {
        names.also.push(format!("page.{ext}"));
    }
    names
}

/// True when the first visible character opens a tag, which is when a browser may guess HTML. An XML
/// declaration or an SVG root is not guessed to be HTML.
fn starts_like_markup(body: &[u8]) -> bool {
    let start: Vec<u8> = body
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .unwrap_or(body)
        .iter()
        .copied()
        .skip_while(|b| b.is_ascii_whitespace() || *b == 0x0C)
        .take(5)
        .map(|b| b.to_ascii_lowercase())
        .collect();
    start.first() == Some(&b'<') && !start.starts_with(b"<?xml") && !start.starts_with(b"<svg")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(url: &str, headers: &str) -> BodyNames {
        response_with_body(url, headers, b"x")
    }

    fn response_with_body(url: &str, headers: &str, body: &[u8]) -> BodyNames {
        let req = format!("GET {url} HTTP/1.1\r\nHost: files.example.invalid\r\n\r\n");
        let res = format!("HTTP/1.1 200 OK\r\n{headers}\r\n\r\n");
        names_for_message(Some(req.as_bytes()), Some(res.as_bytes()), true, body)
    }

    #[test]
    fn a_page_url_takes_its_name_from_the_declared_type() {
        for (url, ct, want) in [
            ("/index.php", "text/html", "index.html"),
            ("/search.py?q=1", "text/html; charset=utf-8", "search.html"),
            ("/report.pdf", "text/html", "report.html"),
            ("/export.report", "text/csv", "export.csv"),
            ("/report.docm", "application/octet-stream", "report.docm"),
            ("http://example.com", "text/html", "payload.html"),
            ("/", "application/pdf", "payload.pdf"),
            ("/api/v1/items", "application/json", "payload.json"),
            (
                "/api?id=1",
                "application/problem+json; charset=utf-8",
                "payload.json",
            ),
            ("/map.geojson", "application/geo+json", "map.geojson"),
            ("/feed.php", "application/json", "feed.json"),
            ("/README", "text/markdown", "payload.md"),
            ("/calendar", "text/calendar", "payload.ics"),
        ] {
            let got = response(url, &format!("Content-Type: {ct}"));
            assert_eq!(got.filename, want, "{url} {ct}");
        }
    }

    #[test]
    fn a_url_that_could_be_saved_as_a_program_keeps_its_name() {
        for ct in [
            "text/html",
            "message/rfc822",
            "text/csv",
            "application/octet-stream",
        ] {
            assert_eq!(
                response("/a.bat", &format!("Content-Type: {ct}")).filename,
                "a.bat"
            );
        }
        let download = "Content-Type: text/html\r\nContent-Disposition: attachment";
        assert_eq!(response("/a.py", download).filename, "a.py");
    }

    #[test]
    fn every_name_in_content_disposition_is_considered() {
        for (value, hidden) in [
            ("attachment; filename=\"a.txt;.bat\"", "a.txt;.bat"),
            (
                "attachment; filename=a.txt; filename*=UTF-8''a.bat",
                "a.bat",
            ),
            ("attachment; filename=\"a%2Ebat\"", "a.bat"),
            ("attachment; filename=\"=?utf-8?B?YS5iYXQ=?=\"", "a.bat"),
            ("attachment; filename*0=\"a.b\"; filename*1=\"at\"", "a.bat"),
            ("attachment;\r\n filename=a.bat", "a.bat"),
            ("attachment; filename=\"a.\\bat\"", "a.bat"),
        ] {
            let got = response("/x.txt", &format!("Content-Disposition: {value}"));
            assert!(
                got.filename == hidden || got.also.iter().any(|n| n == hidden),
                "{value}: {got:?}"
            );
        }
    }

    #[test]
    fn contradicting_headers_are_refused() {
        assert!(
            response("/a", "Content-Type: text/plain\r\nContent-Type: text/html")
                .conflict
                .is_some()
        );
        assert!(response(
            "/a",
            "Content-Disposition: inline; filename=a.txt\r\nContent-Disposition: inline; filename=a.bat"
        )
        .conflict
        .is_some());
        assert!(response("/a", "Content-Type: text/html").conflict.is_none());
    }

    #[test]
    fn a_character_set_that_is_not_read_is_refused() {
        let conflict = |content_type: &str, body: &[u8]| {
            let headers = format!("Content-Type: {content_type}");
            response_with_body("/a", &headers, body).conflict.is_some()
        };
        for charset in [
            "iso-2022-jp",
            "ISO-2022-JP",
            "\"utf-7\"",
            "shift_jis",
            "utf-8; charset=utf-7",
        ] {
            for kind in [
                "text/html",
                "application/xhtml+xml",
                "image/svg+xml",
                "text/xml",
            ] {
                assert!(
                    conflict(&format!("{kind}; charset={charset}"), b"<a>"),
                    "{charset}"
                );
            }
        }
        for charset in [
            "utf-8",
            "\"UTF-8\"",
            "iso-8859-1",
            "windows-1252",
            "utf-16",
            "us-ascii",
        ] {
            assert!(
                !conflict(&format!("text/html; charset={charset}"), b"<a>"),
                "{charset}"
            );
        }
        assert!(!conflict("text/html", b"<a>"));
        // Plain ASCII is the same in nearly every character set, and binary files have none.
        assert!(!conflict("text/csv; charset=iso-8859-2", b"a,b"));
        assert!(conflict("text/csv; charset=iso-8859-2", b"a,\xB3"));
        assert!(!conflict(
            "application/pdf; charset=binary",
            b"%PDF-1.4 \xB3"
        ));
    }

    #[test]
    fn a_body_without_a_type_is_treated_as_the_page_a_browser_would_guess() {
        let got = response_with_body("/a.txt", "Server: x", b"\n<div><img src=x></div>");
        assert_eq!(got.file_type, Some("code/html"));
        assert_eq!(got.filename, "a.html");
        let got = response_with_body("/a.txt", "Content-Type: text/plain", b"<div>");
        assert_eq!(got.filename, "a.txt");
    }

    #[test]
    fn a_form_post_is_not_named_after_the_program_that_receives_it() {
        let req = b"POST /cgi-bin/upload.exe HTTP/1.1\r\nContent-Type: application/pdf\r\n\r\n";
        assert_eq!(
            names_for_message(Some(req), None, false, b"x").filename,
            "payload.pdf"
        );
        let req = b"PUT /share/a.bat HTTP/1.1\r\nContent-Type: message/rfc822\r\n\r\n";
        assert_eq!(
            names_for_message(Some(req), None, false, b"x").filename,
            "a.bat"
        );
    }
}
