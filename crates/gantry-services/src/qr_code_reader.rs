//! Reports the QR codes in a file, and in the pictures inside documents and emails.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use gantry_identify::{identify_bytes_with_name, open_zip_validated};
use gantry_models::{ServiceSpec, ServiceStage};
use serde::Serialize;

use crate::cdr::extract_mime_parts;
use crate::data_uri::data_uris;
use crate::drawings::read_drawing;
use crate::embedded::rtf_objects;
use crate::ole2_text::read_ole2;
use crate::pdf_text::pdf_shown_text;
use crate::picture_text::{self, FileTimer, PictureText};
use crate::qr_codes::{in_html, in_text, shortened, QrCodes};
use crate::sdk::{
    heuristic_def, section_heuristic, service_spec, GantryService, ResultBuilder, SectionBuilder,
    ServiceOutput, ServiceRequest,
};

const SERVICE_NAME: &str = "QrCodeReader";
const SERVICE_VERSION: &str = "1.0.0";
const MAX_TIME: Duration = Duration::from_secs(20);
/// How much is unpacked from one file to look for pictures.
const MAX_UNPACKED: usize = 128 * 1024 * 1024;
const MAX_TEXT: usize = 8 * 1024 * 1024;
/// An email can have a PDF attached, which can have a picture.
const MAX_NESTING: usize = 2;
const MAX_REPORTED: usize = 100;

pub struct QrCodeReaderService;

impl QrCodeReaderService {
    pub fn new() -> Self {
        Self
    }

    /// What the codes in a file say.
    pub fn read(bytes: &[u8], name: &str) -> Vec<String> {
        let file_type = identify_bytes_with_name(bytes, Some(name)).file_type;
        let found = Search::of(bytes, &file_type).found;
        found.into_iter().map(|(text, _)| text).collect()
    }

    pub fn execute_sync(&self, req: &ServiceRequest) -> anyhow::Result<ServiceOutput> {
        Ok(report(&req.file_bytes, &req.file_info.file_type))
    }
}

impl Default for QrCodeReaderService {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl GantryService for QrCodeReaderService {
    fn spec(&self) -> ServiceSpec {
        service_spec(
            SERVICE_NAME,
            SERVICE_VERSION,
            "Reads QR codes in pictures, PDFs, Office documents, and emails, and those drawn with text characters or table cells, and reports where they lead.",
            "Static Analysis",
            ServiceStage::Core,
            "image/.*|document/.*|text/.*|code/(html|xml|hta)|meta/.*",
            Some("empty|metadata/.*"),
            45,
            false,
            Vec::new(),
            vec![
                heuristic_def(
                    SERVICE_NAME,
                    "QR-1",
                    "QR Code With a Link",
                    "A QR code leads to a web address.",
                    "*",
                    50,
                    Some(50),
                    &["T1204.001"],
                ),
                heuristic_def(
                    SERVICE_NAME,
                    "QR-2",
                    "QR Code That Hides Where It Leads",
                    "The link in a QR code goes through a link shortener or another website, names a computer by its number, looks like another address, holds somebody's email address, or is not a web address.",
                    "*",
                    250,
                    Some(250),
                    &["T1204.001", "T1027"],
                ),
                heuristic_def(
                    SERVICE_NAME,
                    "QR-3",
                    "Email With a QR Code That Has a Link",
                    "An email, or a file attached to it, has a QR code that leads to a web address. The link is then opened on a phone, past the checks of the mail system.",
                    "document/email.*",
                    200,
                    Some(200),
                    &["T1566.002"],
                ),
            ],
        )
    }

    async fn execute(&self, req: &ServiceRequest) -> anyhow::Result<ServiceOutput> {
        let bytes = Arc::clone(&req.file_bytes);
        let file_type = req.file_info.file_type.clone();
        tokio::task::spawn_blocking(move || report(&bytes, &file_type))
            .await
            .map_err(|e| anyhow::anyhow!("{SERVICE_NAME} task failed: {e}"))
    }
}

#[derive(Serialize)]
struct Row {
    code: String,
    leads_to: &'static str,
    found_in: String,
}

fn report(bytes: &[u8], file_type: &str) -> ServiceOutput {
    let mut out = ResultBuilder::new();
    if bytes.is_empty() {
        return out.build();
    }
    let search = Search::of(bytes, file_type);
    if search.found.is_empty() && search.unreadable == 0 {
        return out.build();
    }

    let mut rows = Vec::new();
    let mut hidden: BTreeMap<String, u32> = BTreeMap::new();
    let mut section = SectionBuilder::new(format!(
        "QR Codes ({})",
        search.found.len() + search.unreadable
    ));
    let mut links = 0;
    for (text, place) in &search.found {
        let lead = Lead::of(text);
        if let Lead::Link { host, why_hidden } = &lead {
            links += 1;
            section = section.tag("network.static.uri", text.trim().to_string());
            match host.trim_matches(['[', ']']).parse::<IpAddr>() {
                Ok(ip) => section = section.tag("network.static.ip", ip.to_string()),
                Err(_) if !host.is_empty() => {
                    section = section.tag("network.static.domain", host.clone());
                }
                Err(_) => {}
            }
            if let Some(why) = why_hidden {
                *hidden.entry((*why).to_string()).or_insert(0) += 1;
            }
        } else if let Lead::Program = lead {
            *hidden.entry("not_a_web_address".to_string()).or_insert(0) += 1;
        }
        if rows.len() < MAX_REPORTED {
            rows.push(Row {
                code: shortened(text),
                leads_to: lead.describe(),
                found_in: if place.is_empty() { "the file" } else { place }.to_string(),
            });
        }
    }
    if search.unreadable > 0 {
        rows.push(Row {
            code: format!("{} could not be read", search.unreadable),
            leads_to: "Unknown. A phone may be able to read it.",
            found_in: String::new(),
        });
    }
    section = section.table(&rows);
    if !hidden.is_empty() {
        section = section.heuristic(section_heuristic(
            "QR-2",
            "QR Code That Hides Where It Leads",
            250,
            &["T1204.001", "T1027"],
            hidden,
            "Whoever scans the code cannot see where it really leads.",
        ));
    } else if links > 0 {
        section = section.heuristic(section_heuristic(
            "QR-1",
            "QR Code With a Link",
            50,
            &["T1204.001"],
            BTreeMap::new(),
            "Check that the address belongs to whom the document is from.",
        ));
    }
    out.add_section(section);
    if links > 0 && file_type.starts_with("document/email") {
        out.add_section(
            SectionBuilder::new("Email With a QR Code That Has a Link").heuristic(
                section_heuristic(
                    "QR-3",
                    "Email With a QR Code That Has a Link",
                    200,
                    &["T1566.002"],
                    BTreeMap::new(),
                    "Phishing emails use codes so that the link is opened on a phone, past the checks of the mail system.",
                ),
            ),
        );
    }
    out.build()
}

struct Search {
    unpacked: usize,
    /// What a code says, and where it is.
    found: Vec<(String, String)>,
    unreadable: usize,
}

impl Search {
    fn of(bytes: &[u8], file_type: &str) -> Self {
        let _timer = FileTimer::at_most(MAX_TIME);
        let mut search = Self {
            unpacked: 0,
            found: Vec::new(),
            unreadable: 0,
        };
        search.look_in(bytes, file_type, "", 0);
        search
    }

    fn add(&mut self, codes: QrCodes, place: &str) {
        self.add_texts(codes.texts, codes.unreadable, place);
    }

    fn add_texts(&mut self, texts: Vec<String>, unreadable: usize, place: &str) {
        self.unreadable += unreadable;
        for text in texts {
            if !self.found.iter().any(|(known, _)| *known == text) {
                self.found.push((text, place.to_string()));
            }
        }
    }

    fn add_picture(&mut self, picture: Option<PictureText>, place: &str) {
        if let Some(picture) = picture {
            self.add_texts(picture.codes, picture.unreadable_codes, place);
        }
    }

    fn look_in(&mut self, bytes: &[u8], file_type: &str, place: &str, nesting: usize) {
        self.unpacked = self.unpacked.saturating_add(bytes.len());
        if self.unpacked > MAX_UNPACKED || nesting > MAX_NESTING {
            return;
        }
        let within = |inner: &str| match place {
            "" => inner.to_string(),
            place => format!("{place}, {inner}"),
        };
        if let Some(picture) = picture_text::read_picture(bytes, place) {
            self.add_picture(Some(picture), place);
        } else if let Some(drawing) = read_drawing(bytes) {
            for picture in drawing.pictures {
                self.add_picture(picture_text::read_picture(&picture, ""), place);
            }
        } else if file_type == "document/pdf" || bytes.starts_with(b"%PDF-") {
            if let Ok(doc) = lopdf::Document::load_mem(bytes) {
                let shown = pdf_shown_text(&doc, MAX_UNPACKED);
                let pictures = picture_text::read_pdf_pictures(&doc, &shown.inline_pictures);
                self.add_picture(pictures, place);
            }
        } else if bytes.starts_with(b"PK\x03\x04") {
            // The files in other archives are analysed on their own.
            if file_type.starts_with("document/") || nesting > 0 {
                self.look_in_zip(bytes, &within);
            }
        } else if let Some(Ok(streams)) = read_ole2(bytes, MAX_UNPACKED) {
            for stream in streams {
                self.add_picture(
                    picture_text::read_picture(&stream.bytes, ""),
                    &within(&stream.path),
                );
            }
        } else if let Some(Ok(files)) = rtf_objects(bytes) {
            for file in files {
                self.look_in(&file.bytes, "", &within(&file.name), nesting + 1);
            }
        } else if file_type.starts_with("document/email") {
            for part in extract_mime_parts(bytes).unwrap_or_default() {
                let name = if part.name.is_empty() {
                    "the message"
                } else {
                    &part.name
                };
                self.look_in(&part.bytes, "text/plain", &within(name), nesting + 1);
            }
        } else if bytes.len() <= MAX_TEXT {
            let text = String::from_utf8_lossy(bytes);
            let is_page = text.contains('<') && !file_type.starts_with("text/csv");
            self.add(
                if is_page {
                    in_html(&text)
                } else {
                    in_text(&text)
                },
                place,
            );
            for file in data_uris(&text, MAX_UNPACKED).unwrap_or_default() {
                self.add_picture(picture_text::read_picture(&file, ""), place);
            }
        }
    }

    fn look_in_zip(&mut self, bytes: &[u8], within: &dyn Fn(&str) -> String) {
        let Ok(mut archive) = open_zip_validated(bytes) else {
            return;
        };
        for index in 0..archive.len().min(4096) {
            let Ok(entry) = archive.by_index(index) else {
                continue;
            };
            let Ok(name) = entry.name().map(|name| name.into_owned()) else {
                continue;
            };
            let left = MAX_UNPACKED.saturating_sub(self.unpacked) as u64;
            if name.ends_with(".xml") || name.ends_with(".rels") || entry.size() > left {
                continue;
            }
            let mut content = Vec::new();
            let limited = &mut std::io::Read::take(entry, left);
            if std::io::Read::read_to_end(limited, &mut content).is_err() {
                continue;
            }
            self.unpacked += content.len();
            if let Some(drawing) = read_drawing(&content) {
                for picture in drawing.pictures {
                    self.add_picture(picture_text::read_picture(&picture, ""), &within(&name));
                }
            } else {
                self.add_picture(picture_text::read_picture(&content, &name), &within(&name));
            }
        }
    }
}

/// What a phone does with a code.
#[derive(Debug, PartialEq, Eq)]
enum Lead {
    Link {
        host: String,
        why_hidden: Option<&'static str>,
    },
    /// Something else that is opened, such as an app or a script.
    Program,
    Wifi,
    OneTimePassword,
    Payment,
    Contact,
    Text,
}

/// Services that send people on to another address, which can be changed after a code is printed.
const FORWARDERS: [&str; 42] = [
    "2s.gg",
    "adf.ly",
    "bit.do",
    "bit.ly",
    "bl.ink",
    "buff.ly",
    "cutt.ly",
    "dub.co",
    "flowcode.com",
    "gg.gg",
    "goo.gl",
    "goo.su",
    "is.gd",
    "l.ead.me",
    "linkin.bio",
    "lnkd.in",
    "me-qr.com",
    "me2.do",
    "ow.ly",
    "page.link",
    "q-r.to",
    "qr.codes",
    "qr.io",
    "qr.link",
    "qr.net",
    "qrco.de",
    "qrd.by",
    "qrfy.io",
    "qrs.ly",
    "rb.gy",
    "rebrand.ly",
    "s.id",
    "scan.page",
    "shorturl.at",
    "smarturl.it",
    "t.co",
    "t.ly",
    "t2m.io",
    "tiny.cc",
    "tinyurl.com",
    "v.gd",
    "zpr.io",
];

/// Well-known websites that lead to any address given to them.
const REDIRECTS: [(&str, &str); 9] = [
    ("google.", "/url"),
    ("google.", "/amp/"),
    ("googleadservices.com", "/pagead/"),
    ("doubleclick.net", "/"),
    ("bing.com", "/ck/a"),
    ("youtube.com", "/redirect"),
    ("translate.goog", "/"),
    ("facebook.com", "/l.php"),
    ("baidu.com", "/link"),
];

impl Lead {
    fn of(text: &str) -> Self {
        let text = text.trim();
        let lower = text.to_ascii_lowercase();
        let starts = |prefixes: &[&str]| prefixes.iter().any(|p| lower.starts_with(p));
        if starts(&["http://", "https://"]) {
            return link(text);
        }
        if starts(&["www."]) {
            return link(&format!("http://{text}"));
        }
        if starts(&["otpauth:", "otpauth-migration:"]) {
            return Lead::OneTimePassword;
        }
        if starts(&["wifi:"]) {
            return Lead::Wifi;
        }
        if starts(&[
            "bitcoin:",
            "ethereum:",
            "litecoin:",
            "upi:",
            "00020101",
            "bcd\n",
            "spc\n",
            "spc\r",
        ]) {
            return Lead::Payment;
        }
        if starts(&[
            "begin:vcard",
            "mecard:",
            "bizcard:",
            "mailto:",
            "matmsg:",
            "tel:",
            "geo:",
            "begin:vevent",
        ]) {
            return Lead::Contact;
        }
        // `sms:` and `whatsapp:` send a message that costs money or starts a conversation.
        let scheme = text.split_once(':').map_or("", |(scheme, _)| scheme);
        let is_scheme = scheme.len() > 1
            && scheme.len() < 40
            && scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c));
        let goes_on = text[scheme.len()..].starts_with(":/")
            || starts(&[
                "javascript:",
                "data:",
                "sms:",
                "smsto:",
                "intent:",
                "ms-",
                "vbscript:",
            ]);
        if is_scheme && goes_on || text.starts_with("\\\\") {
            return Lead::Program;
        }
        Lead::Text
    }

    fn describe(&self) -> &'static str {
        match self {
            Lead::Link {
                why_hidden: None, ..
            } => "A web address",
            Lead::Link {
                why_hidden: Some(why),
                ..
            } => match *why {
                "forwarded" => "Another website, which sends people on",
                "by_number" => "A computer named by its number, not a website",
                "looks_like_another" => "A web address that looks like another one",
                "with_user_name" => "What follows the @, not the name before it",
                _ => "A web address with somebody's email address in it",
            },
            Lead::Program => "An app or a script, not a web address",
            Lead::Wifi => "A wireless network, with its password if it has one",
            Lead::OneTimePassword => "The secret of an authenticator app",
            Lead::Payment => "A payment",
            Lead::Contact => "A contact, message, or place",
            Lead::Text => "Nowhere: it is text",
        }
    }
}

fn link(address: &str) -> Lead {
    let Ok(url) = reqwest::Url::parse(address) else {
        return Lead::Program;
    };
    let host = url
        .host_str()
        .unwrap_or_default()
        .trim_end_matches('.')
        .to_string();
    let is = |site: &str| host == site || host.ends_with(&format!(".{site}"));
    let redirects = |(site, path): &(&str, &str)| {
        let is_site = match site.strip_suffix('.') {
            // Google has one for each country.
            Some(name) => host.split('.').any(|part| part == name) && host.contains(name),
            None => is(site),
        };
        is_site && url.path().starts_with(path) && (url.query().is_some() || *path != "/url")
    };
    let why_hidden = if !url.username().is_empty() || url.password().is_some() {
        Some("with_user_name")
    } else if host.trim_matches(['[', ']']).parse::<IpAddr>().is_ok() {
        Some("by_number")
    } else if host.split('.').any(|part| part.starts_with("xn--")) {
        Some("looks_like_another")
    } else if FORWARDERS.iter().any(|site| is(site)) || REDIRECTS.iter().any(redirects) {
        Some("forwarded")
    } else if names_a_person(&url) {
        Some("names_a_person")
    } else {
        None
    };
    Lead::Link { host, why_hidden }
}

/// Phishing pages fill in the address of whoever they are for, so that they look familiar.
fn names_a_person(url: &reqwest::Url) -> bool {
    let is_address = |text: &str| {
        let Some((name, domain)) = text.rsplit_once('@') else {
            return false;
        };
        let is_plain = |s: &str| {
            s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._%+-".contains(&b))
        };
        !name.is_empty() && domain.contains('.') && is_plain(name) && is_plain(domain)
    };
    let mut parts: Vec<String> = url
        .query_pairs()
        .map(|(_, value)| value.into_owned())
        .collect();
    let rest = [url.path(), url.fragment().unwrap_or_default()].join("/");
    parts.extend(
        rest.split(['/', '=', '&', '?', '#'])
            .map(|p| p.replace("%40", "@")),
    );
    parts.iter().any(|part| {
        let decoded = || {
            let part = part.trim_end_matches('=');
            let plain = base64::engine::general_purpose::STANDARD_NO_PAD
                .decode(part)
                .ok()?;
            String::from_utf8(plain).ok()
        };
        is_address(part) || (part.len() >= 8 && decoded().is_some_and(|text| is_address(&text)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_that_hide_where_they_lead_are_recognised() {
        let why = |text: &str| match Lead::of(text) {
            Lead::Link { why_hidden, .. } => why_hidden,
            other => panic!("{text}: {other:?}"),
        };
        for plain in [
            "https://www.example.com/menu",
            "HTTPS://EXAMPLE.COM/A?id=5&from=poster",
            "https://www.google.com/maps/place/x",
            "https://notbit.ly.example.com/",
            "www.example.org",
        ] {
            assert_eq!(why(plain), None, "{plain}");
        }
        for (hidden, reason) in [
            ("https://bit.ly/3xYz", "forwarded"),
            (
                "https://www.google.com.au/url?q=https://evil.example",
                "forwarded",
            ),
            ("https://www.bing.com/ck/a?!&&p=1&u=a1", "forwarded"),
            ("http://203.0.113.9/login", "by_number"),
            ("https://[2001:db8::1]/", "by_number"),
            ("https://mygov.example.com@evil.example/", "with_user_name"),
            ("https://xn--mygv-8qa.example/", "looks_like_another"),
            ("https://myg\u{43E}v.example/", "looks_like_another"),
            ("https://evil.example/#jo@agency.gov.au", "names_a_person"),
            (
                "https://evil.example/?e=jo%40agency.gov.au",
                "names_a_person",
            ),
            (
                "https://evil.example/s/am9AYWdlbmN5Lmdvdi5hdQ==",
                "names_a_person",
            ),
        ] {
            assert_eq!(why(hidden), Some(reason), "{hidden}");
        }
        for (text, lead) in [
            ("javascript:alert(1)", Lead::Program),
            ("intent://scan/#Intent;scheme=zxing;end", Lead::Program),
            ("\\\\203.0.113.9\\share", Lead::Program),
            ("WIFI:T:WPA;S:Office;P:secret;;", Lead::Wifi),
            ("otpauth://totp/a?secret=JBSWY3DP", Lead::OneTimePassword),
            ("BEGIN:VCARD\nN:Jo", Lead::Contact),
            ("Note: ring the bell", Lead::Text),
            ("Item 4711", Lead::Text),
        ] {
            assert_eq!(Lead::of(text), lead, "{text}");
        }
    }
}
