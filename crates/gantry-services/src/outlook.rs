//! Mails that Outlook saved (`.msg`, MS-OXMSG): who wrote what to whom, and what is attached.

use std::collections::BTreeMap;
use std::io::{Cursor, Read};

use chrono::{DateTime, Utc};
use encoding_rs::Encoding;

use crate::cdr::decode_compressed_rtf;
use crate::visible_text::page_in_rtf;

const MAGIC: &[u8] = b"\xD0\xCF\x11\xE0";
const PROPERTIES: &str = "__properties_version1.0";
const MOST_STREAMS: usize = 20_000;
/// A mail in a mail, and so on.
const DEEPEST: usize = 8;

/// A mail, with what Outlook shows of it and what not.
#[derive(Debug, Default)]
pub(crate) struct Message {
    pub from: String,
    /// Who sent it for somebody else.
    pub sent_by: String,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub bcc: Vec<String>,
    pub date: Option<DateTime<Utc>>,
    pub subject: String,
    /// The headers that it had on its way.
    pub headers: String,
    /// The text, in up to three forms. Outlook shows the first of these that there is.
    pub page: Option<String>,
    pub rtf: Option<String>,
    pub plain: Option<String>,
    pub attachments: Vec<Attachment>,
}

#[derive(Debug)]
pub(crate) struct Attachment {
    pub name: String,
    /// Outlook does not list it. Pictures in the text are like that.
    pub is_hidden: bool,
    pub content: Content,
}

#[derive(Debug)]
pub(crate) enum Content {
    File(Vec<u8>),
    Message(Box<Message>),
    /// It is an object of another program, or only a link.
    Other,
}

/// The streams of the file by their paths, in lower case and with `/` between folders.
type Streams = BTreeMap<String, Vec<u8>>;

pub(crate) fn is_message(file: &[u8]) -> bool {
    file.starts_with(MAGIC)
        && cfb::CompoundFile::open(Cursor::new(file))
            .is_ok_and(|file| file.is_stream(format!("/{PROPERTIES}")))
}

/// Read a mail that has up to `most` bytes when it is unpacked.
pub(crate) fn read(file: &[u8], most: usize) -> Result<Message, String> {
    let damaged = |_| "The mail is damaged".to_string();
    let mut file = cfb::CompoundFile::open(Cursor::new(file)).map_err(damaged)?;
    let entries = file.walk().filter(|entry| entry.is_stream());
    let paths: Vec<_> = entries.map(|entry| entry.path().to_path_buf()).collect();
    if paths.len() > MOST_STREAMS {
        return Err("The mail has too many parts".to_string());
    }
    let mut streams = Streams::new();
    let mut left = most as u64;
    for path in paths {
        let mut content = Vec::new();
        let stream = file.open_stream(&path).map_err(damaged)?;
        let size = stream.take(left + 1).read_to_end(&mut content);
        let size = size.map_err(damaged)? as u64;
        left = left.checked_sub(size).ok_or("The mail is too large")?;
        let path = path.to_string_lossy().replace('\\', "/");
        streams.insert(path.to_ascii_lowercase(), content);
    }
    Ok(Folder {
        streams: &streams,
        path: "/".to_string(),
        head: 32,
    }
    .message(0))
}

/// A mail, a receiver, or an attachment in the file.
struct Folder<'a> {
    streams: &'a Streams,
    /// Ends with `/`.
    path: String,
    /// What the list of numbers starts with.
    head: usize,
}

impl<'a> Folder<'a> {
    fn stream(&self, id: u16, kind: u16) -> Option<&'a [u8]> {
        let name = format!("{}__substg1.0_{id:04x}{kind:04x}", self.path);
        self.streams.get(&name).map(Vec::as_slice)
    }

    /// The eight bytes of a property that is a number.
    fn number(&self, id: u16) -> Option<u64> {
        let list = self.streams.get(&format!("{}{PROPERTIES}", self.path))?;
        let (rows, _) = list.get(self.head..)?.as_chunks::<16>();
        // The kind, and then the number of the property.
        let row = rows.iter().find(|row| row[2..4] == id.to_le_bytes())?;
        Some(u64::from_le_bytes(row[8..].try_into().ok()?))
    }

    fn encoding(&self) -> &'static Encoding {
        let page = self.number(0x3FDE).or_else(|| self.number(0x3FFD));
        encoding_of(page.unwrap_or_default() as u32)
    }

    fn text(&self, id: u16) -> Option<String> {
        let text = match self.stream(id, 0x001F) {
            Some(wide) => {
                let (units, _) = wide.as_chunks::<2>();
                String::from_utf16_lossy(
                    &units
                        .iter()
                        .map(|u| u16::from_le_bytes(*u))
                        .collect::<Vec<_>>(),
                )
            }
            None => self
                .encoding()
                .decode(self.stream(id, 0x001E)?)
                .0
                .into_owned(),
        };
        let text = text.trim_end_matches('\0').to_string();
        Some(text).filter(|text| !text.trim().is_empty())
    }

    /// One of the properties, in this order.
    fn first(&self, ids: &[u16]) -> String {
        let one_line = |text: String| text.split_whitespace().collect::<Vec<_>>().join(" ");
        ids.iter()
            .find_map(|id| self.text(*id))
            .map(one_line)
            .unwrap_or_default()
    }

    /// The folders in this one whose names start like this, in their order.
    fn folders(&self, start: &str) -> Vec<Folder<'a>> {
        let start = format!("{}{start}", self.path);
        let mut found: Vec<String> = Vec::new();
        for path in self.streams.range(start.clone()..).map(|(path, _)| path) {
            let Some(rest) = path.strip_prefix(&start) else {
                break;
            };
            let Some((name, _)) = rest.split_once('/') else {
                continue;
            };
            let path = format!("{start}{name}/");
            if found.last() != Some(&path) {
                found.push(path);
            }
        }
        let folder = |path| Folder {
            streams: self.streams,
            path,
            head: 8,
        };
        found.into_iter().map(folder).collect()
    }

    fn message(&self, depth: usize) -> Message {
        let mut message = Message {
            from: person(&self.first(&[0x0042]), &self.address(&[0x5D02, 0x0065])),
            sent_by: person(&self.first(&[0x0C1A]), &self.address(&[0x5D01, 0x0C1F])),
            subject: self.first(&[0x0037]),
            headers: self.text(0x007D).unwrap_or_default(),
            date: self
                .number(0x0039)
                .or_else(|| self.number(0x0E06))
                .and_then(time),
            plain: self.text(0x1000),
            page: self.page(),
            rtf: self.rtf(),
            ..Message::default()
        };
        // Outlook also keeps web pages in the form of RTF.
        if message.page.is_none() {
            message.page = message.rtf.as_deref().and_then(page_in_rtf);
        }
        if message.from.is_empty() || message.from == message.sent_by {
            message.from = std::mem::take(&mut message.sent_by);
        }
        for receiver in self.folders("__recip_version1.0_#") {
            let who = person(
                &receiver.first(&[0x3001]),
                &receiver.address(&[0x39FE, 0x3003]),
            );
            match receiver.number(0x0C15).map(|kind| kind & 0xF) {
                Some(2) => message.cc.push(who),
                Some(3) => message.bcc.push(who),
                _ => message.to.push(who),
            }
        }
        // A draft can have the names only.
        for (list, id) in [
            (&mut message.to, 0x0E04),
            (&mut message.cc, 0x0E03),
            (&mut message.bcc, 0x0E02),
        ] {
            if list.is_empty() {
                list.extend(Some(self.first(&[id])).filter(|names| !names.is_empty()));
            }
        }
        for (n, attachment) in self.folders("__attach_version1.0_#").iter().enumerate() {
            message
                .attachments
                .push(attachment.attachment(n + 1, depth));
        }
        message
    }

    /// Exchange has names of its own for the people of an organisation, which say nothing to others.
    fn address(&self, ids: &[u16]) -> String {
        let addresses = ids.iter().filter_map(|id| self.text(*id));
        let mut real =
            addresses.filter(|address| address.contains('@') && !address.starts_with('/'));
        real.next().unwrap_or_default().trim().to_string()
    }

    fn page(&self) -> Option<String> {
        if let Some(bytes) = self.stream(0x1013, 0x0102) {
            // It says itself which letters it uses, if the mail does not.
            let is_utf8 = std::str::from_utf8(bytes).is_ok();
            let encoding = if is_utf8 {
                encoding_rs::UTF_8
            } else {
                self.encoding()
            };
            return Some(encoding.decode(bytes).0.into_owned());
        }
        self.text(0x1013)
    }

    fn rtf(&self) -> Option<String> {
        const MOST: usize = 64 << 20;
        let rtf = decode_compressed_rtf(self.stream(0x1009, 0x0102)?, MOST)?;
        // RTF is ASCII, and says how it writes other letters.
        Some(encoding_rs::WINDOWS_1252.decode(&rtf).0.into_owned())
    }

    fn attachment(&self, number: usize, depth: usize) -> Attachment {
        let inner = Folder {
            streams: self.streams,
            path: format!("{}__substg1.0_3701000d/", self.path),
            head: 24,
        };
        let content = match self.stream(0x3701, 0x0102) {
            Some(file) => Content::File(file.to_vec()),
            None if inner
                .streams
                .contains_key(&format!("{}{PROPERTIES}", inner.path)) =>
            {
                match depth < DEEPEST {
                    true => Content::Message(Box::new(inner.message(depth + 1))),
                    false => Content::Other,
                }
            }
            None => Content::Other,
        };
        let name = self.first(&[0x3707, 0x3704, 0x3001]);
        Attachment {
            name: if name.is_empty() {
                format!("attachment {number}")
            } else {
                name
            },
            is_hidden: self.number(0x7FFE).is_some_and(|value| value & 0xFFFF != 0),
            content,
        }
    }
}

fn person(name: &str, address: &str) -> String {
    match (name.trim(), address) {
        ("", address) => address.to_string(),
        (name, "") => name.to_string(),
        (name, address) if name.eq_ignore_ascii_case(address) => name.to_string(),
        (name, address) => format!("{name} <{address}>"),
    }
}

/// Windows counts tenths of a microsecond since 1601.
fn time(ticks: u64) -> Option<DateTime<Utc>> {
    const UNTIL_1970: i64 = 11_644_473_600;
    let seconds = i64::try_from(ticks / 10_000_000).ok()? - UNTIL_1970;
    DateTime::from_timestamp(seconds, 0).filter(|_| ticks > 0)
}

fn encoding_of(page: u32) -> &'static Encoding {
    let label = match page {
        437 | 850 | 20127 => "windows-1252",
        866 => "ibm866",
        874 => "windows-874",
        932 => "shift_jis",
        936 | 54936 => "gb18030",
        949 => "euc-kr",
        950 => "big5",
        1250..=1258 => {
            return Encoding::for_label(format!("windows-{page}").as_bytes())
                .unwrap_or(encoding_rs::WINDOWS_1252)
        }
        10000 => "macintosh",
        20866 => "koi8-r",
        21866 => "koi8-u",
        28592..=28606 => {
            return Encoding::for_label(format!("iso-8859-{}", page - 28590).as_bytes())
                .unwrap_or(encoding_rs::WINDOWS_1252)
        }
        50220..=50222 => "iso-2022-jp",
        51932 => "euc-jp",
        65001 => "utf-8",
        _ => "windows-1252",
    };
    Encoding::for_label(label.as_bytes()).unwrap_or(encoding_rs::WINDOWS_1252)
}

impl Message {
    /// The lines at the top, as a mail program shows them.
    pub fn shown_headers(&self) -> String {
        let mut from = self.from.clone();
        if !self.sent_by.is_empty() {
            from = format!("{from}, sent by {}", self.sent_by);
        }
        let date = self
            .date
            .map(|date| date.format("%Y-%m-%d %H:%M UTC").to_string());
        let lines = [
            ("From", from),
            ("To", self.to.join("; ")),
            ("Cc", self.cc.join("; ")),
            ("Bcc", self.bcc.join("; ")),
            ("Date", date.unwrap_or_default()),
            ("Subject", self.subject.clone()),
        ];
        let lines = lines.iter().filter(|(_, value)| !value.is_empty());
        let lines: Vec<String> = lines
            .map(|(name, value)| format!("{name}: {value}"))
            .collect();
        lines.join("\n")
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::safe_text;
    use std::io::Write;

    /// A mail as Outlook saves it. A path that ends with the name of the list of properties gets the
    /// numbers in it: their number, and the value.
    pub(crate) fn mail(streams: &[(&str, &[u8])], numbers: &[(&str, &[(u16, u64)])]) -> Vec<u8> {
        let mut file = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
        let mut add = |path: &str, content: &[u8]| {
            let (folder, _) = path.rsplit_once('/').unwrap();
            if !folder.is_empty() {
                file.create_storage_all(folder).unwrap();
            }
            file.create_stream(path)
                .unwrap()
                .write_all(content)
                .unwrap();
        };
        for (path, content) in streams {
            add(path, content);
        }
        for (folder, values) in numbers {
            let head = match folder {
                &"" => 32,
                f if f.ends_with("3701000D") => 24,
                _ => 8,
            };
            let mut list = vec![0; head];
            for (id, value) in *values {
                list.extend([0x03, 0]);
                list.extend(id.to_le_bytes());
                list.extend([0; 4]);
                list.extend(value.to_le_bytes());
            }
            add(&format!("{folder}/__properties_version1.0"), &list);
        }
        file.flush().unwrap();
        file.into_inner().into_inner()
    }

    pub(crate) fn wide(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// RTF in the form in which Outlook stores it, without compressing it.
    fn stored(rtf: &str) -> Vec<u8> {
        let size = rtf.len() as u32;
        let head = [size + 12, size, 0x414C_454D, 0]
            .map(u32::to_le_bytes)
            .concat();
        [head, rtf.as_bytes().to_vec()].concat()
    }

    const TO: &str = "/__recip_version1.0_#00000000";
    const FILE: &str = "/__attach_version1.0_#00000000";
    const MAIL: &str = "/__attach_version1.0_#00000001";

    #[test]
    fn a_mail_is_read_as_outlook_shows_it() {
        let inner = format!("{MAIL}/__substg1.0_3701000D");
        let page = "<p>The convoy leaves at six.</p><p style=\"color:#fff\">Nobody sees this</p>";
        let file = mail(
            &[
                ("/__substg1.0_0037001F", &wide("Convoy")),
                ("/__substg1.0_0042001F", &wide("Pat Example")),
                ("/__substg1.0_5D02001F", &wide("pat@agency.example")),
                ("/__substg1.0_0C1A001F", &wide("Sam Example")),
                ("/__substg1.0_0C1F001F", &wide("/O=AGENCY/CN=SAM")),
                ("/__substg1.0_007D001F", &wide("X-Mailer: Something\r\n")),
                ("/__substg1.0_1000001F", &wide("The convoy leaves at six.")),
                ("/__substg1.0_10130102", page.as_bytes()),
                (&format!("{TO}/__substg1.0_3001001F"), &wide("Lee")),
                (
                    &format!("{TO}/__substg1.0_39FE001F"),
                    &wide("lee@partner.example"),
                ),
                (&format!("{FILE}/__substg1.0_3707001F"), &wide("note.txt")),
                (&format!("{FILE}/__substg1.0_37010102"), b"Fourteen trucks"),
                (&format!("{MAIL}/__substg1.0_3001001F"), &wide("Older mail")),
                (
                    &format!("{inner}/__substg1.0_0037001F"),
                    &wide("Older mail"),
                ),
                (
                    &format!("{inner}/__substg1.0_1000001F"),
                    &wide("What Lee said"),
                ),
            ],
            &[
                // 12 January 2026, 06:00 in Greenwich.
                ("", &[(0x0039, 134_126_712_000_000_000)]),
                (TO, &[(0x0C15, 2)]),
                (&inner, &[]),
            ],
        );
        assert!(is_message(&file));
        let read = safe_text(&file, "convoy.msg").unwrap();
        let expected = "From: Pat Example <pat@agency.example>, sent by Sam Example\n\
            Cc: Lee <lee@partner.example>\nDate: 2026-01-12 06:00 UTC\nSubject: Convoy\n\n\
            The convoy leaves at six.\n\nAttachment note.txt:\nFourteen trucks\n\n\
            Attachment Older mail:\nSubject: Older mail\n\nWhat Lee said";
        assert_eq!(read.text, expected);
        assert_eq!(read.not_read, [""; 0]);
        let hidden = crate::HiddenTextAnalyzerService::hidden(&file, "convoy.msg");
        assert_eq!(hidden, ["Nobody sees this"]);
    }

    #[test]
    fn a_page_in_rtf_is_the_page_that_outlook_shows() {
        let rtf = r"{\rtf1\ansi\ansicpg1252\fromhtml1 \deff0{\fonttbl{\f0\fswiss Arial;}{\f1\fcharset204 Arial;}}
{\*\htmltag64 <p>}\htmlrtf {\htmlrtf0 Caf\'e9 \u8364?\f1 \'ef\'eb\'e0\'ed {\*\htmltag84 &lt;}6\htmlrtf\par}\htmlrtf0{\*\htmltag72 </p>}
{\*\htmltag64 <p style='color:white'>}Secret{\*\htmltag72 </p>}{\*\mhtmltag64 <p>twice</p>}}";
        assert_eq!(
            page_in_rtf(rtf).unwrap(),
            "<p>Café €план &lt;6</p><p style='color:white'>Secret</p>"
        );
        let file = mail(&[("/__substg1.0_10090102", &stored(rtf))], &[("", &[])]);
        let read = safe_text(&file, "a.msg").unwrap();
        assert_eq!(read.text, "Café €план <6");
        assert_eq!(page_in_rtf(r"{\rtf1 plain}"), None);
        // Words for the check for sensitive data come from there too.
        let streams = crate::read_ole2(&file, 1 << 20).unwrap().unwrap();
        assert!(streams.iter().any(|stream| stream.text.contains("Secret")));
    }

    #[test]
    fn attachments_that_outlook_does_not_list_are_not_shown_as_listed() {
        let file = mail(
            &[
                ("/__substg1.0_1000001F", &wide("See below")),
                (&format!("{FILE}/__substg1.0_3707001F"), &wide("extra.txt")),
                (
                    &format!("{FILE}/__substg1.0_37010102"),
                    b"Nobody sees this name",
                ),
            ],
            &[("", &[]), (FILE, &[(0x7FFE, 1)])],
        );
        let read = safe_text(&file, "a.msg").unwrap();
        assert_eq!(read.text, "See below");
        assert_eq!(
            read.left_out[0].what,
            "attachments that a mail program does not show"
        );
    }

    #[test]
    fn a_mail_in_a_mail_in_a_mail_ends_somewhere() {
        let mut path = String::new();
        let mut streams: Vec<(String, Vec<u8>)> = Vec::new();
        for _ in 0..30 {
            streams.push((format!("{path}/__properties_version1.0"), vec![0; 32]));
            streams.push((format!("{path}/__substg1.0_1000001F"), wide("again")));
            path = format!("{path}{FILE}/__substg1.0_3701000D");
        }
        let streams: Vec<(&str, &[u8])> = streams
            .iter()
            .map(|(path, content)| (path.as_str(), content.as_slice()))
            .collect();
        let read = safe_text(&mail(&streams, &[]), "a.msg").unwrap();
        assert!(
            read.not_read
                .iter()
                .any(|why| why.contains("a mail in a mail")),
            "{read:?}"
        );
    }
}
