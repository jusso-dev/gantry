//! Files embedded in legacy Office documents and RTF.
//!
//! Dragging a file into a document wraps it in a "package" with its name and original path. Other
//! programs store their own data the same way. PowerPoint and RTF add another layer around that:
//! compression in one case, and hexadecimal text in the other.

use std::io::Read;

use gantry_identify::identify_binary;

use crate::cdr::file_name;
use crate::office_pictures::rtf_pictures;

const OLE2_MAGIC: &[u8] = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1";
/// Longer names and paths than Windows allows mean the data is not what it claims to be.
const MAX_NAME: usize = 4096;
const UNREADABLE: &str = "an embedded object could not be read";

/// A file stored inside a document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmbeddedFile {
    pub name: String,
    pub bytes: Vec<u8>,
}

/// Reads little-endian numbers and strings from the front of a buffer.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(taken)
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    /// Text that ends at a NUL.
    fn text(&mut self) -> Option<String> {
        let end = self.0.iter().take(MAX_NAME).position(|&b| b == 0)?;
        let text = self.take(end + 1)?;
        Some(String::from_utf8_lossy(&text[..end]).into_owned())
    }

    /// Text with its length in front, which includes a closing NUL.
    fn counted_text(&mut self) -> Option<String> {
        let len = self.u32()? as usize;
        if len > MAX_NAME {
            return None;
        }
        let text = self.take(len)?;
        let end = text.iter().position(|&b| b == 0).unwrap_or(len);
        // Readers that go by the length and readers that go by the NUL must agree.
        (end + 1 >= len).then(|| String::from_utf8_lossy(&text[..end]).into_owned())
    }
}

/// The file in the native data of an embedded object, or `None` if there is no data.
fn native_file(native: &[u8]) -> Result<Option<EmbeddedFile>, String> {
    if native.is_empty() {
        return Ok(None);
    }
    if let Some(file) = package(native) {
        return Ok(Some(file));
    }
    if is_link(native) {
        return Ok(None);
    }
    // Other programs store a file of their own, such as a bitmap.
    if native.starts_with(OLE2_MAGIC) || identify_binary(native).is_some() {
        return Ok(Some(EmbeddedFile {
            name: "object".to_string(),
            bytes: native.to_vec(),
        }));
    }
    Err(UNREADABLE.to_string())
}

/// The name, path, and kind at the start of a package, and what follows them.
fn package_header(native: &[u8]) -> Option<(String, String, u16, Fields<'_>)> {
    let mut fields = Fields(native);
    if fields.u16()? != 2 {
        return None;
    }
    let (label, path) = (fields.text()?, fields.text()?);
    fields.u16()?;
    let kind = fields.u16()?;
    Some((label, path, kind, fields))
}

/// A package that names a file or command elsewhere and holds nothing itself.
fn is_link(native: &[u8]) -> bool {
    const LINK: u16 = 1;
    package_header(native).is_some_and(|(_, _, kind, _)| kind == LINK)
}

fn package(native: &[u8]) -> Option<EmbeddedFile> {
    let (label, path, _, mut fields) = package_header(native)?;
    let temporary = fields.counted_text()?;
    let len = fields.u32()? as usize;
    let bytes = fields.take(len)?.to_vec();
    // The names normally match. If not, use the one that matters most to whoever opens the file.
    let leaf = |name: &str| {
        name.rsplit(['\\', '/'])
            .next()
            .unwrap_or_default()
            .to_string()
    };
    let names = [leaf(&label), leaf(&path), leaf(&temporary)];
    let name = names
        .iter()
        .find(|name| file_name::runs_code(name))
        .or_else(|| names.iter().find(|name| !name.is_empty()));
    Some(EmbeddedFile {
        name: name.cloned().unwrap_or_else(|| "object".to_string()),
        bytes,
    })
}

/// The file in an `\x01Ole10Native` stream, which starts with the length of its data.
pub(crate) fn ole10_native_file(stream: &[u8]) -> Result<Option<EmbeddedFile>, String> {
    let mut fields = Fields(stream);
    match fields.u32() {
        Some(len) if len as usize <= fields.0.len() => native_file(&fields.0[..len as usize]),
        None if stream.is_empty() => Ok(None),
        _ => Err(UNREADABLE.to_string()),
    }
}

/// Objects in the main stream of a PowerPoint file, each a legacy Office file of its own.
///
/// PowerPoint finds them through a table of positions, which can point anywhere, so this looks at
/// every position and not only where one record follows another.
pub(crate) fn powerpoint_objects(
    stream: &[u8],
    max_bytes: usize,
) -> Result<Vec<EmbeddedFile>, String> {
    let mut found = Vec::new();
    let mut remaining = max_bytes;
    let mut at = 0;
    while let Some(head) = stream.get(at..at + 8) {
        // An `ExOleObjStg` record: version and instance, the type `0x1011`, and the length.
        if head[2..4] != [0x11, 0x10] || head[1] != 0 || !matches!(head[0], 0x00 | 0x10) {
            at += 1;
            continue;
        }
        let len = u32::from_le_bytes([head[4], head[5], head[6], head[7]]) as usize;
        let start = at + 8;
        let data = &stream[start..start.saturating_add(len).min(stream.len())];
        let bytes = if head[0] == 0x10 {
            match data.get(4..) {
                Some(zlib) if starts_zlib(zlib) => {
                    let mut out = Vec::new();
                    flate2::read::ZlibDecoder::new(zlib)
                        .take(remaining as u64 + 1)
                        .read_to_end(&mut out)
                        .map_err(|_| UNREADABLE.to_string())?;
                    out
                }
                _ => Vec::new(),
            }
        } else if data.starts_with(OLE2_MAGIC) {
            data.to_vec()
        } else {
            Vec::new()
        };
        if bytes.is_empty() {
            at += 1;
            continue;
        }
        if bytes.len() > remaining {
            return Err(format!(
                "embedded objects unpack to more than {max_bytes} bytes"
            ));
        }
        remaining -= bytes.len();
        found.push(EmbeddedFile {
            name: format!("object {}", found.len() + 1),
            bytes,
        });
        at = start + data.len();
    }
    Ok(found)
}

fn starts_zlib(data: &[u8]) -> bool {
    matches!(data, [method, flags, ..]
        if method & 0x0F == 8 && (u16::from(*method) << 8 | u16::from(*flags)) % 31 == 0)
}

/// The objects embedded in an RTF document, its drawings, and its pictures if those can be read.
/// `None` if it is not RTF or has none.
pub fn rtf_objects(data: &[u8]) -> Option<Result<Vec<EmbeddedFile>, String>> {
    const WORD: &[u8] = b"\\objdata";
    let text = data.trim_ascii_start();
    if !text.starts_with(b"{\\rt") {
        return None;
    }
    let mut files = Vec::new();
    let mut found = false;
    let mut at = 0;
    while let Some(next) = text[at..].windows(WORD.len()).position(|w| w == WORD) {
        let word = at + next;
        at = word + WORD.len();
        // `\\objdata` is a backslash and some text, and `\objdatax` is another word.
        let escaped = text[..word]
            .iter()
            .rev()
            .take_while(|&&b| b == b'\\')
            .count()
            % 2
            == 1;
        if escaped || text.get(at).is_some_and(u8::is_ascii_alphabetic) {
            continue;
        }
        found = true;
        match object_data(&text[at..]).and_then(|object| ole1_file(&object)) {
            Ok(file) => files.extend(file),
            Err(reason) => return Some(Err(reason)),
        }
    }
    let pictures = match rtf_pictures(text) {
        Ok(pictures) => pictures,
        Err(reason) => return Some(Err(reason)),
    };
    for (n, bytes) in pictures.into_iter().enumerate() {
        found = true;
        files.push(EmbeddedFile {
            name: format!("picture {}", n + 1),
            bytes,
        });
    }
    found.then_some(Ok(files))
}

/// Decode the hexadecimal digits up to the end of the group. Word also accepts formatting codes and
/// groups among them, but only writes them to confuse something like this.
fn object_data(text: &[u8]) -> Result<Vec<u8>, String> {
    let end = text
        .iter()
        .position(|&b| matches!(b, b'{' | b'}' | b'\\'))
        .unwrap_or(text.len());
    if text.get(end).is_some_and(|&b| b != b'}') {
        return Err(UNREADABLE.to_string());
    }
    let digits: Vec<u8> = text[..end]
        .iter()
        .filter(|b| !b.is_ascii_whitespace())
        .copied()
        .collect();
    hex::decode(&digits).map_err(|_| UNREADABLE.to_string())
}

/// The file in an object as RTF stores it (MS-OLEDS 2.2).
fn ole1_file(object: &[u8]) -> Result<Option<EmbeddedFile>, String> {
    const EMBEDDED: u32 = 2;
    if object.is_empty() {
        return Ok(None);
    }
    let mut fields = Fields(object);
    let native = (|| {
        fields.u32()?;
        let format = fields.u32()?;
        if format != EMBEDDED {
            return Some(&[][..]);
        }
        for _ in ["class", "topic", "item"] {
            fields.counted_text()?;
        }
        let len = fields.u32()? as usize;
        fields.take(len)
    })();
    native_file(native.ok_or(UNREADABLE)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn package(label: &str, path: &str, temporary: &str, content: &[u8]) -> Vec<u8> {
        let mut out = vec![2, 0];
        out.extend(format!("{label}\0{path}\0").bytes());
        out.extend([0, 0, 3, 0]);
        out.extend((temporary.len() as u32 + 1).to_le_bytes());
        out.extend(format!("{temporary}\0").bytes());
        out.extend((content.len() as u32).to_le_bytes());
        out.extend(content);
        out
    }

    #[test]
    fn packages_give_up_their_file_and_its_most_dangerous_name() {
        let plain = package("plan.txt", "C:\\a\\plan.txt", "C:\\t\\plan.txt", b"text");
        let file = native_file(&plain).unwrap().unwrap();
        assert_eq!(
            (file.name.as_str(), file.bytes.as_slice()),
            ("plan.txt", &b"text"[..])
        );
        let disguised = package("plan.txt", "C:\\a\\plan.txt", "C:\\t\\plan.bat", b"text");
        assert_eq!(native_file(&disguised).unwrap().unwrap().name, "plan.bat");
    }

    #[test]
    fn anything_that_cannot_be_read_is_an_error() {
        let whole = package("a", "b", "c", b"0123456789");
        for len in 1..whole.len() {
            assert!(native_file(&whole[..len]).is_err(), "cut to {len} bytes");
        }
        // The two ways of finding the end of a name disagree.
        let two_ends = package("a", "b", "c\0hidden", b"text");
        assert!(native_file(&two_ends).is_err());
        assert!(ole10_native_file(&[200, 0, 0, 0, 1]).is_err());
        assert_eq!(ole10_native_file(&[]), Ok(None));
        for rtf in [
            &br"{\rtf1{\object{\*\objdata 01{\x}05}}}"[..],
            br"{\rtf1{\object{\*\objdata 01\'0005}}}",
            br"{\rtf1{\object{\*\objdata 010}}}",
            br"{\rtf1{\object{\*\objdata 0105000002000000}}}",
        ] {
            assert!(rtf_objects(rtf).unwrap().is_err());
        }
    }

    #[test]
    fn text_about_objects_and_links_hold_no_file() {
        assert_eq!(rtf_objects(b"plain"), None);
        assert_eq!(rtf_objects(br"{\rtf1 a \\objdata 01}"), None);
        assert_eq!(rtf_objects(br"{\rtf1{\objdatax 01}}"), None);
        assert_eq!(rtf_objects(br"{\rtf1{\*\objdata }}"), Some(Ok(vec![])));
        assert_eq!(
            rtf_objects(br"{\rtf1{\*\objdata 0105000001000000}}"),
            Some(Ok(vec![]))
        );
        let mut link = vec![2, 0];
        link.extend(b"a\0b\0\0\0\x01\0");
        link.extend(b"cmd\0");
        assert_eq!(native_file(&link), Ok(None));
    }

    #[test]
    fn powerpoint_objects_stay_within_the_limit() {
        use std::io::Write;
        let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), Default::default());
        zlib.write_all(&[7; 5000]).unwrap();
        let zlib = zlib.finish().unwrap();
        let mut stream = b"\x01\x02\x03\x10\x00\x11\x10".to_vec();
        stream.extend((zlib.len() as u32 + 4).to_le_bytes());
        stream.extend([0; 4]);
        stream.extend(&zlib);
        let found = powerpoint_objects(&stream, 5000).unwrap();
        assert_eq!(found[0].bytes, [7; 5000]);
        assert!(powerpoint_objects(&stream, 4999).is_err());
        assert!(powerpoint_objects(&stream[..stream.len() - 6], 5000).is_err());
        assert_eq!(
            powerpoint_objects(&[0x10, 0, 0x11, 0x10, 1, 0, 0, 0, 9], 10),
            Ok(vec![])
        );
    }
}
