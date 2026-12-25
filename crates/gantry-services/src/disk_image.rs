//! The files on a disk image (ISO 9660, with the Joliet and Rock Ridge extensions), and those in a
//! OneNote notebook. Windows opens both with a double click, and does not pass the mark that a file
//! came from the internet on to what is inside.

use std::collections::{BTreeMap, BTreeSet};

const SECTOR: usize = 2048;
/// Where the descriptions of the volumes on an image start, and the most that are read.
const FIRST_DESCRIPTOR: usize = 16;
const MAX_DESCRIPTORS: usize = 64;
/// More than this is no ordinary image, and could be a folder that contains itself.
const MAX_FOLDERS: usize = 4096;
const MAX_FILES: usize = 4096;

/// A file on an image: its path, and its bytes or the reason that they cannot be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ImageFile<'a> {
    pub path: String,
    pub bytes: Result<&'a [u8], String>,
}

fn sectors(image: &[u8], first: usize, len: usize) -> Option<&[u8]> {
    let start = first.checked_mul(SECTOR)?;
    image.get(start..start.checked_add(len)?)
}

fn number(bytes: &[u8], at: usize) -> Option<usize> {
    let bytes = bytes.get(at..at + 4)?;
    usize::try_from(u32::from_le_bytes(bytes.try_into().ok()?)).ok()
}

/// An entry of a folder.
struct Entry {
    name: String,
    first_sector: usize,
    len: usize,
    is_folder: bool,
    /// The rest is somewhere else on the image.
    goes_on: bool,
}

/// Read the entry at the start of `record`, and how long it is.
fn entry(record: &[u8], is_joliet: bool) -> Option<(Entry, usize)> {
    let record_len = usize::from(*record.first()?);
    let record = record.get(..record_len)?;
    let flags = *record.get(25)?;
    let name_len = usize::from(*record.get(32)?);
    let id = record.get(33..33 + name_len)?;
    let name = if is_joliet {
        let units = id.as_chunks::<2>().0.iter().copied();
        String::from_utf16_lossy(&units.map(u16::from_be_bytes).collect::<Vec<_>>())
    } else {
        // Fields of Rock Ridge follow the name, which is filled up to an even length.
        let fields = record.get(33 + name_len + (1 - name_len % 2)..);
        rock_ridge_name(fields.unwrap_or_default())
            .unwrap_or_else(|| id.iter().map(|b| char::from(*b)).collect())
    };
    let name = name.split(';').next().unwrap_or_default();
    Some((
        Entry {
            name: name.trim_end_matches('.').to_string(),
            first_sector: number(record, 2)? + usize::from(*record.get(1)?),
            len: number(record, 10)?,
            is_folder: flags & 2 != 0,
            goes_on: flags & 0x80 != 0,
        },
        record_len,
    ))
}

/// The long name that Unix programs give a file, in one or more `NM` fields.
fn rock_ridge_name(mut fields: &[u8]) -> Option<String> {
    let mut name = Vec::new();
    while let [a, b, len, _, rest @ ..] = fields {
        let len = usize::from(*len);
        if len < 4 || fields.len() < len {
            break;
        }
        // The first byte has flags for `.` and `..`.
        if (*a, *b) == (b'N', b'M') && rest.first().is_some_and(|flags| flags & 6 == 0) {
            name.extend(&fields[5..len]);
        }
        fields = &fields[len..];
    }
    (!name.is_empty()).then(|| String::from_utf8_lossy(&name).into_owned())
}

/// The files on an ISO image, or why it cannot be read.
///
/// An image can have several lists of its files, and programs differ in which one they show. So this
/// reads all of them, and takes the longer names if a file is in more than one.
pub(crate) fn iso_files(image: &[u8]) -> Result<Vec<ImageFile<'_>>, String> {
    const DAMAGED: &str = "the disk image is damaged";
    let mut roots = Vec::new();
    for n in 0..MAX_DESCRIPTORS {
        let Some(descriptor) = sectors(image, FIRST_DESCRIPTOR + n, SECTOR) else {
            break;
        };
        match (descriptor[0], &descriptor[1..6]) {
            (1 | 2, b"CD001") => {
                let escape = &descriptor[88..91];
                let is_joliet = descriptor[0] == 2 && escape.starts_with(b"%/");
                let root = entry(&descriptor[156..190], false).ok_or(DAMAGED)?.0;
                roots.push((is_joliet, root));
            }
            // Another way to list files, which is not read here.
            (0, b"NSR02" | b"NSR03") => {
                return Err("the disk image has a UDF file system".to_string());
            }
            _ => {}
        }
    }
    // The one with the longest names comes last, and replaces the others.
    roots.sort_by_key(|(is_joliet, _)| *is_joliet);
    if roots.is_empty() {
        return Err(DAMAGED.to_string());
    }

    let mut files: BTreeMap<(usize, usize), ImageFile<'_>> = BTreeMap::new();
    for (is_joliet, root) in roots {
        let mut seen = BTreeSet::from([root.first_sector]);
        let mut folders = vec![(String::new(), root)];
        while let Some((path, folder)) = folders.pop() {
            let list = sectors(image, folder.first_sector, folder.len).ok_or(DAMAGED)?;
            let mut at = 0;
            while at < list.len() {
                // An entry does not go over the end of a sector. What is left there is empty.
                if list[at] == 0 {
                    at = (at / SECTOR + 1) * SECTOR;
                    continue;
                }
                let (entry, len) = entry(&list[at..], is_joliet).ok_or(DAMAGED)?;
                at += len;
                // The folder itself, and the one that it is in.
                if matches!(entry.name.as_str(), "" | "\0" | "\u{1}") {
                    continue;
                }
                let path = format!("{path}{}", entry.name);
                if entry.is_folder {
                    if seen.len() >= MAX_FOLDERS {
                        return Err("the disk image has too many folders".to_string());
                    }
                    if seen.insert(entry.first_sector) {
                        folders.push((format!("{path}/"), entry));
                    }
                    continue;
                }
                if files.len() >= MAX_FILES {
                    return Err("the disk image has too many files".to_string());
                }
                let bytes = if entry.goes_on {
                    Err(format!("'{path}' is stored in several pieces"))
                } else {
                    let bytes = sectors(image, entry.first_sector, entry.len);
                    bytes.ok_or_else(|| format!("'{path}' is not completely on the disk image"))
                };
                files.insert((entry.first_sector, entry.len), ImageFile { path, bytes });
            }
        }
    }
    Ok(files.into_values().collect())
}

/// The files in a OneNote notebook (MS-ONESTORE 2.6.13): what was dropped on a page, and pictures.
pub(crate) fn onenote_files(notebook: &[u8]) -> Vec<&[u8]> {
    const START: &[u8] = b"\xE7\x16\xE3\xBD\x65\x26\x11\x45\xA4\xC4\x8D\x4D\x0B\x7A\x9E\xAC";
    /// The mark, the length of the file, and twelve bytes that are not used.
    const HEADER: usize = 36;
    let mut files = Vec::new();
    let mut at = 0;
    while let Some(next) = notebook[at..].windows(START.len()).position(|w| w == START) {
        at += next + START.len();
        let len = number(notebook, at).unwrap_or(0);
        let start = at - START.len() + HEADER;
        // One that is cut short is still worth a look.
        let end = start.saturating_add(len).min(notebook.len());
        if let Some(file) = notebook.get(start..end).filter(|file| !file.is_empty()) {
            files.push(file);
            at = end;
        }
    }
    files
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An entry of a folder, filled up to an even length.
    fn record(sector: u32, len: u32, flags: u8, id: &[u8], extra: &[u8]) -> Vec<u8> {
        let mut out = vec![0, 0];
        for number in [sector, len] {
            out.extend(number.to_le_bytes());
            out.extend(number.to_be_bytes());
        }
        out.extend([0; 7]);
        out.extend([flags, 0, 0, 1, 0, 0, 1, id.len() as u8]);
        out.extend(id);
        if id.len().is_multiple_of(2) {
            out.push(0);
        }
        out.extend(extra);
        out[0] = out.len() as u8;
        out
    }

    fn image(sectors: &[(usize, Vec<u8>)]) -> Vec<u8> {
        let last = sectors.iter().map(|(n, _)| *n).max().unwrap();
        let mut out = vec![0; (last + 1) * SECTOR];
        for (n, content) in sectors {
            out[n * SECTOR..n * SECTOR + content.len()].copy_from_slice(content);
        }
        out
    }

    fn descriptor(kind: u8, id: &[u8], escape: &[u8], root: u32) -> Vec<u8> {
        let mut out = vec![0; SECTOR];
        out[0] = kind;
        out[1..6].copy_from_slice(id);
        out[88..88 + escape.len()].copy_from_slice(escape);
        let root = record(root, SECTOR as u32, 2, &[0], &[]);
        out[156..156 + root.len()].copy_from_slice(&root);
        out
    }

    fn names(image: &[u8]) -> Vec<(String, usize)> {
        let files = iso_files(image).unwrap().into_iter();
        files
            .map(|file| (file.path, file.bytes.map_or(usize::MAX, <[u8]>::len)))
            .collect()
    }

    #[test]
    fn finds_the_files_of_every_list_on_an_image() {
        let wide =
            |name: &str| -> Vec<u8> { name.encode_utf16().flat_map(u16::to_be_bytes).collect() };
        let own = |sector| {
            [
                record(sector, SECTOR as u32, 2, &[0], &[]),
                record(sector, SECTOR as u32, 2, &[1], &[]),
            ]
            .concat()
        };
        let plain = [
            own(20),
            record(30, 5, 0, b"README.TXT;1", &[]),
            record(31, 7, 0, b"LONGNA~1.LNK;1", b"NM\x10\x01\x00long name.l"),
            // Only on this list, and only on the other.
            record(32, 3, 0, b"HIDDEN.EXE;1", &[]),
            record(21, SECTOR as u32, 2, b"SUB", &[]),
        ]
        .concat();
        let joliet = [
            own(22),
            record(30, 5, 0, &wide("Read me, please.txt;1"), &[]),
            record(33, 4, 0, &wide("Müller.dll"), &[]),
            record(99, 4, 0, &wide("gone.bin"), &[]),
        ]
        .concat();
        // A folder that contains itself.
        let sub = [own(21), record(21, SECTOR as u32, 2, b"AGAIN", &[])].concat();
        let disk = image(&[
            (16, descriptor(1, b"CD001", b"", 20)),
            (17, descriptor(2, b"CD001", b"%/E", 22)),
            (18, descriptor(255, b"CD001", b"", 0)),
            (20, plain),
            (21, sub),
            (22, joliet),
            (33, vec![1; 100]),
        ]);
        let expected = [
            ("Read me, please.txt", 5),
            ("long name.l", 7),
            ("HIDDEN.EXE", 3),
            ("Müller.dll", 4),
            ("gone.bin", usize::MAX),
        ];
        assert_eq!(
            names(&disk),
            expected.map(|(name, len)| (name.to_string(), len))
        );

        for end in [0, 16 * SECTOR, 17 * SECTOR + 5, 20 * SECTOR + 40] {
            assert!(iso_files(&disk[..end]).is_err(), "{end}");
        }
        let udf = image(&[
            (16, descriptor(1, b"CD001", b"", 20)),
            (17, descriptor(0, b"BEA01", b"", 0)),
            (18, descriptor(0, b"NSR02", b"", 0)),
            (20, own(20)),
        ]);
        assert!(iso_files(&udf).unwrap_err().contains("UDF"));
    }

    #[test]
    fn finds_the_files_in_a_notebook() {
        let mark = b"\xE7\x16\xE3\xBD\x65\x26\x11\x45\xA4\xC4\x8D\x4D\x0B\x7A\x9E\xAC";
        let file = |content: &[u8], len: u64| {
            [mark.as_slice(), &len.to_le_bytes(), &[0; 12], content].concat()
        };
        let notebook = [
            b"pages".as_slice(),
            &file(b"first", 5),
            &file(b"", 0),
            &file(b"second", 6),
            b"more",
            &file(b"cut", 100),
        ]
        .concat();
        assert_eq!(
            onenote_files(&notebook),
            [b"first".as_slice(), b"second", b"cut"]
        );
    }
}
