//! The safetensors format: a list of tensors in JSON, and then their numbers. It cannot hold code.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{Read, Seek, SeekFrom, Write};

use serde::de::{Deserializer, MapAccess, Visitor};
use serde::{Deserialize, Serialize};

/// The format allows three times as much, but the lists of even the largest models take a few megabytes.
const MAX_HEADER: u64 = 32 << 20;
const METADATA: &str = "__metadata__";

/// The types of numbers, and how many bits one takes.
const DTYPES: &[(&str, u64)] = &[
    ("BOOL", 8),
    ("F4", 4),
    ("F6_E2M3", 6),
    ("F6_E3M2", 6),
    ("U8", 8),
    ("I8", 8),
    ("F8_E5M2", 8),
    ("F8_E4M3", 8),
    ("F8_E8M0", 8),
    ("F8_E4M3FNUZ", 8),
    ("F8_E5M2FNUZ", 8),
    ("I16", 16),
    ("U16", 16),
    ("F16", 16),
    ("BF16", 16),
    ("I32", 32),
    ("U32", 32),
    ("F32", 32),
    ("C64", 64),
    ("F64", 64),
    ("I64", 64),
    ("U64", 64),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub dtype: String,
    pub shape: Vec<u64>,
    /// How many bytes its numbers take.
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Header {
    /// In the order of their numbers.
    pub tensors: Vec<Entry>,
    pub metadata: BTreeMap<String, String>,
    /// Where the numbers start.
    pub data_at: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Info {
    dtype: String,
    shape: Vec<u64>,
    data_offsets: (u64, u64),
}

/// A JSON object with every key it has, also those that it has twice.
struct Entries(Vec<(String, serde_json::Value)>);

impl<'de> Deserialize<'de> for Entries {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct All;
        impl<'de> Visitor<'de> for All {
            type Value = Entries;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Entries, A::Error> {
                let mut entries = Vec::new();
                while let Some(entry) = map.next_entry()? {
                    entries.push(entry);
                }
                Ok(Entries(entries))
            }
        }
        deserializer.deserialize_map(All)
    }
}

/// The number of bytes that `shape` takes in `dtype`.
pub fn size_of(dtype: &str, shape: &[u64]) -> Option<u64> {
    let (_, bits) = DTYPES.iter().find(|(name, _)| *name == dtype)?;
    let count = shape
        .iter()
        .try_fold(1u64, |n, side| n.checked_mul(*side))?;
    let bits = count.checked_mul(*bits)?;
    (bits % 8 == 0).then_some(bits / 8)
}

/// Read the list of tensors, and check that it describes every byte of the file exactly once. The
/// standard asks for that, so that nothing else hides in the file.
pub fn read_header<R: Read + Seek>(file: &mut R) -> Result<Header, String> {
    let failed = |_| "The file ends before its list of tensors does".to_string();
    let length = file.seek(SeekFrom::End(0)).map_err(failed)?;
    file.seek(SeekFrom::Start(0)).map_err(failed)?;
    let mut size = [0; 8];
    file.read_exact(&mut size).map_err(failed)?;
    let size = u64::from_le_bytes(size);
    if size > MAX_HEADER || size + 8 > length {
        return Err("The list of tensors is larger than the file or than any model needs".into());
    }
    let mut json = vec![0; size as usize];
    file.read_exact(&mut json).map_err(failed)?;
    if json.first() != Some(&b'{') {
        return Err("The list of tensors does not start where it should".into());
    }
    let entries: Entries = serde_json::from_slice(&json)
        .map_err(|e| format!("The list of tensors cannot be read: {e}"))?;

    let mut header = Header {
        data_at: size + 8,
        ..Header::default()
    };
    let mut seen = std::collections::HashSet::new();
    let mut places = Vec::new();
    for (name, value) in entries.0 {
        if !seen.insert(name.clone()) {
            return Err(format!("'{name}' is in the list of tensors twice"));
        }
        if name == METADATA {
            header.metadata = serde_json::from_value(value)
                .map_err(|_| "The notes in the file are not text".to_string())?;
            continue;
        }
        let info: Info = serde_json::from_value(value)
            .map_err(|e| format!("The entry of '{name}' cannot be read: {e}"))?;
        let size = size_of(&info.dtype, &info.shape)
            .ok_or_else(|| format!("'{name}' has numbers of an unknown type or size"))?;
        let (start, end) = info.data_offsets;
        if end.checked_sub(start) != Some(size) {
            return Err(format!(
                "'{name}' does not have the size that its entry says"
            ));
        }
        places.push((
            start,
            end,
            Entry {
                name,
                dtype: info.dtype,
                shape: info.shape,
                size,
            },
        ));
    }
    places.sort_by(|a, b| (a.0, a.1, &a.2.name).cmp(&(b.0, b.1, &b.2.name)));
    let mut at = 0;
    for (start, end, entry) in places {
        if start != at {
            return Err(format!(
                "There is something in the file before '{}' that no entry describes",
                entry.name
            ));
        }
        at = end;
        header.tensors.push(entry);
    }
    if header.data_at + at != length {
        return Err("The file does not end where its last tensor does".into());
    }
    Ok(header)
}

/// Write the list of tensors. Their numbers have to follow in the same order.
pub fn write_header<W: Write>(
    to: &mut W,
    tensors: &[Entry],
    metadata: &BTreeMap<String, String>,
) -> std::io::Result<()> {
    let mut json = Vec::from(b"{");
    let mut put = |name: &str, value: Vec<u8>| -> std::io::Result<()> {
        if json.len() > 1 {
            json.push(b',');
        }
        serde_json::to_writer(&mut json, name)?;
        json.push(b':');
        json.extend(value);
        Ok(())
    };
    if !metadata.is_empty() {
        put(METADATA, serde_json::to_vec(metadata)?)?;
    }
    let mut at = 0;
    for tensor in tensors {
        let info = Info {
            dtype: tensor.dtype.clone(),
            shape: tensor.shape.clone(),
            data_offsets: (at, at + tensor.size),
        };
        at += tensor.size;
        put(&tensor.name, serde_json::to_vec(&info)?)?;
    }
    json.push(b'}');
    // Numbers can be used where they are in the file if they start at a multiple of their size.
    json.resize(json.len().next_multiple_of(8), b' ');
    to.write_all(&(json.len() as u64).to_le_bytes())?;
    to.write_all(&json)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn file(json: &str, data: usize) -> Vec<u8> {
        let mut out = (json.len() as u64).to_le_bytes().to_vec();
        out.extend(json.as_bytes());
        out.extend(vec![7; data]);
        out
    }

    #[test]
    fn a_file_is_read_and_written_the_same() {
        let json = r#"{"__metadata__":{"format":"pt"},"b":{"dtype":"F32","shape":[2,1],"data_offsets":[0,8]},"a":{"dtype":"U8","shape":[3],"data_offsets":[8,11]}}"#;
        let json = format!("{json:<144}");
        let bytes = file(&json, 11);
        let header = read_header(&mut Cursor::new(&bytes)).unwrap();
        assert_eq!(header.tensors.len(), 2);
        assert_eq!(header.metadata["format"], "pt");
        let mut again = Vec::new();
        write_header(&mut again, &header.tensors, &header.metadata).unwrap();
        assert_eq!(again, bytes[..bytes.len() - 11]);
    }

    #[test]
    fn nothing_else_fits_into_a_file() {
        let one = r#""a":{"dtype":"U8","shape":[3],"data_offsets":[0,3]}"#;
        assert!(read_header(&mut Cursor::new(file(&format!("{{{one}}}"), 3))).is_ok());
        for (json, data) in [
            (format!("{{{one}}}"), 4),
            (format!("{{{one}}}"), 2),
            (format!("{{{one},{one}}}"), 3),
            (format!(" {{{one}}}"), 3),
            (format!("{{{one}}}x"), 3),
            (format!("{{{one},\"note\":\"x\"}}"), 3),
            (format!("{{{}}}", one.replace("[0,3]", "[1,4]")), 4),
            (format!("{{{}}}", one.replace("[0,3]", "[0,4]")), 4),
            (format!("{{{}}}", one.replace("\"U8\"", "\"X8\"")), 3),
            (format!("{{{}}}", one.replace("[3]", "[3],\"x\":1")), 3),
            (
                format!("{{{}}}", one.replace("[3]", "[4294967296,4294967296,3]")),
                3,
            ),
            ("{\"__metadata__\":{\"a\":1}}".to_string(), 0),
        ] {
            assert!(
                read_header(&mut Cursor::new(file(&json, data))).is_err(),
                "{json}"
            );
        }
        let mut lies = file("{}", 0);
        lies[..8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(read_header(&mut Cursor::new(lies)).is_err());
    }
}
