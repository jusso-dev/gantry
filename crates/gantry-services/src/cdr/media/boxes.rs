//! The boxes that MP4, QuickTime, HEIF, and AVIF files are made of: a size, a name of four letters, and
//! a body, which can have more boxes in it.

/// More boxes than this in one place are not a recording.
const MOST: usize = 100_000;

pub(super) type Kind = [u8; 4];

#[derive(Debug, Clone, Copy)]
pub(super) struct Part<'a> {
    pub kind: Kind,
    pub body: &'a [u8],
    /// Where the box starts in the file, and where its body does.
    pub from: usize,
    pub at: usize,
}

/// The boxes in `data`, which starts at `at` in the file. Only a box of the file itself can say that it
/// goes on until the end.
pub(super) fn parts(data: &[u8], at: usize, is_file: bool) -> Result<Vec<Part<'_>>, String> {
    let mut found = Vec::new();
    let mut from = 0;
    while from < data.len() {
        let left = &data[from..];
        // QuickTime ends some lists with a zero.
        if left.len() < 8 {
            if !is_file && left.iter().all(|b| *b == 0) {
                break;
            }
            return Err("A box is cut short".to_string());
        }
        let kind = [left[4], left[5], left[6], left[7]];
        let (head, size) = match be32(left, 0).unwrap_or_default() {
            0 if is_file => (8, left.len()),
            1 => {
                let size = be64(left, 8).and_then(|size| usize::try_from(size).ok());
                (16, size.ok_or("A box is cut short")?)
            }
            size => (8, size as usize),
        };
        if size < head || size > left.len() {
            return Err(format!("The box '{}' has a wrong size", name(kind)));
        }
        found.push(Part {
            kind,
            body: &left[head..size],
            from: at + from,
            at: at + from + head,
        });
        if found.len() > MOST {
            return Err("There are too many boxes".to_string());
        }
        from += size;
    }
    Ok(found)
}

/// The only box of a kind, or none. Two of them could mean different things to different programs.
pub(super) fn one<'a>(parts: &[Part<'a>], kind: &Kind) -> Result<Option<Part<'a>>, String> {
    let mut of_kind = parts.iter().filter(|part| part.kind == *kind);
    let first = of_kind.next().copied();
    match of_kind.next() {
        Some(_) => Err(format!("There are two boxes '{}'", name(*kind))),
        None => Ok(first),
    }
}

pub(super) fn needed<'a>(parts: &[Part<'a>], kind: &Kind) -> Result<Part<'a>, String> {
    one(parts, kind)?.ok_or_else(|| format!("The box '{}' is missing", name(*kind)))
}

pub(super) fn name(kind: Kind) -> String {
    let letters = kind.iter().map(|b| match b {
        b' '..=b'~' => char::from(*b),
        _ => '?',
    });
    letters.collect()
}

pub(super) fn be16(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(data.get(at..at + 2)?.try_into().ok()?))
}

pub(super) fn be32(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

pub(super) fn be64(data: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_be_bytes(data.get(at..at + 8)?.try_into().ok()?))
}

/// Append a box to `out`.
pub(super) fn put(out: &mut Vec<u8>, kind: &Kind, body: &[u8]) {
    out.extend((body.len() as u32 + 8).to_be_bytes());
    out.extend(kind);
    out.extend(body);
}

/// The first `rows` entries of a table, whose number is behind a version and flags, and nothing after
/// them.
pub(super) fn table(body: &[u8], row: usize) -> Result<&[u8], String> {
    let rows = be32(body, 4).ok_or("A table is cut short")? as usize;
    let end = rows.checked_mul(row).and_then(|size| size.checked_add(8));
    end.and_then(|end| body.get(..end))
        .ok_or_else(|| "A table is cut short".to_string())
}
