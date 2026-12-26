//! Writes HEIC and AVIF pictures again. The new file has the picture that is shown, and the tiles that
//! it is made of. The place and time in the Exif data, other pictures such as a small one from before
//! the last change, and depth maps do not get through.

use std::collections::{BTreeMap, BTreeSet};

use super::boxes::{be16, be32, name, needed, one, parts, put, Kind, Part};
use super::mp4::brands;
use super::units::Units;
use super::{Found, Rules};

/// A picture of 200 megapixels has about 800 tiles.
const MOST_ITEMS: usize = 10_000;
const MOST_PARTS: usize = 100_000;
const XMP: &[u8] = b"application/rdf+xml\0";

const BRANDS: [&[u8; 4]; 10] = [
    b"heic", b"heix", b"heim", b"heis", b"mif1", b"mif2", b"miaf", b"avif", b"MA1A", b"MA1B",
];

#[derive(Default)]
struct Item {
    kind: Kind,
    /// Where its data is: in the file, or in a box of the index.
    is_in_index: bool,
    pieces: Vec<(u64, u64)>,
    /// Numbers of its properties, from one, and whether a program has to know each.
    properties: Vec<(usize, bool)>,
    made_of: Vec<u32>,
    /// The pictures that it has notes on, and whether those are in a form that is known.
    notes_on: Vec<u32>,
    is_xmp: bool,
}

/// Numbers one after another.
struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn number(&mut self, bytes: usize) -> Result<u64, String> {
        let (head, rest) = self
            .0
            .split_at_checked(bytes)
            .ok_or("The index is cut short")?;
        self.0 = rest;
        Ok(head.iter().fold(0, |n, b| n << 8 | u64::from(*b)))
    }
}

pub(super) fn clean(
    file: &[u8],
    rules: Rules,
    found: &mut Found,
) -> Result<Option<Vec<u8>>, String> {
    let top = parts(file, 0, true)?;
    let meta = needed(&top, b"meta")?;
    let meta = parts(meta.body.get(4..).unwrap_or_default(), meta.at + 4, false)?;
    let pitm = needed(&meta, b"pitm")?.body;
    let shown = match pitm.first() {
        Some(0) => be16(pitm, 4).map(u32::from),
        _ => be32(pitm, 4),
    };
    let shown = shown.ok_or("The index does not say which picture is shown")?;
    let mut items = kinds(needed(&meta, b"iinf")?, found)?;
    if found.cannot.is_some() {
        return Ok(None);
    }
    pieces_of(needed(&meta, b"iloc")?.body, &mut items)?;
    if let Some(iref) = one(&meta, b"iref")? {
        references(iref, &mut items)?;
    }
    let iprp = needed(&meta, b"iprp")?;
    let iprp = parts(iprp.body, iprp.at, false)?;
    for part in iprp.iter().filter(|part| part.kind == *b"ipma") {
        associations(part.body, &mut items)?;
    }
    let ipco = needed(&iprp, b"ipco")?;
    let properties = parts(ipco.body, ipco.at, false)?;

    // The picture that is shown, and what it is made of.
    let mut kept: BTreeSet<u32> = BTreeSet::new();
    let mut waiting = vec![shown];
    while let Some(id) = waiting.pop() {
        let item = items
            .get(&id)
            .ok_or("The index names a picture that is not there")?;
        if !matches!(
            &item.kind,
            b"hvc1" | b"hev1" | b"av01" | b"avc1" | b"jpeg" | b"grid" | b"iden" | b"iovl"
        ) {
            found.cannot = Some(format!(
                "Gantry does not know the format '{}'",
                name(item.kind)
            ));
            return Ok(None);
        }
        if kept.insert(id) {
            waiting.extend(&item.made_of);
        }
    }
    if rules.keeps_notes {
        let is_on_kept = |item: &Item| item.notes_on.iter().any(|id| kept.contains(id));
        let notes = items.iter().filter(|(_, item)| {
            (item.kind == *b"Exif" || item.kind == *b"mime" && item.is_xmp) && is_on_kept(item)
        });
        let notes: Vec<u32> = notes.map(|(id, _)| *id).collect();
        kept.extend(notes);
    }
    let (mut notes, mut others) = (0, 0);
    for (_, item) in items.iter().filter(|(id, _)| !kept.contains(id)) {
        match &item.kind {
            b"Exif" | b"mime" | b"uri " => notes += 1,
            _ => others += 1,
        }
    }
    if notes > 0 {
        found.look_in(file);
        found.notes.insert("the notes of the camera".to_string());
    }
    if others > 0 {
        found.tracks.push(format!(
            "{others} other pictures, such as small ones or depth maps"
        ));
    }

    let is_cropped = |(n, _): &(usize, bool)| {
        n.checked_sub(1)
            .and_then(|n| properties.get(n))
            .is_some_and(|part| part.kind == *b"clap")
    };
    found.is_cropped = items[&shown].properties.iter().any(is_cropped);

    // Properties are numbered by their order, so what is left gets new numbers.
    let mut numbers: BTreeMap<usize, usize> = BTreeMap::new();
    let mut written = Vec::new();
    for (at, part) in properties.iter().enumerate() {
        let is_used = kept
            .iter()
            .any(|id| items[id].properties.iter().any(|(n, _)| *n == at + 1));
        if is_used {
            if let Some(body) = property(part)? {
                put(&mut written, &part.kind, &body);
                numbers.insert(at + 1, numbers.len() + 1);
            }
        }
    }
    let units = |item: &Item| {
        let settings = item.properties.iter().find_map(|(n, _)| {
            let part = properties.get(n.checked_sub(1)?)?;
            Units::of(&part.kind, part.body)
        });
        match &item.kind {
            b"hvc1" | b"hev1" | b"avc1" => settings
                .map(Some)
                .ok_or("The settings of a picture are missing"),
            _ => Ok(None),
        }
    };

    let index = one(&meta, b"idat")?.map_or(&[][..], |part| part.body);
    let media: Vec<(usize, usize)> = top
        .iter()
        .filter(|part| part.kind == *b"mdat")
        .map(|part| (part.at, part.at + part.body.len()))
        .collect();
    let (mut data, mut sizes, mut used) = (Vec::new(), BTreeMap::new(), 0);
    for id in &kept {
        let item = &items[id];
        let mut whole = Vec::new();
        for (from, size) in &item.pieces {
            let range = usize::try_from(*from).ok().zip(usize::try_from(*size).ok());
            let range = range.and_then(|(from, size)| Some(from..from.checked_add(size)?));
            let range = range.ok_or("The index points outside the file")?;
            let is_there = item.is_in_index
                || media
                    .iter()
                    .any(|(start, end)| *start <= range.start && range.end <= *end);
            let source = if item.is_in_index { index } else { file };
            let piece = source.get(range).filter(|_| is_there);
            let piece =
                piece.ok_or("The index points to something that is not part of the picture")?;
            whole.extend(piece);
            used += if item.is_in_index { 0 } else { piece.len() };
            if whole.len() > file.len() {
                return Err("The index names the same data again and again".to_string());
            }
        }
        let start = data.len();
        match units(item)? {
            Some(units) => found.hidden += units.copy(&whole, &mut data)?,
            None => data.extend(whole),
        }
        sizes.insert(*id, (start, data.len() - start));
        if data.len() > file.len() {
            return Err("The index names the same data again and again".to_string());
        }
    }
    let all: usize = media.iter().map(|(start, end)| end - start).sum();
    let others = items
        .iter()
        .filter(|(id, item)| !kept.contains(id) && !item.is_in_index);
    let others = others.flat_map(|(_, item)| item.pieces.iter().map(|(_, size)| *size as usize));
    let others = others.fold(0, usize::saturating_add);
    found.unused += all.saturating_sub(used).saturating_sub(others);

    let usual = if items[&shown].kind == *b"av01" {
        b"avif"
    } else {
        b"heic"
    };
    let ftyp = brands(&top, &BRANDS, usual)?;
    let head = |start: usize| -> Vec<u8> {
        let mut meta = vec![0; 4];
        put(
            &mut meta,
            b"hdlr",
            &[&[0; 8], b"pict".as_slice(), &[0; 13]].concat(),
        );
        put(
            &mut meta,
            b"pitm",
            &[&[1, 0, 0, 0], shown.to_be_bytes().as_slice()].concat(),
        );
        put(&mut meta, b"iloc", &new_places(&sizes, start));
        put(&mut meta, b"iinf", &new_kinds(&kept, &items));
        let references = new_references(&kept, &items);
        if references.len() > 4 {
            put(&mut meta, b"iref", &references);
        }
        let mut iprp = Vec::new();
        put(&mut iprp, b"ipco", &written);
        put(
            &mut iprp,
            b"ipma",
            &new_associations(&kept, &items, &numbers),
        );
        put(&mut meta, b"iprp", &iprp);
        meta
    };
    let start = 8 + ftyp.len() + 8 + head(0).len() + 8;
    if start + data.len() > u32::MAX as usize {
        return Err("The picture is too large".to_string());
    }
    let mut out = Vec::with_capacity(start + data.len());
    put(&mut out, b"ftyp", &ftyp);
    put(&mut out, b"meta", &head(start));
    put(&mut out, b"mdat", &data);
    Ok(Some(out))
}

/// Where the data of the pictures is.
pub(super) fn places(file: &[u8]) -> Result<Vec<(usize, usize)>, String> {
    let top = parts(file, 0, true)?;
    let meta = needed(&top, b"meta")?;
    let meta = parts(meta.body.get(4..).unwrap_or_default(), meta.at + 4, false)?;
    let mut items = kinds(needed(&meta, b"iinf")?, &mut Found::default())?;
    pieces_of(needed(&meta, b"iloc")?.body, &mut items)?;
    let is_picture = |item: &&Item| {
        matches!(&item.kind, b"hvc1" | b"hev1" | b"av01" | b"avc1" | b"jpeg") && !item.is_in_index
    };
    let pieces = items
        .values()
        .filter(is_picture)
        .flat_map(|item| &item.pieces);
    let place = |(at, size): &(u64, u64)| (*at as usize, at.saturating_add(*size) as usize);
    Ok(pieces.map(place).collect())
}

/// The items and what each is.
fn kinds(iinf: Part, found: &mut Found) -> Result<BTreeMap<u32, Item>, String> {
    let head = if iinf.body.first() == Some(&0) { 6 } else { 8 };
    let entries = parts(
        iinf.body.get(head..).unwrap_or_default(),
        iinf.at + head,
        false,
    )?;
    if entries.len() > MOST_ITEMS {
        return Err("There are too many pictures".to_string());
    }
    let mut items = BTreeMap::new();
    for entry in entries.iter().filter(|entry| entry.kind == *b"infe") {
        let mut reader = Reader(entry.body);
        let version = reader.number(1)?;
        reader.number(3)?;
        let id = match version {
            2 => reader.number(2)?,
            3 => reader.number(4)?,
            _ => return Err("An entry of the index has an old form".to_string()),
        } as u32;
        if reader.number(2)? != 0 {
            found.cannot = Some("The picture is encrypted".to_string());
        }
        let kind = (reader.number(4)? as u32).to_be_bytes();
        // An empty name, and what kind of text it is.
        let is_xmp = reader.0.windows(XMP.len()).any(|part| part == XMP);
        let item = Item {
            kind,
            is_xmp,
            ..Item::default()
        };
        let is_new = items.insert(id, item).is_none();
        if !is_new {
            return Err("Two pictures have the same number".to_string());
        }
    }
    Ok(items)
}

/// Where the data of each item is.
fn pieces_of(iloc: &[u8], items: &mut BTreeMap<u32, Item>) -> Result<(), String> {
    let mut reader = Reader(iloc);
    let version = reader.number(1)?;
    reader.number(3)?;
    let sizes = [reader.number(1)?, reader.number(1)?];
    let [offset, length, base, number] =
        [sizes[0] >> 4, sizes[0] & 15, sizes[1] >> 4, sizes[1] & 15].map(|size| size as usize);
    if [offset, length, base, number]
        .iter()
        .any(|size| !matches!(size, 0 | 4 | 8))
        || version > 2
    {
        return Err("The index has an unusual form".to_string());
    }
    let id_size = if version < 2 { 2 } else { 4 };
    let mut total = 0;
    for _ in 0..reader.number(id_size)? {
        let id = reader.number(id_size)? as u32;
        let method = if version > 0 {
            reader.number(2)? & 15
        } else {
            0
        };
        let elsewhere = reader.number(2)?;
        let from = reader.number(base)?;
        let count = reader.number(2)?;
        total += count as usize;
        if total > MOST_PARTS {
            return Err("There are too many pieces".to_string());
        }
        let mut pieces = Vec::new();
        for _ in 0..count {
            if version > 0 {
                reader.number(number)?;
            }
            let at = from.checked_add(reader.number(offset)?);
            pieces.push((
                at.ok_or("The index points outside the file")?,
                reader.number(length)?,
            ));
        }
        if let Some(item) = items.get_mut(&id) {
            if elsewhere != 0 || method > 1 {
                return Err("The data of a picture is somewhere else".to_string());
            }
            item.is_in_index = method == 1;
            item.pieces = pieces;
        }
    }
    Ok(())
}

/// Which items are made of which others, and which have notes on which.
fn references(iref: Part, items: &mut BTreeMap<u32, Item>) -> Result<(), String> {
    let size = if iref.body.first() == Some(&0) { 2 } else { 4 };
    let entries = parts(iref.body.get(4..).unwrap_or_default(), iref.at + 4, false)?;
    for entry in &entries {
        if !matches!(&entry.kind, b"dimg" | b"cdsc") {
            continue;
        }
        let mut reader = Reader(entry.body);
        let from = reader.number(size)? as u32;
        let mut others = Vec::new();
        for _ in 0..reader.number(2)? {
            others.push(reader.number(size)? as u32);
        }
        let Some(item) = items.get_mut(&from) else {
            continue;
        };
        if entry.kind == *b"cdsc" {
            item.notes_on = others;
        } else if item.made_of.is_empty() {
            item.made_of = others;
        } else {
            return Err("A picture is made of two sets of tiles".to_string());
        }
    }
    Ok(())
}

fn associations(ipma: &[u8], items: &mut BTreeMap<u32, Item>) -> Result<(), String> {
    let mut reader = Reader(ipma);
    let version = reader.number(1)?;
    let size = if reader.number(3)? & 1 == 1 { 2 } else { 1 };
    for _ in 0..reader.number(4)? {
        let id = reader.number(if version == 0 { 2 } else { 4 })? as u32;
        let mut properties = Vec::new();
        for _ in 0..reader.number(1)? {
            let value = reader.number(size)?;
            let top = 1 << (size * 8 - 1);
            properties.push(((value & (top - 1)) as usize, value & top != 0));
        }
        if let Some(item) = items.get_mut(&id) {
            item.properties.extend(properties);
        }
    }
    Ok(())
}

/// A property as it is written again, or `None` if no program needs it to show the picture.
fn property(part: &Part) -> Result<Option<Vec<u8>>, String> {
    let exact = |size: usize| match part.body.get(..size) {
        Some(body) => Ok(Some(body.to_vec())),
        None => Err(format!("The property '{}' is cut short", name(part.kind))),
    };
    match &part.kind {
        b"hvcC" | b"avcC" => {
            let settings =
                Units::of(&part.kind, part.body).and_then(|u| u.clean_settings(part.body));
            settings
                .map(Some)
                .ok_or_else(|| "The settings of a picture are damaged".to_string())
        }
        b"av1C" => Ok(Some(part.body.to_vec())),
        b"ispe" => exact(12),
        b"pixi" => exact(5 + usize::from(*part.body.get(4).unwrap_or(&0))),
        b"irot" | b"imir" => exact(1),
        b"clap" => exact(32),
        b"pasp" => exact(8),
        b"clli" => exact(4),
        b"mdcv" => exact(24),
        b"colr" => Ok(colours(part.body)),
        _ => Ok(None),
    }
}

/// Colours as numbers. A profile is a file of its own, so it is replaced: by the numbers for the
/// colours of phones if it is one of those, and otherwise by none, which stands for the usual ones.
fn colours(body: &[u8]) -> Option<Vec<u8>> {
    if body.starts_with(b"nclx") {
        return body.get(..11).map(<[u8]>::to_vec);
    }
    let name: Vec<u8> = b"Display P3".iter().flat_map(|b| [0, *b]).collect();
    let is_p3 = [b"Display P3".as_slice(), &name[1..]]
        .iter()
        .any(|name| body.windows(name.len()).any(|part| part == *name));
    is_p3.then(|| [b"nclx".as_slice(), &[0, 12, 0, 13, 0, 6, 0x80]].concat())
}

fn new_places(sizes: &BTreeMap<u32, (usize, usize)>, start: usize) -> Vec<u8> {
    // Version 2 has room for all numbers of items. Places and lengths have four bytes each.
    let mut out = vec![2, 0, 0, 0, 0x44, 0];
    out.extend((sizes.len() as u32).to_be_bytes());
    for (id, (at, size)) in sizes {
        out.extend(id.to_be_bytes());
        out.extend([0, 0, 0, 0, 0, 1]);
        out.extend(((start + at) as u32).to_be_bytes());
        out.extend((*size as u32).to_be_bytes());
    }
    out
}

fn new_kinds(kept: &BTreeSet<u32>, items: &BTreeMap<u32, Item>) -> Vec<u8> {
    let mut out = vec![1, 0, 0, 0];
    out.extend((kept.len() as u32).to_be_bytes());
    for id in kept {
        let is_part = kept.iter().any(|other| items[other].made_of.contains(id));
        // Programs do not offer the tiles as pictures of their own.
        let mut entry = vec![3, 0, 0, u8::from(is_part)];
        entry.extend(id.to_be_bytes());
        entry.extend([0, 0]);
        entry.extend(items[id].kind);
        entry.push(0);
        if items[id].kind == *b"mime" {
            entry.extend(XMP);
        }
        put(&mut out, b"infe", &entry);
    }
    out
}

fn new_references(kept: &BTreeSet<u32>, items: &BTreeMap<u32, Item>) -> Vec<u8> {
    let mut out = vec![1, 0, 0, 0];
    for id in kept {
        for (kind, others) in [
            (b"dimg", &items[id].made_of),
            (b"cdsc", &items[id].notes_on),
        ] {
            let others: Vec<&u32> = others.iter().filter(|id| kept.contains(id)).collect();
            if !others.is_empty() {
                let mut entry = id.to_be_bytes().to_vec();
                entry.extend((others.len() as u16).to_be_bytes());
                entry.extend(others.iter().flat_map(|part| part.to_be_bytes()));
                put(&mut out, kind, &entry);
            }
        }
    }
    out
}

fn new_associations(
    kept: &BTreeSet<u32>,
    items: &BTreeMap<u32, Item>,
    numbers: &BTreeMap<usize, usize>,
) -> Vec<u8> {
    let mut out = vec![1, 0, 0, 1];
    out.extend((kept.len() as u32).to_be_bytes());
    for id in kept {
        let used = items[id].properties.iter();
        let used = used.filter_map(|(old, must)| Some((*numbers.get(old)?, *must)));
        let used: Vec<(usize, bool)> = used.take(255).collect();
        out.extend(id.to_be_bytes());
        out.push(used.len() as u8);
        for (number, must) in used {
            out.extend((number as u16 | u16::from(must) << 15).to_be_bytes());
        }
    }
    out
}
