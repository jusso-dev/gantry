//! Writes MP4 and QuickTime files again. The new file has the video and the sound, and the tables that
//! say where each picture and sound is. Everything else is only copied if it is known and needed, so
//! what no table names does not get through.

use super::boxes::{be16, be32, be64, name, needed, one, parts, put, table, Kind, Part};
use super::units::Units;
use super::{fragments, Found, Rules};

/// More than this is not a recording that fits into the largest file that Gantry takes.
const MOST_SAMPLES: usize = 20_000_000;
const MOST_TRACKS: usize = 100;
/// The settings of a decoder are short.
const LONGEST_SETTINGS: usize = 16 * 1024;

/// What a file can say it is. Players look at the first, and at whether they know one of the others.
const BRANDS: [&[u8; 4]; 34] = [
    b"isom", b"iso2", b"iso3", b"iso4", b"iso5", b"iso6", b"iso7", b"iso8", b"iso9", b"mp41",
    b"mp42", b"avc1", b"hvc1", b"av01", b"qt  ", b"M4V ", b"M4VH", b"M4VP", b"M4A ", b"M4B ",
    b"dby1", b"mmp4", b"3gp4", b"3gp5", b"3gp6", b"3gp7", b"3gp8", b"3gp9", b"3ge6", b"3ge7",
    b"3gg6", b"3gs7", b"3g2a", b"3g2b",
];

pub(super) fn brands(
    file: &[Part],
    known: &[&[u8; 4]],
    usual: &[u8; 4],
) -> Result<Vec<u8>, String> {
    let kind = one(file, b"ftyp")?;
    let is_known = |brand: &&[u8]| known.iter().any(|k| k.as_slice() == *brand);
    let body = kind.map_or(&[][..], |part| part.body);
    let major = body.get(..4).filter(is_known).unwrap_or(usual);
    let mut out = major.to_vec();
    out.extend([0; 4]);
    let (others, _) = body.get(8..).unwrap_or_default().as_chunks::<4>();
    let others = others.iter().map(<[u8; 4]>::as_slice);
    let mut others: Vec<&[u8]> = others.filter(is_known).collect();
    if !others.contains(&major) {
        others.insert(0, major);
    }
    others.dedup();
    out.extend(others.concat());
    Ok(out)
}

/// The size of each sample.
enum Sizes {
    /// All have the same. Sound without compression can have millions of them.
    Same {
        size: u32,
        samples: usize,
    },
    Each(Vec<u32>),
}

impl Sizes {
    fn read(stbl: &[Part]) -> Result<Self, String> {
        let cut = || "The table of sizes is cut short".to_string();
        if let Some(part) = one(stbl, b"stz2")? {
            let bits = part.body.get(7).ok_or_else(cut)?;
            let samples = be32(part.body, 8).ok_or_else(cut)? as usize;
            let rows = &part.body[12..];
            let at = |n: usize| match bits {
                4 => rows
                    .get(n / 2)
                    .map(|b| u32::from(if n.is_multiple_of(2) { b >> 4 } else { b & 15 })),
                8 => rows.get(n).map(|b| u32::from(*b)),
                16 => be16(rows, n * 2).map(u32::from),
                _ => None,
            };
            if samples > MOST_SAMPLES {
                return Err("There are too many samples".to_string());
            }
            let sizes: Option<Vec<u32>> = (0..samples).map(at).collect();
            return sizes.map(Self::Each).ok_or_else(cut);
        }
        let body = needed(stbl, b"stsz")?.body;
        let size = be32(body, 4).ok_or_else(cut)?;
        let samples = be32(body, 8).ok_or_else(cut)? as usize;
        if samples > MOST_SAMPLES && size != 0 || size == 0 && samples > body.len() / 4 {
            return Err("There are too many samples".to_string());
        }
        if size != 0 {
            return Ok(Self::Same { size, samples });
        }
        let sizes: Option<Vec<u32>> = (0..samples).map(|n| be32(body, 12 + n * 4)).collect();
        sizes.map(Self::Each).ok_or_else(cut)
    }

    fn samples(&self) -> usize {
        match self {
            Self::Same { samples, .. } => *samples,
            Self::Each(sizes) => sizes.len(),
        }
    }

    fn write(&self) -> Vec<u8> {
        let mut out = vec![0; 4];
        match self {
            Self::Same { size, samples } => {
                out.extend(size.to_be_bytes());
                out.extend((*samples as u32).to_be_bytes());
            }
            Self::Each(sizes) => {
                out.extend([0; 4]);
                out.extend((sizes.len() as u32).to_be_bytes());
                out.extend(sizes.iter().flat_map(|size| size.to_be_bytes()));
            }
        }
        out
    }
}

/// Samples that follow each other in the file.
struct Chunk {
    at: u64,
    /// The first of them, and how many there are.
    first: usize,
    samples: usize,
    entry: usize,
}

/// What a sample entry says about the samples.
#[derive(Default, Clone, Copy)]
struct Entry {
    units: Option<Units>,
    /// Bytes and samples of a packet, for sound of old QuickTime files whose table of sizes counts in
    /// something else.
    packet: Option<(u32, u32)>,
}

struct Track<'a> {
    handler: Kind,
    trak: Vec<Part<'a>>,
    mdia: Vec<Part<'a>>,
    minf: Vec<Part<'a>>,
    stbl: Vec<Part<'a>>,
    chunks: Vec<Chunk>,
    sizes: Sizes,
    entries: Vec<Entry>,
    /// The entries as they are written.
    stsd: Vec<u8>,
}

/// The cleaned file. `None` if it is of a kind that cannot be cleaned, which `found` then explains.
pub(super) fn clean(
    file: &[u8],
    rules: Rules,
    found: &mut Found,
    is_late: &dyn Fn() -> bool,
) -> Result<Option<Vec<u8>>, String> {
    let top = parts(file, 0, true)?;
    let mut moov = parts_of(needed(&top, b"moov")?)?;
    let has = |all: &[Part], kind: &Kind| all.iter().any(|part| part.kind == *kind);
    let joined;
    if has(&moov, b"mvex") {
        joined = fragments::join(&top, &moov)?;
        moov = parts(&joined, 0, false)?;
    }
    if has(&moov, b"cmov") {
        found.cannot = Some("The index of the recording is compressed".to_string());
        return Ok(None);
    }
    let ftyp = brands(
        &top,
        &BRANDS,
        if has(&top, b"ftyp") { b"isom" } else { b"qt  " },
    )?;
    let is_quicktime = ftyp.starts_with(b"qt  ");

    found.look_for_notes(&top, &moov);
    let mut tracks = Vec::new();
    // The data of tracks that are left out for what they are.
    let mut left_out: Vec<(usize, usize)> = Vec::new();
    let clock = needed(&moov, b"mvhd")?.body;
    let clock = clock_of(clock).ok_or("The recording has no clock")?;
    for trak in moov.iter().filter(|part| part.kind == *b"trak") {
        if tracks.len() == MOST_TRACKS {
            return Err("There are too many tracks".to_string());
        }
        let trak = parts_of(*trak)?;
        found.look_for_notes(&trak, &[]);
        let mdia = parts_of(needed(&trak, b"mdia")?)?;
        let handler = needed(&mdia, b"hdlr")?.body.get(8..12);
        let handler: Kind = handler
            .and_then(|h| h.try_into().ok())
            .ok_or("A track has no kind")?;
        if !matches!(&handler, b"vide" | b"soun") {
            found.tracks.push(what_track(handler));
            if !rules.keeps_tracks {
                left_out.extend(places_of(&mdia).unwrap_or_default());
                continue;
            }
        }
        let minf = parts_of(needed(&mdia, b"minf")?)?;
        if let Some(place) = outside(&minf)? {
            found.outside.push(place);
            continue;
        }
        let stbl = parts_of(needed(&minf, b"stbl")?)?;
        let stsd = needed(&stbl, b"stsd")?;
        let Some((stsd, entries)) = sample_entries(stsd, handler, is_quicktime, found)? else {
            return Ok(None);
        };
        let sizes = Sizes::read(&stbl)?;
        let chunks = chunks(&stbl, sizes.samples(), entries.len())?;
        found.cut = found.cut.max(cut_away(&trak, &mdia, clock)?);
        tracks.push(Track {
            handler,
            trak,
            mdia,
            minf,
            stbl,
            chunks,
            sizes,
            entries,
            stsd,
        });
    }
    if !tracks
        .iter()
        .any(|track| matches!(&track.handler, b"vide" | b"soun"))
    {
        found.cannot = Some("There is no video or sound in it".to_string());
        return Ok(None);
    }

    let media: Vec<(usize, usize)> = top
        .iter()
        .filter(|part| part.kind == *b"mdat")
        .map(|part| (part.at, part.at + part.body.len()))
        .collect();
    let (body, places) = copy_samples(file, &media, &mut tracks, left_out, found, is_late)?;

    // The index has the same size wherever the samples are, so it can be written before it is known.
    let index = |start: usize| -> Result<Vec<u8>, String> {
        let mut all = Vec::new();
        put(
            &mut all,
            b"mvhd",
            &movie_header(needed(&moov, b"mvhd")?.body, rules)?,
        );
        for (track, places) in tracks.iter().zip(&places) {
            put(&mut all, b"trak", &track.write(places, start, rules)?);
        }
        if rules.keeps_notes {
            for part in moov.iter().filter(|p| matches!(&p.kind, b"udta" | b"meta")) {
                put(&mut all, &part.kind, part.body);
            }
        }
        Ok(all)
    };
    let start = 8 + ftyp.len() + 8 + index(0)?.len() + 8;
    if start + body.len() > u32::MAX as usize {
        return Err("The recording is too large".to_string());
    }
    let mut out = Vec::with_capacity(start + body.len());
    put(&mut out, b"ftyp", &ftyp);
    put(&mut out, b"moov", &index(start)?);
    put(&mut out, b"mdat", &body);
    Ok(Some(out))
}

/// Where the samples of video and sound are.
pub(super) fn places(file: &[u8]) -> Result<Vec<(usize, usize)>, String> {
    let top = parts(file, 0, true)?;
    let mut moov = parts_of(needed(&top, b"moov")?)?;
    let joined;
    if moov.iter().any(|part| part.kind == *b"mvex") {
        joined = fragments::join(&top, &moov)?;
        moov = parts(&joined, 0, false)?;
    }
    let mut found = Vec::new();
    for trak in moov.iter().filter(|part| part.kind == *b"trak") {
        let mdia = parts_of(needed(&parts_of(*trak)?, b"mdia")?)?;
        let handler = needed(&mdia, b"hdlr")?.body.get(8..12);
        if matches!(handler, Some(b"vide" | b"soun")) {
            found.extend(places_of(&mdia)?);
        }
    }
    Ok(found)
}

fn parts_of(part: Part<'_>) -> Result<Vec<Part<'_>>, String> {
    parts(part.body, part.at, false)
}

fn what_track(handler: Kind) -> String {
    match &handler {
        b"text" | b"sbtl" | b"subt" | b"clcp" => "subtitles or chapters".to_string(),
        b"tmcd" => "a time code".to_string(),
        b"meta" => "notes for each moment, such as places".to_string(),
        b"hint" => "hints for a server".to_string(),
        other => format!("a track of the kind '{}'", name(*other)),
    }
}

/// Where the samples of a track are, if they are not in the file itself.
fn outside(minf: &[Part]) -> Result<Option<String>, String> {
    let Some(dinf) = one(minf, b"dinf")? else {
        return Ok(None);
    };
    let Some(dref) = one(&parts_of(dinf)?, b"dref")? else {
        return Ok(None);
    };
    let entries = parts(dref.body.get(8..).unwrap_or_default(), dref.at + 8, false)?;
    for entry in entries {
        let is_here = entry.body.get(3).is_some_and(|flags| flags & 1 == 1);
        if !is_here {
            let place = String::from_utf8_lossy(entry.body.get(4..).unwrap_or_default());
            let place: String = place
                .chars()
                .filter(|c| !c.is_control())
                .take(200)
                .collect();
            return Ok(Some(place));
        }
    }
    Ok(None)
}

/// The runs of samples in the file, from the tables that describe them.
fn chunks(stbl: &[Part], samples: usize, entries: usize) -> Result<Vec<Chunk>, String> {
    let wrong = || "The index does not fit the recording".to_string();
    let places: Vec<u64> = match one(stbl, b"co64")? {
        Some(part) => {
            let (rows, _) = table(part.body, 8)?[8..].as_chunks::<8>();
            rows.iter().map(|row| u64::from_be_bytes(*row)).collect()
        }
        None => {
            let (rows, _) = table(needed(stbl, b"stco")?.body, 4)?[8..].as_chunks::<4>();
            rows.iter()
                .map(|row| u32::from_be_bytes(*row).into())
                .collect()
        }
    };
    let runs = &table(needed(stbl, b"stsc")?.body, 12)?[8..];
    let run = |n: usize| {
        let row = runs.get(n * 12..n * 12 + 12)?;
        Some((
            be32(row, 0)? as usize,
            be32(row, 4)? as usize,
            be32(row, 8)? as usize,
        ))
    };
    let (mut all, mut next, mut at) = (Vec::with_capacity(places.len()), 0, 0);
    if run(0).is_some_and(|(first, ..)| first != 1) {
        return Err(wrong());
    }
    for (number, place) in places.into_iter().enumerate() {
        if run(at + 1).is_some_and(|(first, ..)| first == number + 1) {
            at += 1;
        }
        let (first, count, entry) = run(at).ok_or_else(wrong)?;
        if first > number + 1 || entry == 0 || entry > entries || count > samples - next {
            return Err(wrong());
        }
        all.push(Chunk {
            at: place,
            first: next,
            samples: count,
            entry: entry - 1,
        });
        next += count;
    }
    match next == samples {
        true => Ok(all),
        false => Err(wrong()),
    }
}

/// Copy the samples of all tracks in the order in which the file has them. Returns them, and where each
/// chunk of each track starts.
fn copy_samples(
    file: &[u8],
    media: &[(usize, usize)],
    tracks: &mut [Track],
    mut used: Vec<(usize, usize)>,
    found: &mut Found,
    is_late: &dyn Fn() -> bool,
) -> Result<(Vec<u8>, Vec<Vec<u32>>), String> {
    let mut order: Vec<(u64, usize, usize)> = Vec::new();
    for (t, track) in tracks.iter().enumerate() {
        order.extend(
            track
                .chunks
                .iter()
                .enumerate()
                .map(|(c, chunk)| (chunk.at, t, c)),
        );
    }
    order.sort_unstable();
    let mut places: Vec<Vec<u32>> = tracks.iter().map(|t| vec![0; t.chunks.len()]).collect();
    let mut body = Vec::new();
    let mut done = 0usize;
    for (n, (at, t, c)) in order.into_iter().enumerate() {
        if n % 1024 == 0 && is_late() {
            return Err("Cleaning the recording took too long".to_string());
        }
        places[t][c] = u32::try_from(body.len()).map_err(|_| "The recording is too large")?;
        let track = &mut tracks[t];
        let chunk = &track.chunks[c];
        let entry = track.entries[chunk.entry];
        let size: usize = match (&track.sizes, entry.packet) {
            (Sizes::Same { size: 1, .. }, Some((bytes, samples))) => {
                chunk.samples / samples.max(1) as usize * bytes as usize
            }
            (Sizes::Same { size, .. }, _) => chunk.samples.saturating_mul(*size as usize),
            (Sizes::Each(sizes), _) => {
                let sizes = &sizes[chunk.first..chunk.first + chunk.samples];
                sizes.iter().map(|size| *size as usize).sum()
            }
        };
        if size == 0 {
            continue;
        }
        let from = usize::try_from(at).unwrap_or(usize::MAX);
        let to = from.saturating_add(size);
        if !media
            .iter()
            .any(|(start, end)| *start <= from && to <= *end)
        {
            return Err(
                "The index points to something that is not part of the recording".to_string(),
            );
        }
        if from < done {
            return Err("Two parts of the recording are in the same place".to_string());
        }
        done = to;
        used.push((from, to));
        let Some(units) = entry.units else {
            body.extend(&file[from..to]);
            continue;
        };
        // Each sample of video gets shorter by what is left out of it.
        if let Sizes::Same { size, samples } = track.sizes {
            track.sizes = Sizes::Each(vec![size; samples]);
        }
        let Sizes::Each(sizes) = &mut track.sizes else {
            continue;
        };
        let mut at = from;
        for size in &mut sizes[chunk.first..chunk.first + chunk.samples] {
            let start = body.len();
            let end = at + *size as usize;
            found.hidden += units.copy(&file[at..end], &mut body)?;
            *size = (body.len() - start) as u32;
            at = end;
        }
    }
    // What is between them. Some cameras leave room, which is empty.
    used.sort_unstable();
    for (start, end) in media {
        let mut at = *start;
        for (from, to) in used.iter().chain([&(*end, *end)]) {
            let gap = file.get(at..*from.min(end)).unwrap_or_default();
            if gap.iter().any(|b| *b != 0) {
                found.unused += gap.len();
            }
            at = at.max(*to);
        }
    }
    Ok((body, places))
}

/// Where the samples of a track are that is left out.
fn places_of(mdia: &[Part]) -> Result<Vec<(usize, usize)>, String> {
    let minf = parts_of(needed(mdia, b"minf")?)?;
    let stbl = parts_of(needed(&minf, b"stbl")?)?;
    let sizes = Sizes::read(&stbl)?;
    let chunks = chunks(&stbl, sizes.samples(), usize::MAX)?;
    let size = |chunk: &Chunk| match &sizes {
        Sizes::Same { size, .. } => chunk.samples.saturating_mul(*size as usize),
        Sizes::Each(all) => {
            let sizes = &all[chunk.first..chunk.first + chunk.samples];
            sizes.iter().map(|size| *size as usize).sum()
        }
    };
    let place = |chunk: &Chunk| {
        (
            chunk.at as usize,
            (chunk.at as usize).saturating_add(size(chunk)),
        )
    };
    Ok(chunks.iter().map(place).collect())
}

/// Ticks in a second, and how many of them something takes.
fn clock_of(header: &[u8]) -> Option<(u64, u64)> {
    let (ticks, duration) = match header.first()? {
        1 => (be32(header, 20)?, be64(header, 24)?),
        _ => (be32(header, 12)?, be32(header, 16)?.into()),
    };
    (ticks > 0).then_some((ticks.into(), duration))
}

/// How many seconds of a track are not played, because somebody cut them away with an editor that only
/// notes that.
fn cut_away(trak: &[Part], mdia: &[Part], clock: (u64, u64)) -> Result<u64, String> {
    let edits = fragments::edits(trak)?;
    let own = clock_of(needed(mdia, b"mdhd")?.body);
    let Some((ticks, duration)) = own.filter(|_| !edits.is_empty()) else {
        return Ok(0);
    };
    let played = edits.iter().filter(|(_, from)| *from >= 0);
    let played: u64 = played
        .map(|(duration, _)| duration / clock.0)
        .fold(0, u64::saturating_add);
    // Less than that is rounding, and what a decoder needs to start.
    Ok((duration / ticks).saturating_sub(played).saturating_sub(1))
}

/// The entries that say how samples are stored, with only what a decoder needs. `None` if they are
/// encrypted, or of a kind that nobody knows.
#[allow(clippy::type_complexity)]
fn sample_entries(
    stsd: Part,
    handler: Kind,
    is_quicktime: bool,
    found: &mut Found,
) -> Result<Option<(Vec<u8>, Vec<Entry>)>, String> {
    let mut out = vec![0; 4];
    let entries = parts(stsd.body.get(8..).unwrap_or_default(), stsd.at + 8, false)?;
    out.extend((entries.len() as u32).to_be_bytes());
    let mut known = Vec::new();
    for entry in &entries {
        if matches!(
            &entry.kind,
            b"encv" | b"enca" | b"drmi" | b"drms" | b"encs" | b"enct"
        ) {
            found.cannot = Some("The recording is encrypted".to_string());
            return Ok(None);
        }
        let written = match &handler {
            b"vide" => video_entry(entry)?,
            b"soun" => sound_entry(entry, is_quicktime)?,
            _ => Some((entry.body.to_vec(), Entry::default())),
        };
        let Some((body, about)) = written else {
            found.cannot = Some(format!(
                "Gantry does not know the format '{}'",
                name(entry.kind)
            ));
            return Ok(None);
        };
        put(&mut out, &entry.kind, &body);
        known.push(about);
    }
    Ok(Some((out, known)))
}

/// Sizes, and colours that are only numbers.
fn plain_setting(part: &Part) -> Option<Vec<u8>> {
    let exact = |size: usize| part.body.get(..size).map(<[u8]>::to_vec);
    match &part.kind {
        b"pasp" => exact(8),
        b"clap" => exact(32),
        b"btrt" => exact(12),
        b"mdcv" => exact(24),
        b"clli" => exact(4),
        b"fiel" => exact(2),
        b"colr" if part.body.starts_with(b"nclx") => exact(11),
        b"colr" if part.body.starts_with(b"nclc") => exact(10),
        _ => None,
    }
}

fn video_entry(entry: &Part) -> Result<Option<(Vec<u8>, Entry)>, String> {
    const KNOWN: [&[u8; 4]; 17] = [
        b"avc1", b"avc3", b"hvc1", b"hev1", b"dvh1", b"dvhe", b"av01", b"vp08", b"vp09", b"mp4v",
        b"s263", b"jpeg", b"mjpa", b"apcn", b"apch", b"apcs", b"apco",
    ];
    const FIXED: usize = 78;
    if !KNOWN.contains(&&entry.kind) {
        return Ok(None);
    }
    let fixed = entry
        .body
        .get(..FIXED)
        .ok_or("A track of video is not described")?;
    let mut out = fixed.to_vec();
    // The maker of the encoder, and its name.
    out[8..24].fill(0);
    out[42..74].fill(0);
    let mut about = Entry::default();
    for part in parts(&entry.body[FIXED..], entry.at + FIXED, false)? {
        if let Some(body) = plain_setting(&part) {
            put(&mut out, &part.kind, &body);
        } else if let Some(units) = Units::of(&part.kind, part.body) {
            let settings = units.clean_settings(part.body);
            put(
                &mut out,
                &part.kind,
                &settings.ok_or("The settings of the video are damaged")?,
            );
            about.units = Some(units);
        } else if matches!(&part.kind, b"av1C" | b"vpcC" | b"esds" | b"d263")
            && part.body.len() <= LONGEST_SETTINGS
        {
            put(&mut out, &part.kind, part.body);
        }
    }
    let needs_units = matches!(
        &entry.kind,
        b"avc1" | b"avc3" | b"hvc1" | b"hev1" | b"dvh1" | b"dvhe"
    );
    if needs_units && about.units.is_none() {
        return Err("The settings of the video are missing".to_string());
    }
    Ok(Some((out, about)))
}

fn sound_entry(entry: &Part, is_quicktime: bool) -> Result<Option<(Vec<u8>, Entry)>, String> {
    const KNOWN: [&[u8; 4]; 20] = [
        b"mp4a", b"ac-3", b"ec-3", b"Opus", b"fLaC", b"alac", b"sowt", b"twos", b"lpcm", b"ipcm",
        b"in24", b"in32", b"fl32", b"fl64", b"raw ", b"samr", b"sawb", b"ulaw", b"alaw", b".mp3",
    ];
    if !KNOWN.contains(&&entry.kind) {
        return Ok(None);
    }
    let short = "A track of sound is not described";
    let version = be16(entry.body, 8).ok_or(short)?;
    let fixed = match version {
        1 if is_quicktime => 44,
        2 if is_quicktime => 64,
        _ => 28,
    };
    let mut out = entry.body.get(..fixed).ok_or(short)?.to_vec();
    out[10..16].fill(0);
    let mut about = Entry::default();
    if version == 1 && is_quicktime {
        let (samples, bytes) = (be32(&out, 28), be32(&out, 36));
        about.packet = samples.zip(bytes).map(|(samples, bytes)| (bytes, samples));
    } else if is_quicktime && matches!(&entry.kind, b"sowt" | b"twos" | b"raw ") {
        let bytes = u32::from(be16(&out, 16).ok_or(short)?) * u32::from(out[19] / 8);
        about.packet = Some((bytes, 1));
    }
    sound_settings(&entry.body[fixed..], entry.at + fixed, &mut out)?;
    Ok(Some((out, about)))
}

fn sound_settings(settings: &[u8], at: usize, out: &mut Vec<u8>) -> Result<(), String> {
    for part in parts(settings, at, false)? {
        let body = part.body;
        match &part.kind {
            b"wave" => {
                let mut inner = Vec::new();
                sound_settings(body, part.at, &mut inner)?;
                put(out, b"wave", &inner);
            }
            b"frma" if body.len() >= 4 => put(out, b"frma", &body[..4]),
            // The end of a list in QuickTime.
            [0, 0, 0, 0] => put(out, &[0; 4], &[]),
            // The first block has the numbers for the decoder. Those behind it hold names and pictures.
            b"dfLa" if body.len() >= 42 => {
                let mut first = body[..42].to_vec();
                first[4] |= 0x80;
                put(out, b"dfLa", &first);
            }
            b"esds" | b"chan" | b"alac" | b"mp4a" | b"dOps" | b"dac3" | b"dec3" | b"damr"
            | b"enda" | b"srat" | b"pcmC" | b"chnl"
                if body.len() <= LONGEST_SETTINGS =>
            {
                put(out, &part.kind, body);
            }
            _ => {
                if let Some(body) = plain_setting(&part) {
                    put(out, &part.kind, &body);
                }
            }
        }
    }
    Ok(())
}

/// A header with a time of creation and of the last change behind its first four bytes.
fn header(body: &[u8], sizes: [usize; 2], rules: Rules) -> Result<(Vec<u8>, usize), String> {
    let is_long = body.first() == Some(&1);
    let size = sizes[usize::from(is_long)];
    let mut out = body.get(..size).ok_or("A header is cut short")?.to_vec();
    let times = if is_long { 16 } else { 8 };
    if !rules.keeps_notes {
        out[4..4 + times].fill(0);
    }
    Ok((out, 4 + times))
}

fn movie_header(body: &[u8], rules: Rules) -> Result<Vec<u8>, String> {
    let (mut out, _) = header(body, [100, 112], rules)?;
    // What an editor showed last.
    let end = out.len() - 4;
    out[end - 24..end].fill(0);
    Ok(out)
}

impl Track<'_> {
    fn write(&self, places: &[u32], start: usize, rules: Rules) -> Result<Vec<u8>, String> {
        let mut trak = Vec::new();
        let (tkhd, after) = header(needed(&self.trak, b"tkhd")?.body, [84, 96], rules)?;
        let mut tkhd = tkhd;
        tkhd[after + 4..after + 8].fill(0);
        put(&mut trak, b"tkhd", &tkhd);
        if let Some(edts) = one(&self.trak, b"edts")? {
            if let Some(elst) = one(&parts_of(edts)?, b"elst")? {
                let row = if elst.body.first() == Some(&1) {
                    20
                } else {
                    12
                };
                let mut edits = Vec::new();
                put(&mut edits, b"elst", table(elst.body, row)?);
                put(&mut trak, b"edts", &edits);
            }
        }

        let mut mdia = Vec::new();
        let (mdhd, _) = header(needed(&self.mdia, b"mdhd")?.body, [24, 36], rules)?;
        put(&mut mdia, b"mdhd", &mdhd);
        let is_quicktime = needed(&self.mdia, b"hdlr")?.body.get(4..8) == Some(b"mhlr");
        put(
            &mut mdia,
            b"hdlr",
            &handler(if is_quicktime { b"mhlr" } else { &[0; 4] }, &self.handler),
        );

        let mut minf = Vec::new();
        for part in &self.minf {
            match &part.kind {
                b"vmhd" => put(
                    &mut minf,
                    b"vmhd",
                    part.body.get(..12).ok_or("A header is cut short")?,
                ),
                b"smhd" => put(
                    &mut minf,
                    b"smhd",
                    part.body.get(..8).ok_or("A header is cut short")?,
                ),
                b"nmhd" | b"sthd" | b"gmhd" => put(&mut minf, &part.kind, part.body),
                b"hdlr" => put(&mut minf, b"hdlr", &handler(b"dhlr", b"url ")),
                _ => {}
            }
        }
        // The samples are in this file, and nowhere else.
        let (mut here, mut dinf) = (vec![0, 0, 0, 0, 0, 0, 0, 1], Vec::new());
        put(&mut here, b"url ", &[0, 0, 0, 1]);
        put(&mut dinf, b"dref", &here);
        put(&mut minf, b"dinf", &dinf);
        put(&mut minf, b"stbl", &self.tables(places, start)?);
        put(&mut mdia, b"minf", &minf);
        put(&mut trak, b"mdia", &mdia);
        if rules.keeps_notes {
            for part in self
                .trak
                .iter()
                .filter(|p| matches!(&p.kind, b"udta" | b"meta"))
            {
                put(&mut trak, &part.kind, part.body);
            }
        }
        Ok(trak)
    }

    fn tables(&self, places: &[u32], start: usize) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        put(&mut out, b"stsd", &self.stsd);
        for part in &self.stbl {
            let body = part.body;
            match &part.kind {
                b"stts" | b"ctts" => put(&mut out, &part.kind, table(body, 8)?),
                b"stss" | b"stps" => put(&mut out, &part.kind, table(body, 4)?),
                b"stsc" => put(&mut out, b"stsc", table(body, 12)?),
                b"cslg" if matches!(body.len(), 24 | 44) => put(&mut out, b"cslg", body),
                b"sdtp" => {
                    if let Some(rows) = body.get(..4 + self.sizes.samples()) {
                        put(&mut out, b"sdtp", rows);
                    }
                }
                b"sgpd" | b"sbgp" => {
                    if let Some(rows) = groups(part) {
                        put(&mut out, &part.kind, rows);
                    }
                }
                _ => {}
            }
        }
        put(&mut out, b"stsz", &self.sizes.write());
        let mut stco = vec![0; 4];
        stco.extend((places.len() as u32).to_be_bytes());
        for place in places {
            let place =
                u32::try_from(start + *place as usize).map_err(|_| "The recording is too large")?;
            stco.extend(place.to_be_bytes());
        }
        put(&mut out, b"stco", &stco);
        Ok(out)
    }
}

/// Without the name of the program that wrote it.
fn handler(component: &Kind, kind: &Kind) -> Vec<u8> {
    [&[0; 4], component.as_slice(), kind, &[0; 12], &[0]].concat()
}

/// Groups of samples that a decoder has to start before the one that is wanted.
fn groups<'a>(part: &Part<'a>) -> Option<&'a [u8]> {
    let body = part.body;
    if !matches!(body.get(4..8)?, b"roll" | b"prol" | b"rap ") {
        return None;
    }
    let end = match (&part.kind, body[0]) {
        (b"sbgp", 0) => 12 + be32(body, 8)? as usize * 8,
        (b"sgpd", 1) => {
            let size = be32(body, 8)? as usize;
            16 + size.checked_mul(be32(body, 12)? as usize)?
        }
        _ => return None,
    };
    body.get(..end)
}
