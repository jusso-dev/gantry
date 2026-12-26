//! Recordings that are stored in fragments, as screen recorders and cameras write them so that little is
//! lost when the power goes. They get one index for the whole recording, which is then cleaned like that
//! of any other.

use std::collections::BTreeMap;

use super::boxes::{be32, be64, needed, one, parts, put, table, Kind, Part};

const MOST_SAMPLES: usize = 5_000_000;
/// No clock gets that far. Sums of such times still fit into a number.
const LATEST: u64 = 1 << 56;

#[derive(Default, Clone, Copy)]
struct Usual {
    entry: u32,
    duration: u32,
    size: u32,
    flags: u32,
}

#[derive(Clone, Copy)]
struct Sample {
    size: u32,
    duration: u32,
    /// How much later it is shown than decoded.
    delay: i32,
    /// Whether playing can start with it.
    is_start: bool,
}

#[derive(Default)]
struct Track {
    usual: Usual,
    /// Where each run of samples is, how many there are, and how they are described.
    runs: Vec<(u64, u32, u32)>,
    samples: Vec<Sample>,
    /// When the first is decoded, and when the next would be.
    start: Option<u64>,
    now: u64,
}

/// The body of an index that names all samples of all fragments.
pub(super) fn join(top: &[Part], moov: &[Part]) -> Result<Vec<u8>, String> {
    let mut tracks: BTreeMap<u32, Track> = BTreeMap::new();
    let mvex = needed(moov, b"mvex")?;
    for trex in parts(mvex.body, mvex.at, false)?
        .iter()
        .filter(|p| p.kind == *b"trex")
    {
        let field = |n: usize| be32(trex.body, 4 + n * 4).ok_or("A fragment is not described");
        let usual = Usual {
            entry: field(1)?,
            duration: field(2)?,
            size: field(3)?,
            flags: field(4)?,
        };
        tracks.insert(
            field(0)?,
            Track {
                usual,
                ..Track::default()
            },
        );
    }
    let mut samples = 0;
    for moof in top.iter().filter(|part| part.kind == *b"moof") {
        let inner = parts(moof.body, moof.at, false)?;
        let mut end_of_last = moof.from as u64;
        for traf in inner.iter().filter(|part| part.kind == *b"traf") {
            end_of_last = fragment(traf, moof.from as u64, end_of_last, &mut tracks)?;
        }
        samples += inner.len();
        let all: usize = tracks.values().map(|track| track.samples.len()).sum();
        if all.max(samples) > MOST_SAMPLES {
            return Err("There are too many samples".to_string());
        }
    }

    let mvhd = needed(moov, b"mvhd")?;
    let scale = be32(
        mvhd.body,
        if mvhd.body.first() == Some(&1) {
            20
        } else {
            12
        },
    );
    let scale = u64::from(
        scale
            .filter(|scale| *scale > 0)
            .ok_or("The recording has no clock")?,
    );
    let first = tracks
        .values()
        .filter_map(|t| t.start)
        .min()
        .unwrap_or_default();
    let mut all = Vec::new();
    let mut longest = 0;
    let mut written = Vec::new();
    for trak in moov.iter().filter(|part| part.kind == *b"trak") {
        let inner = parts(trak.body, trak.at, false)?;
        let tkhd = needed(&inner, b"tkhd")?;
        let id = be32(
            tkhd.body,
            if tkhd.body.first() == Some(&1) {
                20
            } else {
                12
            },
        );
        let track = tracks.get(&id.ok_or("A track has no number")?);
        let Some(track) = track.filter(|track| !track.samples.is_empty()) else {
            continue;
        };
        longest = longest.max(track.write(&inner, scale, first, &mut written)?);
    }
    put(
        &mut all,
        b"mvhd",
        &with_duration(mvhd.body, [16, 24], longest)?,
    );
    all.extend(written);
    for part in moov
        .iter()
        .filter(|p| !matches!(&p.kind, b"mvhd" | b"trak" | b"mvex"))
    {
        put(&mut all, &part.kind, part.body);
    }
    Ok(all)
}

/// Add the samples of a fragment to their track. Returns where its data ends.
fn fragment(
    traf: &Part,
    start: u64,
    end_of_last: u64,
    tracks: &mut BTreeMap<u32, Track>,
) -> Result<u64, String> {
    let cut = "A fragment is cut short";
    let inner = parts(traf.body, traf.at, false)?;
    let tfhd = needed(&inner, b"tfhd")?.body;
    let flags = be32(tfhd, 0).ok_or(cut)? & 0xFF_FFFF;
    let track = tracks.get_mut(&be32(tfhd, 4).ok_or(cut)?);
    let track = track.ok_or("A fragment belongs to no track")?;
    let mut at = 8;
    let mut base = if flags & 0x2_0000 != 0 {
        start
    } else {
        end_of_last
    };
    if flags & 1 != 0 {
        base = be64(tfhd, at).ok_or(cut)?;
        at += 8;
    }
    let mut usual = track.usual;
    for (flag, field) in [
        (2, &mut usual.entry),
        (8, &mut usual.duration),
        (0x10, &mut usual.size),
        (0x20, &mut usual.flags),
    ] {
        if flags & flag != 0 {
            *field = be32(tfhd, at).ok_or(cut)?;
            at += 4;
        }
    }
    if let Some(tfdt) = one(&inner, b"tfdt")? {
        let time = match tfdt.body.first() {
            Some(1) => be64(tfdt.body, 4),
            _ => be32(tfdt.body, 4).map(u64::from),
        };
        let time = time.ok_or(cut)?;
        if time > LATEST {
            return Err("A fragment starts too late".to_string());
        }
        track.start.get_or_insert(time);
        // Something was lost in between, so the last picture stays longer.
        if let Some(last) = track.samples.last_mut().filter(|_| time > track.now) {
            let gap = u32::try_from(time - track.now).unwrap_or(0);
            last.duration = last.duration.saturating_add(gap);
        }
        track.now = track.now.max(time);
    }
    track.start.get_or_insert(0);

    let mut next = base;
    for trun in inner.iter().filter(|part| part.kind == *b"trun") {
        let body = trun.body;
        let flags = be32(body, 0).ok_or(cut)?;
        let is_signed = flags >> 24 != 0;
        let count = be32(body, 4).ok_or(cut)?;
        let mut at = 8;
        let mut field = |is_there: bool| -> Result<Option<u32>, String> {
            if !is_there {
                return Ok(None);
            }
            at += 4;
            be32(body, at - 4).map(Some).ok_or_else(|| cut.to_string())
        };
        if let Some(offset) = field(flags & 1 != 0)? {
            next = base
                .checked_add_signed(i64::from(offset as i32))
                .ok_or(cut)?;
        }
        let mut first_flags = field(flags & 4 != 0)?;
        if count as usize > MOST_SAMPLES || flags & 0xF00 != 0 && count as usize > body.len() / 4 {
            return Err("There are too many samples".to_string());
        }
        track.runs.push((next, count, usual.entry));
        for _ in 0..count {
            let duration = field(flags & 0x100 != 0)?.unwrap_or(usual.duration);
            let size = field(flags & 0x200 != 0)?.unwrap_or(usual.size);
            let own = field(flags & 0x400 != 0)?;
            let delay = field(flags & 0x800 != 0)?.unwrap_or(0) as i32;
            let about = first_flags.take().or(own).unwrap_or(usual.flags);
            track.samples.push(Sample {
                size,
                duration,
                delay: if is_signed { delay } else { delay.max(0) },
                is_start: about & 0x1_0000 == 0,
            });
            track.now += u64::from(duration);
            next = next.saturating_add(u64::from(size));
        }
        if track.samples.len() > MOST_SAMPLES {
            return Err("There are too many samples".to_string());
        }
    }
    Ok(next)
}

/// A header with another duration at one of two places, for its short and its long form.
fn with_duration(body: &[u8], places: [usize; 2], duration: u64) -> Result<Vec<u8>, String> {
    let is_long = body.first() == Some(&1);
    let at = places[usize::from(is_long)];
    let mut out = body.to_vec();
    let value = duration.to_be_bytes();
    let short = duration.min(u64::from(u32::MAX) - 1) as u32;
    let short = short.to_be_bytes();
    let value = if is_long {
        value.as_slice()
    } else {
        short.as_slice()
    };
    let place = out
        .get_mut(at..at + value.len())
        .ok_or("A header is cut short")?;
    place.copy_from_slice(value);
    Ok(out)
}

/// How long something is shown, and from where on, for each entry of the list of edits.
pub(super) fn edits(trak: &[Part]) -> Result<Vec<(u64, i64)>, String> {
    let Some(edts) = one(trak, b"edts")? else {
        return Ok(Vec::new());
    };
    let elst = needed(&parts(edts.body, edts.at, false)?, b"elst")?.body;
    let is_long = elst.first() == Some(&1);
    let rows = table(elst, if is_long { 20 } else { 12 })?[8..].chunks_exact(if is_long {
        20
    } else {
        12
    });
    let rows = rows.map(|row| match is_long {
        true => Some((be64(row, 0)?, be64(row, 8)? as i64)),
        false => Some((be32(row, 0)?.into(), i64::from(be32(row, 4)? as i32))),
    });
    rows.collect::<Option<_>>()
        .ok_or_else(|| "A list of edits is cut short".to_string())
}

impl Track {
    /// Append the track with an index of its own to `out`. Returns how long it is on the clock of the
    /// recording.
    fn write(
        &self,
        trak: &[Part],
        scale: u64,
        first: u64,
        out: &mut Vec<u8>,
    ) -> Result<u64, String> {
        let mdia = needed(trak, b"mdia")?;
        let mdia = parts(mdia.body, mdia.at, false)?;
        let mdhd = needed(&mdia, b"mdhd")?.body;
        let own = be32(mdhd, if mdhd.first() == Some(&1) { 20 } else { 12 });
        let own = u64::from(
            own.filter(|scale| *scale > 0)
                .ok_or("A track has no clock")?,
        );
        let length: u64 = self.samples.iter().map(|s| u64::from(s.duration)).sum();
        let of_recording = |time: u64| {
            let time = u128::from(time) * u128::from(scale) / u128::from(own);
            u64::try_from(time).unwrap_or(LATEST).min(LATEST)
        };
        let wait = of_recording(self.start.unwrap_or_default().saturating_sub(first));
        let total = wait + of_recording(length);

        let mut new = Vec::new();
        for part in trak {
            match &part.kind {
                b"tkhd" => put(
                    &mut new,
                    b"tkhd",
                    &with_duration(part.body, [20, 28], total)?,
                ),
                b"mdia" | b"edts" => {}
                _ => put(&mut new, &part.kind, part.body),
            }
        }
        // When the last picture ends, on the clock of the track.
        let (mut now, mut end) = (0, length);
        for sample in &self.samples {
            let shown =
                (now + u64::from(sample.duration)).saturating_add_signed(sample.delay.into());
            (now, end) = (now + u64::from(sample.duration), end.max(shown));
        }
        // What is shown from where, as the file says it. It cannot know the end before the last fragment.
        let mut edits = edits(trak)?;
        if let Some((duration, from)) = edits.last_mut().filter(|(duration, _)| *duration == 0) {
            *duration = of_recording(end.saturating_sub(u64::try_from(*from).unwrap_or_default()));
        }
        // A track that starts later than others waits, or shows all its pictures later.
        let mut later = 0;
        if wait > 0 && edits.is_empty() && self.samples.iter().any(|s| s.delay != 0) {
            later = i32::try_from(self.start.unwrap_or_default() - first).unwrap_or(0);
        } else if wait > 0 {
            if edits.is_empty() {
                edits.push((of_recording(end), 0));
            }
            edits.insert(0, (wait, -1));
        }
        if !edits.is_empty() {
            let mut elst = vec![1, 0, 0, 0];
            elst.extend((edits.len() as u32).to_be_bytes());
            for (duration, from) in edits {
                elst.extend(duration.to_be_bytes());
                elst.extend(from.to_be_bytes());
                elst.extend([0, 1, 0, 0]);
            }
            let mut edts = Vec::new();
            put(&mut edts, b"elst", &elst);
            put(&mut new, b"edts", &edts);
        }

        let mut inner = Vec::new();
        for part in &mdia {
            match &part.kind {
                b"mdhd" => put(
                    &mut inner,
                    b"mdhd",
                    &with_duration(part.body, [16, 24], length)?,
                ),
                b"minf" => {
                    let mut minf = Vec::new();
                    for part in parts(part.body, part.at, false)? {
                        match &part.kind {
                            b"stbl" => put(&mut minf, b"stbl", &self.tables(&part, later)?),
                            _ => put(&mut minf, &part.kind, part.body),
                        }
                    }
                    put(&mut inner, b"minf", &minf);
                }
                _ => put(&mut inner, &part.kind, part.body),
            }
        }
        put(&mut new, b"mdia", &inner);
        put(out, b"trak", &new);
        Ok(total)
    }

    fn tables(&self, stbl: &Part, later: i32) -> Result<Vec<u8>, String> {
        let stbl = parts(stbl.body, stbl.at, false)?;
        let before = needed(&stbl, b"stsz")?.body;
        if be32(before, 8) != Some(0) {
            return Err("Only a part of the recording is stored in fragments".to_string());
        }
        let mut out = Vec::new();
        put(&mut out, b"stsd", needed(&stbl, b"stsd")?.body);
        let mut add = |kind: &Kind, version: u8, rows: Vec<Vec<u8>>| {
            let count = (rows.len() as u32).to_be_bytes();
            put(
                &mut out,
                kind,
                &[&[version, 0, 0, 0], count.as_slice(), &rows.concat()].concat(),
            );
        };
        let runs = |values: &mut dyn Iterator<Item = u32>| {
            let mut runs: Vec<(u32, u32)> = Vec::new();
            for value in values {
                match runs.last_mut() {
                    Some((count, last)) if *last == value => *count += 1,
                    _ => runs.push((1, value)),
                }
            }
            let rows = runs.into_iter();
            rows.map(|(count, value)| [count.to_be_bytes(), value.to_be_bytes()].concat())
                .collect()
        };
        add(
            b"stts",
            0,
            runs(&mut self.samples.iter().map(|s| s.duration)),
        );
        let delay = |s: &Sample| s.delay.saturating_add(later);
        if self.samples.iter().any(|s| delay(s) != 0) {
            let version = u8::from(self.samples.iter().any(|s| delay(s) < 0));
            add(
                b"ctts",
                version,
                runs(&mut self.samples.iter().map(|s| delay(s) as u32)),
            );
        }
        if self.samples.iter().any(|s| !s.is_start) {
            let starts = self.samples.iter().enumerate().filter(|(_, s)| s.is_start);
            let rows = starts.map(|(n, _)| (n as u32 + 1).to_be_bytes().to_vec());
            add(b"stss", 0, rows.collect());
        }
        let filled: Vec<_> = self
            .runs
            .iter()
            .filter(|(_, count, _)| *count > 0)
            .collect();
        let mut rows: Vec<Vec<u8>> = Vec::new();
        let mut last = None;
        for (n, (_, count, entry)) in filled.iter().enumerate() {
            if last != Some((count, entry)) {
                let row = [n as u32 + 1, *count, (*entry).max(1)].map(u32::to_be_bytes);
                rows.push(row.concat());
                last = Some((count, entry));
            }
        }
        add(b"stsc", 0, rows);
        add(
            b"co64",
            0,
            filled
                .iter()
                .map(|(at, ..)| at.to_be_bytes().to_vec())
                .collect(),
        );
        let mut stsz = vec![0; 8];
        stsz.extend((self.samples.len() as u32).to_be_bytes());
        stsz.extend(self.samples.iter().flat_map(|s| s.size.to_be_bytes()));
        put(&mut out, b"stsz", &stsz);
        Ok(out)
    }
}
