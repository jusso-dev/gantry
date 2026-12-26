//! Writes MP3 and WAV files again with nothing but the sound.

use gantry_identify::mp3_frame;

use super::boxes::{be16, be32};
use super::Found;

/// The length of a tag at the start of `data`, if there is one.
fn tag(data: &[u8]) -> Option<usize> {
    if data.starts_with(b"ID3") {
        // Four numbers of seven bits.
        let size = data
            .get(6..10)?
            .iter()
            .fold(0, |n, b| n << 7 | usize::from(b & 0x7F));
        let footer = if data[5] & 0x10 != 0 { 10 } else { 0 };
        return Some(10 + size + footer);
    }
    if data.starts_with(b"TAG") {
        return Some(128);
    }
    if data.starts_with(b"APETAGEX") {
        let size = u32::from_le_bytes(data.get(12..16)?.try_into().ok()?) as usize;
        let has_head = data.get(23)? & 0x80 != 0;
        return Some(size + if has_head { 32 } else { 0 });
    }
    data.starts_with(b"LYRICSBEGIN").then_some(data.len())
}

pub(super) fn clean_mp3(file: &[u8], found: &mut Found) -> Result<Option<Vec<u8>>, String> {
    /// Frames in a row that make sure that this is sound. They take a tenth of a second.
    const SURE: usize = 4;
    let mut out = Vec::with_capacity(file.len());
    let (mut at, mut kind, mut frames) = (0, None, 0);
    let is_sound = |at: usize, kind: Option<(u8, u8, u8)>| {
        let (mut at, mut kind) = (at, kind);
        for n in 0..SURE {
            match mp3_frame(&file[at.min(file.len())..]) {
                Some(next) if kind.is_none_or(|k| k == next.kind) => {
                    kind = Some(next.kind);
                    at += next.size;
                }
                _ => return n > 0 && at >= file.len(),
            }
        }
        true
    };
    while at < file.len() {
        let left = &file[at..];
        if let Some(size) = tag(left) {
            found.look_in(&left[..size.min(left.len())]);
            found.notes.insert("a tag with notes".to_string());
            at += size;
            continue;
        }
        let next = mp3_frame(left).filter(|next| kind.is_none_or(|kind| kind == next.kind));
        match next {
            // The last frame of a recording that was cut off is not whole.
            Some(next) if next.size > left.len() => {
                found.unused += left.len();
                break;
            }
            Some(next) if frames > 0 || is_sound(at, None) => {
                out.extend(&left[..next.size]);
                (kind, frames) = (Some(next.kind), frames + 1);
                at += next.size;
            }
            _ => {
                // Go on where the sound does.
                let skipped = (1..left.len()).find(|n| {
                    left[*n] == 0xFF && is_sound(at + n, kind) || tag(&left[*n..]).is_some()
                });
                let skipped = skipped.unwrap_or(left.len());
                found.unused += skipped;
                at += skipped;
            }
        }
    }
    match frames {
        0..SURE => Err("There is no sound in it".to_string()),
        _ => Ok(Some(out)),
    }
}

/// Where the frames are.
pub(super) fn places_in_mp3(file: &[u8]) -> Vec<(usize, usize)> {
    let (mut found, mut at): (Vec<(usize, usize)>, usize) = (Vec::new(), 0);
    while at < file.len() {
        let left = &file[at..];
        let size = match (tag(left), mp3_frame(left)) {
            (Some(size), _) => size.max(1),
            (None, Some(frame)) => {
                match found.last_mut().filter(|(_, end)| *end == at) {
                    Some((_, end)) => *end += frame.size,
                    None => found.push((at, at + frame.size)),
                }
                frame.size
            }
            _ => 1,
        };
        at += size;
    }
    found
}

pub(super) fn places_in_wav(file: &[u8]) -> Option<Vec<(usize, usize)>> {
    let mut at = 12;
    while let Some(head) = file.get(at..at + 8) {
        let size = u32::from_le_bytes(head[4..].try_into().ok()?) as usize;
        if &head[..4] == b"data" {
            return Some(vec![(
                at + 8,
                (at + 8).saturating_add(size).min(file.len()),
            )]);
        }
        at = at.checked_add(8 + size + size % 2)?;
    }
    None
}

pub(super) fn clean_wav(file: &[u8], found: &mut Found) -> Result<Option<Vec<u8>>, String> {
    let le16 = |data: &[u8], at: usize| be16(data, at).map(u16::swap_bytes);
    let le32 = |data: &[u8], at: usize| be32(data, at).map(u32::swap_bytes);
    let mut chunks: Vec<(&[u8], &[u8])> = Vec::new();
    let mut at = 12;
    // What follows the end that the file gives is not part of it.
    let said = le32(file, 4).unwrap_or_default() as usize;
    let whole = file;
    let file = match said {
        36.. if said + 8 <= file.len() => &file[..said + 8],
        _ => file,
    };
    while at + 8 <= file.len() {
        let (kind, size) = (
            &file[at..at + 4],
            le32(file, at + 4).unwrap_or_default() as usize,
        );
        let rest = &file[at + 8..];
        // A recorder that was switched off did not write how much there is.
        let is_open = kind == b"data" && (size == 0 || size > rest.len());
        let size = if is_open { rest.len() } else { size };
        let body = rest.get(..size).ok_or("A part of the file is cut short")?;
        chunks.push((kind, body));
        at += 8 + size + size % 2;
    }
    let one = |kind: &[u8]| -> Result<Option<&[u8]>, String> {
        let mut of_kind = chunks.iter().filter(|(k, _)| *k == kind);
        match (of_kind.next(), of_kind.next()) {
            (_, Some(_)) => Err("The file has two recordings".to_string()),
            (first, None) => Ok(first.map(|(_, body)| *body)),
        }
    };
    let format = one(b"fmt ")?.ok_or("The file does not say how the sound is stored")?;
    let data = one(b"data")?.ok_or("There is no sound in it")?;
    let tag = le16(format, 0).ok_or("The file does not say how the sound is stored")?;
    // Numbers, telephone codes, and compressed formats of recorders. Some have settings of their own.
    let size = match tag {
        1 | 3 | 6 | 7 => 16,
        0xFFFE => 40,
        2 | 0x11 | 0x31 | 0x55 => {
            let own = le16(format, 16).ok_or("The file does not say how the sound is stored")?;
            18 + usize::from(own.min(64))
        }
        other => {
            found.cannot = Some(format!("Gantry does not know the format {other:#06x}"));
            return Ok(None);
        }
    };
    let format = format
        .get(..size)
        .ok_or("The file does not say how the sound is stored")?;
    let mut out = b"RIFF\0\0\0\0WAVE".to_vec();
    let mut put = |kind: &[u8], body: &[u8]| {
        out.extend(kind);
        out.extend((body.len() as u32).to_le_bytes());
        out.extend(body);
        out.extend(vec![0; body.len() % 2]);
    };
    put(b"fmt ", format);
    if let Some(samples) = one(b"fact")?.and_then(|fact| fact.get(..4)) {
        put(b"fact", samples);
    }
    put(b"data", data);
    let size = (out.len() as u32 - 8).to_le_bytes();
    out[4..8].copy_from_slice(&size);
    for (kind, body) in &chunks {
        match *kind {
            b"fmt " | b"fact" | b"data" => {}
            b"LIST" | b"bext" | b"iXML" | b"id3 " | b"ID3 " | b"_PMX" | b"axml" => {
                found.look_in(body);
                found.notes.insert("a list of notes".to_string());
            }
            _ => found.unused += body.len(),
        }
    }
    found.unused += whole.len().saturating_sub(at);
    Ok(Some(out))
}
