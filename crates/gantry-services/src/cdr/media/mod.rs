//! Cleans video, sound, and the pictures of phones. A new file is written with nothing but the pictures
//! and the sound, as they are, so their quality stays the same.

mod boxes;
mod fragments;
mod heif;
mod mp4;
mod sound;
mod units;

use std::collections::BTreeSet;
use std::time::Instant;

use gantry_models::{CdrAnalysisReport, CdrOutcome, CdrPolicy, PolicyAction, ProcessingResultCode};

use super::{is_timed_out, sha256_hex, ReportCollector};

const ENGINE: &str = "media-cdr";
const METADATA: &str = "media.metadata";
const TRACKS: &str = "media.other_tracks";
const STRUCTURE: &str = "media.structure";
/// Less than this is left by editing, and not worth a line in the report. More than the second number
/// is something that somebody put there.
const FEW_BYTES: usize = 64;
const MANY_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy)]
struct Rules {
    keeps_notes: bool,
    keeps_tracks: bool,
}

/// What was taken out, and why a file cannot be cleaned.
#[derive(Debug, Default)]
struct Found {
    /// Kinds of notes, such as where something was recorded.
    notes: BTreeSet<String>,
    /// Tracks and pictures that are not shown.
    tracks: Vec<String>,
    /// Other files that a program would open.
    outside: Vec<String>,
    /// Bytes in the video that are no part of a picture.
    hidden: usize,
    /// Bytes that no index names.
    unused: usize,
    /// Seconds that are not played, and whether a part of a picture is not shown. They stay.
    cut: u64,
    is_cropped: bool,
    cannot: Option<String>,
}

impl Found {
    /// Note what kinds of notes there are in `data`.
    fn look_in(&mut self, data: &[u8]) {
        const SIGNS: [(&[u8], &str); 24] = [
            (b"\xA9xyz", "the place"),
            (b"loci", "the place"),
            (b"location", "the place"),
            (b"GPSL", "the place"),
            (b"\x88\x25\x00\x04", "the place"),
            (b"\x25\x88\x04\x00", "the place"),
            (b"\xA9mak", "the device"),
            (b"\xA9mod", "the device"),
            (b"quicktime.make", "the device"),
            (b"quicktime.model", "the device"),
            (b"Apple\0", "the device"),
            (b"\xA9ART", "a name"),
            (b"\xA9aut", "a name"),
            (b"artist", "a name"),
            (b"TPE1", "a name"),
            (b"IART", "a name"),
            (b"\xA9nam", "a title"),
            (b"TIT2", "a title"),
            (b"INAM", "a title"),
            (b"covr", "a picture"),
            (b"APIC", "a picture"),
            (b"\xA9lyr", "a text"),
            (b"USLT", "a text"),
            (b"creationdate", "the time"),
        ];
        // Notes are at the start or the end, and short.
        const ENOUGH: usize = 4 << 20;
        let data = &data[..data.len().min(ENOUGH)];
        for (sign, what) in SIGNS {
            if data.windows(sign.len()).any(|part| part == sign) {
                self.notes.insert(what.to_string());
            }
        }
    }

    /// Boxes of a file or track that are only about it.
    fn look_for_notes(&mut self, outer: &[boxes::Part], inner: &[boxes::Part]) {
        for part in outer.iter().chain(inner) {
            match &part.kind {
                b"udta" | b"meta" | b"uuid" => {
                    let known = self.notes.len();
                    self.look_in(part.body);
                    if self.notes.len() == known && part.body.len() > 8 {
                        self.notes.insert("notes of a program".to_string());
                    }
                }
                b"free" | b"skip" | b"wide" if part.body.iter().any(|b| *b != 0) => {
                    self.unused += part.body.len();
                }
                _ => {}
            }
        }
    }
}

/// What a file is, if this engine can take it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Media {
    /// MP4, QuickTime, and what is built like them.
    Film,
    /// HEIC and AVIF.
    Picture,
    Mp3,
    Wav,
}

pub(crate) fn kind_of(bytes: &[u8]) -> Option<Media> {
    let found = gantry_identify::identify_media(bytes)?.file_type;
    match found.as_str() {
        "video/mp4" | "video/quicktime" | "audio/mp4" => Some(Media::Film),
        "image/heif" | "image/avif" => Some(Media::Picture),
        "audio/mpeg" => Some(Media::Mp3),
        "audio/wav" => Some(Media::Wav),
        _ => None,
    }
}

/// Everything in a recording or a picture of a phone but the pictures and the sound: the part of it in
/// which somebody can write. `None` if it is something else, or damaged.
pub fn recording_notes(file: &[u8]) -> Option<Vec<u8>> {
    let mut media = match kind_of(file)? {
        Media::Film => mp4::places(file).ok()?,
        Media::Picture => heif::places(file).ok()?,
        Media::Mp3 => sound::places_in_mp3(file),
        Media::Wav => sound::places_in_wav(file)?,
    };
    media.sort_unstable();
    let (mut notes, mut at) = (Vec::new(), 0);
    for (from, to) in media.into_iter().chain([(file.len(), file.len())]) {
        if let Some(between) = file.get(at..from).filter(|between| !between.is_empty()) {
            notes.extend(between);
            // What is on both sides of a picture does not belong together.
            notes.extend(b"\n\n\n\n");
        }
        at = at.max(to);
    }
    Some(notes)
}

impl Media {
    fn mime(self, bytes: &[u8]) -> &'static str {
        match self {
            Media::Film => match bytes.get(8..12) {
                Some(b"qt  ") => "video/quicktime",
                Some(b"M4A " | b"M4B ") => "audio/mp4",
                _ => "video/mp4",
            },
            Media::Picture => match bytes.get(8..12) {
                Some(b"avif") => "image/avif",
                _ => "image/heic",
            },
            Media::Mp3 => "audio/mpeg",
            Media::Wav => "audio/wav",
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn protect_media(
    bytes: &[u8],
    media: Media,
    file_type: &str,
    original_filename: &str,
    safe_name: &str,
    original_sha256: &str,
    policy: &CdrPolicy,
    started: Instant,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    let rules = Rules {
        keeps_notes: policy.media.metadata == PolicyAction::Allow,
        keeps_tracks: policy.media.other_tracks == PolicyAction::Allow,
    };
    let mut found = Found::default();
    let is_late = || is_timed_out(started, policy);
    let cleaned = match media {
        Media::Film => mp4::clean(bytes, rules, &mut found, &is_late),
        Media::Picture => heif::clean(bytes, rules, &mut found),
        Media::Mp3 => sound::clean_mp3(bytes, &mut found),
        Media::Wav => sound::clean_wav(bytes, &mut found),
    };
    let mut collector = ReportCollector::new();
    found.report(&mut collector, policy, safe_name);
    let (outcome, out) = match cleaned {
        Ok(Some(_)) if collector.disallowed => (CdrOutcome::Disallowed, None),
        Ok(Some(out)) if out == bytes => (CdrOutcome::Clean, Some(out)),
        Ok(Some(out)) => {
            collector.record_remedy(
                7205,
                "MEDIA-REBUILT",
                STRUCTURE,
                safe_name,
                "Wrote the file again with nothing but its pictures and sound",
                "low",
            );
            (CdrOutcome::Sanitised, Some(out))
        }
        Ok(None) => {
            let why = found
                .cannot
                .unwrap_or_else(|| "Gantry cannot clean this kind of file".to_string());
            collector.record_issue(
                7204,
                "MEDIA-MALFORMED",
                STRUCTURE,
                safe_name,
                why,
                "medium",
                ProcessingResultCode::Rejected,
            );
            (CdrOutcome::Unsupported, None)
        }
        Err(why) => {
            collector.record_issue(
                7204,
                "MEDIA-MALFORMED",
                STRUCTURE,
                safe_name,
                why,
                "high",
                ProcessingResultCode::Rejected,
            );
            (CdrOutcome::Disallowed, None)
        }
    };
    let size = out.as_ref().map_or(0, Vec::len);
    let sha256 = out.as_deref().map(sha256_hex).unwrap_or_default();
    let mime = media.mime(out.as_deref().unwrap_or(bytes));
    let report = collector.into_report(
        outcome,
        policy,
        ENGINE,
        file_type,
        original_filename,
        safe_name.to_string(),
        mime.to_string(),
        bytes.len(),
        size,
        original_sha256,
        sha256,
        "signature match",
        started,
        Vec::new(),
        None,
    );
    (report, out)
}

/// Clean a recording that is a part of a document. `None` if `bytes` are something else, and
/// `Some(None)` if it has to be left out, with the reason in the report.
pub(super) fn protect_part(
    bytes: &[u8],
    name: &str,
    policy: &CdrPolicy,
    started: Instant,
    collector: &mut ReportCollector,
) -> Option<Option<Vec<u8>>> {
    let media = kind_of(bytes)?;
    let sha256 = sha256_hex(bytes);
    let (report, out) = protect_media(bytes, media, "", name, name, &sha256, policy, started);
    if out.is_none() {
        let why = report.issue_items.first();
        let why = why.map_or("Gantry cannot clean it", |item| item.description.as_str());
        collector.record_remedy(
            7204,
            "MEDIA-MALFORMED",
            STRUCTURE,
            name,
            format!("Left out the recording '{name}': {why}"),
            "medium",
        );
        return Some(None);
    }
    collector.modified |= report.outcome == CdrOutcome::Sanitised;
    for item in report.sanitisation_items {
        collector.push_sanitisation_item(item);
    }
    for item in report.remedy_items {
        collector.push_remedy_item(item);
    }
    for item in report.allowed_items {
        collector.push_allowed_item(item);
    }
    Some(out)
}

impl Found {
    fn report(&self, collector: &mut ReportCollector, policy: &CdrPolicy, name: &str) {
        let list = |all: &mut dyn Iterator<Item = &String>| {
            let all: Vec<&str> = all.map(String::as_str).take(10).collect();
            all.join(", ")
        };
        if !self.notes.is_empty() {
            collector.apply(
                policy.media.metadata,
                7201,
                "MEDIA-METADATA",
                METADATA,
                name,
                format!(
                    "Notes about the recording: {}",
                    list(&mut self.notes.iter())
                ),
                "low",
            );
        }
        if !self.tracks.is_empty() {
            collector.apply(
                policy.media.other_tracks,
                7202,
                "MEDIA-TRACKS",
                TRACKS,
                name,
                format!(
                    "Not only pictures and sound: {}",
                    list(&mut self.tracks.iter())
                ),
                "low",
            );
        }
        let hidden = self.hidden + self.unused;
        if hidden >= FEW_BYTES {
            collector.apply(
                PolicyAction::Sanitise,
                7203,
                "MEDIA-HIDDEN",
                STRUCTURE,
                name,
                format!("{hidden} bytes that no player shows"),
                if self.unused >= MANY_BYTES {
                    "medium"
                } else {
                    "low"
                },
            );
        }
        let mut stays = |what: String| {
            collector.apply(
                PolicyAction::Allow,
                7207,
                "MEDIA-CUT",
                STRUCTURE,
                name,
                what,
                "low",
            )
        };
        if self.cut > 0 {
            stays(format!(
                "{} of the recording {} cut away, and still in the file",
                if self.cut == 1 {
                    "A second".to_string()
                } else {
                    format!("{} seconds", self.cut)
                },
                if self.cut == 1 { "is" } else { "are" }
            ));
        }
        if self.is_cropped {
            stays("A part of the picture was cropped away, and is still in the file".to_string());
        }
        if !self.outside.is_empty() {
            collector.apply(
                PolicyAction::Sanitise,
                7206,
                "MEDIA-EXTERNAL",
                STRUCTURE,
                name,
                format!(
                    "A track that is in another file: {}",
                    list(&mut self.outside.iter())
                ),
                "high",
            );
        }
    }
}
