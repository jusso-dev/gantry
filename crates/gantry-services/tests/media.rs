//! Video, sound, and the pictures of phones lose everything but their pictures and sound. The files are
//! made by `fixtures/media/make.sh`. That the pictures and the sound stay the same was compared with
//! ffmpeg and with the decoder of macOS.

use std::io::{Cursor, Read, Write};

use gantry_models::{CdrAnalysisReport, CdrOutcome, CdrPolicy, PolicyAction};
use gantry_services::cdr::protect_bytes;

const FILES: [&str; 9] = [
    "camera.mp4",
    "phone.mov",
    "fragments.mp4",
    "memo.m4a",
    "song.mp3",
    "voice.wav",
    "photo.heic",
    "photo.avif",
    "camera.MP4",
];

fn fixture(name: &str) -> Vec<u8> {
    let folder = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/media/");
    std::fs::read(format!("{folder}{}", name.replace("MP4", "mp4"))).unwrap()
}

fn clean_with(file: &[u8], name: &str, policy: &CdrPolicy) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    let kind = gantry_identify::identify_bytes_with_name(file, Some(name)).file_type;
    protect_bytes(file, &kind, name, policy)
}

fn clean(file: &[u8], name: &str) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    clean_with(file, name, &CdrPolicy::default())
}

fn has(file: &[u8], what: &[u8]) -> bool {
    file.windows(what.len()).any(|part| part == what)
}

fn codes(report: &CdrAnalysisReport) -> Vec<&str> {
    let taken_out = report.sanitisation_items.iter().chain(&report.issue_items);
    taken_out.map(|item| item.code.as_str()).collect()
}

/// The boxes in `data` with where they start.
fn boxes(data: &[u8]) -> Vec<(usize, usize, [u8; 4])> {
    let (mut found, mut at) = (Vec::new(), 0);
    while at + 8 <= data.len() {
        let size = u32::from_be_bytes(data[at..at + 4].try_into().unwrap()) as usize;
        found.push((at, size, data[at + 4..at + 8].try_into().unwrap()));
        at += size.max(8);
    }
    found
}

#[test]
fn nothing_but_pictures_and_sound_is_left() {
    for name in FILES {
        let file = fixture(name);
        let (report, out) = clean(&file, name);
        assert_eq!(
            report.outcome,
            CdrOutcome::Sanitised,
            "{name}: {:?}",
            report.issue_items
        );
        let out = out.unwrap();
        for note in [
            &b"Alex"[..],
            b"Site visit",
            b"Interview",
            b"Dictation",
            b"-35.28",
            b"loci",
            b"\x88\x25",
            b"Apple",
            b"north gate",
            b"Lavf",
            b"x264",
            b"x265",
            b"tmcd",
            b"udta",
            b"Exif",
            b"LIST",
            b"ID3",
            b"TAG",
        ] {
            let note_is_there = has(&out, note);
            assert!(
                !note_is_there,
                "{:?} is in {name}",
                String::from_utf8_lossy(note)
            );
        }
        // It is still what it was, and there is nothing left to take out.
        let kind = |file: &[u8]| gantry_identify::identify_bytes(file).file_type;
        assert_eq!(kind(&out), kind(&file), "{name}");
        let (again, same) = clean(&out, name);
        assert_eq!(
            again.outcome,
            CdrOutcome::Clean,
            "{name}: {:?}",
            again.sanitisation_items
        );
        assert_eq!(same.unwrap(), out, "{name}");
    }
}

#[test]
fn the_report_says_what_was_taken_out() {
    let report = clean(&fixture("camera.mp4"), "camera.mp4").0;
    assert_eq!(
        codes(&report),
        ["MEDIA-METADATA", "MEDIA-TRACKS", "MEDIA-HIDDEN"]
    );
    let notes = &report.sanitisation_items[0].description;
    for note in ["the place", "a name", "a title"] {
        assert!(notes.contains(note), "{note} is not in {notes}");
    }
    assert!(report.sanitisation_items[1]
        .description
        .contains("subtitles"));
    let report = clean(&fixture("photo.heic"), "photo.heic").0;
    assert!(report.sanitisation_items[0]
        .description
        .contains("the place"));
}

#[test]
fn the_sound_is_copied_as_it_is() {
    let memo = fixture("memo.m4a");
    let out = clean(&memo, "memo.m4a").1.unwrap();
    let (at, size, _) = *boxes(&memo)
        .iter()
        .find(|(.., kind)| kind == b"mdat")
        .unwrap();
    assert!(out.ends_with(&memo[at + 8..at + size]));

    let voice = fixture("voice.wav");
    let out = clean(&voice, "voice.wav").1.unwrap();
    assert_eq!(out[44..], voice[voice.len() - (out.len() - 44)..]);
    assert_eq!(out.len(), 44 + 800 * 2);

    let song = fixture("song.mp3");
    let out = clean(&song, "song.mp3").1.unwrap();
    assert!(has(&song, &out), "the frames follow each other as before");
}

#[test]
fn a_policy_can_keep_notes_and_subtitles() {
    let mut policy = CdrPolicy::default();
    policy.media.metadata = PolicyAction::Allow;
    policy.media.other_tracks = PolicyAction::Allow;
    let (report, out) = clean_with(&fixture("camera.mp4"), "camera.mp4", &policy);
    let out = out.unwrap();
    assert!(has(&out, b"loci"), "the place");
    assert!(has(&out, b"north gate"), "the subtitles");
    let allowed: Vec<_> = report
        .allowed_items
        .iter()
        .map(|item| item.code.as_str())
        .collect();
    assert_eq!(allowed, ["MEDIA-METADATA", "MEDIA-TRACKS"]);
    let out = clean_with(&fixture("photo.heic"), "photo.heic", &policy)
        .1
        .unwrap();
    assert!(has(&out, b"Exif") && has(&out, b"Alex Example"));

    policy.media.metadata = PolicyAction::Disallow;
    let (report, out) = clean_with(&fixture("song.mp3"), "song.mp3", &policy);
    assert_eq!((report.outcome, out), (CdrOutcome::Disallowed, None));
}

#[test]
fn what_no_index_names_does_not_get_through() {
    let secret = b"the plans for the north gate".repeat(8);
    let mut second = (secret.len() as u32 + 8).to_be_bytes().to_vec();
    second.extend(b"mdat");
    second.extend(&secret);
    for name in ["camera.mp4", "photo.heic"] {
        let mut file = fixture(name);
        file.extend(&second);
        let (report, out) = clean(&file, name);
        assert!(codes(&report).contains(&"MEDIA-HIDDEN"), "{name}");
        assert!(!has(&out.unwrap(), b"the plans"), "{name}");
    }
    for name in ["song.mp3", "voice.wav"] {
        let mut file = fixture(name);
        file.extend(&secret);
        assert!(!has(&clean(&file, name).1.unwrap(), b"the plans"), "{name}");
    }
}

/// `file` with the first number after `table`, and what follows its header, replaced.
fn with_place(file: &[u8], table: &[u8; 4], place: u32) -> Vec<u8> {
    let at = file.windows(4).position(|part| part == table).unwrap() + 12;
    let mut file = file.to_vec();
    file[at..at + 4].copy_from_slice(&place.to_be_bytes());
    file
}

#[test]
fn an_index_that_points_to_the_wrong_place_is_refused() {
    let file = fixture("camera.mp4");
    let moov = boxes(&file)
        .iter()
        .find(|(.., kind)| kind == b"moov")
        .unwrap()
        .0;
    for place in [0, moov as u32, u32::MAX] {
        let (report, out) = clean(&with_place(&file, b"stco", place), "camera.mp4");
        assert_eq!(
            (report.outcome, out),
            (CdrOutcome::Disallowed, None),
            "{place}"
        );
        assert_eq!(report.issue_items[0].code, "MEDIA-MALFORMED");
    }
    // Two tracks that use the same data. The second track is the sound.
    let first = file.windows(4).position(|part| part == b"stco").unwrap() + 12;
    let video = u32::from_be_bytes(file[first..first + 4].try_into().unwrap());
    let sound = first
        + file[first..]
            .windows(4)
            .position(|part| part == b"stco")
            .unwrap()
        + 12;
    let mut twice = file.clone();
    twice[sound..sound + 4].copy_from_slice(&video.to_be_bytes());
    let (report, _) = clean(&twice, "camera.mp4");
    assert_eq!(report.outcome, CdrOutcome::Disallowed);
}

#[test]
fn recordings_that_open_other_files_or_are_encrypted_are_refused() {
    let file = fixture("memo.m4a");
    let at = file.windows(4).position(|part| part == b"url ").unwrap();
    // The flag that says that the sound is in the file itself.
    let mut outside = file.clone();
    assert_eq!(outside[at + 7], 1);
    outside[at + 7] = 0;
    let (report, out) = clean(&outside, "memo.m4a");
    assert!(out.is_none());
    assert!(
        codes(&report).contains(&"MEDIA-EXTERNAL"),
        "{:?}",
        codes(&report)
    );

    let mut encrypted = file.clone();
    let at = file.windows(4).position(|part| part == b"mp4a").unwrap();
    encrypted[at..at + 4].copy_from_slice(b"enca");
    let (report, out) = clean(&encrypted, "memo.m4a");
    assert_eq!((report.outcome, out), (CdrOutcome::Unsupported, None));
    assert!(report.issue_items[0].description.contains("encrypted"));
}

#[test]
fn a_fragment_that_starts_at_the_end_of_time_is_refused() {
    // Found by the fuzzer.
    let mut file = fixture("fragments.mp4");
    let at = file.windows(4).position(|part| part == b"tfdt").unwrap();
    assert_eq!(file[at + 4], 1, "the time has eight bytes");
    file[at + 8..at + 16].fill(0xFF);
    let (report, out) = clean(&file, "fragments.mp4");
    assert_eq!((report.outcome, out), (CdrOutcome::Disallowed, None));
}

#[test]
fn a_few_frames_are_not_a_recording() {
    // Found by the fuzzer: what was left of them was no longer known as sound.
    let song = fixture("song.mp3");
    let sound = clean(&song, "song.mp3").1.unwrap();
    let frame = sound.len() / 25;
    let tag = &song[..song.windows(2).position(|two| two == &sound[..2]).unwrap()];
    let short = [tag, &sound[..frame * 2]].concat();
    let (report, out) = clean(&short, "song.mp3");
    assert_eq!((report.outcome, out), (CdrOutcome::Disallowed, None));
}

#[test]
fn a_recording_with_the_name_of_a_page_is_refused() {
    let mut page = fixture("song.mp3");
    page.extend(b"<script>alert(1)</script>");
    for name in ["song.html", "song.svg"] {
        assert!(clean(&page, name).1.is_none(), "{name}");
    }
}

#[test]
fn damaged_files_do_no_harm() {
    // The same numbers every time.
    let mut seed = 7u32;
    let mut random = move |below: usize| {
        seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        (seed >> 8) as usize % below
    };
    for name in &FILES[..8] {
        let file = fixture(name);
        for end in (0..file.len()).step_by(file.len() / 60 + 1) {
            clean(&file[..end], name);
        }
        for _ in 0..300 {
            let mut damaged = file.clone();
            for _ in 0..=random(3) {
                let at = random(damaged.len());
                damaged[at] = random(256) as u8;
            }
            if let Some(out) = clean(&damaged, name).1 {
                let (report, same) = clean(&out, name);
                assert_eq!(
                    same.as_deref(),
                    Some(&out[..]),
                    "{name}: {:?}",
                    report.issue_items
                );
            }
        }
    }
}

#[test]
fn the_notes_are_all_but_the_pictures_and_the_sound() {
    for name in &FILES[..8] {
        let file = fixture(name);
        let notes = gantry_services::recording_notes(&file).unwrap();
        assert!(notes.len() < file.len(), "{name}");
        let is_sound = *name == "voice.wav" || *name == "song.mp3";
        assert!(!is_sound || notes.len() < 400, "{name}: {}", notes.len());
    }
    // Subtitles are between the pictures in the file, and are something that somebody wrote.
    let notes = gantry_services::recording_notes(&fixture("camera.mp4")).unwrap();
    assert!(has(&notes, b"Meet at the north gate") && has(&notes, b"Alex Example"));
    assert!(gantry_services::recording_notes(b"plain text").is_none());
}

/// The files in a ZIP archive with their names.
fn parts(file: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut archive = zip::ZipArchive::new(Cursor::new(file)).unwrap();
    let mut found = Vec::new();
    for at in 0..archive.len() {
        let mut part = archive.by_index(at).unwrap();
        let mut content = Vec::new();
        part.read_to_end(&mut content).unwrap();
        found.push((part.name().unwrap().into_owned(), content));
    }
    found
}

#[test]
fn a_presentation_keeps_its_video_without_the_notes() {
    for (name, slide, link) in [
        (
            "deck.pptx",
            "ppt/slides/_rels/slide1.xml.rels",
            "media1.mp4",
        ),
        (
            "deck.odp",
            "content.xml",
            "<draw:plugin xlink:href=\"ppt/media/media1.mp4\"",
        ),
    ] {
        let file = fixture(name);
        let is_video = |(name, _): &&(String, Vec<u8>)| name.ends_with(".mp4");
        let before = parts(&file);
        assert!(has(
            &before.iter().find(is_video).unwrap().1,
            b"Alex Example"
        ));

        let (report, out) = clean(&file, name);
        assert_eq!(
            report.outcome,
            CdrOutcome::Sanitised,
            "{:?}",
            report.issue_items
        );
        assert!(
            codes(&report).contains(&"MEDIA-METADATA"),
            "{:?}",
            codes(&report)
        );
        let out = out.unwrap();
        let after = parts(&out);
        let video = &after.iter().find(is_video).unwrap().1;
        assert_eq!(
            Some(video),
            clean(&fixture("camera.mp4"), "a.mp4").1.as_ref()
        );
        let slide = after.iter().find(|(name, _)| name == slide).unwrap();
        assert!(has(&slide.1, link.as_bytes()), "{name}");

        let (again, same) = clean(&out, name);
        assert_eq!(again.outcome, CdrOutcome::Clean, "{name}");
        assert_eq!(same.unwrap(), out);
    }
}

#[test]
fn a_book_has_only_what_books_are_made_of() {
    let package = br#"<package xmlns="http://www.idpf.org/2007/opf" version="3.0"><manifest><item id="a" href="a.xhtml" media-type="application/xhtml+xml"/><item id="v" href="v.mp4" media-type="video/mp4"/><item id="d" href="plan.docx" media-type="application/zip"/></manifest><spine><itemref idref="a"/></spine></package>"#;
    let container = br#"<container version="1.0" xmlns="urn:oasis:names:tc:opendocument:xmlns:container"><rootfiles><rootfile full-path="b/p.opf" media-type="application/oebps-package+xml"/></rootfiles></container>"#;
    let page = br#"<html xmlns="http://www.w3.org/1999/xhtml"><head><title>A</title></head><body><video src="v.mp4"></video></body></html>"#;
    let video = fixture("camera.mp4");
    let font = b"wOF2 and so on\0".to_vec();
    let mut book = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, content) in [
        ("mimetype", b"application/epub+zip".as_slice()),
        ("META-INF/container.xml", container),
        ("b/p.opf", package),
        ("b/a.xhtml", page),
        ("b/v.mp4", &video),
        ("b/f.woff2", &font),
        ("b/plan.docx", b"PK\x03\x04 a plan\0"),
        ("b/notes.txt", b"hidden\0data"),
    ] {
        let stored = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        book.start_file(name, stored).unwrap();
        book.write_all(content).unwrap();
    }
    let book = book.finish().unwrap().into_inner();
    let (report, out) = clean(&book, "book.epub");
    assert_eq!(report.engine, "epub-cdr");
    let after = parts(&out.unwrap());
    let names: Vec<&str> = after.iter().map(|(name, _)| name.as_str()).collect();
    let expected = [
        "mimetype",
        "META-INF/container.xml",
        "b/a.xhtml",
        "b/f.woff2",
        "b/p.opf",
        "b/v.mp4",
    ];
    assert_eq!(names, expected);
    assert!(!has(&after[5].1, b"Alex Example"));
    assert!(has(&after[4].1, b"v.mp4") && !has(&after[4].1, b"plan.docx"));
}
