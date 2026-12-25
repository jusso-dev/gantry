//! Finding and opening the pictures and drawings in legacy Office files and RTF.
#![no_main]
use std::io::{Cursor, Write};
use std::sync::Once;
use std::time::Duration;

use gantry_services::drawings::read_drawing;
use gantry_services::picture_text::{enable_without_models, read_picture};
use gantry_services::{read_ole2, rtf_objects};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    gantry_fuzz::let_qr_library_panic();
    static START: Once = Once::new();
    START.call_once(|| enable_without_models(Duration::from_secs(5)));
    let Some((kind, rest)) = data.split_first() else {
        return;
    };
    let mut pictures = Vec::new();
    if kind % 4 == 3 {
        pictures.push(rest.to_vec());
    } else if kind % 4 == 0 {
        let rtf = [br"{\rtf1{\pict", rest].concat();
        if let Some(Ok(files)) = rtf_objects(&rtf) {
            pictures.extend(files.into_iter().map(|file| file.bytes));
        }
    } else {
        let stream = if kind % 4 == 1 { "/Workbook" } else { "/Data" };
        let mut file = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
        file.create_stream(stream).unwrap().write_all(rest).unwrap();
        let file = file.into_inner().into_inner();
        if let Some(Ok(streams)) = read_ole2(&file, 1 << 20) {
            let files = streams.into_iter().filter(|s| s.embedded.is_some());
            pictures.extend(files.map(|s| s.bytes));
        }
    }
    for picture in pictures {
        let _ = read_picture(&picture, "picture 1");
        for picture in read_drawing(&picture).map_or(Vec::new(), |d| d.pictures) {
            let _ = read_picture(&picture, "");
        }
    }
});
