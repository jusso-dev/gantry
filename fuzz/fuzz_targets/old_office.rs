//! Files of old Office versions and mails of Outlook. The parts come from the fuzzer, and are put into a
//! file that can be opened, because random bytes hardly ever are one.
#![no_main]
use std::io::{Cursor, Write};

use gantry_services::{old_office_text, safe_text, HiddenTextAnalyzerService};
use libfuzzer_sys::fuzz_target;

fn file(streams: &[(&str, &[u8])]) -> Option<Vec<u8>> {
    let mut file = cfb::CompoundFile::create(Cursor::new(Vec::new())).ok()?;
    for (path, content) in streams {
        let (folder, _) = path.rsplit_once('/')?;
        if !folder.is_empty() {
            file.create_storage_all(folder).ok()?;
        }
        file.create_stream(path).ok()?.write_all(content).ok()?;
    }
    file.flush().ok()?;
    Some(file.into_inner().into_inner())
}

fuzz_target!(|data: &[u8]| {
    let Some((kind, data)) = data.split_first() else {
        return;
    };
    let (first, second) = data.split_at(data.len() / 2);
    let size = (data.len() as u32).to_le_bytes();
    let rtf = [&size, &size, b"LZFu", &[0; 4], data].concat();
    let attachment = "/__attach_version1.0_#00000000/__substg1.0_37010102";
    let made = match kind % 6 {
        0 => file(&[("/WordDocument", first), ("/1Table", second), ("/0Table", second)]),
        1 => file(&[("/Workbook", data)]),
        2 => file(&[("/PowerPoint Document", data)]),
        3 => file(&[("/__properties_version1.0", first), ("/__substg1.0_10090102", &rtf)]),
        4 => file(&[("/__properties_version1.0", first), ("/__substg1.0_10130102", second)]),
        _ => file(&[("/__properties_version1.0", first), (attachment, second)]),
    };
    if let Some(file) = made {
        let _ = old_office_text(&file);
        let _ = safe_text(&file, "a.msg");
        let _ = HiddenTextAnalyzerService::hidden(&file, "a.msg");
    }
});
