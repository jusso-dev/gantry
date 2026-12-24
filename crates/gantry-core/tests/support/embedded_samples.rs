//! Documents with a file embedded in them.

use std::io::{Cursor, Write};
use std::path::Path;

use flate2::write::{GzEncoder, ZlibEncoder};
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

pub fn gzip(text: &str) -> Vec<u8> {
    let mut gz = GzEncoder::new(Vec::new(), Default::default());
    gz.write_all(text.as_bytes()).unwrap();
    gz.finish().unwrap()
}

fn zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, bytes) in entries {
        zip.start_file(*name, SimpleFileOptions::default()).unwrap();
        zip.write_all(bytes).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

pub fn ole2(streams: &[(&str, &[u8])]) -> Vec<u8> {
    let mut file = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
    for (name, content) in streams {
        file.create_storage_all(Path::new(name).parent().unwrap())
            .unwrap();
        let mut stream = file.create_stream(name).unwrap();
        stream.write_all(content).unwrap();
    }
    file.flush().unwrap();
    file.into_inner().into_inner()
}

/// The data Windows stores when someone drags a file into a document.
fn package(name: &str, content: &[u8]) -> Vec<u8> {
    let path = format!("C:\\Users\\a\\{name}\0");
    let mut out = 2u16.to_le_bytes().to_vec();
    out.extend(format!("{name}\0{path}").bytes());
    out.extend([0, 0, 3, 0]);
    out.extend((path.len() as u32).to_le_bytes());
    out.extend(path.bytes());
    out.extend((content.len() as u32).to_le_bytes());
    out.extend(content);
    out
}

pub fn ole10_native(name: &str, content: &[u8]) -> Vec<u8> {
    let data = package(name, content);
    [&(data.len() as u32).to_le_bytes()[..], &data].concat()
}

fn ppt(object: &[u8], compressed: bool) -> Vec<u8> {
    let mut data = object.to_vec();
    if compressed {
        let mut z = ZlibEncoder::new(
            (object.len() as u32).to_le_bytes().to_vec(),
            Default::default(),
        );
        z.write_all(object).unwrap();
        data = z.finish().unwrap();
    }
    let instance: u16 = if compressed { 0x10 } else { 0 };
    let mut stream = b"\x0f\x00\xe8\x03\x00\x00\x00\x00".to_vec();
    stream.extend(instance.to_le_bytes());
    stream.extend(0x1011u16.to_le_bytes());
    stream.extend((data.len() as u32).to_le_bytes());
    stream.extend(data);
    ole2(&[("/PowerPoint Document", &stream)])
}

pub fn docx(part: &str, content: &[u8]) -> Vec<u8> {
    let types = r#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/></Types>"#;
    let document = r#"<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>See attached</w:t></w:r></w:p></w:body></w:document>"#;
    zip(&[
        ("[Content_Types].xml", types.as_bytes()),
        ("word/document.xml", document.as_bytes()),
        (part, content),
    ])
}

fn xlsx(text: &str) -> Vec<u8> {
    let types = r#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>"#;
    let strings = format!(
        r#"<?xml version="1.0"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><si><t>{}</t></si></sst>"#,
        text.replace('&', "&amp;").replace('<', "&lt;")
    );
    zip(&[
        ("[Content_Types].xml", types.as_bytes()),
        ("xl/sharedStrings.xml", strings.as_bytes()),
    ])
}

pub fn odt(part: &str, content: &[u8]) -> Vec<u8> {
    let body = r#"<?xml version="1.0"?><office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"/>"#;
    zip(&[
        ("mimetype", b"application/vnd.oasis.opendocument.text"),
        ("content.xml", body.as_bytes()),
        (part, content),
    ])
}

fn rtf(class: &str, data: &[u8]) -> Vec<u8> {
    let mut object = vec![1, 5, 0, 0, 2, 0, 0, 0];
    object.extend((class.len() as u32 + 1).to_le_bytes());
    object.extend(class.bytes().chain([0]));
    object.extend([0; 8]);
    object.extend((data.len() as u32).to_le_bytes());
    object.extend(data);
    let hex: String = object.iter().map(|b| format!("{b:02x}")).collect();
    let lines: Vec<_> = hex
        .as_bytes()
        .chunks(64)
        .map(|l| std::str::from_utf8(l).unwrap())
        .collect();
    format!(
        "{{\\rtf1 See attached {{\\object\\objemb{{\\*\\objclass {class}}}{{\\*\\objdata {}}}}}}}",
        lines.join("\r\n")
    )
    .into_bytes()
}

/// `text` embedded in every kind of document: how, the document's name, and its content. Shared with
/// the assurance matrix in `gantry-server`.
pub fn samples(text: &str) -> Vec<(&'static str, &'static str, Vec<u8>)> {
    let native = ole10_native("plan.txt.gz", &gzip(text));
    let storage = ole2(&[("/\u{1}Ole10Native", &native)]);
    let content = format!(
        r#"<?xml version="1.0"?><office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0"><text:p>{}</text:p></office:document-content>"#,
        text.replace('&', "&amp;").replace('<', "&lt;")
    );
    vec![
        (
            "Word 97 package",
            "a.doc",
            ole2(&[
                ("/WordDocument", b"See attached"),
                ("/ObjectPool/_1/\u{1}Ole10Native", &native),
            ]),
        ),
        (
            "Excel 97 package",
            "a.xls",
            ole2(&[
                ("/Workbook", b"See attached"),
                ("/MBD0001/\u{1}ole10native", &native),
            ]),
        ),
        ("PowerPoint 97 object", "a.ppt", ppt(&storage, true)),
        (
            "PowerPoint 97 object, stored",
            "a.ppt",
            ppt(&storage, false),
        ),
        (
            "Word package",
            "a.docx",
            docx("word/embeddings/oleObject1.bin", &storage),
        ),
        (
            "Word with a workbook",
            "a.docx",
            docx("word/embeddings/Sheet1.xlsx", &xlsx(text)),
        ),
        ("OpenDocument package", "a.odt", odt("Object 1", &storage)),
        (
            "OpenDocument object",
            "a.odt",
            odt("Object 1/content.xml", content.as_bytes()),
        ),
        (
            "RTF package",
            "a.rtf",
            rtf("Package", &package("plan.txt.gz", &gzip(text))),
        ),
        (
            "RTF with a workbook",
            "a.rtf",
            rtf("Excel.Sheet.12", &ole2(&[("/Package", &xlsx(text))])),
        ),
    ]
}

/// A binary Excel workbook with `text` as a shared string and `number` typed into a cell.
pub fn xlsb(text: &str, number: f64) -> Vec<u8> {
    let types = r#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="bin" ContentType="application/vnd.ms-excel.sheet.binary.macroEnabled.main"/></Types>"#;
    let record = |kind: u8, data: &[u8]| [&[kind, data.len() as u8][..], data].concat();
    let units: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut string = vec![0];
    string.extend((units.len() as u32 / 2).to_le_bytes());
    string.extend(units);
    let cell = [&[0; 8][..], &number.to_le_bytes()].concat();
    zip(&[
        ("[Content_Types].xml", types.as_bytes()),
        ("xl/workbook.bin", &[0x83, 0x01, 0, 0x84, 0x01, 0]),
        ("xl/worksheets/sheet1.bin", &record(5, &cell)),
        ("xl/sharedStrings.bin", &record(19, &string)),
    ])
}

/// An Excel 97 workbook with `text` in the shared table, cut in two as Excel does when the table is
/// long, and `number` typed into a cell.
pub fn xls(text: &str, number: f64) -> Vec<u8> {
    let record = |kind: u16, data: &[u8]| {
        let head = [kind.to_le_bytes(), (data.len() as u16).to_le_bytes()].concat();
        [&head, data].concat()
    };
    let start = |kind: u8| record(0x0809, &[&[0, 6, kind, 0][..], &[0; 12]].concat());
    let end = record(0x000A, &[]);
    let units: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let (first, rest) = units.split_at(units.len().min(4));
    let length = (units.len() as u16 / 2).to_le_bytes();
    let table = [&[1, 0, 0, 0, 1, 0, 0, 0][..], &length, &[1], first].concat();
    let strings = [
        record(0x00FC, &table),
        record(0x003C, &[&[1], rest].concat()),
    ]
    .concat();
    let sheet = |at: u32| {
        record(
            0x0085,
            &[&at.to_le_bytes()[..], &[0, 0, 1, 0, b'A']].concat(),
        )
    };
    let position = start(5).len() + sheet(0).len() + strings.len() + end.len();
    let cell = record(0x0203, &[&[0; 6][..], &number.to_le_bytes()].concat());
    let globals = [start(5), sheet(position as u32), strings, end.clone()].concat();
    ole2(&[("/Workbook", &[globals, start(0x10), cell, end].concat())])
}
