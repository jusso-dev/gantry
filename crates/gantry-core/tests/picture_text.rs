//! Markings and card numbers in pictures and scanned pages.

use std::io::{Cursor, Write};
use std::path::Path;
use std::sync::Once;
use std::time::Duration;

use gantry_core::marking_detector::{inspect_file_markings_and_keywords, ContentInspectionReport};
use gantry_markings::{au_pspf_ism_config, ClassificationEngine};
use gantry_models::DirectionalPolicy;
use gantry_services::dlp::{redact_bytes_dlp, scan_bytes_dlp, DlpPolicy};
use gantry_services::picture_text::{enable, FileTimer};
use lopdf::{dictionary, Dictionary, Document, Object, Stream};

const SCAN: &[u8] = include_bytes!("fixtures/pictures/scan.jpg");
const SIDEWAYS: &[u8] = include_bytes!("fixtures/pictures/sideways.png");
const TWO_PAGES: &[u8] = include_bytes!("fixtures/pictures/two-pages.tif");
const CARD: &[u8] = include_bytes!("fixtures/pictures/card.png");
const UNMARKED: &[u8] = include_bytes!("fixtures/pictures/unmarked.png");
const TGA: &[u8] = include_bytes!("fixtures/pictures/marked.tga");
/// Each has an empty first frame and a marking on the second.
const ANIMATED: [(&str, &[u8]); 3] = [
    ("a.gif", include_bytes!("fixtures/pictures/animated.gif")),
    ("a.png", include_bytes!("fixtures/pictures/animated.png")),
    ("a.webp", include_bytes!("fixtures/pictures/animated.webp")),
];

fn start() {
    static MODELS: Once = Once::new();
    MODELS.call_once(|| {
        let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../models/ocr");
        enable(&folder, Duration::from_secs(120)).unwrap();
    });
}

fn inspect(bytes: &[u8], name: &str) -> ContentInspectionReport {
    start();
    inspect_file_markings_and_keywords(
        bytes,
        name,
        "OFFICIAL",
        "OFFICIAL",
        &DirectionalPolicy::default(),
        &ClassificationEngine::new(au_pspf_ism_config()).unwrap(),
    )
}

/// A PDF whose only page is a picture, as a scanner makes.
fn scanned_pdf(picture: Dictionary, data: Vec<u8>) -> Vec<u8> {
    pdf(
        Document::with_version("1.7"),
        picture,
        data,
        b"q 595 0 0 842 0 0 cm /Im0 Do Q",
    )
}

fn pdf(mut doc: Document, picture: Dictionary, data: Vec<u8>, content: &[u8]) -> Vec<u8> {
    let pages = doc.new_object_id();
    let mut dict = dictionary! { "Type" => "XObject", "Subtype" => "Image" };
    for (key, value) in picture.iter() {
        dict.set(key.clone(), value.clone());
    }
    let picture = doc.add_object(Stream::new(dict, data));
    let content = doc.add_object(Stream::new(Dictionary::new(), content.to_vec()));
    let page = doc.add_object(dictionary! {
        "Type" => "Page", "Parent" => pages, "Contents" => content,
        "MediaBox" => vec![0.into(), 0.into(), 595.into(), 842.into()],
        "Resources" => dictionary! { "XObject" => dictionary! { "Im0" => picture } },
    });
    doc.objects.insert(
        pages,
        Object::Dictionary(dictionary! {
            "Type" => "Pages", "Kids" => vec![page.into()], "Count" => 1,
        }),
    );
    let catalog = doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages });
    doc.trailer.set("Root", catalog);
    let mut out = Vec::new();
    doc.save_to(&mut out).unwrap();
    out
}

fn sized(width: u32, height: u32, more: Dictionary) -> Dictionary {
    let mut dict = dictionary! { "Width" => i64::from(width), "Height" => i64::from(height) };
    for (key, value) in more.iter() {
        dict.set(key.clone(), value.clone());
    }
    dict
}

fn upright_scan() -> image::GrayImage {
    image::load_from_memory(SCAN).unwrap().into_luma8()
}

#[test]
fn markings_in_pictures_are_found() {
    for (bytes, name, marking) in [
        (SCAN, "scan.jpg", "PROTECTED"),
        (SIDEWAYS, "scan.png", "SECRET"),
        (TWO_PAGES, "fax.tif", "SECRET"), // on the second page
        (TGA, "banner.tga", "PROTECTED"),
        // The name does not matter.
        (SCAN, "notes.txt", "PROTECTED"),
        (SCAN, "message.eml", "PROTECTED"),
        (TGA, "banner", "PROTECTED"),
    ] {
        let report = inspect(bytes, name);
        assert_eq!(
            report.highest_detected_marking.as_deref(),
            Some(marking),
            "{name}"
        );
        assert!(report.exceeds_target_classification, "{name}");
    }
    let report = inspect(UNMARKED, "letter.png");
    assert_eq!(report.highest_detected_marking, None);
    assert!(report.hold_reasons.is_empty(), "{report:?}");
}

#[test]
fn markings_in_scanned_pdfs_are_found() {
    let scan = upright_scan();
    let (width, height) = scan.dimensions();
    let is_black = |x: u32, y: u32| x < width && scan.get_pixel(x, y).0[0] < 120;

    // One bit for each pixel, eight to a byte, where 1 is white.
    let bits: Vec<u8> = (0..height)
        .flat_map(|y| (0..width.div_ceil(8)).map(move |byte| (y, byte)))
        .map(|(y, byte)| {
            (0..8).fold(0, |all, bit| {
                (all << 1) | u8::from(!is_black(byte * 8 + bit, y))
            })
        })
        .collect();
    let mut fax = fax::encoder::Encoder::new(fax::VecWriter::new());
    for y in 0..height {
        let line = (0..width).map(|x| {
            if is_black(x, y) {
                fax::Color::Black
            } else {
                fax::Color::White
            }
        });
        fax.encode_line(line, u16::try_from(width).unwrap())
            .unwrap();
    }
    let fax = fax.finish().unwrap().finish();

    let fax_dict = || {
        dictionary! {
            "Filter" => "CCITTFaxDecode", "ColorSpace" => "DeviceGray", "BitsPerComponent" => 1,
            "DecodeParms" => dictionary! { "K" => -1, "Columns" => i64::from(width), "Rows" => i64::from(height) },
        }
    };
    // Most of the page is there, with the marking at the top, but the end is not.
    let part = fax[..fax.len() * 9 / 10].to_vec();
    let report = inspect(
        &scanned_pdf(sized(width, height, fax_dict()), part),
        "part.pdf",
    );
    assert_eq!(
        report.highest_detected_marking.as_deref(),
        Some("PROTECTED")
    );
    assert!(
        report.hold_reasons.iter().any(|r| r.contains("cut short")),
        "{report:?}"
    );

    for (kind, dict, data) in [
        (
            "JPEG",
            dictionary! { "Filter" => "DCTDecode", "ColorSpace" => "DeviceGray", "BitsPerComponent" => 8 },
            SCAN.to_vec(),
        ),
        (
            "black and white",
            dictionary! { "ColorSpace" => "DeviceGray", "BitsPerComponent" => 1 },
            bits,
        ),
        ("fax", fax_dict(), fax),
    ] {
        let report = inspect(&scanned_pdf(sized(width, height, dict), data), "scan.pdf");
        assert_eq!(
            report.highest_detected_marking.as_deref(),
            Some("PROTECTED"),
            "{kind}: {report:?}"
        );
    }
}

#[test]
fn markings_in_a_picture_in_a_word_document_are_found() {
    let mut docx = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, body) in [
        ("[Content_Types].xml", b"<Types/>".as_slice()),
        (
            "word/document.xml",
            b"<w:document><w:t>See the picture</w:t></w:document>",
        ),
        ("word/media/image1.jpeg", SCAN),
    ] {
        docx.start_file(name, zip::write::SimpleFileOptions::default())
            .unwrap();
        docx.write_all(body).unwrap();
    }
    let report = inspect(&docx.finish().unwrap().into_inner(), "report.docx");
    assert_eq!(
        report.highest_detected_marking.as_deref(),
        Some("PROTECTED")
    );
}

/// A legacy Office or Outlook file with one stream.
fn legacy_file(stream: &str, content: &[u8]) -> Vec<u8> {
    let mut file = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
    if let Some(folder) = Path::new(stream).parent() {
        file.create_storage_all(folder).unwrap();
    }
    let mut written = file.create_stream(stream).unwrap();
    written.write_all(content).unwrap();
    drop(written);
    file.into_inner().into_inner()
}

/// `picture` as Office stores it, with the number for its type.
fn stored(kind: u16, picture: &[u8]) -> Vec<u8> {
    let mut out = [0u16.to_le_bytes(), kind.to_le_bytes()].concat();
    out.extend((picture.len() as u32 + 17).to_le_bytes());
    out.extend([0; 17]);
    out.extend(picture);
    out
}

fn rtf_with(picture: &[u8], kind: &str) -> Vec<u8> {
    let digits: String = picture.iter().map(|b| format!("{b:02x}")).collect();
    format!(r"{{\rtf1 See below. {{\pict\{kind}\picw909 {digits}}}}}").into_bytes()
}

#[test]
fn pictures_in_older_office_files_are_read() {
    const JPEG: u16 = 0xF01D;
    const PNG: u16 = 0xF01E;
    let mut workbook = vec![0x09, 0x08, 0, 0];
    for part in stored(JPEG, SCAN).chunks(8224) {
        workbook.extend([0xEB, 0]);
        workbook.extend((part.len() as u16).to_le_bytes());
        workbook.extend(part);
    }
    workbook.extend([0x0A, 0, 0, 0]);
    let attachment = "/__attach_version1.0_#00000000/__substg1.0_37010102";
    for (name, bytes, marking) in [
        (
            "a.ppt",
            legacy_file("/Pictures", &stored(JPEG, SCAN)),
            "PROTECTED",
        ),
        (
            "a.doc",
            legacy_file("/Data", &stored(PNG, SIDEWAYS)),
            "SECRET",
        ),
        ("a.xls", legacy_file("/Workbook", &workbook), "PROTECTED"),
        ("a.msg", legacy_file(attachment, SCAN), "PROTECTED"),
        ("a.rtf", rtf_with(SCAN, "jpegblip"), "PROTECTED"),
    ] {
        let report = inspect(&bytes, name);
        let found = report.highest_detected_marking.as_deref();
        assert_eq!(found, Some(marking), "{name}: {report:?}");
    }
    let clean = legacy_file("/Pictures", &stored(PNG, UNMARKED));
    let report = inspect(&clean, "a.ppt");
    assert!(report.hold_reasons.is_empty(), "{report:?}");
    let damaged = legacy_file("/Pictures", &stored(PNG, &SIDEWAYS[..SIDEWAYS.len() / 2]));
    let report = inspect(&damaged, "a.ppt");
    let is_held = |r: &String| r.contains("could not be read");
    assert!(report.hold_reasons.iter().any(is_held), "{report:?}");

    for (name, bytes) in [
        ("a.ppt", legacy_file("/Pictures", &stored(PNG, CARD))),
        ("a.msg", legacy_file(attachment, CARD)),
        ("a.rtf", rtf_with(CARD, "pngblip")),
    ] {
        let report = scan_bytes_dlp(&bytes, "", name, &DlpPolicy::preset_strict());
        let has_card = report.findings.iter().any(|f| f.rule_id == "DLP-CC-LUHN");
        assert!(has_card, "{name}: {:?}", report.findings);
        let (report, output) = redact_bytes_dlp(&bytes, "", name, &DlpPolicy::preset_redact());
        assert!(report.blocked && output.is_none(), "{name}");
    }
}

#[test]
fn a_card_number_in_a_picture_is_found_and_never_released_as_redacted() {
    start();
    let has_card = |bytes: &[u8]| {
        scan_bytes_dlp(
            bytes,
            "image/png",
            "receipt.png",
            &DlpPolicy::preset_strict(),
        )
        .findings
        .iter()
        .any(|f| f.rule_id == "DLP-CC-LUHN")
    };
    assert!(has_card(CARD));
    assert!(!has_card(UNMARKED));
    for name in ["receipt.txt", "receipt.xml"] {
        let report = scan_bytes_dlp(CARD, "", name, &DlpPolicy::preset_strict());
        assert!(!report.findings.is_empty(), "{name}");
        let (report, output) = redact_bytes_dlp(CARD, "", name, &DlpPolicy::preset_redact());
        assert!(report.blocked && output.is_none(), "{name}");

        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        zip.start_file(name, zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(CARD).unwrap();
        let zip = zip.finish().unwrap().into_inner();
        let (report, output) = redact_bytes_dlp(&zip, "", "a.zip", &DlpPolicy::preset_redact());
        assert!(report.blocked && output.is_none(), "{name} in a ZIP file");
    }
    let (report, output) = redact_bytes_dlp(
        CARD,
        "image/png",
        "receipt.png",
        &DlpPolicy::preset_redact(),
    );
    assert!(report.blocked);
    assert!(output.is_none());
}

#[test]
fn a_marking_on_a_later_frame_is_found() {
    for (name, bytes) in ANIMATED {
        let report = inspect(bytes, name);
        assert_eq!(
            report.highest_detected_marking.as_deref(),
            Some("PROTECTED"),
            "{name}"
        );
    }
}

/// An EMF drawing with a line of text and a picture, as a chart pasted from another program is.
fn emf_drawing(text: &str, picture: Option<&image::GrayImage>) -> Vec<u8> {
    let numbers = |list: &[u32]| -> Vec<u8> { list.iter().flat_map(|n| n.to_le_bytes()).collect() };
    let mut head = vec![0; 80];
    head[32..36].copy_from_slice(b" EMF");
    let letters: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let line = [
        numbers(&[0; 9]),
        numbers(&[text.len() as u32, 76, 0, 0, 0, 0, 0, 0]),
        letters,
    ];
    let mut records = vec![(1, head), (84, line.concat())];
    if let Some(picture) = picture {
        let mut bmp = Cursor::new(Vec::new());
        picture.write_to(&mut bmp, image::ImageFormat::Bmp).unwrap();
        let bmp = bmp.into_inner();
        let dots = u32::from_le_bytes(bmp[10..14].try_into().unwrap()) - 14;
        let place = [
            numbers(&[0; 10]),
            numbers(&[80, dots, 80 + dots, bmp.len() as u32 - 14 - dots]),
            numbers(&[0; 4]),
            bmp[14..].to_vec(),
        ];
        records.push((81, place.concat()));
    }
    let mut out = Vec::new();
    for (kind, body) in records {
        out.extend(numbers(&[kind, body.len() as u32 + 8]));
        out.extend(body);
    }
    out
}

#[test]
fn drawings_are_read_wherever_they_are() {
    let labelled = emf_drawing("SECRET network plan", None);
    let scanned = emf_drawing("Figure 1", Some(&upright_scan()));
    let mut docx = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, body) in [
        ("[Content_Types].xml", b"<Types/>".as_slice()),
        (
            "word/document.xml",
            b"<w:document><w:t>See below</w:t></w:document>",
        ),
        ("word/media/image1.emf", &labelled),
    ] {
        docx.start_file(name, zip::write::SimpleFileOptions::default())
            .unwrap();
        docx.write_all(body).unwrap();
    }
    let docx = docx.finish().unwrap().into_inner();
    let mut packed = flate2::write::ZlibEncoder::new(vec![0; 16 + 34], Default::default());
    packed.write_all(&labelled).unwrap();
    let packed = packed.finish().unwrap();
    let mut record = [0u16.to_le_bytes(), 0xF01Au16.to_le_bytes()].concat();
    record.extend((packed.len() as u32).to_le_bytes());
    record.extend(packed);
    for (name, bytes, marking) in [
        ("plan.emf", labelled.clone(), "SECRET"),
        ("scan.emf", scanned, "PROTECTED"),
        ("plan.docx", docx, "SECRET"),
        ("plan.doc", legacy_file("/Data", &record), "SECRET"),
        ("plan.rtf", rtf_with(&labelled, "emfblip"), "SECRET"),
    ] {
        let report = inspect(&bytes, name);
        let found = report.highest_detected_marking.as_deref();
        assert_eq!(found, Some(marking), "{name}: {report:?}");
    }
    let card = emf_drawing("Card 4111 1111 1111 1111", None);
    for (name, bytes) in [
        ("a.emf", card.clone()),
        ("a.rtf", rtf_with(&card, "emfblip")),
    ] {
        let report = scan_bytes_dlp(&bytes, "", name, &DlpPolicy::preset_strict());
        let has_card = report.findings.iter().any(|f| f.rule_id == "DLP-CC-LUHN");
        assert!(has_card, "{name}: {:?}", report.findings);
    }
}

/// Some scanners cut a page into strips, and the cuts go through the letters.
#[test]
fn a_page_stored_as_strips_is_put_together() {
    let scan = upright_scan();
    let (width, height) = scan.dimensions();
    for rows in [6u32, 40] {
        let mut doc = Document::with_version("1.7");
        let pages = doc.new_object_id();
        let mut names = Dictionary::new();
        let mut content = String::new();
        let scale = 842.0 / f64::from(height);
        for (n, top) in (0..height).step_by(rows as usize).enumerate() {
            let rows = rows.min(height - top);
            let from = (top * width) as usize;
            let dots = scan.as_raw()[from..from + (rows * width) as usize].to_vec();
            let mut dict = sized(
                width,
                rows,
                dictionary! { "ColorSpace" => "DeviceGray", "BitsPerComponent" => 8 },
            );
            dict.set("Type", "XObject");
            dict.set("Subtype", "Image");
            let strip = doc.add_object(Stream::new(dict, dots));
            names.set(format!("Im{n}"), strip);
            let (tall, bottom) = (
                f64::from(rows) * scale,
                842.0 - f64::from(top + rows) * scale,
            );
            content += &format!("q 595 0 0 {tall:.3} 0 {bottom:.3} cm /Im{n} Do Q\n");
        }
        let content = doc.add_object(Stream::new(Dictionary::new(), content.into_bytes()));
        let page = doc.add_object(dictionary! {
            "Type" => "Page", "Parent" => pages, "Contents" => content,
            "Resources" => dictionary! { "XObject" => names },
        });
        doc.objects.insert(
            pages,
            Object::Dictionary(dictionary! {
                "Type" => "Pages", "Kids" => vec![page.into()], "Count" => 1,
            }),
        );
        let catalog = doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages });
        doc.trailer.set("Root", catalog);
        let mut out = Vec::new();
        doc.save_to(&mut out).unwrap();
        let report = inspect(&out, "scan.pdf");
        assert_eq!(
            report.highest_detected_marking.as_deref(),
            Some("PROTECTED"),
            "{rows} rows each: {report:?}"
        );
        assert!(
            report.hold_reasons.iter().all(|r| !r.contains("read")),
            "{report:?}"
        );
    }
}

#[test]
fn a_picture_drawn_from_within_a_page_is_read() {
    let mut page = b"q 595 0 0 842 0 0 cm BI /W 909 /H 1285 /BPC 8 /CS /G /F /DCT ID ".to_vec();
    page.extend_from_slice(SCAN);
    page.extend_from_slice(b" EI Q");
    let empty = sized(
        1,
        1,
        dictionary! { "ColorSpace" => "DeviceGray", "BitsPerComponent" => 8 },
    );
    let report = inspect(
        &pdf(Document::with_version("1.7"), empty, vec![255], &page),
        "scan.pdf",
    );
    assert_eq!(
        report.highest_detected_marking.as_deref(),
        Some("PROTECTED"),
        "{report:?}"
    );
}

/// Two files can hold the same picture data and mean different things by it.
#[test]
fn what_was_read_in_one_pdf_is_not_reused_for_another() {
    let with_side = |side: i64| {
        let mut doc = Document::with_version("1.7");
        let side = doc.add_object(Object::Integer(side));
        let dict = dictionary! {
            "Width" => side, "Height" => side,
            "ColorSpace" => "DeviceGray", "BitsPerComponent" => 8,
        };
        inspect(&pdf(doc, dict, vec![0], b"/Im0 Do"), "a.pdf")
    };
    assert!(with_side(1).hold_reasons.is_empty());
    assert!(
        !with_side(100).hold_reasons.is_empty(),
        "99.99% of it is missing"
    );
}

/// A scan that could not be read is not the same as one with nothing in it.
#[test]
fn a_picture_that_could_not_be_read_is_held() {
    let is_held = |bytes: &[u8], name: &str| {
        let report = inspect(bytes, name);
        report
            .hold_reasons
            .iter()
            .any(|r| r.contains("could not be read"))
    };
    assert!(is_held(&SIDEWAYS[..SIDEWAYS.len() / 2], "damaged.png"));
    let jbig2 = dictionary! { "Filter" => "JBIG2Decode", "ColorSpace" => "DeviceGray", "BitsPerComponent" => 1 };
    assert!(is_held(
        &scanned_pdf(sized(900, 1200, jbig2), vec![0; 64]),
        "scan.pdf"
    ));

    // Missing its last pixel, and a small file that unpacks to far more than its size allows.
    let grey = || dictionary! { "ColorSpace" => "DeviceGray", "BitsPerComponent" => 8 };
    let pixels = |count: usize| scanned_pdf(sized(100, 100, grey()), vec![255; count]);
    assert!(!is_held(&pixels(10_000), "whole.pdf"));
    assert!(is_held(&pixels(9_999), "short.pdf"));
    let mut bomb = Stream::new(sized(100, 100, grey()), vec![255; 4 << 20]);
    bomb.compress().unwrap();
    assert!(bomb.content.len() < 10_000);
    assert!(is_held(&scanned_pdf(bomb.dict, bomb.content), "bomb.pdf"));

    // It must not have been read already, or the answer is known.
    let mut other = image::load_from_memory(SIDEWAYS).unwrap().into_luma8();
    other.put_pixel(3, 3, image::Luma([7]));
    let mut slow = Cursor::new(Vec::new());
    other.write_to(&mut slow, image::ImageFormat::Png).unwrap();
    let _no_time = FileTimer::at_most(Duration::ZERO);
    assert!(is_held(slow.get_ref(), "slow.png"));
}
