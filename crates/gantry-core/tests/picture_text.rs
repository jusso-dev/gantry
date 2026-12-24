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
    let mut doc = Document::with_version("1.7");
    let pages = doc.new_object_id();
    let mut dict = dictionary! { "Type" => "XObject", "Subtype" => "Image" };
    for (key, value) in picture.iter() {
        dict.set(key.clone(), value.clone());
    }
    let picture = doc.add_object(Stream::new(dict, data));
    let content = doc.add_object(Stream::new(
        Dictionary::new(),
        b"q 595 0 0 842 0 0 cm /Im0 Do Q".to_vec(),
    ));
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
        (
            "fax",
            dictionary! {
                "Filter" => "CCITTFaxDecode", "ColorSpace" => "DeviceGray", "BitsPerComponent" => 1,
                "DecodeParms" => dictionary! { "K" => -1, "Columns" => i64::from(width), "Rows" => i64::from(height) },
            },
            fax,
        ),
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
    let (report, output) = redact_bytes_dlp(
        CARD,
        "image/png",
        "receipt.png",
        &DlpPolicy::preset_redact(),
    );
    assert!(report.blocked);
    assert!(output.is_none());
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

    let mut slow = SIDEWAYS.to_vec();
    slow.push(0); // so that it has not been read already
    let _no_time = FileTimer::at_most(Duration::ZERO);
    assert!(is_held(&slow, "slow.png"));
}
