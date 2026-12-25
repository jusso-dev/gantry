//! QR codes are found wherever a picture can be, and can be taken out when a file is cleaned.

use std::collections::BTreeMap;
use std::io::{Cursor, Write};
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use gantry_identify::identify_bytes_with_name;
use gantry_models::{CdrOutcome, CdrPolicy, FileInfo, PolicyAction, DEFAULT_CLASSIFICATION};
use gantry_services::cdr::protect_bytes;
use gantry_services::{
    scan_bytes_dlp, DefaultSignatureProvider, DlpPolicy, NoopListLookup, QrCodeReaderService,
    ServiceOutput, ServiceRequest,
};
use image::{DynamicImage, GrayImage, ImageFormat, Luma};
use lopdf::{dictionary, Document, Object, Stream};
use qrcode::render::unicode::Dense1x2;
use qrcode::{Color, QrCode};
use zip::write::SimpleFileOptions;

const LINK: &str = "https://login.example.com/verify?session=8f14e45fceea167a5a36dedd4bea2543";

fn picture() -> GrayImage {
    let code = QrCode::new(LINK).unwrap();
    code.render::<Luma<u8>>().module_dimensions(4, 4).build()
}

fn encoded(format: ImageFormat) -> Vec<u8> {
    let mut out = Cursor::new(Vec::new());
    let picture = DynamicImage::ImageLuma8(picture()).into_rgb8();
    picture.write_to(&mut out, format).unwrap();
    out.into_inner()
}

/// A page that draws picture `X1`, and `content`.
fn pdf(stored: Option<Stream>, content: Vec<u8>) -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    let mut resources = dictionary! {};
    if let Some(stored) = stored {
        let id = doc.add_object(stored);
        resources.set("XObject", dictionary! { "X1" => id });
    }
    let resources = doc.add_object(resources);
    let content = doc.add_object(Stream::new(dictionary! {}, content));
    let pages = doc.new_object_id();
    let page = doc.add_object(dictionary! {
        "Type" => "Page", "Parent" => pages, "Contents" => content, "Resources" => resources,
        "MediaBox" => vec![0.into(), 0.into(), 595.into(), 842.into()],
    });
    let kids: Vec<Object> = vec![page.into()];
    let tree = dictionary! { "Type" => "Pages", "Kids" => kids, "Count" => 1 };
    doc.objects.insert(pages, Object::Dictionary(tree));
    let root = doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages });
    doc.trailer.set("Root", root);
    let mut out = Vec::new();
    doc.save_to(&mut out).unwrap();
    out
}

fn stored_picture(filter: Option<&str>, data: Vec<u8>) -> Stream {
    let (width, height) = picture().dimensions();
    let mut dict = dictionary! {
        "Type" => "XObject", "Subtype" => "Image", "Width" => width as i64, "Height" => height as i64,
        "ColorSpace" => if filter.is_some() { "DeviceRGB" } else { "DeviceGray" },
        "BitsPerComponent" => 8,
    };
    if let Some(filter) = filter {
        dict.set("Filter", filter);
    }
    Stream::new(dict, data)
}

const SHOW: &[u8] = b"q 200 0 0 200 100 500 cm /X1 Do Q";

/// A row of dark modules is one rectangle.
fn drawn_with_rectangles() -> Vec<u8> {
    let code = QrCode::new(LINK).unwrap();
    let width = code.width();
    let mut content = String::from("q 0 0 0 rg 1.5 0 0 -1.5 100 600 cm\n");
    for (y, row) in code.to_colors().chunks(width).enumerate() {
        let mut x = 0;
        for run in row.chunk_by(|a, b| a == b) {
            if run[0] == Color::Dark {
                content.push_str(&format!("{x} {y} {} 1 re f\n", run.len()));
            }
            x += run.len();
        }
    }
    content.push_str("Q 0.5 w 50 50 m 500 50 l S");
    content.into_bytes()
}

fn drawn_with_letters() -> String {
    let code = QrCode::new(LINK).unwrap();
    code.render::<Dense1x2>().build()
}

/// As the usual programs write them: one path, a rectangle for each module, and lines.
fn svgs() -> [String; 3] {
    let code = QrCode::new(LINK).unwrap();
    let path = code.render::<qrcode::render::svg::Color>().build();
    let width = code.width();
    let (mut squares, mut lines) = (String::new(), String::new());
    for (i, color) in code.to_colors().into_iter().enumerate() {
        let (x, y) = (i % width, i / width);
        if color == Color::Dark {
            squares.push_str(&format!(
                "<rect x='{x}' y='{y}' width='1' height='1' fill='#000'/>"
            ));
            lines.push_str(&format!("M{x} {y}.5h1"));
        }
    }
    let head = format!(
        "<svg xmlns='http://www.w3.org/2000/svg' viewBox='-4 -4 {0} {0}'>",
        width + 8
    );
    [
        path,
        format!("{head}<rect width='100%' height='100%' fill='white'/><g>{squares}</g></svg>"),
        format!("{head}<path stroke='#111' fill='none' d='{lines}'/></svg>"),
    ]
}

fn docx(picture: &[u8]) -> Vec<u8> {
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let types = r#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Default Extension="png" ContentType="image/png"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#;
    let rels = |target: &str, kind: &str| {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/{kind}" Target="{target}"/></Relationships>"#
        )
    };
    let document = r#"<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"><w:body><w:p><w:r><w:t>Scan this to sign in</w:t></w:r><w:r><w:drawing><pic:pic><pic:blipFill><a:blip r:embed="rId1"/></pic:blipFill></pic:pic></w:drawing></w:r></w:p></w:body></w:document>"#;
    for (name, content) in [
        ("[Content_Types].xml", types.as_bytes()),
        (
            "_rels/.rels",
            rels("word/document.xml", "officeDocument").as_bytes(),
        ),
        ("word/document.xml", document.as_bytes()),
        (
            "word/_rels/document.xml.rels",
            rels("media/image1.png", "image").as_bytes(),
        ),
        ("word/media/image1.png", picture),
    ] {
        zip.start_file(name, SimpleFileOptions::default()).unwrap();
        zip.write_all(content).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

fn email(name: &str, attached: &[u8]) -> Vec<u8> {
    format!(
        "From: a@example.com\r\nTo: b@example.com\r\nSubject: Your parcel\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\"edge\"\r\n\r\n--edge\r\n\
         Content-Type: text/plain\r\n\r\nPlease see the attached file.\r\n--edge\r\n\
         Content-Type: application/octet-stream; name=\"{name}\"\r\n\
         Content-Disposition: attachment; filename=\"{name}\"\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n{}\r\n--edge--\r\n",
        STANDARD.encode(attached)
    )
    .into_bytes()
}

fn files() -> Vec<(&'static str, Vec<u8>)> {
    let (png, jpeg) = (encoded(ImageFormat::Png), encoded(ImageFormat::Jpeg));
    let raw = stored_picture(None, picture().into_raw());
    let photo = stored_picture(Some("DCTDecode"), jpeg.clone());
    let page = STANDARD.encode(&png);
    let page =
        format!("<html><body><p>Scan</p><img src=\"data:image/png;base64,{page}\"></body></html>");
    vec![
        ("code.png", png.clone()),
        ("code.jpg", jpeg),
        ("raw.pdf", pdf(Some(raw), SHOW.to_vec())),
        ("photo.pdf", pdf(Some(photo), SHOW.to_vec())),
        ("drawn.pdf", pdf(None, drawn_with_rectangles())),
        ("letter.docx", docx(&png)),
        (
            "mail.eml",
            email("invoice.pdf", &pdf(None, drawn_with_rectangles())),
        ),
        ("page.html", page.into_bytes()),
        ("code.svg", svgs()[0].clone().into_bytes()),
        (
            "note.txt",
            format!("Scan this:\n\n{}\n", drawn_with_letters()).into_bytes(),
        ),
    ]
}

fn read(name: &str, bytes: &[u8]) -> ServiceOutput {
    let ident = identify_bytes_with_name(bytes, Some(name));
    let now = chrono::Utc::now();
    let request = ServiceRequest {
        sid: "s".into(),
        sha256: ident.sha256.clone(),
        file_name: name.into(),
        file_bytes: Arc::new(bytes.to_vec()),
        file_info: FileInfo {
            sha256: ident.sha256,
            sha1: ident.sha1,
            md5: ident.md5,
            ssdeep: ident.ssdeep,
            tlsh: None,
            size: ident.size,
            file_type: ident.file_type,
            mime: Some(ident.mime),
            magic: ident.magic,
            entropy: ident.entropy,
            ascii: ident.ascii,
            hex: ident.hex,
            seen_first: now,
            seen_last: now,
            seen_count: 1,
            classification: DEFAULT_CLASSIFICATION.to_string(),
            expiry_ts: None,
            is_section_image: false,
            is_supplementary: false,
            labels: Vec::new(),
            uri_info: None,
        },
        depth: 0,
        max_depth: 5,
        deep_scan: false,
        service_params: BTreeMap::new(),
        temp_data: BTreeMap::new(),
        lists: Arc::new(NoopListLookup),
        signatures: Arc::new(DefaultSignatureProvider),
    };
    QrCodeReaderService::new().execute_sync(&request).unwrap()
}

fn as_text(output: &ServiceOutput) -> String {
    serde_json::to_string(output).unwrap()
}

#[test]
fn codes_are_found_in_every_kind_of_file() {
    for (name, bytes) in files() {
        let output = as_text(&read(name, &bytes));
        assert!(output.contains("login.example.com"), "{name}: {output}");
        assert_eq!(
            output.contains("\"QR-3\""),
            name == "mail.eml",
            "{name}: {output}"
        );
    }
    for svg in svgs() {
        let output = as_text(&read("code.svg", svg.as_bytes()));
        assert!(output.contains("login.example.com"), "{svg}");
        let page = format!("<html><body>{svg}</body></html>");
        assert!(as_text(&read("a.html", page.as_bytes())).contains("login.example.com"));
    }
    let blank = pdf(None, b"0.5 w 50 50 m 500 50 l S".to_vec());
    assert!(!as_text(&read("blank.pdf", &blank)).contains("QR"));
}

#[test]
fn a_policy_can_take_codes_out_of_files() {
    let mut policy = CdrPolicy::preset_default();
    for (name, bytes) in files() {
        let (report, output) = protect_bytes(&bytes, "", name, &policy);
        assert!(output.is_some(), "{name}: {:?}", report.issue_items);
        let output = as_text(&read(name, &output.unwrap()));
        assert!(output.contains("login.example.com"), "{name} lost its code");
    }

    policy.image.qr_codes = PolicyAction::Sanitise;
    for (name, bytes) in files() {
        let (report, output) = protect_bytes(&bytes, "", name, &policy);
        let is_drawn = matches!(name, "drawn.pdf" | "code.svg" | "note.txt");
        assert_eq!(output.is_none(), is_drawn, "{name}: {:?}", report.outcome);
        let Some(output) = output else {
            continue;
        };
        let left = as_text(&read(name, &output));
        assert!(!left.contains("login.example.com"), "{name}: {left}");
        let (again, _) = protect_bytes(&output, "", &report.sanitized_filename, &policy);
        assert_eq!(again.outcome, CdrOutcome::Clean, "{name}");
        // Data in a web page and refused attachments go away as a whole.
        if !matches!(name, "page.html" | "mail.eml") {
            let items = &report.sanitisation_items;
            let item = items.iter().find(|i| i.item_id == 4005);
            let item = item.unwrap_or_else(|| panic!("{name}: {items:?}"));
            assert!(item.description.contains(LINK), "{name}: {item:?}");
        }
    }
}

/// A code is an easy way to carry something out in what looks like a decoration.
#[test]
fn what_a_code_says_is_checked_for_sensitive_data() {
    let code = QrCode::new("Card 4111 1111 1111 1111").unwrap();
    let picture = code.render::<Luma<u8>>().module_dimensions(4, 4).build();
    let mut png = Cursor::new(Vec::new());
    picture.write_to(&mut png, ImageFormat::Png).unwrap();
    let png = png.into_inner();
    let drawn = code.render::<Dense1x2>().build();
    let svg = code.render::<qrcode::render::svg::Color>().build();
    for (name, bytes) in [
        ("code.png", png.clone()),
        ("letter.docx", docx(&png)),
        ("note.txt", drawn.into_bytes()),
        ("code.svg", svg.into_bytes()),
    ] {
        let report = scan_bytes_dlp(&bytes, "", name, &DlpPolicy::preset_strict());
        assert!(report.blocked, "{name}: {report:?}");
    }
}

/// The library that reads the codes stops with a panic at this one.
#[test]
fn a_code_that_cannot_be_read_is_reported_and_taken_out() {
    let drawn = include_bytes!("fixtures/qr_library_panic.txt");
    let output = as_text(&read("note.txt", drawn));
    assert!(output.contains("could not be read"), "{output}");
    let mut policy = CdrPolicy::preset_default();
    policy.image.qr_codes = PolicyAction::Sanitise;
    let (report, output) = protect_bytes(drawn, "", "note.txt", &policy);
    assert_eq!((report.outcome, output), (CdrOutcome::Disallowed, None));
}

/// Writes the files above to where the fuzzer starts from. The first byte stands for the name, in
/// the order of `NAMES` in `fuzz/src/lib.rs`.
#[test]
#[ignore = "only writes seeds for fuzz/"]
fn write_fuzz_seeds() {
    let folder = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fuzz/seeds/qr_codes");
    std::fs::create_dir_all(folder).unwrap();
    for (name, bytes) in files() {
        let index = match name.rsplit('.').next().unwrap() {
            "docx" => 0u8,
            "pdf" => 5,
            "eml" => 7,
            "html" => 9,
            "jpg" => 12,
            "png" => 13,
            "svg" => 10,
            _ => 21,
        };
        std::fs::write(format!("{folder}/{name}"), [&[index], &bytes[..]].concat()).unwrap();
    }
}
