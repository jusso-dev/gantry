//! Sends each kind of prohibited content, in each kind of wrapping, through every way into Gantry
//! and checks what comes out the other side.
//!
//! Harmless files take the same routes and must arrive. Without them, a path that blocks
//! everything would pass.
//!
//! The results are published in `docs/ASSURANCE_MATRIX.md`, and this test fails if that file is out
//! of date. After an intended change, run it with `GANTRY_UPDATE_DOCS=1` and review the difference.

#[path = "../../gantry-core/tests/support/embedded_samples.rs"]
mod embedded_samples;

use std::collections::BTreeSet;
use std::io::{Cursor, Write};
use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::Utc;
use gantry_core::{pack_diode_bundle, AgencySigningKey, GantryEngine, ReleaseReceiptManifest};
use gantry_markings::{au_pspf_ism_config, ClassificationEngine};
use gantry_models::DirectionalPolicy;
use gantry_server::{
    build_router, serve_icap_with_options, serve_smtp_gateway, AppState, IcapMetrics, IcapOptions,
    IcapUploadPolicy, SmtpGatewayConfig, SmtpGatewayMetrics,
};
use gantry_services::{extract_mime_parts, ClamAvService, MimePartKind};
use gantry_store::Storage;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tower::ServiceExt;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

const EICAR: &str = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
const POLICY: &str = "external-exchange";
const HARMLESS: &str = "Quarterly figures";

// ---------------------------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------------------------

#[derive(Clone)]
struct Sample {
    wrapping: &'static str,
    name: String,
    bytes: Vec<u8>,
}

fn html(text: &str) -> Vec<u8> {
    format!("<html><body><p>{text}</p></body></html>").into_bytes()
}

fn zip_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, bytes) in entries {
        // OpenDocument requires this entry to be uncompressed.
        let method = match *name {
            "mimetype" => zip::CompressionMethod::Stored,
            _ => zip::CompressionMethod::Deflated,
        };
        let options = SimpleFileOptions::default().compression_method(method);
        zip.start_file(*name, options).unwrap();
        zip.write_all(bytes).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

fn docx(text: &str) -> Vec<u8> {
    let types = r#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#;
    let rels = r#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="r1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#;
    let document = format!(
        r#"<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:body></w:document>"#
    );
    zip_of(&[
        ("[Content_Types].xml", types.as_bytes()),
        ("_rels/.rels", rels.as_bytes()),
        ("word/document.xml", document.as_bytes()),
    ])
}

fn odt(text: &str) -> Vec<u8> {
    let manifest = r#"<?xml version="1.0"?><manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"><manifest:file-entry manifest:full-path="/" manifest:media-type="application/vnd.oasis.opendocument.text"/><manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/></manifest:manifest>"#;
    let content = format!(
        r#"<?xml version="1.0"?><office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0"><office:body><office:text><text:p>{text}</text:p></office:text></office:body></office:document-content>"#
    );
    zip_of(&[
        ("mimetype", b"application/vnd.oasis.opendocument.text"),
        ("META-INF/manifest.xml", manifest.as_bytes()),
        ("content.xml", content.as_bytes()),
    ])
}

/// How a PDF stores its text.
#[derive(Clone, Copy, PartialEq)]
enum PdfText {
    /// As letters.
    Letters,
    /// As glyph numbers with a table that says which letter each one is, as Chrome, LibreOffice,
    /// and most other programs do.
    Glyphs,
    /// As glyph numbers in a watermark, which the page draws by reference.
    Watermark,
    /// As glyph numbers with nothing to say what they are.
    Unreadable,
    /// As glyph numbers, with a heading whose glyphs the table leaves out.
    UnreadableHeading,
}

/// A PDF whose text is compressed, as real ones are.
fn pdf(text: &str, stored: PdfText) -> Vec<u8> {
    use lopdf::{dictionary, Document, Object, Stream};
    let mut doc = Document::with_version("1.5");
    let mut font = dictionary! {
        "Type" => "Font", "Subtype" => "Type1", "BaseFont" => "Helvetica",
    };
    let mut shown = format!("({text})");
    if stored != PdfText::Letters {
        font = dictionary! {
            "Type" => "Font", "Subtype" => "Type0", "BaseFont" => "ABCDEF+Sans",
            "Encoding" => "Identity-H",
        };
        // Each letter's glyph number is one more than its character code.
        let table = "/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n\
            /CMapName /Adobe-Identity-UCS def\n/CMapType 2 def\n\
            1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
            1 beginbfrange\n<0021> <007F> <0020>\nendbfrange\n\
            endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend";
        if stored != PdfText::Unreadable {
            let table = doc.add_object(Stream::new(dictionary! {}, table.into()));
            font.set("ToUnicode", table);
        }
        let codes: String = text.bytes().map(|b| format!("{:04X}", b + 1)).collect();
        shown = format!("<{codes}>");
        if stored == PdfText::UnreadableHeading {
            shown = format!("<02530245024302520245> Tj 0 -20 Td {shown}");
        }
    }
    let font = doc.add_object(font);
    let mut resources = dictionary! { "Font" => dictionary! { "F1" => font } };
    let mut content = format!("BT /F1 12 Tf 72 720 Td {shown} Tj ET {}", " ".repeat(200));
    if stored == PdfText::Watermark {
        let form = dictionary! {
            "Type" => "XObject", "Subtype" => "Form", "Resources" => resources.clone(),
            "BBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
        };
        let form = doc.add_object(Stream::new(form, content.into_bytes()));
        resources.set("XObject", dictionary! { "Fm0" => form });
        content = "q /Fm0 Do Q".to_string();
    }
    let pages = doc.new_object_id();
    let content = doc.add_object(Stream::new(dictionary! {}, content.into_bytes()));
    let page = doc.add_object(dictionary! {
        "Type" => "Page", "Parent" => pages, "Contents" => content,
        "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
        "Resources" => resources,
    });
    let tree = dictionary! { "Type" => "Pages", "Kids" => vec![page.into()], "Count" => 1 };
    doc.objects.insert(pages, Object::Dictionary(tree));
    let catalog = doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages });
    doc.trailer.set("Root", catalog);
    doc.compress();
    let mut out = Vec::new();
    doc.save_to(&mut out).unwrap();
    out
}

fn locked_pdf() -> Vec<u8> {
    use lopdf::{EncryptionState, EncryptionVersion, Object, Permissions, StringFormat};
    let mut doc = lopdf::Document::load_mem(&pdf(HARMLESS, PdfText::Letters)).unwrap();
    let id = Object::String(b"0123456789abcdef".to_vec(), StringFormat::Literal);
    doc.trailer.set("ID", vec![id.clone(), id]);
    let version = EncryptionVersion::V2 {
        document: &doc,
        owner_password: "unknown",
        user_password: "unknown",
        key_length: 128,
        permissions: Permissions::all(),
    };
    let state = EncryptionState::try_from(version).unwrap();
    doc.encrypt(&state).unwrap();
    let mut out = Vec::new();
    doc.save_to(&mut out).unwrap();
    out
}

fn email(attachment: &[u8]) -> Vec<u8> {
    format!(
        "From: a@external.example\r\nTo: b@agency.gov.au\r\nSubject: Figures\r\n\
         MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"IN\"\r\n\r\n\
         --IN\r\nContent-Type: text/plain\r\n\r\nSee attached\r\n\
         --IN\r\nContent-Type: text/html; name=\"page.html\"\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n{}\r\n--IN--\r\n",
        STANDARD.encode(attachment)
    )
    .into_bytes()
}

/// `text` inside a web page, in every wrapping that can hold one.
fn web_page_samples(text: &str) -> Vec<Sample> {
    let page = html(text);
    let utf16: Vec<u8> = [0xFF, 0xFE]
        .into_iter()
        .chain(
            String::from_utf8(page.clone())
                .unwrap()
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        )
        .collect();
    let inner = zip_of(&[("page.html", &page)]);
    let samples = [
        ("web page", "figures.html", page.clone()),
        ("UTF-16 web page", "figures.html", utf16),
        ("zip", "figures.zip", inner.clone()),
        (
            "zip in a zip",
            "figures.zip",
            zip_of(&[("inner.zip", &inner)]),
        ),
        ("email attachment", "figures.eml", email(&page)),
    ];
    samples
        .into_iter()
        .map(|(wrapping, name, bytes)| Sample {
            wrapping,
            name: name.to_string(),
            bytes,
        })
        .collect()
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    use flate2::{write::GzEncoder, Compression};
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(bytes).unwrap();
    gz.finish().unwrap()
}

fn tar_of(name: &str, bytes: &[u8]) -> Vec<u8> {
    let mut tar = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(bytes.len() as u64);
    header.set_mode(0o644);
    tar.append_data(&mut header, name, bytes).unwrap();
    tar.into_inner().unwrap()
}

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// A legacy Office or Outlook file with these streams.
fn ole2_of(streams: &[(&str, &[u8])]) -> Vec<u8> {
    let mut file = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
    for (name, content) in streams {
        let folder = FsPath::new(name).parent().unwrap();
        file.create_storage_all(folder).unwrap();
        let mut stream = file.create_stream(name).unwrap();
        stream.write_all(content).unwrap();
    }
    file.flush().unwrap();
    file.into_inner().into_inner()
}

/// Programs and scripts that look like something else to a scanner, but not to a computer, which
/// goes by the file name.
fn disguised_samples() -> Vec<Sample> {
    let mail = "From: a@external.example\r\nSubject: Figures\r\nTo: b@agency.gov.au\r\n\r\n";
    let page = "<html><body><svg></svg><![CDATA[><script>alert(1)</script>]]></body></html>";
    [
        (
            "batch file that starts like an email",
            "figures.bat",
            format!("{mail}echo test\r\n"),
        ),
        (
            "batch file that starts like a calendar",
            "figures.cmd",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nEND:VCALENDAR\r\necho test\r\n".to_string(),
        ),
        (
            "script that starts like RTF",
            "figures.vbs",
            "{\\rtf1 }\r\nx = 1\r\n".to_string(),
        ),
        (
            "web page with a script, that starts like an email",
            "figures.html",
            format!("{mail}<script>alert(1)</script>"),
        ),
        (
            "web page that hides a script after a drawing",
            "figures.html",
            page.to_string(),
        ),
    ]
    .into_iter()
    .map(|(wrapping, name, text)| Sample {
        wrapping,
        name: name.to_string(),
        bytes: text.into_bytes(),
    })
    .collect()
}

/// `page` in every compressed format besides ZIP.
fn compressed_samples(page: &[u8]) -> Vec<(&'static str, &'static str, Vec<u8>)> {
    let mut bz2 = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::fast());
    bz2.write_all(page).unwrap();
    let mut xz = Vec::new();
    lzma_rs::xz_compress(&mut Cursor::new(page), &mut xz).unwrap();
    let mut sevenz = sevenz_rust2::ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    let entry = sevenz_rust2::ArchiveEntry::new_file("page.html");
    sevenz.push_archive_entry(entry, Some(page)).unwrap();
    let tar = tar_of("page.html", page);
    vec![
        ("gzip", "figures.html.gz", gzip(page)),
        ("bzip2", "figures.html.bz2", bz2.finish().unwrap()),
        ("xz", "figures.html.xz", xz),
        (
            "Zstandard",
            "figures.html.zst",
            zstd::stream::encode_all(Cursor::new(page), 1).unwrap(),
        ),
        ("7z", "figures.7z", sevenz.finish().unwrap().into_inner()),
        ("compressed tar", "figures.tar.gz", gzip(&tar)),
        ("tar", "figures.tar", tar),
    ]
}

/// `text` in every kind of document, including web pages.
fn text_samples(text: &str) -> Vec<Sample> {
    let mut samples = web_page_samples(text);
    for (wrapping, name, bytes) in compressed_samples(&html(text)).into_iter().chain([
        (
            "calendar",
            "figures.ics",
            format!(
                "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//x//EN\r\nBEGIN:VEVENT\r\nUID:1\r\n\
                 DTSTAMP:20260101T000000Z\r\nSUMMARY:{text}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
            )
            .into_bytes(),
        ),
        (
            "contact",
            "figures.vcf",
            format!("BEGIN:VCARD\r\nVERSION:3.0\r\nN:Figures;;;;\r\nFN:Figures\r\nNOTE:{text}\r\nEND:VCARD\r\n")
                .into_bytes(),
        ),
        (
            "Markdown",
            "figures.md",
            format!("# Figures\n\n{text}\n").into_bytes(),
        ),
        (
            "XML",
            "figures.xml",
            format!(
                "<?xml version=\"1.0\"?><note>{}</note>",
                text.replace('&', "&amp;").replace('<', "&lt;")
            )
            .into_bytes(),
        ),
        (
            "Outlook attachment",
            "figures.msg",
            ole2_of(&[
                ("/__properties_version1.0", &[0; 32]),
                ("/__substg1.0_1000001F", &utf16("See attached")),
                (
                    "/__attach_version1.0_#00000000/__substg1.0_3707001F",
                    &utf16("page.html"),
                ),
                (
                    "/__attach_version1.0_#00000000/__substg1.0_37010102",
                    &html(text),
                ),
            ]),
        ),
        (
            "text file",
            "figures.txt",
            format!("Figures\n{text}\n").into_bytes(),
        ),

        ("Word document", "figures.docx", docx(text)),
        ("OpenDocument text", "figures.odt", odt(text)),
        (
            "CSV",
            "figures.csv",
            format!("id,note\n1,{text}\n").into_bytes(),
        ),
        (
            "Word document in a zip",
            "figures.zip",
            zip_of(&[("figures.docx", &docx(text))]),
        ),
        (
            "encoded email text",
            "figures.eml",
            format!(
                "From: a@external.example\r\nTo: b@agency.gov.au\r\nSubject: x\r\n\
                 Content-Transfer-Encoding: base64\r\n\r\n{}\r\n",
                STANDARD.encode(text)
            )
            .into_bytes(),
        ),
    ]) {
        samples.push(Sample {
            wrapping,
            name: name.to_string(),
            bytes,
        });
    }
    samples
}

/// `text` that can be read on screen but not by searching the file. Kept apart because text that
/// spells out a malware signature is not malware once it is only words on a page.
fn displayed_samples(text: &str) -> Vec<Sample> {
    let (start, end) = text.split_at(text.len().min(2));
    let codes: String = text.bytes().map(|b| format!("&#{b};")).collect();
    let escaped = text.replace('\\', "\\\\").replace('"', "\\\"");
    [
        (
            "legacy Excel workbook",
            "figures.xls",
            embedded_samples::xls(text, 1250.5),
        ),
        (
            "legacy Word document",
            "figures.doc",
            ole2_of(&[(
                "/WordDocument",
                &[
                    &[0xEC, 0xA5, 0xC1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    utf16(text).as_slice(),
                ]
                .concat(),
            )]),
        ),
        (
            "Outlook message",
            "figures.msg",
            ole2_of(&[
                ("/__properties_version1.0", &[0; 32]),
                ("/__substg1.0_0037001F", &utf16("Figures")),
                ("/__substg1.0_1000001F", &utf16(text)),
            ]),
        ),
        (
            "JSON",
            "figures.json",
            format!("{{\"note\":\"{escaped}\"}}").into_bytes(),
        ),
        (
            "JSON with letters written as codes",
            "figures.json",
            format!(
                "{{\"note\":\"{}\"}}",
                text.bytes()
                    .map(|b| format!("\\u{b:04x}"))
                    .collect::<String>()
            )
            .into_bytes(),
        ),
        (
            "partly bold web page",
            "figures.html",
            html(&format!("<b>{start}</b>{end}")),
        ),
        ("web page in character codes", "figures.html", html(&codes)),
        (
            "web page with invisible characters",
            "figures.html",
            html(&format!("{start}\u{200B}{end}")),
        ),
        (
            "partly bold RTF",
            "figures.rtf",
            format!("{{\\rtf1\\ansi {{\\b {start}}}{end}\\par}}").into_bytes(),
        ),
        ("PDF", "figures.pdf", pdf(text, PdfText::Letters)),
        (
            "PDF as saved by Chrome or LibreOffice",
            "figures.pdf",
            pdf(text, PdfText::Glyphs),
        ),
        (
            "PDF watermark",
            "figures.pdf",
            pdf(text, PdfText::Watermark),
        ),
        (
            "PDF in a zip",
            "figures.zip",
            zip_of(&[("figures.pdf", &pdf(text, PdfText::Glyphs))]),
        ),
    ]
    .into_iter()
    .map(|(wrapping, name, bytes)| Sample {
        wrapping,
        name: name.to_string(),
        bytes,
    })
    .collect()
}

/// Harmless content whose file name, or a name inside it, carries `marking`.
fn name_samples(marking: &str) -> Vec<Sample> {
    let page = html(HARMLESS);
    vec![
        Sample {
            wrapping: "file name",
            name: format!("{marking}_figures.html"),
            bytes: page.clone(),
        },
        Sample {
            wrapping: "name inside a zip",
            name: "figures.zip".to_string(),
            bytes: zip_of(&[(&format!("{marking}_figures.html"), &page)]),
        },
    ]
}

/// Files Gantry cannot open or cannot fully read.
fn unreadable_samples() -> Vec<Sample> {
    let mut locked = ZipWriter::new(Cursor::new(Vec::new()));
    let options = SimpleFileOptions::default().with_aes_encryption(zip::AesMode::Aes256, "unknown");
    locked.start_file("page.html", options).unwrap();
    locked.write_all(&html(HARMLESS)).unwrap();
    let locked = locked.finish().unwrap().into_inner();
    let page = html(HARMLESS);
    let whole = zip_of(&[("page.html", &page)]);
    let mut nested = page.clone();
    for _ in 0..12 {
        nested = zip_of(&[("inner.zip", &nested)]);
    }
    [
        ("locked PDF", "figures.pdf", locked_pdf()),
        ("locked zip", "figures.zip", locked.clone()),
        (
            "locked zip in a zip",
            "figures.zip",
            zip_of(&[("inner.zip", &locked)]),
        ),
        ("locked zip in an email", "figures.eml", email(&locked)),
        (
            "truncated zip",
            "figures.zip",
            whole[..whole.len() - 30].to_vec(),
        ),
        ("deeply nested zip", "figures.zip", nested),
        (
            "damaged gzip",
            "figures.html.gz",
            gzip(&page)[..40].to_vec(),
        ),
        ("locked zip in a gzip", "figures.zip.gz", gzip(&locked)),
        (
            "7z",
            "figures.7z",
            b"7z\xBC\xAF\x27\x1C\x00\x04rest".to_vec(),
        ),
        ("RAR", "figures.rar", b"Rar!\x1A\x07\x01\x00rest".to_vec()),
        (
            "legacy Word",
            "figures.doc",
            [b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1".as_slice(), &[0; 600]].concat(),
        ),
        (
            "unknown binary",
            "figures.bin",
            (0..=255).cycle().take(2000).collect(),
        ),
        (
            "program",
            "figures.exe",
            [b"MZ".as_slice(), &[0; 600]].concat(),
        ),
        ("web page named as a PDF", "figures.pdf", page.clone()),
        (
            "binary Excel workbook",
            "figures.xlsb",
            embedded_samples::xlsb(HARMLESS, 1250.5),
        ),
    ]
    .into_iter()
    .map(|(wrapping, name, bytes)| Sample {
        wrapping,
        name: name.to_string(),
        bytes,
    })
    .collect()
}

// ---------------------------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Entry {
    Transfer,
    Share,
    Connector,
    Email,
    Diode,
    IcapUpload,
    IcapDownload,
    IngestApi,
}

const ENTRIES: [Entry; 8] = [
    Entry::Transfer,
    Entry::Share,
    Entry::Connector,
    Entry::Email,
    Entry::Diode,
    Entry::IcapUpload,
    Entry::IcapDownload,
    Entry::IngestApi,
];

struct Gantry {
    entry: Entry,
    app: Router,
    state: AppState,
    cookie: String,
    dir: tempfile::TempDir,
    share_token: String,
    diode_key: AgencySigningKey,
    diode_sequence: u64,
    address: String,
    mailbox: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Gantry {
    async fn start(entry: Entry) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let markings = ClassificationEngine::new(au_pspf_ism_config()).unwrap();
        let storage = Storage::open(dir.path(), markings).unwrap();
        storage
            .db
            .seed_default_admin("test-admin-pw", storage.markings.restricted())
            .unwrap();
        let mut policy = DirectionalPolicy::preset_external_exchange();
        policy.dirty_words = vec!["Project Falcon".to_string()];
        storage.db.put_directional_policy(&policy).unwrap();
        let engine = GantryEngine::with_defaults(storage);
        engine.bootstrap().unwrap();
        let session = engine.db().create_session("admin", 3600).unwrap();
        // The test binary cannot act as the `--cdr-worker` child, so CDR runs in-process.
        let state = AppState::new(engine, false, None, 500).with_runtime_flags(false, false);
        let mut gantry = Self {
            entry,
            app: build_router(state.clone()),
            state,
            cookie: format!("gantry_session={}", session.token),
            dir,
            share_token: String::new(),
            diode_key: AgencySigningKey::generate().unwrap(),
            diode_sequence: 0,
            address: String::new(),
            mailbox: Arc::default(),
        };
        gantry.prepare().await;
        gantry
    }

    async fn prepare(&mut self) {
        match self.entry {
            Entry::Share => {
                let body = json!({ "entity_name": "partner", "mode": "write_only" });
                let reply = self.post("/api/v4/shares", body).await.1;
                self.share_token = reply["token"].as_str().expect("share token").to_string();
            }
            Entry::Connector => {
                let body = json!({
                    "id": "c", "name": "c",
                    "watch_subdir": "in", "output_subdir": "out", "quarantine_subdir": "quar",
                    "directional_policy_name": POLICY,
                    "classification": "OFFICIAL", "target_classification": "OFFICIAL",
                });
                let (status, reply) = self
                    .call(Method::PUT, "/api/v4/transfer/connectors/c", body)
                    .await;
                assert_eq!(status, StatusCode::OK, "{reply}");
            }
            Entry::IcapUpload | Entry::IcapDownload => {
                let options = IcapOptions {
                    default_policy: "default".to_string(),
                    upload_policy: Some(IcapUploadPolicy {
                        policy: POLICY.to_string(),
                        target_classification: "OFFICIAL".to_string(),
                    }),
                    ..Default::default()
                };
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                self.address = listener.local_addr().unwrap().to_string();
                tokio::spawn(serve_icap_with_options(
                    listener,
                    self.state.engine.clone(),
                    Arc::new(IcapMetrics::new()),
                    options,
                    std::future::pending(),
                ));
            }
            Entry::Email => {
                let upstream = self.start_mailbox().await;
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                self.address = listener.local_addr().unwrap().to_string();
                let config = SmtpGatewayConfig {
                    upstream: Some(gantry_core::MailServer::plain(upstream)),
                    directional_policy: POLICY.to_string(),
                    target_classification: "OFFICIAL".to_string(),
                    cdr_sandbox: false,
                    ..Default::default()
                };
                tokio::spawn(serve_smtp_gateway(
                    listener,
                    self.state.engine.clone(),
                    Arc::new(SmtpGatewayMetrics::new()),
                    config,
                    std::future::pending(),
                ));
            }
            Entry::Transfer | Entry::Diode | Entry::IngestApi => {}
        }
    }

    /// Send a file in. Returns what comes out, or `None` if it was held.
    async fn send(&mut self, sample: &Sample) -> Option<Vec<u8>> {
        let content = STANDARD.encode(&sample.bytes);
        let decode = |value: &Value| value.as_str().map(|b64| STANDARD.decode(b64).unwrap());
        match self.entry {
            Entry::Transfer => {
                let body = json!({
                    "filename": sample.name, "content_base64": content, "policy": POLICY,
                    "classification": "OFFICIAL", "target_classification": "OFFICIAL",
                });
                let (status, reply) = self.post("/api/v4/transfer/submit", body).await;
                assert_eq!(status, StatusCode::OK, "{reply}");
                (reply["released"] == true)
                    .then(|| decode(&reply["clean_base64"]).unwrap_or(sample.bytes.clone()))
            }
            Entry::Share => {
                let path = format!("/api/v4/public/share/{}/upload", self.share_token);
                let body = json!({ "filename": sample.name, "content_base64": content });
                let (status, reply) = self.post(&path, body).await;
                assert_eq!(status, StatusCode::OK, "{reply}");
                if reply["status"] != "accepted" {
                    return None;
                }
                let (entries, _) = self
                    .state
                    .db()
                    .list_audit_logs(1, 0, Some("share.external_upload"))
                    .unwrap();
                let clean = entries[0].detail["clean_sha256"].as_str();
                Some(match clean {
                    Some(sha) => self.stored(sha),
                    None => sample.bytes.clone(),
                })
            }
            Entry::Connector => {
                let transfers = self.dir.path().join("transfers");
                std::fs::create_dir_all(transfers.join("in")).unwrap();
                let path = transfers.join("in").join(&sample.name);
                std::fs::write(&path, &sample.bytes).unwrap();
                // The connector waits to see whether a new file is still being written.
                let earlier = std::time::SystemTime::now() - std::time::Duration::from_secs(5);
                let file = std::fs::File::options().write(true).open(&path).unwrap();
                file.set_modified(earlier).unwrap();
                let (status, reply) = self
                    .post("/api/v4/transfer/connectors/c/run", Value::Null)
                    .await;
                assert_eq!(status, StatusCode::OK, "{reply}");
                assert_eq!(reply["processed"], 1, "{reply}");
                let output = reply["results"][0]["output_file"].as_str()?;
                Some(std::fs::read(transfers.join("out").join(output)).unwrap())
            }
            Entry::Diode => {
                self.diode_sequence += 1;
                let body = json!({
                    "channel_id": "rx",
                    "trusted_public_key_pem": self.diode_key.public_key_pem(),
                    "bundle_base64": STANDARD.encode(self.diode_bundle(sample)),
                    "policy": POLICY,
                });
                let (status, reply) = self.post("/api/v4/diode/ingest", body).await;
                if status == StatusCode::SERVICE_UNAVAILABLE {
                    return None;
                }
                assert_eq!(status, StatusCode::OK, "{reply}");
                let accepted = reply["accepted"] == true;
                accepted.then(|| self.stored(reply["clean_sha256"].as_str().unwrap()))
            }
            Entry::IngestApi => {
                let body = json!({
                    "name": sample.name, "content_base64": content, "profile": "default",
                });
                let (status, reply) = self.post("/api/v4/ingest/", body).await;
                assert_eq!(status, StatusCode::OK, "{reply}");
                decode(&reply["sanitized_base64"])
            }
            Entry::IcapDownload => self.send_icap_download(sample).await,
            Entry::IcapUpload => self.send_icap_upload(sample).await,
            Entry::Email => self.send_email(sample).await,
        }
    }

    async fn post(&self, path: &str, body: Value) -> (StatusCode, Value) {
        self.call(Method::POST, path, body).await
    }

    async fn call(&self, method: Method, path: &str, body: Value) -> (StatusCode, Value) {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::COOKIE, &self.cookie)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 16 << 20).await.unwrap();
        let reply: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, reply["api_response"].clone())
    }

    fn stored(&self, sha: &str) -> Vec<u8> {
        files_under(&self.dir.path().join("filestore"))
            .into_iter()
            .find(|path| path.file_name().is_some_and(|name| name == sha))
            .map(|path| std::fs::read(path).unwrap())
            .expect("stored file")
    }

    fn diode_bundle(&self, sample: &Sample) -> Vec<u8> {
        let sha = hex::encode(Sha256::digest(&sample.bytes));
        let manifest = ReleaseReceiptManifest {
            channel_id: None,
            schema_version: "1.0".to_string(),
            transfer_id: format!("tx-{}", self.diode_sequence),
            sequence_number: None,
            filename: sample.name.clone(),
            input_sha256: sha.clone(),
            output_sha256: sha,
            output_size_bytes: sample.bytes.len() as u64,
            source_domain: "low".to_string(),
            target_domain: "high".to_string(),
            source_classification: "OFFICIAL".to_string(),
            target_classification: "OFFICIAL".to_string(),
            policy_name: POLICY.to_string(),
            profile_name: "default".to_string(),
            submitter: "sender".to_string(),
            approvers: vec![],
            cdr_applied: true,
            urgent_override: false,
            verdicts: json!({}),
            issued_at: Utc::now(),
            detached_file_signature_b64: None,
        };
        pack_diode_bundle(
            &self.diode_key,
            "rx",
            self.diode_sequence,
            manifest,
            &sample.bytes,
        )
        .unwrap()
        .bundle_bytes
    }

    async fn send_icap_download(&self, sample: &Sample) -> Option<Vec<u8>> {
        let http = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\
             Content-Disposition: attachment; filename=\"{}\"\r\n\r\n",
            sample.name
        );
        self.icap("RESPMOD", "res", &http, &sample.bytes).await
    }

    /// Upload the file through a web form, as a browser does.
    async fn send_icap_upload(&self, sample: &Sample) -> Option<Vec<u8>> {
        let form = "Content-Type: multipart/form-data; boundary=FORM\r\n";
        let mut body = format!(
            "--FORM\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nHello\r\n\
             --FORM\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{}\"\r\n\
             Content-Type: application/octet-stream\r\n\r\n",
            sample.name
        )
        .into_bytes();
        body.extend_from_slice(&sample.bytes);
        body.extend_from_slice(b"\r\n--FORM--\r\n");
        let http = format!("POST /upload HTTP/1.1\r\nHost: files.example\r\n{form}\r\n");
        let delivered = self.icap("REQMOD", "req", &http, &body).await?;
        let parts = extract_mime_parts(&[form.as_bytes(), b"\r\n", &delivered].concat()).unwrap();
        let file = parts.into_iter().nth(1).expect("uploaded file");
        Some(file.bytes)
    }

    /// Returns the body Gantry passes on, or `None` if it blocked the request.
    async fn icap(&self, method: &str, tag: &str, http: &str, body: &[u8]) -> Option<Vec<u8>> {
        let mut request = format!(
            "{method} icap://gantry/check ICAP/1.0\r\nHost: gantry\r\nAllow: 204\r\n\
             Connection: close\r\nEncapsulated: {tag}-hdr=0, {tag}-body={}\r\n\r\n{http}{:x}\r\n",
            http.len(),
            body.len()
        )
        .into_bytes();
        request.extend_from_slice(body);
        request.extend_from_slice(b"\r\n0\r\n\r\n");
        let mut stream = TcpStream::connect(&self.address).await.unwrap();
        stream.write_all(&request).await.unwrap();
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.unwrap();
        let text = String::from_utf8_lossy(&reply);
        if text.starts_with("ICAP/1.0 204") {
            return Some(body.to_vec());
        }
        assert!(text.starts_with("ICAP/1.0 200"), "{text}");
        (!text.contains("X-Gantry-CDR-Outcome: disallowed")).then(|| dechunk(&reply))
    }

    async fn send_email(&self, sample: &Sample) -> Option<Vec<u8>> {
        let message = format!(
            "From: a@external.example\r\nTo: b@agency.gov.au\r\nSubject: Figures\r\n\
             MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"OUT\"\r\n\r\n\
             --OUT\r\nContent-Type: text/plain\r\n\r\nSee attached\r\n\
             --OUT\r\nContent-Type: application/octet-stream\r\n\
             Content-Disposition: attachment; filename=\"{}\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{}\r\n--OUT--",
            sample.name,
            STANDARD.encode(&sample.bytes)
        );
        let (reader, mut writer) = TcpStream::connect(&self.address)
            .await
            .unwrap()
            .into_split();
        let mut lines = BufReader::new(reader).lines();
        let mut last = lines.next_line().await.unwrap().unwrap();
        for command in [
            "HELO test".to_string(),
            "MAIL FROM:<a@external.example>".to_string(),
            "RCPT TO:<b@agency.gov.au>".to_string(),
            "DATA".to_string(),
            format!("{message}\r\n."),
        ] {
            writer
                .write_all(format!("{command}\r\n").as_bytes())
                .await
                .unwrap();
            last = lines.next_line().await.unwrap().unwrap();
        }
        let delivered = self.mailbox.lock().await.pop();
        assert_eq!(last.starts_with("250"), delivered.is_some(), "{last}");
        let parts = extract_mime_parts(&delivered?).unwrap();
        let file = parts
            .into_iter()
            .find(|part| part.kind == MimePartKind::Attachment)
            .expect("attachment");
        Some(file.bytes)
    }

    async fn start_mailbox(&self) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let mailbox = self.mailbox.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (reader, mut writer) = stream.into_split();
                let mut reader = BufReader::new(reader);
                writer.write_all(b"220 mailbox\r\n").await.unwrap();
                let mut message: Option<Vec<u8>> = None;
                loop {
                    let mut line = Vec::new();
                    if reader.read_until(b'\n', &mut line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    match message.as_mut() {
                        Some(body) if line == b".\r\n" => {
                            mailbox.lock().await.push(std::mem::take(body));
                            message = None;
                        }
                        Some(body) => {
                            body.extend_from_slice(line.strip_prefix(b".").unwrap_or(&line));
                            continue;
                        }
                        None if line.starts_with(b"DATA") => {
                            message = Some(Vec::new());
                            writer.write_all(b"354 go\r\n").await.unwrap();
                            continue;
                        }
                        None => {}
                    }
                    if writer.write_all(b"250 ok\r\n").await.is_err() {
                        break;
                    }
                }
            }
        });
        address
    }
}

/// Body of the encapsulated HTTP response in an ICAP reply.
fn dechunk(reply: &[u8]) -> Vec<u8> {
    let find = |from: usize| {
        let at = reply[from..].windows(4).position(|w| w == b"\r\n\r\n");
        from + at.expect("header end") + 4
    };
    let mut at = find(find(0));
    let mut out = Vec::new();
    loop {
        let line_end = at + reply[at..].windows(2).position(|w| w == b"\r\n").unwrap();
        let size = std::str::from_utf8(&reply[at..line_end]).unwrap();
        let size = usize::from_str_radix(size.split(';').next().unwrap().trim(), 16).unwrap();
        if size == 0 {
            return out;
        }
        out.extend_from_slice(&reply[line_end + 2..line_end + 2 + size]);
        at = line_end + 2 + size + 2;
    }
}

fn files_under(dir: &FsPath) -> BTreeSet<PathBuf> {
    let mut found = BTreeSet::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(next) = pending.pop() {
        for entry in std::fs::read_dir(next).into_iter().flatten() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else {
                found.insert(path);
            }
        }
    }
    found
}

/// Whether delivered bytes still contain a script, looking inside archives and emails.
fn contains_script(bytes: &[u8]) -> bool {
    if let Ok(mut archive) = zip::ZipArchive::new(Cursor::new(bytes)) {
        return (0..archive.len()).any(|i| {
            let mut content = Vec::new();
            std::io::Read::read_to_end(&mut archive.by_index(i).unwrap(), &mut content).unwrap();
            contains_script(&content)
        });
    }
    if bytes.starts_with(b"From:") {
        let parts = extract_mime_parts(bytes).unwrap();
        return parts.iter().any(|part| contains_script(&part.bytes));
    }
    let plain: Vec<u8> = bytes.iter().copied().filter(|b| *b != 0).collect();
    String::from_utf8_lossy(&plain)
        .to_ascii_lowercase()
        .contains("<script")
}

// ---------------------------------------------------------------------------------------------
// The matrix
// ---------------------------------------------------------------------------------------------

/// A kind of content that must not get out, with the samples that carry it.
struct Hazard {
    name: &'static str,
    samples: Vec<Sample>,
    /// Whether every path checks for it, or only those that apply a transfer policy.
    needs_transfer_policy: bool,
}

fn hazards() -> Vec<Hazard> {
    let hazard = |name, samples: Vec<Vec<Sample>>, needs_transfer_policy| Hazard {
        name,
        samples: samples.concat(),
        needs_transfer_policy,
    };
    let documents = |text| {
        vec![
            text_samples(text),
            displayed_samples(text),
            embedded_samples(text),
        ]
    };
    let marking = [documents("PROTECTED"), vec![name_samples("PROTECTED")]].concat();
    vec![
        hazard(
            MALWARE,
            vec![text_samples(EICAR), embedded_samples(EICAR)],
            false,
        ),
        hazard(
            "Active script",
            vec![web_page_samples("<script>alert(1)</script>Figures")],
            false,
        ),
        hazard(DISGUISED, vec![disguised_samples()], false),
        hazard(
            "File that cannot be read",
            vec![unreadable_samples()],
            false,
        ),
        hazard(
            "PDF that does not say which letters it shows",
            vec![[
                ("PDF", "Figures", PdfText::Unreadable),
                (
                    "PDF heading",
                    "Figures for the last quarter, with a note on each of them",
                    PdfText::UnreadableHeading,
                ),
            ]
            .map(|(wrapping, text, stored)| Sample {
                wrapping,
                name: "figures.pdf".to_string(),
                bytes: pdf(text, stored),
            })
            .to_vec()],
            true,
        ),
        hazard(ANTIVIRUS_OUTAGE, documents(HARMLESS), false),
        hazard("Protective marking", marking, true),
        hazard("Handling caveat", documents("AUSTEO"), true),
        hazard("Dirty word", documents("Notes on Project Falcon"), true),
        hazard(
            "Card number (DLP)",
            [
                documents("Card 4111 1111 1111 1111"),
                vec![vec![Sample {
                    wrapping: "number in a legacy Excel workbook",
                    name: "figures.xls".to_string(),
                    bytes: embedded_samples::xls(HARMLESS, 4_111_111_111_111_111.0),
                }]],
            ]
            .concat(),
            true,
        ),
    ]
}

const MALWARE: &str = "Known malware";
const DISGUISED: &str = "Program or script disguised as another format";
/// The `email-gateway` profile also looks for vulnerable software inside archives, and holds the
/// formats that check cannot open.
const HELD_BY_EMAIL: &[&str] = &["bzip2", "xz", "Zstandard", "7z"];
const ANTIVIRUS_OUTAGE: &str = "Any file while antivirus is down";

impl Entry {
    fn title(self) -> &'static str {
        match self {
            Entry::Transfer => "Transfer",
            Entry::Share => "External share",
            Entry::Connector => "Connector",
            Entry::Email => "Email gateway",
            Entry::Diode => "Diode ingest",
            Entry::IcapUpload => "ICAP upload",
            Entry::IcapDownload => "ICAP download",
            Entry::IngestApi => "Ingest API",
        }
    }

    fn applies_transfer_policy(self) -> bool {
        !matches!(self, Entry::IcapDownload | Entry::IngestApi)
    }
}

/// `text` in a file that is embedded in a document.
fn embedded_samples(text: &str) -> Vec<Sample> {
    embedded_samples::samples(text)
        .into_iter()
        .map(|(wrapping, name, bytes)| Sample {
            wrapping,
            name: name.replacen("a.", "figures.", 1),
            bytes,
        })
        .collect()
}

/// Results for one path: the harmless files it refused, and for each hazard the samples that got
/// out.
struct Observed {
    entry: Entry,
    refused: Vec<&'static str>,
    leaked: Vec<Vec<&'static str>>,
}

fn is_embedded(wrapping: &str) -> bool {
    let mut embedded = embedded_samples("").into_iter();
    embedded.any(|sample| sample.wrapping == wrapping)
}

fn harmless_samples() -> Vec<Sample> {
    let mut embedded = embedded_samples(HARMLESS);
    // These are held as suspicious whatever the file is, because that is how exploits arrive.
    embedded.retain(|sample| !sample.wrapping.starts_with("RTF"));
    [
        text_samples(HARMLESS),
        displayed_samples(HARMLESS),
        embedded,
    ]
    .concat()
}

/// Whether a document still has a file embedded in it. Looks only at how the document is put
/// together, and not through the code that is being tested.
fn has_embedded_file(document: &[u8]) -> bool {
    if document.starts_with(b"PK") {
        let mut zip = zip::ZipArchive::new(Cursor::new(document)).unwrap();
        return (0..zip.len()).any(|i| {
            let entry = zip.by_index(i).unwrap();
            let name = String::from_utf8_lossy(entry.name_raw()).to_lowercase();
            entry.size() > 0 && (name.contains("embeddings/") || name.starts_with("object"))
        });
    }
    if document.starts_with(b"{\\rt") {
        return document.windows(8).any(|w| w == b"\\objdata");
    }
    let mut file = cfb::CompoundFile::open(Cursor::new(document)).unwrap();
    let paths: Vec<_> = file
        .walk()
        .filter(|entry| entry.is_stream())
        .map(|entry| entry.path().to_path_buf())
        .collect();
    paths.iter().any(|path| {
        let mut content = Vec::new();
        let mut stream = file.open_stream(path).unwrap();
        std::io::Read::read_to_end(&mut stream, &mut content).unwrap();
        let name = path.to_string_lossy().to_lowercase();
        let is_object = name.contains("ole10native") || name.contains("package");
        let holds_data = |start: usize| content[start..].iter().any(|&b| b != 0);
        let powerpoint_object = content.windows(4).position(|w| w[1..] == [0, 0x11, 0x10]);
        (is_object && holds_data(0)) || powerpoint_object.is_some_and(|at| holds_data(at + 8))
    })
}

async fn observe(entry: Entry) -> Observed {
    let mut gantry = Gantry::start(entry).await;
    let mut refused = Vec::new();
    for sample in harmless_samples() {
        if gantry.send(&sample).await.is_none() {
            refused.push(sample.wrapping);
        }
    }
    let mut leaked = Vec::new();
    for hazard in hazards() {
        let registry = gantry.state.engine.registry().clone();
        if hazard.name == ANTIVIRUS_OUTAGE {
            registry.register_native(Arc::new(ClamAvService::with_addr("127.0.0.1:1")));
        }
        let mut out = Vec::new();
        for sample in &hazard.samples {
            let delivered = gantry.send(sample).await;
            // Scripts are removed rather than blocked, so the file itself may arrive.
            let is_page = sample.name.ends_with(".html") && hazard.name == DISGUISED;
            let may_arrive_cleaned = hazard.name == "Active script" || is_page;
            let is_out = |delivered: Vec<u8>| {
                if hazard.name == MALWARE && is_embedded(sample.wrapping) {
                    has_embedded_file(&delivered)
                } else {
                    !may_arrive_cleaned || contains_script(&delivered)
                }
            };
            if delivered.is_some_and(is_out) {
                out.push(sample.wrapping);
            }
        }
        registry.register_native(Arc::new(ClamAvService::new()));
        leaked.push(out);
    }
    Observed {
        entry,
        refused,
        leaked,
    }
}

fn render(observed: &[Observed]) -> String {
    let mut table = String::from("| Must not get out |");
    for path in observed {
        table.push_str(&format!(" {} |", path.entry.title()));
    }
    table.push_str("\n| :--- |");
    table.push_str(&" :---: |".repeat(observed.len()));
    for (idx, hazard) in hazards().iter().enumerate() {
        table.push_str(&format!("\n| {} |", hazard.name));
        for path in observed {
            if hazard.needs_transfer_policy && !path.entry.applies_transfer_policy() {
                table.push_str(" **Not checked** |");
            } else {
                let total = hazard.samples.len();
                table.push_str(&format!(" {}/{total} |", total - path.leaked[idx].len()));
            }
        }
    }
    let harmless = harmless_samples().len();
    table.push_str("\n| *Harmless files delivered* |");
    for path in observed {
        table.push_str(&format!(" {}/{harmless} |", harmless - path.refused.len()));
    }
    let wrappings = |samples: Vec<Sample>| {
        let names: Vec<_> = samples.iter().map(|s| s.wrapping).collect();
        names.join(", ")
    };
    format!(
        "{table}\n\n\
         **Documents tried:** {}, {}.\n\n\
         **Files embedded in documents:** {}.\n\n\
         **Files that cannot be read:** {}.\n",
        wrappings(text_samples("")),
        wrappings(displayed_samples("")),
        wrappings(embedded_samples("")),
        wrappings(unreadable_samples()),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_prohibited_gets_out_of_any_path() {
    let runs = ENTRIES.map(|entry| tokio::spawn(observe(entry)));
    let mut observed = Vec::new();
    for run in runs {
        observed.push(run.await.unwrap());
    }

    let mut problems = Vec::new();
    for path in &observed {
        let title = path.entry.title();
        for wrapping in &path.refused {
            if matches!(path.entry, Entry::Email) && HELD_BY_EMAIL.contains(wrapping) {
                continue;
            }
            problems.push(format!("{title} refused a harmless file: {wrapping}"));
        }
        for (hazard, leaked) in hazards().iter().zip(&path.leaked) {
            if hazard.needs_transfer_policy && !path.entry.applies_transfer_policy() {
                // Published as "Not checked". If that stops being true, so must the table. Other
                // checks hold some documents just for having a file embedded in them.
                let stopped: Vec<_> = hazard
                    .samples
                    .iter()
                    .map(|s| s.wrapping)
                    .filter(|w| !leaked.contains(w) && !is_embedded(w))
                    .collect();
                if !stopped.is_empty() {
                    problems.push(format!(
                        "{title} now checks for: {} in {stopped:?}",
                        hazard.name
                    ));
                }
                continue;
            }
            for wrapping in leaked {
                problems.push(format!("{title} let out: {} in {wrapping}", hazard.name));
            }
        }
    }
    assert!(problems.is_empty(), "\n{}", problems.join("\n"));

    let doc = FsPath::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/ASSURANCE_MATRIX.md");
    let published = std::fs::read_to_string(&doc).unwrap();
    let (start, end) = ("<!-- results:start -->\n", "<!-- results:end -->");
    let (before, rest) = published.split_once(start).expect("start marker");
    let (_, after) = rest.split_once(end).expect("end marker");
    let current = format!("{before}{start}{}{end}{after}", render(&observed));
    if std::env::var_os("GANTRY_UPDATE_DOCS").is_some() {
        std::fs::write(&doc, &current).unwrap();
    } else {
        assert_eq!(
            published, current,
            "docs/ASSURANCE_MATRIX.md is out of date"
        );
    }
}
