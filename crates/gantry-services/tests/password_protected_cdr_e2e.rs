//! End-to-end tests for caller-supplied file passwords on password-protected PDFs and ZIP archives.

use std::io::{Cursor, Read, Write};

use gantry_identify::identify_bytes_with_name;
use gantry_models::{CdrOutcome, CdrPolicy};
use gantry_services::cdr::protect_bytes;
use lopdf::{
    dictionary, Document, EncryptionState, EncryptionVersion, Object, Permissions, Stream,
};
use zip::unstable::write::FileOptionsExt;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

fn make_user_password_pdf_with_js(user_password: &str) -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    let pages_id = doc.new_object_id();
    let content = Stream::new(
        dictionary! {},
        b"BT /F1 12 Tf 72 720 Td (Confidential Gantry PDF) Tj ET".to_vec(),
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
    let js_action_id = doc.add_object(dictionary! {
        "S" => "JavaScript",
        "JS" => Object::string_literal("app.alert('pw-pdf-xss');"),
    });
    let catalog_id = doc.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
        "OpenAction" => js_action_id,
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
        owner_password: "owner-secret-key",
        user_password,
        key_length: 128,
        permissions: Permissions::PRINTABLE,
    })
    .expect("build pdf encryption state");
    doc.encrypt(&enc).expect("encrypt pdf");

    let mut out = Vec::new();
    doc.save_to(&mut out).expect("save encrypted pdf");
    out
}

fn make_encrypted_zip_with_xss_svg(password: &str) -> Vec<u8> {
    let mut buf = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut buf);
        let opts = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .with_deprecated_encryption(password.as_bytes())
            .expect("zip crypto opts");
        zw.start_file("diagram.svg", opts).expect("start file");
        zw.write_all(
            br#"<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><script>evil()</script><rect width="10" height="10"/></svg>"#,
        )
        .expect("write svg");
        zw.finish().expect("finish encrypted zip");
    }
    buf.into_inner()
}

#[test]
fn password_protected_pdf_fails_closed_without_password_and_disarms_with_valid_password() {
    let pdf = make_user_password_pdf_with_js("TopSecret2026!");
    let ident = identify_bytes_with_name(&pdf, Some("secret_brief.pdf"));

    // 1. Without password -> fail closed
    let policy_no_pw = CdrPolicy::preset_default();
    let (rep_blocked, out_blocked) =
        protect_bytes(&pdf, &ident.file_type, "secret_brief.pdf", &policy_no_pw);
    assert_eq!(rep_blocked.outcome, CdrOutcome::Disallowed);
    assert!(out_blocked.is_none());

    // 2. With wrong password -> still fail closed
    let mut policy_wrong = CdrPolicy::preset_default();
    policy_wrong.decryption_passwords = vec!["wrong-password".to_string()];
    let (rep_wrong, out_wrong) =
        protect_bytes(&pdf, &ident.file_type, "secret_brief.pdf", &policy_wrong);
    assert_eq!(rep_wrong.outcome, CdrOutcome::Disallowed);
    assert!(out_wrong.is_none());

    // 3. With valid user password -> decrypted, /Encrypt + /OpenAction JS stripped, rebuilt cleanly
    let mut policy_ok = CdrPolicy::preset_default();
    policy_ok.decryption_passwords = vec!["TopSecret2026!".to_string()];
    let (rep_ok, out_ok) = protect_bytes(&pdf, &ident.file_type, "secret_brief.pdf", &policy_ok);
    assert_eq!(
        rep_ok.outcome,
        CdrOutcome::Sanitised,
        "issues={:?} remedies={:?}",
        rep_ok.issue_items,
        rep_ok.remedy_items
    );
    let clean_pdf = out_ok.expect("rebuilt clean pdf");
    let reloaded = Document::load_mem(&clean_pdf).expect("clean pdf loads without password");
    assert!(!reloaded.is_encrypted());
    assert!(!String::from_utf8_lossy(&clean_pdf).contains("pw-pdf-xss"));

    // Confirm passwords are never serialized with CdrPolicy JSON
    let serialized = serde_json::to_string(&policy_ok).expect("serialize policy");
    assert!(!serialized.contains("TopSecret2026!"));
}

#[test]
fn password_protected_zip_fails_closed_without_password_and_disarms_inner_svg_with_valid_password()
{
    let zip_bytes = make_encrypted_zip_with_xss_svg("ArchivePass99");
    let ident = identify_bytes_with_name(&zip_bytes, Some("protected_bundle.zip"));

    // 1. Without password -> fail closed
    let policy_no_pw = CdrPolicy::preset_default();
    let (rep_blocked, out_blocked) = protect_bytes(
        &zip_bytes,
        &ident.file_type,
        "protected_bundle.zip",
        &policy_no_pw,
    );
    assert_eq!(rep_blocked.outcome, CdrOutcome::Disallowed);
    assert!(out_blocked.is_none());

    // 2. With valid password -> decrypted, inner SVG XSS disarmed, repacked cleanly
    let mut policy_ok = CdrPolicy::preset_default();
    policy_ok.decryption_passwords = vec!["ArchivePass99".to_string()];
    let (rep_ok, out_ok) = protect_bytes(
        &zip_bytes,
        &ident.file_type,
        "protected_bundle.zip",
        &policy_ok,
    );
    assert_eq!(
        rep_ok.outcome,
        CdrOutcome::Sanitised,
        "issues={:?} remedies={:?}",
        rep_ok.issue_items,
        rep_ok.remedy_items
    );
    let clean_zip = out_ok.expect("rebuilt clean zip");
    let mut za = ZipArchive::new(Cursor::new(&clean_zip)).expect("open clean zip");
    let mut entry = za.by_name("diagram.svg").expect("diagram.svg present");
    let mut svg = String::new();
    entry.read_to_string(&mut svg).expect("read disarmed svg");
    assert!(!svg.contains("<script"));
    assert!(!svg.contains("onload"));
    assert!(svg.contains("<rect"));
}
