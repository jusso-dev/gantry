//! End-to-end integration tests for CDS/CDR Priority 1 items 1-7:
//! 1. Protective marking detection inside files (PDF/OOXML/ODF/EML/text)
//! 2. Microsoft Purview (MIP) sensitivity label reading & RMS encrypted file policy
//! 3. Per-policy dirty-word lists & caveats (AUSTEO, AGAO, REL)
//! 4. Signed release receipts & downloadable ZIP transfer bundles + receiving verification
//! 5. Controlled encrypted file decryption (submitter & policy password lists; fail-closed)
//! 6. Transfer status visibility & actionable remediation steps
//! 7. ISM-1586/1294/0660 monthly verification report (JSON & CSV + Ed25519 signature)

use std::collections::BTreeMap;
use std::io::{Cursor, Write};

use axum::http::{header, Request, StatusCode};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::Utc;
use gantry_core::{verify_bytes, EngineConfig, GantryEngine};
use gantry_markings::{au_pspf_ism_config, ClassificationEngine};
use gantry_models::User;
use gantry_server::{build_router, AppState};
use gantry_store::{hash_password, Storage};
use serde_json::{json, Value};
use tempfile::tempdir;
use tower::ServiceExt;
use zip::write::SimpleFileOptions;
use zip::{ZipArchive, ZipWriter};

fn make_docx_with_mip_and_marking(header_text: &str, body_text: &str, mip_label: &str) -> Vec<u8> {
    let mut cur = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut cur);
        let opts = SimpleFileOptions::default();
        zw.start_file("[Content_Types].xml", opts).unwrap();
        zw.write_all(
            br#"<?xml version="1.0" encoding="UTF-8"?>
            <Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
              <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
              <Default Extension="xml" ContentType="application/xml"/>
              <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
            </Types>"#,
        )
        .unwrap();
        zw.start_file("_rels/.rels", opts).unwrap();
        zw.write_all(
            br#"<?xml version="1.0" encoding="UTF-8"?>
            <Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
              <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
            </Relationships>"#,
        )
        .unwrap();
        zw.start_file("word/header1.xml", opts).unwrap();
        zw.write_all(
            format!("<w:hdr xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:p><w:r><w:t>{header_text}</w:t></w:r></w:p></w:hdr>").as_bytes(),
        )
        .unwrap();
        zw.start_file("word/document.xml", opts).unwrap();
        zw.write_all(
            format!("<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body><w:p><w:r><w:t>{body_text}</w:t></w:r></w:p></w:body></w:document>").as_bytes(),
        )
        .unwrap();
        zw.start_file("docProps/custom.xml", opts).unwrap();
        zw.write_all(
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
                <Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties"
                            xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">
                  <property fmtid="{{D5CDD505-2E9C-101B-9397-08002B2CF9AE}}" pid="2" name="MSIP_Label_aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee_Enabled"><vt:lpwstr>true</vt:lpwstr></property>
                  <property fmtid="{{D5CDD505-2E9C-101B-9397-08002B2CF9AE}}" pid="3" name="MSIP_Label_aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee_Name"><vt:lpwstr>{mip_label}</vt:lpwstr></property>
                </Properties>"#
            )
            .as_bytes(),
        )
        .unwrap();
        zw.finish().unwrap();
    }
    cur.into_inner()
}

fn make_aes_zip_with_csv(password: &str) -> Vec<u8> {
    let mut cur = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut cur);
        let opts = SimpleFileOptions::default().with_aes_encryption(zip::AesMode::Aes256, password);
        zw.start_file("summary.csv", opts).unwrap();
        zw.write_all(b"item,amount\nwidgets,42\n").unwrap();
        zw.finish().unwrap();
    }
    cur.into_inner()
}

#[tokio::test]
async fn priority1_cds_controls_markings_mip_keywords_decrypt_receipts_and_monthly_report() {
    let dir = tempdir().expect("tempdir");
    let classification = ClassificationEngine::new(au_pspf_ism_config()).expect("au pspf");
    let storage = Storage::open(dir.path(), classification).expect("storage");
    let engine = GantryEngine::new(
        storage,
        EngineConfig {
            alert_threshold: 500,
            ..EngineConfig::default()
        },
    );
    engine.bootstrap().expect("bootstrap");

    let admin = User {
        username: "admin".to_string(),
        name: "Admin".to_string(),
        email: Some("admin@agency.gov.au".to_string()),
        classification: "TOP SECRET".to_string(),
        roles: vec!["admin".to_string(), "user".to_string()],
        is_admin: true,
        is_active: true,
        password_hash: hash_password("AdminPass!2026").unwrap(),
        api_keys: BTreeMap::new(),
        settings: gantry_models::UserSettings::default(),
        groups: vec![],
        created: Utc::now(),
        last_login: None,
    };
    engine.db().put_user(&admin).unwrap();
    let regular_user = User {
        username: "analyst1".to_string(),
        name: "Analyst One".to_string(),
        email: Some("analyst1@agency.gov.au".to_string()),
        classification: "PROTECTED".to_string(),
        roles: vec!["user".to_string(), "approver".to_string()],
        is_admin: false,
        is_active: true,
        password_hash: hash_password("AnalystPass!2026").unwrap(),
        api_keys: BTreeMap::new(),
        settings: gantry_models::UserSettings::default(),
        groups: vec![],
        created: Utc::now(),
        last_login: None,
    };
    engine.db().put_user(&regular_user).unwrap();
    let analyst_sess = engine.db().create_session("analyst1", 3600).unwrap();
    let analyst_cookie = format!("gantry_session={}", analyst_sess.token);
    let sess = engine.db().create_session("admin", 3600).unwrap();
    let cookie = format!("gantry_session={}", sess.token);

    let state = AppState::new(engine, false, None, 500).with_runtime_flags(false, false);
    let app = build_router(state);

    // 1. Create a custom CDS policy with dirty words, blocked caveats, MIP label map, and password list
    let policy_payload = json!({
        "name": "au-cds-strict",
        "description": "Australian CDS policy with marking match, MIP map, caveats, dirty words",
        "source_domain": "PROTECTED",
        "target_domain": "OFFICIAL",
        "allow_low_to_high": true,
        "allow_high_to_low": true,
        "allow_lateral": true,
        "require_human_approval_high_to_low": true,
        "require_human_approval_low_to_high": false,
        "require_cdr_before_release": true,
        "require_dlp_clean": true,
        "enforce_content_marking_match": true,
        "dirty_words": ["Project Falcon"],
        "blocked_caveats": ["AUSTEO", "AGAO", "REL"],
        "mip_label_map": {
            "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee": "SECRET"
        },
        "rms_encrypted_policy": "hold",
        "decryption_passwords": ["PolicySecret2026!"]
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v4/transfer/policy/au-cds-strict")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(policy_payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 2. Submit DOCX with PROTECTED // AUSTEO header, MIP label SECRET, and dirty word "Project Falcon"
    //    declared as OFFICIAL -> must be HELD with marking_mismatch, mip_label_mismatch, dirty_word_match, caveat_blocked
    let docx = make_docx_with_mip_and_marking(
        "PROTECTED // AUSTEO",
        "Briefing note for Project Falcon review",
        "SECRET",
    );
    let sub1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/transfer/submit")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(
                    json!({
                        "filename": "briefing.docx",
                        "content_base64": STANDARD.encode(&docx),
                        "policy": "au-cds-strict",
                        "profile": "default",
                        "classification": "OFFICIAL",
                        "target_classification": "OFFICIAL",
                        "run_scan": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sub1.status(), StatusCode::OK);
    let sub1_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(sub1.into_body(), 2 * 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(sub1_json["api_response"]["released"], false);
    let reasons: Vec<&str> = sub1_json["api_response"]["transfer"]["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(reasons.contains(&"marking_mismatch"), "reasons={reasons:?}");
    assert!(
        reasons.contains(&"mip_label_mismatch"),
        "reasons={reasons:?}"
    );
    assert!(reasons.contains(&"dirty_word_match"), "reasons={reasons:?}");
    assert!(reasons.contains(&"caveat_blocked"), "reasons={reasons:?}");
    let held_tx_id = sub1_json["api_response"]["transfer"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // 3. Check submitter status visibility endpoint (`GET /api/v4/transfer/status/{id}`)
    let status_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v4/transfer/status/{held_tx_id}"))
                .header(header::COOKIE, &cookie)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(status_resp.status(), StatusCode::OK);
    let status_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(status_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(status_json["api_response"]["status"], "pending_review");
    assert!(
        status_json["api_response"]["remediation_steps"]
            .as_array()
            .unwrap()
            .len()
            >= 4
    );

    // 4. Encrypted AES-256 ZIP without password -> strictly fails closed (`encrypted_archive`)
    let enc_zip = make_aes_zip_with_csv("SubmitterPass!99");
    let sub_enc_fail = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/transfer/submit")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(
                    json!({
                        "filename": "encrypted.zip",
                        "content_base64": STANDARD.encode(&enc_zip),
                        "policy": "au-cds-strict",
                        "profile": "default",
                        "classification": "OFFICIAL",
                        "target_classification": "OFFICIAL",
                        "run_scan": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let enc_fail_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(sub_enc_fail.into_body(), 2 * 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(enc_fail_json["api_response"]["released"], false);
    assert_eq!(
        enc_fail_json["api_response"]["decryption"]["status"],
        "failed_closed"
    );

    // 5. Same encrypted AES-256 ZIP WITH submitter password -> decrypts, inspects, rebuilds clean, releases!
    let sub_enc_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/transfer/submit")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(
                    json!({
                        "filename": "encrypted.zip",
                        "content_base64": STANDARD.encode(&enc_zip),
                        "policy": "au-cds-strict",
                        "profile": "default",
                        "classification": "OFFICIAL",
                        "target_classification": "OFFICIAL",
                        "password": "SubmitterPass!99",
                        "run_scan": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let enc_ok_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(sub_enc_ok.into_body(), 2 * 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        enc_ok_json["api_response"]["decryption"]["status"],
        "decrypted"
    );
    assert_eq!(enc_ok_json["api_response"]["released"], true);
    let released_tx_id = enc_ok_json["api_response"]["transfer"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let clean_b64 = enc_ok_json["api_response"]["clean_base64"]
        .as_str()
        .unwrap()
        .to_string();

    // 6. Issue Ed25519 Signed Release Receipt (JSON) + verify on receiving side
    let receipt_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/api/v4/transfer/quarantine/{released_tx_id}/receipt"
                ))
                .header(header::COOKIE, &cookie)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(receipt_resp.status(), StatusCode::OK);
    let receipt_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(receipt_resp.into_body(), 2 * 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    let receipt_obj = receipt_json["api_response"].clone();
    let pub_key = receipt_obj["public_key_pem"].as_str().unwrap().to_string();

    // Receiving-side verification with matching file bytes -> valid: true
    let verify_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/transfer/receipt/verify")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(
                    json!({
                        "receipt": receipt_obj,
                        "trusted_public_key_pem": pub_key,
                        "file_base64": clean_b64
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let verify_ok_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(verify_ok.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(verify_ok_json["api_response"]["valid"], true);
    assert_eq!(verify_ok_json["api_response"]["file_verified"], true);

    // Downloadable Signed Transfer Bundle ZIP (`?bundle=true`) contains manifest + file + .sig
    let bundle_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/api/v4/transfer/quarantine/{released_tx_id}/receipt?bundle=true"
                ))
                .header(header::COOKIE, &cookie)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bundle_resp.status(), StatusCode::OK);
    let bundle_bytes = axum::body::to_bytes(bundle_resp.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    let mut z = ZipArchive::new(Cursor::new(bundle_bytes)).unwrap();
    let mut names = Vec::new();
    for i in 0..z.len() {
        names.push(z.by_index(i).unwrap().name().unwrap().into_owned());
    }
    assert!(names.contains(&"manifest.signed.json".to_string()));
    assert!(names.contains(&"encrypted.zip".to_string()));
    assert!(names.contains(&"encrypted.zip.sig".to_string()));

    // 7. Monthly ISM-1586 Verification Report (signed JSON & CSV)
    let rpt_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v4/transfer/report/monthly?format=csv&sign=true")
                .header(header::COOKIE, &cookie)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rpt_resp.status(), StatusCode::OK);
    let rpt_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(rpt_resp.into_body(), 2 * 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(rpt_json["api_response"]["total_transfers"], 3);
    let csv_payload = rpt_json["api_response"]["payload"].as_str().unwrap();
    assert!(csv_payload.starts_with("transfer_id,who_submitted,who_authorised,"));
    verify_bytes(
        rpt_json["api_response"]["signature"]["public_key_pem"]
            .as_str()
            .unwrap(),
        csv_payload.as_bytes(),
        rpt_json["api_response"]["signature"]["signature_b64"]
            .as_str()
            .unwrap(),
    )
    .expect("valid Ed25519 signature on ISM monthly report");

    // 8. Council H1 regression: forged receipt signed with an untrusted attacker key MUST fail
    //    when trusted_public_key_pem is omitted (server defaults to its own agency key).
    let attacker_key = gantry_core::AgencySigningKey::generate().unwrap();
    let forged_manifest = gantry_core::ReleaseReceiptManifest {
        schema_version: "1.0".to_string(),
        transfer_id: "tx-forged".to_string(),
        sequence_number: None,
        channel_id: None,
        filename: "forged.txt".to_string(),
        input_sha256: "a".repeat(64),
        output_sha256: "b".repeat(64),
        output_size_bytes: 5,
        source_domain: "OFFICIAL".to_string(),
        target_domain: "PROTECTED".to_string(),
        source_classification: "OFFICIAL".to_string(),
        target_classification: "PROTECTED".to_string(),
        policy_name: "au-cds-strict".to_string(),
        profile_name: "default".to_string(),
        submitter: "attacker".to_string(),
        approvers: vec![],
        cdr_applied: true,
        urgent_override: false,
        verdicts: json!({}),
        issued_at: Utc::now(),
        detached_file_signature_b64: None,
    };
    let forged_receipt =
        gantry_core::sign_release_receipt(&attacker_key, forged_manifest, None).unwrap();
    let verify_forged = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/transfer/receipt/verify")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(
                    json!({ "receipt": forged_receipt }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let verify_forged_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(verify_forged.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        verify_forged_json["api_response"]["valid"], false,
        "Untrusted attacker-signed receipt must NEVER verify when trusted_public_key_pem is omitted"
    );

    // 9. Council C1/H3 regression: non-admin user sees redacted decryption_passwords & dirty_words
    let pol_list_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v4/transfer/policy")
                .header(header::COOKIE, &analyst_cookie)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pol_list_resp.status(), StatusCode::OK);
    let pol_list_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(pol_list_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    let strict_pol = pol_list_json["api_response"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "au-cds-strict")
        .expect("au-cds-strict policy");
    assert!(
        strict_pol["decryption_passwords"]
            .as_array()
            .unwrap()
            .is_empty(),
        "Non-admin MUST NOT see decryption_passwords"
    );
    assert!(
        strict_pol["dirty_words"].as_array().unwrap().is_empty(),
        "Non-admin MUST NOT see dirty_words"
    );

    // 10. Council C2 regression: approver cannot approve held MarkingMismatch/DirtyWordMatch item
    //     without permitted admin urgent_override (and analyst1 lacks SECRET clearance too).
    let approve_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v4/transfer/quarantine/{held_tx_id}/review"))
                .header(header::COOKIE, &analyst_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(
                    json!({
                        "action": "approve",
                        "justification": "Attempting to approve mislabelled doc"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        approve_resp.status(),
        StatusCode::FORBIDDEN,
        "Approver must not be able to approve a file with higher detected marking / content-policy hazards"
    );
}
