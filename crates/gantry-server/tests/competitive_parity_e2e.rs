//! End-to-end integration tests verifying all 5 competitive features against
//! OPSWAT MetaDefender and Owl Cyber Defense:
//!
//! 1. Multi-Approver Dual-Control Quorum Release (N-of-M distinct human approvers + Ed25519 receipt)
//! 2. Unidirectional Data Diode UDP Forward Error Correction (GNTF XOR FEC packet-drop recovery)
//! 3. Canonicalizing Structured Data CDR (XML/JSON/CSV covert-channel elimination + idempotency)
//! 4. Pure-Rust TAR / .tar.gz Recursive Deep CDR + Australian Gov Proactive DLP Pack (ABN/ACN/BSB/Passport)
//! 5. On-Prem OPSWAT MetaDefender Core Multi-AV Orchestrator + Fail-Closed ClamAV + `/api/v4/av/health`

use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::{header, Request, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::Utc;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use gantry_core::{
    encode_diode_udp_fec_frames, receive_diode_bundle_udp_fec, EngineConfig, GantryEngine,
};
use gantry_identify::identify_bytes_with_name;
use gantry_markings::{au_pspf_ism_config, ClassificationEngine};
use gantry_models::{FileInfo, User, DEFAULT_CLASSIFICATION};
use gantry_server::{build_router, AppState};
use gantry_services::{
    au_abn_valid, au_acn_valid, check_clamd_health, check_metadefender_core_health, ClamAvService,
    GantryService, MetaDefenderCoreService, NoopListLookup, ServiceRequest,
    StaticSignatureProvider,
};
use gantry_store::{hash_password, Storage};
use serde_json::{json, Value};
use tar::{Archive as TarArchive, Builder as TarBuilder, EntryType as TarEntryType, Header};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tower::ServiceExt;

fn make_user(username: &str, roles: Vec<&str>, is_admin: bool, classification: &str) -> User {
    User {
        username: username.to_string(),
        name: username.to_string(),
        email: Some(format!("{username}@agency.gov.au")),
        classification: classification.to_string(),
        roles: roles.into_iter().map(String::from).collect(),
        is_admin,
        is_active: true,
        password_hash: hash_password("SecurePass!2026").unwrap(),
        api_keys: BTreeMap::new(),
        settings: gantry_models::UserSettings::default(),
        groups: vec![],
        created: Utc::now(),
        last_login: None,
    }
}

fn make_service_request(filename: &str, bytes: Vec<u8>) -> ServiceRequest {
    let ident = identify_bytes_with_name(&bytes, Some(filename));
    let now = Utc::now();
    ServiceRequest {
        sid: "e2e-av-test".to_string(),
        sha256: ident.sha256.clone(),
        file_name: filename.to_string(),
        file_bytes: Arc::new(bytes),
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
        max_depth: 3,
        deep_scan: false,
        service_params: BTreeMap::new(),
        temp_data: BTreeMap::new(),
        lists: Arc::new(NoopListLookup),
        signatures: Arc::new(StaticSignatureProvider::new(Vec::new())),
    }
}

#[tokio::test]
async fn feature_1_and_2_dual_control_quorum_and_diode_udp_fec_recovery_e2e() {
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

    let admin = make_user("admin", vec!["administration", "user"], true, "TOP SECRET");
    let alice = make_user(
        "submitter_alice",
        vec!["submitter", "user"],
        false,
        "SECRET",
    );
    let bob = make_user("approver_bob", vec!["approver", "user"], false, "SECRET");
    let carol = make_user("approver_carol", vec!["approver", "user"], false, "SECRET");
    for u in [&admin, &alice, &bob, &carol] {
        engine.db().put_user(u).unwrap();
    }

    let admin_cookie = format!(
        "gantry_session={}",
        engine.db().create_session("admin", 3600).unwrap().token
    );
    let alice_cookie = format!(
        "gantry_session={}",
        engine
            .db()
            .create_session("submitter_alice", 3600)
            .unwrap()
            .token
    );
    let bob_cookie = format!(
        "gantry_session={}",
        engine
            .db()
            .create_session("approver_bob", 3600)
            .unwrap()
            .token
    );
    let carol_cookie = format!(
        "gantry_session={}",
        engine
            .db()
            .create_session("approver_carol", 3600)
            .unwrap()
            .token
    );

    let state = AppState::new(engine, false, None, 500).with_runtime_flags(false, false);
    let sender_pub_pem = state.signing_key.public_key_pem().to_string();
    let app = build_router(state);

    // 1. Create a 2-of-N dual-control high-to-low policy (Owl ReCon pattern)
    let policy_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v4/transfer/policy/secret-dual-control")
                .header(header::COOKIE, &admin_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(
                    json!({
                        "name": "secret-dual-control",
                        "description": "Requires 2 distinct human approvers for SECRET -> PROTECTED downgrade",
                        "source_domain": "SECRET",
                        "target_domain": "PROTECTED",
                        "allow_low_to_high": true,
                        "allow_high_to_low": true,
                        "allow_lateral": true,
                        "require_human_approval_high_to_low": true,
                        "required_approvals": 2,
                        "require_cdr_before_release": true,
                        "require_dlp_clean": true,
                        "allow_urgent_override": false,
                        "max_target_classification": "SECRET"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(policy_resp.status(), StatusCode::OK);
    let pol_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(policy_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(pol_json["api_response"]["required_approvals"], 2);

    // 2. Submit a large clean HTML payload (>6 KiB so diode UDP spans multiple FEC groups)
    let big_body = format!(
        "<html><body><h1>Operational Summary</h1><p>{}</p></body></html>",
        "Clean vetted operational telemetry line. ".repeat(180)
    );
    let sub_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/transfer/submit")
                .header(header::COOKIE, &alice_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(
                    json!({
                        "filename": "ops-summary.html",
                        "content": big_body,
                        "policy": "secret-dual-control",
                        "profile": "default",
                        "classification": "SECRET",
                        "target_classification": "PROTECTED",
                        "run_scan": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sub_resp.status(), StatusCode::OK);
    let sub_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(sub_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(sub_json["api_response"]["released"], false);
    assert_eq!(
        sub_json["api_response"]["transfer"]["required_approvals"],
        2
    );
    let tx_id = sub_json["api_response"]["transfer"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // 3. Submitter Alice cannot approve her own transfer (403 SoD)
    let self_approve = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v4/transfer/quarantine/{tx_id}/review"))
                .header(header::COOKIE, &alice_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(
                    json!({ "action": "approve", "justification": "self" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(self_approve.status(), StatusCode::FORBIDDEN);

    // 4. First distinct approver (Bob) approves -> stays pending_review (1 of 2)
    let bob_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v4/transfer/quarantine/{tx_id}/review"))
                .header(header::COOKIE, &bob_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(
                    json!({ "action": "approve", "justification": "Verified classification downgrade (1/2)" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bob_resp.status(), StatusCode::OK);
    let bob_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(bob_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(bob_json["api_response"]["status"], "pending_review");
    assert_eq!(
        bob_json["api_response"]["approvals"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // Status endpoint reflects 1 of 2 quorum progress
    let status_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v4/transfer/status/{tx_id}"))
                .header(header::COOKIE, &alice_cookie)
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
    assert_eq!(status_json["api_response"]["required_approvals"], 2);
    assert_eq!(status_json["api_response"]["approvals_collected"], 1);

    // Receipt must NOT be issued yet while only 1 of 2 approvals collected
    let early_receipt = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v4/transfer/quarantine/{tx_id}/receipt"))
                .header(header::COOKIE, &admin_cookie)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(early_receipt.status(), StatusCode::FORBIDDEN);

    // 5. Bob tries to approve a second time -> 409 Conflict (duplicate reviewer blocked)
    let bob_dup = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v4/transfer/quarantine/{tx_id}/review"))
                .header(header::COOKIE, &bob_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(
                    json!({ "action": "approve", "justification": "trying twice" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bob_dup.status(), StatusCode::CONFLICT);

    // 6. Second distinct approver (Carol) approves -> quorum met -> approved_released!
    let carol_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v4/transfer/quarantine/{tx_id}/review"))
                .header(header::COOKIE, &carol_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(
                    json!({ "action": "approve", "justification": "Second-person dual-control verification (2/2)" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(carol_resp.status(), StatusCode::OK);
    let carol_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(carol_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(carol_json["api_response"]["status"], "approved_released");
    assert_eq!(
        carol_json["api_response"]["approvals"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    // 7. Signed Release Receipt cryptographically binds BOTH distinct approvers, who can read it
    let receipt_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v4/transfer/quarantine/{tx_id}/receipt"))
                .header(header::COOKIE, &bob_cookie)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(receipt_resp.status(), StatusCode::OK);
    let receipt_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(receipt_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        receipt_json["api_response"]["manifest"]["approvers"],
        json!(["approver_bob", "approver_carol"])
    );

    // 8. Package into a one-way diode bundle with FEC plan (fec_group_size = 3)
    let pkg_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/diode/package")
                .header(header::COOKIE, &admin_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(
                    json!({
                        "channel_id": "diode-secret-fec",
                        "transfer_id": tx_id,
                        "fec_group_size": 3,
                        "repeat_count": 1
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pkg_resp.status(), StatusCode::OK);
    let pkg_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(pkg_resp.into_body(), 2 * 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        pkg_json["api_response"]["fec_plan"]["protocol"],
        "GNTF-XOR-FEC"
    );
    assert_eq!(pkg_json["api_response"]["fec_plan"]["fec_group_size"], 3);
    let seq = pkg_json["api_response"]["sequence_number"]
        .as_u64()
        .unwrap();
    let bundle_bytes = STANDARD
        .decode(pkg_json["api_response"]["bundle_base64"].as_str().unwrap())
        .unwrap();

    // 9. Transmit over real unidirectional UDP while DROPPING 1 packet in group 0 AND 1 in group 1!
    let (frames, data_chunks, parity_chunks) =
        encode_diode_udp_fec_frames(seq, &bundle_bytes, 3).unwrap();
    assert!(data_chunks >= 6, "expected >= 6 chunks, got {data_chunks}");
    assert!(parity_chunks >= 2);

    let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let rx_addr = rx.local_addr().unwrap();
    let tx = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let send_task = tokio::spawn(async move {
        for frame in &frames {
            let flags = frame[28];
            let idx = u32::from_be_bytes(frame[24..28].try_into().unwrap());
            // Simulate 2 lost packets across different FEC groups over one-way optical fiber
            if flags == 0 && (idx == 0 || idx == 4) {
                continue;
            }
            tx.send_to(frame, rx_addr).await.unwrap();
        }
    });

    let (recovered_bundle, stats) = receive_diode_bundle_udp_fec(&rx, Duration::from_secs(5))
        .await
        .unwrap();
    send_task.await.unwrap();
    assert_eq!(stats.chunks_recovered_via_fec, 2);
    assert_eq!(recovered_bundle, bundle_bytes);

    // 10. Ingest the FEC-reconstructed bundle on the receiving side. It is verified and recorded, and
    //     held for a person because this bundle moves SECRET material down to PROTECTED.
    let ingest_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/diode/ingest")
                .header(header::COOKIE, &admin_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(
                    json!({
                        "channel_id": "rx-diode-secret-fec",
                        "trusted_public_key_pem": sender_pub_pem,
                        "bundle_base64": STANDARD.encode(&recovered_bundle)
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ingest_resp.status(), StatusCode::OK);
    let ingest_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(ingest_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        ingest_json["api_response"]["accepted"], false,
        "{ingest_json}"
    );
    assert_eq!(
        ingest_json["api_response"]["pass2_policy"]["direction"],
        "high_to_low"
    );
    let transfer_id = ingest_json["api_response"]["local_transfer_id"]
        .as_str()
        .unwrap();
    assert!(transfer_id.starts_with("tx-"), "{ingest_json}");
    assert_eq!(
        ingest_json["api_response"]["manifest"]["sequence_number"],
        seq
    );
}

#[tokio::test]
async fn feature_3_and_4_canonical_structured_cdr_tar_gz_cdr_and_au_gov_dlp_e2e() {
    let dir = tempdir().expect("tempdir");
    let classification = ClassificationEngine::new(au_pspf_ism_config()).expect("au pspf");
    let storage = Storage::open(dir.path(), classification).expect("storage");
    let engine = GantryEngine::new(storage, EngineConfig::default());
    engine.bootstrap().expect("bootstrap");

    let admin = make_user("admin", vec!["administration", "user"], true, "TOP SECRET");
    engine.db().put_user(&admin).unwrap();
    let cookie = format!(
        "gantry_session={}",
        engine.db().create_session("admin", 3600).unwrap().token
    );

    let state = AppState::new(engine, false, None, 500).with_runtime_flags(false, false);
    let app = build_router(state);

    // ------------------------------------------------------------------------
    // Feature 3: Canonicalizing Structured Data CDR (XML & JSON) + Idempotency
    // ------------------------------------------------------------------------
    let xml_rule = json!({
        "name": "strict-xml-cdr",
        "kind": "xml",
        "allowed_elements": ["Envelope", "Metric"],
        "allowed_attributes": ["id", "unit"],
        "forbid_dtd_and_entities": true
    });
    let stego_xml = "<Envelope>\n  <!-- exfil-channel-123 -->\n  <Metric unit=\"ms\" id=\"m1\"><![CDATA[42 & ok]]></Metric>\n</Envelope>";

    let xml_p1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/gatekeeper/structured/sanitize")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(
                    json!({ "rule": xml_rule, "content": stego_xml }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(xml_p1.status(), StatusCode::OK);
    let xml_p1_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(xml_p1.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(xml_p1_json["api_response"]["valid"], true);
    assert_eq!(xml_p1_json["api_response"]["modified"], true);
    let rebuilt_xml = String::from_utf8(
        STANDARD
            .decode(
                xml_p1_json["api_response"]["canonical_output_base64"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap(),
    )
    .unwrap();
    assert!(!rebuilt_xml.contains("exfil-channel-123"));
    assert!(!rebuilt_xml.contains("CDATA"));
    assert!(rebuilt_xml.contains("<Metric id=\"m1\" unit=\"ms\">42 &amp; ok</Metric>"));

    // Pass 2 idempotency check
    let xml_p2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/gatekeeper/structured/sanitize")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(
                    json!({ "rule": xml_rule, "content": rebuilt_xml }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let xml_p2_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(xml_p2.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(xml_p2_json["api_response"]["valid"], true);
    assert_eq!(xml_p2_json["api_response"]["modified"], false);
    assert_eq!(
        xml_p2_json["api_response"]["canonical_sha256"],
        xml_p1_json["api_response"]["canonical_sha256"]
    );

    // Invalid XXE XML must fail closed with canonical_output_base64 == null
    let xxe_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/gatekeeper/structured/sanitize")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(
                    json!({
                        "rule": xml_rule,
                        "content": "<!DOCTYPE a [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><Envelope><Metric>&x;</Metric></Envelope>"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let xxe_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(xxe_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(xxe_json["api_response"]["valid"], false);
    assert!(xxe_json["api_response"]["canonical_output_base64"].is_null());

    // ------------------------------------------------------------------------
    // Feature 4a: Pure-Rust TAR / .tar.gz Recursive Deep CDR + Pass-2 Idempotency
    // ------------------------------------------------------------------------
    let mut tar_builder = TarBuilder::new(Vec::new());

    // Member 1: Weaponized HTML with non-canonical uid/gid/mtime
    let bad_html =
        b"<html><body><script>alert('pwn')</script><p>Quarterly Report</p></body></html>";
    let mut h1 = Header::new_ustar();
    h1.set_entry_type(TarEntryType::Regular);
    h1.set_size(bad_html.len() as u64);
    h1.set_mode(0o755);
    h1.set_uid(1000);
    h1.set_gid(1000);
    h1.set_mtime(1_700_000_000);
    h1.set_cksum();
    tar_builder
        .append_data(&mut h1, "docs/report.html", Cursor::new(bad_html))
        .unwrap();

    // Member 2: Clean plain text
    let readme = b"Release notes v1.0\n";
    let mut h2 = Header::new_ustar();
    h2.set_entry_type(TarEntryType::Regular);
    h2.set_size(readme.len() as u64);
    h2.set_mode(0o644);
    h2.set_uid(500);
    h2.set_gid(500);
    h2.set_mtime(1_700_000_000);
    h2.set_cksum();
    tar_builder
        .append_data(&mut h2, "readme.txt", Cursor::new(readme))
        .unwrap();

    // Member 3: Malicious ELF executable (must be stripped)
    let fake_elf = b"\x7FELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00";
    let mut h3 = Header::new_ustar();
    h3.set_entry_type(TarEntryType::Regular);
    h3.set_size(fake_elf.len() as u64);
    h3.set_mode(0o755);
    h3.set_cksum();
    tar_builder
        .append_data(&mut h3, "bin/implant.elf", Cursor::new(fake_elf))
        .unwrap();

    // Member 4: Symlink escape attempt (must be stripped)
    let mut h4 = Header::new_ustar();
    h4.set_entry_type(TarEntryType::Symlink);
    h4.set_size(0);
    h4.set_mode(0o777);
    h4.set_cksum();
    tar_builder
        .append_link(&mut h4, "etc_passwd_link", "/etc/passwd")
        .unwrap();

    let raw_tar = tar_builder.into_inner().unwrap();
    let mut gz_enc = GzEncoder::new(Vec::new(), Compression::default());
    gz_enc.write_all(&raw_tar).unwrap();
    let hostile_tgz = gz_enc.finish().unwrap();

    // Pass 1 via POST /api/v4/cdr/protect (raw binary upload with query params)
    let cdr_p1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/cdr/protect?name=release-bundle.tar.gz&policy=default&format=json")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/gzip")
                .body(axum::body::Body::from(hostile_tgz.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cdr_p1.status(), StatusCode::OK);
    let cdr_p1_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(cdr_p1.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        cdr_p1_json["api_response"]["report"]["engine"],
        "tar-archive-cdr"
    );
    assert_eq!(
        cdr_p1_json["api_response"]["report"]["outcome"],
        "sanitised"
    );

    let rebuilt_tgz = STANDARD
        .decode(
            cdr_p1_json["api_response"]["sanitized_base64"]
                .as_str()
                .unwrap(),
        )
        .unwrap();

    // Inspect reconstructed .tar.gz independently
    let mut gz_dec = GzDecoder::new(Cursor::new(&rebuilt_tgz));
    let mut rebuilt_tar = Vec::new();
    gz_dec.read_to_end(&mut rebuilt_tar).unwrap();
    let mut tar_reader = TarArchive::new(Cursor::new(&rebuilt_tar));
    let mut found_html = None;
    let mut found_manifest = false;
    for entry_res in tar_reader.entries().unwrap() {
        let mut e = entry_res.unwrap();
        let path = e.path().unwrap().to_string_lossy().into_owned();
        assert_eq!(e.header().entry_type(), TarEntryType::Regular);
        assert_eq!(e.header().uid().unwrap(), 0);
        assert_eq!(e.header().gid().unwrap(), 0);
        assert_eq!(e.header().mtime().unwrap(), 0);
        assert_ne!(path, "etc_passwd_link");
        assert_ne!(path, "bin/implant.elf");
        let mut buf = Vec::new();
        e.read_to_end(&mut buf).unwrap();
        if path == "docs/report.html" {
            found_html = Some(String::from_utf8_lossy(&buf).into_owned());
        }
        if path == "manifest.json" {
            found_manifest = true;
        }
    }
    let clean_html = found_html.expect("rebuilt docs/report.html must exist");
    assert!(!clean_html.contains("<script>"));
    assert!(clean_html.contains("Quarterly Report"));
    assert!(found_manifest, "rebuilt tar.gz must contain manifest.json");

    // Pass 2 strict idempotency on rebuilt .tar.gz
    let cdr_p2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/cdr/protect?name=release-bundle.tar.gz&policy=default&format=json")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/gzip")
                .body(axum::body::Body::from(rebuilt_tgz.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cdr_p2.status(), StatusCode::OK);
    let cdr_p2_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(cdr_p2.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(cdr_p2_json["api_response"]["report"]["outcome"], "clean");
    assert_eq!(
        cdr_p2_json["api_response"]["report"]["sanitized_sha256"],
        cdr_p1_json["api_response"]["report"]["sanitized_sha256"]
    );

    // ------------------------------------------------------------------------
    // Feature 4b: Expanded Australian Gov Proactive DLP Pack (ABN/ACN/BSB/Passport)
    // ------------------------------------------------------------------------
    assert!(au_abn_valid("51824753556")); // Official ATO example ABN
    assert!(!au_abn_valid("51824753557"));
    assert!(au_acn_valid("004085616")); // Official ASIC example ACN
    assert!(!au_acn_valid("004085617"));

    let au_doc = "Supplier ABN: 51 824 753 556\nASIC ACN: 004 085 616\nEFT BSB: 062-000\nAustralian Passport: PA1234567\nInvalid ABN: 51 824 753 557\n";
    let dlp_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/dlp/scan?policy=redact&redact=true&filename=supplier-onboarding.txt")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "text/plain")
                .body(axum::body::Body::from(au_doc))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dlp_resp.status(), StatusCode::OK);
    let dlp_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(dlp_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    let findings = dlp_json["api_response"]["report"]["findings"]
        .as_array()
        .unwrap();
    let rule_ids: Vec<&str> = findings
        .iter()
        .filter_map(|f| f["rule_id"].as_str())
        .collect();
    assert!(rule_ids.contains(&"DLP-AU-ABN"), "rule_ids={rule_ids:?}");
    assert!(rule_ids.contains(&"DLP-AU-ACN"), "rule_ids={rule_ids:?}");
    assert!(rule_ids.contains(&"DLP-AU-BSB"), "rule_ids={rule_ids:?}");
    assert!(
        rule_ids.contains(&"DLP-AU-PASSPORT"),
        "rule_ids={rule_ids:?}"
    );
    assert_eq!(dlp_json["api_response"]["report"]["redacted"], true);

    let redacted_text = String::from_utf8(
        STANDARD
            .decode(
                dlp_json["api_response"]["redacted_base64"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap(),
    )
    .unwrap();
    assert!(!redacted_text.contains("51 824 753 556"));
    assert!(!redacted_text.contains("004 085 616"));
    assert!(!redacted_text.contains("062-000"));
    assert!(!redacted_text.contains("PA1234567"));
    // Invalid checksum ABN must NOT be redacted (zero false positives)
    assert!(redacted_text.contains("51 824 753 557"));
}

#[tokio::test]
async fn feature_5_metadefender_core_multi_av_and_fail_closed_clamav_e2e() {
    // 1. Spin up a real local mock OPSWAT MetaDefender Core v4 HTTP server
    #[derive(Clone)]
    struct MockMdState {
        polls: Arc<AtomicUsize>,
    }

    async fn mock_post_file() -> Json<Value> {
        Json(json!({ "data_id": "mdcore-scan-9001" }))
    }

    async fn mock_get_file(State(st): State<MockMdState>) -> Json<Value> {
        let count = st.polls.fetch_add(1, Ordering::SeqCst);
        if count == 0 {
            // Simulate async scanning progress on first poll
            return Json(json!({
                "data_id": "mdcore-scan-9001",
                "scan_results": { "progress_percentage": 50 }
            }));
        }
        Json(json!({
            "data_id": "mdcore-scan-9001",
            "scan_results": {
                "progress_percentage": 100,
                "total_avs": 5,
                "total_detected_avs": 2,
                "scan_details": {
                    "Bitdefender": { "scan_result_i": 1, "threat_found": "Trojan.GenericKD.77", "def_time": "2026-12-19T08:00:00Z" },
                    "ESET": { "scan_result_i": 1, "threat_found": "Win64/Agent.XYZ", "def_time": "2026-12-19T09:00:00Z" },
                    "CrowdStrike": { "scan_result_i": 0, "threat_found": "", "def_time": "2026-12-19T09:30:00Z" },
                    "ClamAV": { "scan_result_i": 0, "threat_found": "", "def_time": "2026-12-19T07:00:00Z" },
                    "WindowsDefender": { "scan_result_i": 0, "threat_found": "", "def_time": "2026-12-19T10:00:00Z" }
                }
            }
        }))
    }

    async fn mock_stat_engines() -> Json<Value> {
        Json(json!([
            { "eng_name": "Bitdefender", "active": true, "def_time": "2026-12-19T08:00:00Z", "state": "active" },
            { "eng_name": "ESET", "active": true, "def_time": "2026-12-19T09:00:00Z", "state": "active" },
            { "eng_name": "CrowdStrike", "active": true, "def_time": "2026-12-19T09:30:00Z", "state": "active" },
            { "eng_name": "Sophos", "active": false, "def_time": "2026-12-18T12:00:00Z", "state": "inactive" }
        ]))
    }

    let mock_router = Router::new()
        .route("/file", post(mock_post_file))
        .route("/file/{data_id}", get(mock_get_file))
        .route("/stat/engines", get(mock_stat_engines))
        .with_state(MockMdState {
            polls: Arc::new(AtomicUsize::new(0)),
        });

    let md_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let md_addr = md_listener.local_addr().unwrap();
    let md_srv = tokio::spawn(async move {
        axum::serve(md_listener, mock_router).await.unwrap();
    });
    let md_base = format!("http://{md_addr}");

    // 2. Test MetaDefenderCoreService with quorum == 2 (2 engines detected -> MDCORE-1 score 1000)
    let req = make_service_request("suspect.bin", b"hostile payload bytes".to_vec());
    let md_quorum_2 = MetaDefenderCoreService::with_config(
        &md_base,
        Some("test-key".into()),
        Some("GantryDefault".into()),
        2,
        true,
    );
    let out_q2 = md_quorum_2.execute(&req).await.unwrap();
    assert_eq!(out_q2.sections.len(), 1);
    assert_eq!(
        out_q2.sections[0].heuristic.as_ref().unwrap().heur_id,
        "MDCORE-1"
    );
    assert_eq!(out_q2.sections[0].heuristic.as_ref().unwrap().score, 1000);
    assert!(out_q2.sections[0]
        .tags
        .get("av.virus_name")
        .unwrap()
        .iter()
        .any(|t| t.contains("Bitdefender")));

    // 3. Test MetaDefenderCoreService with quorum == 3 (2 engines detected -> MDCORE-2 sub-quorum 350)
    let md_quorum_3 = MetaDefenderCoreService::with_config(&md_base, None, None, 3, true);
    let out_q3 = md_quorum_3.execute(&req).await.unwrap();
    assert_eq!(
        out_q3.sections[0].heuristic.as_ref().unwrap().heur_id,
        "MDCORE-2"
    );
    assert_eq!(out_q3.sections[0].heuristic.as_ref().unwrap().score, 350);

    // 4. Test check_metadefender_core_health (/stat/engines)
    let md_health = check_metadefender_core_health(&md_base, Some("test-key"), true, 2).await;
    assert!(md_health.reachable);
    assert_eq!(md_health.total_engines, 4);
    assert_eq!(md_health.active_engines, 3);
    assert_eq!(md_health.inactive_engines, 1);
    assert_eq!(
        md_health.oldest_def_time.as_deref(),
        Some("2026-12-18T12:00:00Z")
    );
    assert_eq!(
        md_health.newest_def_time.as_deref(),
        Some("2026-12-19T09:30:00Z")
    );

    // 5. Test MetaDefenderCoreService fail_closed against a closed port -> MDCORE-3 (score 1000)
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);
    let md_dead =
        MetaDefenderCoreService::with_config(format!("http://{dead_addr}"), None, None, 1, true);
    let out_dead = md_dead.execute(&req).await.unwrap();
    assert_eq!(
        out_dead.sections[0].heuristic.as_ref().unwrap().heur_id,
        "MDCORE-3"
    );
    assert_eq!(out_dead.sections[0].heuristic.as_ref().unwrap().score, 1000);

    // 6. Test ClamAV fail-closed mode against a closed port -> CLAMAV-2 (score 1000)
    let clam_fc = ClamAvService::with_addr_fail_closed(dead_addr.to_string(), true);
    let clam_fc_out = clam_fc.execute(&req).await.unwrap();
    assert_eq!(clam_fc_out.sections.len(), 1);
    assert_eq!(
        clam_fc_out.sections[0].heuristic.as_ref().unwrap().heur_id,
        "CLAMAV-2"
    );
    assert_eq!(
        clam_fc_out.sections[0].heuristic.as_ref().unwrap().score,
        1000
    );

    // 7. Test ClamAV zVERSION health & freshness parser against a mock clamd TCP server
    let clam_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let clam_addr = clam_listener.local_addr().unwrap().to_string();
    let clam_srv = tokio::spawn(async move {
        if let Ok((mut sock, _)) = clam_listener.accept().await {
            let mut buf = [0u8; 64];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"ClamAV 1.4.2/27510/Sat Dec 19 10:00:00 2026\0")
                .await;
        }
    });
    let clam_health = check_clamd_health(&clam_addr, true).await;
    assert!(clam_health.reachable);
    assert_eq!(clam_health.engine_version.as_deref(), Some("ClamAV 1.4.2"));
    assert_eq!(clam_health.signature_db_version, Some(27510));
    assert!(clam_health.signature_db_timestamp.is_some());
    assert!(clam_health.signature_age_hours.is_some());
    clam_srv.abort();
    md_srv.abort();

    // 8. Test live GET /api/v4/av/health API route
    let dir = tempdir().expect("tempdir");
    let classification = ClassificationEngine::new(au_pspf_ism_config()).expect("au pspf");
    let storage = Storage::open(dir.path(), classification).expect("storage");
    let engine = GantryEngine::new(storage, EngineConfig::default());
    engine.bootstrap().expect("bootstrap");
    let admin = make_user("admin", vec!["administration", "user"], true, "TOP SECRET");
    engine.db().put_user(&admin).unwrap();
    let cookie = format!(
        "gantry_session={}",
        engine.db().create_session("admin", 3600).unwrap().token
    );
    let state = AppState::new(engine, false, None, 500).with_runtime_flags(false, false);
    let app = build_router(state);

    let health_resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v4/av/health")
                .header(header::COOKIE, &cookie)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health_resp.status(), StatusCode::OK);
    let health_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(health_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(health_json["api_response"]["clamav"].is_object());
    assert!(health_json["api_response"]["metadefender_core"].is_object());
    assert!(health_json["api_response"]["checked_at"].is_string());
}
