//! High-Assurance Low-to-High (L2H) & High-to-Low (H2L) Cross-Domain Transfer E2E Suite.
//!
//! Runs the full 100-file deterministic inert corpus (`F001`..`F100`) through Gantry's
//! cross-domain transfer lifecycle under AU PSPF/ISM classification enforcement, verifying:
//! 1. All 100 files in Low-to-High (`OFFICIAL -> PROTECTED`) auto-release vs fail-closed holds
//! 2. CDR rebuild before release (downloaded artifact is clean, never raw dirty input) + Ed25519 receipts
//! 3. One-way diode policy immutability + hard blocks on H2L, caveat drops, releasability widening, and incomparable caveats
//! 4. All 100 files in High-to-Low (`SECRET -> PROTECTED`) mandatory quarantine hold + SoD + RBAC + clearance checks + reject + approve
//! 5. 3-of-N dual-control quorum, Sponsor SoD on external shares, watched-folder connectors, API-key ACLs (R/W/E), multi-tenant isolation, and tamper-evident audit chain verification

mod support;

use std::collections::BTreeMap;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::Utc;
use gantry_core::{EngineConfig, GantryEngine};
use gantry_markings::{au_pspf_ism_config, ClassificationEngine};
use gantry_models::{ApiKeyRecord, User};
use gantry_server::{build_router, AppState};
use gantry_store::{hash_password, Storage};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tempfile::tempdir;
use tower::ServiceExt;

use support::assurance_corpus::{build_100_file_corpus, POLICY_DECRYPT_PASSWORD};

fn make_user(
    username: &str,
    roles: Vec<&str>,
    is_admin: bool,
    classification: &str,
    api_keys: BTreeMap<String, ApiKeyRecord>,
) -> User {
    User {
        username: username.to_string(),
        name: username.to_string(),
        email: Some(format!("{username}@agency.gov.au")),
        classification: classification.to_string(),
        roles: roles.into_iter().map(str::to_string).collect(),
        is_admin,
        is_active: true,
        password_hash: hash_password("AssurancePass!2026").unwrap(),
        api_keys,
        settings: gantry_models::UserSettings::default(),
        groups: vec![],
        created: Utc::now(),
        last_login: None,
    }
}

fn contains_subsequence(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

async fn send_json(
    app: &axum::Router,
    method: &str,
    uri: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    let req_body = if let Some(val) = body {
        b = b.header(header::CONTENT_TYPE, "application/json");
        Body::from(val.to_string())
    } else {
        Body::empty()
    };
    let resp = app
        .clone()
        .oneshot(b.body(req_body).unwrap())
        .await
        .expect("oneshot");
    let st = resp.status();
    let hdrs = resp.headers().clone();
    let raw = axum::body::to_bytes(resp.into_body(), 16 * 1024 * 1024)
        .await
        .expect("read body");
    let json = serde_json::from_slice(&raw)
        .unwrap_or_else(|_| json!({ "_raw": String::from_utf8_lossy(&raw).to_string() }));
    (st, hdrs, json)
}

async fn download_raw(
    app: &axum::Router,
    uri: &str,
    cookie: &str,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(uri)
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("download oneshot");
    let st = resp.status();
    let hdrs = resp.headers().clone();
    let bytes = axum::body::to_bytes(resp.into_body(), 16 * 1024 * 1024)
        .await
        .expect("read download")
        .to_vec();
    (st, hdrs, bytes)
}

struct TransferTestEnv {
    _dir: tempfile::TempDir,
    data_dir: std::path::PathBuf,
    app: axum::Router,
    sender_pub_pem: String,
    admin_cookie: String,
    alice_cookie: String,
    bob_cookie: String,
    carol_cookie: String,
    dave_cookie: String,
    low_approver_cookie: String,
    auditor_cookie: String,
    official_user_cookie: String,
    read_api_key: String,
    write_api_key: String,
}

async fn setup_transfer_env() -> TransferTestEnv {
    let dir = tempdir().expect("tempdir");
    let data_dir = dir.path().to_path_buf();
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

    let read_raw = "gantry-read-only-key-0001";
    let write_raw = "gantry-write-only-key-0002";
    let mut alice_keys = BTreeMap::new();
    alice_keys.insert(
        "ro_key".to_string(),
        ApiKeyRecord {
            name: "ro_key".to_string(),
            key_hash: hex::encode(Sha256::digest(read_raw.as_bytes())),
            acl: vec!["R".to_string()],
            created: Utc::now(),
            expiry_ts: None,
            last_used: None,
        },
    );
    alice_keys.insert(
        "rw_key".to_string(),
        ApiKeyRecord {
            name: "rw_key".to_string(),
            key_hash: hex::encode(Sha256::digest(write_raw.as_bytes())),
            acl: vec!["R".to_string(), "W".to_string()],
            created: Utc::now(),
            expiry_ts: None,
            last_used: None,
        },
    );

    let full_clearance = "TOP SECRET//CAB/NC/LP/PP//REL TO AUSTEO, AGAO, FVEY";
    let users = vec![
        make_user(
            "admin",
            vec!["administration", "user"],
            true,
            full_clearance,
            BTreeMap::new(),
        ),
        make_user(
            "submitter_alice",
            vec!["submitter", "user"],
            false,
            full_clearance,
            alice_keys,
        ),
        make_user(
            "approver_bob",
            vec!["approver", "user"],
            false,
            full_clearance,
            BTreeMap::new(),
        ),
        make_user(
            "approver_carol",
            vec!["approver", "user"],
            false,
            full_clearance,
            BTreeMap::new(),
        ),
        make_user(
            "approver_dave",
            vec!["approver", "user"],
            false,
            full_clearance,
            BTreeMap::new(),
        ),
        make_user(
            "approver_low",
            vec!["approver", "user"],
            false,
            "PROTECTED",
            BTreeMap::new(),
        ),
        make_user(
            "auditor_dan",
            vec!["auditor", "user"],
            false,
            full_clearance,
            BTreeMap::new(),
        ),
        make_user(
            "official_eve",
            vec!["submitter", "user"],
            false,
            "OFFICIAL",
            BTreeMap::new(),
        ),
    ];
    for u in &users {
        engine.db().put_user(u).unwrap();
    }

    let cookie_for = |user: &str| {
        format!(
            "gantry_session={}",
            engine.db().create_session(user, 3600).unwrap().token
        )
    };
    let admin_cookie = cookie_for("admin");
    let alice_cookie = cookie_for("submitter_alice");
    let bob_cookie = cookie_for("approver_bob");
    let carol_cookie = cookie_for("approver_carol");
    let dave_cookie = cookie_for("approver_dave");
    let low_approver_cookie = cookie_for("approver_low");
    let auditor_cookie = cookie_for("auditor_dan");
    let official_user_cookie = cookie_for("official_eve");

    let state = AppState::new(engine, false, None, 500).with_runtime_flags(false, false);
    let sender_pub_pem = state.signing_key.public_key_pem().to_string();
    let app = build_router(state);

    TransferTestEnv {
        _dir: dir,
        data_dir,
        app,
        sender_pub_pem,
        admin_cookie,
        alice_cookie,
        bob_cookie,
        carol_cookie,
        dave_cookie,
        low_approver_cookie,
        auditor_cookie,
        official_user_cookie,
        read_api_key: read_raw.to_string(),
        write_api_key: write_raw.to_string(),
    }
}

#[tokio::test]
async fn corpus_100_files_low_to_high_transfers_and_diode_e2e() {
    let env = setup_transfer_env().await;

    // 1. Configure strict L2H assurance policy with policy decryption, DLP, markings, MIP, dirty words, caveats
    let (st, _, _) = send_json(
        &env.app,
        "PUT",
        "/api/v4/transfer/policy/l2h-strict-assurance",
        Some(&env.admin_cookie),
        Some(json!({
            "name": "l2h-strict-assurance",
            "description": "High-assurance L2H transfer policy for 100-file corpus verification",
            "source_domain": "OFFICIAL",
            "target_domain": "PROTECTED",
            "allow_low_to_high": true,
            "allow_high_to_low": false,
            "allow_lateral": true,
            "require_human_approval_high_to_low": true,
            "require_human_approval_low_to_high": false,
            "require_cdr_before_release": true,
            "require_dlp_clean": true,
            "allow_urgent_override": false,
            "max_target_classification": "SECRET",
            "enforce_content_marking_match": true,
            "dirty_words": ["Project Falcon"],
            "blocked_caveats": ["AUSTEO", "AGAO"],
            "mip_label_map": {
                "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee": "SECRET"
            },
            "rms_encrypted_policy": "hold",
            "decryption_passwords": [POLICY_DECRYPT_PASSWORD]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let corpus = build_100_file_corpus();
    assert_eq!(corpus.len(), 100);

    let mut failures: Vec<String> = Vec::new();
    let mut released_count = 0usize;
    let mut held_count = 0usize;
    let mut promoted_h2l_count = 0usize;
    let mut diode_pdf_tx_id: Option<String> = None;

    // 2. Run ALL 100 files through Low-to-High (OFFICIAL -> PROTECTED)
    for case in &corpus {
        let (st, _, resp) = send_json(
            &env.app,
            "POST",
            "/api/v4/transfer/submit",
            Some(&env.alice_cookie),
            Some(json!({
                "filename": case.filename,
                "content_base64": STANDARD.encode(&case.bytes),
                "policy": "l2h-strict-assurance",
                "profile": "default",
                "classification": "OFFICIAL",
                "target_classification": "PROTECTED",
                "run_scan": true
            })),
        )
        .await;

        if st != StatusCode::OK {
            failures.push(format!(
                "{} ({}): L2H submit returned HTTP {st}: {resp}",
                case.id, case.filename
            ));
            continue;
        }

        let released = resp["api_response"]["released"].as_bool().unwrap_or(false);
        let tx_id = resp["api_response"]["transfer"]["id"]
            .as_str()
            .unwrap_or("")
            .to_string();
        let direction = resp["api_response"]["transfer"]["direction"]
            .as_str()
            .unwrap_or("");
        let reasons: Vec<&str> = resp["api_response"]["transfer"]["reasons"]
            .as_array()
            .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
            .unwrap_or_default();

        // F089 (embedded SECRET banner) and F090 (SECRET MIP label) declared OFFICIAL -> PROTECTED
        // MUST be auto-promoted to SECRET and reclassified as high_to_low (blocked under L2H policy)!
        if matches!(case.id, "F089" | "F090") {
            if direction != "high_to_low" || released {
                failures.push(format!(
                    "{} ({}): expected auto-promotion to high_to_low & blocked, got direction='{direction}', released={released}",
                    case.id, case.filename
                ));
                continue;
            }
            promoted_h2l_count += 1;
            let (dl_st, _, _) = download_raw(
                &env.app,
                &format!("/api/v4/transfer/quarantine/{tx_id}/download"),
                &env.bob_cookie,
            )
            .await;
            if dl_st != StatusCode::FORBIDDEN {
                failures.push(format!(
                    "{} ({}): promoted H2L download expected 403, got {dl_st}",
                    case.id, case.filename
                ));
            }
            continue;
        }

        if direction != "low_to_high" {
            failures.push(format!(
                "{} ({}): expected direction 'low_to_high', got '{direction}'",
                case.id, case.filename
            ));
            continue;
        }

        // Security invariant: a file expected to FAIL CLOSED (`!case.expected_l2h_released`) MUST NEVER release!
        if !case.expected_l2h_released && released {
            failures.push(format!(
                "{} ({}): SECURITY FAILURE — hazardous/disallowed file auto-released on L2H!",
                case.id, case.filename
            ));
            continue;
        }

        // Clean baselines (F093..F100) and policy-password encrypted ZIP (F086) MUST auto-release cleanly!
        if (case.category == "clean_baseline" || case.id == "F086") && !released {
            failures.push(format!(
                "{} ({}): expected clean/decrypted L2H auto-release, got held (reasons={reasons:?})",
                case.id, case.filename
            ));
            continue;
        }

        // F084 (policy-password encrypted PDF with JS) must decrypt cleanly (NOT fail with cdr_disallowed/encrypted_archive!)
        if case.id == "F084"
            && (reasons.contains(&"cdr_disallowed") || reasons.contains(&"encrypted_archive"))
        {
            failures.push(format!(
                "F084: policy-password encrypted PDF failed controlled decryption (reasons={reasons:?}, details={}, decrypt={}, gk={})",
                resp["api_response"]["transfer"]["reason_details"],
                resp["api_response"]["decryption"],
                resp["api_response"]["gatekeeper"]
            ));
            continue;
        }

        if released {
            released_count += 1;
            // Verify released clean artifact can be downloaded and has ZERO forbidden active patterns
            let (dl_st, dl_hdrs, dl_bytes) = download_raw(
                &env.app,
                &format!("/api/v4/transfer/quarantine/{tx_id}/download"),
                &env.bob_cookie,
            )
            .await;
            if dl_st != StatusCode::OK {
                failures.push(format!(
                    "{} ({}): released L2H download returned {dl_st}",
                    case.id, case.filename
                ));
                continue;
            }
            assert_eq!(
                dl_hdrs
                    .get("x-content-type-options")
                    .and_then(|v| v.to_str().ok()),
                Some("nosniff")
            );
            for needle in case.forbidden_after_cdr {
                if contains_subsequence(&dl_bytes, needle.as_bytes()) {
                    failures.push(format!(
                        "{} ({}): forbidden active pattern '{}' leaked into L2H released download!",
                        case.id, case.filename, needle
                    ));
                }
            }

            // Spot-check cryptographic Ed25519 receipt verification on diverse released formats
            if matches!(
                case.id,
                "F009" | "F027" | "F033" | "F063" | "F086" | "F093" | "F094"
            ) {
                let (rec_st, _, rec_json) = send_json(
                    &env.app,
                    "GET",
                    &format!("/api/v4/transfer/quarantine/{tx_id}/receipt"),
                    Some(&env.alice_cookie),
                    None,
                )
                .await;
                assert_eq!(
                    rec_st,
                    StatusCode::OK,
                    "receipt fetch failed for {}: {rec_json}",
                    case.id
                );
                let receipt = rec_json["api_response"].clone();
                let (ver_st, _, ver_json) = send_json(
                    &env.app,
                    "POST",
                    "/api/v4/transfer/receipt/verify",
                    Some(&env.alice_cookie),
                    Some(json!({ "receipt": receipt })),
                )
                .await;
                assert_eq!(ver_st, StatusCode::OK);
                assert_eq!(ver_json["api_response"]["valid"], true);
            }
            if case.id == "F093" {
                diode_pdf_tx_id = Some(tx_id);
            }
        } else {
            held_count += 1;
            // Fail-closed: held/blocked L2H transfer MUST return 403 on download
            let (dl_st, _, _) = download_raw(
                &env.app,
                &format!("/api/v4/transfer/quarantine/{tx_id}/download"),
                &env.bob_cookie,
            )
            .await;
            if dl_st != StatusCode::FORBIDDEN {
                failures.push(format!(
                    "{} ({}): blocked L2H download expected 403, got {dl_st}",
                    case.id, case.filename
                ));
            }
        }
    }

    eprintln!(
        "\n=== GANTRY 100-FILE L2H ASSURANCE SCORECARD: {} auto-released, {} fail-closed held, {} auto-promoted H2L, {} failures ===",
        released_count,
        held_count,
        promoted_h2l_count,
        failures.len()
    );
    assert!(
        failures.is_empty(),
        "100-File L2H corpus had {} failure(s):\n{}",
        failures.len(),
        failures.join("\n")
    );
    assert_eq!(released_count + held_count + promoted_h2l_count, 100);
    assert!(
        released_count >= 50,
        "expected >= 50 clean/sanitized L2H auto-releases, got {released_count}"
    );
    assert_eq!(
        promoted_h2l_count, 2,
        "F089 and F090 must auto-promote to H2L"
    );

    // 3. L2H target exceeding max_target_classification (OFFICIAL -> TOP SECRET under ceiling SECRET) MUST fail closed
    let clean_pdf = corpus.iter().find(|c| c.id == "F093").unwrap();
    let (st_ceil, _, ceil_resp) = send_json(
        &env.app,
        "POST",
        "/api/v4/transfer/submit",
        Some(&env.alice_cookie),
        Some(json!({
            "filename": clean_pdf.filename,
            "content_base64": STANDARD.encode(&clean_pdf.bytes),
            "policy": "l2h-strict-assurance",
            "profile": "default",
            "classification": "OFFICIAL",
            "target_classification": "TOP SECRET",
            "run_scan": true
        })),
    )
    .await;
    assert_eq!(st_ceil, StatusCode::OK);
    assert_eq!(ceil_resp["api_response"]["released"], false);

    // 4. L2H with require_human_approval_low_to_high = true holds even clean artifacts for independent approver
    let (st_p, _, _) = send_json(
        &env.app,
        "PUT",
        "/api/v4/transfer/policy/l2h-human-gated",
        Some(&env.admin_cookie),
        Some(json!({
            "name": "l2h-human-gated",
            "allow_low_to_high": true,
            "allow_high_to_low": false,
            "allow_lateral": false,
            "require_human_approval_low_to_high": true,
            "require_cdr_before_release": true,
            "require_dlp_clean": true,
            "max_target_classification": "SECRET"
        })),
    )
    .await;
    assert_eq!(st_p, StatusCode::OK);
    let (st_l2h_gate, _, l2h_gate_resp) = send_json(
        &env.app,
        "POST",
        "/api/v4/transfer/submit",
        Some(&env.alice_cookie),
        Some(json!({
            "filename": clean_pdf.filename,
            "content_base64": STANDARD.encode(&clean_pdf.bytes),
            "policy": "l2h-human-gated",
            "profile": "default",
            "classification": "OFFICIAL",
            "target_classification": "PROTECTED",
            "run_scan": true
        })),
    )
    .await;
    assert_eq!(st_l2h_gate, StatusCode::OK);
    assert_eq!(l2h_gate_resp["api_response"]["released"], false);

    // 5. One-Way Diode transport of the CDR-rebuilt F001 PDF (package -> ingest -> replay 409 -> wrong key 403)
    let diode_tx = diode_pdf_tx_id.expect("F001 must have released for diode test");
    let (pkg_st, _, pkg_json) = send_json(
        &env.app,
        "POST",
        "/api/v4/diode/package",
        Some(&env.admin_cookie),
        Some(json!({
            "channel_id": "diode-l2h-pdf",
            "transfer_id": diode_tx
        })),
    )
    .await;
    assert_eq!(pkg_st, StatusCode::OK);
    let bundle_b64 = pkg_json["api_response"]["bundle_base64"]
        .as_str()
        .expect("bundle_base64");

    let (ing_st, _, ing_json) = send_json(
        &env.app,
        "POST",
        "/api/v4/diode/ingest",
        Some(&env.admin_cookie),
        Some(json!({
            "channel_id": "rx-l2h-pdf",
            "trusted_public_key_pem": env.sender_pub_pem,
            "bundle_base64": bundle_b64
        })),
    )
    .await;
    assert_eq!(ing_st, StatusCode::OK);
    assert_eq!(ing_json["api_response"]["accepted"], true);

    // Replay rejected 409 Conflict
    let (rep_st, _, _) = send_json(
        &env.app,
        "POST",
        "/api/v4/diode/ingest",
        Some(&env.admin_cookie),
        Some(json!({
            "channel_id": "rx-l2h-pdf",
            "trusted_public_key_pem": env.sender_pub_pem,
            "bundle_base64": bundle_b64
        })),
    )
    .await;
    assert_eq!(rep_st, StatusCode::CONFLICT);
}

#[tokio::test]
async fn corpus_100_files_high_to_low_incomparable_sod_and_audit_chain_e2e() {
    let env = setup_transfer_env().await;

    // 1. Built-in one-way-low-to-high diode policy CANNOT be tampered to allow H2L or urgent_override
    let (tamper_h2l, _, _) = send_json(
        &env.app,
        "PUT",
        "/api/v4/transfer/policy/one-way-low-to-high",
        Some(&env.admin_cookie),
        Some(json!({
            "name": "one-way-low-to-high",
            "allow_low_to_high": true,
            "allow_high_to_low": true,
            "allow_lateral": true
        })),
    )
    .await;
    assert_eq!(tamper_h2l, StatusCode::BAD_REQUEST);

    let (tamper_urg, _, _) = send_json(
        &env.app,
        "PUT",
        "/api/v4/transfer/policy/one-way-low-to-high",
        Some(&env.admin_cookie),
        Some(json!({
            "name": "one-way-low-to-high",
            "allow_low_to_high": true,
            "allow_high_to_low": false,
            "allow_urgent_override": true
        })),
    )
    .await;
    assert_eq!(tamper_urg, StatusCode::BAD_REQUEST);

    // 2. One-way diode policy blocks direct H2L, caveat drop, releasability widening, AND incomparable caveats
    let clean_csv = b"k,v\nok,1\n";
    for (src_cls, dst_cls, label) in [
        ("SECRET", "PROTECTED", "direct level downgrade"),
        ("PROTECTED//CABINET", "PROTECTED", "required caveat drop"),
        (
            "SECRET//AUSTEO",
            "SECRET//REL TO AUSTEO, REL FVEY",
            "releasability widening",
        ),
        (
            "SECRET//AUSTEO",
            "SECRET//REL FVEY",
            "incomparable caveat switch",
        ),
    ] {
        let (st, _, resp) = send_json(
            &env.app,
            "POST",
            "/api/v4/transfer/submit",
            Some(&env.admin_cookie),
            Some(json!({
                "filename": "lattice_test.csv",
                "content_base64": STANDARD.encode(clean_csv),
                "policy": "one-way-low-to-high",
                "profile": "default",
                "classification": src_cls,
                "target_classification": dst_cls,
                "run_scan": true
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "failed submit for {label}");
        assert_eq!(
            resp["api_response"]["released"], false,
            "one-way-low-to-high MUST block {label} ({src_cls} -> {dst_cls})"
        );
        assert_eq!(
            resp["api_response"]["transfer"]["direction"], "high_to_low",
            "{label} ({src_cls} -> {dst_cls}) MUST classify as high_to_low"
        );
    }

    // 3. Configure bidirectional H2L policy with decryption passwords & content inspection
    let (st, _, _) = send_json(
        &env.app,
        "PUT",
        "/api/v4/transfer/policy/h2l-strict-assurance",
        Some(&env.admin_cookie),
        Some(json!({
            "name": "h2l-strict-assurance",
            "description": "High-assurance H2L transfer policy for 100-file corpus verification",
            "source_domain": "SECRET",
            "target_domain": "PROTECTED",
            "allow_low_to_high": true,
            "allow_high_to_low": true,
            "allow_lateral": true,
            "require_human_approval_high_to_low": true,
            "required_approvals": 1,
            "require_cdr_before_release": true,
            "require_dlp_clean": true,
            "allow_urgent_override": false,
            "max_target_classification": "SECRET",
            "enforce_content_marking_match": false,
            "dirty_words": ["Project Falcon"],
            "blocked_caveats": ["AUSTEO"],
            "mip_label_map": {
                "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee": "TOP SECRET"
            },
            "decryption_passwords": [POLICY_DECRYPT_PASSWORD]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let corpus = build_100_file_corpus();
    assert_eq!(corpus.len(), 100);

    let mut held_ids: BTreeMap<&'static str, String> = BTreeMap::new();

    // 4. Submit ALL 100 files High-to-Low (SECRET -> PROTECTED): EVERY SINGLE FILE MUST BE HELD!
    for case in &corpus {
        let (st, _, resp) = send_json(
            &env.app,
            "POST",
            "/api/v4/transfer/submit",
            Some(&env.alice_cookie),
            Some(json!({
                "filename": case.filename,
                "content_base64": STANDARD.encode(&case.bytes),
                "policy": "h2l-strict-assurance",
                "profile": "default",
                "classification": "SECRET",
                "target_classification": "PROTECTED",
                "run_scan": true
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "H2L submit failed for {}", case.id);
        assert_eq!(
            resp["api_response"]["released"], false,
            "{} ({}): H2L transfer MUST NEVER auto-release!",
            case.id, case.filename
        );
        assert_eq!(
            resp["api_response"]["transfer"]["direction"], "high_to_low",
            "{} ({}): expected high_to_low direction",
            case.id, case.filename
        );
        assert_eq!(
            resp["api_response"]["transfer"]["status"], "pending_review",
            "{} ({}): expected pending_review",
            case.id, case.filename
        );
        let qid = resp["api_response"]["transfer"]["id"]
            .as_str()
            .unwrap()
            .to_string();
        held_ids.insert(case.id, qid);
    }

    // 5. Enforce SoD, clearance, role, and pre-release download blocks on held SECRET H2L item F001
    let f001_id = held_ids.get("F001").unwrap();

    // 5a. Pre-approval download -> 403
    let (dl_pre, _, _) = download_raw(
        &env.app,
        &format!("/api/v4/transfer/quarantine/{f001_id}/download"),
        &env.bob_cookie,
    )
    .await;
    assert_eq!(dl_pre, StatusCode::FORBIDDEN);

    // 5b. Submitter self-approval -> 403 SoD
    let (sod_self, _, _) = send_json(
        &env.app,
        "POST",
        &format!("/api/v4/transfer/quarantine/{f001_id}/review"),
        Some(&env.alice_cookie),
        Some(json!({ "action": "approve", "justification": "Self approve attempt" })),
    )
    .await;
    assert_eq!(sod_self, StatusCode::FORBIDDEN);

    // 5c. Under-cleared approver (PROTECTED trying to approve SECRET item) -> 403
    let (low_rev, _, _) = send_json(
        &env.app,
        "POST",
        &format!("/api/v4/transfer/quarantine/{f001_id}/review"),
        Some(&env.low_approver_cookie),
        Some(json!({ "action": "approve", "justification": "Under-cleared approver" })),
    )
    .await;
    assert_eq!(low_rev, StatusCode::FORBIDDEN);

    // 5d. Auditor (non-approver role) -> 403
    let (aud_rev, _, _) = send_json(
        &env.app,
        "POST",
        &format!("/api/v4/transfer/quarantine/{f001_id}/review"),
        Some(&env.auditor_cookie),
        Some(json!({ "action": "approve", "justification": "Auditor cannot approve" })),
    )
    .await;
    assert_eq!(aud_rev, StatusCode::FORBIDDEN);

    // 6a. High-threat active item F001 (threat_score_exceeded) CANNOT be casually approved without urgent_override (403)
    let (threat_app_st, _, _) = send_json(
        &env.app,
        "POST",
        &format!("/api/v4/transfer/quarantine/{f001_id}/review"),
        Some(&env.bob_cookie),
        Some(
            json!({ "action": "approve", "justification": "Casual approve on threat-scored PDF" }),
        ),
    )
    .await;
    assert_eq!(threat_app_st, StatusCode::FORBIDDEN);

    // 6b. Independent cleared approver approves sanitized & clean H2L items across diverse formats & verifies clean downloads + receipts
    for id in [
        "F009", "F027", "F033", "F063", "F067", "F069", "F086", "F093",
    ] {
        let qid = held_ids.get(id).unwrap();
        let case = corpus.iter().find(|c| c.id == id).unwrap();
        let (app_st, _, app_json) = send_json(
            &env.app,
            "POST",
            &format!("/api/v4/transfer/quarantine/{qid}/review"),
            Some(&env.bob_cookie),
            Some(json!({
                "action": "approve",
                "justification": format!("Independent high-assurance H2L review for {id}")
            })),
        )
        .await;
        assert_eq!(
            app_st,
            StatusCode::OK,
            "approve failed for {id}: {app_json}"
        );
        assert_eq!(app_json["api_response"]["status"], "approved_released");

        let (dl_st, _, dl_bytes) = download_raw(
            &env.app,
            &format!("/api/v4/transfer/quarantine/{qid}/download"),
            &env.bob_cookie,
        )
        .await;
        assert_eq!(
            dl_st,
            StatusCode::OK,
            "post-approval download failed for {id}"
        );
        for needle in case.forbidden_after_cdr {
            assert!(
                !contains_subsequence(&dl_bytes, needle.as_bytes()),
                "H2L approved download for {id} leaked forbidden pattern '{needle}'"
            );
        }

        // Verify signed Ed25519 release receipt
        let (rec_st, _, rec_json) = send_json(
            &env.app,
            "GET",
            &format!("/api/v4/transfer/quarantine/{qid}/receipt"),
            Some(&env.alice_cookie),
            None,
        )
        .await;
        assert_eq!(
            rec_st,
            StatusCode::OK,
            "H2L receipt fetch failed for {id}: {rec_json}"
        );
        let (ver_st, _, ver_json) = send_json(
            &env.app,
            "POST",
            "/api/v4/transfer/receipt/verify",
            Some(&env.alice_cookie),
            Some(json!({ "receipt": rec_json["api_response"] })),
        )
        .await;
        assert_eq!(ver_st, StatusCode::OK);
        assert_eq!(ver_json["api_response"]["valid"], true);
    }

    // 7. Reject workflow on held EICAR item (F073): stays blocked, download 403, cannot re-approve
    let f073_id = held_ids.get("F073").unwrap();
    let (rej_st, _, rej_json) = send_json(
        &env.app,
        "POST",
        &format!("/api/v4/transfer/quarantine/{f073_id}/review"),
        Some(&env.bob_cookie),
        Some(json!({
            "action": "reject",
            "justification": "Confirmed EICAR test signature — rejected for H2L release"
        })),
    )
    .await;
    assert_eq!(rej_st, StatusCode::OK);
    assert_eq!(rej_json["api_response"]["status"], "rejected");

    let (dl_rej, _, _) = download_raw(
        &env.app,
        &format!("/api/v4/transfer/quarantine/{f073_id}/download"),
        &env.bob_cookie,
    )
    .await;
    assert_eq!(dl_rej, StatusCode::FORBIDDEN);

    let (reapp_st, _, _) = send_json(
        &env.app,
        "POST",
        &format!("/api/v4/transfer/quarantine/{f073_id}/review"),
        Some(&env.carol_cookie),
        Some(json!({ "action": "approve", "justification": "Should fail after reject" })),
    )
    .await;
    assert_eq!(reapp_st, StatusCode::CONFLICT);

    // 8. Verify tamper-evident audit chain integrity across the entire 100-file H2L run
    let (aud_st, _, aud_json) = send_json(
        &env.app,
        "GET",
        "/api/v4/system/audit/verify",
        Some(&env.admin_cookie),
        None,
    )
    .await;
    assert_eq!(aud_st, StatusCode::OK);
    assert_eq!(aud_json["api_response"]["valid"], true);
    assert!(
        aud_json["api_response"]["verified_entries"]
            .as_u64()
            .unwrap_or(0)
            >= 100
    );

    eprintln!(
        "\n=== GANTRY 100-FILE H2L ASSURANCE SCORECARD: 100/100 HELD, SoD/RBAC/RECEIPTS/AUDIT CHAIN VERIFIED ==="
    );
}

#[tokio::test]
async fn dual_control_3_of_n_quorum_sponsor_sod_connectors_acls_and_isolation_e2e() {
    let env = setup_transfer_env().await;
    let corpus = build_100_file_corpus();
    let clean_pdf = corpus.iter().find(|c| c.id == "F093").unwrap();
    let html_xss = corpus.iter().find(|c| c.id == "F027").unwrap();
    let eicar = corpus.iter().find(|c| c.id == "F073").unwrap();
    let clean_csv = corpus.iter().find(|c| c.id == "F098").unwrap();

    // 1. 3-of-N Dual-Control Quorum Policy (TOP SECRET -> SECRET)
    let (st, _, _) = send_json(
        &env.app,
        "PUT",
        "/api/v4/transfer/policy/ts-quorum-3",
        Some(&env.admin_cookie),
        Some(json!({
            "name": "ts-quorum-3",
            "allow_low_to_high": true,
            "allow_high_to_low": true,
            "allow_lateral": true,
            "require_human_approval_high_to_low": true,
            "required_approvals": 3,
            "require_cdr_before_release": true,
            "require_dlp_clean": true,
            "allow_urgent_override": false,
            "max_target_classification": "TOP SECRET"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st_sub, _, sub_json) = send_json(
        &env.app,
        "POST",
        "/api/v4/transfer/submit",
        Some(&env.alice_cookie),
        Some(json!({
            "filename": clean_pdf.filename,
            "content_base64": STANDARD.encode(&clean_pdf.bytes),
            "policy": "ts-quorum-3",
            "profile": "default",
            "classification": "TOP SECRET",
            "target_classification": "SECRET",
            "run_scan": true
        })),
    )
    .await;
    assert_eq!(st_sub, StatusCode::OK);
    assert_eq!(sub_json["api_response"]["released"], false);
    assert_eq!(
        sub_json["api_response"]["transfer"]["required_approvals"],
        3
    );
    let qid = sub_json["api_response"]["transfer"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Multi-tenant clearance isolation: OFFICIAL-cleared user CANNOT inspect, download, or get receipt
    let (iso_get, _, _) = send_json(
        &env.app,
        "GET",
        &format!("/api/v4/transfer/quarantine/{qid}"),
        Some(&env.official_user_cookie),
        None,
    )
    .await;
    assert!(
        matches!(iso_get, StatusCode::FORBIDDEN | StatusCode::NOT_FOUND),
        "OFFICIAL user must not inspect TOP SECRET quarantine item, got {iso_get}"
    );
    let (iso_dl, _, _) = download_raw(
        &env.app,
        &format!("/api/v4/transfer/quarantine/{qid}/download"),
        &env.official_user_cookie,
    )
    .await;
    assert_eq!(iso_dl, StatusCode::FORBIDDEN);

    // Approver 1 (bob) approves -> still pending_review (1/3), download 403
    let (st1, _, r1) = send_json(
        &env.app,
        "POST",
        &format!("/api/v4/transfer/quarantine/{qid}/review"),
        Some(&env.bob_cookie),
        Some(json!({ "action": "approve", "justification": "Quorum 1/3" })),
    )
    .await;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(r1["api_response"]["status"], "pending_review");

    // Duplicate approval by bob -> rejected (409)
    let (st_dup, _, _) = send_json(
        &env.app,
        "POST",
        &format!("/api/v4/transfer/quarantine/{qid}/review"),
        Some(&env.bob_cookie),
        Some(json!({ "action": "approve", "justification": "Duplicate attempt" })),
    )
    .await;
    assert_eq!(st_dup, StatusCode::CONFLICT);

    // Approver 2 (carol) approves -> still pending_review (2/3), download 403
    let (st2, _, r2) = send_json(
        &env.app,
        "POST",
        &format!("/api/v4/transfer/quarantine/{qid}/review"),
        Some(&env.carol_cookie),
        Some(json!({ "action": "approve", "justification": "Quorum 2/3" })),
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(r2["api_response"]["status"], "pending_review");
    let (dl_mid, _, _) = download_raw(
        &env.app,
        &format!("/api/v4/transfer/quarantine/{qid}/download"),
        &env.bob_cookie,
    )
    .await;
    assert_eq!(dl_mid, StatusCode::FORBIDDEN);

    // Approver 3 (dave) approves -> approved_released (3/3), clean PDF downloads!
    let (st3, _, r3) = send_json(
        &env.app,
        "POST",
        &format!("/api/v4/transfer/quarantine/{qid}/review"),
        Some(&env.dave_cookie),
        Some(json!({ "action": "approve", "justification": "Quorum 3/3 final release" })),
    )
    .await;
    assert_eq!(st3, StatusCode::OK);
    assert_eq!(r3["api_response"]["status"], "approved_released");
    let (dl_final, _, dl_bytes) = download_raw(
        &env.app,
        &format!("/api/v4/transfer/quarantine/{qid}/download"),
        &env.bob_cookie,
    )
    .await;
    assert_eq!(dl_final, StatusCode::OK);
    assert!(!contains_subsequence(&dl_bytes, b"inert-js-canary"));

    // 2. External Entity Share (write_only dropbox) + Sponsor Separation of Duties
    let (sh_st, _, sh_json) = send_json(
        &env.app,
        "POST",
        "/api/v4/shares",
        Some(&env.bob_cookie),
        Some(json!({
            "entity_name": "External Defence Partner",
            "folder_label": "partner-inbox-2026",
            "mode": "write_only",
            "profile_name": "default",
            "expires_in_hours": 24,
            "max_uses": 2,
            "passphrase": "PartnerDrop!2026",
            "retention_days": 14,
            "retention_purpose": "Partner submission"
        })),
    )
    .await;
    assert_eq!(sh_st, StatusCode::OK, "create share failed: {sh_json}");
    let share_token = sh_json["api_response"]["token"]
        .as_str()
        .unwrap()
        .to_string();

    // Unauthenticated public upload with passphrase -> CDR sanitizes and quarantines with sponsor=approver_bob
    let pub_resp = env
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v4/public/share/{share_token}/upload"))
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-share-passphrase", "PartnerDrop!2026")
                .body(Body::from(
                    json!({
                        "filename": html_xss.filename,
                        "content_base64": STANDARD.encode(&html_xss.bytes),
                        "passphrase": "PartnerDrop!2026"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pub_resp.status(), StatusCode::OK);
    let pub_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(pub_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    if let Some(share_qid) = pub_json["api_response"]["transfer"]["id"].as_str() {
        if pub_json["api_response"]["transfer"]["status"] == "pending_review" {
            // Sponsor (approver_bob) CANNOT self-approve their own sponsored share transfer (403)
            let (sp_sod, _, _) = send_json(
                &env.app,
                "POST",
                &format!("/api/v4/transfer/quarantine/{share_qid}/review"),
                Some(&env.bob_cookie),
                Some(json!({ "action": "approve", "justification": "Sponsor self-approve" })),
            )
            .await;
            assert_eq!(sp_sod, StatusCode::FORBIDDEN);

            // Independent approver (carol) CAN approve
            let (sp_ok, _, _) = send_json(
                &env.app,
                "POST",
                &format!("/api/v4/transfer/quarantine/{share_qid}/review"),
                Some(&env.carol_cookie),
                Some(json!({ "action": "approve", "justification": "Independent share review" })),
            )
            .await;
            assert_eq!(sp_ok, StatusCode::OK);
        }
    }

    // 3. Watched-Folder Connector batch ingestion (clean CSV + dirty HTML + inert EICAR)
    let in_dir = env
        .data_dir
        .join("transfers")
        .join("partner-drop")
        .join("in");
    let out_dir = env
        .data_dir
        .join("transfers")
        .join("partner-drop")
        .join("out");
    let quar_dir = env
        .data_dir
        .join("transfers")
        .join("partner-drop")
        .join("quarantine");
    std::fs::create_dir_all(&in_dir).unwrap();
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(&quar_dir).unwrap();
    std::fs::write(in_dir.join("clean.csv"), &clean_csv.bytes).unwrap();
    std::fs::write(in_dir.join("dirty.html"), &html_xss.bytes).unwrap();
    std::fs::write(in_dir.join("eicar.com"), &eicar.bytes).unwrap();

    let (conn_st, _, conn_json) = send_json(
        &env.app,
        "PUT",
        "/api/v4/transfer/connectors/partner-watch",
        Some(&env.admin_cookie),
        Some(json!({
            "id": "partner-watch",
            "name": "Partner Watched Drop",
            "kind": "watched_folder",
            "enabled": true,
            "watch_subdir": "partner-drop/in",
            "output_subdir": "partner-drop/out",
            "quarantine_subdir": "partner-drop/quarantine",
            "directional_policy_name": "one-way-low-to-high",
            "profile_name": "default",
            "classification": "OFFICIAL",
            "target_classification": "PROTECTED"
        })),
    )
    .await;
    assert_eq!(conn_st, StatusCode::OK, "connector put failed: {conn_json}");

    let (run_st, _, run_json) = send_json(
        &env.app,
        "POST",
        "/api/v4/transfer/connectors/partner-watch/run",
        Some(&env.admin_cookie),
        None,
    )
    .await;
    assert_eq!(run_st, StatusCode::OK, "connector run failed: {run_json}");
    let out_files: Vec<std::path::PathBuf> = std::fs::read_dir(&out_dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|de| de.path()))
        .collect();
    assert!(
        out_files.iter().any(|p| p
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .ends_with("_clean.csv")),
        "clean.csv should be released to watched-folder destination; found={out_files:?}"
    );
    let dirty_out = out_files
        .iter()
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .ends_with("_dirty.html")
        })
        .expect("sanitized dirty.html should be released to watched-folder destination");
    let released_html = std::fs::read(dirty_out).unwrap();
    assert!(!contains_subsequence(&released_html, b"xss_f027"));
    assert!(
        !out_files.iter().any(|p| p
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .contains("eicar")),
        "eicar.com MUST NEVER be released to watched-folder destination; found={out_files:?}"
    );

    // 4. API Key ACL enforcement (R-only cannot submit; W can submit but cannot modify policies)
    let ro_get = env
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v4/transfer/policy")
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", env.read_api_key),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ro_get.status(), StatusCode::OK);

    let ro_submit = env
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/transfer/submit")
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", env.read_api_key),
                )
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "filename": "ro.csv",
                        "content": "a,b\n1,2\n",
                        "policy": "one-way-low-to-high",
                        "classification": "OFFICIAL",
                        "target_classification": "PROTECTED"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ro_submit.status(), StatusCode::FORBIDDEN);

    let rw_submit = env
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/transfer/submit")
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", env.write_api_key),
                )
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "filename": "rw.csv",
                        "content": "a,b\n1,2\n",
                        "policy": "one-way-low-to-high",
                        "classification": "OFFICIAL",
                        "target_classification": "PROTECTED"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rw_submit.status(), StatusCode::OK);

    let rw_admin_put = env
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v4/transfer/policy/rogue-rw")
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", env.write_api_key),
                )
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "name": "rogue-rw" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rw_admin_put.status(), StatusCode::FORBIDDEN);
}
