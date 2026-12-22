//! High-Assurance Multi-Format CDR End-to-End Functional Suite (100-File Corpus).
//!
//! Exercises all 100 deterministic inert fixtures (`F001`..`F100`) through the live HTTP
//! `POST /api/v4/cdr/protect` API (both JSON + binary modes), verifying:
//! 1. Exact CDR outcome (`sanitised`, `clean`, or fail-closed `disallowed`/`unsupported`)
//! 2. Removal of all injected active/malicious patterns and preservation of benign content
//! 3. Strict Pass-2 idempotency on rebuilt HTTP outputs (zero further removals on Pass-2)
//! 4. Binary fail-closed `422 Unprocessable Entity` (never passing raw disallowed bytes through)
//! 5. Custom strict CDR policy CRUD, PDF/PNG provenance watermarking, XML/JSON reports, and RBAC

mod support;

use std::collections::BTreeMap;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::Utc;
use gantry_core::{EngineConfig, GantryEngine};
use gantry_markings::{au_pspf_ism_config, ClassificationEngine};
use gantry_models::User;
use gantry_server::{build_router, AppState};
use gantry_services::cdr::{apply_image_watermark, apply_pdf_watermark};
use gantry_store::{hash_password, Storage};
use serde_json::{json, Value};
use tempfile::tempdir;
use tower::ServiceExt;

use support::assurance_corpus::{build_100_file_corpus, ExpectedCdr, ScorecardRow};

fn make_user(username: &str, roles: Vec<&str>, is_admin: bool, classification: &str) -> User {
    User {
        username: username.to_string(),
        name: username.to_string(),
        email: Some(format!("{username}@agency.gov.au")),
        classification: classification.to_string(),
        roles: roles.into_iter().map(str::to_string).collect(),
        is_admin,
        is_active: true,
        password_hash: hash_password("AssurancePass!2026").unwrap(),
        api_keys: BTreeMap::new(),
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

async fn setup_app() -> (tempfile::TempDir, axum::Router, String, String) {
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
    let analyst = make_user("analyst", vec!["submitter", "user"], false, "PROTECTED");
    engine.db().put_user(&admin).unwrap();
    engine.db().put_user(&analyst).unwrap();

    let admin_cookie = format!(
        "gantry_session={}",
        engine.db().create_session("admin", 3600).unwrap().token
    );
    let analyst_cookie = format!(
        "gantry_session={}",
        engine.db().create_session("analyst", 3600).unwrap().token
    );

    let state = AppState::new(engine, false, None, 500).with_runtime_flags(false, false);
    let app = build_router(state);
    (dir, app, admin_cookie, analyst_cookie)
}

async fn protect_via_http(
    app: &axum::Router,
    cookie: &str,
    filename: &str,
    bytes: &[u8],
    format: &str,
    policy: &str,
    password: Option<&str>,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let uri = format!("/api/v4/cdr/protect?policy={policy}&format={format}&name={filename}");
    let mut builder = Request::builder()
        .method("POST")
        .uri(&uri)
        .header(header::COOKIE, cookie)
        .header(header::CONTENT_TYPE, "application/octet-stream");
    if let Some(pw) = password {
        builder = builder.header("x-file-password", pw);
    }
    let resp = app
        .clone()
        .oneshot(builder.body(Body::from(bytes.to_vec())).unwrap())
        .await
        .expect("cdr protect oneshot");
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = axum::body::to_bytes(resp.into_body(), 16 * 1024 * 1024)
        .await
        .expect("read body")
        .to_vec();
    (status, headers, body)
}

#[tokio::test]
async fn corpus_100_files_direct_cdr_and_pass2_idempotency_e2e() {
    let (_dir, app, admin_cookie, _analyst_cookie) = setup_app().await;
    let corpus = build_100_file_corpus();
    assert_eq!(corpus.len(), 100);

    let mut scorecard: Vec<ScorecardRow> = Vec::with_capacity(100);
    let mut failures: Vec<String> = Vec::new();

    for case in &corpus {
        // 1. Pass-1 HTTP JSON CDR request
        let (st, _hdrs, raw_json) = protect_via_http(
            &app,
            &admin_cookie,
            case.filename,
            &case.bytes,
            "json",
            "default",
            case.direct_cdr_password,
        )
        .await;

        if st != StatusCode::OK {
            failures.push(format!(
                "{} ({}): Pass-1 HTTP status {st}, body={}",
                case.id,
                case.filename,
                String::from_utf8_lossy(&raw_json)
            ));
            continue;
        }

        let parsed: Value = serde_json::from_slice(&raw_json).expect("valid json");
        let report = &parsed["api_response"]["report"];
        let outcome = report["outcome"].as_str().unwrap_or("unknown").to_string();
        let sanitized_b64 = parsed["api_response"]["sanitized_base64"].as_str();
        let xml_report = parsed["api_response"]["xml_report"].as_str().unwrap_or("");
        assert!(
            xml_report.contains('<'),
            "{} ({}): missing XML report",
            case.id,
            case.filename
        );

        let mut case_ok = true;
        let mut pass2_ok: Option<bool> = None;

        match case.expected_cdr {
            ExpectedCdr::Sanitised => {
                if outcome != "sanitised" {
                    failures.push(format!(
                        "{} ({}): expected 'sanitised', got '{outcome}' (issues={})",
                        case.id, case.filename, report["issue_items"]
                    ));
                    case_ok = false;
                }
            }
            ExpectedCdr::CleanOrSanitised => {
                if outcome != "clean" && outcome != "sanitised" {
                    failures.push(format!(
                        "{} ({}): expected 'clean' or 'sanitised', got '{outcome}' (issues={})",
                        case.id, case.filename, report["issue_items"]
                    ));
                    case_ok = false;
                }
            }
            ExpectedCdr::FailClosed => {
                if outcome != "disallowed" && outcome != "unsupported" {
                    failures.push(format!(
                        "{} ({}): expected fail-closed ('disallowed'/'unsupported'), got '{outcome}'",
                        case.id, case.filename
                    ));
                    case_ok = false;
                }
                if sanitized_b64.is_some() {
                    failures.push(format!(
                        "{} ({}): fail-closed file returned non-null sanitized_base64!",
                        case.id, case.filename
                    ));
                    case_ok = false;
                }
                // Also verify binary format returns HTTP 422 Unprocessable Entity (never raw bytes)
                let (bin_st, bin_hdrs, _bin_body) = protect_via_http(
                    &app,
                    &admin_cookie,
                    case.filename,
                    &case.bytes,
                    "binary",
                    "default",
                    case.direct_cdr_password,
                )
                .await;
                if bin_st != StatusCode::UNPROCESSABLE_ENTITY {
                    failures.push(format!(
                        "{} ({}): binary fail-closed expected 422, got {bin_st}",
                        case.id, case.filename
                    ));
                    case_ok = false;
                }
                assert_eq!(
                    bin_hdrs
                        .get("x-content-type-options")
                        .and_then(|v| v.to_str().ok()),
                    Some("nosniff")
                );
            }
        }

        if case_ok && case.expected_cdr != ExpectedCdr::FailClosed {
            let Some(b64) = sanitized_b64 else {
                failures.push(format!(
                    "{} ({}): expected sanitized_base64 for outcome '{outcome}'",
                    case.id, case.filename
                ));
                continue;
            };
            let clean_bytes = STANDARD.decode(b64).expect("decode sanitized_base64");
            assert!(
                !clean_bytes.is_empty(),
                "{} ({}): empty clean output",
                case.id,
                case.filename
            );

            // Verify every forbidden active pattern was stripped
            for needle in case.forbidden_after_cdr {
                if contains_subsequence(&clean_bytes, needle.as_bytes()) {
                    failures.push(format!(
                        "{} ({}): forbidden active pattern '{}' survived CDR!",
                        case.id, case.filename, needle
                    ));
                    case_ok = false;
                }
            }
            // Verify preserved benign content survived
            for keep in case.preserved_after_cdr {
                if !contains_subsequence(&clean_bytes, keep.as_bytes()) {
                    failures.push(format!(
                        "{} ({}): expected preserved content '{}' missing after CDR!",
                        case.id, case.filename, keep
                    ));
                    case_ok = false;
                }
            }

            // Pass-2 strict idempotency on the sanitized HTTP output
            if case.check_pass2_idempotent && case_ok {
                let sanitized_name = report["sanitized_filename"]
                    .as_str()
                    .unwrap_or(case.filename);
                let (st2, _hdrs2, raw2) = protect_via_http(
                    &app,
                    &admin_cookie,
                    sanitized_name,
                    &clean_bytes,
                    "json",
                    "default",
                    None,
                )
                .await;
                let parsed2: Value = serde_json::from_slice(&raw2).expect("pass2 json");
                let outcome2 = parsed2["api_response"]["report"]["outcome"]
                    .as_str()
                    .unwrap_or("unknown");
                let removed2 = parsed2["api_response"]["report"]["sanitisation_items"]
                    .as_array()
                    .map(|a| a.len())
                    .unwrap_or(999);
                let ok2 = st2 == StatusCode::OK && outcome2 == "clean" && removed2 == 0;
                pass2_ok = Some(ok2);
                if !ok2 {
                    failures.push(format!(
                        "{} ({} -> {}): Pass-2 not idempotent (status={st2}, outcome={outcome2}, sanitisation_items={})",
                        case.id,
                        case.filename,
                        sanitized_name,
                        parsed2["api_response"]["report"]["sanitisation_items"]
                    ));
                    case_ok = false;
                }
            }
        }

        scorecard.push(ScorecardRow {
            id: case.id.to_string(),
            filename: case.filename.to_string(),
            category: case.category.to_string(),
            input_bytes: case.bytes.len(),
            cdr_outcome: outcome,
            pass2_idempotent: pass2_ok,
            l2h_released: None,
            h2l_held_then_handled: None,
            passed: case_ok,
        });
    }

    let passed_count = scorecard.iter().filter(|r| r.passed).count();
    eprintln!(
        "\n=== GANTRY 100-FILE CDR ASSURANCE SCORECARD: {passed_count}/{} PASSED ===",
        scorecard.len()
    );

    if let Ok(report_path) = std::env::var("GANTRY_CDR_SCORECARD_JSON") {
        let _ = std::fs::write(
            &report_path,
            serde_json::to_string_pretty(&scorecard).unwrap(),
        );
    }

    assert!(
        failures.is_empty(),
        "100-File CDR corpus had {} failure(s):\n{}",
        failures.len(),
        failures.join("\n")
    );
    assert_eq!(passed_count, 100);
}

#[tokio::test]
async fn cdr_custom_policy_rbac_binary_headers_and_watermarking_e2e() {
    let (_dir, app, admin_cookie, analyst_cookie) = setup_app().await;
    let corpus = build_100_file_corpus();
    let pdf_js = corpus.iter().find(|c| c.id == "F001").unwrap();
    let clean_png_case = corpus.iter().find(|c| c.id == "F097").unwrap();
    let png_poly = corpus.iter().find(|c| c.id == "F037").unwrap();

    // 0. Empty body rejected cleanly with HTTP 400
    let (st_empty, _, _) = protect_via_http(
        &app,
        &admin_cookie,
        "empty.docx",
        &[],
        "json",
        "default",
        None,
    )
    .await;
    assert_eq!(st_empty, StatusCode::BAD_REQUEST);

    // 0b. Cross-format PNG HTML/JS polyglot rejected fail-closed with HTTP 422
    let (st_poly, poly_hdrs, _) = protect_via_http(
        &app,
        &admin_cookie,
        png_poly.filename,
        &png_poly.bytes,
        "binary",
        "default",
        None,
    )
    .await;
    assert_eq!(st_poly, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        poly_hdrs
            .get("x-gantry-cdr-outcome")
            .and_then(|v| v.to_str().ok()),
        Some("disallowed")
    );

    // 1. Non-admin analyst CANNOT create or modify CDR policies (403 Forbidden)
    let forbidden_put = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v4/cdr/policy/rogue-policy")
                .header(header::COOKIE, &analyst_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "description": "Unauthorized override" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forbidden_put.status(), StatusCode::FORBIDDEN);

    // 2. Admin creates a strict policy disallowing PDF JavaScript outright
    let strict_put = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v4/cdr/policy/agency-disallow-js")
                .header(header::COOKIE, &admin_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "description": "Reject any PDF containing JavaScript outright",
                        "pdf": {
                            "javascript": "disallow",
                            "actions": "disallow"
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(strict_put.status(), StatusCode::OK);

    // 3. Submitting F001 (JS PDF) under agency-disallow-js MUST fail closed (422 binary)
    let (st, hdrs, _) = protect_via_http(
        &app,
        &admin_cookie,
        pdf_js.filename,
        &pdf_js.bytes,
        "binary",
        "agency-disallow-js",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        hdrs.get("x-gantry-cdr-outcome")
            .and_then(|v| v.to_str().ok()),
        Some("disallowed")
    );

    // 4. Submitting F001 under default policy in binary mode returns 200 + hardened security headers
    let (st_ok, ok_hdrs, clean_pdf) = protect_via_http(
        &app,
        &admin_cookie,
        pdf_js.filename,
        &pdf_js.bytes,
        "binary",
        "default",
        None,
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK);
    assert_eq!(
        ok_hdrs
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/octet-stream")
    );
    assert_eq!(
        ok_hdrs
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert!(ok_hdrs
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .contains("sandbox"));

    // 5. Provenance watermarking on CDR-rebuilt PDF and PNG preserves validity & embeds label
    let wm_pdf = apply_pdf_watermark(&clean_pdf, "GANTRY CDR SANITISED // OFFICIAL")
        .expect("watermark rebuilt pdf");
    assert!(wm_pdf.starts_with(b"%PDF-"));
    assert!(
        contains_subsequence(&wm_pdf, b"GANTRY CDR SANITISED"),
        "watermarked PDF must contain provenance label"
    );

    let (st_png, _, clean_png) = protect_via_http(
        &app,
        &admin_cookie,
        clean_png_case.filename,
        &clean_png_case.bytes,
        "binary",
        "default",
        None,
    )
    .await;
    assert_eq!(st_png, StatusCode::OK);
    let wm_png = apply_image_watermark(&clean_png, "image/png", "GANTRY CDR SANITISED")
        .expect("watermark rebuilt png");
    assert!(wm_png.starts_with(&[0x89, b'P', b'N', b'G']));
}

#[test]
fn encrypted_pdf_controlled_decryption_then_cdr_roundtrip() {
    let corpus = build_100_file_corpus();
    let f084 = corpus.iter().find(|c| c.id == "F084").expect("F084");
    let dec = gantry_core::attempt_controlled_decryption(
        &f084.bytes,
        f084.filename,
        None,
        &[support::assurance_corpus::POLICY_DECRYPT_PASSWORD.to_string()],
    );
    let plaintext = match dec {
        gantry_core::DecryptOutcome::Decrypted {
            plaintext_bytes, ..
        } => plaintext_bytes,
        other => panic!("F084 failed controlled decryption: {other:?}"),
    };
    let (report, out) = gantry_services::cdr::protect_bytes(
        &plaintext,
        "document/pdf",
        f084.filename,
        &gantry_models::CdrPolicy::default(),
    );
    assert!(
        matches!(
            report.outcome,
            gantry_models::CdrOutcome::Sanitised | gantry_models::CdrOutcome::Clean
        ),
        "decrypted F084 failed CDR: outcome={:?}, issues={:?}, sanitised={:?}\nPLAINTEXT:\n{}",
        report.outcome,
        report.issue_items,
        report.sanitisation_items,
        String::from_utf8_lossy(&plaintext)
    );
    let clean = out.expect("clean output bytes");
    assert!(!contains_subsequence(&clean, b"enc-ok-js"));
    assert!(clean.starts_with(b"%PDF-"));
}
