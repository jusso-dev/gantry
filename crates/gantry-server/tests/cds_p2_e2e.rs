//! End-to-end integration tests for CDS/CDR Priority 2 items:
//! - P2.8: Diode one-way transport (package with monotonic sequence, high-side ingest verify,
//!   missing sequence gap detection, duplicate replay 409 rejection, untrusted key 403)
//! - P2.9: Native MFT connector validation (S3/SharePoint/SFTP/SMB + GANTRY_MFT_* secret namespace)
//! - P2.12: Structured Data Guard API (XML allow-list + XXE block, JSON Schema, fixed CSV)

use std::collections::BTreeMap;

use axum::http::{header, Request, StatusCode};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::Utc;
use gantry_core::{EngineConfig, GantryEngine};
use gantry_markings::{au_pspf_ism_config, ClassificationEngine};
use gantry_models::User;
use gantry_server::{build_router, AppState};
use gantry_store::{hash_password, Storage};
use serde_json::{json, Value};
use tempfile::tempdir;
use tower::ServiceExt;

#[tokio::test]
async fn priority2_diode_mft_validation_and_structured_data_guard_e2e() {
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
    let sess = engine.db().create_session("admin", 3600).unwrap();
    let cookie = format!("gantry_session={}", sess.token);

    let state = AppState::new(engine, false, None, 500).with_runtime_flags(false, false);
    let sender_pub_pem = state.signing_key.public_key_pem().to_string();
    let app = build_router(state);

    // 1. Submit a clean OFFICIAL -> PROTECTED transfer so it auto-releases under one-way-low-to-high
    let submit_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/transfer/submit")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(
                    json!({
                        "filename": "telemetry.html",
                        "content": "<html><body><p>Clean telemetry payload</p></body></html>",
                        "policy": "one-way-low-to-high",
                        "profile": "default",
                        "classification": "OFFICIAL",
                        "target_classification": "PROTECTED",
                        "run_scan": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(submit_resp.status(), StatusCode::OK);
    let sub_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(submit_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(sub_json["api_response"]["released"], true);
    let tx_id = sub_json["api_response"]["transfer"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. Package 3 sequential diode bundles (#1, #2, #3)
    let mut bundles = Vec::new();
    for expected_seq in 1u64..=3 {
        let pkg_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v4/diode/package")
                    .header(header::COOKIE, &cookie)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(axum::body::Body::from(
                        json!({
                            "channel_id": "diode-official-to-protected",
                            "transfer_id": tx_id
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
        assert_eq!(pkg_json["api_response"]["sequence_number"], expected_seq);
        bundles.push(
            pkg_json["api_response"]["bundle_base64"]
                .as_str()
                .unwrap()
                .to_string(),
        );
    }

    // 3. High-side ingest bundle #1 -> accepted, no gaps
    let ing1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/diode/ingest")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(
                    json!({
                        "channel_id": "rx-official-to-protected",
                        "trusted_public_key_pem": sender_pub_pem,
                        "bundle_base64": bundles[0]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ing1.status(), StatusCode::OK);
    let ing1_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(ing1.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(ing1_json["api_response"]["accepted"], true);
    assert_eq!(
        ing1_json["api_response"]["sequence"]["new_missing_sequences"],
        json!([])
    );

    // 4. High-side ingest bundle #3 (skipping #2) -> accepted, detects missing sequence [2]
    let ing3 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/diode/ingest")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(
                    json!({
                        "channel_id": "rx-official-to-protected",
                        "trusted_public_key_pem": sender_pub_pem,
                        "bundle_base64": bundles[2]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ing3.status(), StatusCode::OK);
    let ing3_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(ing3.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        ing3_json["api_response"]["sequence"]["new_missing_sequences"],
        json!([2])
    );

    // 5. Replaying bundle #3 -> rejected 409 Conflict!
    let replay3 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/diode/ingest")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(
                    json!({
                        "channel_id": "rx-official-to-protected",
                        "trusted_public_key_pem": sender_pub_pem,
                        "bundle_base64": bundles[2]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay3.status(), StatusCode::CONFLICT);

    // 6. Wrong trusted public key -> rejected 403 Forbidden!
    let wrong_key = gantry_core::AgencySigningKey::generate().unwrap();
    let bad_key_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/diode/ingest")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(
                    json!({
                        "channel_id": "rx-official-to-protected",
                        "trusted_public_key_pem": wrong_key.public_key_pem(),
                        "bundle_base64": bundles[1]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_key_resp.status(), StatusCode::FORBIDDEN);

    // 7. MFT S3 connector CRUD rejects non-GANTRY_MFT_* secret_env (400), accepts valid config (200)
    let bad_s3 = json!({
        "id": "s3-drop",
        "name": "Agency S3 Inbound",
        "kind": "s3",
        "enabled": true,
        "watch_subdir": "s3_in",
        "output_subdir": "s3_out",
        "quarantine_subdir": "s3_q",
        "mft_config": {
            "endpoint": "https://s3.ap-southeast-2.amazonaws.com",
            "bucket_or_drive": "agency-drop",
            "secret_env": "GANTRY_ADMIN_PASSWORD",
            "remote_inbound_path": "inbound/"
        }
    });
    let bad_s3_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v4/transfer/connectors/s3-drop")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(bad_s3.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_s3_resp.status(), StatusCode::BAD_REQUEST);

    let mut good_s3 = bad_s3;
    good_s3["mft_config"]["secret_env"] = json!("GANTRY_MFT_S3_SECRET");
    let good_s3_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v4/transfer/connectors/s3-drop")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(good_s3.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(good_s3_resp.status(), StatusCode::OK);

    // 8. Structured Data Guard API: valid JSON passes, additional property fails closed
    let sd_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/gatekeeper/structured/validate")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(
                    json!({
                        "rule": {
                            "name": "sensor-v1",
                            "kind": "json",
                            "json_schema": {
                                "type": "object",
                                "required": ["id"],
                                "additionalProperties": false,
                                "properties": { "id": { "type": "integer", "minimum": 1 } }
                            }
                        },
                        "content_base64": STANDARD.encode(br#"{"id":42}"#)
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sd_ok.status(), StatusCode::OK);
    let sd_ok_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(sd_ok.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(sd_ok_json["api_response"]["valid"], true);

    let sd_bad = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/gatekeeper/structured/validate")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(
                    json!({
                        "rule": {
                            "name": "sensor-v1",
                            "kind": "json",
                            "json_schema": {
                                "type": "object",
                                "required": ["id"],
                                "additionalProperties": false,
                                "properties": { "id": { "type": "integer", "minimum": 1 } }
                            }
                        },
                        "content": r#"{"id":42,"smuggled":"data"}"#
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sd_bad.status(), StatusCode::OK);
    let sd_bad_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(sd_bad.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(sd_bad_json["api_response"]["valid"], false);
}
