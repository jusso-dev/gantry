//! End-to-end tests for bi-directional Threat Intelligence Platform (TIP) integrations:
//! - OpenCTI (GraphQL sync, live IOC lookup, outbound `stixBundlePush`)
//! - MISP (REST `/servers/getVersion`, `/attributes/restSearch` sync & lookup, `/events/add` push)
//! - TAXII 2.1 / STIX 2.1 (inbound collection sync, offline `feeds/import` `stix2`, STIX 2.1 export)
//! - AES-256-GCM encryption at rest for TIP credentials + TLP:RED fail-closed egress blocking.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::State as AxumState;
use axum::http::{header, Request, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use gantry_core::{EngineConfig, GantryEngine};
use gantry_markings::ClassificationEngine;
use gantry_models::{
    Submission, SubmissionFile, SubmissionParams, SubmissionState, SubmissionTimes, User,
    UserSettings, Verdict,
};
use gantry_server::{build_router, AppState};
use gantry_services::STIX_TLP_GREEN_ID;
use gantry_store::{hash_password, is_encrypted_string, AtRestCipher, Storage};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tempfile::tempdir;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tower::ServiceExt;

fn make_admin() -> User {
    User {
        username: "admin".to_string(),
        name: "Admin".to_string(),
        email: Some("admin@defence.gov.au".to_string()),
        classification: "TLP:RED".to_string(),
        roles: vec!["administration".to_string(), "approver".to_string()],
        is_admin: true,
        is_active: true,
        password_hash: hash_password("DefenceAdminPassphrase2026!").unwrap(),
        api_keys: BTreeMap::new(),
        settings: UserSettings::default(),
        groups: vec![],
        created: Utc::now(),
        last_login: None,
    }
}

#[derive(Clone)]
struct MockTipState {
    taxii_sha256: String,
    opencti_sha256: String,
    misp_sha256: String,
    opencti_pushed_bundles: Arc<Mutex<Vec<Value>>>,
    opencti_live_lookups: Arc<Mutex<Vec<String>>>,
    misp_pushed_events: Arc<Mutex<Vec<Value>>>,
}

async fn mock_opencti_graphql(
    AxumState(st): AxumState<MockTipState>,
    Json(req): Json<Value>,
) -> Json<Value> {
    let q = req.get("query").and_then(Value::as_str).unwrap_or("");
    if q.contains("about") {
        return Json(json!({ "data": { "about": { "version": "6.4.0" } } }));
    }
    if q.contains("stixBundlePush") {
        let bundle_raw = req
            .pointer("/variables/bundle")
            .and_then(Value::as_str)
            .unwrap_or("{}");
        let parsed: Value = serde_json::from_str(bundle_raw).unwrap_or_else(|_| json!({}));
        st.opencti_pushed_bundles.lock().await.push(parsed);
        return Json(json!({ "data": { "stixBundlePush": true } }));
    }
    if q.contains("GantryLookupIoc") {
        let search = req
            .pointer("/variables/search")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        st.opencti_live_lookups.lock().await.push(search.clone());
        if search == "live-c2.opencti.example" {
            return Json(json!({
                "data": {
                    "indicators": {
                        "edges": [{
                            "node": {
                                "id": "indicator--opencti-live-1",
                                "name": "APT40 Live C2",
                                "pattern": "[domain-name:value = 'live-c2.opencti.example']",
                                "x_opencti_score": 92,
                                "confidence": 90,
                                "objectLabel": [{ "value": "apt40" }, { "value": "c2" }]
                            }
                        }]
                    }
                }
            }));
        }
        return Json(json!({ "data": { "indicators": { "edges": [] } } }));
    }
    // GantrySyncIndicators
    Json(json!({
        "data": {
            "indicators": {
                "edges": [
                    {
                        "node": {
                            "id": "indicator--octi-1",
                            "name": "OpenCTI Malware Hash",
                            "pattern": format!("[file:hashes.'SHA-256' = '{}']", st.opencti_sha256),
                            "pattern_type": "stix",
                            "x_opencti_score": 85,
                            "confidence": 85,
                            "objectMarking": [{ "definition": "TLP:GREEN" }]
                        }
                    },
                    {
                        "node": {
                            "id": "indicator--octi-2",
                            "name": "OpenCTI C2 IP",
                            "pattern": "[ipv4-addr:value = '203.0.113.77']",
                            "pattern_type": "stix",
                            "x_opencti_score": 80,
                            "confidence": 80,
                            "objectMarking": [{ "definition": "TLP:CLEAR" }]
                        }
                    }
                ]
            }
        }
    }))
}

async fn mock_misp_version() -> Json<Value> {
    Json(json!({ "version": "2.5.3", "perm_sync": true }))
}

async fn mock_misp_rest_search(
    AxumState(st): AxumState<MockTipState>,
    Json(req): Json<Value>,
) -> Json<Value> {
    if let Some(val) = req.get("value").and_then(Value::as_str) {
        if val == "misp-beacon.example" {
            return Json(json!({
                "response": {
                    "Attribute": [{
                        "type": "domain",
                        "value": val,
                        "category": "Network activity",
                        "to_ids": true,
                        "Event": { "info": "CERT-AU Advisory 2026-09" }
                    }]
                }
            }));
        }
        return Json(json!({ "response": { "Attribute": [] } }));
    }
    Json(json!({
        "response": {
            "Attribute": [
                {
                    "type": "sha256",
                    "value": st.misp_sha256,
                    "to_ids": true,
                    "Event": { "info": "MISP Ransomware Hash" },
                    "Tag": [{ "name": "tlp:amber" }]
                },
                {
                    "type": "url",
                    "value": "https://dropper.misp.example/stage2.bin",
                    "to_ids": true,
                    "Event": { "info": "MISP Stage2 URL" }
                }
            ]
        }
    }))
}

async fn mock_misp_events_add(
    AxumState(st): AxumState<MockTipState>,
    Json(req): Json<Value>,
) -> Json<Value> {
    st.misp_pushed_events.lock().await.push(req);
    Json(json!({
        "Event": {
            "id": "4042",
            "uuid": "550e8400-e29b-41d4-a716-446655440000"
        }
    }))
}

async fn mock_taxii_collection() -> Json<Value> {
    Json(json!({
        "id": "au-ctis-high",
        "title": "ASD CTIS High Confidence Feed",
        "can_read": true,
        "can_write": false
    }))
}

async fn mock_taxii_objects(AxumState(st): AxumState<MockTipState>) -> Json<Value> {
    Json(json!({
        "more": false,
        "objects": [
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": "indicator--taxii-ctis-1",
                "name": "CTIS Confirmed Trojan Payload",
                "pattern": format!(
                    "[file:hashes.'SHA-256' = '{}' OR domain-name:value = 'taxii-c2.ctis.example']",
                    st.taxii_sha256
                ),
                "pattern_type": "stix",
                "object_marking_refs": [STIX_TLP_GREEN_ID]
            }
        ]
    }))
}

async fn send_json(
    app: &Router,
    method: &str,
    uri: &str,
    cookie: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::COOKIE, cookie);
    let body_bytes = if let Some(val) = body {
        b = b.header(header::CONTENT_TYPE, "application/json");
        axum::body::Body::from(val.to_string())
    } else {
        axum::body::Body::empty()
    };
    let resp = app
        .clone()
        .oneshot(b.body(body_bytes).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let raw = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    let parsed = serde_json::from_slice(&raw)
        .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&raw) }));
    (status, parsed)
}

#[tokio::test]
async fn tip_opencti_misp_taxii_bidirectional_encrypted_e2e() {
    // Prepare deterministic sample payload whose SHA-256 will be synced from TAXII 2.1.
    let taxii_payload = b"GANTRY_TAXII_CTIS_CONFIRMED_TROJAN_CANARY_2026";
    let taxii_sha256 = hex::encode(Sha256::digest(taxii_payload));
    let opencti_sha256 = "1".repeat(64);
    let misp_sha256 = "2".repeat(64);

    let mock_state = MockTipState {
        taxii_sha256: taxii_sha256.clone(),
        opencti_sha256: opencti_sha256.clone(),
        misp_sha256: misp_sha256.clone(),
        opencti_pushed_bundles: Arc::new(Mutex::new(Vec::new())),
        opencti_live_lookups: Arc::new(Mutex::new(Vec::new())),
        misp_pushed_events: Arc::new(Mutex::new(Vec::new())),
    };

    // Start unified mock TIP server exposing OpenCTI GraphQL, MISP REST, and TAXII 2.1 endpoints.
    let tip_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tip_addr = tip_listener.local_addr().unwrap();
    let tip_router = Router::new()
        .route("/graphql", post(mock_opencti_graphql))
        .route("/servers/getVersion", get(mock_misp_version))
        .route("/attributes/restSearch", post(mock_misp_rest_search))
        .route("/events/add", post(mock_misp_events_add))
        .route(
            "/taxii2/default/collections/au-ctis-high/",
            get(mock_taxii_collection),
        )
        .route(
            "/taxii2/default/collections/au-ctis-high/objects/",
            get(mock_taxii_objects),
        )
        .with_state(mock_state.clone());
    let tip_srv = tokio::spawn(async move {
        axum::serve(tip_listener, tip_router).await.unwrap();
    });

    // Boot Gantry with AES-256-GCM at-rest encryption enabled so TIP secrets are verified encrypted!
    let dir = tempdir().unwrap();
    let cipher = AtRestCipher::from_raw_bytes([0x42u8; 32]);
    let storage =
        Storage::open_with_cipher(dir.path(), ClassificationEngine::default(), Some(cipher))
            .unwrap();
    let engine = GantryEngine::new(storage, EngineConfig::default());
    engine.bootstrap().unwrap();
    engine.db().put_user(&make_admin()).unwrap();
    let cookie = format!(
        "gantry_session={}",
        engine.db().create_session("admin", 3600).unwrap().token
    );

    let state = AppState::new(engine.clone(), false, None, 500).with_runtime_flags(false, false);
    let app = build_router(state);

    // 1. Register OpenCTI, MISP, and TAXII 2.1 connectors
    let (st, reg_octi) = send_json(
        &app,
        "POST",
        "/api/v4/intel/tip",
        &cookie,
        Some(json!({
            "id": "opencti-gov",
            "name": "Homelab OpenCTI",
            "kind": "opencti",
            "url": format!("http://{tip_addr}"),
            "api_token": "opencti-secret-bearer-token-999"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(reg_octi["api_response"]["has_api_token"], true);
    assert!(reg_octi["api_response"].get("api_token").is_none());

    let (st, _) = send_json(
        &app,
        "POST",
        "/api/v4/intel/tip",
        &cookie,
        Some(json!({
            "id": "misp-cert",
            "name": "CERT MISP",
            "kind": "misp",
            "url": format!("http://{tip_addr}"),
            "api_token": "misp-secret-authkey-888"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = send_json(
        &app,
        "POST",
        "/api/v4/intel/tip",
        &cookie,
        Some(json!({
            "id": "ctis-taxii",
            "name": "ASD CTIS TAXII 2.1",
            "kind": "taxii2",
            "url": format!("http://{tip_addr}/taxii2/default"),
            "collection_id": "au-ctis-high",
            "api_token": "taxii-secret-token-777"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Verify zero plaintext TIP API keys exist in raw SQLite on disk!
    let raw_conn = rusqlite::Connection::open(dir.path().join("gantry.db")).unwrap();
    let raw_cfg: String = raw_conn
        .query_row(
            "SELECT config_json FROM tip_connectors WHERE id = 'opencti-gov'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(is_encrypted_string(&raw_cfg));
    assert!(!raw_cfg.contains("opencti-secret-bearer-token-999"));

    // Verify GET /api/v4/intel/tip lists all 3 connectors with secrets redacted
    let (st, list_res) = send_json(&app, "GET", "/api/v4/intel/tip", &cookie, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(list_res["api_response"].as_array().unwrap().len(), 3);
    assert!(!list_res
        .to_string()
        .contains("opencti-secret-bearer-token-999"));
    assert!(!list_res.to_string().contains("misp-secret-authkey-888"));

    // 2. Connectivity tests against all 3 TIP servers
    for (id, expected_ver) in [
        ("opencti-gov", "6.4.0"),
        ("misp-cert", "2.5.3"),
        ("ctis-taxii", "TAXII 2.1"),
    ] {
        let (st, res) = send_json(
            &app,
            "POST",
            &format!("/api/v4/intel/tip/{id}/test"),
            &cookie,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            res["api_response"]["reachable"], true,
            "TIP {id} test failed: {res}"
        );
        assert_eq!(res["api_response"]["server_version"], expected_ver);
    }

    // 3. Inbound sync from OpenCTI, MISP, and TAXII 2.1 into Gantry badlist
    for (id, min_imported) in [("opencti-gov", 2), ("misp-cert", 2), ("ctis-taxii", 2)] {
        let (st, res) = send_json(
            &app,
            "POST",
            &format!("/api/v4/intel/tip/{id}/sync"),
            &cookie,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(
            res["api_response"]["imported"].as_u64().unwrap() >= min_imported,
            "Expected >= {min_imported} imported from {id}, got: {res}"
        );
    }

    // 4. End-to-End Detection Proof: submit the file whose hash was synced from TAXII 2.1 ->
    //    SafelistBadlist immediately catches it as malicious!
    let initial_sub = engine
        .submit_bytes(
            taxii_payload.to_vec(),
            "ctis_trojan_sample.bin",
            SubmissionParams {
                classification: "TLP:GREEN".to_string(),
                submitter: "admin".to_string(),
                ..SubmissionParams::default()
            },
            "admin",
        )
        .await
        .unwrap();
    let mut sub = initial_sub.clone();
    for _ in 0..80 {
        if let Some(s) = engine.db().get_submission(&initial_sub.sid).unwrap() {
            if s.state == SubmissionState::Completed || s.state == SubmissionState::Error {
                sub = s;
                break;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(sub.state, SubmissionState::Completed);
    assert!(
        sub.max_score >= 500,
        "TAXII 2.1 synced SHA-256 must trigger malicious badlist score >= 500, got {}",
        sub.max_score
    );

    // 5. Live IOC Enrichment via POST /api/v4/intel/ioc -> queries OpenCTI GraphQL live!
    let (st, ioc_hit) = send_json(
        &app,
        "POST",
        "/api/v4/intel/ioc",
        &cookie,
        Some(json!({
            "ioc_type": "domain",
            "value": "live-c2.opencti.example",
            "classification": "TLP:CLEAR"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ioc_hit["api_response"]["verdict"], "malicious");
    assert_eq!(ioc_hit["api_response"]["provider"], "opencti:opencti-gov");

    // Verify TLP:RED live lookup NEVER leaves Gantry!
    let lookups_before = mock_state.opencti_live_lookups.lock().await.len();
    let (st, ioc_red) = send_json(
        &app,
        "POST",
        "/api/v4/intel/ioc",
        &cookie,
        Some(json!({
            "ioc_type": "domain",
            "value": "secret-red-c2.example",
            "classification": "TLP:RED"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ioc_red["api_response"]["verdict"], "blocked_tlp");
    assert_eq!(
        mock_state.opencti_live_lookups.lock().await.len(),
        lookups_before,
        "TLP:RED lookup must never be sent to external TIP"
    );

    // 6. Export submission as standards-compliant STIX 2.1 Bundle JSON
    let stix_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v4/intel/stix/submission/{}", sub.sid))
                .header(header::COOKIE, &cookie)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stix_resp.status(), StatusCode::OK);
    assert_eq!(
        stix_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/stix+json;version=2.1")
    );
    let stix_bundle: Value = serde_json::from_slice(
        &axum::body::to_bytes(stix_resp.into_body(), 2 * 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(stix_bundle["type"], "bundle");
    let objs = stix_bundle["objects"].as_array().unwrap();
    assert!(objs
        .iter()
        .any(|o| o["type"] == "file" && o["hashes"]["SHA-256"] == taxii_sha256));
    assert!(objs
        .iter()
        .any(|o| o["type"] == "indicator" && o["pattern_type"] == "stix"));

    // 7. Outbound Bi-Directional Push to OpenCTI and MISP
    let (st, push_octi) = send_json(
        &app,
        "POST",
        &format!("/api/v4/intel/tip/opencti-gov/push/{}", sub.sid),
        &cookie,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(push_octi["api_response"]["pushed"], true);
    assert_eq!(mock_state.opencti_pushed_bundles.lock().await.len(), 1);

    let (st, push_misp) = send_json(
        &app,
        "POST",
        &format!("/api/v4/intel/tip/misp-cert/push/{}", sub.sid),
        &cookie,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(push_misp["api_response"]["pushed"], true);
    assert_eq!(
        push_misp["api_response"]["remote_id"],
        "550e8400-e29b-41d4-a716-446655440000"
    );
    assert_eq!(mock_state.misp_pushed_events.lock().await.len(), 1);

    // 8. Fail-Closed TLP:RED Push Rejection (must return 403 and NOT call OpenCTI!)
    let red_sub = Submission {
        sid: "sid-classified-red-001".to_string(),
        state: SubmissionState::Completed,
        classification: "TLP:RED".to_string(),
        times: SubmissionTimes {
            submitted: Utc::now(),
            completed: Some(Utc::now()),
        },
        params: SubmissionParams::default(),
        files: vec![SubmissionFile {
            name: "classified_sample.bin".to_string(),
            sha256: "f".repeat(64),
            size: 64,
        }],
        max_score: 1000,
        file_count: 1,
        error_count: 0,
        results: Vec::new(),
        errors: Vec::new(),
        metadata: BTreeMap::new(),
        verdict: Verdict::HighlyMalicious,
        verdict_votes: Default::default(),
        per_file_scores: BTreeMap::new(),
        expiry_ts: None,
        archived: false,
    };
    engine.db().put_submission(&red_sub).unwrap();
    let (st, _) = send_json(
        &app,
        "POST",
        "/api/v4/intel/tip/opencti-gov/push/sid-classified-red-001",
        &cookie,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(
        mock_state.opencti_pushed_bundles.lock().await.len(),
        1,
        "TLP:RED submission must NEVER be pushed outbound to OpenCTI"
    );

    // 9. Air-gapped offline STIX 2.1 bundle import via POST /api/v4/feeds/import
    let offline_sha = "e".repeat(64);
    let offline_bundle = json!({
        "type": "bundle",
        "id": "bundle--offline-airgap-001",
        "objects": [{
            "type": "indicator",
            "spec_version": "2.1",
            "id": "indicator--offline-1",
            "name": "Air-Gap Imported APT Hash",
            "pattern": format!("[file:hashes.'SHA-256' = '{offline_sha}']"),
            "pattern_type": "stix"
        }]
    })
    .to_string();
    let (st, feed_res) = send_json(
        &app,
        "POST",
        "/api/v4/feeds/import",
        &cookie,
        Some(json!({
            "kind": "stix2",
            "source": "airgap-usb-stix",
            "data": offline_bundle
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(feed_res["api_response"]["imported"], 1);
    assert!(engine
        .db()
        .find_badlist_by_hash(Some(&offline_sha), None, None)
        .unwrap()
        .is_some());

    tip_srv.abort();
}
