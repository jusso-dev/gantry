//! End-to-End Verification of Unified AV Engine Health, Live Engine Testing,
//! and Microsoft Defender for Endpoint (MDE) Local + Cloud API Integration.

use std::collections::BTreeMap;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use chrono::Utc;
use gantry_core::{EngineConfig, GantryEngine};
use gantry_markings::ClassificationEngine;
use gantry_models::User;
use gantry_server::{build_router, AppState};
use gantry_store::{hash_password, Storage};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tower::ServiceExt;

async fn spawn_mock_clamd() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind clamd");
    let addr = listener.local_addr().unwrap().to_string();

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut cmd_buf = Vec::new();
                let mut byte = [0u8; 1];
                while let Ok(1) = sock.read(&mut byte).await {
                    if byte[0] == 0 || byte[0] == b'\n' {
                        break;
                    }
                    cmd_buf.push(byte[0]);
                    if cmd_buf.len() > 64 {
                        break;
                    }
                }
                let cmd = String::from_utf8_lossy(&cmd_buf);
                if cmd.contains("VERSION") {
                    let _ = sock
                        .write_all(b"ClamAV 1.4.2/27600/Mon Dec 21 08:00:00 2026\0")
                        .await;
                } else if cmd.contains("PING") {
                    let _ = sock.write_all(b"PONG\0").await;
                } else if cmd.contains("INSTREAM") {
                    let mut payload = Vec::new();
                    loop {
                        let mut len_buf = [0u8; 4];
                        if sock.read_exact(&mut len_buf).await.is_err() {
                            break;
                        }
                        let chunk_len = u32::from_be_bytes(len_buf) as usize;
                        if chunk_len == 0 {
                            break;
                        }
                        let mut chunk = vec![0u8; chunk_len];
                        if sock.read_exact(&mut chunk).await.is_err() {
                            break;
                        }
                        payload.extend_from_slice(&chunk);
                    }
                    let text = String::from_utf8_lossy(&payload);
                    if text.contains("EICAR-STANDARD") {
                        let _ = sock
                            .write_all(b"stream: Win.Test.EICAR_HDB-1 FOUND\0")
                            .await;
                    } else {
                        let _ = sock.write_all(b"stream: OK\0").await;
                    }
                }
            });
        }
    });

    addr
}

async fn json_body(resp: axum::response::Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .expect("read body");
    serde_json::from_slice(&bytes).expect("valid json")
}

#[cfg(unix)]
#[tokio::test]
async fn unified_av_health_live_test_and_mde_integration_e2e() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().expect("tempdir");
    let storage = Storage::open(tmp.path(), ClassificationEngine::default()).expect("open storage");
    let engine = GantryEngine::new(storage, EngineConfig::default());
    engine.bootstrap().expect("bootstrap");

    let admin_user = User {
        username: "admin".to_string(),
        name: "admin".to_string(),
        email: Some("admin@assurance.local".to_string()),
        classification: "TLP:RED".to_string(),
        roles: vec!["administration".to_string(), "user".to_string()],
        is_admin: true,
        is_active: true,
        password_hash: hash_password("test-admin-password-2026!").unwrap(),
        api_keys: BTreeMap::new(),
        settings: gantry_models::UserSettings::default(),
        groups: vec![],
        created: Utc::now(),
        last_login: None,
    };
    engine.db().put_user(&admin_user).unwrap();
    let admin_cookie = format!(
        "gantry_session={}",
        engine.db().create_session("admin", 3600).unwrap().token
    );

    let analyst_user = User {
        username: "analyst_av".to_string(),
        name: "analyst_av".to_string(),
        email: Some("analyst@assurance.local".to_string()),
        classification: "TLP:RED".to_string(),
        roles: vec!["user".to_string()],
        is_admin: false,
        is_active: true,
        password_hash: hash_password("Analyst-Pass-2026!").unwrap(),
        api_keys: BTreeMap::new(),
        settings: gantry_models::UserSettings::default(),
        groups: vec![],
        created: Utc::now(),
        last_login: None,
    };
    engine.db().put_user(&analyst_user).unwrap();
    let user_cookie = format!(
        "gantry_session={}",
        engine
            .db()
            .create_session("analyst_av", 3600)
            .unwrap()
            .token
    );

    let state = AppState::new(engine, false, None, 500).with_runtime_flags(false, false);
    let app = build_router(state);

    // 2. Stand up mock clamd + mock mdatp CLI and configure env vars
    let clamd_addr = spawn_mock_clamd().await;
    let mock_mdatp = tmp.path().join("mock-mdatp.sh");
    std::fs::write(
        &mock_mdatp,
        r#"#!/bin/sh
if [ "$1" = "health" ]; then
  echo '{"healthy":true,"licensed":true,"realTimeProtectionEnabled":true,"engineVersion":"1.1.24090.11","definitionsVersion":"1.425.10.0","definitionsStatus":"up_to_date"}'
  exit 0
fi
echo 'Scan has finished'
echo '    1 file(s) scanned'
echo '    1 threat(s) detected'
echo 'Threat name: Virus:DOS/EICAR_Test_File'
exit 0
"#,
    )
    .unwrap();
    std::fs::set_permissions(&mock_mdatp, std::fs::Permissions::from_mode(0o755)).unwrap();

    // Scoped env setup for this single-binary integration test
    std::env::set_var("GANTRY_CLAMD_ADDR", &clamd_addr);
    std::env::set_var("GANTRY_CLAMAV_FAIL_CLOSED", "true");
    std::env::set_var(
        "GANTRY_MDE_LOCAL_CMD",
        mock_mdatp.to_string_lossy().as_ref(),
    );
    std::env::set_var("GANTRY_MDE_LOCAL_FAIL_CLOSED", "true");
    std::env::remove_var("GANTRY_MDE_TENANT_ID");
    std::env::remove_var("GANTRY_MDE_CLIENT_ID");
    std::env::remove_var("GANTRY_MDE_CLIENT_SECRET");

    // 3. GET /api/v4/av/health must accurately distinguish all 8 engines
    let health_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v4/av/health")
                .header("cookie", &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health_resp.status(), StatusCode::OK);
    let health_json = json_body(health_resp).await;
    let h = &health_json["api_response"];
    assert_eq!(h["status"], "ok");
    assert_eq!(h["summary"]["total_engines"], 8);
    assert!(
        h["summary"]["configured_engines"].as_u64().unwrap() >= 3,
        "expected yara + clamav + mde_local configured: {h}"
    );
    assert_eq!(h["clamav"]["reachable"], true);
    assert_eq!(h["mde_local"]["configured"], true);
    assert_eq!(h["mde_local"]["healthy"], true);
    assert_eq!(h["mde_local"]["fail_closed"], true);
    assert_eq!(h["mde_cloud"]["configured"], false);

    let engines = h["engines"].as_array().expect("engines array");
    assert_eq!(engines.len(), 8);
    let find_eng = |id: &str| {
        engines
            .iter()
            .find(|e| e["id"] == id)
            .unwrap_or_else(|| panic!("missing engine {id}"))
    };
    assert_eq!(find_eng("yara")["status"], "healthy");
    assert_eq!(find_eng("clamav")["status"], "healthy");
    assert_eq!(find_eng("mde_local")["status"], "healthy");
    assert_eq!(find_eng("mde_cloud")["status"], "unconfigured");

    // 4. Non-admin caller MUST be denied POST /api/v4/av/test (403)
    let forbidden_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/av/test")
                .header("cookie", &user_cookie)
                .header("content-type", "application/json")
                .body(Body::from(json!({ "engine": "yara" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forbidden_resp.status(), StatusCode::FORBIDDEN);

    // 5. Admin live tests: yara, clamav (live EICAR zINSTREAM), mde_local (live EICAR), mde_cloud (unconfigured)
    for (eng_id, expect_cfg, expect_ok, expect_substr) in [
        ("yara", true, true, "YARA"),
        ("clamav", true, true, "Win.Test.EICAR_HDB-1"),
        ("mde_local", true, true, "Virus:DOS/EICAR_Test_File"),
        ("mde_cloud", false, false, "not configured"),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v4/av/test")
                    .header("cookie", &admin_cookie)
                    .header("content-type", "application/json")
                    .body(Body::from(json!({ "engine": eng_id }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "av/test failed for {eng_id}");
        let body = json_body(resp).await;
        let r = &body["api_response"];
        assert_eq!(r["configured"], expect_cfg, "engine {eng_id}: {r}");
        assert_eq!(r["ok"], expect_ok, "engine {eng_id}: {r}");
        assert!(
            r["message"].as_str().unwrap_or("").contains(expect_substr),
            "engine {eng_id} expected '{expect_substr}' in '{}'",
            r["message"]
        );
    }

    // 6. MDE Cloud SSRF enforcement: configuring a loopback token/API URL must be rejected cleanly
    std::env::set_var(
        "GANTRY_MDE_TENANT_ID",
        "11111111-2222-3333-4444-555555555555",
    );
    std::env::set_var("GANTRY_MDE_CLIENT_ID", "gantry-test-app");
    std::env::set_var("GANTRY_MDE_CLIENT_SECRET", "redacted-test-secret");
    std::env::set_var("GANTRY_MDE_TOKEN_URL", "https://127.0.0.1:9999/token");
    std::env::set_var("GANTRY_MDE_API_URL", "https://127.0.0.1:9999");

    let ssrf_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/av/test")
                .header("cookie", &admin_cookie)
                .header("content-type", "application/json")
                .body(Body::from(json!({ "engine": "mde_cloud" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ssrf_resp.status(), StatusCode::OK);
    let ssrf_body = json_body(ssrf_resp).await;
    assert_eq!(ssrf_body["api_response"]["configured"], true);
    assert_eq!(ssrf_body["api_response"]["ok"], false);
    assert!(ssrf_body["api_response"]["message"]
        .as_str()
        .unwrap_or("")
        .contains("Entra ID OAuth2 token request failed"));

    // 7. Unknown engine returns 400 Bad Request
    let bad_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/av/test")
                .header("cookie", &admin_cookie)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "engine": "nonexistent_av" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);

    // 8. Verify av.engine.test audit log entries were recorded cleanly
    let audit_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v4/system/audit?action=av.engine.test&limit=20")
                .header("cookie", &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(audit_resp.status(), StatusCode::OK);
    let audit_json = json_body(audit_resp).await;
    let items = audit_json["api_response"]["items"]
        .as_array()
        .expect("audit items");
    assert!(
        items.len() >= 5,
        "expected >= 5 av.engine.test audit entries, got {}",
        items.len()
    );

    // Clean up process env vars
    for var in [
        "GANTRY_CLAMD_ADDR",
        "GANTRY_CLAMAV_FAIL_CLOSED",
        "GANTRY_MDE_LOCAL_CMD",
        "GANTRY_MDE_LOCAL_FAIL_CLOSED",
        "GANTRY_MDE_TENANT_ID",
        "GANTRY_MDE_CLIENT_ID",
        "GANTRY_MDE_CLIENT_SECRET",
        "GANTRY_MDE_TOKEN_URL",
        "GANTRY_MDE_API_URL",
    ] {
        std::env::remove_var(var);
    }
}
