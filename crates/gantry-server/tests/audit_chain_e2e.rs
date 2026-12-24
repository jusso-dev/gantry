//! Tamper-evident audit log tests:
//! - SHA-256 hash chain linkage across entries
//! - SQLite BEFORE UPDATE / BEFORE DELETE immutability triggers
//! - Legacy unchained `audit_log` database migration path
//! - Direct tampering detection (`first_broken_id`)
//! - Admin `/api/v4/system/audit/verify` and Ed25519-signed `/api/v4/system/audit/export`

use std::collections::BTreeMap;

use axum::http::{header, Request, StatusCode};
use chrono::Utc;
use gantry_core::{verify_bytes, EngineConfig, GantryEngine};
use gantry_markings::{au_pspf_ism_config, ClassificationEngine};
use gantry_models::User;
use gantry_server::{build_router, AppState};
use gantry_store::{hash_password, Datastore, Storage, AUDIT_GENESIS_HASH};
use serde_json::{json, Value};
use tempfile::tempdir;
use tower::ServiceExt;

#[test]
fn audit_log_immutability_triggers_legacy_migration_and_tamper_detection() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("legacy_gantry.db");

    // 1. Create a legacy pre-hash-chain `audit_log` table with 3 existing rows
    {
        let raw_conn = rusqlite::Connection::open(&db_path).expect("raw sqlite");
        raw_conn
            .execute_batch(
                "CREATE TABLE audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    detail_json TEXT NOT NULL
                );
                INSERT INTO audit_log (ts, actor, action, target, outcome, detail_json)
                VALUES
                  ('2026-01-01T00:00:00Z', 'admin', 'auth.login', 'admin', 'success', '{}'),
                  ('2026-01-01T00:01:00Z', 'alice', 'transfer.submit', 'tx-1', 'success', '{\"file\":\"a.pdf\"}'),
                  ('2026-01-01T00:02:00Z', 'bob', 'transfer.approve', 'tx-1', 'success', '{\"note\":\"ok\"}');",
            )
            .expect("seed legacy rows");
    }

    // 2. Open with Datastore::open -> must migrate & backfill hash chain + install triggers
    let ds = Datastore::open(&db_path).expect("open migrated datastore");
    let check = ds.verify_audit_chain().expect("verify migrated chain");
    assert!(check.valid, "migrated chain must be valid: {:?}", check);
    assert_eq!(check.total_entries, 3);
    assert_eq!(check.verified_entries, 3);
    assert_eq!(check.first_broken_id, None);
    assert_ne!(check.head_hash, AUDIT_GENESIS_HASH);

    // 3. Append a 4th entry and verify linkage to the migrated head
    let e4 = ds
        .append_audit_log(
            "carol",
            "policy.save",
            "default",
            "success",
            json!({"v": 2}),
        )
        .expect("append e4");
    assert_eq!(e4.prev_hash, check.head_hash);
    assert_eq!(e4.entry_hash.len(), 64);

    let check2 = ds.verify_audit_chain().expect("verify 4 entries");
    assert!(check2.valid);
    assert_eq!(check2.total_entries, 4);
    assert_eq!(check2.verified_entries, 4);
    assert_eq!(check2.head_hash, e4.entry_hash);

    // 4. SQLite immutability triggers must reject UPDATE and DELETE directly
    let raw_conn = rusqlite::Connection::open(&db_path).expect("raw sqlite");
    let upd_err = raw_conn
        .execute("UPDATE audit_log SET outcome = 'forged' WHERE id = 2", [])
        .expect_err("UPDATE must be rejected by trigger");
    assert!(
        upd_err.to_string().contains("immutable"),
        "unexpected update error: {upd_err}"
    );
    let del_err = raw_conn
        .execute("DELETE FROM audit_log WHERE id = 2", [])
        .expect_err("DELETE must be rejected by trigger");
    assert!(
        del_err.to_string().contains("immutable"),
        "unexpected delete error: {del_err}"
    );

    // 5. Simulate an attacker with raw disk access who drops the trigger and modifies row id=2
    raw_conn
        .execute_batch(
            "DROP TRIGGER trg_audit_log_no_update;
             UPDATE audit_log SET outcome = 'forged' WHERE id = 2;",
        )
        .expect("simulate out-of-band tampering");

    let tampered = ds.verify_audit_chain().expect("verify tampered chain");
    assert!(!tampered.valid);
    assert_eq!(tampered.total_entries, 4);
    assert_eq!(tampered.verified_entries, 1);
    assert_eq!(tampered.first_broken_id, Some(2));
    assert!(tampered
        .error
        .as_deref()
        .unwrap_or_default()
        .contains("id=2"));
}

#[tokio::test]
async fn audit_verify_and_signed_export_endpoints_work_end_to_end() {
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
        name: "Administrator".to_string(),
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

    engine
        .db()
        .append_audit_log(
            "admin",
            "transfer.release",
            "tx-99",
            "success",
            json!({"to": "PROTECTED"}),
        )
        .unwrap();
    engine
        .db()
        .append_audit_log("admin", "auth.login", "admin", "success", json!({}))
        .unwrap();

    let db = engine.db().clone();
    let state = AppState::new(engine, false, None, 500).with_runtime_flags(false, false);
    let app = build_router(state);

    // 1. Verify endpoint reports valid chain
    let verify_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v4/system/audit/verify")
                .header(header::COOKIE, &cookie)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(verify_resp.status(), StatusCode::OK);
    let verify_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(verify_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(verify_json["api_response"]["valid"], true);
    assert_eq!(verify_json["api_response"]["total_entries"], 2);
    assert_eq!(verify_json["api_response"]["verified_entries"], 2);

    // 2. Signed JSON export -> verify Ed25519 signature over payload bytes
    let exp_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v4/system/audit/export?format=json&sign=true")
                .header(header::COOKIE, &cookie)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(exp_resp.status(), StatusCode::OK);
    let exp_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(exp_resp.into_body(), 2 * 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    let payload = exp_json["api_response"]["payload"].as_str().unwrap();
    let sig_b64 = exp_json["api_response"]["signature"]["signature_b64"]
        .as_str()
        .unwrap();
    let pub_pem = exp_json["api_response"]["signature"]["public_key_pem"]
        .as_str()
        .unwrap();
    assert_eq!(
        exp_json["api_response"]["signature"]["algorithm"],
        "Ed25519"
    );
    verify_bytes(pub_pem, payload.as_bytes(), sig_b64).expect("valid Ed25519 export signature");
    assert!(
        verify_bytes(pub_pem, format!("{payload} ").as_bytes(), sig_b64).is_err(),
        "1-byte tampered export must fail signature verification"
    );

    // 3. Signed CSV export also succeeds and verifies
    let csv_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v4/system/audit/export?format=csv&sign=true")
                .header(header::COOKIE, &cookie)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(csv_resp.status(), StatusCode::OK);
    let csv_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(csv_resp.into_body(), 2 * 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    let csv_payload = csv_json["api_response"]["payload"].as_str().unwrap();
    assert!(csv_payload
        .starts_with("id,ts,actor,action,target,outcome,prev_hash,entry_hash,detail_json\n"));
    verify_bytes(
        csv_json["api_response"]["signature"]["public_key_pem"]
            .as_str()
            .unwrap(),
        csv_payload.as_bytes(),
        csv_json["api_response"]["signature"]["signature_b64"]
            .as_str()
            .unwrap(),
    )
    .expect("valid CSV Ed25519 signature");

    // 4. Council H6/M5: CSV formula injection neutralisation & invalid timestamp rejected with 400
    let bad_from = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v4/system/audit/export?from=not-a-date")
                .header(header::COOKIE, &cookie)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_from.status(), StatusCode::BAD_REQUEST);

    // 5. An export that does not fit says so, inside the signed payload too, and can be continued.
    let export = |query: String, cookie: String| {
        let app = app.clone();
        async move {
            let response = app
                .oneshot(
                    Request::builder()
                        .uri(format!("/api/v4/system/audit{query}"))
                        .header(header::COOKIE, cookie)
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), 2 * 1024 * 1024)
                .await
                .unwrap();
            let body: Value = serde_json::from_slice(&bytes).unwrap();
            (status, body["api_response"].clone())
        }
    };
    let ids = |export: &Value| -> Vec<i64> {
        let payload: Value = serde_json::from_str(export["payload"].as_str().unwrap()).unwrap();
        assert_eq!(payload["truncated"], export["truncated"]);
        assert_eq!(payload["next_after_id"], export["next_after_id"]);
        let entries = payload["entries"].as_array().unwrap();
        entries.iter().map(|e| e["id"].as_i64().unwrap()).collect()
    };
    let (_, first) = export("/export?limit=2".into(), cookie.clone()).await;
    assert_eq!(first["truncated"], true);
    assert_eq!(ids(&first), [1, 2]);
    assert_eq!(first["next_after_id"], 2);
    let (_, rest) = export("/export?after_id=2".into(), cookie.clone()).await;
    assert_eq!(rest["truncated"], false);
    assert_eq!(rest["next_after_id"], Value::Null);
    // Entries 3 to 5 are the exports above.
    assert_eq!(ids(&rest), [3, 4, 5]);
    let (_, exact) = export(
        "/export?action=system.audit.*&limit=4&to=2100-01-01T00:00:00Z".into(),
        cookie.clone(),
    )
    .await;
    assert_eq!(exact["truncated"], false, "all four matching entries fit");
    assert_eq!(ids(&exact), [3, 4, 5, 6]);

    // 6. An auditor may read the log, but only with the clearance for anything it can name.
    let cases = [
        ("auditor", "TOP SECRET", StatusCode::OK),
        ("auditor", "PROTECTED", StatusCode::FORBIDDEN),
        ("approver", "TOP SECRET", StatusCode::FORBIDDEN),
    ];
    for (n, (role, clearance, expected)) in cases.into_iter().enumerate() {
        let mut user = admin.clone();
        user.username = format!("person{n}");
        user.is_admin = false;
        user.roles = vec![role.to_string()];
        user.classification = clearance.to_string();
        db.put_user(&user).unwrap();
        let session = db.create_session(&user.username, 3600).unwrap();
        for path in ["", "/verify", "/export"] {
            let (status, _) =
                export(path.into(), format!("gantry_session={}", session.token)).await;
            assert_eq!(status, expected, "{role} with {clearance} at '{path}'");
        }
    }
}

#[test]
fn audit_chain_blocks_blank_hash_laundering_and_supports_read_only_verification() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("gantry.db");
    {
        let storage = Storage::open(dir.path(), ClassificationEngine::default()).expect("open");
        storage
            .db
            .append_audit_log("admin", "a1", "=CMD|calc", "ok", json!({"n": 1}))
            .unwrap();
        storage
            .db
            .append_audit_log("admin", "a2", "t2", "ok", json!({"n": 2}))
            .unwrap();
        assert!(storage.db.verify_audit_chain().unwrap().valid);
    }

    // Read-only verify works without mutating the DB.
    let ro = gantry_store::Datastore::open_read_only(&db_path).expect("open read-only");
    let ro_report = ro.verify_audit_chain().expect("ro verify");
    assert!(ro_report.valid);
    assert_eq!(ro_report.total_entries, 2);
    drop(ro);

    // Simulate Council H2 attack: attacker drops triggers, edits row 2, and blanks its entry_hash
    // hoping startup migration will re-chain and launder the tamper.
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "DROP TRIGGER IF EXISTS trg_audit_log_no_update;
             UPDATE audit_log SET target = 'laundered', entry_hash = '' WHERE id = 2;",
        )
        .unwrap();
    }

    // Re-opening Storage must NOT launder row 2 because row 1 already has a hash.
    let storage2 = Storage::open(dir.path(), ClassificationEngine::default()).expect("reopen");
    let report = storage2
        .db
        .verify_audit_chain()
        .expect("verify after reopen");
    assert!(
        !report.valid,
        "Blanking a row's entry_hash on an already-chained DB must NOT launder the audit chain"
    );
    assert_eq!(report.first_broken_id, Some(2));
}
