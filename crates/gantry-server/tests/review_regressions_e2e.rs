//! Regression tests for release, connector, diode and account bugs found by live adversarial review.

use std::io::Write;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::Router;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use gantry_core::{EngineConfig, GantryEngine};
use gantry_markings::ClassificationEngine;
use gantry_models::User;
use gantry_server::{build_router, AppState};
use gantry_store::{hash_password, Storage};
use serde_json::{json, Value};
use tempfile::{tempdir, TempDir};
use tower::ServiceExt;

struct Env {
    app: Router,
    engine: GantryEngine,
    signing_pem: String,
    dir: TempDir,
}

fn env() -> Env {
    let dir = tempdir().unwrap();
    let storage = Storage::open(dir.path(), ClassificationEngine::default()).unwrap();
    let engine = GantryEngine::new(storage, EngineConfig::default());
    engine.bootstrap().unwrap();
    let pw = hash_password("Review-Pass-2026!").unwrap();
    for (name, is_admin) in [("admin", true), ("alice", false), ("carol", false)] {
        let user: User = serde_json::from_value(json!({
            "username": name, "name": name, "email": null, "classification": "TLP:RED",
            "roles": if name == "carol" { vec!["approver"] } else { vec!["user"] },
            "is_admin": is_admin, "is_active": true, "password_hash": pw, "api_keys": {},
            "settings": gantry_models::UserSettings::default(), "groups": [],
            "created": chrono::Utc::now(), "last_login": null,
        }))
        .unwrap();
        engine.db().put_user(&user).unwrap();
    }
    let state = AppState::new(engine.clone(), false, None, 500).with_runtime_flags(false, false);
    let signing_pem = state.signing_key.public_key_pem().to_string();
    Env {
        app: build_router(state),
        engine,
        signing_pem,
        dir,
    }
}

impl Env {
    async fn call(&self, user: &str, method: &str, uri: &str, body: Value) -> (StatusCode, Value) {
        let token = self.engine.db().create_session(user, 600).unwrap().token;
        self.send(
            method,
            uri,
            header::COOKIE,
            format!("gantry_session={token}"),
            body,
        )
        .await
    }

    async fn send(
        &self,
        method: &str,
        uri: &str,
        auth: header::HeaderName,
        value: String,
        body: Value,
    ) -> (StatusCode, Value) {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header(auth, value)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 64 << 20)
            .await
            .unwrap();
        let mut json: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        let inner = json["api_response"].take();
        (status, if inner.is_null() { json } else { inner })
    }

    async fn submit(&self, name: &str, bytes: &[u8], extra: Value) -> Value {
        let mut body = json!({
            "filename": name, "content_base64": STANDARD.encode(bytes),
            "classification": "TLP:CLEAR", "target_classification": "TLP:AMBER",
        });
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let (st, r) = self
            .call("alice", "POST", "/api/v4/transfer/submit", body)
            .await;
        assert_eq!(st, StatusCode::OK, "{r}");
        r
    }
}

/// The inert EICAR test string, assembled at run time so it is not stored in the source.
fn eicar() -> Vec<u8> {
    [
        "X5O!P%@AP[4\\PZX54(P^)",
        "7CC)7}$EICAR-STANDARD",
        "-ANTIVIRUS-TEST-FILE!$H+H*",
    ]
    .concat()
    .into_bytes()
}

fn zip_of(name: &str, body: &[u8], password: Option<&str>) -> Vec<u8> {
    let mut zw = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let mut opts = zip::write::SimpleFileOptions::default();
    if let Some(pw) = password {
        opts = opts.with_aes_encryption(zip::AesMode::Aes256, pw);
    }
    zw.start_file(name, opts).unwrap();
    zw.write_all(body).unwrap();
    zw.finish().unwrap().into_inner()
}

#[tokio::test]
async fn blocked_encrypted_file_cannot_be_approved_and_downloaded_raw() {
    let env = env();
    let zip = zip_of("e.txt", &eicar(), Some("secret"));
    let r = env
        .submit("e.zip", &zip, json!({ "password": "secret" }))
        .await;
    assert_eq!(r["released"], false, "{r}");
    let id = r["transfer"]["id"].as_str().unwrap();
    let (st, _) = env
        .call(
            "carol",
            "POST",
            &format!("/api/v4/transfer/quarantine/{id}/review"),
            json!({ "action": "approve", "justification": "looks fine" }),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = env
        .call(
            "alice",
            "GET",
            &format!("/api/v4/transfer/quarantine/{id}/download"),
            Value::Null,
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn transfer_scans_archive_members_even_after_the_archive_was_cached() {
    let env = env();
    let zip = zip_of("e.txt", &eicar(), None);
    // A stored scan first, so every service has a cached result for the archive.
    let (st, sub) = env
        .call(
            "alice",
            "POST",
            "/api/v4/ingest",
            json!({
                "name": "c.zip", "content_base64": STANDARD.encode(&zip),
                "classification": "TLP:CLEAR", "persist": "always",
            }),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{sub}");
    let r = env.submit("c.zip", &zip, json!({})).await;
    assert!(
        r["gatekeeper"]["threat_score"].as_i64().unwrap() >= 500,
        "{}",
        r["gatekeeper"]
    );
}

#[tokio::test]
async fn partially_scanned_archive_is_held() {
    let env = env();
    let mut zw = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for i in 0..600 {
        zw.start_file(
            format!("f{i}.txt"),
            zip::write::SimpleFileOptions::default(),
        )
        .unwrap();
        write!(zw, "note {i}").unwrap();
    }
    let zip = zw.finish().unwrap().into_inner();
    let r = env.submit("many.zip", &zip, json!({})).await;
    assert_eq!(r["released"], false);
    let details = r["transfer"]["reason_details"].to_string();
    assert!(details.contains("scan incomplete"), "{details}");
}

#[tokio::test]
async fn undeclared_releasability_caveat_and_non_ascii_dirty_word_are_handled() {
    let env = env();
    let r = env
        .submit("n.txt", b"PROTECTED//AUSTEO\nnational eyes only", json!({}))
        .await;
    assert_eq!(r["released"], false);
    let (_, mut policy) = env
        .call("admin", "GET", "/api/v4/transfer/policy", Value::Null)
        .await;
    let mut p = policy["items"][0].take();
    p["dirty_words"] = json!(["élan"]);
    p["allow_high_to_low"] = json!(false);
    let (st, r) = env
        .call("admin", "PUT", "/api/v4/transfer/policy/words", p)
        .await;
    assert_eq!(st, StatusCode::OK, "{r}");
    // `Xélan` used to panic: the search resumed inside the two-byte `é`.
    let r = env
        .submit(
            "w.txt",
            "Xélan élan".as_bytes(),
            json!({ "policy": "words" }),
        )
        .await;
    assert_eq!(r["released"], false);
}

#[tokio::test]
async fn connector_records_releases_and_delivers_files_approved_later() {
    let env = env();
    let (st, r) = env
        .call(
            "admin",
            "PUT",
            "/api/v4/transfer/connectors/drop",
            json!({
                "id": "drop", "name": "drop", "kind": "watched_folder", "enabled": true,
                "watch_subdir": "drop/in", "output_subdir": "drop/out",
                "quarantine_subdir": "drop/held", "profile_name": "default",
                "directional_policy_name": "one-way-low-to-high",
                "classification": "TLP:CLEAR", "target_classification": "TLP:AMBER",
                "delete_source_after_ingest": true, "poll_interval_secs": 60,
                "files_processed": 0, "files_quarantined": 0, "updated_at": chrono::Utc::now(),
            }),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{r}");
    let base = env.dir.path().join("transfers/drop");
    std::fs::create_dir_all(base.join("in")).unwrap();
    std::fs::write(base.join("in/ok.txt"), "an ordinary note\n").unwrap();
    let run = "/api/v4/transfer/connectors/drop/run";
    let (st, first) = env.call("admin", "POST", run, json!({})).await;
    assert_eq!(st, StatusCode::OK, "{first}");
    assert_eq!(first["released"], 1, "{first}");

    let path = "/api/v4/transfer/policy";
    let (_, policies) = env.call("admin", "GET", path, Value::Null).await;
    let mut all = policies["items"].as_array().unwrap().iter();
    let policy = all.find(|policy| policy["name"] == "one-way-low-to-high");
    let mut policy = policy.unwrap().clone();
    policy["require_human_approval_low_to_high"] = json!(true);
    let path = "/api/v4/transfer/policy/one-way-low-to-high";
    let (st, r) = env.call("admin", "PUT", path, policy).await;
    assert_eq!(st, StatusCode::OK, "{r}");
    std::fs::write(base.join("in/held.txt"), "a note for a reviewer\n").unwrap();
    let (st, run) = env.call("admin", "POST", run, json!({})).await;
    assert_eq!(st, StatusCode::OK, "{run}");
    assert_eq!(run["quarantined"], 1, "{run}");
    let (_, list) = env
        .call(
            "admin",
            "GET",
            "/api/v4/transfer/quarantine?status=approved_released",
            Value::Null,
        )
        .await;
    assert!(list.to_string().contains("ok.txt"), "{list}");

    let held = run["results"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|r| r["quarantine_id"].as_str())
        .unwrap();
    let before = std::fs::read_dir(base.join("out")).unwrap().count();
    let (st, r) = env
        .call(
            "carol",
            "POST",
            &format!("/api/v4/transfer/quarantine/{held}/review"),
            json!({ "action": "approve", "justification": "read it" }),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{r}");
    let after = std::fs::read_dir(base.join("out")).unwrap().count();
    assert_eq!(after, before + 1, "approved file was never delivered");
}

#[tokio::test]
async fn diode_ingest_is_retryable_scanned_and_keeps_the_payload() {
    let env = env();
    let r = env.submit("d.txt", b"diode note\n", json!({})).await;
    assert_eq!(r["released"], true, "{r}");
    let (st, pkg) = env
        .call(
            "admin",
            "POST",
            "/api/v4/diode/package",
            json!({ "channel_id": "tx", "transfer_id": r["transfer"]["id"] }),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{pkg}");
    let ingest = |extra: Value| {
        let mut body = json!({
            "channel_id": "rx", "trusted_public_key_pem": env.signing_pem,
            "bundle_base64": pkg["bundle_base64"],
        });
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        body
    };
    let uri = "/api/v4/diode/ingest";
    let (st, _) = env
        .call("admin", "POST", uri, ingest(json!({ "policy": "typo" })))
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _) = env
        .call(
            "admin",
            "POST",
            uri,
            ingest(json!({ "expected_sender_channel": "other" })),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    // Neither mistake used up the sequence number.
    let (st, got) = env.call("admin", "POST", uri, ingest(json!({}))).await;
    assert_eq!(st, StatusCode::OK, "{got}");
    assert_eq!(got["accepted"], true, "{got}");
    let id = got["local_transfer_id"].as_str().unwrap();
    let (st, _) = env
        .call(
            "admin",
            "GET",
            &format!("/api/v4/transfer/quarantine/{id}/download"),
            Value::Null,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn accounts_keys_and_scanner_settings_resist_accidental_and_hostile_changes() {
    let env = env();
    let (st, _) = env
        .call(
            "admin",
            "POST",
            "/api/v4/user/admin",
            json!({ "is_admin": false }),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT, "last administrator was removed");

    let (st, _) = env
        .call(
            "admin",
            "PUT",
            "/api/v4/service/YaraScanner",
            json!({ "accepts": "(" }),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let key_uri = "/api/v4/auth/apikey";
    env.call(
        "admin",
        "POST",
        key_uri,
        json!({ "name": "prod", "acl": ["R", "W", "E"] }),
    )
    .await;
    let (_, low) = env
        .call(
            "admin",
            "POST",
            key_uri,
            json!({ "name": "low", "acl": ["R", "W"] }),
        )
        .await;
    let (st, _) = env
        .send(
            "POST",
            key_uri,
            header::AUTHORIZATION,
            format!("Bearer {}", low["apikey"].as_str().unwrap()),
            json!({ "name": "prod", "acl": ["R"] }),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT);

    let (_, seen) = env
        .call("alice", "GET", "/api/v4/av/health", Value::Null)
        .await;
    assert!(
        seen["engines"].is_array() && seen.get("clamav").is_none(),
        "{seen}"
    );
}

#[tokio::test]
async fn concurrent_alert_edits_are_all_kept() {
    let env = env();
    let (st, r) = env
        .call(
            "alice",
            "POST",
            "/api/v4/ingest",
            json!({
                "name": "e.txt", "content_base64": STANDARD.encode(eicar()),
                "classification": "TLP:CLEAR", "persist": "always",
            }),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{r}");
    let id = r["submission_id"].as_str().unwrap().to_string();
    let edits = (0..24).map(|i| {
        let (env, id) = (&env, &id);
        async move {
            let body = json!({ "labels": [format!("label-{i}")] });
            let uri = format!("/api/v4/alert/label/{id}");
            env.call("alice", "POST", &uri, body).await.0
        }
    });
    for st in futures::future::join_all(edits).await {
        assert_eq!(st, StatusCode::OK);
    }
    let alert = env.engine.db().get_alert(&id).unwrap().unwrap();
    let kept = alert
        .labels
        .iter()
        .filter(|l| l.starts_with("label-"))
        .count();
    assert_eq!(kept, 24);
}

/// Both import routes must store a marking in the active scheme, and never below what was sent.
#[tokio::test]
async fn imported_intel_is_stored_at_the_senders_level_or_higher() {
    let dir = tempdir().unwrap();
    let markings = ClassificationEngine::new(gantry_markings::au_pspf_ism_config()).unwrap();
    let storage = Storage::open(dir.path(), markings).unwrap();
    let engine = GantryEngine::new(storage, EngineConfig::default());
    engine.bootstrap().unwrap();
    engine
        .db()
        .seed_default_admin("Review-Pass-2026!", "TOP SECRET")
        .unwrap();
    let state = AppState::new(engine.clone(), false, None, 500).with_runtime_flags(false, false);
    let env = Env {
        app: build_router(state),
        engine,
        signing_pem: String::new(),
        dir,
    };
    let custom = "marking-definition--00000000-0000-4000-8000-000000000009";
    for (n, (name, want)) in [
        ("TLP:GREEN", "OFFICIAL: SENSITIVE"),
        ("OFFICIAL: Sensitive", "OFFICIAL: SENSITIVE"),
        ("TLP:AMBER", "PROTECTED"),
        ("COSMIC EYES", "SECRET"),
    ]
    .into_iter()
    .enumerate()
    {
        let ip = format!("198.51.100.{}", n + 1);
        let bundle = json!({ "type": "bundle", "objects": [
            { "type": "marking-definition", "id": custom, "name": name },
            { "type": "ipv4-addr", "id": "ipv4-addr--1", "value": ip,
              "object_marking_refs": [custom] },
        ]});
        let (st, r) = env
            .call(
                "admin",
                "POST",
                "/api/v4/feeds/import",
                json!({ "kind": "stix2", "source": "t", "data": bundle.to_string() }),
            )
            .await;
        assert_eq!(st, StatusCode::OK, "{r}");
        assert_eq!(r["imported"], 1, "{r}");
        let entry = env
            .engine
            .db()
            .find_badlist_by_tag("network.static.ip", &ip)
            .unwrap()
            .unwrap();
        assert_eq!(entry.classification, want, "{name}");
        assert_eq!(entry.sources[0].classification, want, "{name}");
    }
}

/// Behind a load balancer every request comes from the same address. Without help, one person
/// guessing passwords would lock everybody out.
#[tokio::test]
async fn password_guessing_through_a_proxy_only_locks_out_the_one_guessing() {
    use std::net::SocketAddr;

    use axum::extract::ConnectInfo;
    use gantry_server::TrustedProxies;

    let dir = tempfile::tempdir().unwrap();
    let storage =
        gantry_store::Storage::open(dir.path(), gantry_markings::ClassificationEngine::default())
            .unwrap();
    let engine = gantry_core::GantryEngine::with_defaults(storage);
    engine.bootstrap().unwrap();
    engine
        .db()
        .seed_default_admin("right-password", "TLP:RED")
        .unwrap();
    let state = gantry_server::AppState::new(engine.clone(), false, None, 500)
        .with_trusted_proxies(TrustedProxies::parse("10.0.0.0/8").unwrap());
    let app = gantry_server::build_router(state);
    let log_in = |from: &'static str, user: String, password: &'static str| {
        let mut request = axum::http::Request::builder()
            .method("POST")
            .uri("/api/v4/auth/login")
            .header("content-type", "application/json")
            .header("x-forwarded-for", from)
            .body(axum::body::Body::from(
                serde_json::json!({ "user": user, "password": password }).to_string(),
            ))
            .unwrap();
        let proxy: SocketAddr = "10.0.0.7:5000".parse().unwrap();
        request.extensions_mut().insert(ConnectInfo(proxy));
        let app = app.clone();
        async move {
            tower::ServiceExt::oneshot(app, request)
                .await
                .unwrap()
                .status()
        }
    };

    for n in 0..61 {
        // It claims to be somewhere else each time, but the proxy adds where it really is.
        let status = log_in("198.51.100.99, 203.0.113.5", format!("guess{n}"), "wrong").await;
        assert_eq!(status, 401);
    }
    let blocked = log_in("203.0.113.5", "admin".to_string(), "right-password").await;
    assert_eq!(blocked, 401, "the address has used up its attempts");
    let other = log_in("203.0.113.6", "admin".to_string(), "right-password").await;
    assert_eq!(other, 200, "nobody else is affected");

    let (log, _) = engine
        .db()
        .list_audit_logs(1, 0, Some("auth.login"))
        .unwrap();
    assert_eq!(log[0].detail["client_ip"], "203.0.113.6");
}
