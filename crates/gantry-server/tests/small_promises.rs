//! Things that a caller of the API relies on without thinking about them.

#[path = "support/server.rs"]
mod server;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request};
use serde_json::{json, Value};
use server::Server;
use tower::ServiceExt;

fn reply(text: &str) -> Value {
    serde_json::from_str::<Value>(text).unwrap()["api_response"].clone()
}

/// A marking that somebody forgot must not make their file visible to everybody.
#[tokio::test]
async fn a_file_without_a_marking_gets_the_default_of_whoever_sent_it() {
    let server = Server::new();
    let boss = server.person("boss", true);
    let file = json!({ "filename": "a.txt", "content": "hello", "persist": "always" });
    let (status, text) = server.call(&boss, "post", "/api/v4/ingest", &file).await;
    assert_eq!(status, 200, "{text}");
    assert_eq!(reply(&text)["classification"], "TLP:RED");
    // Transfers and the Gatekeeper call it `filename`, so that has to work here too.
    assert_eq!(reply(&text)["file"]["name"], "a.txt");
    let snippet = json!({ "content": "aGVsbG8=", "name": "a.txt" });
    let (status, text) = server.call(&boss, "post", "/api/v4/submit", &snippet).await;
    assert_eq!(status, 200, "{text}");
    assert_eq!(reply(&text)["classification"], "TLP:RED");

    // Else a transfer to a lower system would pass for one between equals, and need no approval.
    let transfer = json!({
        "filename": "a.txt", "content": "hello", "policy": "bidirectional-controlled",
        "target_classification": "TLP:CLEAR",
    });
    let (status, text) = server
        .call(&boss, "post", "/api/v4/transfer/submit", &transfer)
        .await;
    assert_eq!(status, 200, "{text}");
    assert!(text.contains(r#""direction":"high_to_low""#), "{text}");
    assert!(!text.contains(r#""status":"approved_released""#), "{text}");

    // Their clearance was lowered since: their old default must not refuse everything they send.
    let mut user = server.engine.db().get_user("boss").unwrap().unwrap();
    user.classification = "TLP:GREEN".to_string();
    server.engine.db().put_user(&user).unwrap();
    for path in ["/api/v4/ingest", "/api/v4/submit"] {
        let body = if path.ends_with("submit") {
            &snippet
        } else {
            &file
        };
        let (status, text) = server.call(&boss, "post", path, body).await;
        assert_eq!(status, 200, "{path}: {text}");
        assert_eq!(reply(&text)["classification"], "TLP:GREEN", "{path}");
    }
}

#[tokio::test]
async fn a_file_that_is_too_large_is_reported_as_that() {
    let server = Server::new();
    let boss = server.person("boss", true);
    let part = "Content-Disposition: form-data; name=\"file\"; filename=\"a.bin\"";
    let mut form = format!("--x\r\n{part}\r\n\r\n").into_bytes();
    form.resize(form.len() + 101 * 1024 * 1024, b'a');
    form.extend_from_slice(b"\r\n--x--\r\n");
    let form = axum::body::Bytes::from(form);
    for path in [
        "/api/v4/submit",
        "/api/v4/ingest",
        "/api/v4/cdr/protect",
        "/api/v4/gatekeeper/evaluate",
        "/api/v4/transfer/submit",
    ] {
        let request = Request::builder()
            .method("POST")
            .uri(path)
            .header(header::CONTENT_TYPE, "multipart/form-data; boundary=x")
            .header(header::COOKIE, &boss)
            .body(Body::from(form.clone()))
            .unwrap();
        let response = server.app.clone().oneshot(request).await.unwrap();
        let status = response.status().as_u16();
        let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        assert_eq!(status, 413, "{path}: {}", String::from_utf8_lossy(&body));
    }
}

#[tokio::test]
async fn an_unknown_profile_is_reported_before_the_file_is_scanned() {
    let server = Server::new();
    let boss = server.person("boss", true);
    let file = json!({
        "filename": "a.txt", "content": "hello", "persist": "always", "profile": "defualt",
    });
    let (status, text) = server.call(&boss, "post", "/api/v4/ingest", &file).await;
    assert_eq!(status, 404, "{text}");
    assert_eq!(server.engine.db().system_counts().unwrap().submissions, 0);
}

/// A hash with a typo matches nothing, and nobody would notice.
#[tokio::test]
async fn a_hash_that_cannot_be_right_is_refused() {
    let server = Server::new();
    let boss = server.person("boss", true);
    for list in ["badlist", "safelist"] {
        let path = format!("/api/v4/{list}");
        for hashes in [
            json!({ "sha256": "a".repeat(63) }),
            json!({ "sha256": "g".repeat(64) }),
            json!({ "md5": "a".repeat(40) }),
            json!({ "sha1": "a".repeat(32) }),
        ] {
            let entry = json!({ "type": "file", "hashes": hashes });
            let (status, text) = server.call(&boss, "post", &path, &entry).await;
            assert_eq!(status, 400, "{hashes}: {text}");
        }
        let entry =
            json!({ "type": "file", "hashes": { "sha256": format!(" {}\n", "AB".repeat(32)) } });
        let (status, text) = server.call(&boss, "post", &path, &entry).await;
        assert_eq!(status, 200, "{text}");
        let id = reply(&text)["id"].as_str().unwrap().to_string();
        let (_, text) = server
            .call(&boss, "get", &format!("{path}/{id}"), &Value::Null)
            .await;
        assert_eq!(reply(&text)["hashes"]["sha256"], "ab".repeat(32));
    }
}

#[tokio::test]
async fn deleting_a_built_in_policy_brings_back_how_it_was_shipped() {
    let server = Server::new();
    let boss = server.person("boss", true);
    let call = async |method: &str, path: &str, body: &Value| -> (u16, String) {
        server.call(&boss, method, path, body).await
    };
    for (path, field, changed) in [
        ("/api/v4/transfer/policy", "description", json!("Changed")),
        ("/api/v4/dlp/policy", "description", json!("Changed")),
        ("/api/v4/gatekeeper/profile", "max_threat_score", json!(7)),
    ] {
        let (_, text) = call("get", path, &Value::Null).await;
        let shipped = reply(&text)["items"][0].clone();
        let one = format!("{path}/{}", shipped["name"].as_str().unwrap());
        let mut other = shipped.clone();
        other[field] = changed.clone();
        let (status, text) = call("put", &one, &other).await;
        assert_eq!(status, 200, "{text}");
        let (_, text) = call("get", path, &Value::Null).await;
        assert_eq!(reply(&text)["items"][0][field], changed);

        let (status, text) = call("delete", &one, &Value::Null).await;
        assert_eq!(status, 200, "{text}");
        assert_eq!(reply(&text)["reset"], true);
        let (_, text) = call("get", path, &Value::Null).await;
        assert_eq!(reply(&text)["items"][0][field], shipped[field]);
    }
    // It is there for transfers, not only in the list.
    let transfer = json!({
        "filename": "a.txt", "content": "hello", "policy": "one-way-low-to-high",
        "classification": "TLP:CLEAR", "target_classification": "TLP:CLEAR",
    });
    let (status, text) = call("post", "/api/v4/transfer/submit", &transfer).await;
    assert_eq!(status, 200, "{text}");
    for path in [
        "/api/v4/transfer/policy/none",
        "/api/v4/dlp/policy/none",
        "/api/v4/gatekeeper/profile/none",
    ] {
        let (status, text) = call("delete", path, &Value::Null).await;
        assert_eq!(status, 404, "{path}: {text}");
    }
    let (log, _) = server.engine.db().list_audit_logs(50, 0, None).unwrap();
    assert!(log.iter().all(|e| e.target != "none"), "{log:?}");
}

#[tokio::test]
async fn labels_of_a_workflow_have_the_limits_of_other_labels() {
    let server = Server::new();
    let boss = server.person("boss", true);
    let workflow = |labels: Value| json!({ "name": "w", "query": "*", "labels": labels });
    for labels in [json!(["a".repeat(129)]), json!(vec!["a"; 51])] {
        let (status, text) = server
            .call(&boss, "post", "/api/v4/workflow", &workflow(labels))
            .await;
        assert_eq!(status, 400, "{text}");
    }
    let labels = json!([" phishing ", "phishing", ""]);
    let (status, text) = server
        .call(&boss, "post", "/api/v4/workflow", &workflow(labels))
        .await;
    assert_eq!(status, 200, "{text}");
    let stored = server.engine.db().list_enabled_workflows().unwrap();
    assert_eq!(stored[0].labels, ["phishing"]);
}

#[tokio::test]
async fn the_mail_gateway_shows_what_it_does() {
    use std::sync::{atomic::Ordering, Arc};
    let dir = tempfile::tempdir().unwrap();
    let storage = gantry_store::Storage::open(dir.path(), Default::default()).unwrap();
    let engine = gantry_core::GantryEngine::new(storage, Default::default());
    engine.bootstrap().unwrap();
    let metrics = Arc::new(gantry_server::SmtpGatewayMetrics::new());
    metrics.messages_forwarded.store(5, Ordering::Relaxed);
    metrics.messages_sanitised.store(2, Ordering::Relaxed);
    let state = gantry_server::AppState::new(engine, true, None, 500);
    let quiet = gantry_server::build_router(state.clone());
    let state = state.with_smtp_gateway(
        "0.0.0.0:2525".to_string(),
        gantry_server::SmtpGatewayConfig {
            upstream: Some(gantry_core::MailServer::plain("mail:25")),
            ..Default::default()
        },
        metrics,
    );
    let app = gantry_server::build_router(state);
    let get = async |app: &axum::Router, path: &str| {
        let request = Request::builder().uri(path).body(Body::empty()).unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        String::from_utf8(body.to_vec()).unwrap()
    };
    let status = reply(&get(&app, "/api/v4/system/smtp").await);
    assert_eq!(status["messages_forwarded"], 5);
    assert_eq!(status["upstream"], "mail:25");
    assert_eq!(
        (&status["tls"], &status["upstream_tls"]),
        (&"off".into(), &false.into())
    );
    let shown = get(&app, "/metrics").await;
    assert!(
        shown.contains("gantry_smtp_messages_total{result=\"unchanged\"} 3"),
        "{shown}"
    );
    assert!(shown.contains("gantry_smtp_messages_total{result=\"sanitised\"} 2"));
    assert!(!get(&quiet, "/metrics").await.contains("gantry_smtp"));
    assert_eq!(
        reply(&get(&quiet, "/api/v4/system/smtp").await)["enabled"],
        false
    );
}

/// A policy that cannot do what it says is refused, and small mistakes are tidied up.
#[tokio::test]
async fn a_transfer_policy_is_checked_when_it_is_saved() {
    let server = Server::new();
    let boss = server.person("boss", true);
    let path = "/api/v4/transfer/policy/ours";
    let base = json!({
        "name": "ours",
        "mip_label_map": { "Board only": "tlp:amber" },
        "dirty_words": ["Project Wattle", " ", "Project Wattle"],
        "decryption_passwords": ["", " with spaces "],
    });
    let (status, reply) = server.call(&boss, "put", path, &base).await;
    assert_eq!(status, 200, "{reply}");
    let saved = self::reply(&reply);
    assert_eq!(saved["mip_label_map"]["Board only"], "TLP:AMBER");
    assert_eq!(saved["dirty_words"], json!(["Project Wattle"]));
    assert_eq!(saved["decryption_passwords"], json!([" with spaces "]));
    for (field, wrong) in [
        ("mip_label_map", json!({ "Board only": "AMBRE" })),
        ("mip_label_map", json!({ " ": "TLP:RED" })),
        ("rms_encrypted_policy", json!("blokc")),
        ("max_target_classification", json!("AMBRE")),
    ] {
        let mut policy = base.clone();
        policy[field] = wrong;
        let (status, reply) = server.call(&boss, "put", path, &policy).await;
        assert_eq!(status, 400, "{field}: {reply}");
    }
}

/// A rule that finds nothing must not look like one that protects something.
#[tokio::test]
async fn a_dlp_rule_that_cannot_work_is_refused_and_never_skipped() {
    let server = Server::new();
    let boss = server.person("boss", true);
    let policy = |pattern: &str, count: usize| {
        let rule = |n: usize| {
            json!({ "id": format!("R{n}"), "name": format!("Docket {n}"), "pattern": pattern,
                    "category": "custom", "severity": "high", "action": "block" })
        };
        let rules: Vec<_> = (0..count).map(rule).collect();
        json!({ "name": "ours", "custom_rules": rules })
    };
    let path = "/api/v4/dlp/policy/ours";
    for (pattern, count, why) in [
        ("CAB-(", 1, "unclosed group"),
        ("(a{1000}){1000}", 1, "too complicated"),
        ("", 1, "has no pattern"),
        ("CAB-[0-9]+", 65, "only the first 64"),
    ] {
        let body = policy(pattern, count);
        let (status, reply) = server.call(&boss, "put", path, &body).await;
        assert!(status == 400 && reply.contains(why), "{pattern}: {reply}");
    }
    let body = policy("CAB-[0-9]+", 64);
    let (status, reply) = server.call(&boss, "put", path, &body).await;
    assert_eq!(status, 200, "{reply}");

    // One that was stored by an older version stops files instead of letting them through.
    let db = server.engine.db();
    db.put_dlp_policy_json("ours", false, &policy("CAB-(", 1))
        .unwrap();
    let mut profile = db.get_gatekeeper_profile("default").unwrap().unwrap();
    profile.dlp_policy_name = "ours".to_string();
    db.put_gatekeeper_profile(&profile).unwrap();
    let transfer = json!({ "file_name": "a.txt", "content": "CAB-1", "profile": "default" });
    let (status, reply) = server
        .call(&boss, "post", "/api/v4/transfer/submit", &transfer)
        .await;
    assert!(
        status == 409 && reply.contains("Docket 0"),
        "{status} {reply}"
    );
}
