//! A setting that Gantry does not know is an error, wherever it is sent. Somebody who writes
//! `clasification=SECRET` must not have their file kept as an unclassified one.

#[path = "support/server.rs"]
mod support;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request};
use serde_json::{json, Value};
use support::Server;
use tower::ServiceExt;

fn reply(text: &str) -> Value {
    serde_json::from_str::<Value>(text).unwrap()["api_response"].clone()
}

/// What `curl -F name=value` sends. A part is a file if it has a file name.
async fn send_form(
    server: &Server,
    who: &str,
    path: &str,
    parts: &[(&str, Option<&str>, &str)],
) -> (u16, String) {
    let mut body = String::new();
    for (name, file_name, value) in parts {
        let file_name = file_name
            .map(|n| format!("; filename=\"{n}\""))
            .unwrap_or_default();
        body.push_str(&format!(
            "--edge\r\nContent-Disposition: form-data; name=\"{name}\"{file_name}\r\n\r\n{value}\r\n"
        ));
    }
    body.push_str("--edge--\r\n");
    let request = Request::post(path)
        .header(header::CONTENT_TYPE, "multipart/form-data; boundary=edge")
        .header(header::COOKIE, who)
        .body(Body::from(body))
        .unwrap();
    let response = server.app.clone().oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let body = to_bytes(response.into_body(), 32 << 20).await.unwrap();
    (status, String::from_utf8_lossy(&body).into_owned())
}

const UPLOADS: [&str; 6] = [
    "/api/v4/submit",
    "/api/v4/ingest",
    "/api/v4/transfer/submit",
    "/api/v4/gatekeeper/evaluate",
    "/api/v4/dlp/scan",
    "/api/v4/cdr/protect",
];

#[tokio::test]
async fn the_marking_counts_wherever_it_is_sent() {
    let server = Server::new();
    let who = server.person("boss", true);
    let file = ("file", Some("a.txt"), "Some text");

    let field = [file, ("classification", None, "TLP:AMBER")];
    let nested = [
        file,
        (
            "json",
            None,
            r#"{"params": {"classification": "TLP:AMBER"}}"#,
        ),
    ];
    for (path, form) in [
        ("/api/v4/submit", &field[..]),
        ("/api/v4/submit", &nested[..]),
        ("/api/v4/submit?classification=TLP:AMBER", &field[..1]),
        ("/api/v4/ingest?persist=always", &field[..]),
        (
            "/api/v4/ingest?persist=always&classification=TLP:AMBER",
            &field[..1],
        ),
    ] {
        let (status, text) = send_form(&server, &who, path, form).await;
        assert_eq!(status, 200, "{path}: {text}");
        assert!(text.contains("TLP:AMBER"), "{path}: {text}");
    }

    let two_markings = [file, ("classification", None, "TLP:CLEAR")];
    let path = "/api/v4/submit?classification=TLP:AMBER";
    let (status, text) = send_form(&server, &who, path, &two_markings).await;
    assert_eq!(status, 400, "{text}");
    assert!(text.contains("given twice"), "{text}");
}

#[tokio::test]
async fn a_misspelt_setting_is_refused() {
    let server = Server::new();
    let who = server.person("boss", true);
    let file = ("file", Some("a.txt"), "Some text");
    for path in UPLOADS {
        let (status, text) = send_form(&server, &who, path, &[file]).await;
        assert_eq!(status, 200, "{path}: {text}");

        let misspelt = ("clasification", None, "TLP:RED");
        let form = send_form(&server, &who, path, &[file, misspelt]).await;
        let address = format!("{path}?clasification=TLP:RED");
        let address = send_form(&server, &who, &address, &[file]).await;
        for (status, text) in [form, address] {
            assert_eq!(status, 400, "{path}: {text}");
            assert!(text.contains("`clasification`"), "{path}: {text}");
        }

        // The second file was left out before, and nobody was told.
        if path != "/api/v4/submit" {
            let (status, text) = send_form(&server, &who, path, &[file, file]).await;
            assert_eq!(status, 400, "{path}: {text}");
        }
    }

    let form = [file, ("urgent", None, "maybe")];
    let (status, text) = send_form(&server, &who, "/api/v4/transfer/submit", &form).await;
    assert_eq!(status, 400, "{text}");
    assert!(text.contains("`urgent`"), "{text}");

    for (method, path, body) in [
        (
            "put",
            "/api/v4/transfer/policy/partner",
            json!({ "allow_high_to_low": true, "min_approvals": 3 }),
        ),
        (
            "put",
            "/api/v4/gatekeeper/profile/partner",
            json!({ "dlp_polcy_name": "strict" }),
        ),
        (
            "put",
            "/api/v4/cdr/policy/partner",
            json!({ "ooxml": { "macro": "disallow" } }),
        ),
        ("get", "/api/v4/submission?querry=max_score:1", json!(null)),
        (
            "get",
            "/api/v4/system/audit/export?form=2026-01-01",
            json!(null),
        ),
    ] {
        let (status, text) = server.call(&who, method, path, &body).await;
        assert_eq!(status, 400, "{path}: {text}");
        assert!(
            text.contains("There is no setting called"),
            "{path}: {text}"
        );
    }
}

/// Programs read something, change it, and send all of it back.
#[tokio::test]
async fn what_was_read_can_be_saved() {
    let server = Server::new();
    let who = server.person("boss", true);
    server.person("someone", false);
    for (path, body) in [
        (
            "/api/v4/workflow",
            json!({ "name": "w", "query": "sid:a", "status": "ASSESS" }),
        ),
        (
            "/api/v4/signature",
            json!({ "name": "r", "type": "yara", "source": "local", "data": "rule r { condition: false }" }),
        ),
        (
            "/api/v4/badlist",
            json!({ "type": "file", "hashes": { "sha256": "a".repeat(64) } }),
        ),
        (
            "/api/v4/safelist",
            json!({ "type": "file", "hashes": { "sha256": "b".repeat(64) } }),
        ),
        (
            "/api/v4/intel/tip",
            json!({ "id": "t", "name": "t", "kind": "taxii2", "url": "https://taxii.example.com/api", "collection_id": "c" }),
        ),
    ] {
        let (status, text) = server.call(&who, "post", path, &body).await;
        assert_eq!(status, 200, "{path}: {text}");
    }
    for (path, body) in [
        (
            "/api/v4/transfer/connectors/c",
            json!({ "id": "c", "name": "c", "kind": "watched_folder", "enabled": false,
                "watch_subdir": "in", "output_subdir": "out", "quarantine_subdir": "held" }),
        ),
        (
            "/api/v4/auth/sso/providers/p",
            json!({
                "id": "p", "name": "p", "kind": "oidc", "enabled": false,
                "issuer_url": "https://id.example.com", "client_id": "c",
            }),
        ),
    ] {
        let (status, text) = server.call(&who, "put", path, &body).await;
        assert_eq!(status, 200, "{path}: {text}");
    }

    let mut refused = Vec::new();
    for (list, id, save) in [
        ("/api/v4/cdr/policy", "name", "put /api/v4/cdr/policy/{}"),
        (
            "/api/v4/gatekeeper/profile",
            "name",
            "put /api/v4/gatekeeper/profile/{}",
        ),
        ("/api/v4/dlp/policy", "name", "put /api/v4/dlp/policy/{}"),
        (
            "/api/v4/transfer/policy",
            "name",
            "put /api/v4/transfer/policy/{}",
        ),
        (
            "/api/v4/transfer/connectors",
            "id",
            "put /api/v4/transfer/connectors/{}",
        ),
        (
            "/api/v4/auth/sso/providers",
            "id",
            "put /api/v4/auth/sso/providers/{}",
        ),
        ("/api/v4/service/all", "name", "put /api/v4/service/{}"),
        ("/api/v4/signature", "id", "put /api/v4/signature/{}"),
        ("/api/v4/workflow", "workflow_id", "put /api/v4/workflow/{}"),
        ("/api/v4/badlist", "id", "post /api/v4/badlist"),
        ("/api/v4/safelist", "id", "post /api/v4/safelist"),
        ("/api/v4/user/list", "username", "post /api/v4/user/{}"),
        ("/api/v4/intel/tip", "id", "post /api/v4/intel/tip"),
    ] {
        let (status, text) = server.call(&who, "get", list, &json!(null)).await;
        assert_eq!(status, 200, "{list}: {text}");
        let all = reply(&text);
        let items = all.as_array().or_else(|| all["items"].as_array());
        let item = items
            .and_then(|i| i.last())
            .unwrap_or_else(|| panic!("{list}: {text}"));
        let id = item[id]
            .as_str()
            .unwrap_or_else(|| panic!("{list}: {item}"));
        let (method, path) = save.split_once(' ').unwrap();
        let path = path.replace("{}", &id.replace(' ', "%20"));
        let (status, text) = server.call(&who, method, &path, item).await;
        if status != 200 {
            refused.push(format!("{path}: {status} {text}\n    {item}"));
        }
    }
    assert!(refused.is_empty(), "{}", refused.join("\n"));
}
