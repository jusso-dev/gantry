//! The MCP server keeps to the protocol, so that any client can use it.

#[path = "support/server.rs"]
mod server;

use axum::body::{to_bytes, Body};
use axum::http::Request;
use serde_json::{json, Value};
use server::Server;
use tower::ServiceExt;

/// Send `body` with `MCP-Protocol-Version: version`, and return the status and the answer.
async fn ask(server: &Server, who: &str, version: Option<&str>, body: &str) -> (u16, Value) {
    let mut request = Request::builder()
        .method("POST")
        .uri("/api/v4/mcp")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("cookie", who);
    if let Some(version) = version {
        request = request.header("mcp-protocol-version", version);
    }
    let request = request.body(Body::from(body.to_string())).unwrap();
    let response = server.app.clone().oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    let is_empty = bytes.is_empty();
    let answer = serde_json::from_slice(&bytes);
    (status, answer.unwrap_or_else(|_| json!(is_empty)))
}

#[tokio::test]
async fn a_client_and_the_server_agree_on_a_version() {
    let server = Server::new();
    let jo = server.person("jo", false);
    for (asked, spoken) in [
        ("2025-06-18", "2025-06-18"),
        ("2025-11-25", "2025-06-18"),
        ("2024-11-05", "2024-11-05"),
        // That one has batches.
        ("2025-03-26", "2024-11-05"),
    ] {
        let hello = json!({
            "jsonrpc": "2.0", "id": 0, "method": "initialize",
            "params": { "protocolVersion": asked, "capabilities": {}, "clientInfo": {} },
        })
        .to_string();
        // Whether or not a client already names its version in the header.
        for header in [None, Some(asked)] {
            let (status, reply) = ask(&server, &jo, header, &hello).await;
            assert_eq!((status, &reply["id"]), (200, &json!(0)), "{asked}");
            assert_eq!(reply["result"]["protocolVersion"], spoken, "{asked}");
        }
        let ping = r#"{"jsonrpc":"2.0","id":"a","method":"ping"}"#;
        let (status, reply) = ask(&server, &jo, Some(spoken), ping).await;
        let expected = json!({ "jsonrpc": "2.0", "id": "a", "result": {} });
        assert_eq!((status, reply), (200, expected));
    }
    let ping = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    assert_eq!(ask(&server, &jo, Some("1999-01-01"), ping).await.0, 400);
}

#[tokio::test]
async fn notifications_get_no_answer_and_nonsense_gets_an_error() {
    let server = Server::new();
    let jo = server.person("jo", false);
    for name in ["initialized", "cancelled", "progress"] {
        let note = format!(r#"{{"jsonrpc":"2.0","method":"notifications/{name}","params":{{}}}}"#);
        assert_eq!(
            ask(&server, &jo, None, &note).await,
            (202, json!(true)),
            "{name}"
        );
    }
    for (body, code) in [
        ("{", -32700),
        (r#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#, -32600),
        (r#"["2.0", 1, "ping"]"#, -32600),
        (r#"{"jsonrpc":"2.0","id":1}"#, -32600),
        (r#"{"jsonrpc":"2.0","id":{},"method":"ping"}"#, -32600),
    ] {
        let (status, reply) = ask(&server, &jo, None, body).await;
        assert_eq!(
            (status, &reply["error"]["code"]),
            (400, &json!(code)),
            "{body}"
        );
    }
    // There is no stream to listen to.
    let (status, _) = server.call(&jo, "get", "/api/v4/mcp", &Value::Null).await;
    assert_eq!(status, 405);
}

#[tokio::test]
async fn people_are_offered_the_tools_that_they_may_use() {
    let server = Server::new();
    let list = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
    for (name, is_admin, count) in [("jo", false, 21), ("boss", true, 24)] {
        let who = server.person(name, is_admin);
        let (_, reply) = ask(&server, &who, None, list).await;
        let tools = reply["result"]["tools"].as_array().unwrap().clone();
        assert_eq!(tools.len(), count, "{name}");
        let hint = |tool: &str, hint: &str| {
            let tool = tools.iter().find(|t| t["name"] == tool);
            tool.map(|t| t["annotations"][hint].clone())
        };
        assert_eq!(hint("list_sinks", "readOnlyHint").is_some(), is_admin);
        assert_eq!(hint("get_file_info", "readOnlyHint"), Some(json!(true)));
        assert_eq!(hint("triage_alert", "readOnlyHint"), Some(json!(false)));
        assert_eq!(hint("triage_alert", "destructiveHint"), Some(json!(true)));
    }
}

#[tokio::test]
async fn an_argument_that_a_tool_does_not_have_is_an_error() {
    let server = Server::new();
    let who = server.person("boss", true);
    for (tool, arguments, named) in [
        (
            "submit_content",
            json!({ "content": "a", "clasification": "TLP:RED" }),
            "`clasification`",
        ),
        ("search_submissions", json!({ "rows": "5" }), "`rows`"),
        ("list_services", json!({ "all": true }), "`all`"),
        ("list_services", json!([]), "`arguments`"),
    ] {
        let call = json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": tool, "arguments": arguments },
        });
        let (_, reply) = ask(&server, &who, None, &call.to_string()).await;
        assert_eq!(reply["result"]["isError"], json!(true), "{reply}");
        let text = reply["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains(named), "{text}");
    }
    let call = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": "search_submissions", "arguments": { "rows": 5, "sort": null } },
    });
    let (_, reply) = ask(&server, &who, None, &call.to_string()).await;
    assert_eq!(reply["result"]["isError"], json!(false), "{reply}");
}
