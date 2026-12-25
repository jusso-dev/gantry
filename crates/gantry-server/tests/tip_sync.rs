//! Everything that a threat intelligence platform has is fetched, however many pages it takes, and
//! what it takes back goes from the badlist.

#[path = "support/server.rs"]
mod server;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::Query;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::any;
use axum::{Json, Router};
use gantry_server::tip_sync::sync_due;
use serde_json::{json, Value};
use server::Server;
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;

fn sha256(n: usize) -> String {
    hex::encode(Sha256::digest(format!("sample {n}")))
}

fn indicator(n: usize) -> Value {
    json!({ "type": "indicator", "id": format!("indicator--{n}"), "name": format!("Sample {n}"),
            "pattern_type": "stix", "pattern": format!("[file:hashes.'SHA-256' = '{}']", sha256(n)) })
}

/// Pages in reply to what is asked, and the questions.
type Asked = Arc<Mutex<Vec<(HashMap<String, String>, Value)>>>;

async fn platform(
    answer: impl Fn(&HashMap<String, String>, &Value) -> Result<Value, StatusCode>
        + Clone
        + Send
        + Sync
        + 'static,
) -> (String, Asked) {
    let asked = Asked::default();
    let kept = asked.clone();
    let app = Router::new().fallback(any(
        move |Query(query): Query<HashMap<String, String>>, body: Bytes| async move {
            let body = serde_json::from_slice(&body).unwrap_or_default();
            kept.lock().unwrap().push((query.clone(), body));
            let (_, body) = kept.lock().unwrap().last().unwrap().clone();
            match answer(&query, &body) {
                Ok(page) => Json(page).into_response(),
                Err(status) => status.into_response(),
            }
        },
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, asked)
}

async fn connect(server: &Server, who: &str, kind: &str, url: &str, minutes: u32) {
    let body = json!({
        "id": "ours", "name": "Ours", "kind": kind, "url": url, "collection_id": "c",
        "api_token": "key", "sync_interval_minutes": minutes,
    });
    let (status, reply) = server.call(who, "post", "/api/v4/intel/tip", &body).await;
    assert_eq!(status, 200, "{reply}");
}

async fn sync(server: &Server, who: &str, how: &str) -> (u16, Value) {
    let path = format!("/api/v4/intel/tip/ours/sync{how}");
    let (status, reply) = server.call(who, "post", &path, &Value::Null).await;
    let reply: Value = serde_json::from_str(&reply).unwrap();
    (status, reply["api_response"].clone())
}

/// Which of the samples are on the badlist.
fn listed(server: &Server, samples: std::ops::Range<usize>) -> Vec<usize> {
    let db = server.engine.db();
    samples
        .filter(|&n| db.get_badlist(&sha256(n)).unwrap().is_some())
        .collect()
}

#[tokio::test]
async fn every_page_of_a_taxii_collection_is_fetched_even_after_a_failure() {
    let server = Server::new();
    let boss = server.person("boss", true);
    let is_down = Arc::new(Mutex::new(true));
    let down = is_down.clone();
    let (url, asked) = platform(move |query, _| {
        let page: usize = query.get("next").map_or(0, |n| n.parse().unwrap());
        if page == 2 && *down.lock().unwrap() {
            return Err(StatusCode::BAD_GATEWAY);
        }
        if query.contains_key("added_after") {
            // What has changed since: one is taken back, one is out of date, and one is new.
            let mut revoked = indicator(1);
            revoked["revoked"] = json!(true);
            let mut old = indicator(2);
            old["valid_until"] = json!("2020-01-01T00:00:00Z");
            let mut lasting = indicator(9);
            lasting["valid_until"] = json!("2099-01-01T00:00:00Z");
            return Ok(json!({ "objects": [revoked, old, lasting] }));
        }
        let objects = [indicator(page * 2), indicator(page * 2 + 1)];
        Ok(json!({ "objects": objects, "more": page < 3, "next": (page + 1).to_string() }))
    })
    .await;
    connect(&server, &boss, "taxii2", &url, 0).await;

    let (status, _) = sync(&server, &boss, "").await;
    assert_eq!(status, 400);
    // What came before the failure is kept, and the next sync goes on after it.
    assert_eq!(listed(&server, 0..9), [0, 1, 2, 3]);
    *is_down.lock().unwrap() = false;
    asked.lock().unwrap().clear();
    let (status, summary) = sync(&server, &boss, "").await;
    assert_eq!((status, &summary["is_complete"]), (200, &json!(true)));
    assert_eq!(listed(&server, 0..9), [0, 1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(asked.lock().unwrap()[0].0["next"], "2");

    // An analyst also vouches for the first one, so it stays without the platform.
    let mut entry = server.engine.db().get_badlist(&sha256(1)).unwrap().unwrap();
    let mut own = entry.sources[0].clone();
    own.name = "jo".to_string();
    entry.sources.push(own);
    server.engine.db().put_badlist(&entry).unwrap();
    let (_, summary) = sync(&server, &boss, "").await;
    assert_eq!(
        (&summary["imported"], &summary["withdrawn"]),
        (&json!(1), &json!(2))
    );
    assert_eq!(listed(&server, 0..10), [0, 1, 3, 4, 5, 6, 7, 9]);
    let entry = server.engine.db().get_badlist(&sha256(1)).unwrap().unwrap();
    assert_eq!(entry.sources.len(), 1);
    let entry = server.engine.db().get_badlist(&sha256(9)).unwrap().unwrap();
    assert!(entry.expiry_ts.is_some());

    asked.lock().unwrap().clear();
    sync(&server, &boss, "?full=true").await;
    assert!(!asked.lock().unwrap()[0].0.contains_key("added_after"));
}

#[tokio::test]
async fn misp_and_opencti_are_read_to_the_end() {
    let server = Server::new();
    let boss = server.person("boss", true);
    // 2,500 attributes, a thousand on each page.
    let (url, asked) = platform(|_, body| {
        let page = body["page"].as_u64().unwrap() as usize;
        let numbers = (page - 1) * 1000..(page * 1000).min(2500);
        let attributes: Vec<_> = numbers
            .map(|n| json!({ "type": "sha256", "value": sha256(n), "comment": "x" }))
            .collect();
        Ok(json!({ "response": { "Attribute": attributes } }))
    })
    .await;
    connect(&server, &boss, "misp", &url, 0).await;
    let (_, summary) = sync(&server, &boss, "").await;
    assert_eq!(summary["imported"], 2500, "{summary}");
    assert_eq!(asked.lock().unwrap().len(), 3);
    sync(&server, &boss, "").await;
    assert!(asked.lock().unwrap()[3].1["timestamp"].is_string());

    // The newest first. The second time, it stops where the first time began.
    let (url, asked) = platform(|_, body| {
        let page: usize = body["variables"]["after"]
            .as_str()
            .map_or(0, |a| a.parse().unwrap());
        let made = chrono::Utc::now() - chrono::Duration::days(page as i64);
        let mut node = indicator(3000 + page);
        node["created_at"] = json!(made.to_rfc3339());
        Ok(json!({ "data": { "indicators": {
            "edges": [{ "node": node }],
            "pageInfo": { "hasNextPage": page < 4, "endCursor": (page + 1).to_string() },
        } } }))
    })
    .await;
    connect(&server, &boss, "opencti", &url, 0).await;
    sync(&server, &boss, "").await;
    assert_eq!(listed(&server, 3000..3010), [3000, 3001, 3002, 3003, 3004]);
    assert_eq!(asked.lock().unwrap().len(), 5);
    sync(&server, &boss, "").await;
    assert_eq!(asked.lock().unwrap().len(), 7);
}

#[tokio::test]
async fn platforms_are_synced_by_themselves_and_failures_can_be_seen() {
    let server = Server::new();
    let boss = server.person("boss", true);
    let is_down = Arc::new(Mutex::new(false));
    let down = is_down.clone();
    let (url, asked) = platform(move |_, _| match *down.lock().unwrap() {
        true => Err(StatusCode::UNAUTHORIZED),
        false => Ok(json!({ "objects": [indicator(1)] })),
    })
    .await;
    let mut tried = HashMap::new();
    connect(&server, &boss, "taxii2", &url, 0).await;
    sync_due(&server.state, &mut tried).await;
    assert_eq!(asked.lock().unwrap().len(), 0);
    connect(&server, &boss, "taxii2", &url, 60).await;
    for _ in 0..3 {
        sync_due(&server.state, &mut tried).await;
    }
    assert_eq!(asked.lock().unwrap().len(), 1);
    assert_eq!(listed(&server, 0..3), [1]);

    let status = async || {
        let (_, reply) = server
            .call(&boss, "get", "/api/v4/intel/tip", &Value::Null)
            .await;
        serde_json::from_str::<Value>(&reply).unwrap()["api_response"][0].clone()
    };
    assert!(status().await["last_sync_error"].is_null());
    *is_down.lock().unwrap() = true;
    sync(&server, &boss, "").await;
    let error = status().await["last_sync_error"].to_string();
    assert!(error.contains("401"), "{error}");

    // The key does not go to another server by mistake.
    let moved = json!({ "id": "ours", "name": "Ours", "kind": "taxii2", "collection_id": "c",
                        "url": "https://elsewhere.test" });
    let (status, reply) = server
        .call(&boss, "post", "/api/v4/intel/tip", &moved)
        .await;
    assert!(status == 400 && reply.contains("key again"), "{reply}");
}
