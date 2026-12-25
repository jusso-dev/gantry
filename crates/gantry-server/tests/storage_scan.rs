//! Files are scanned where they are stored, get their verdict as a tag, and are put away if they
//! should not be there.

#[path = "support/cloud.rs"]
mod cloud;
#[path = "support/server.rs"]
mod server;

use std::time::Duration;

use axum::extract::Path;
use axum::http::HeaderMap;
use axum::routing::{get, put};
use axum::{Json, Router};
use cloud::Cloud;
use gantry_core::{azure_put_to, ObjectStore};
use gantry_models::{ConnectorKind, MftEndpointConfig};
use gantry_server::storage_scan::start_due;
use serde_json::{json, Value};
use server::Server;

const EICAR: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
const SECRET_PLAN: &[u8] = b"TLP:RED\n\nThe plan for the exercise, for named recipients only.\n";

/// Set before anything runs, and the same for all tests.
fn give_secrets() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        std::env::set_var("GANTRY_MFT_TEST_S3", "secret");
        std::env::set_var("GANTRY_MFT_TEST_AZURE", "c2VjcmV0");
    });
}

struct Place {
    server: Server,
    cloud: Cloud,
    admin: String,
    kind: &'static str,
}

impl Place {
    async fn new(kind: &'static str) -> Self {
        give_secrets();
        let server = Server::new();
        let admin = server.person("ada", true);
        Self {
            server,
            cloud: Cloud::start().await,
            admin,
            kind,
        }
    }

    fn settings(&self, more: Value) -> Value {
        let (id, secret) = match self.kind {
            "s3" => ("AKIA", "GANTRY_MFT_TEST_S3"),
            _ => ("acct", "GANTRY_MFT_TEST_AZURE"),
        };
        let mut settings = json!({
            "name": "Records", "kind": self.kind, "endpoint": self.cloud.url, "bucket": "files",
            "access_id": id, "secret_env": secret, "classification": "TLP:GREEN",
        });
        let more = more.as_object().unwrap().clone();
        settings.as_object_mut().unwrap().extend(more);
        settings
    }

    async fn call(&self, who: &str, method: &str, path: &str, body: &Value) -> (u16, Value) {
        let path = format!("/api/v4/storage{path}");
        let (status, reply) = self.server.call(who, method, &path, body).await;
        let reply: Value = serde_json::from_str(&reply).unwrap();
        let said = if status == 200 {
            "api_response"
        } else {
            "api_error_message"
        };
        (status, reply[said].clone())
    }

    async fn admin(&self, method: &str, path: &str, body: &Value) -> Value {
        let (status, reply) = self.call(&self.admin, method, path, body).await;
        assert_eq!(status, 200, "{method} {path}: {reply}");
        reply
    }

    async fn add(&self, more: Value) -> String {
        let scan = self.admin("post", "", &self.settings(more)).await;
        scan["id"].as_str().unwrap().to_string()
    }

    /// Scan the store, and wait until that is done.
    async fn run(&self, id: &str, how: &str) -> Value {
        self.admin("post", &format!("/{id}/run{how}"), &Value::Null)
            .await;
        self.finished(id).await
    }

    async fn finished(&self, id: &str) -> Value {
        for _ in 0..600 {
            let scan = self.admin("get", &format!("/{id}"), &Value::Null).await;
            if scan["is_running"] == false {
                return scan;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the scan does not end");
    }

    async fn object(&self, id: &str, name: &str) -> Value {
        let path = format!("/{id}/objects?q={name}");
        let found = self.admin("get", &path, &Value::Null).await;
        assert_eq!(found["total"], 1, "{name}: {found}");
        found["items"][0].clone()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn every_file_gets_its_verdict() {
    for kind in ["s3", "azure_blob"] {
        let place = Place::new(kind).await;
        let cloud = &place.cloud;
        for n in 0..7 {
            cloud.put(&format!("in/note {n} & more.txt"), b"Lunch is at noon.");
        }
        cloud.put("in/sub/worm.com", EICAR);
        cloud.put("in/plan.txt", SECRET_PLAN);
        cloud.put("elsewhere.com", EICAR);
        cloud.give_tag("in/note 1 & more.txt", "team", "R&D");
        let id = place.add(json!({ "path": "in/" })).await;
        let scan = place.run(&id, "").await;
        assert_eq!(scan["run"]["error"], Value::Null, "{kind}: {scan}");
        assert_eq!(
            (&scan["run"]["seen"], &scan["run"]["scanned"]),
            (&json!(9), &json!(9))
        );
        assert_eq!(scan["run"]["found"], 2, "{kind}: {scan}");
        assert_eq!(scan["counts"]["clean"], 7);
        assert_eq!(scan["counts"]["malicious"], 1);
        assert_eq!(scan["counts"]["spill"], 1);

        let tag = |name| cloud.tag(name, "gantry-verdict");
        assert_eq!(tag("in/note 1 & more.txt").as_deref(), Some("clean"));
        assert_eq!(
            cloud.tag("in/note 1 & more.txt", "team").as_deref(),
            Some("R&D")
        );
        assert_eq!(tag("in/sub/worm.com").as_deref(), Some("malicious"));
        assert_eq!(tag("in/plan.txt").as_deref(), Some("spill"));
        assert_eq!(tag("elsewhere.com"), None);

        // Only malware is kept, as a submission, because a copy of a spill is another spill.
        let worm = place.object(&id, "worm.com").await;
        let sid = worm["sid"].as_str().unwrap();
        let submission = place
            .server
            .engine
            .db()
            .get_submission(sid)
            .unwrap()
            .unwrap();
        assert_eq!(submission.classification, "TLP:GREEN");
        let plan = place.object(&id, "plan").await;
        assert_eq!(plan["sid"], Value::Null);
        assert_eq!(plan["marking"], "TLP:RED", "{plan}");
        assert_eq!(plan["classification"], "TLP:RED");
        assert_eq!(
            cloud.names().len(),
            10,
            "files stay unless the settings say otherwise"
        );
        cloud.take_reads();

        // What did not change is not read again, except if somebody asks for it.
        cloud.put("in/note 3 & more.txt", b"Lunch is at one.");
        cloud.delete("in/note 4 & more.txt");
        cloud.delete("in/plan.txt");
        let scan = place.run(&id, "").await;
        assert_eq!(cloud.take_reads(), ["in/note 3 & more.txt"]);
        assert_eq!(scan["run"]["unchanged"], 6);
        assert_eq!(scan["counts"]["clean"], 6);
        assert_eq!(scan["counts"]["put-away"], 1);
        assert_eq!(scan["files"], 8);
        assert_eq!(place.object(&id, "plan").await["action"], "gone");
        assert_eq!(tag("in/note 3 & more.txt").as_deref(), Some("clean"));
        place.run(&id, "?full=true").await;
        assert_eq!(cloud.take_reads().len(), 7);
        let again = place.object(&id, "worm.com").await;
        assert_eq!(again["sid"], sid, "the same file is not submitted twice");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn files_that_should_not_be_there_are_put_away() {
    for kind in ["s3", "azure_blob"] {
        let place = Place::new(kind).await;
        let cloud = &place.cloud;
        cloud.put("worm.com", EICAR);
        cloud.put("plan.txt", SECRET_PLAN);
        cloud.put("note.txt", b"Lunch is at noon.");
        cloud.put("both.txt", &[b"TLP:RED\n", EICAR].concat());
        let id = place.add(json!({ "quarantine_path": "held" })).await;
        let scan = place.run(&id, "").await;
        assert_eq!(cloud.names().len(), 4);
        assert_eq!(scan["counts"]["spill"], 2, "{scan}");

        // Other actions are for what was found before, too.
        let settings = json!({
            "quarantine_path": "held", "on_malware": "delete", "on_spill": "quarantine"
        });
        let settings = place.settings(settings);
        place.admin("put", &format!("/{id}"), &settings).await;
        cloud.take_reads();
        place.run(&id, "").await;
        assert_eq!(cloud.take_reads(), ["both.txt", "plan.txt", "worm.com"]);
        assert_eq!(place.object(&id, "worm.com").await["action"], "deleted");
        // Gantry keeps no copy of a spill, so malware in one is not deleted.
        assert_eq!(place.object(&id, "both").await["action"], "quarantined");
        let plan = place.object(&id, "plan").await;
        assert_eq!(plan["action"], "quarantined", "{plan}");
        let names = cloud.names();
        assert_eq!(names.len(), 3, "{names:?}");
        let held = |name: &str| {
            names
                .iter()
                .find(|n| n.starts_with("held/") && n.ends_with(name))
        };
        assert!(held("/both.txt").is_some());
        let plan = held("/plan.txt").unwrap();
        assert_eq!(cloud.get(plan).unwrap().bytes, SECRET_PLAN);
        assert_eq!(cloud.tag(plan, "gantry-verdict").as_deref(), Some("spill"));

        // What is in quarantine is not scanned, and what was found stays on record.
        let scan = place.run(&id, "?full=true").await;
        assert_eq!(cloud.take_reads(), ["note.txt"]);
        assert_eq!(scan["counts"]["malicious"], 0);
        assert_eq!(scan["counts"]["put-away"], 3);
        assert_eq!(place.object(&id, "plan").await["action"], "quarantined");

        // In another place, nothing is known, and the schedule goes on.
        let mut settings = place.settings(json!({ "interval_minutes": 60 }));
        settings["path"] = json!("elsewhere/");
        let scan = place.admin("put", &format!("/{id}"), &settings).await;
        assert_eq!((&scan["files"], &scan["run"]), (&json!(0), &Value::Null));
        start_due(&place.server.state);
        assert_eq!(place.finished(&id).await["run"]["seen"], 0);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_that_is_replaced_in_between_gets_no_verdict() {
    let place = Place::new("s3").await;
    let cloud = &place.cloud;
    cloud.put("a.txt", b"Lunch is at noon.");
    cloud.put("b.txt", EICAR);
    cloud.replace_after_read("a.txt", EICAR);
    cloud.replace_after_read("b.txt", b"Lunch is at one.");
    let id = place.add(json!({ "on_malware": "delete" })).await;
    place.run(&id, "").await;
    assert_eq!(cloud.tag("a.txt", "gantry-verdict"), None);
    assert_eq!(cloud.get("b.txt").unwrap().bytes, b"Lunch is at one.");
    assert_eq!(cloud.tag("b.txt", "gantry-verdict"), None);
    place.run(&id, "").await;
    assert_eq!(cloud.names(), ["b.txt"]);
    assert_eq!(
        cloud.tag("b.txt", "gantry-verdict").as_deref(),
        Some("clean")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn tags_that_were_refused_are_written_later_without_another_scan() {
    let place = Place::new("azure_blob").await;
    let cloud = &place.cloud;
    cloud.put("a.txt", b"Lunch is at noon.");
    cloud.refuse_tags(true);
    let id = place.add(json!({})).await;
    let scan = place.run(&id, "").await;
    assert_eq!(scan["run"]["error"], Value::Null);
    let object = place.object(&id, "a.txt").await;
    assert_eq!(object["verdict"], "info");
    let detail = object["detail"].as_str().unwrap();
    assert!(detail.contains("AccessDenied"), "{detail}");
    cloud.refuse_tags(false);
    cloud.take_reads();
    place.run(&id, "").await;
    assert_eq!(cloud.take_reads(), Vec::<String>::new());
    assert_eq!(
        cloud.tag("a.txt", "gantry-verdict").as_deref(),
        Some("clean")
    );

    // Ten is the most, and none of the others is given up for ours.
    cloud.put("b.txt", b"Lunch is at one.");
    for n in 0..9 {
        cloud.give_tag("b.txt", &format!("t{n}"), "x");
    }
    place.run(&id, "").await;
    assert_eq!(cloud.get("b.txt").unwrap().tags.len(), 9);
    let detail = place.object(&id, "b.txt").await["detail"].clone();
    assert!(detail.as_str().unwrap().contains("9 tags"), "{detail}");
}

#[tokio::test(flavor = "multi_thread")]
async fn only_those_with_clearance_see_what_was_spilled() {
    let place = Place::new("s3").await;
    place.cloud.put("plan.txt", SECRET_PLAN);
    place.cloud.put("note.txt", b"Lunch is at noon.");
    let id = place.add(json!({ "classification": "TLP:CLEAR" })).await;
    let green = place.add(json!({})).await;
    place.run(&id, "").await;
    let person = place.server.person("bo", false);
    let (_, list) = place.call(&person, "get", "", &Value::Null).await;
    assert_eq!(list["total"], 1, "{list}");
    assert_eq!(list["items"][0]["withheld"], 1);
    assert_eq!(list["items"][0]["counts"]["spill"], 0);
    assert!(list["items"][0].get("access_id").is_none());
    let path = format!("/{id}/objects");
    let (_, files) = place.call(&person, "get", &path, &Value::Null).await;
    assert!(!files.to_string().contains("plan"), "{files}");
    assert_eq!(
        (&files["total"], &files["withheld"]),
        (&json!(1), &json!(1))
    );
    let (status, said) = place
        .call(&person, "get", &format!("/{green}"), &Value::Null)
        .await;
    let (missing, other) = place.call(&person, "get", "/st-none", &Value::Null).await;
    assert_eq!((status, missing), (404, 404));
    assert_eq!(
        said.to_string().replace(&green, "st-none"),
        other.to_string()
    );
    for (method, path) in [
        ("post", format!("/{id}/run")),
        ("post", format!("/{id}/stop")),
        ("delete", format!("/{id}")),
    ] {
        let (status, _) = place.call(&person, method, &path, &Value::Null).await;
        assert_eq!(status, 403, "{method} {path}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn stores_are_scanned_by_themselves_and_after_a_restart() {
    let place = Place::new("s3").await;
    place.cloud.put("a.txt", b"Lunch is at noon.");
    let quiet = place.add(json!({})).await;
    let hourly = place.add(json!({ "interval_minutes": 60 })).await;
    let state = &place.server.state;
    start_due(state);
    let scan = place.finished(&hourly).await;
    assert_eq!(scan["run"]["scanned"], 1, "{scan}");
    let run = |id: &str| {
        let scan = place.server.engine.db().get_storage_scan(id).unwrap();
        scan.unwrap().run
    };
    assert_eq!(run(&quiet), None);
    start_due(state);
    place.finished(&hourly).await;
    assert_eq!(run(&hourly).unwrap().number, 1, "it is not due yet");

    // Gantry was stopped after the first page.
    let db = place.server.engine.db();
    let mut scan = db.get_storage_scan(&quiet).unwrap().unwrap();
    scan.run = Some(gantry_models::StorageRun {
        number: 4,
        started_at: chrono::Utc::now(),
        resume: Some("a.txt".to_string()),
        seen: 1,
        ..Default::default()
    });
    db.put_storage_scan(&scan).unwrap();
    place.cloud.put("b.txt", b"Lunch is at one.");
    place.cloud.take_reads();
    start_due(state);
    place.finished(&quiet).await;
    assert_eq!(place.cloud.take_reads(), ["b.txt"]);
    let run = run(&quiet).unwrap();
    assert_eq!((run.number, run.seen), (4, 2));
    assert!(run.finished_at.is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn mistakes_in_the_settings_are_explained() {
    let place = Place::new("s3").await;
    for (more, why) in [
        (json!({ "kind": "sftp" }), "kind must be"),
        (json!({ "bucket": "a/b" }), "bucket must be"),
        (
            json!({ "endpoint": "http://169.254.169.254" }),
            "not a file server",
        ),
        (json!({ "secret_env": "HOME" }), "GANTRY_MFT_"),
        (json!({ "on_spill": "delete" }), "on_spill must be"),
        (json!({ "quarantine_path": "" }), "quarantine_path must be"),
        (
            json!({ "path": "gantry-quarantine/x" }),
            "Nothing would be scanned",
        ),
        (json!({ "colour": "blue" }), "colour"),
    ] {
        let settings = place.settings(more);
        let (status, said) = place.call(&place.admin, "post", "", &settings).await;
        assert_eq!(status, 400, "{said}");
        assert!(said.as_str().unwrap().contains(why), "{said}");
    }
    for (more, why) in [
        (json!({}), ""),
        (json!({ "access_id": "WRONG" }), "AccessDenied"),
        (json!({ "bucket": "other" }), "NoSuchBucket"),
        (
            json!({ "endpoint": "http://127.0.0.1:1" }),
            "could not be reached",
        ),
        (
            json!({ "secret_env": "GANTRY_MFT_NOT_SET" }),
            "GANTRY_MFT_NOT_SET",
        ),
    ] {
        let settings = place.settings(more);
        let said = place.admin("post", "/test", &settings).await;
        assert_eq!(said["ok"], why.is_empty(), "{said}");
        assert!(
            said["error"].as_str().unwrap_or_default().contains(why),
            "{said}"
        );
    }
    let id = place.add(json!({ "bucket": "other" })).await;
    let scan = place.run(&id, "").await;
    let error = scan["run"]["error"].as_str().unwrap();
    assert!(error.contains("NoSuchBucket"), "{error}");
}

/// What AWS and Azure tell a server about itself.
async fn metadata_service() -> String {
    let about = |headers: HeaderMap, Path(what): Path<String>| async move {
        assert_eq!(headers["x-aws-ec2-metadata-token"], "session-of-the-server");
        match what.as_str() {
            "" => "gantry-role".to_string(),
            "gantry-role" => json!({
                "AccessKeyId": "ASIA", "SecretAccessKey": "s", "Token": "session",
                "Expiration": "2030-01-01T00:00:00Z",
            })
            .to_string(),
            other => panic!("{other}"),
        }
    };
    let first = |headers: HeaderMap| async move {
        assert_eq!(headers["x-aws-ec2-metadata-token"], "session-of-the-server");
        "gantry-role"
    };
    let identity = |headers: HeaderMap| async move {
        assert_eq!(headers["metadata"], "true");
        Json(json!({ "access_token": "identity" }))
    };
    let app = Router::new()
        .route(
            "/latest/api/token",
            put(|| async { "session-of-the-server" }),
        )
        .route("/latest/meta-data/iam/security-credentials/", get(first))
        .route(
            "/latest/meta-data/iam/security-credentials/{*what}",
            get(about),
        )
        .route("/identity", get(identity));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_with_a_role_needs_no_secret() {
    let cloud = Cloud::start().await;
    let about = metadata_service().await;
    std::env::set_var("AWS_EC2_METADATA_SERVICE_ENDPOINT", &about);
    cloud.put("a.txt", b"Lunch is at noon.");
    let http = reqwest::Client::new();
    let mut settings = MftEndpointConfig {
        endpoint: cloud.url.clone(),
        bucket_or_drive: Some("files".to_string()),
        token_endpoint: Some(format!("{about}/identity")),
        ..Default::default()
    };
    for kind in [ConnectorKind::S3, ConnectorKind::AzureBlob] {
        let store = ObjectStore::connect(&http, kind, &settings).await.unwrap();
        let (files, _) = store.list(None, 10).await.unwrap();
        assert_eq!(files[0].remote_key, "a.txt");
        let file = store.get("a.txt", 100).await.unwrap();
        assert_eq!(file.bytes, b"Lunch is at noon.");
        assert!(store.get("a.txt", 5).await.is_err());
        if kind == ConnectorKind::AzureBlob {
            let there = format!("{}/files/out", cloud.url);
            azure_put_to(&store, &there, "b.txt", b"b".to_vec())
                .await
                .unwrap();
            azure_put_to(&store, "out", "c.txt", b"c".to_vec())
                .await
                .unwrap();
        }
    }
    assert_eq!(cloud.names(), ["a.txt", "out/b.txt", "out/c.txt"]);
    // The keys of a role are only for the cloud that it is in.
    for (kind, why) in [
        (ConnectorKind::S3, "not Amazon S3"),
        (ConnectorKind::AzureBlob, "not Azure"),
    ] {
        settings.endpoint = "https://files.example.org".to_string();
        let refused = ObjectStore::connect(&http, kind, &settings)
            .await
            .err()
            .unwrap();
        assert!(refused.to_string().contains(why), "{refused}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn connectors_pull_from_the_same_stores() {
    for kind in ["s3", "azure_blob"] {
        let place = Place::new(kind).await;
        place.cloud.put("in/a.txt", b"Lunch is at noon.");
        place.cloud.put("out.txt", b"Not for the connector.");
        let settings = place.settings(json!({}));
        let connector = json!({
            "id": "pull", "name": "Pull", "kind": kind, "watch_subdir": "c/in",
            "output_subdir": "c/out", "quarantine_subdir": "c/held",
            "directional_policy_name": "one-way-low-to-high",
            "classification": "TLP:CLEAR", "target_classification": "TLP:GREEN",
            "mft_config": {
                "endpoint": place.cloud.url, "bucket_or_drive": "files",
                "remote_inbound_path": "in/", "remote_outbound_path": "clean",
                "username_or_client_id": settings["access_id"], "secret_env": settings["secret_env"],
            },
        });
        let path = "/api/v4/transfer/connectors/pull";
        let (status, reply) = place
            .server
            .call(&place.admin, "put", path, &connector)
            .await;
        assert_eq!(status, 200, "{reply}");
        let path = "/api/v4/transfer/connectors/pull/run";
        let (status, reply) = place
            .server
            .call(&place.admin, "post", path, &json!({}))
            .await;
        assert_eq!(status, 200, "{reply}");
        let names = place.cloud.names();
        assert_eq!(names.len(), 2, "{names:?} {reply}");
        assert!(
            names[0].starts_with("clean/") && names[0].ends_with("_a.txt"),
            "{names:?}"
        );
        assert_eq!(names[1], "out.txt");
    }
}
