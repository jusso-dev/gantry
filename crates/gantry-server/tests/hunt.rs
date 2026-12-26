//! A YARA rule can be tried on the files that Gantry still has.

#[path = "support/server.rs"]
mod server;

use std::time::Duration;

use gantry_store::BlobStore;
use serde_json::{json, Value};
use server::Server;

const RULE: &str = r#"
rule Beacon : c2 { strings: $host = "updates.cobalt.example" nocase $n = { 4D 5A 90 } condition: any of them }
private rule Quiet { strings: $q = "nothing" condition: $q }
"#;

async fn submit(server: &Server, who: &str, name: &str, content: &str, marking: &str) -> String {
    let params = json!({ "classification": marking });
    let body = json!({ "content": content, "filename": name, "params": params });
    let (status, reply) = server.call(who, "post", "/api/v4/submit", &body).await;
    assert_eq!(status, 200, "{reply}");
    let reply: Value = serde_json::from_str(&reply).unwrap();
    let sid = reply["api_response"]["sid"].as_str();
    sid.unwrap_or_else(|| panic!("{reply}")).to_string()
}

async fn call(server: &Server, who: &str, method: &str, path: &str, body: &Value) -> (u16, Value) {
    let path = format!("/api/v4/hunt{path}");
    let (status, reply) = server.call(who, method, &path, body).await;
    let reply: Value = serde_json::from_str(&reply).unwrap();
    let said = if status == 200 {
        "api_response"
    } else {
        "api_error_message"
    };
    (status, reply[said].clone())
}

/// Hunt, and return the ID and what was found when it is over.
async fn hunt(server: &Server, who: &str, body: Value) -> (String, Value) {
    let (status, started) = call(server, who, "post", "", &body).await;
    assert_eq!(status, 200, "{started}");
    let id = started["id"].as_str().unwrap().to_string();
    for _ in 0..500 {
        let (_, hunt) = call(server, who, "get", &format!("/{id}"), &Value::Null).await;
        if hunt["is_running"] == false {
            assert_eq!(hunt["error"], Value::Null, "{hunt}");
            return (id, hunt);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the hunt does not end");
}

fn names(hunt: &Value) -> Vec<&str> {
    let items = hunt["items"].as_array().unwrap().iter();
    let mut names: Vec<&str> = items.map(|i| i["name"].as_str().unwrap()).collect();
    names.sort_unstable();
    names
}

#[tokio::test]
async fn a_rule_finds_files_that_came_in_before_it_was_written() {
    let server = Server::new();
    let (ada, bob) = (server.person("ada", true), server.person("bob", false));
    let sid = submit(
        &server,
        &ada,
        "a.txt",
        "see UPDATES.cobalt.example",
        "TLP:CLEAR",
    )
    .await;
    submit(
        &server,
        &ada,
        "b.txt",
        "see updates.cobalt.example!",
        "TLP:RED",
    )
    .await;
    submit(&server, &ada, "c.txt", "harmless", "TLP:CLEAR").await;

    let (id, found) = hunt(&server, &ada, json!({ "rule": RULE })).await;
    assert_eq!(names(&found), ["a.txt", "b.txt"]);
    let numbers = ["files", "seen", "found", "gone", "unsure"].map(|n| found[n].as_u64().unwrap());
    assert_eq!(numbers, [3, 3, 2, 0, 0]);
    assert_eq!(
        (&found["name"], &found["days"]),
        (&json!("Beacon"), &json!(30))
    );
    let items = found["items"].as_array().unwrap();
    let first = items.iter().find(|i| i["name"] == "a.txt").unwrap();
    assert_eq!(
        (&first["sid"], &first["went_out"]["with_it"]),
        (&json!(sid), &json!(0))
    );
    let string = &first["rules"][0]["strings"][0];
    assert_eq!(
        (&string["id"], &string["offset"]),
        (&json!("$host"), &json!(4))
    );

    // Somebody else sees neither the rule nor what it found, and finds only what they may see.
    let (status, _) = call(&server, &bob, "get", &format!("/{id}"), &Value::Null).await;
    assert_eq!(status, 404);
    let (own, found) = hunt(&server, &bob, json!({ "rule": RULE })).await;
    assert_eq!(names(&found), ["a.txt"]);
    assert_eq!(found["files"], 2);
    assert_eq!(
        found["items"][0].get("went_out"),
        None,
        "that is for reviewers"
    );
    let (_, list) = call(&server, &bob, "get", "", &Value::Null).await;
    assert_eq!(
        (&list["total"], &list["items"][0]["id"]),
        (&json!(1), &json!(own))
    );
    assert_eq!(list["items"][0].get("matches"), None);
    let (_, list) = call(&server, &ada, "get", "", &Value::Null).await;
    assert_eq!(list["total"], 2);

    // If the clearance is lowered later, what was found before is not shown either.
    let mut user = server.engine.db().get_user("ada").unwrap().unwrap();
    user.classification = "TLP:CLEAR".to_string();
    server.engine.db().put_user(&user).unwrap();
    let (_, found) = call(&server, &ada, "get", &format!("/{id}"), &Value::Null).await;
    assert_eq!(
        (names(&found), &found["withheld"]),
        (vec!["a.txt"], &json!(1))
    );

    for method in ["post", "delete"] {
        let path = format!("/{id}{}", if method == "post" { "/stop" } else { "" });
        let (status, _) = call(&server, &bob, method, &path, &Value::Null).await;
        assert_eq!(status, 404, "{method}");
    }
    let (status, _) = call(&server, &ada, "post", &format!("/{id}/stop"), &Value::Null).await;
    assert_eq!(status, 409, "it is over");
    let (status, _) = call(&server, &ada, "delete", &format!("/{id}"), &Value::Null).await;
    assert_eq!(status, 200);
    let (status, _) = call(&server, &ada, "get", &format!("/{id}"), &Value::Null).await;
    assert_eq!(status, 404);
}

#[tokio::test]
async fn a_rule_finds_files_that_were_transferred_and_says_if_they_went_out() {
    let server = Server::new();
    let ada = server.person("ada", true);
    let mut ids = Vec::new();
    for (name, policy) in [
        ("out.txt", "one-way-low-to-high"),
        ("held.txt", "bidirectional-controlled"),
    ] {
        let is_up = policy == "one-way-low-to-high";
        let (from, to) = if is_up {
            ("TLP:CLEAR", "TLP:GREEN")
        } else {
            ("TLP:RED", "TLP:CLEAR")
        };
        let body = json!({
            "filename": name, "content": format!("{name}: updates.cobalt.example"), "policy": policy,
            "classification": from, "target_classification": to, "target_domain": "Partner agency",
        });
        let (status, reply) = server
            .call(&ada, "post", "/api/v4/transfer/submit", &body)
            .await;
        assert_eq!(status, 200, "{reply}");
        let reply: Value = serde_json::from_str(&reply).unwrap();
        let transfer = &reply["api_response"]["transfer"];
        ids.push((
            name,
            transfer["id"].clone(),
            transfer["status"] == "approved_released",
        ));
    }
    let (_, found) = hunt(&server, &ada, json!({ "rule": RULE })).await;
    assert_eq!(names(&found), ["held.txt", "out.txt"]);
    for (name, id, is_released) in ids {
        let items = found["items"].as_array().unwrap();
        let item = items.iter().find(|i| i["name"] == name).unwrap();
        assert_eq!((&item["transfer_id"], &item["sid"]), (&id, &Value::Null));
        assert_eq!(is_released, name == "out.txt");
        assert_eq!(
            item["went_out"]["with_it"],
            u64::from(is_released),
            "{item}"
        );
    }
}

/// The Transfers page shows people only what they sent themselves. A hunt must not show them more.
#[tokio::test]
async fn a_hunt_does_not_show_the_transfers_of_others() {
    let server = Server::new();
    let (ada, bob) = (server.person("ada", true), server.person("bob", false));
    let eve = server.person("eve", false);
    let send = async |who: &str, name: &str| {
        let body = json!({
            "filename": name, "content": format!("{name}: updates.cobalt.example"),
            "policy": "one-way-low-to-high", "classification": "TLP:CLEAR",
            "target_classification": "TLP:CLEAR", "target_domain": "Partner agency",
        });
        let (status, reply) = server
            .call(who, "post", "/api/v4/transfer/submit", &body)
            .await;
        assert_eq!(status, 200, "{reply}");
    };
    send(&bob, "from bob.txt").await;
    send(&eve, "from eve.txt").await;
    let (_, found) = hunt(&server, &bob, json!({ "rule": RULE })).await;
    assert_eq!(
        (names(&found), &found["files"]),
        (vec!["from bob.txt"], &json!(1))
    );

    // An approver sees all of them, until that role is taken away.
    let role = |roles: &[&str]| {
        let mut user = server.engine.db().get_user("bob").unwrap().unwrap();
        user.roles = roles.iter().map(|r| r.to_string()).collect();
        server.engine.db().put_user(&user).unwrap();
    };
    role(&["user", "approver"]);
    let (id, found) = hunt(&server, &bob, json!({ "rule": RULE })).await;
    assert_eq!(names(&found), ["from bob.txt", "from eve.txt"]);
    assert_eq!(found["items"][0]["transfer_status"], "approved_released");
    role(&["user"]);
    let (_, found) = call(&server, &bob, "get", &format!("/{id}"), &Value::Null).await;
    assert_eq!(
        (names(&found), &found["withheld"]),
        (vec!["from bob.txt"], &json!(1))
    );

    // What Gantry found in the file counts too, and not only what the sender said about it.
    send(&ada, "from ada.txt").await;
    role(&["user", "approver"]);
    let db = server.engine.db();
    let mut items = db.list_quarantine_items(None, 10).unwrap();
    let item = items
        .iter_mut()
        .find(|item| item.filename == "from ada.txt")
        .unwrap();
    item.highest_detected_marking = Some("TLP:RED".to_string());
    db.put_quarantine_item(item).unwrap();
    let (_, found) = hunt(&server, &bob, json!({ "rule": RULE })).await;
    assert_eq!(names(&found), ["from bob.txt", "from eve.txt"]);
}

#[tokio::test]
async fn files_in_a_transferred_archive_are_searched() {
    use std::io::Write;
    let server = Server::new();
    let ada = server.person("ada", true);
    let zip = |files: &[(&str, &[u8])]| {
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default();
        for (name, content) in files {
            zip.start_file(*name, options).unwrap();
            zip.write_all(content).unwrap();
        }
        zip.finish().unwrap().into_inner()
    };
    let text = "see updates.cobalt.example. ".repeat(20);
    let bytes = zip(&[("inner.zip", &zip(&[("notes/list.txt", text.as_bytes())]))]);
    let sha256 = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&bytes));
    server.state.filestore().put(&sha256, &bytes).await.unwrap();
    let body = json!({
        "filename": "a.txt", "content": "nothing", "policy": "one-way-low-to-high",
        "classification": "TLP:CLEAR", "target_classification": "TLP:CLEAR",
    });
    let (status, _) = server
        .call(&ada, "post", "/api/v4/transfer/submit", &body)
        .await;
    assert_eq!(status, 200);
    let db = server.engine.db();
    let mut item = db.list_quarantine_items(None, 10).unwrap().remove(0);
    item.filename = "outer.zip".to_string();
    item.sha256 = sha256;
    db.put_quarantine_item(&item).unwrap();
    let (_, found) = hunt(&server, &ada, json!({ "rule": RULE })).await;
    assert_eq!(names(&found), ["outer.zip"]);
    let rule = &found["items"][0]["rules"][0];
    assert_eq!(rule["inside"], "inner.zip › notes/list.txt", "{rule}");
    assert_eq!(
        rule["strings"][1]["before"],
        "see updates.cobalt.example. see "
    );
    assert_eq!((&found["unsure"], &found["seen"]), (&json!(0), &json!(1)));

    // Nobody can say what is in an archive with a password.
    let mut locked = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default();
    let options = options.with_aes_encryption(zip::AesMode::Aes256, "not in any list");
    locked.start_file("list.txt", options).unwrap();
    locked.write_all(text.as_bytes()).unwrap();
    let locked = locked.finish().unwrap().into_inner();
    item.sha256 = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&locked));
    let store = server.state.filestore();
    store.put(&item.sha256, &locked).await.unwrap();
    db.put_quarantine_item(&item).unwrap();
    let (_, found) = hunt(&server, &ada, json!({ "rule": RULE })).await;
    assert_eq!((&found["found"], &found["unsure"]), (&json!(0), &json!(1)));

    // Cleaning packs an archive again, so another file goes out, with the same list in it.
    let page = b"<html><body>Lists<script>run()</script></body></html>";
    let sent = zip(&[("list.txt", text.as_bytes()), ("page.html", page)]);
    let sent = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, sent);
    let body = json!({
        "filename": "sent.zip", "content_base64": sent, "policy": "one-way-low-to-high",
        "classification": "TLP:CLEAR", "target_classification": "TLP:GREEN",
    });
    let (status, reply) = server
        .call(&ada, "post", "/api/v4/transfer/submit", &body)
        .await;
    assert_eq!(status, 200, "{reply}");
    let reply: Value = serde_json::from_str(&reply).unwrap();
    let transfer = &reply["api_response"]["transfer"];
    assert_eq!(transfer["status"], "approved_released", "{transfer}");
    assert_ne!(transfer["clean_sha256"], transfer["sha256"]);
    let (_, found) = hunt(&server, &ada, json!({ "rule": RULE })).await;
    assert_eq!(names(&found), ["sent.zip"]);
    let went_out = &found["items"][0]["went_out"];
    assert_eq!(went_out["with_it"], 1, "{went_out}");
    assert_eq!(
        went_out["sha256"],
        hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&text))
    );
}

#[tokio::test]
async fn a_hunt_says_what_it_did_not_look_at() {
    let server = Server::new();
    let ada = server.person("ada", true);
    for (name, content) in [("old.txt", "old"), ("gone.txt", "gone"), ("new.txt", "new")] {
        let content = format!("{content} updates.cobalt.example");
        submit(&server, &ada, name, &content, "TLP:CLEAR").await;
    }
    let large = format!("{}updates.cobalt.example", "x".repeat(33 << 20));
    server
        .state
        .filestore()
        .put(&sha256(&large), large.as_bytes())
        .await
        .unwrap();
    let db = server.engine.db();
    let mut file = db
        .get_file(&sha256("old updates.cobalt.example"))
        .unwrap()
        .unwrap();
    let mut large_file = file.clone();
    large_file.sha256 = sha256(&large);
    db.put_file(&large_file).unwrap();
    file.seen_last -= chrono::Duration::days(8);
    file.seen_first = file.seen_last;
    db.put_file(&file).unwrap();
    let gone = sha256("gone updates.cobalt.example");
    assert!(server.state.filestore().delete(&gone).await.unwrap());

    let (_, found) = hunt(&server, &ada, json!({ "rule": RULE, "days": 7 })).await;
    // The end of a large file is looked at too. Nobody gave this one a name.
    let mut names = names(&found);
    names.sort_unstable();
    assert_eq!(names, [sha256(&large).as_str(), "new.txt"]);
    let numbers = ["files", "seen", "found", "gone", "unsure"].map(|n| found[n].as_u64().unwrap());
    assert_eq!(numbers, [3, 3, 2, 1, 0]);
}

#[tokio::test]
async fn rules_with_a_mistake_are_refused() {
    let server = Server::new();
    let ada = server.person("ada", true);
    for rule in [
        "",
        "rule X { condition: }",
        "rule X { condition: $a }",
        &"x".repeat(2 << 20),
    ] {
        let (status, said) = call(&server, &ada, "post", "", &json!({ "rule": rule })).await;
        assert!([400, 413].contains(&status), "{said}");
        assert!(!said.as_str().unwrap().is_empty());
    }
    let (_, list) = call(&server, &ada, "get", "", &Value::Null).await;
    assert_eq!(list["total"], 0);
}

fn sha256(content: &str) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(content))
}

/// Of a large archive, only some files are kept as files of their own.
#[tokio::test]
async fn files_in_a_submitted_archive_that_were_not_taken_out_are_searched() {
    use std::io::Write;
    let server = Server::new();
    let (ada, bob) = (server.person("ada", true), server.person("bob", false));
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for number in 0..60 {
        let options = zip::write::SimpleFileOptions::default();
        zip.start_file(format!("{number}.txt"), options).unwrap();
        let text = if number == 57 {
            "see updates.cobalt.example"
        } else {
            "nothing"
        };
        zip.write_all(format!("{text} {number}").repeat(9).as_bytes())
            .unwrap();
    }
    let bytes = zip.finish().unwrap().into_inner();
    let content = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &bytes);
    let body = json!({
        "content_base64": content, "filename": "all.zip", "params": { "classification": "TLP:CLEAR" },
    });
    let (status, reply) = server.call(&ada, "post", "/api/v4/submit", &body).await;
    assert_eq!(status, 200, "{reply}");
    let (id, found) = hunt(&server, &bob, json!({ "rule": RULE })).await;
    let archive = found["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["name"] == "all.zip");
    let is_found = archive.is_some_and(|archive| archive["rules"][0]["inside"] == "57.txt");
    assert!(is_found || names(&found).contains(&"57.txt"), "{found}");

    // Somebody submits the same file with a higher marking. What the hunt found is not shown any more.
    for item in found["items"].as_array().unwrap() {
        let sha256 = item["sha256"].as_str().unwrap();
        let mut file = server.engine.db().get_file(sha256).unwrap().unwrap();
        file.classification = "TLP:RED".to_string();
        server.engine.db().put_file(&file).unwrap();
    }
    let (_, now) = call(&server, &bob, "get", &format!("/{id}"), &Value::Null).await;
    assert_eq!(
        (names(&now), now["withheld"].as_u64()),
        (vec![], found["found"].as_u64())
    );
}
