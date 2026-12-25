//! If a file that went out turns out to be malicious later, somebody is told, however it went out and
//! whatever it was in.

#[path = "support/server.rs"]
mod server;

use std::io::{Cursor, Write};
use std::sync::{Arc, Mutex};

use axum::body::{to_bytes, Body};
use axum::http::{header, Request};
use chrono::Utc;
use gantry_server::look_back::look_back;
use gantry_server::{serve_icap, IcapMetrics};
use md5::Md5;
use serde_json::{json, Value};
use server::Server;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;

const LIST: &str = "name,town\nJo,Dubbo\nSam,Orange\n";

fn zip(files: &[(&str, &str)]) -> Vec<u8> {
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, content) in files {
        let options = zip::write::SimpleFileOptions::default();
        zip.start_file(*name, options).unwrap();
        zip.write_all(content.as_bytes()).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

fn md5(bytes: &[u8]) -> String {
    hex::encode(Md5::digest(bytes))
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Put a file on the badlist, as a feed does.
fn put_bad(server: &Server, hashes: Value, says: &str) {
    let entry = serde_json::from_value(json!({
        "id": hashes.to_string(), "type": "file", "hashes": hashes,
        "classification": "TLP:CLEAR", "added": Utc::now(), "updated": Utc::now(),
        "sources": [{ "name": "ACSC", "type": "external", "reason": [says] }],
    }))
    .unwrap();
    server.engine.db().put_badlist(&entry).unwrap();
}

/// Submit a transfer, and return its ID and status.
async fn transfer(
    server: &Server,
    who: &str,
    name: &str,
    bytes: &[u8],
    policy: &str,
) -> (String, String) {
    let part = |name: &str, value: &str| {
        format!("--edge\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n")
    };
    let mut body = part("policy", policy).into_bytes();
    body.extend(part("classification", "TLP:CLEAR").into_bytes());
    body.extend(part("target_classification", "TLP:GREEN").into_bytes());
    body.extend(part("target_domain", "Partner agency").into_bytes());
    body.extend(
        format!(
            "--edge\r\nContent-Disposition: form-data; name=\"bin\"; filename=\"{name}\"\r\n\r\n"
        )
        .into_bytes(),
    );
    body.extend(bytes);
    body.extend(b"\r\n--edge--\r\n");
    let request = Request::builder()
        .method("POST")
        .uri("/api/v4/transfer/submit")
        .header(header::CONTENT_TYPE, "multipart/form-data; boundary=edge")
        .header(header::COOKIE, who)
        .body(Body::from(body))
        .unwrap();
    let response = server.app.clone().oneshot(request).await.unwrap();
    let reply = to_bytes(response.into_body(), 32 << 20).await.unwrap();
    let reply: Value = serde_json::from_slice(&reply).unwrap();
    let text = |name: &str| {
        let found = reply["api_response"]["transfer"][name].as_str();
        found
            .unwrap_or_else(|| panic!("{name}: {reply}"))
            .to_string()
    };
    (text("id"), text("status"))
}

async fn call(server: &Server, who: &str, method: &str, path: &str, body: &Value) -> (u16, Value) {
    let path = format!("/api/v4/look-back{path}");
    let (status, reply) = server.call(who, method, &path, body).await;
    let reply: Value = serde_json::from_str(&reply).unwrap();
    let said = if status == 200 {
        "api_response"
    } else {
        "api_error_message"
    };
    (status, reply[said].clone())
}

#[tokio::test]
async fn a_released_archive_is_found_by_the_hash_of_a_file_in_it() {
    let server = Server::new();
    let admin = server.person("ada", true);
    let archive = zip(&[("towns/list.csv", LIST), ("read me.txt", "Lists of towns.")]);
    let (id, status) = transfer(
        &server,
        &admin,
        "towns.zip",
        &archive,
        "one-way-low-to-high",
    )
    .await;
    assert_eq!(status, "approved_released");
    assert_eq!(look_back(&server.state).unwrap(), 0);

    put_bad(&server, json!({ "md5": md5(LIST.as_bytes()) }), "Emotet");
    assert_eq!(look_back(&server.state).unwrap(), 1);
    assert_eq!(look_back(&server.state).unwrap(), 0, "it is reported once");
    let (_, found) = call(&server, &admin, "get", "", &Value::Null).await;
    assert_eq!(
        (&found["open"], &found["items"][0]["times"]),
        (&json!(1), &json!(1))
    );
    let finding = &found["items"][0];
    assert_eq!(finding["outer_name"], "towns.zip");
    assert_eq!(finding["outer_sha256"], sha256(&archive));
    assert!(
        finding["name"].as_str().unwrap().ends_with("list.csv"),
        "{finding}"
    );
    assert_eq!(finding["why"], "On the badlist: ACSC says Emotet");
    let passage = &finding["passages"][0];
    assert_eq!(passage["transfer_id"], id);
    assert_eq!(passage["receiver"], "Partner agency");
    assert_eq!(passage["sender"], "ada");
    assert_eq!(
        passage["clean_sha256"],
        Value::Null,
        "nothing had to be cleaned"
    );
    assert_eq!(passage["received"], "as_it_was");

    // Somebody deals with it.
    let path = format!("/{}", finding["id"].as_str().unwrap());
    let body = json!({ "is_closed": true, "note": "Partner agency deleted it." });
    let (status, closed) = call(&server, &admin, "post", &path, &body).await;
    assert_eq!((status, &closed["reviews"][0]["by"]), (200, &json!("ada")));
    let (_, found) = call(&server, &admin, "get", "", &Value::Null).await;
    assert_eq!(found["open"], 0);
    let review = &found["items"][0]["reviews"][0];
    assert_eq!(review["note"], "Partner agency deleted it.");

    // The names of senders and files are not for everybody.
    let person = server.person("bo", false);
    for (method, path, body) in [
        ("get", String::new(), Value::Null),
        ("post", path, json!({ "is_closed": false })),
        ("post", "/ask".to_string(), json!({ "hashes": [] })),
    ] {
        let (status, _) = call(&server, &person, method, &path, &body).await;
        assert_eq!(status, 403, "{method} {path}");
    }
    let log = server.engine.db().list_audit_logs(50, 0, None).unwrap().0;
    let log = serde_json::to_string(&log).unwrap();
    assert!(log.contains("lookback.finding") && log.contains("lookback.review"));
}

#[tokio::test]
async fn a_held_transfer_counts_once_it_is_approved() {
    let server = Server::new();
    let admin = server.person("ada", true);
    let mut reviewer = server.engine.db().get_user("ada").unwrap().unwrap();
    reviewer.username = "rae".to_string();
    server.engine.db().put_user(&reviewer).unwrap();
    let session = server.engine.db().create_session("rae", 3600).unwrap();
    let reviewer = format!("gantry_session={}", session.token);

    let policy = json!({
        "name": "down", "allow_high_to_low": true, "allow_low_to_high": true,
        "require_human_approval_low_to_high": true, "required_approvals": 1,
    });
    let path = "/api/v4/transfer/policy/down";
    let (status, reply) = server.call(&admin, "put", path, &policy).await;
    assert_eq!(status, 200, "{reply}");
    let (id, status) = transfer(&server, &admin, "list.csv", LIST.as_bytes(), "down").await;
    assert_eq!(status, "pending_review");
    let ask = json!({ "hashes": [sha256(LIST.as_bytes()), "  ", "not a hash"] });
    let (_, answer) = call(&server, &admin, "post", "/ask", &ask).await;
    assert_eq!(answer["items"], json!({}), "it has not gone out");
    assert_eq!(
        (&answer["asked"], &answer["not_hashes"]),
        (&json!(1), &json!(["not a hash"]))
    );

    let path = format!("/api/v4/transfer/quarantine/{id}/review");
    let review = json!({ "action": "approve", "justification": "Checked by hand." });
    let (status, reply) = server.call(&reviewer, "post", &path, &review).await;
    assert_eq!(status, 200, "{reply}");
    let (_, answer) = call(&server, &admin, "post", "/ask", &ask).await;
    let went_out = &answer["items"][sha256(LIST.as_bytes())][0];
    assert_eq!(went_out["passages"][0]["transfer_id"], id, "{answer}");
}

#[tokio::test]
async fn a_later_scan_that_finds_malware_counts_too() {
    let server = Server::new();
    let admin = server.person("ada", true);
    let (_, status) = transfer(
        &server,
        &admin,
        "list.csv",
        LIST.as_bytes(),
        "one-way-low-to-high",
    )
    .await;
    assert_eq!(status, "approved_released");
    let hash = sha256(LIST.as_bytes());
    let result: gantry_models::AnalysisResult = serde_json::from_value(json!({
        "key": format!("{hash}.New.v1"), "sha256": hash, "service_name": "NewEngine",
        "service_version": "1", "classification": "TLP:CLEAR", "created": Utc::now(), "score": 1000,
        "sections": [{
            "title_text": "x", "classification": "TLP:CLEAR", "subsections": [],
            "heuristic": { "heur_id": "N-1", "name": "Known loader", "score": 1000 },
        }],
    }))
    .unwrap();
    server.engine.db().put_result(&result).unwrap();
    assert_eq!(look_back(&server.state).unwrap(), 1);
    let (_, found) = call(&server, &admin, "get", "", &Value::Null).await;
    assert_eq!(
        found["items"][0]["why"],
        "A later scan with NewEngine found: Known loader"
    );
}

#[tokio::test]
async fn downloads_through_the_web_gateway_are_remembered_and_pages_are_not() {
    let server = Server::new();
    let admin = server.person("ada", true);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    tokio::spawn(serve_icap(
        listener,
        server.engine.clone(),
        Arc::new(IcapMetrics::new()),
        "default".to_string(),
        std::future::pending(),
    ));
    let archive = zip(&[("list.csv", LIST)]);
    for (name, kind, body) in [
        ("towns.zip", "application/zip", archive.as_slice()),
        ("index.html", "text/html", b"<p>Towns</p>".as_slice()),
    ] {
        let ask = format!(
            "GET http://files.example.org/{name} HTTP/1.1\r\nHost: files.example.org\r\n\r\n"
        );
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        let mut request = format!(
            "RESPMOD icap://{addr}/respmod ICAP/1.0\r\nHost: {addr}\r\nX-Client-IP: 10.1.2.3\r\n\
             X-Client-Username: jo\r\nConnection: close\r\n\
             Encapsulated: req-hdr=0, res-hdr={}, res-body={}\r\n\r\n{ask}{head}{:x}\r\n",
            ask.len(),
            ask.len() + head.len(),
            body.len()
        )
        .into_bytes();
        request.extend(body);
        request.extend(b"\r\n0\r\n\r\n");
        let mut stream = TcpStream::connect(&addr).await.unwrap();
        stream.write_all(&request).await.unwrap();
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.unwrap();
        let reply = String::from_utf8_lossy(&reply);
        assert!(
            reply.starts_with("ICAP/1.0 200") && !reply.contains("403"),
            "{reply}"
        );
    }
    assert_eq!(server.engine.db().passages_on_record().unwrap().0, 1);
    let ask = json!({ "hashes": [md5(LIST.as_bytes())] });
    let (_, answer) = call(&server, &admin, "post", "/ask", &ask).await;
    let passage = &answer["items"][md5(LIST.as_bytes())][0]["passages"][0];
    assert_eq!(passage["channel"], "web", "{answer}");
    assert_eq!(passage["name"], "towns.zip");
    assert_eq!(
        (&passage["sender"], &passage["receiver"]),
        (&json!("files.example.org"), &json!("jo"))
    );
}

#[tokio::test]
async fn a_copy_that_still_has_the_malicious_file_in_it_is_not_called_clean() {
    let server = Server::new();
    let admin = server.person("ada", true);
    let page = "<h1>Tender</h1><p>Closing on Friday.</p><script>x()</script>";
    // Cleaning changes the page, so the archive is packed again. The list in it stays as it is.
    let archive = zip(&[("list.csv", LIST), ("page.html", page)]);
    let (_, status) = transfer(&server, &admin, "a.zip", &archive, "one-way-low-to-high").await;
    assert_eq!(status, "approved_released");
    for (bytes, received) in [(LIST, "still_inside"), (page, "cleaned")] {
        let hash = md5(bytes.as_bytes());
        let ask = json!({ "hashes": [hash] });
        let (_, answer) = call(&server, &admin, "post", "/ask", &ask).await;
        let got = &answer["items"][&hash][0]["passages"][0];
        assert_eq!(got["received"], received, "{answer}");
        assert!(got["clean_sha256"].is_string(), "both were in a copy");
    }
}

/// A mail server that keeps what it gets: who it is for, and the message.
async fn mail_server() -> (String, Arc<Mutex<Vec<(String, String)>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let kept = Arc::new(Mutex::new(Vec::new()));
    let mails = kept.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let mails = mails.clone();
            tokio::spawn(async move {
                let mut stream = BufReader::new(stream);
                stream.write_all(b"220 ready\r\n").await.unwrap();
                let (mut to, mut text, mut in_data) = (String::new(), String::new(), false);
                let mut line = String::new();
                while stream.read_line(&mut line).await.is_ok_and(|n| n > 0) {
                    let reply = match line.trim_end() {
                        "." if in_data => {
                            in_data = false;
                            let mail = (to.clone(), std::mem::take(&mut text));
                            mails.lock().unwrap().push(mail);
                            "250 kept\r\n"
                        }
                        _ if in_data => {
                            text.push_str(&line);
                            ""
                        }
                        "DATA" => {
                            in_data = true;
                            "354 go on\r\n"
                        }
                        said => {
                            if let Some(receiver) = said.strip_prefix("RCPT TO:") {
                                to = receiver.trim_matches(['<', '>']).to_string();
                            }
                            "250 fine\r\n"
                        }
                    };
                    line.clear();
                    stream.write_all(reply.as_bytes()).await.unwrap();
                }
            });
        }
    });
    (addr, kept)
}

#[tokio::test]
async fn those_who_can_deal_with_it_get_a_mail() {
    let (addr, mails) = mail_server().await;
    std::env::set_var("GANTRY_NOTIFY_SMTP_ADDR", addr);
    let server = Server::new();
    let admin = server.person("ada", true);
    server.person("bo", false);
    server.person("cai", false);
    let mut approver = server.engine.db().get_user("cai").unwrap().unwrap();
    approver.roles.push("approver".to_string());
    server.engine.db().put_user(&approver).unwrap();
    let list = "name,town\nAlex,Broken Hill\n";
    transfer(
        &server,
        &admin,
        "mailed.csv",
        list.as_bytes(),
        "one-way-low-to-high",
    )
    .await;
    put_bad(&server, json!({ "md5": md5(list.as_bytes()) }), "Emotet");
    assert_eq!(look_back(&server.state).unwrap(), 1);

    // An approver whose clearance does not reach what is marked GREEN learns that from nobody.
    let list = "name,town\nRobin,Cobar\n";
    let archive = zip(&[("list.csv", list)]);
    transfer(
        &server,
        &admin,
        "mailed.zip",
        &archive,
        "one-way-low-to-high",
    )
    .await;
    let entry: Value = json!({
        "id": "secret source", "type": "file", "hashes": { "md5": md5(list.as_bytes()) },
        "classification": "TLP:RED", "added": Utc::now(), "updated": Utc::now(), "sources": [],
    });
    let entry = serde_json::from_value(entry).unwrap();
    server.engine.db().put_badlist(&entry).unwrap();
    assert_eq!(look_back(&server.state).unwrap(), 1);

    let mut sent = Vec::new();
    for _ in 0..100 {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        sent = mails.lock().unwrap().clone();
        sent.retain(|(_, text)| text.contains("went out: ") && text.contains("mailed."));
        if sent.len() >= 3 {
            break;
        }
    }
    sent.sort();
    let to: Vec<&str> = sent.iter().map(|(to, _)| to.as_str()).collect();
    assert_eq!(
        to,
        ["ada@example.test", "ada@example.test", "cai@example.test"]
    );
    let (_, text) = &sent[2];
    for part in [
        "Subject: [Gantry] Malicious file went out: mailed.csv [TLP:CLEAR]",
        "On the badlist: ACSC says Emotet.",
        "Partner agency got the malicious file.",
    ] {
        assert!(text.contains(part), "{part} is not in {text}");
    }
    let red = sent.iter().find(|(_, text)| text.contains("mailed.zip"));
    assert!(red.unwrap().1.contains("[TLP:RED]"));
}
