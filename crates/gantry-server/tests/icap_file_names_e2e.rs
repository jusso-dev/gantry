//! A disguised file must not get through ICAP, whichever header carries the disguise.

use std::sync::Arc;

use gantry_core::GantryEngine;
use gantry_markings::ClassificationEngine;
use gantry_server::{serve_icap, IcapMetrics};
use gantry_store::Storage;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn start() -> (String, TempDir) {
    let dir = TempDir::new().unwrap();
    let storage = Storage::open(dir.path(), ClassificationEngine::default()).unwrap();
    let engine = GantryEngine::with_defaults(storage);
    engine.bootstrap().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    tokio::spawn(serve_icap(
        listener,
        engine,
        Arc::new(IcapMetrics::new()),
        "strict".to_string(),
        std::future::pending(),
    ));
    (addr, dir)
}

/// The whole answer to one ICAP request.
async fn exchange(addr: &str, method: &str, req: &str, res: Option<&str>, body: &[u8]) -> String {
    let headers = format!("{req}{}", res.unwrap_or(""));
    let parts = match res {
        Some(_) => format!(
            "req-hdr=0, res-hdr={}, res-body={}",
            req.len(),
            headers.len()
        ),
        None => format!("req-hdr=0, req-body={}", headers.len()),
    };
    let mut frame = format!(
        "{method} icap://{addr}/{} ICAP/1.0\r\nHost: {addr}\r\nEncapsulated: {parts}\r\n\r\n{headers}{:x}\r\n",
        method.to_lowercase(),
        body.len()
    )
    .into_bytes();
    frame.extend_from_slice(body);
    frame.extend_from_slice(b"\r\n0\r\n\r\n");
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(&frame).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut out = Vec::new();
    stream.read_to_end(&mut out).await.unwrap();
    String::from_utf8_lossy(&out).into_owned()
}

/// Returns `blocked`, `harmful` when the body came back with its active part, or `safe`.
async fn send(addr: &str, method: &str, req: &str, res: Option<&str>, body: &[u8]) -> String {
    let text = exchange(addr, method, req, res, body).await;
    let outcome = text
        .lines()
        .find_map(|l| l.strip_prefix("X-Gantry-CDR-Outcome: "))
        .unwrap_or_else(|| panic!("no outcome in {text}"));
    let harmful = ["gantry-test", "onerror", "<script"]
        .iter()
        .any(|needle| text.contains(needle));
    match outcome {
        "disallowed" => "blocked",
        _ if harmful => "harmful",
        _ => "safe",
    }
    .to_string()
}

async fn respond(addr: &str, url: &str, headers: &str, body: &[u8]) -> String {
    let req = format!("GET {url} HTTP/1.1\r\nHost: files.example.invalid\r\n\r\n");
    let res = format!(
        "HTTP/1.1 200 OK\r\n{headers}Content-Length: {}\r\n\r\n",
        body.len()
    );
    send(addr, "RESPMOD", &req, Some(&res), body).await
}

#[tokio::test]
async fn disguised_downloads_are_blocked() {
    let (addr, _dir) = start().await;
    let email =
        b"From: a@example.com\r\nSubject: x\r\nTo: b@example.com\r\n\r\necho gantry-test\r\n";
    let page =
        b"From: a@example.com\r\nSubject: x\r\nTo: b@example.com\r\n\r\n<script>1</script>\r\n";
    let hidden = b"<html><body><svg></svg><![CDATA[><script>1</script>]]></body></html>";
    let image = b"<img src=x onerror=1>";
    let octet = "Content-Type: application/octet-stream\r\n";
    let named = |n: &str| format!("{octet}Content-Disposition: attachment; filename={n}\r\n");

    let mut cases: Vec<(&str, String, &[u8])> = vec![
        ("/a.bat", octet.into(), email),
        ("/a.bat", "Content-Type: message/rfc822\r\n".into(), email),
        (
            "/a.bat",
            "Content-Type: text/html\r\n".into(),
            b"echo gantry-test\r\n",
        ),
        ("/a.html", octet.into(), page),
        ("/a.html", "Content-Type: text/html\r\n".into(), page),
        ("/a.html", "Content-Type: text/html\r\n".into(), hidden),
        ("/page", "Content-Type: text/html\r\n".into(), hidden),
        ("/a.csv", "Content-Type: text/html\r\n".into(), image),
        ("/a.txt", String::new(), b"<div><img src=x onerror=1></div>"),
        (
            "/x",
            "Content-Type: text/html\r\nContent-Disposition: inline; filename=a.csv\r\n".into(),
            image,
        ),
        (
            "/x",
            "Content-Type: text/plain\r\nContent-Type: text/html\r\n".into(),
            image,
        ),
    ];
    for name in [
        "a.bat",
        "a.js",
        "\"a.txt;.bat\"",
        "\"a%2Ebat\"",
        "\"=?utf-8?B?YS5iYXQ=?=\"",
        "a.eml; filename*=UTF-8''a.bat",
        "a.bat; filename*=UTF-8''a.eml",
        "\"a.bat.\"",
    ] {
        cases.push(("/x", named(name), email));
    }
    let mut leaks = Vec::new();
    for (url, headers, body) in cases {
        let outcome = respond(&addr, url, &headers, body).await;
        if outcome == "harmful" {
            leaks.push(format!("{url} {headers:?}: {outcome}"));
        }
    }
    assert!(leaks.is_empty(), "{}", leaks.join("\n"));
}

#[tokio::test]
async fn ordinary_traffic_still_passes() {
    let (addr, _dir) = start().await;
    let email = b"From: a@example.com\r\nSubject: x\r\nTo: b@example.com\r\nMIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nhello\r\n";
    let xml = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><a>1</a>";
    let cases: Vec<(&str, &str, &[u8])> = vec![
        (
            "/index.php",
            "Content-Type: text/html; charset=utf-8\r\n",
            b"<html><body><p>hello</p></body></html>",
        ),
        (
            "/cgi-bin/search.py?q=a",
            "Content-Type: text/html\r\n",
            b"<html><body><p>hello</p></body></html>",
        ),
        ("/", "Content-Type: text/html\r\n", b"<p>hello</p>"),
        ("/message.eml", "Content-Type: message/rfc822\r\n", email),
        ("/message", "Content-Type: message/rfc822\r\n", email),
        (
            "/export.report",
            "Content-Type: text/csv\r\n",
            b"a,b\r\n1,2\r\n",
        ),
        (
            "/x",
            "Content-Type: text/html\r\nContent-Disposition: attachment; filename=\"a.csv\"\r\n",
            b"a,b\r\n1,2\r\n",
        ),
        ("/service.asmx", "Content-Type: text/xml\r\n", xml),
        ("/notes.txt", "Content-Type: text/plain\r\n", b"hello\r\n"),
    ];
    let mut blocked = Vec::new();
    for (url, headers, body) in cases {
        let outcome = respond(&addr, url, headers, body).await;
        if outcome != "safe" {
            blocked.push(format!("{url} {headers:?}"));
        }
    }
    assert!(blocked.is_empty(), "{}", blocked.join("\n"));
}

#[tokio::test]
async fn uploads_stored_as_programs_are_not_taken_for_typed_text() {
    let (addr, _dir) = start().await;
    let request = |method: &str, path: &str, extra: &str| {
        format!("{method} {path} HTTP/1.1\r\nHost: files.example.invalid\r\nContent-Type: text/plain\r\n{extra}\r\n")
    };
    let named = "Content-Disposition: attachment; filename=run.bat\r\n";
    for (req, expected) in [
        (request("PUT", "/run.bat", ""), "blocked"),
        (request("POST", "/upload", named), "blocked"),
        (request("PUT", "/notes.txt", ""), "safe"),
        // The program that receives a form is not what the form is stored as.
        (request("POST", "/run.bat", ""), "safe"),
        (request("POST", "/index.html", ""), "safe"),
    ] {
        let outcome = send(&addr, "REQMOD", &req, None, b"echo hello\r\n").await;
        assert_eq!(outcome, expected, "{req}");
    }
}

#[tokio::test]
async fn disguised_uploads_are_blocked() {
    let (addr, _dir) = start().await;
    let email =
        "From: a@example.com\r\nSubject: x\r\nTo: b@example.com\r\n\r\necho gantry-test\r\n";
    for part in [
        "Content-Disposition: form-data; name=\"f\"; filename=\"a.bat\"\r\nContent-Type: message/rfc822",
        "Content-Disposition: form-data; name=\"f\"; filename=\"a.txt;.bat\"\r\nContent-Type: message/rfc822",
        "Content-Disposition: form-data; name=\"f\"; filename=\"a.eml\"; filename=\"a.bat\"",
    ] {
        let body = format!("--B\r\n{part}\r\n\r\n{email}\r\n--B--\r\n");
        let req = format!(
            "POST /upload HTTP/1.1\r\nHost: files.example.invalid\r\nContent-Type: multipart/form-data; boundary=B\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        assert_eq!(
            send(&addr, "REQMOD", &req, None, body.as_bytes()).await,
            "blocked",
            "{part}"
        );
    }
    let req = "PUT /share/a.bat HTTP/1.1\r\nHost: files.example.invalid\r\nContent-Type: message/rfc822\r\n\r\n";
    assert_eq!(
        send(&addr, "REQMOD", req, None, email.as_bytes()).await,
        "blocked"
    );
}

/// Browsers believe the character set in the header, so it has to be the one that Gantry read.
#[tokio::test]
async fn the_declared_character_set_is_the_one_that_was_inspected() {
    let (addr, _dir) = start().await;
    let page = b"<html><body><p>Hello</p></body></html>";
    for charset in ["iso-2022-jp", "utf-7", "shift_jis"] {
        let headers = format!("Content-Type: text/html; charset={charset}\r\n");
        assert_eq!(
            respond(&addr, "/", &headers, page).await,
            "blocked",
            "{charset}"
        );
    }

    let western = b"<html><body><p>Caf\xE9</p></body></html>";
    let request = "GET / HTTP/1.1\r\nHost: files.example.invalid\r\n\r\n";
    for headers in [
        "Content-Type: text/html; charset=iso-8859-1; a=b\r\n",
        "Content-Type: text/html; a=b;\r\n charset=\"ISO-8859-1\"\r\n",
        "Content-Type: text/html; a=b\r\n",
    ] {
        let response = format!("HTTP/1.1 200 OK\r\n{headers}X-Other: 1\r\n\r\n");
        let answer = exchange(&addr, "RESPMOD", request, Some(&response), western).await;
        assert!(
            answer.contains("\u{feff}<html><body><p>Café</p>"),
            "{answer}"
        );
        let kind = "\r\nContent-Type: text/html; a=b; charset=utf-8\r\nX-Other: 1\r\n";
        assert!(answer.contains(kind), "{answer}");
        assert!(!answer.to_lowercase().contains("iso-8859"), "{answer}");
    }

    let upload = b"--F\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.csv\"\r\n\
        Content-Type: text/csv; charset=windows-1252\r\n\r\nName\r\nZo\xEB Smith\r\n--F--\r\n";
    let request = "POST / HTTP/1.1\r\nHost: files.example.invalid\r\n\
        Content-Type: multipart/form-data; boundary=F\r\n\r\n";
    let answer = exchange(&addr, "REQMOD", request, None, upload).await;
    let part = "filename=\"a.csv\"\r\nContent-Type: text/csv; charset=utf-8\r\n\r\n\u{feff}Name\r\nZoë Smith\r\n--F--";
    assert!(answer.contains(part), "{answer}");
}
