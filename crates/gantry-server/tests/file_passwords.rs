//! A password that comes with a file is used, or whoever sent it is told why not.

#[path = "support/server.rs"]
mod server;

use std::io::Write;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request};
use serde_json::json;
use server::Server;
use tower::ServiceExt;
use zip::write::SimpleFileOptions;
use zip::AesMode;

const PASSWORD: &str = "Caf\u{e9} \u{1f511}";
const PROTECT: &str = "/api/v4/cdr/protect?format=json&name=a.zip";
const TRANSFER: &str = "/api/v4/transfer/submit?filename=a.zip&policy=one-way-low-to-high&classification=TLP:CLEAR&target_classification=TLP:GREEN";

fn locked_zip() -> Vec<u8> {
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let options = SimpleFileOptions::default().with_aes_encryption(AesMode::Aes256, PASSWORD);
    zip.start_file("a.txt", options).unwrap();
    zip.write_all(b"Minutes of the meeting").unwrap();
    zip.finish().unwrap().into_inner()
}

async fn post(
    server: &Server,
    who: &str,
    path: &str,
    kind: &str,
    password: Option<&[u8]>,
    body: Vec<u8>,
) -> (u16, String) {
    let mut request = Request::builder()
        .method("POST")
        .uri(path)
        .header(header::COOKIE, who)
        .header(header::CONTENT_TYPE, kind);
    if let Some(password) = password {
        request = request.header("X-File-Password", password);
    }
    let request = request.body(Body::from(body)).unwrap();
    let response = server.app.clone().oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let body = to_bytes(response.into_body(), 32 << 20).await.unwrap();
    (status, String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test]
async fn passwords_with_accents_open_the_file() {
    let server = Server::new();
    let admin = server.person("root", true);
    let raw = "application/octet-stream";
    for (password, opens) in [
        (Some(PASSWORD), true),
        (Some("wrong"), false),
        (None, false),
    ] {
        let password = password.map(str::as_bytes);
        let (status, body) = post(&server, &admin, PROTECT, raw, password, locked_zip()).await;
        assert_eq!(status, 200, "{body}");
        let is_open = !body.contains("\"sanitized_base64\":null");
        assert_eq!(is_open, opens, "{password:?}: {body}");
    }
    let password = Some(PASSWORD.as_bytes());
    let (status, body) = post(&server, &admin, TRANSFER, raw, password, locked_zip()).await;
    assert!(
        status == 200 && body.contains("\"released\":true"),
        "{status} {body}"
    );
}

#[tokio::test]
async fn passwords_that_cannot_be_used_are_refused() {
    let server = Server::new();
    let admin = server.person("root", true);
    let long = "x".repeat(257);
    let form = |password: &str| {
        format!("--F\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n{password}\r\n--F\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n\r\nHello\r\n--F--\r\n")
            .into_bytes()
    };
    let raw = "application/octet-stream";
    let multipart = "multipart/form-data; boundary=F";
    let submit = "/api/v4/submit";
    for path in [PROTECT, TRANSFER, submit] {
        let (kind, body) = if path == submit {
            (multipart, form(""))
        } else {
            (raw, b"Hello".to_vec())
        };
        for (password, why) in [
            (long.as_bytes(), "longer than 256 bytes"),
            (b"caf\xE9", "not UTF-8"),
        ] {
            let (status, answer) =
                post(&server, &admin, path, kind, Some(password), body.clone()).await;
            assert!(
                status == 400 && answer.contains(why),
                "{path}: {status} {answer}"
            );
        }
        let (status, answer) = post(&server, &admin, path, multipart, None, form(&long)).await;
        assert!(
            status == 400 && answer.contains("longer than"),
            "{path}: {status} {answer}"
        );
        // Blank is the same as none.
        let (status, answer) = post(&server, &admin, path, multipart, Some(b" "), form(" ")).await;
        assert_eq!(status, 200, "{path}: {answer}");
    }
    let transfer = json!({ "filename": "a.txt", "content": "Hello", "password": long });
    let (status, answer) = server
        .call(&admin, "post", "/api/v4/transfer/submit", &transfer)
        .await;
    assert!(
        status == 400 && answer.contains("longer than"),
        "{status} {answer}"
    );
}
