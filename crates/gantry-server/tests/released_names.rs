//! A file that cleaning made another kind of file leaves under a name that fits.

#[path = "support/server.rs"]
mod server;

use std::io::{Cursor, Write};

use axum::body::{to_bytes, Body};
use axum::http::{header, Request};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Value};
use server::Server;
use tower::ServiceExt;
use zip::write::SimpleFileOptions;

fn document_with_macros() -> Vec<u8> {
    let types = "http://schemas.openxmlformats.org/package/2006/content-types";
    let relations = "http://schemas.openxmlformats.org/package/2006/relationships";
    let parts = [
        (
            "[Content_Types].xml",
            format!("<Types xmlns=\"{types}\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.ms-word.document.macroEnabled.main+xml\"/><Override PartName=\"/word/vbaProject.bin\" ContentType=\"application/vnd.ms-office.vbaProject\"/></Types>"),
        ),
        (
            "_rels/.rels",
            format!("<Relationships xmlns=\"{relations}\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/></Relationships>"),
        ),
        (
            "word/document.xml",
            "<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body><w:p><w:r><w:t>Plan</w:t></w:r></w:p></w:body></w:document>".to_string(),
        ),
        (
            "word/_rels/document.xml.rels",
            format!("<Relationships xmlns=\"{relations}\"><Relationship Id=\"rId1\" Type=\"http://schemas.microsoft.com/office/2006/relationships/vbaProject\" Target=\"vbaProject.bin\"/></Relationships>"),
        ),
        ("word/vbaProject.bin", "macros".to_string()),
    ];
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, content) in parts {
        zip.start_file(name, SimpleFileOptions::default()).unwrap();
        zip.write_all(content.as_bytes()).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

async fn call(server: &Server, who: &str, method: &str, path: &str, body: Value) -> Value {
    let path = format!("/api/v4/transfer/{path}");
    let (status, reply) = server.call(who, method, &path, &body).await;
    assert_eq!(status, 200, "{path}: {reply}");
    serde_json::from_str::<Value>(&reply).unwrap()["api_response"].clone()
}

#[tokio::test]
async fn a_document_without_its_macros_is_no_longer_called_one_with_macros() {
    let server = Server::new();
    let (ada, bea) = (server.person("ada", true), server.person("bea", true));
    let policy = json!({
        "name": "any", "allow_low_to_high": true, "allow_lateral": true,
        "max_target_classification": "TLP:RED", "require_human_approval_low_to_high": true,
    });
    call(&server, &ada, "put", "policy/any", policy).await;
    let sent = json!({
        "filename": "Q3 plan.docm", "content_base64": STANDARD.encode(document_with_macros()),
        "policy": "any", "profile": "email-gateway", "classification": "TLP:CLEAR", "target_classification": "TLP:AMBER",
    });
    let sent = call(&server, &ada, "post", "submit", sent).await;
    let transfer = &sent["transfer"];
    // The profile holds what may be dangerous, and a reviewer can release the cleaned copy.
    assert_eq!(
        transfer["reasons"],
        json!(["manual_hold", "threat_score_exceeded"]),
        "{sent}"
    );
    assert_eq!(transfer["filename"], "Q3 plan.docm");
    assert_eq!(transfer["clean_filename"], "Q3 plan.docx", "{sent}");

    let id = transfer["id"].as_str().unwrap();
    let decision = json!({ "action": "approve", "justification": "read it" });
    call(
        &server,
        &bea,
        "post",
        &format!("quarantine/{id}/review"),
        decision,
    )
    .await;
    let request = Request::builder()
        .uri(format!("/api/v4/transfer/quarantine/{id}/download"))
        .header(header::COOKIE, &ada)
        .body(Body::empty())
        .unwrap();
    let response = server.app.clone().oneshot(request).await.unwrap();
    let name = response.headers()[header::CONTENT_DISPOSITION]
        .to_str()
        .unwrap();
    assert!(
        name.contains("Q3 plan.docx") && !name.contains("docm"),
        "{name}"
    );
    let file = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    let found = gantry_identify::identify_bytes_with_name(&file, Some("Q3 plan.docx"));
    assert_eq!(found.file_type, "document/office/word");

    let receipt = call(
        &server,
        &ada,
        "get",
        &format!("quarantine/{id}/receipt"),
        Value::Null,
    )
    .await;
    assert_eq!(receipt["manifest"]["filename"], "Q3 plan.docx");
}
