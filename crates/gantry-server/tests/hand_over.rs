//! Files only leave if that can be recorded, and only as they were approved.

#[path = "support/server.rs"]
mod server;

use gantry_models::{FileInfo, TransferQuarantineItem};
use gantry_store::BlobStore;
use serde_json::{json, Value};
use server::Server;
use sha2::{Digest, Sha256};

const CONTENT: &[u8] = b"Approved for release";

/// Store `CONTENT` as a TLP:RED file and as an approved transfer. Returns the download paths.
async fn store_content(server: &Server) -> [String; 3] {
    let storage = server.engine.storage();
    let sha256 = hex::encode(Sha256::digest(CONTENT));
    storage.filestore.put(&sha256, CONTENT).await.unwrap();
    let now = chrono::Utc::now();
    let file: FileInfo = serde_json::from_value(json!({
        "sha256": sha256, "sha1": "", "md5": "", "size": CONTENT.len(), "file_type": "text/plain",
        "ssdeep": "", "mime": null, "magic": "", "entropy": 0.0, "ascii": "", "hex": "",
        "seen_first": now, "seen_last": now, "seen_count": 1, "classification": "TLP:RED",
    }))
    .unwrap();
    storage.db.put_file(&file).unwrap();
    let transfer: TransferQuarantineItem = serde_json::from_value(json!({
        "id": "tx-1", "filename": "plan.txt", "sha256": sha256, "clean_sha256": sha256,
        "size": CONTENT.len(), "submitter": "jo", "status": "approved_released",
        "classification": "TLP:CLEAR", "target_classification": "TLP:CLEAR",
        "policy_name": "bidirectional-controlled", "profile_name": "default",
        "gatekeeper_summary": { "cdr": { "outcome": "clean" } },
    }))
    .unwrap();
    storage.db.put_quarantine_item(&transfer).unwrap();
    [
        format!("/api/v4/file/download/{sha256}"),
        format!("/api/v4/file/hex/{sha256}"),
        "/api/v4/transfer/quarantine/tx-1/download".to_string(),
    ]
}

#[tokio::test]
async fn nothing_is_handed_over_that_cannot_be_recorded() {
    let server = Server::new();
    let boss = server.person("boss", true);
    let paths = store_content(&server).await;
    let get = async |path: &str| server.call(&boss, "get", path, &Value::Null).await;
    for path in &paths {
        let (status, body) = get(path).await;
        assert_eq!(status, 200, "{path}: {body}");
    }

    let data_dir = server.engine.storage().filestore.root().parent().unwrap();
    let disk = rusqlite::Connection::open(data_dir.join("gantry.db")).unwrap();
    disk.execute_batch(
        "CREATE TRIGGER full BEFORE INSERT ON audit_log
         BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END;",
    )
    .unwrap();
    for path in &paths {
        let (status, body) = get(path).await;
        assert_eq!(status, 503, "{path}: {body}");
        assert!(body.contains("audit log"), "{path}: {body}");
        assert!(!body.contains("Approved for"), "{path}: {body}");
    }
    let (_, metrics) = get("/metrics").await;
    assert!(
        metrics.contains("gantry_audit_write_failures_total 3"),
        "{metrics}"
    );
    let (_, status) = get("/api/v4/system/status").await;
    let status: Value = serde_json::from_str(&status).unwrap();
    assert_eq!(status["api_response"]["audit_write_failures"], 3);
    assert_eq!(status["api_response"]["audit_log_works"], false);
}

#[tokio::test]
async fn a_released_file_that_changed_on_disk_is_not_handed_over() {
    let server = Server::new();
    let boss = server.person("boss", true);
    let [_, _, download] = store_content(&server).await;
    let filestore = &server.engine.storage().filestore;
    let path = filestore
        .shard_path(&hex::encode(Sha256::digest(CONTENT)))
        .unwrap();
    std::fs::write(path, b"Something else").unwrap();
    let (status, body) = server.call(&boss, "get", &download, &Value::Null).await;
    assert_eq!(status, 500, "{body}");
    assert!(!body.contains("Something else"));
}
