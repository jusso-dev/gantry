//! The background job that removes files and records whose time is up.

use gantry_core::run_housekeeping_once;
use gantry_markings::ClassificationEngine;
use gantry_models::TransferQuarantineItem;
use gantry_store::Storage;
use serde_json::json;

fn rejected(n: usize) -> TransferQuarantineItem {
    let when = chrono::Utc::now() - chrono::Duration::minutes(n as i64);
    serde_json::from_value(json!({
        "id": format!("tx-{n:04}"), "filename": "a.pdf", "sha256": format!("{n:064x}"),
        "size": 1, "file_type": "document/pdf", "source_domain": "a", "target_domain": "b",
        "classification": "TLP:RED", "target_classification": "TLP:CLEAR",
        "direction": "high_to_low", "policy_name": "p", "profile_name": "default",
        "submitter": "alice", "status": "rejected", "reasons": [], "reason_details": [],
        "created_at": when, "updated_at": when,
        "quarantine_file_rel": format!("held/{n:04}.pdf"),
    }))
    .unwrap()
}

/// Only the newest 500 used to be looked at, so on a busy system older files stayed for good.
#[tokio::test]
async fn copies_of_rejected_files_are_deleted_however_many_there_are() {
    let dir = tempfile::tempdir().unwrap();
    let storage = Storage::open(dir.path(), ClassificationEngine::default()).unwrap();
    let held = storage
        .filestore
        .root()
        .parent()
        .unwrap()
        .join("transfers/held");
    std::fs::create_dir_all(&held).unwrap();
    for n in 0..650 {
        storage.db.put_quarantine_item(&rejected(n)).unwrap();
        std::fs::write(held.join(format!("{n:04}.pdf")), b"classified").unwrap();
    }
    let left = || std::fs::read_dir(&held).unwrap().count();
    assert_eq!(left(), 650);
    run_housekeeping_once(&storage).await;
    assert_eq!(left(), 0);
    assert!(storage
        .db
        .quarantine_items_to_clean_up(1)
        .unwrap()
        .is_empty());
}

#[cfg(unix)]
#[tokio::test]
async fn a_file_that_cannot_be_deleted_is_tried_again() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let storage = Storage::open(dir.path(), ClassificationEngine::default()).unwrap();
    let held = storage
        .filestore
        .root()
        .parent()
        .unwrap()
        .join("transfers/held");
    std::fs::create_dir_all(&held).unwrap();
    storage.db.put_quarantine_item(&rejected(1)).unwrap();
    let file = held.join("0001.pdf");
    std::fs::write(&file, b"classified").unwrap();

    std::fs::set_permissions(&held, std::fs::Permissions::from_mode(0o555)).unwrap();
    run_housekeeping_once(&storage).await;
    std::fs::set_permissions(&held, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(file.exists());
    run_housekeeping_once(&storage).await;
    assert!(!file.exists());
}
