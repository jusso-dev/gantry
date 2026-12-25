//! Deleting a submission removes its files and results as well, and nothing that others use.

use std::io::{Cursor, Write};
use std::time::Duration;

use gantry_core::GantryEngine;
use gantry_markings::ClassificationEngine;
use gantry_models::{QuarantineStatus, Submission, SubmissionParams, TransferQuarantineItem};
use gantry_store::{BlobStore, Storage};
use sha2::{Digest, Sha256};
use zip::write::SimpleFileOptions;

fn engine(dir: &std::path::Path) -> GantryEngine {
    let storage = Storage::open(dir, ClassificationEngine::default()).unwrap();
    let engine = GantryEngine::with_defaults(storage);
    engine.bootstrap().unwrap();
    engine
}

fn zipped(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, content) in entries {
        writer
            .start_file(*name, SimpleFileOptions::default())
            .unwrap();
        writer.write_all(content).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

fn sha256(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

async fn scan(engine: &GantryEngine, data: &[u8], name: &str) -> Submission {
    let params = SubmissionParams::default();
    engine
        .submit_and_wait(data.to_vec(), name, params, "analyst")
        .await
        .unwrap()
}

/// Whether anything about a file is left: its record, its results, and its content.
async fn traces(engine: &GantryEngine, data: &[u8]) -> (bool, bool, bool) {
    let sha256 = sha256(data);
    let db = engine.db();
    (
        db.get_file(&sha256).unwrap().is_some(),
        !db.get_results_for_sha256(&sha256).unwrap().is_empty(),
        engine.filestore().exists(&sha256).await.unwrap(),
    )
}

const GONE: (bool, bool, bool) = (false, false, false);
const KEPT: (bool, bool, bool) = (true, true, true);

#[tokio::test]
async fn files_go_with_the_last_submission_that_has_them() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path());
    let (shared, own) = (
        b"Minutes of a meeting".as_slice(),
        b"A file that was sent to the wrong system".as_slice(),
    );
    let first = zipped(&[("minutes.txt", shared), ("spill.txt", own)]);
    let second = zipped(&[("minutes.txt", shared)]);
    let first_sid = scan(&engine, &first, "first.zip").await.sid;
    let second_sid = scan(&engine, &second, "second.zip").await.sid;
    for data in [&first, &second, shared, own] {
        assert_eq!(traces(&engine, data).await, KEPT);
    }
    engine.filestore().forget_recent_puts();

    let deleted = engine.delete_submission(&first_sid, false).await.unwrap();
    assert!(deleted.existed);
    assert_eq!(deleted.kept_files, [sha256(shared)]);
    assert_eq!(deleted.deleted_files.len(), 2);
    for data in [first.as_slice(), own] {
        assert_eq!(traces(&engine, data).await, GONE);
    }
    // Not in the free parts of the database or in its log either.
    for file in ["gantry.db", "gantry.db-wal"] {
        let bytes = std::fs::read(dir.path().join(file)).unwrap();
        assert!(!bytes.windows(own.len()).any(|w| w == own), "{file}");
    }
    for data in [second.as_slice(), shared] {
        assert_eq!(traces(&engine, data).await, KEPT);
    }

    engine.delete_submission(&second_sid, false).await.unwrap();
    for data in [second.as_slice(), shared] {
        assert_eq!(traces(&engine, data).await, GONE);
    }
    assert!(
        !engine
            .delete_submission(&second_sid, false)
            .await
            .unwrap()
            .existed
    );
}

#[tokio::test]
async fn a_file_stays_while_a_transfer_waits_for_review() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path());
    let data = b"A report that is to be released";
    let sid = scan(&engine, data, "report.txt").await.sid;
    let now = chrono::Utc::now();
    let mut transfer: TransferQuarantineItem = serde_json::from_value(serde_json::json!({
        "id": "tx-1", "filename": "report.txt", "sha256": sha256(data),
        "size": data.len(), "file_type": "text/plain", "source_domain": "a", "target_domain": "b",
        "classification": "TLP:RED", "target_classification": "TLP:CLEAR",
        "direction": "high_to_low", "policy_name": "p", "profile_name": "default",
        "submitter": "alice", "status": "pending_review", "reasons": [], "reason_details": [],
        "created_at": now, "updated_at": now, "quarantine_file_rel": "",
    }))
    .unwrap();
    engine.db().put_quarantine_item(&transfer).unwrap();
    engine.filestore().forget_recent_puts();

    let deleted = engine.delete_submission(&sid, false).await.unwrap();
    assert_eq!(deleted.kept_files, [sha256(data)]);
    assert_eq!(traces(&engine, data).await, KEPT);

    transfer.status = QuarantineStatus::Rejected;
    engine.db().put_quarantine_item(&transfer).unwrap();
    engine
        .storage()
        .delete_submission(&sid, &[sha256(data)], false)
        .await
        .unwrap();
    assert_eq!(traces(&engine, data).await, GONE);
}

#[tokio::test]
async fn a_file_that_was_only_just_stored_goes_with_the_next_clean_up() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path());
    let data = b"Sent to the wrong system a moment ago";
    let sid = scan(&engine, data, "spill.txt").await.sid;

    engine.delete_submission(&sid, false).await.unwrap();
    assert_eq!(traces(&engine, data).await, (false, false, true));
    engine.filestore().forget_recent_puts();
    gantry_core::run_housekeeping_once(engine.storage()).await;
    assert_eq!(traces(&engine, data).await, GONE);
}

#[tokio::test]
async fn an_analysis_that_is_still_running_writes_nothing_back() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path());
    let inner: Vec<Vec<u8>> = (0..40)
        .map(|n| format!("Page {n} of a file that was sent to the wrong system").into_bytes())
        .collect();
    let names: Vec<String> = (0..inner.len()).map(|n| format!("page-{n}.txt")).collect();
    let entries: Vec<(&str, &[u8])> = names
        .iter()
        .zip(&inner)
        .map(|(name, data)| (name.as_str(), data.as_slice()))
        .collect();
    let archive = zipped(&entries);

    // At different moments of the analysis.
    for wait in [0, 5, 20, 60, 150] {
        let params = SubmissionParams::default();
        let submission = engine
            .submit_bytes(archive.clone(), "spill.zip", params, "analyst")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(wait)).await;
        engine
            .delete_submission(&submission.sid, false)
            .await
            .unwrap();
        while engine.active_submissions() > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        engine.filestore().forget_recent_puts();
        gantry_core::run_housekeeping_once(engine.storage()).await;
        for data in inner.iter().chain([&archive]) {
            assert_eq!(traces(&engine, data).await, GONE, "after {wait} ms");
        }
    }
}
