//! A backup that is made while Gantry works can be checked and restored.

use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use gantry_core::GantryEngine;
use gantry_models::SubmissionParams;
use gantry_server::backup;
use gantry_store::{AtRestCipher, BlobStore, Storage};
use sha2::{Digest, Sha256};

fn engine(dir: &Path, cipher: Option<AtRestCipher>) -> GantryEngine {
    let storage = Storage::open_with_cipher(dir, Default::default(), cipher).unwrap();
    let engine = GantryEngine::with_defaults(storage);
    engine.bootstrap().unwrap();
    engine
}

async fn scan(engine: &GantryEngine, text: &str) -> String {
    let params = SubmissionParams::default();
    engine
        .submit_and_wait(text.as_bytes().to_vec(), "note.txt", params, "jo")
        .await
        .unwrap();
    hex::encode(Sha256::digest(text))
}

fn stored(dir: &Path, sha256: &str) -> std::path::PathBuf {
    let shard: Vec<&str> = (0..4).map(|i| &sha256[i..=i]).collect();
    dir.join("filestore").join(shard.join("/")).join(sha256)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_backup_made_during_work_has_every_file_that_it_names() {
    let (data, backups, new) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let engine = engine(data.path(), None);
    let first = scan(&engine, "The first note").await;
    let is_done = Arc::new(AtomicBool::new(false));
    let work = {
        let (engine, is_done) = (engine.clone(), is_done.clone());
        tokio::spawn(async move {
            let mut n = 0;
            while !is_done.load(Ordering::Relaxed) {
                scan(&engine, &format!("Note number {n}")).await;
                n += 1;
            }
            n
        })
    };
    let mut made = Vec::new();
    for _ in 0..3 {
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        let (from, to) = (data.path().to_path_buf(), backups.path().to_path_buf());
        made.push(
            tokio::task::spawn_blocking(move || backup::create(&from, &to).unwrap())
                .await
                .unwrap(),
        );
    }
    is_done.store(true, Ordering::Relaxed);
    assert!(work.await.unwrap() > 3);

    for (n, (directory, manifest)) in made.iter().enumerate() {
        assert_eq!(manifest.missing_files, [""; 0]);
        assert_eq!(manifest.unchanged_files > 0, n > 0, "{manifest:?}");
        let (_, problems) = backup::verify(directory).unwrap();
        assert_eq!(problems, [""; 0]);
    }
    assert!(made[2].1.files > made[0].1.files);

    let target = new.path().join("data");
    backup::restore(&made[2].0, &target).unwrap();
    let restored = self::engine(&target, None);
    let content = restored.filestore().get(&first).await.unwrap().unwrap();
    assert_eq!(content, b"The first note");
    assert!(restored.db().verify_audit_chain().unwrap().valid);
    // Older backups do not change when files are shared with newer ones.
    fs::remove_dir_all(&made[0].0).unwrap();
    assert!(backup::verify(&made[2].0).unwrap().1.is_empty());
}

#[tokio::test]
async fn damage_is_found_and_never_restored() {
    let (data, backups) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let engine = engine(data.path(), None);
    let note = scan(&engine, "A note").await;
    let fresh = |n: usize| {
        let root = backups.path().join(n.to_string());
        backup::create(data.path(), &root).unwrap().0
    };
    type Damage<'a> = Box<dyn Fn(&Path) + 'a>;
    let damage: [(&str, Damage); 6] = [
        (
            "is damaged",
            Box::new(|b: &Path| fs::write(stored(b, &note), "Another").unwrap()),
        ),
        (
            "is missing",
            Box::new(|b: &Path| fs::remove_file(stored(b, &note)).unwrap()),
        ),
        (
            "gantry.db is damaged",
            Box::new(|b: &Path| {
                let mut db = fs::read(b.join("gantry.db")).unwrap();
                let middle = db.len() / 2;
                db[middle] ^= 0xff;
                fs::write(b.join("gantry.db"), db).unwrap();
            }),
        ),
        (
            "SHA256SUMS has been changed",
            Box::new(|b: &Path| {
                let sums = fs::read_to_string(b.join("SHA256SUMS")).unwrap();
                let fewer: Vec<&str> = sums.lines().skip(1).collect();
                fs::write(b.join("SHA256SUMS"), fewer.join("\n") + "\n").unwrap();
            }),
        ),
        (
            "not part of the backup",
            Box::new(|b: &Path| {
                fs::write(b.join("filestore/extra"), "x").unwrap();
            }),
        ),
        (
            "altered",
            Box::new(|b: &Path| {
                // Somebody who can also write new digests is found by the audit log.
                let db = rusqlite::Connection::open(b.join("gantry.db")).unwrap();
                db.execute_batch("DROP TRIGGER IF EXISTS trg_audit_log_no_update; DROP TRIGGER IF EXISTS trg_audit_log_no_delete;").unwrap();
                for name in db
                .prepare("SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'audit_log'")
                .unwrap()
                .query_map([], |r| r.get::<_, String>(0))
                .unwrap()
                .flatten()
                .collect::<Vec<_>>()
            {
                db.execute_batch(&format!("DROP TRIGGER \"{name}\"")).unwrap();
            }
                db.execute("UPDATE audit_log SET actor = 'somebody else'", [])
                    .unwrap();
                drop(db);
                rewrite_sums(b);
            }),
        ),
    ];
    engine
        .db()
        .append_audit_log("jo", "test", "x", "success", serde_json::json!({}))
        .unwrap();
    for (n, (expected, damage)) in damage.iter().enumerate() {
        let directory = fresh(n);
        damage(&directory);
        let (_, problems) = backup::verify(&directory).unwrap();
        assert!(
            problems.iter().any(|p| p.contains(expected)),
            "{expected}: {problems:?}"
        );
        let target = backups.path().join(format!("restored-{n}"));
        assert!(backup::restore(&directory, &target).is_err());
        assert!(!target.exists(), "{expected}");
    }

    // Nothing is overwritten, but the keys may be there already.
    let directory = fresh(100);
    let target = backups.path().join("restored");
    fs::create_dir(&target).unwrap();
    fs::write(target.join("gantry.master.key"), "key").unwrap();
    let connectors = target.join("connectors");
    fs::create_dir(&connectors).unwrap();
    fs::write(connectors.join("waiting.pdf"), "x").unwrap();
    assert!(backup::restore(&directory, &target).is_err());
    fs::remove_file(connectors.join("waiting.pdf")).unwrap();
    fs::create_dir(target.join("filestore")).unwrap();
    // So may the empty directories of a new volume.
    backup::restore(&directory, &target).unwrap();
    let err = backup::restore(&directory, &target).unwrap_err();
    assert!(err.to_string().contains("is not empty"), "{err:#}");
    let inside = data.path().join("backups");
    let err = backup::create(data.path(), &inside).unwrap_err();
    assert!(err.to_string().contains("inside"), "{err:#}");
}

/// As somebody would who wants a changed backup to pass.
fn rewrite_sums(backup: &Path) {
    let path = backup.join("SHA256SUMS");
    let sums = fs::read_to_string(&path).unwrap();
    let sums: String = sums
        .lines()
        .map(|line| {
            let (_, file) = line.split_once("  ").unwrap();
            let digest = hex::encode(Sha256::digest(fs::read(backup.join(file)).unwrap()));
            format!("{digest}  {file}\n")
        })
        .collect();
    fs::write(&path, &sums).unwrap();
    let path = backup.join("backup.json");
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    manifest["sums_sha256"] = hex::encode(Sha256::digest(sums)).into();
    fs::write(&path, manifest.to_string()).unwrap();
}

#[tokio::test]
async fn an_encrypted_backup_names_its_key_and_shows_no_content() {
    let (data, backups) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let cipher = AtRestCipher::from_env_or_file_with(data.path(), true, false)
        .unwrap()
        .unwrap();
    let engine = engine(data.path(), Some(cipher.clone()));
    // As at start-up.
    engine.db().verify_or_store_master_key(false).unwrap();
    let note = scan(&engine, "Nobody may read this in a backup").await;
    let (directory, manifest) = backup::create(data.path(), backups.path()).unwrap();
    assert_eq!(manifest.master_key_id.as_deref(), Some(cipher.key_id()));
    assert!(!directory.join("gantry.master.key").exists());
    let copy = fs::read(stored(&directory, &note)).unwrap();
    assert!(!copy.windows(6).any(|w| w == b"Nobody"));
    assert!(backup::verify(&directory).unwrap().1.is_empty());

    let target = backups.path().join("data");
    backup::restore(&directory, &target).unwrap();
    let restored = self::engine(&target, Some(cipher));
    let content = restored.filestore().get(&note).await.unwrap().unwrap();
    assert_eq!(content, b"Nobody may read this in a backup");
}
