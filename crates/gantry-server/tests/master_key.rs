//! The master key can be changed, whatever happens on the way.

use std::fs;
use std::path::{Path, PathBuf};

use gantry_core::GantryEngine;
use gantry_models::SubmissionParams;
use gantry_server::{backup, master_key};
use gantry_store::{blob_key_id, AtRestCipher, BlobStore, DataDirLock, Storage, UserMfaRecord};
use serde_json::json;
use sha2::{Digest, Sha256};

fn open(dir: &Path) -> Storage {
    let cipher = AtRestCipher::from_env_or_file(dir, false).unwrap();
    Storage::open_with_cipher(dir, Default::default(), cipher).unwrap()
}

fn sha256(text: &str) -> String {
    hex::encode(Sha256::digest(text))
}

fn stored(dir: &Path, text: &str) -> PathBuf {
    let sha256 = sha256(text);
    let shard: Vec<&str> = (0..4).map(|i| &sha256[i..=i]).collect();
    dir.join("filestore").join(shard.join("/")).join(sha256)
}

fn key_id(dir: &Path) -> String {
    let key = fs::read_to_string(dir.join("gantry.master.key")).unwrap();
    let key = AtRestCipher::parse_key_material(&key).unwrap();
    key.key_id().to_string()
}

async fn scan(dir: &Path, text: &str) {
    let engine = GantryEngine::with_defaults(open(dir));
    engine.bootstrap().unwrap();
    engine
        .submit_and_wait(text.into(), "a.txt", SubmissionParams::default(), "jo")
        .await
        .unwrap();
}

/// That Gantry starts with the key in `dir`, and reads what is there.
async fn is_readable(dir: &Path, texts: &[&str]) {
    let storage = open(dir);
    storage.db.verify_or_store_master_key(false).unwrap();
    let mfa = storage.db.get_user_mfa("jo").unwrap().unwrap();
    assert_eq!(mfa.secret_b32, "JBSWY3DPEHPK3PXP");
    let service = storage.db.get_service("VirusTotal").unwrap().unwrap();
    let param = service.submission_params.iter();
    let param = param
        .filter(|p| p.name == "api_key")
        .map(|p| p.value.clone());
    assert_eq!(param.collect::<Vec<_>>(), [json!("CANARY-1")]);
    assert_eq!(service.config["api_key"], "CANARY-2");
    assert_eq!(service.config["base_url"], "https://vt.test");
    let policy = storage
        .db
        .get_directional_policy("external-exchange")
        .unwrap()
        .unwrap();
    assert_eq!(policy.decryption_passwords, ["CANARY-3"]);
    for text in texts {
        let content = storage.filestore.get(&sha256(text)).await.unwrap().unwrap();
        assert_eq!(content, text.as_bytes());
        let on_disk = fs::read(stored(dir, text)).unwrap();
        assert_eq!(blob_key_id(&on_disk), Some(key_id(dir)), "{text}");
    }
    assert!(storage.db.verify_audit_chain().unwrap().valid);
}

#[tokio::test]
async fn everything_is_encrypted_with_the_new_key_even_after_an_interruption() {
    let (data, other) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (dir, new_key) = (data.path(), other.path().join("new.key"));

    // Used without encryption at first. A file can look like an encrypted one.
    let texts = ["From before", "GNTE1 is how encrypted files start", "Later"];
    scan(dir, texts[0]).await;
    scan(dir, texts[1]).await;
    let mfa = UserMfaRecord {
        username: "jo".to_string(),
        secret_b32: "JBSWY3DPEHPK3PXP".to_string(),
        enabled: true,
        enrolled_at: None,
        last_used_step: None,
        recovery_hashes: Vec::new(),
    };
    let db = open(dir).db;
    db.put_user_mfa(&mfa).unwrap();
    // Secrets among other settings, one in each place where they can be.
    let mut service = db.get_service("VirusTotal").unwrap().unwrap();
    let param = service.submission_params.iter_mut();
    param
        .filter(|p| p.name == "api_key")
        .for_each(|p| p.value = json!("CANARY-1"));
    service
        .config
        .insert("api_key".to_string(), json!("CANARY-2"));
    service
        .config
        .insert("base_url".to_string(), json!("https://vt.test"));
    db.put_service(&service).unwrap();
    let mut policy = db
        .get_directional_policy("external-exchange")
        .unwrap()
        .unwrap();
    policy.decryption_passwords = vec!["CANARY-3".to_string()];
    db.put_directional_policy(&policy).unwrap();
    drop(db);
    let backups = other.path().join("backups");
    let (unencrypted, _) = backup::create(dir, &backups).unwrap();

    // Turned on, for new files and old ones.
    let first_key = other.path().join("first.key");
    let (done, _) = master_key::change(dir, &first_key).unwrap();
    assert!(done.files >= 2 && done.secrets == 4, "{done:?}");
    assert!(!has_canary(dir));
    let first = key_id(dir);
    scan(dir, texts[2]).await;
    is_readable(dir, &texts).await;
    next_second();
    let (encrypted, manifest) = backup::create(dir, &backups).unwrap();
    assert_eq!(manifest.master_key_id.as_ref(), Some(&first));
    assert_eq!(manifest.unchanged_files, 0);

    // A running Gantry keeps the key from being changed, and the other way around.
    let running = DataDirLock::shared(dir).unwrap();
    let err = master_key::change(dir, &new_key).unwrap_err();
    assert!(err.to_string().contains("Stop it first"), "{err:#}");
    drop(running);

    // The disk fails halfway.
    let blocked = stored(dir, texts[1]);
    let unreadable = std::os::unix::fs::PermissionsExt::from_mode(0o000);
    fs::set_permissions(&blocked, unreadable).unwrap();
    master_key::change(dir, &new_key).unwrap_err();
    assert_eq!(key_id(dir), first);
    let err = open(dir).db.verify_or_store_master_key(false).unwrap_err();
    assert!(err.to_string().contains("was interrupted"), "{err}");
    let another = other.path().join("another.key");
    let err = master_key::change(dir, &another).unwrap_err();
    assert!(err.to_string().contains("Finish that first"), "{err:#}");
    let readable = std::os::unix::fs::PermissionsExt::from_mode(0o600);
    fs::set_permissions(&blocked, readable).unwrap();

    // It goes on where it stopped. A file that nobody can read does not hold up the rest.
    fs::write(stored(dir, texts[0]), "damaged").unwrap();
    let (done, next) = master_key::change(dir, &new_key).unwrap();
    assert_eq!(done.unreadable.len(), 1, "{done:?}");
    assert!(next.contains(&first), "{next}");
    assert_ne!(key_id(dir), first);
    is_readable(dir, &texts[1..]).await;
    let kept = fs::read(dir.join(format!("gantry.master.key.{first}"))).unwrap();
    assert_eq!(kept, fs::read(&first_key).unwrap());
    let database = fs::read(dir.join("gantry.db")).unwrap();
    let old = format!("enc:v1:{first}");
    assert!(!database.windows(old.len()).any(|w| w == old.as_bytes()));

    // Backups go with the key of their time.
    next_second();
    let (newest, manifest) = backup::create(dir, &backups).unwrap();
    assert_eq!(manifest.unchanged_files, 0);
    for (backup, key, texts) in [
        (&unencrypted, None, &texts[..0]),
        (&encrypted, Some(&first_key), &texts[..]),
        (&newest, Some(&new_key), &texts[1..]),
    ] {
        let target = other.path().join(backup.file_name().unwrap());
        backup::restore(backup, &target).unwrap();
        if let Some(key) = key {
            fs::copy(key, target.join("gantry.master.key")).unwrap();
        }
        is_readable(&target, texts).await;
    }
    assert!(!has_canary(dir));

    // Without the key, the secrets are lost, but not the settings that they belong to.
    let lost = other.path().join("lost");
    backup::restore(&newest, &lost).unwrap();
    let storage =
        Storage::open_with_cipher(&lost, Default::default(), Some(AtRestCipher::generate()))
            .unwrap();
    storage.db.verify_or_store_master_key(false).unwrap_err();
    storage.db.verify_or_store_master_key(true).unwrap();
    let service = storage.db.get_service("VirusTotal").unwrap().unwrap();
    assert_eq!(service.config["api_key"], "");
    assert_eq!(service.config["base_url"], "https://vt.test");
    let policies = storage.db.list_directional_policies().unwrap();
    assert!(policies.len() >= 3 && policies.iter().all(|p| p.decryption_passwords.is_empty()));

    // Nothing is left to do.
    let (done, next) = master_key::change(dir, &new_key).unwrap();
    assert_eq!((done.files, done.secrets), (0, 0));
    assert!(next.contains("the same as before"), "{next}");
}

#[test]
fn secrets_that_were_stored_in_the_clear_are_encrypted_at_the_next_start() {
    let data = tempfile::tempdir().unwrap();
    let storage = open(data.path());
    let engine = GantryEngine::with_defaults(storage.clone());
    engine.bootstrap().unwrap();
    let mut service = storage.db.get_service("CapeSandbox").unwrap().unwrap();
    service.config.insert("token".to_string(), json!("CANARY"));
    storage.db.put_service(&service).unwrap();
    drop((engine, storage));
    assert!(has_canary(data.path()));

    let key = Some(AtRestCipher::generate());
    let storage = Storage::open_with_cipher(data.path(), Default::default(), key).unwrap();
    storage.db.verify_or_store_master_key(false).unwrap();
    assert!(!has_canary(data.path()));
    let service = storage.db.get_service("CapeSandbox").unwrap().unwrap();
    assert_eq!(service.config["token"], "CANARY");
}

/// Whether a secret can be read in the database file.
fn has_canary(dir: &Path) -> bool {
    let files = ["gantry.db", "gantry.db-wal"].map(|name| fs::read(dir.join(name)));
    let mut files = files.into_iter().flatten();
    files.any(|file| file.windows(6).any(|w| w == b"CANARY"))
}

/// Backups are named after the second.
fn next_second() {
    std::thread::sleep(std::time::Duration::from_millis(1100));
}
