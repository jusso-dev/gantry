//! SFTP pulls, run through the real OpenSSH `sftp` client and `sftp-server`.
//!
//! A shim named `sftp` replaces only the network: it starts `sftp-server` directly instead of
//! connecting over SSH. SMB uses a stand-in `smbclient` that prints the documented listing format.
//! This file holds a single test because it changes `PATH` for the whole process.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use axum::body::{to_bytes, Body};
use axum::http::{header, Method, Request, StatusCode};
use gantry_core::GantryEngine;
use gantry_markings::ClassificationEngine;
use gantry_server::{build_router, AppState};
use gantry_store::Storage;
use serde_json::{json, Value};
use tower::ServiceExt;

fn write_script(path: &Path, body: &str) {
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// Handles `ls`, `get`, and `del` against the directory passed with `-D`, which `smbclient` takes
/// relative to the share root.
const FAKE_SMBCLIENT: &str = r#"#!/bin/bash
while [ $# -gt 0 ]; do
  case "$1" in
    -A) grep -q '^password=hunter2$' "$2" || { echo NT_STATUS_LOGON_FAILURE; exit 1; }; shift ;;
    -D) cd "/$2" || exit 1; shift ;;
    -c) commands="$2"; shift ;;
  esac
  shift
done
IFS=';' read -ra parts <<< "$commands"
for part in "${parts[@]}"; do
  eval "set -- $part"
  case "$1" in
    rename) mv -- "$2" "$3" ;;
    get) cp -- "$2" "$3" ;;
    del) rm -- "$2" ;;
    ls)
      echo "  .                                   D        0  Wed Dec 23 10:11:12 2026"
      for f in *; do
        [ -f "$f" ] && printf '  %-34s  A %8d  Tue Dec  1 08:00:00 2026\n' "$f" "$(wc -c < "$f")"
      done
      printf '\n\t\t41152812 blocks of size 1024. 30000000 blocks available\n' ;;
  esac
done
"#;

#[test]
fn sftp_and_smb_connectors_pull_scan_and_clear_the_remote_folder() {
    let Some(server) = [
        "/usr/libexec/sftp-server",
        "/usr/lib/openssh/sftp-server",
        "/usr/libexec/openssh/sftp-server",
    ]
    .into_iter()
    .find(|p| Path::new(p).exists()) else {
        eprintln!("skipped: OpenSSH sftp-server is not installed");
        return;
    };

    let dir = tempfile::tempdir().unwrap();
    let bin = dir.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    write_script(
        &bin.join("sftp"),
        &format!("#!/bin/sh\nexec /usr/bin/sftp -b - -D {server}\n"),
    );
    write_script(&bin.join("smbclient"), FAKE_SMBCLIENT);
    std::env::set_var(
        "PATH",
        format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
    );
    std::env::set_var("GANTRY_MFT_TEST_SMB", "hunter2");

    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(pull_from_both(dir.path()));
}

async fn pull_from_both(dir: &Path) {
    let storage = Storage::open(dir.join("data"), ClassificationEngine::default()).unwrap();
    storage
        .db
        .seed_default_admin("test-admin-pw", storage.markings.restricted())
        .unwrap();
    let engine = GantryEngine::with_defaults(storage);
    engine.bootstrap().unwrap();
    let session = engine.db().create_session("admin", 3600).unwrap();
    let state = AppState::new(engine, false, None, 500).with_runtime_flags(false, false);
    let app = build_router(state.clone());
    let call = |method: Method, path: String, body: Value| {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::COOKIE, format!("gantry_session={}", session.token))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let app = app.clone();
        async move {
            let response = app.oneshot(request).await.unwrap();
            let status = response.status();
            let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
            let reply: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(status, StatusCode::OK, "{reply}");
            reply["api_response"].clone()
        }
    };

    for kind in ["sftp", "smb"] {
        let remote = dir.join(format!("remote {kind}"));
        std::fs::create_dir_all(remote.join("folder.csv")).unwrap();
        std::fs::write(remote.join("Bob's figures (1).csv"), "id\n1\n").unwrap();
        std::fs::write(remote.join("-dash.csv"), "id\n2\n").unwrap();
        std::fs::write(remote.join("upload.csv.filepart"), "id\n").unwrap();
        std::os::unix::fs::symlink("/etc/hosts", remote.join("link.csv")).unwrap();
        if kind == "smb" {
            // The stand-in follows links; a real server decides for itself.
            std::fs::remove_file(remote.join("link.csv")).unwrap();
        }

        call(
            Method::PUT,
            format!("/api/v4/transfer/connectors/{kind}"),
            json!({
                "id": kind, "name": kind, "kind": kind,
                "watch_subdir": format!("{kind}_in"),
                "output_subdir": format!("{kind}_out"),
                "quarantine_subdir": format!("{kind}_quar"),
                "target_classification": "TLP:AMBER",
                "mft_config": {
                    "endpoint": "files.example.test",
                    "username_or_client_id": "gantry",
                    "secret_env": if kind == "smb" { json!("GANTRY_MFT_TEST_SMB") } else { Value::Null },
                    "bucket_or_drive": "share",
                    "remote_inbound_path": remote.to_str().unwrap(),
                },
            }),
        )
        .await;

        // Too long to be renamed first, so it is ingested and left where it is.
        let long = format!("{}.csv", "n".repeat(236));
        std::fs::write(remote.join(&long), "id\n4\n").unwrap();
        // Left behind by a sweep that was interrupted after renaming the file.
        std::fs::write(remote.join("late.csv.0123456789ab.gantry-claim"), "id\n3\n").unwrap();
        // The sender replaces a file as soon as Gantry starts on it.
        let folder = remote.clone();
        let sender = std::thread::spawn(move || {
            let original = folder.join("-dash.csv");
            for _ in 0..4000 {
                if !original.exists() {
                    std::fs::write(&original, "id\n2\n22\n").unwrap();
                    return true;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            false
        });
        let run = || {
            call(
                Method::POST,
                format!("/api/v4/transfer/connectors/{kind}/run"),
                Value::Null,
            )
        };
        let report = run().await;
        assert_eq!(report["processed"], 4, "{kind}: {report}");
        assert_eq!(report["released"], 4, "{kind}: {report}");
        std::fs::remove_file(remote.join(&long)).unwrap();
        assert!(sender.join().unwrap(), "{kind}");
        assert_eq!(
            std::fs::read_to_string(remote.join("-dash.csv")).unwrap(),
            "id\n2\n22\n",
            "{kind}: the replacement was never read, so it must not be deleted"
        );
        let report = run().await;
        assert_eq!(report["released"], 1, "{kind}: {report}");

        let mut left: Vec<_> = std::fs::read_dir(&remote)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        let expected: &[&str] = if kind == "sftp" {
            &["folder.csv", "link.csv", "upload.csv.filepart"]
        } else {
            &["folder.csv", "upload.csv.filepart"]
        };
        assert_eq!(left, expected, "{kind}");

        let staging = dir.join("data/transfers").join(format!("{kind}_in"));
        assert_eq!(std::fs::read_dir(staging).unwrap().count(), 0, "{kind}");
        assert_eq!(
            state
                .db()
                .get_transfer_connector(kind)
                .unwrap()
                .unwrap()
                .last_error,
            None
        );
    }
}
