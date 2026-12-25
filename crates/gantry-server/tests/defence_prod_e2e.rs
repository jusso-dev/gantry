//! End-to-end Defence & Government Production Readiness tests:
//!
//! 1. AES-256-GCM Encryption at Rest (ISM-0459 / ISM-1080) verified on raw SQLite & filestore blobs
//! 2. Native HTTP TLS 1.3 + Mandatory Mutual TLS (mTLS) + HSTS + Built-in `--healthcheck`
//! 3. Persistent SQLite SIEM Outbox / Dead-Letter Queue (DLQ) & Live Collector-Recovery Replay
//! 4. Startup Crash Recovery for Stranded Jobs + ISM-0421 Passphrase Validation

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::{header, Request, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use chrono::Utc;
use gantry_core::{EngineConfig, GantryEngine};
use gantry_markings::ClassificationEngine;
use gantry_models::{
    SsoProviderConfig, Submission, SubmissionFile, SubmissionParams, SubmissionState,
    SubmissionTimes, User,
};
use gantry_server::enterprise_auth::validate_ism_passphrase;
use gantry_server::{
    build_router, load_http_tls_acceptor, run_healthcheck, AppState, RustlsTcpListener, TlsPeerAddr,
};
use gantry_store::{
    hash_password, is_encrypted_blob, is_encrypted_string, AtRestCipher, BlobStore, Datastore,
    LocalFileStore, SiemSinkRow, Storage, UserMfaRecord,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tempfile::tempdir;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tower::ServiceExt;

fn make_admin() -> User {
    User {
        username: "admin".to_string(),
        name: "Admin".to_string(),
        email: Some("admin@agency.gov.au".to_string()),
        classification: "TLP:CLEAR".to_string(),
        roles: vec!["administration".to_string(), "user".to_string()],
        is_admin: true,
        is_active: true,
        password_hash: hash_password("AdminPass!2026").unwrap(),
        api_keys: BTreeMap::new(),
        settings: gantry_models::UserSettings::default(),
        groups: vec![],
        created: Utc::now(),
        last_login: None,
    }
}

#[tokio::test]
async fn encryption_at_rest_protects_sqlite_secrets_and_filestore_blobs_on_disk() {
    let dir = tempdir().expect("tempdir");
    let cipher = AtRestCipher::from_env_or_file(dir.path(), true)
        .expect("create master key")
        .expect("cipher enabled");
    assert!(dir.path().join("gantry.master.key").exists());

    let storage = Storage::open_with_cipher(
        dir.path(),
        ClassificationEngine::default(),
        Some(cipher.clone()),
    )
    .expect("open encrypted storage");
    assert!(storage.db.is_encrypted());
    assert!(storage.filestore.is_encrypted());

    // 1. Write TOTP MFA secret, SIEM sink secret, SSO client secret, and classified filestore blob
    let mfa = UserMfaRecord {
        username: "alice".to_string(),
        secret_b32: "JBSWY3DPEHPK3PXP".to_string(),
        enabled: true,
        enrolled_at: Some(Utc::now()),
        last_used_step: Some(12345),
        recovery_hashes: vec!["hash1".to_string()],
    };
    storage.db.put_user_mfa(&mfa).unwrap();

    let sink_row = SiemSinkRow {
        id: "splunk-prod".to_string(),
        name: "Splunk Prod".to_string(),
        kind: "splunk_hec".to_string(),
        enabled: true,
        config_json: json!({ "hec_token": "splunk-super-secret-999" }).to_string(),
        updated_at: Utc::now(),
    };
    storage.db.put_siem_sink(&sink_row).unwrap();

    let sso = SsoProviderConfig {
        id: "entra-prod".to_string(),
        name: "Entra ID".to_string(),
        kind: "oidc".to_string(),
        enabled: true,
        issuer_url: "https://login.microsoftonline.com/tenant/v2.0".to_string(),
        authorization_endpoint: None,
        token_endpoint: None,
        jwks_uri: None,
        userinfo_endpoint: None,
        client_id: "client-id-1".to_string(),
        client_secret_env: Some("entra-super-secret-xyz".to_string()),
        redirect_uri: "https://gantry.defence.gov.au/api/v4/auth/sso/entra-prod/callback"
            .to_string(),
        scopes: vec!["openid".into()],
        group_claim: "groups".into(),
        role_mappings: BTreeMap::new(),
        clearance_mappings: BTreeMap::new(),
        allowed_tenant_ids: vec!["tenant".into()],
        allow_jit_provisioning: false,
        enforces_mfa: false,
        updated_at: Utc::now(),
    };
    storage.db.put_sso_provider(&sso).unwrap();

    let blob_plain = b"TOP SECRET QUARANTINE PAYLOAD BYTES 0123456789";
    let blob_sha = hex::encode(Sha256::digest(blob_plain));
    storage.filestore.put(&blob_sha, blob_plain).await.unwrap();

    // 2. Inspect raw SQLite columns directly to verify ZERO plaintext secrets exist on disk
    let raw_conn = rusqlite::Connection::open(dir.path().join("gantry.db")).unwrap();
    let raw_mfa: String = raw_conn
        .query_row(
            "SELECT secret_b32 FROM user_mfa WHERE username = 'alice'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(is_encrypted_string(&raw_mfa));
    assert!(!raw_mfa.contains("JBSWY3DPEHPK3PXP"));

    let raw_sink: String = raw_conn
        .query_row(
            "SELECT config_json FROM siem_sinks WHERE id = 'splunk-prod'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(is_encrypted_string(&raw_sink));
    assert!(!raw_sink.contains("splunk-super-secret-999"));

    let raw_sso: String = raw_conn
        .query_row(
            "SELECT data FROM sso_providers WHERE id = 'entra-prod'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(is_encrypted_string(&raw_sso));
    assert!(!raw_sso.contains("entra-super-secret-xyz"));

    // 3. Inspect raw filestore blob directly on disk to verify GNTE1 AES-256-GCM envelope
    let blob_path = storage.filestore.shard_path(&blob_sha).unwrap();
    let raw_blob = std::fs::read(&blob_path).unwrap();
    assert!(is_encrypted_blob(&raw_blob));
    assert!(!raw_blob
        .windows(b"TOP SECRET".len())
        .any(|w| w == b"TOP SECRET"));

    // 4. Transparently decrypt everything via Datastore & LocalFileStore
    assert_eq!(
        storage
            .db
            .get_user_mfa("alice")
            .unwrap()
            .unwrap()
            .secret_b32,
        "JBSWY3DPEHPK3PXP"
    );
    assert!(storage.db.list_siem_sinks().unwrap()[0]
        .config_json
        .contains("splunk-super-secret-999"));
    assert_eq!(
        storage
            .db
            .get_sso_provider("entra-prod")
            .unwrap()
            .unwrap()
            .client_secret_env
            .as_deref(),
        Some("entra-super-secret-xyz")
    );
    assert_eq!(
        storage.filestore.get(&blob_sha).await.unwrap().unwrap(),
        blob_plain
    );
    assert_eq!(
        storage.filestore.size(&blob_sha).await.unwrap(),
        Some(blob_plain.len() as u64)
    );
    assert_eq!(
        storage
            .filestore
            .get_range(&blob_sha, 4, 6)
            .await
            .unwrap()
            .unwrap(),
        (b"SECRET".to_vec(), blob_plain.len() as u64)
    );

    // 5. Wrong master key must fail closed on both DB secrets and blobs
    let wrong_cipher = AtRestCipher::generate();
    let wrong_db =
        Datastore::open_with_cipher(dir.path().join("gantry.db"), Some(wrong_cipher.clone()))
            .unwrap();
    assert!(wrong_db.get_user_mfa("alice").is_err());
    assert!(wrong_db.list_siem_sinks().is_err());
    let wrong_fs =
        LocalFileStore::new_with_cipher(dir.path().join("filestore"), Some(wrong_cipher)).unwrap();
    assert!(wrong_fs.get(&blob_sha).await.is_err());
}

#[tokio::test]
async fn native_https_tls13_mtls_hsts_and_healthcheck_e2e() {
    let dir = tempdir().expect("tempdir");

    // Generate real CA + server cert + valid client cert + rogue untrusted client cert
    let ca_cert = dir.path().join("ca.pem");
    let ca_key = dir.path().join("ca.key");
    let srv_cert = dir.path().join("srv.pem");
    let srv_key = dir.path().join("srv.key");
    let srv_csr = dir.path().join("srv.csr");
    let srv_ext = dir.path().join("srv.ext");
    let cli_cert = dir.path().join("cli.pem");
    let cli_key = dir.path().join("cli.key");
    let cli_csr = dir.path().join("cli.csr");
    let cli_ext = dir.path().join("cli.ext");
    let rogue_cert = dir.path().join("rogue.pem");
    let rogue_key = dir.path().join("rogue.key");

    std::fs::write(
        &srv_ext,
        "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
    )
    .unwrap();
    std::fs::write(
        &cli_ext,
        "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n",
    )
    .unwrap();

    let run_openssl = |args: &[&str]| {
        let status = std::process::Command::new("openssl")
            .args(args)
            .status()
            .expect("run openssl");
        assert!(status.success(), "openssl failed for args: {args:?}");
    };

    // CA
    run_openssl(&[
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-keyout",
        ca_key.to_str().unwrap(),
        "-out",
        ca_cert.to_str().unwrap(),
        "-days",
        "2",
        "-nodes",
        "-subj",
        "/CN=Gantry Test mTLS CA",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
    ]);
    // Server leaf
    run_openssl(&[
        "req",
        "-newkey",
        "rsa:2048",
        "-keyout",
        srv_key.to_str().unwrap(),
        "-out",
        srv_csr.to_str().unwrap(),
        "-nodes",
        "-subj",
        "/CN=localhost",
    ]);
    run_openssl(&[
        "x509",
        "-req",
        "-in",
        srv_csr.to_str().unwrap(),
        "-CA",
        ca_cert.to_str().unwrap(),
        "-CAkey",
        ca_key.to_str().unwrap(),
        "-CAcreateserial",
        "-out",
        srv_cert.to_str().unwrap(),
        "-days",
        "2",
        "-extfile",
        srv_ext.to_str().unwrap(),
    ]);
    // Valid client leaf signed by CA
    run_openssl(&[
        "req",
        "-newkey",
        "rsa:2048",
        "-keyout",
        cli_key.to_str().unwrap(),
        "-out",
        cli_csr.to_str().unwrap(),
        "-nodes",
        "-subj",
        "/CN=defence-operator-1",
    ]);
    run_openssl(&[
        "x509",
        "-req",
        "-in",
        cli_csr.to_str().unwrap(),
        "-CA",
        ca_cert.to_str().unwrap(),
        "-CAkey",
        ca_key.to_str().unwrap(),
        "-CAcreateserial",
        "-out",
        cli_cert.to_str().unwrap(),
        "-days",
        "2",
        "-extfile",
        cli_ext.to_str().unwrap(),
    ]);
    // Rogue self-signed client cert (NOT signed by CA)
    run_openssl(&[
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-keyout",
        rogue_key.to_str().unwrap(),
        "-out",
        rogue_cert.to_str().unwrap(),
        "-days",
        "2",
        "-nodes",
        "-subj",
        "/CN=rogue",
    ]);

    // Boot live Axum HTTPS mTLS server
    let storage = Storage::open(dir.path(), ClassificationEngine::default()).unwrap();
    let engine = GantryEngine::new(storage, EngineConfig::default());
    engine.bootstrap().unwrap();
    let state = AppState::new(engine, false, None, 500)
        .with_security(Vec::new(), None, true)
        .with_runtime_flags(false, false);
    let app = build_router(state);

    let acceptor = load_http_tls_acceptor(&srv_cert, &srv_key, Some(&ca_cert)).unwrap();
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp_listener.local_addr().unwrap();
    let tls_listener = RustlsTcpListener::new(tcp_listener, acceptor);
    let srv_handle = tokio::spawn(async move {
        axum::serve(
            tls_listener,
            app.into_make_service_with_connect_info::<TlsPeerAddr>(),
        )
        .await
        .unwrap();
    });

    let ca_pem = std::fs::read(&ca_cert).unwrap();
    let ca_reqwest = reqwest::Certificate::from_pem(&ca_pem).unwrap();

    // 1. Valid mTLS client cert -> 200 OK + HSTS header!
    let mut cli_bundle = std::fs::read(&cli_cert).unwrap();
    cli_bundle.push(b'\n');
    cli_bundle.extend_from_slice(&std::fs::read(&cli_key).unwrap());
    let cli_identity = reqwest::Identity::from_pem(&cli_bundle).unwrap();

    let mtls_client = reqwest::Client::builder()
        .add_root_certificate(ca_reqwest.clone())
        .identity(cli_identity)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let ok_resp = mtls_client
        .get(format!("https://localhost:{}/readyz", addr.port()))
        .send()
        .await
        .expect("mTLS request with valid client cert must succeed");
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let hsts = ok_resp
        .headers()
        .get(header::STRICT_TRANSPORT_SECURITY)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        hsts.contains("max-age=31536000"),
        "expected HSTS header on HTTPS, got: {hsts:?}"
    );

    // 2. Client WITHOUT client cert -> TLS handshake rejected!
    let no_cert_client = reqwest::Client::builder()
        .add_root_certificate(ca_reqwest.clone())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    assert!(
        no_cert_client
            .get(format!("https://localhost:{}/readyz", addr.port()))
            .send()
            .await
            .is_err(),
        "mTLS server must reject clients without a client certificate"
    );

    // 3. Client with untrusted rogue cert -> TLS handshake rejected!
    let mut rogue_bundle = std::fs::read(&rogue_cert).unwrap();
    rogue_bundle.push(b'\n');
    rogue_bundle.extend_from_slice(&std::fs::read(&rogue_key).unwrap());
    let rogue_identity = reqwest::Identity::from_pem(&rogue_bundle).unwrap();
    let rogue_client = reqwest::Client::builder()
        .add_root_certificate(ca_reqwest)
        .identity(rogue_identity)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    assert!(
        rogue_client
            .get(format!("https://localhost:{}/readyz", addr.port()))
            .send()
            .await
            .is_err(),
        "mTLS server must reject untrusted rogue client certificate"
    );

    srv_handle.abort();

    // 4. Built-in `--healthcheck` probe against live HTTP /readyz and dead port
    let hc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hc_addr = hc_listener.local_addr().unwrap();
    let hc_srv = tokio::spawn(async move {
        let r = Router::new().route("/readyz", axum::routing::get(|| async { StatusCode::OK }));
        axum::serve(hc_listener, r).await.unwrap();
    });
    run_healthcheck(&format!("http://{hc_addr}/readyz"))
        .await
        .expect("healthcheck must pass on 200 OK");
    hc_srv.abort();
    assert!(run_healthcheck("http://127.0.0.1:1/readyz").await.is_err());
}

#[tokio::test]
async fn persistent_siem_dlq_replay_crash_recovery_and_ism_password_policy_e2e() {
    // 1. Mock Splunk HEC with toggleable outage mode
    #[derive(Clone)]
    struct OutageSplunk {
        down: Arc<AtomicBool>,
        received: Arc<Mutex<Vec<Value>>>,
    }
    async fn handler(State(st): State<OutageSplunk>, Json(body): Json<Value>) -> StatusCode {
        if st.down.load(Ordering::SeqCst) {
            return StatusCode::SERVICE_UNAVAILABLE;
        }
        st.received.lock().await.push(body);
        StatusCode::OK
    }
    let down = Arc::new(AtomicBool::new(true));
    let received: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let splunk_addr = listener.local_addr().unwrap();
    let splunk_srv = tokio::spawn({
        let st = OutageSplunk {
            down: Arc::clone(&down),
            received: Arc::clone(&received),
        };
        async move {
            let r = Router::new()
                .route("/services/collector/event", post(handler))
                .with_state(st);
            axum::serve(listener, r).await.unwrap();
        }
    });

    let dir = tempdir().expect("tempdir");
    let storage = Storage::open(dir.path(), ClassificationEngine::default()).unwrap();

    // 2. Plant a stranded in-flight SubmissionState::Submitted row (simulating crash mid-scan)
    let stranded = Submission {
        sid: "stranded-crash-001".to_string(),
        state: SubmissionState::Submitted,
        classification: "TLP:CLEAR".to_string(),
        times: SubmissionTimes {
            submitted: Utc::now(),
            completed: None,
        },
        params: SubmissionParams::default(),
        files: vec![SubmissionFile {
            name: "inflight.pdf".to_string(),
            sha256: "0".repeat(64),
            size: 128,
        }],
        max_score: 0,
        file_count: 1,
        error_count: 0,
        results: Vec::new(),
        errors: Vec::new(),
        metadata: BTreeMap::new(),
        verdict: gantry_models::Verdict::Safe,
        verdict_votes: gantry_models::SubmissionVerdictVotes::default(),
        per_file_scores: BTreeMap::new(),
        expiry_ts: None,
        archived: false,
    };
    storage.db.put_submission(&stranded).unwrap();

    // Startup resumes interrupted submissions. This one's file was never stored, so it must end as
    // an error and not stay pending.
    let engine = GantryEngine::new(storage, EngineConfig::default());
    engine.bootstrap().unwrap();
    assert_eq!(engine.recover_interrupted_submissions().unwrap(), 1);
    let mut recovered = stranded;
    for _ in 0..100 {
        recovered = engine
            .db()
            .get_submission("stranded-crash-001")
            .unwrap()
            .unwrap();
        if recovered.state != SubmissionState::Submitted {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(recovered.state, SubmissionState::Error);

    engine.db().put_user(&make_admin()).unwrap();
    let cookie = format!(
        "gantry_session={}",
        engine
            .db()
            .create_session_with("admin", 3600, true)
            .unwrap()
            .token
    );
    let password_only = format!(
        "gantry_session={}",
        engine.db().create_session("admin", 3600).unwrap().token
    );
    let state = AppState::new(engine, false, None, 500)
        .with_runtime_flags(false, false)
        .with_defence_auth_policy(true, true);
    let app = build_router(state);

    // 3. Register Splunk HEC sink while collector is DOWN (503)
    let add_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/system/sinks")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(
                    json!({
                        "id": "splunk-dlq-test",
                        "name": "Splunk DLQ Sink",
                        "kind": "splunk_hec",
                        "url": format!("http://{splunk_addr}"),
                        "hec_token": "tok-dlq",
                        "min_score": 0
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(add_resp.status(), StatusCode::OK);

    // Trigger a CDR rebuild while Splunk is down -> retries exhaust -> persisted in SQLite DLQ!
    let cdr_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/cdr/protect?name=dlq-test.html&policy=default&format=json")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "text/html")
                .body(axum::body::Body::from(
                    b"<html><body><script>x()</script><p>Hi</p></body></html>".as_slice(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cdr_resp.status(), StatusCode::OK);

    // Wait for retries (100ms + 300ms) to exhaust and persist into SQLite DLQ
    let mut dlq_total = 0u64;
    for _ in 0..40 {
        let dlq_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v4/system/sinks/splunk-dlq-test/dlq")
                    .header(header::COOKIE, &cookie)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let dlq_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(dlq_resp.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        dlq_total = dlq_json["api_response"]["total"].as_u64().unwrap_or(0);
        if dlq_total >= 1 {
            assert_eq!(
                dlq_json["api_response"]["entries"][0]["event_type"],
                "cdr_rebuild"
            );
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        dlq_total, 1,
        "failed SIEM event must be persisted to SQLite DLQ"
    );

    // 4. Bring Splunk collector back online & replay DLQ via POST /api/v4/system/sinks/{id}/dlq/replay
    down.store(false, Ordering::SeqCst);
    let replay_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/system/sinks/splunk-dlq-test/dlq/replay")
                .header(header::COOKIE, &cookie)
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_resp.status(), StatusCode::OK);
    let replay_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(replay_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(replay_json["api_response"]["attempted"], 1);
    assert_eq!(replay_json["api_response"]["succeeded"], 1);
    assert_eq!(replay_json["api_response"]["failed"], 0);
    assert_eq!(replay_json["api_response"]["remaining"], 0);

    let recs = received.lock().await;
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0]["event"]["event_type"], "cdr_rebuild");

    // 5. ISM-0421 passphrase complexity validator (unit + live HTTP user-creation enforcement)
    assert!(validate_ism_passphrase("correct horse battery").is_ok());
    assert!(validate_ism_passphrase("Tr0ub4dor!").is_ok());
    assert!(validate_ism_passphrase("short1!").is_err());
    assert!(validate_ism_passphrase("alllowercase12").is_ok()); // 14 chars passphrase
    assert!(validate_ism_passphrase("alllowercase1").is_err()); // 13 chars, only 2 classes

    let weak_pw_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/user/operator_weak/")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(
                    json!({ "name": "Weak Op", "password": "weak1" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        weak_pw_resp.status(),
        StatusCode::BAD_REQUEST,
        "ISM-0421 must reject weak password via HTTP"
    );

    let strong_pw_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/user/operator_strong/")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(
                    json!({
                        "name": "Strong Op",
                        "password": "correct horse battery staple"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(strong_pw_resp.status(), StatusCode::OK);

    // 6. Mandatory MFA enforcement (--require-mfa) blocks quarantine review by admin without MFA
    let mfa_block_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/transfer/quarantine/nonexistent-q-id/review")
                .header(header::COOKIE, &password_only)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(
                    json!({ "action": "approve", "justification": "testing mfa gate" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        mfa_block_resp.status(),
        StatusCode::FORBIDDEN,
        "Approver without active TOTP MFA must be blocked before quarantine review when require_mfa is enabled"
    );

    splunk_srv.abort();
}
