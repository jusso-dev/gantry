//! What an organisation runs itself can be used: its certificates, its sandbox, and its webhooks.

use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::routing::{any, get};
use axum::Router;
use gantry_core::{validate_callback_url, GantryEngine};
use gantry_models::{SubmissionFull, SubmissionParams};
use gantry_server::{load_http_tls_acceptor, RustlsTcpListener};
use gantry_services::net_guard::{client_for, http_client, trust_authorities};
use gantry_services::{CapeSandboxService, VirusTotalService};
use gantry_store::Storage;
use serde_json::json;
use tokio::net::TcpListener;

fn openssl(dir: &Path, arguments: &str) {
    let made = Command::new("openssl")
        .current_dir(dir)
        .args(arguments.split(' '))
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");
}

#[tokio::test]
async fn certificates_from_the_own_authority_are_trusted() {
    let dir = tempfile::tempdir().unwrap();
    let key = "-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes";
    openssl(
        dir.path(),
        &format!("req -x509 {key} -days 2 -subj /CN=Agency-CA -keyout ca.key -out ca.pem"),
    );
    openssl(
        dir.path(),
        &format!("req {key} -subj /CN=localhost -keyout s.key -out s.csr"),
    );
    std::fs::write(
        dir.path().join("ext"),
        "subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE",
    )
    .unwrap();
    openssl(
        dir.path(),
        "x509 -req -in s.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile ext -out s.pem",
    );
    let file = |name: &str| dir.path().join(name);
    let acceptor = load_http_tls_acceptor(&file("s.pem"), &file("s.key"), None).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = Router::new().route("/", get(|| async { "hello" }));
    tokio::spawn(async move {
        axum::serve(RustlsTcpListener::new(listener, acceptor), app)
            .await
            .unwrap();
    });
    let url = format!("https://localhost:{port}/");
    let ask = async || http_client().build().unwrap().get(&url).send().await;
    assert!(ask().await.is_err());

    assert!(trust_authorities(b"no certificate".to_vec()).is_err());
    let authority = std::fs::read(file("ca.pem")).unwrap();
    assert_eq!(trust_authorities(authority).unwrap(), 1);
    assert_eq!(ask().await.unwrap().text().await.unwrap(), "hello");
    let (client, is_own_network) = client_for(&url, Duration::from_secs(5)).await.unwrap();
    assert!(is_own_network);
    assert!(client.get(&url).send().await.is_ok());
    // For another name, the certificate is as wrong as before.
    let other = url.replace("localhost", "127.0.0.1");
    assert!(client.get(&other).send().await.is_err());
}

/// Serve `app`, and return its address.
async fn serve(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

fn engine(dir: &Path) -> GantryEngine {
    let engine = GantryEngine::with_defaults(Storage::open(dir, Default::default()).unwrap());
    engine.bootstrap().unwrap();
    engine
}

async fn scan(engine: &GantryEngine, classification: &str) -> SubmissionFull {
    let params = SubmissionParams {
        classification: classification.to_string(),
        ..Default::default()
    };
    let submission = engine
        .submit_and_wait(b"A program".to_vec(), "a.txt", params, "jo")
        .await
        .unwrap();
    let full = engine.build_submission_full(&submission.sid, None).unwrap();
    full.unwrap()
}

/// The titles of what `service` says about a file.
fn titles(full: &SubmissionFull, service: &str) -> Vec<String> {
    let results = full.results.values();
    results
        .filter(|r| r.service_name == service)
        .flat_map(|r| &r.sections)
        .map(|s| s.title_text.clone())
        .collect()
}

#[tokio::test]
async fn a_report_of_the_sandbox_is_seen_when_it_is_ready() {
    // It does not know the file at first, then runs it, and then has a report.
    let step = Arc::new(AtomicUsize::new(0));
    let searches = step.clone();
    let app = Router::new()
        .route(
            "/apiv2/tasks/search/sha256/{sha256}/",
            get(move || async move {
                let known = json!([{ "id": 7, "status": "running" }]);
                let data = match searches.fetch_add(1, Ordering::Relaxed) {
                    0 => json!([]),
                    _ => known,
                };
                axum::Json(json!({ "error": false, "data": data }))
            }),
        )
        .route(
            "/apiv2/tasks/create/file/",
            any(|| async { axum::Json(json!({ "error": false, "data": { "task_ids": [7] } })) }),
        )
        .route(
            "/apiv2/tasks/get/report/7/json/",
            get(move || async move {
                axum::Json(match step.load(Ordering::Relaxed) {
                    2 => json!({ "error": true, "error_value": "Task is still being analyzed" }),
                    _ => json!({ "malscore": 9.0, "info": { "id": 7 } }),
                })
            }),
        );
    let url = serve(app).await;
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path());
    let cape = CapeSandboxService::with_config(url, None, true);
    engine.registry().register_native(Arc::new(cape));

    // On the own network, it may have files that no outside service may.
    for expected in [
        "CAPE is running this file (task #7)",
        "CAPE is running this file (task #7)",
        "9.0",
    ] {
        let full = scan(&engine, "TLP:RED").await;
        let titles = titles(&full, "CapeSandbox");
        assert!(
            titles.iter().any(|t| t.contains(expected)),
            "{expected}: {titles:?}"
        );
    }
}

#[tokio::test]
async fn a_lookup_that_failed_does_not_look_like_nothing_was_found() {
    for (status, expected) in [
        (404, None),
        (401, Some("does not accept the API key")),
        (429, Some("its limit is reached")),
        (500, Some("answered with an error (HTTP 500)")),
        (200, Some("not JSON")),
    ] {
        let status = axum::http::StatusCode::from_u16(status).unwrap();
        let app = Router::new().fallback(any(move || async move { (status, "?") }));
        let dir = tempfile::tempdir().unwrap();
        let engine = engine(dir.path());
        let service = VirusTotalService::with_config("key", serve(app).await);
        engine.registry().register_native(Arc::new(service));
        let full = scan(&engine, "TLP:CLEAR").await;
        let errors: Vec<_> = full
            .errors
            .values()
            .filter(|e| e.service_name == "VirusTotal")
            .map(|e| e.message.clone())
            .collect();
        match expected {
            None => assert_eq!(errors, [""; 0]),
            Some(why) => assert!(errors.iter().any(|e| e.contains(why)), "{why}: {errors:?}"),
        }
    }
}

#[test]
fn webhooks_go_to_the_hosts_that_an_administrator_listed() {
    std::env::set_var(
        "GANTRY_CALLBACK_ALLOWED_HOSTS",
        "10.1.2.3, soar.agency.internal, 127.0.0.1, localhost, 169.254.169.254, metadata.google.internal, ::1",
    );
    for allowed in ["https://10.1.2.3/hook", "https://soar.agency.internal/hook"] {
        validate_callback_url(allowed).unwrap();
    }
    for refused in [
        "https://10.1.2.4/hook",
        "https://127.0.0.1/hook",
        "https://localhost/hook",
        "https://[::1]/hook",
        "https://169.254.169.254/latest",
        "https://metadata.google.internal/",
        "http://10.1.2.3/hook",
        "https://soar.agency.internal./hook",
    ] {
        assert!(validate_callback_url(refused).is_err(), "{refused}");
    }
}
