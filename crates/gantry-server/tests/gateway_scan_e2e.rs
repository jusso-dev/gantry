//! Every way into Gantry must malware-scan files and fail closed, and connectors must run
//! unattended without losing or repeating files.

use std::collections::BTreeMap;
use std::path::Path as FsPath;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use axum::body::{to_bytes, Body};
use axum::extract::{Path, RawQuery, State};
use axum::http::{header, Method, Request, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::Router;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::Utc;
use gantry_core::{
    pack_diode_bundle, AgencySigningKey, GantryEngine, ReleaseReceiptManifest, ReleaseScanRequest,
    ScanScope,
};
use gantry_markings::ClassificationEngine;
use gantry_models::{
    CdrPolicy, DirectionalPolicy, QuarantineStatus, TransferConnector, TransferQuarantineItem,
};
use gantry_server::{
    build_router, serve_icap, serve_icap_with_options, spawn_connector_scheduler, AppState,
    IcapMetrics, IcapOptions, IcapUploadPolicy,
};
use gantry_services::ClamAvService;
use gantry_store::{BlobStore, Storage};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tower::ServiceExt;

const EICAR: &str = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

struct Harness {
    app: Router,
    state: AppState,
    cookie: String,
    dir: tempfile::TempDir,
}

impl Harness {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path(), ClassificationEngine::default()).unwrap();
        storage
            .db
            .seed_default_admin("test-admin-pw", storage.markings.restricted())
            .unwrap();
        let engine = GantryEngine::with_defaults(storage);
        engine.bootstrap().unwrap();
        let session = engine.db().create_session("admin", 3600).unwrap();
        // The test binary cannot act as the `--cdr-worker` child, so CDR runs in-process.
        let state = AppState::new(engine, false, None, 500).with_runtime_flags(false, false);
        Self {
            app: build_router(state.clone()),
            state,
            cookie: format!("gantry_session={}", session.token),
            dir,
        }
    }

    async fn call(&self, method: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::COOKIE, &self.cookie)
            .header(header::CONTENT_TYPE, "application/json")
            .body(body.map_or(Body::empty(), |b| Body::from(b.to_string())))
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 16 << 20).await.unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn save_connector(&self, id: &str, extra: Value) {
        let mut body = json!({
            "id": id, "name": id,
            "watch_subdir": format!("{id}_in"),
            "output_subdir": format!("{id}_out"),
            "quarantine_subdir": format!("{id}_quar"),
            "target_classification": "TLP:AMBER",
        });
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let path = format!("/api/v4/transfer/connectors/{id}");
        let (status, reply) = self.call(Method::PUT, &path, Some(body)).await;
        assert_eq!(status, StatusCode::OK, "{reply}");
    }

    async fn run_connector(&self, id: &str) -> Value {
        let path = format!("/api/v4/transfer/connectors/{id}/run");
        let (status, reply) = self.call(Method::POST, &path, None).await;
        assert_eq!(status, StatusCode::OK, "{reply}");
        reply["api_response"].clone()
    }

    fn connector(&self, id: &str) -> TransferConnector {
        self.state.db().get_transfer_connector(id).unwrap().unwrap()
    }

    fn transfer_dir(&self, name: &str) -> std::path::PathBuf {
        let path = self.dir.path().join("transfers").join(name);
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    fn quarantine(&self) -> Vec<TransferQuarantineItem> {
        self.state.db().list_quarantine_items(None, 100).unwrap()
    }

    /// Configure an antivirus daemon that is not running.
    fn break_antivirus(&self) {
        self.state
            .engine
            .registry()
            .register_native(Arc::new(ClamAvService::with_addr("127.0.0.1:1")));
    }

    fn remove_antivirus(&self) {
        self.state
            .engine
            .registry()
            .register_native(Arc::new(ClamAvService::new()));
    }
}

/// How to reach the bucket `drop` of a stand-in for S3.
fn drop_at(endpoint: &str) -> Value {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| std::env::set_var("GANTRY_MFT_DROP_SECRET", "secret"));
    json!({
        "endpoint": endpoint, "bucket_or_drive": "drop",
        "username_or_client_id": "AKIA", "secret_env": "GANTRY_MFT_DROP_SECRET",
    })
}

fn file_names(dir: &FsPath) -> Vec<String> {
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn write_aged(path: &FsPath, body: &[u8], age: Duration) {
    std::fs::write(path, body).unwrap();
    std::fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(SystemTime::now() - age)
        .unwrap();
}

async fn eventually(what: &str, mut check: impl FnMut() -> bool) {
    for _ in 0..400 {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("timed out waiting for: {what}");
}

// ---------------------------------------------------------------------------------------------
// ICAP
// ---------------------------------------------------------------------------------------------

async fn icap_respmod(addr: &str, policy: &str, html: &str) -> String {
    let http = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n",
        html.len()
    );
    let request = format!(
        "RESPMOD icap://{addr}/respmod?policy={policy} ICAP/1.0\r\nHost: {addr}\r\n\
         Allow: 204\r\nConnection: close\r\nEncapsulated: res-hdr=0, res-body={}\r\n\r\n\
         {http}{:x}\r\n{html}\r\n0\r\n\r\n",
        http.len(),
        html.len()
    );
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).await.unwrap();
    String::from_utf8_lossy(&reply).into_owned()
}

#[tokio::test]
async fn icap_blocks_malware_and_failed_scans_unless_the_policy_opts_out() {
    let h = Harness::new();
    let mut unscanned = CdrPolicy::preset_default();
    unscanned.name = "unscanned".to_string();
    unscanned.is_builtin = false;
    unscanned.sys.icap_malware_scan = false;
    h.state.db().put_cdr_policy(&unscanned).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let metrics = Arc::new(IcapMetrics::new());
    tokio::spawn(serve_icap(
        listener,
        h.state.engine.clone(),
        metrics.clone(),
        "default".to_string(),
        std::future::pending(),
    ));

    // Without the header that says where the body starts, a body would go through unchecked.
    let mut stream = TcpStream::connect(&addr).await.unwrap();
    let request = "REQMOD icap://gantry/reqmod ICAP/1.0\r\nHost: gantry\r\nAllow: 204\r\n\r\n";
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).await.unwrap();
    assert!(reply.starts_with("ICAP/1.0 400"), "{reply}");

    // The body of a request that is not supported is not read as another request.
    let mut stream = TcpStream::connect(&addr).await.unwrap();
    let hidden = "OPTIONS icap://gantry/respmod ICAP/1.0\r\nHost: gantry\r\n\r\n";
    let request = format!("FILEMOD icap://gantry/ ICAP/1.0\r\nHost: gantry\r\n\r\n{hidden}");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut reply = String::new();
    // The rest is thrown away, so the connection may be reset after the reply.
    let _ = stream.read_to_string(&mut reply).await;
    assert!(!reply.contains("ICAP/1.0 200"), "{reply}");

    let clean = "<html><body><p>Hello</p></body></html>";
    let reply = icap_respmod(&addr, "default", clean).await;
    assert!(reply.starts_with("ICAP/1.0 204"), "{reply}");
    assert!(
        reply.contains("X-Gantry-Scan-Engines: SafelistBadlist, YaraScanner\r\n"),
        "{reply}"
    );

    // Disarming alone sees nothing wrong with this page.
    let infected = format!("<html><body><p>{EICAR}</p></body></html>");
    let reply = icap_respmod(&addr, "default", &infected).await;
    assert!(reply.contains("ICAP-MALWARE"), "{reply}");
    assert!(reply.contains("HTTP/1.1 403 Forbidden"), "{reply}");
    assert!(!reply.contains(EICAR));
    let reply = icap_respmod(&addr, "unscanned", &infected).await;
    assert!(reply.starts_with("ICAP/1.0 204"), "{reply}");
    assert!(!reply.contains("X-Gantry-Scan-Engines"));

    // A page that scores as malicious because of its script is delivered once disarmed.
    let payload = "TVqQAAMAAAAEAAAA".repeat(20);
    let smuggling = format!(
        "<html><body><p>Invoice</p><script>var d=atob('{payload}');\
         var b=new Blob([d],{{type:'octet/stream'}});var a=document.createElement('a');\
         a.href=window.URL.createObjectURL(b);a.download='invoice.exe';a.click();\
         eval(unescape('%61%6c%65%72%74'));</script></body></html>"
    );
    let original = h
        .state
        .engine
        .scan_for_release(ReleaseScanRequest {
            bytes: smuggling.clone().into_bytes(),
            filename: "download.html".to_string(),
            source: "test".to_string(),
            classification: "TLP:CLEAR".to_string(),
            actor: "test".to_string(),
            clearance: None,
            scope: ScanScope::LocalOnly,
            timeout_secs: 30,
        })
        .await;
    assert!(
        original.score >= 500,
        "sample must look malicious: {original:?}"
    );
    let reply = icap_respmod(&addr, "default", &smuggling).await;
    assert!(reply.contains("X-Gantry-CDR-Outcome: sanitised"), "{reply}");
    assert!(reply.contains("Invoice") && !reply.contains("createObjectURL"));

    h.break_antivirus();
    let reply = icap_respmod(&addr, "default", clean).await;
    assert!(reply.contains("ICAP-SCAN-INCOMPLETE"), "{reply}");

    let status = metrics.snapshot(true, None, "default".to_string());
    assert_eq!(status.malware_blocked_count, 1);
    assert_eq!(status.scan_incomplete_count, 1);
    assert_eq!(status.disallowed_count, 2);
}

#[tokio::test]
async fn icap_upload_policy_covers_forms_raw_uploads_and_transfers_marked_outbound() {
    let h = Harness::new();
    let mut policy = DirectionalPolicy::preset_external_exchange();
    policy.name = "web-uploads".to_string();
    policy.is_builtin = false;
    policy.dirty_words = vec!["Project Falcon".to_string()];
    h.state.db().put_directional_policy(&policy).unwrap();
    let start = |upload_policy: Option<&str>| {
        let options = IcapOptions {
            default_policy: "default".to_string(),
            upload_policy: upload_policy.map(|name| IcapUploadPolicy {
                policy: name.to_string(),
                target_classification: "TLP:GREEN".to_string(),
            }),
            ..Default::default()
        };
        let engine = h.state.engine.clone();
        async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap().to_string();
            let metrics = Arc::new(IcapMetrics::new());
            tokio::spawn(serve_icap_with_options(
                listener,
                engine,
                metrics.clone(),
                options,
                std::future::pending(),
            ));
            (addr, metrics)
        }
    };
    async fn send(addr: &str, method: &str, query: &str, http: &str, body: &str) -> String {
        let tag = if method == "REQMOD" { "req" } else { "res" };
        let request = format!(
            "{method} icap://{addr}/check{query} ICAP/1.0\r\nHost: {addr}\r\nAllow: 204\r\n\
             X-Client-IP: 192.0.2.7\r\nX-Client-Username: alice\r\nConnection: close\r\n\
             Encapsulated: {tag}-hdr=0, {tag}-body={}\r\n\r\n{http}{:x}\r\n{body}\r\n0\r\n\r\n",
            http.len(),
            body.len()
        );
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.unwrap();
        String::from_utf8_lossy(&reply).into_owned()
    }
    let put =
        "PUT /figures.html HTTP/1.1\r\nHost: paste.example\r\nContent-Type: text/html\r\n\r\n";
    let form = "POST /post HTTP/1.1\r\nHost: paste.example\r\n\
        Content-Type: multipart/form-data; boundary=F\r\n\r\n";
    let download = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
    let page = |text: &str| format!("<html><body><p>{text}</p></body></html>");
    let field = |text: &str| {
        format!("--F\r\nContent-Disposition: form-data; name=\"text\"\r\n\r\n{text}\r\n--F--\r\n")
    };

    let (addr, metrics) = start(Some("web-uploads")).await;
    let refused = |reply: &str| reply.contains("ICAP-UPLOAD-POLICY") && reply.contains("403");
    for (what, method, query, http, body) in [
        ("raw upload", "REQMOD", "", put, page("TLP:RED")),
        (
            "text typed in a form",
            "REQMOD",
            "",
            form,
            field("TLP:RED plan"),
        ),
        (
            "dirty word",
            "REQMOD",
            "",
            form,
            field("about project falcon"),
        ),
        (
            "marked outbound",
            "RESPMOD",
            "?outbound=true",
            download,
            page("TLP:RED"),
        ),
        (
            "with a CDR policy",
            "RESPMOD",
            "?policy=strict&outbound=true",
            download,
            page("TLP:AMBER"),
        ),
        (
            "form stored as a file",
            "REQMOD",
            "",
            "PUT /report.csv HTTP/1.1\r\nHost: paste.example\r\n\
             Content-Type: application/x-www-form-urlencoded\r\n\r\n",
            "note=Project%20Falcon".to_string(),
        ),
        (
            "outbound JSON with letters written as codes",
            "RESPMOD",
            "?outbound=true",
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
            r#"{"note":"Project\u0020Falcon"}"#.to_string(),
        ),
    ] {
        let reply = send(&addr, method, query, http, &body).await;
        assert!(refused(&reply), "{what}: {reply}");
    }
    for (what, method, http, body) in [
        ("harmless upload", "REQMOD", put, page("Figures")),
        ("harmless form", "REQMOD", form, field("Hello")),
        (
            "marked no higher than the destination",
            "REQMOD",
            put,
            page("TLP:GREEN"),
        ),
        (
            "download",
            "RESPMOD",
            download,
            page("TLP:RED and Project Falcon"),
        ),
    ] {
        let reply = send(&addr, method, "", http, &body).await;
        assert!(reply.starts_with("ICAP/1.0 204"), "{what}: {reply}");
    }
    let status = metrics.snapshot(true, None, String::new());
    assert_eq!(status.upload_blocked_count, 7);

    // Requests that a web site's own pages send.
    let typed = |content_type: &str| {
        format!(
            "POST /post HTTP/1.1\r\nHost: paste.example\r\nContent-Type: {content_type}\r\n\r\n"
        )
    };
    let (login, json) = (
        typed("application/x-www-form-urlencoded"),
        typed("application/json"),
    );
    let encoded = |bytes: String| STANDARD.encode(bytes);
    let pdf = format!(r#"{{"file":"{}"}}"#, encoded("%PDF-1.7 broken".into()));
    let red = format!(r#"{{"file":"{}"}}"#, encoded(page("TLP:RED")));
    let virus = json!({ "file": EICAR }).to_string();
    for (http, body, code) in [
        (&login, "user=a&secret=b&note=BMW+%3C3", None),
        (&json, r#"{"html":"<p>Hi <b>there</b></p>"}"#, None),
        (&json, r#"{"file":"dG9rZW4gdG9rZW4gdG9rZW4="}"#, None),
        (&login, "note=TLP%3ARED", Some("ICAP-UPLOAD-POLICY")),
        (&json, r#"{"a":"TLP\u003aRED"}"#, Some("ICAP-UPLOAD-POLICY")),
        (
            &json,
            r#"{"a":"TLP:<b>RED</b>"}"#,
            Some("ICAP-UPLOAD-POLICY"),
        ),
        (&json, &red, Some("ICAP-UPLOAD-POLICY")),
        (&json, &pdf, Some("403 Forbidden")),
        (
            &json,
            r#"{"a":"<p onclick='x()'>Hi</p>"}"#,
            Some("ICAP-FILE-IN-TEXT"),
        ),
        (&json, r#"{"a":"#, Some("JSON-MALFORMED")),
        (&json, &virus, Some("ICAP-MALWARE")),
        (
            &typed("application/x-protobuf"),
            "ping",
            Some("ICAP-UNSUPPORTED-FORMAT"),
        ),
    ] {
        let reply = send(&addr, "REQMOD", "", http, body).await;
        match code {
            None => assert!(reply.starts_with("ICAP/1.0 204"), "{body}: {reply}"),
            Some(code) => assert!(reply.contains(code), "{body}: {reply}"),
        }
    }
    // Typed fields are not mistaken for files, but nothing may sit outside the form's parts.
    for ok in ["BMW, a < b", &"word ".repeat(2000)] {
        let reply = send(&addr, "REQMOD", "", form, &field(ok)).await;
        assert!(reply.starts_with("ICAP/1.0 204"), "{reply}");
    }
    for bad in [
        format!("TLP:RED\r\n{}", field("Hello")),
        format!("{}TLP:RED", field("Hello")),
    ] {
        let reply = send(&addr, "REQMOD", "", form, &bad).await;
        assert!(reply.contains("ICAP-MULTIPART-INVALID"), "{reply}");
    }
    let field_name = field("Hello").replace("\"text\"", "\"TLP:RED\"");
    let reply = send(&addr, "REQMOD", "", form, &field_name).await;
    assert!(refused(&reply), "{reply}");

    let (entries, _) = h
        .state
        .db()
        .list_audit_logs(50, 0, Some("icap.upload"))
        .unwrap();
    let first = entries.last().unwrap();
    assert_eq!(
        (first.target.as_str(), first.outcome.as_str()),
        ("figures.html", "blocked")
    );
    assert_eq!(first.detail["origin"]["client_ip"], "192.0.2.7");
    assert_eq!(first.detail["origin"]["user"], "alice");
    assert_eq!(first.detail["origin"]["destination"], "paste.example");

    // Without an upload policy, a request for outbound checks is refused rather than waved through.
    let (addr, _) = start(None).await;
    let reply = send(
        &addr,
        "RESPMOD",
        "?outbound=true",
        download,
        &page("Figures"),
    )
    .await;
    assert!(reply.starts_with("ICAP/1.0 404"), "{reply}");
    // A policy that has since been deleted blocks uploads.
    let (addr, _) = start(Some("deleted")).await;
    let reply = send(&addr, "REQMOD", "", put, &page("Figures")).await;
    assert!(reply.starts_with("ICAP/1.0 500"), "{reply}");
}

// ---------------------------------------------------------------------------------------------
// Diode
// ---------------------------------------------------------------------------------------------

fn diode_bundle(key: &AgencySigningKey, seq: u64, name: &str, body: &[u8]) -> String {
    marked_diode_bundle(key, seq, name, "TLP:AMBER", body)
}

fn marked_diode_bundle(
    key: &AgencySigningKey,
    seq: u64,
    name: &str,
    marking: &str,
    body: &[u8],
) -> String {
    let manifest = ReleaseReceiptManifest {
        channel_id: None,
        schema_version: "1.0".to_string(),
        transfer_id: format!("tx-{seq}"),
        sequence_number: None,
        filename: name.to_string(),
        input_sha256: "a".repeat(64),
        output_sha256: hex::encode(Sha256::digest(body)),
        output_size_bytes: body.len() as u64,
        source_domain: "low".to_string(),
        target_domain: "high".to_string(),
        source_classification: "TLP:CLEAR".to_string(),
        target_classification: marking.to_string(),
        policy_name: "one-way-low-to-high".to_string(),
        profile_name: "default".to_string(),
        submitter: "sender".to_string(),
        approvers: vec![],
        cdr_applied: true,
        urgent_override: false,
        verdicts: json!({}),
        issued_at: Utc::now(),
        detached_file_signature_b64: None,
    };
    STANDARD.encode(
        pack_diode_bundle(key, "rx", seq, manifest, body)
            .unwrap()
            .bundle_bytes,
    )
}

#[tokio::test]
async fn diode_scans_payloads_and_an_engine_outage_does_not_use_up_the_bundle() {
    let h = Harness::new();
    let key = AgencySigningKey::generate().unwrap();
    let ingest = |bundle: String| {
        h.call(
            Method::POST,
            "/api/v4/diode/ingest",
            Some(json!({
                "channel_id": "rx",
                "trusted_public_key_pem": key.public_key_pem(),
                "bundle_base64": bundle,
            })),
        )
    };
    let page = b"<html><body><p>Telemetry</p></body></html>";
    let first = diode_bundle(&key, 1, "telemetry.html", page);

    h.break_antivirus();
    let (status, reply) = ingest(first.clone()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{reply}");

    // A newer bundle getting through first does not use it up either.
    h.remove_antivirus();
    let second = diode_bundle(&key, 2, "telemetry.html", page);
    for bundle in [second, first.clone()] {
        let (status, reply) = ingest(bundle).await;
        assert_eq!(status, StatusCode::OK, "{reply}");
        assert_eq!(reply["api_response"]["accepted"], true, "{reply}");
    }
    assert_eq!(ingest(first).await.0, StatusCode::CONFLICT);

    // A correctly signed bundle can still carry malware.
    let infected = format!("<html><body><p>{EICAR}</p></body></html>");
    let third = diode_bundle(&key, 3, "telemetry.html", infected.as_bytes());
    let (status, reply) = ingest(third).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(reply["api_response"]["accepted"], false, "{reply}");

    // Nobody would be cleared to see a file with a marking that is not known here.
    let unknown = marked_diode_bundle(&key, 4, "telemetry.html", "COSMIC", page);
    let (status, reply) = ingest(unknown).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{reply}");
    let fourth = diode_bundle(&key, 4, "telemetry..final.html", page);
    let (status, reply) = ingest(fourth).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let reply = &reply["api_response"];
    assert_eq!(reply["sequence"]["accepted"], true, "{reply}");
    let received = h.quarantine();
    assert_eq!(received.len(), 4);
    assert!(received.iter().any(|t| t.id == reply["local_transfer_id"]));
}

// ---------------------------------------------------------------------------------------------
// Transfers and the ingest API
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn transfers_and_ingest_withhold_files_while_antivirus_is_down() {
    let h = Harness::new();
    h.break_antivirus();
    let page = "<html><body><p>Clean</p></body></html>";

    let (status, reply) = h
        .call(
            Method::POST,
            "/api/v4/transfer/submit",
            Some(json!({
                "filename": "a.html", "content": page,
                "policy": "one-way-low-to-high", "target_classification": "TLP:AMBER",
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(reply["api_response"]["released"], false, "{reply}");
    let item = &h.quarantine()[0];
    assert!(item
        .reason_details
        .iter()
        .any(|d| d.contains("ClamAV did not complete")));
    let evidence = &item.gatekeeper_summary["malware_evidence"];
    assert_eq!(evidence["complete"], false);
    let clam = evidence["engines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"] == "ClamAV")
        .unwrap();
    assert_eq!(clam["status"], "failed");

    for extra in [json!({ "profile": "default" }), json!({ "cdr": true })] {
        let mut body = json!({ "filename": "a.html", "content": page });
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let (status, reply) = h.call(Method::POST, "/api/v4/ingest/", Some(body)).await;
        assert_eq!(status, StatusCode::OK, "{reply}");
        let response = &reply["api_response"];
        assert_eq!(response["scan"]["complete"], false, "{reply}");
        assert!(response["sanitized_base64"].is_null(), "{extra} {reply}");
    }
}

#[tokio::test]
async fn files_are_held_when_the_badlist_or_the_rules_cannot_be_read() {
    for (table, engine) in [
        ("badlist", "SafelistBadlist"),
        ("signatures", "YaraScanner"),
    ] {
        let h = Harness::new();
        let db = rusqlite::Connection::open(h.dir.path().join("gantry.db")).unwrap();
        db.execute_batch(&format!("ALTER TABLE {table} RENAME TO moved_away"))
            .unwrap();
        let (status, reply) = h
            .call(
                Method::POST,
                "/api/v4/transfer/submit",
                Some(json!({
                    "filename": "a.csv", "content": "id\n1\n",
                    "policy": "one-way-low-to-high", "target_classification": "TLP:AMBER",
                })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{reply}");
        assert_eq!(reply["api_response"]["released"], false, "{reply}");
        let details = &h.quarantine()[0].reason_details;
        let wanted = format!("{engine} did not complete");
        assert!(details.iter().any(|d| d.contains(&wanted)), "{details:?}");
    }
}

#[tokio::test]
async fn an_uploaded_email_is_checked_for_markings_inside_its_encoded_parts() {
    let h = Harness::new();
    let attachment = STANDARD.encode("<html><body><p>TLP:RED</p></body></html>");
    let eml = format!(
        "From: a@example.test\r\nTo: b@example.test\r\nSubject: x\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n\r\nHello\r\n\
         --B\r\nContent-Type: text/html; name=\"a.html\"\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n{attachment}\r\n--B--\r\n"
    );
    let (status, reply) = h
        .call(
            Method::POST,
            "/api/v4/transfer/submit",
            Some(json!({
                "filename": "mail.eml", "content": eml,
                "policy": "one-way-low-to-high", "target_classification": "TLP:AMBER",
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(reply["api_response"]["released"], false, "{reply}");
    let item = &h.quarantine()[0];
    assert_eq!(item.highest_detected_marking.as_deref(), Some("TLP:RED"));
}

// ---------------------------------------------------------------------------------------------
// Connectors
// ---------------------------------------------------------------------------------------------

/// Minimal S3: two-object pages, GET, and DELETE.
#[derive(Clone, Default)]
struct FakeS3 {
    objects: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    downloads: Arc<Mutex<Vec<String>>>,
    /// Content to put in place of an object as soon as it has been downloaded.
    replacements: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
}

impl FakeS3 {
    async fn start(&self) -> String {
        async fn list(State(s3): State<FakeS3>, RawQuery(query): RawQuery) -> impl IntoResponse {
            let query = query.unwrap_or_default();
            let after = query
                .split('&')
                .find_map(|p| p.strip_prefix("continuation-token="))
                .map(str::to_string);
            let objects = s3.objects.lock().unwrap();
            let rest: Vec<_> = objects
                .iter()
                .filter(|(key, _)| after.as_ref().is_none_or(|a| hex::encode(key) > *a))
                .collect();
            let mut xml = String::from("<ListBucketResult>");
            for (key, body) in rest.iter().take(2) {
                xml.push_str(&format!(
                    "<Contents><Key>{key}</Key><ETag>&quot;{}&quot;</ETag><Size>{}</Size></Contents>",
                    body.len(),
                    body.len()
                ));
            }
            if rest.len() > 2 {
                let token = hex::encode(rest[1].0);
                xml.push_str(&format!(
                    "<NextContinuationToken>{token}</NextContinuationToken>"
                ));
            }
            xml + "</ListBucketResult>"
        }
        async fn object(
            State(s3): State<FakeS3>,
            method: Method,
            headers: axum::http::HeaderMap,
            Path(key): Path<String>,
        ) -> impl IntoResponse {
            let mut objects = s3.objects.lock().unwrap();
            if method == Method::DELETE {
                let current = objects.get(&key).map(|body| format!("\"{}\"", body.len()));
                let wanted = headers.get("if-match").and_then(|v| v.to_str().ok());
                if wanted.is_some() && wanted != current.as_deref() {
                    return (StatusCode::PRECONDITION_FAILED, Vec::new());
                }
                objects.remove(&key);
                return (StatusCode::NO_CONTENT, Vec::new());
            }
            s3.downloads.lock().unwrap().push(key.clone());
            if key.starts_with("denied/") {
                return (StatusCode::FORBIDDEN, Vec::new());
            }
            let found = objects.get(&key).cloned();
            if let Some(newer) = s3.replacements.lock().unwrap().remove(&key) {
                objects.insert(key, newer);
            }
            match found {
                Some(body) => (StatusCode::OK, body),
                None => (StatusCode::NOT_FOUND, Vec::new()),
            }
        }
        let app = Router::new()
            .route("/drop", get(list))
            .route("/drop/{*key}", get(object).delete(object))
            .with_state(self.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        url
    }

    fn put(&self, key: &str, body: &str) {
        self.objects
            .lock()
            .unwrap()
            .insert(key.to_string(), body.as_bytes().to_vec());
    }

    fn keys(&self) -> Vec<String> {
        self.objects.lock().unwrap().keys().cloned().collect()
    }
}

#[cfg(unix)]
#[tokio::test]
async fn s3_objects_are_deleted_only_once_stored_and_same_named_objects_both_arrive() {
    use std::os::unix::fs::PermissionsExt;

    let h = Harness::new();
    let s3 = FakeS3::default();
    let endpoint = s3.start().await;
    s3.put("a/report.csv", "id\n1\n");
    s3.put("b/report.csv", "id\n2\n");
    s3.put("c/other.csv", "id\n3\n");
    h.save_connector(
        "s3",
        json!({
            "kind": "s3",
            "mft_config": drop_at(&endpoint),
        }),
    )
    .await;

    let staging = h.transfer_dir("s3_in");
    std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o555)).unwrap();
    let report = h.run_connector("s3").await;
    std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(report["processed"], 0, "{report}");
    assert_eq!(s3.keys().len(), 3, "nothing was stored, so nothing may go");
    let problem = h.connector("s3").last_error.expect("problem is surfaced");
    assert!(problem.contains("pull failed"), "{problem}");

    let report = h.run_connector("s3").await;
    assert_eq!(report["released"], 3, "{report}");
    assert!(s3.keys().is_empty());
    assert_eq!(file_names(&h.transfer_dir("s3_out")).len(), 3);
    assert!(file_names(&staging).is_empty());
    assert_eq!(h.connector("s3").last_error, None);

    // An object replaced while it was being ingested is kept, and comes in on the next run.
    s3.put("a/report.csv", "id\n4\n");
    let newer = b"id\n4\n5\n".to_vec();
    s3.replacements
        .lock()
        .unwrap()
        .insert("a/report.csv".to_string(), newer);
    let report = h.run_connector("s3").await;
    assert_eq!(report["released"], 1, "{report}");
    assert_eq!(s3.keys(), ["a/report.csv"]);
    let report = h.run_connector("s3").await;
    assert_eq!(report["released"], 1, "{report}");
    assert!(s3.keys().is_empty());
}

#[tokio::test]
async fn scheduler_runs_connectors_unattended_without_repeating_or_taking_partial_files() {
    let h = Harness::new();
    let s3 = FakeS3::default();
    s3.put("keep.csv", "id\n1\n");
    let endpoint = s3.start().await;
    // A client cannot name someone else as the person responsible for a connector.
    h.save_connector("watch", json!({ "configured_by": "someone-else" }))
        .await;
    h.save_connector("kept", json!({ "delete_source_after_ingest": false }))
        .await;
    h.save_connector(
        "remote",
        json!({
            "kind": "s3",
            "delete_source_after_ingest": false,
            "mft_config": drop_at(&endpoint),
        }),
    )
    .await;
    h.save_connector(
        "broken",
        json!({
            "kind": "s3",
            "mft_config": drop_at("http://127.0.0.1:1"),
        }),
    )
    .await;
    h.save_connector("off", json!({ "enabled": false })).await;

    let minute = Duration::from_secs(60);
    let watch_in = h.transfer_dir("watch_in");
    write_aged(&watch_in.join("ready.csv"), b"id\n1\n", minute);
    write_aged(
        &watch_in.join("spoof.csv"),
        format!("id\n{EICAR}\n").as_bytes(),
        minute,
    );
    write_aged(&watch_in.join(".tmp-crashed"), b"half a fi", minute);
    std::fs::write(watch_in.join("copying.csv"), b"id\n1").unwrap();
    write_aged(
        &h.transfer_dir("kept_in").join("kept.csv"),
        b"id\n1\n",
        minute,
    );
    write_aged(
        &h.transfer_dir("off_in").join("ignored.csv"),
        b"id\n1\n",
        minute,
    );

    let (stop, stopped) = watch::channel(false);
    let scheduler = spawn_connector_scheduler(h.state.clone(), Duration::from_millis(50), stopped);
    let ran = |id: &str| h.connector(id).last_run.is_some();
    eventually("first scheduled sweeps", || {
        ran("watch") && ran("kept") && ran("remote") && h.connector("broken").last_error.is_some()
    })
    .await;

    assert_eq!(file_names(&h.transfer_dir("watch_out")).len(), 1);
    assert_eq!(file_names(&watch_in), [".tmp-crashed", "copying.csv"]);
    // Automatic releases are recorded as well, so look only at what is waiting for a person.
    let held: Vec<_> = h
        .quarantine()
        .into_iter()
        .filter(|item| item.status == QuarantineStatus::PendingReview)
        .collect();
    assert_eq!(held.len(), 1, "{held:?}");
    assert_eq!(held[0].submitter, "connector:watch");
    assert_eq!(
        held[0].sponsor.as_deref(),
        Some("admin"),
        "whoever set the connector up must not approve what it submits"
    );

    // Files left at the source are not ingested again on the next poll.
    for id in ["kept", "remote"] {
        assert_eq!(h.connector(id).files_processed, 1);
        let mut due = h.connector(id);
        due.last_run = None;
        h.state.db().put_transfer_connector(&due).unwrap();
    }
    eventually("second scheduled sweeps", || ran("kept") && ran("remote")).await;
    assert_eq!(h.connector("kept").files_processed, 1);
    assert_eq!(h.connector("remote").files_processed, 1);
    assert_eq!(s3.downloads.lock().unwrap().len(), 1);
    assert_eq!(s3.keys(), ["keep.csv"]);

    assert!(!ran("off") && !ran("broken"));
    stop.send(true).unwrap();
    scheduler.await.unwrap();

    // Idle sweeps stay out of the audit log; the failure is recorded once, not on every retry.
    let (entries, _) = h
        .state
        .db()
        .list_audit_logs(500, 0, Some("connector.run"))
        .unwrap();
    let count = |id: &str| entries.iter().filter(|e| e.target == id).count();
    assert_eq!((count("kept"), count("broken")), (1, 1));
}

/// Empty files are common in drop folders, as markers, and are never taken.
#[tokio::test]
async fn files_that_cannot_be_taken_do_not_block_the_ones_after_them() {
    let h = Harness::new();
    h.save_connector("drop", json!({ "delete_source_after_ingest": true }))
        .await;
    let inbox = h.transfer_dir("drop_in");
    for n in 0..70 {
        std::fs::write(inbox.join(format!("a{n:02}.done")), b"").unwrap();
    }
    std::fs::write(inbox.join("report.txt"), b"quarterly figures").unwrap();
    for _ in 0..3 {
        h.run_connector("drop").await;
    }
    assert!(
        !inbox.join("report.txt").exists(),
        "it was reached and taken"
    );
    assert_eq!(h.connector("drop").files_processed, 1);

    // One that could not be read is tried again, however many others there are.
    std::fs::write(inbox.join("a65.done"), b"no longer empty").unwrap();
    for _ in 0..3 {
        h.run_connector("drop").await;
    }
    assert_eq!(h.connector("drop").files_processed, 2);
}

/// One bad object must not cost a place in every sweep, or enough of them would stop the connector.
#[tokio::test]
async fn objects_that_cannot_be_downloaded_do_not_block_the_ones_after_them() {
    let h = Harness::new();
    let s3 = FakeS3::default();
    let endpoint = s3.start().await;
    for n in 0..40 {
        s3.put(&format!("denied/{n:02}.csv"), "id\n1\n");
    }
    s3.put("report.csv", "id\n2\n");
    h.save_connector(
        "s3-denied",
        json!({
            "kind": "s3", "delete_source_after_ingest": true,
            "mft_config": drop_at(&endpoint),
        }),
    )
    .await;
    for _ in 0..2 {
        h.run_connector("s3-denied").await;
    }
    assert!(
        !s3.keys().contains(&"report.csv".to_string()),
        "it was reached"
    );
    let problem = h.connector("s3-denied").last_error.expect("still surfaced");
    assert!(problem.contains("403"), "{problem}");
    let tried: std::collections::BTreeSet<_> =
        s3.downloads.lock().unwrap().iter().cloned().collect();
    assert_eq!(tried.len(), 41, "every one gets another turn");
}

/// Lists have a limit. Decisions, and what people can see, must not depend on it.
#[tokio::test]
async fn a_long_history_hides_nothing() {
    let h = Harness::new();
    let body = b"a harmless file";
    let sha = hex::encode(Sha256::digest(body));
    h.state.filestore().put(&sha, body).await.unwrap();
    let info: gantry_models::FileInfo = serde_json::from_value(json!({
        "sha256": sha, "md5": "", "sha1": "", "size": body.len(), "type": "text/plain",
        "classification": "TLP:CLEAR",
        "seen_first": Utc::now(), "seen_last": Utc::now(),
    }))
    .unwrap();
    h.state.db().put_file(&info).unwrap();

    let mut user = h.state.db().get_user("admin").unwrap().unwrap();
    user.username = "jo".to_string();
    user.is_admin = false;
    user.roles = vec!["user".to_string()];
    user.classification = "TLP:GREEN".to_string();
    h.state.db().put_user(&user).unwrap();
    let transfer = |n: usize, extra: Value| {
        let mut item = json!({
            "id": format!("tx-{n:04}"), "filename": "a.txt", "sha256": format!("{n:064x}"),
            "submitter": "someone", "status": "pending_review",
            "classification": "TLP:CLEAR", "target_classification": "TLP:CLEAR",
            "created_at": Utc::now() - chrono::Duration::minutes(n as i64),
        });
        item.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let item: TransferQuarantineItem = serde_json::from_value(item).unwrap();
        h.state.db().put_quarantine_item(&item).unwrap();
    };
    for n in 0..600 {
        transfer(n, json!({}));
    }
    // The oldest ones, behind 600 others.
    transfer(700, json!({ "sha256": sha, "status": "rejected" }));
    transfer(701, json!({ "submitter": "jo" }));
    transfer(
        702,
        json!({ "submitter": "jo", "highest_detected_marking": "TLP:RED" }),
    );

    let share = json!({ "entity_name": "Partner", "mode": "read_only", "file_sha256": sha });
    let (status, reply) = h.call(Method::POST, "/api/v4/shares", Some(share)).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "it was rejected in review: {reply}"
    );
    let problem = reply["api_error_message"].as_str().unwrap();
    assert!(problem.contains("rejected in transfer review"), "{problem}");

    let session = h.state.db().create_session("jo", 3600).unwrap();
    let request = Request::builder()
        .uri("/api/v4/transfer/quarantine")
        .header(header::COOKIE, format!("gantry_session={}", session.token))
        .body(Body::empty())
        .unwrap();
    let response = h.app.clone().oneshot(request).await.unwrap();
    let bytes = to_bytes(response.into_body(), 16 << 20).await.unwrap();
    let reply: Value = serde_json::from_slice(&bytes).unwrap();
    let ids: Vec<_> = reply["api_response"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        ["tx-0701"],
        "their own, but not one marked above their clearance"
    );

    let path = "/api/v4/transfer/quarantine?limit=500&offset=500";
    let (_, reply) = h.call(Method::GET, path, None).await;
    let page = &reply["api_response"];
    assert_eq!(page["items"].as_array().unwrap().len(), 103);
    assert_eq!(page["has_more"], false);
}

#[tokio::test]
async fn a_one_time_upload_link_is_not_used_up_by_a_failure_or_a_lost_connection() {
    let h = Harness::new();
    let mut profile = gantry_models::GatekeeperProfile::preset_default();
    profile.name = "partners".to_string();
    profile.is_builtin = false;
    h.state.db().put_gatekeeper_profile(&profile).unwrap();
    let share = json!({
        "entity_name": "Partner", "mode": "write_only", "profile_name": "partners", "max_uses": 1,
    });
    let (status, reply) = h.call(Method::POST, "/api/v4/shares", Some(share)).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let token = reply["api_response"]["token"].as_str().unwrap();
    let path = format!("/api/v4/public/share/{token}/upload");
    let file = json!({ "filename": "a.html", "content": "<html><body>Hello</body></html>" });

    h.state.db().delete_gatekeeper_profile("partners").unwrap();
    let (status, _) = h.call(Method::POST, &path, Some(file.clone())).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    h.state.db().put_gatekeeper_profile(&profile).unwrap();

    // The sender goes away as soon as the use is taken.
    let share = || {
        let shares = h.state.db();
        let shares = shares.list_external_shares_page(None, false, |_| true, 0, 1);
        shares.unwrap().0.remove(0)
    };
    tokio::select! {
        biased;
        () = eventually("the use to be taken", || share().use_count == 1) => {}
        _ = h.call(Method::POST, &path, Some(file.clone())) => panic!("nothing was interrupted"),
    }
    eventually("the file to arrive", || !share().uploaded_files.is_empty()).await;
    let (status, reply) = h.call(Method::POST, &path, Some(file)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{reply}");
}
