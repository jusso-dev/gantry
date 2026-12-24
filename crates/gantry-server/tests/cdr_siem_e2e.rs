//! End-to-end tests verifying CDR File Rebuilding (TIFF, XML, JSON) and live SIEM delivery
//! (Splunk HEC, Microsoft Sentinel Webhook with exponential-backoff retry, Elastic ECS NDJSON,
//! CEF Syslog UDP, and RFC 5425 Syslog over TLS).

use std::collections::BTreeMap;
use std::io::Cursor;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::{header, HeaderMap, Request, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::Utc;
use gantry_core::{EngineConfig, GantryEngine, SinkConfig, SinkEvent, SinkKind, SyslogProtocol};
use gantry_markings::{au_pspf_ism_config, ClassificationEngine};
use gantry_models::User;
use gantry_server::{build_router, load_icap_tls_acceptor, AppState};
use gantry_store::{hash_password, Storage};
use image::{ImageFormat, Rgb, RgbImage};
use serde_json::{json, Value};
use tempfile::tempdir;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::Mutex;
use tower::ServiceExt;

fn make_admin() -> User {
    User {
        username: "admin".to_string(),
        name: "Admin".to_string(),
        email: Some("admin@agency.gov.au".to_string()),
        classification: "TOP SECRET".to_string(),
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
async fn cdr_tiff_xml_json_rebuild_and_strict_idempotency_e2e() {
    let dir = tempdir().expect("tempdir");
    let classification = ClassificationEngine::new(au_pspf_ism_config()).expect("au pspf");
    let storage = Storage::open(dir.path(), classification).expect("storage");
    let engine = GantryEngine::new(storage, EngineConfig::default());
    engine.bootstrap().expect("bootstrap");

    engine.db().put_user(&make_admin()).unwrap();
    let cookie = format!(
        "gantry_session={}",
        engine.db().create_session("admin", 3600).unwrap().token
    );
    let state = AppState::new(engine, false, None, 500).with_runtime_flags(false, false);
    let app = build_router(state);

    // ------------------------------------------------------------------------
    // 1. Pure-Rust TIFF Deep CDR (pixel decode + trailing polyglot strip + Pass-2 idempotency)
    // ------------------------------------------------------------------------
    let mut img = RgbImage::new(4, 4);
    for (x, y, px) in img.enumerate_pixels_mut() {
        *px = Rgb([(x * 50) as u8, (y * 50) as u8, 180]);
    }
    let mut tiff_cursor = Cursor::new(Vec::new());
    img.write_to(&mut tiff_cursor, ImageFormat::Tiff).unwrap();
    let mut hostile_tiff = tiff_cursor.into_inner();
    hostile_tiff.extend_from_slice(b"TRAILING_POLYGLOT_EXFIL_PAYLOAD_9999");

    let tiff_p1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/cdr/protect?name=evidence-scan.tiff&policy=default&format=json")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "image/tiff")
                .body(axum::body::Body::from(hostile_tiff))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tiff_p1.status(), StatusCode::OK);
    let tiff_p1_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(tiff_p1.into_body(), 2 * 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        tiff_p1_json["api_response"]["report"]["engine"],
        "image-cdr"
    );
    assert_eq!(
        tiff_p1_json["api_response"]["report"]["outcome"],
        "sanitised"
    );
    let rebuilt_tiff = STANDARD
        .decode(
            tiff_p1_json["api_response"]["sanitized_base64"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    assert!(
        !rebuilt_tiff
            .windows(b"TRAILING_POLYGLOT".len())
            .any(|w| w == b"TRAILING_POLYGLOT"),
        "trailing polyglot payload must be stripped from rebuilt TIFF"
    );
    // Verify rebuilt TIFF decodes cleanly back to the exact 4x4 pixels
    let decoded_tiff = image::load_from_memory_with_format(&rebuilt_tiff, ImageFormat::Tiff)
        .expect("rebuilt TIFF must decode cleanly")
        .to_rgb8();
    assert_eq!(decoded_tiff.dimensions(), (4, 4));
    assert_eq!(decoded_tiff.get_pixel(2, 3), &Rgb([100, 150, 180]));

    // Pass 2 idempotency on rebuilt TIFF
    let tiff_p2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/cdr/protect?name=evidence-scan.tiff&policy=default&format=json")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "image/tiff")
                .body(axum::body::Body::from(rebuilt_tiff))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tiff_p2.status(), StatusCode::OK);
    let tiff_p2_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(tiff_p2.into_body(), 2 * 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(tiff_p2_json["api_response"]["report"]["outcome"], "clean");
    assert_eq!(
        tiff_p2_json["api_response"]["report"]["sanitized_sha256"],
        tiff_p1_json["api_response"]["report"]["sanitized_sha256"]
    );

    // ------------------------------------------------------------------------
    // 2. Standalone XML Deep CDR (comments/CDATA/PI/attr canon + XXE block + Pass-2 idempotency)
    // ------------------------------------------------------------------------
    let messy_xml = b"<?xml version=\"1.0\"?><Order><!-- covert-channel --><?custom-pi data?><Item z=\"2\" a=\"1\"><![CDATA[alpha & beta]]></Item></Order>";
    let xml_p1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/cdr/protect?name=order.xml&policy=default&format=json")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/xml")
                .body(axum::body::Body::from(messy_xml.as_slice()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(xml_p1.status(), StatusCode::OK);
    let xml_p1_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(xml_p1.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(xml_p1_json["api_response"]["report"]["engine"], "xml-cdr");
    assert_eq!(
        xml_p1_json["api_response"]["report"]["outcome"],
        "sanitised"
    );
    let rebuilt_xml = STANDARD
        .decode(
            xml_p1_json["api_response"]["sanitized_base64"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    let rebuilt_xml_str = String::from_utf8(rebuilt_xml.clone()).unwrap();
    assert!(!rebuilt_xml_str.contains("covert-channel"));
    assert!(!rebuilt_xml_str.contains("custom-pi"));
    assert!(!rebuilt_xml_str.contains("CDATA"));
    assert!(rebuilt_xml_str.contains("<Item a=\"1\" z=\"2\">alpha &amp; beta</Item>"));

    // Pass 2 idempotency on rebuilt XML
    let xml_p2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/cdr/protect?name=order.xml&policy=default&format=json")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/xml")
                .body(axum::body::Body::from(rebuilt_xml))
                .unwrap(),
        )
        .await
        .unwrap();
    let xml_p2_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(xml_p2.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(xml_p2_json["api_response"]["report"]["outcome"], "clean");
    assert_eq!(
        xml_p2_json["api_response"]["report"]["sanitized_sha256"],
        xml_p1_json["api_response"]["report"]["sanitized_sha256"]
    );

    // XXE XML must be Disallowed fail-closed
    let xxe_xml = b"<?xml version=\"1.0\"?><!DOCTYPE x [<!ENTITY e SYSTEM \"file:///etc/passwd\">]><Order>&e;</Order>";
    let xxe_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/cdr/protect?name=xxe.xml&policy=default&format=json")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/xml")
                .body(axum::body::Body::from(xxe_xml.as_slice()))
                .unwrap(),
        )
        .await
        .unwrap();
    let xxe_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(xxe_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(xxe_json["api_response"]["report"]["outcome"], "disallowed");
    assert!(xxe_json["api_response"]["sanitized_base64"].is_null());

    // ------------------------------------------------------------------------
    // 3. Standalone JSON Deep CDR (key-order/escape canon + Pass-2 idempotency)
    // ------------------------------------------------------------------------
    let messy_json = b"{\n  \"zeta\" : 2,\n  \"alpha\" : \"\\u006f\\u006b\"\n}";
    let json_p1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/cdr/protect?name=payload.json&policy=default&format=json")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(messy_json.as_slice()))
                .unwrap(),
        )
        .await
        .unwrap();
    let json_p1_val: Value = serde_json::from_slice(
        &axum::body::to_bytes(json_p1.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(json_p1_val["api_response"]["report"]["engine"], "json-cdr");
    assert_eq!(
        json_p1_val["api_response"]["report"]["outcome"],
        "sanitised"
    );
    let rebuilt_json = STANDARD
        .decode(
            json_p1_val["api_response"]["sanitized_base64"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    assert_eq!(rebuilt_json, br#"{"alpha":"ok","zeta":2}"#);

    let json_p2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/cdr/protect?name=payload.json&policy=default&format=json")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(rebuilt_json))
                .unwrap(),
        )
        .await
        .unwrap();
    let json_p2_val: Value = serde_json::from_slice(
        &axum::body::to_bytes(json_p2.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(json_p2_val["api_response"]["report"]["outcome"], "clean");
}

#[tokio::test]
async fn live_cdr_rebuild_and_transfer_to_splunk_sentinel_retry_cef_ecs_and_tls_syslog_e2e() {
    // 1. Mock Splunk HEC collector (verifies Authorization: Splunk <token> + event schema)
    #[derive(Clone)]
    struct SplunkState {
        events: Arc<Mutex<Vec<(String, Value)>>>,
    }
    async fn splunk_hec_handler(
        State(st): State<SplunkState>,
        headers: HeaderMap,
        Json(body): Json<Value>,
    ) -> (StatusCode, Json<Value>) {
        let auth = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        st.events.lock().await.push((auth, body));
        (
            StatusCode::OK,
            Json(json!({ "text": "Success", "code": 0 })),
        )
    }
    let splunk_events: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
    let splunk_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let splunk_addr = splunk_listener.local_addr().unwrap();
    let splunk_srv = tokio::spawn({
        let st = SplunkState {
            events: Arc::clone(&splunk_events),
        };
        async move {
            let r = Router::new()
                .route("/services/collector/event", post(splunk_hec_handler))
                .with_state(st);
            axum::serve(splunk_listener, r).await.unwrap();
        }
    });

    // 2. Flaky Mock Sentinel Webhook (fails first request with 503 to prove automatic retry!)
    #[derive(Clone)]
    struct FlakySentinelState {
        attempts: Arc<AtomicUsize>,
        records: Arc<Mutex<Vec<Value>>>,
    }
    async fn flaky_sentinel_handler(
        State(st): State<FlakySentinelState>,
        Json(body): Json<Value>,
    ) -> StatusCode {
        let n = st.attempts.fetch_add(1, Ordering::SeqCst);
        if n == 0 {
            return StatusCode::SERVICE_UNAVAILABLE;
        }
        st.records.lock().await.push(body);
        StatusCode::OK
    }
    let sentinel_attempts = Arc::new(AtomicUsize::new(0));
    let sentinel_records: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let sentinel_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sentinel_addr = sentinel_listener.local_addr().unwrap();
    let sentinel_srv = tokio::spawn({
        let st = FlakySentinelState {
            attempts: Arc::clone(&sentinel_attempts),
            records: Arc::clone(&sentinel_records),
        };
        async move {
            let r = Router::new()
                .route("/ingest", post(flaky_sentinel_handler))
                .with_state(st);
            axum::serve(sentinel_listener, r).await.unwrap();
        }
    });

    // 3. Live CEF Syslog UDP collector
    let udp_rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_port = udp_rx.local_addr().unwrap().port();
    let cef_lines: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let cef_task = tokio::spawn({
        let out = Arc::clone(&cef_lines);
        async move {
            let mut buf = vec![0u8; 65536];
            while let Ok((n, _)) = udp_rx.recv_from(&mut buf).await {
                out.lock()
                    .await
                    .push(String::from_utf8_lossy(&buf[..n]).into_owned());
            }
        }
    });

    // 4. Boot Gantry with TLP 2.0 (admin clearance TLP:CLEAR so CDR events aren't TLP:RED-blocked)
    let dir = tempdir().expect("tempdir");
    let storage = Storage::open(dir.path(), ClassificationEngine::default()).expect("storage");
    let engine = GantryEngine::new(storage, EngineConfig::default());
    engine.bootstrap().expect("bootstrap");

    let mut admin = make_admin();
    admin.classification = "TLP:CLEAR".to_string();
    engine.db().put_user(&admin).unwrap();
    let cookie = format!(
        "gantry_session={}",
        engine.db().create_session("admin", 3600).unwrap().token
    );
    let state = AppState::new(engine, false, None, 500).with_runtime_flags(false, false);
    let app = build_router(state);

    // Register 4 SIEM sinks via POST /api/v4/system/sinks:
    // Splunk HEC, Flaky Sentinel Webhook, CEF Syslog UDP, and Elastic ECS NDJSON
    let sink_payloads = vec![
        json!({
            "id": "siem-splunk",
            "name": "Splunk Enterprise HEC",
            "kind": "splunk_hec",
            "url": format!("http://{splunk_addr}"),
            "hec_token": "splunk-secret-token-42",
            "index": "gantry_cdr",
            "sourcetype": "gantry:cdr",
            "min_score": 0
        }),
        json!({
            "id": "siem-sentinel",
            "name": "Microsoft Sentinel DCR (Flaky Retry Test)",
            "kind": "sentinel_webhook",
            "url": format!("http://{sentinel_addr}/ingest"),
            "bearer_token": "sentinel-token-99",
            "min_score": 0
        }),
        json!({
            "id": "siem-cef",
            "name": "SOC CEF Syslog UDP",
            "kind": "cef_syslog",
            "target": format!("udp://127.0.0.1:{udp_port}"),
            "min_score": 0
        }),
        json!({
            "id": "siem-ecs",
            "name": "Elastic ECS NDJSON",
            "kind": "elastic_ecs",
            "ndjson_path": "cdr-siem.ndjson",
            "min_score": 0
        }),
    ];
    for body in sink_payloads {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v4/system/sinks")
                    .header(header::COOKIE, &cookie)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(axum::body::Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // 5. Trigger a real CDR rebuild of weaponized HTML via POST /api/v4/cdr/protect
    let weaponized_html = b"<html><body><script>evil()</script><p>Board Pack</p></body></html>";
    let cdr_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v4/cdr/protect?name=board-pack.html&policy=default&format=json")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "text/html")
                .body(axum::body::Body::from(weaponized_html.as_slice()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cdr_resp.status(), StatusCode::OK);
    let cdr_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(cdr_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    let orig_sha = cdr_json["api_response"]["report"]["original_sha256"]
        .as_str()
        .unwrap()
        .to_string();
    let san_sha = cdr_json["api_response"]["report"]["sanitized_sha256"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(orig_sha, san_sha);

    // Wait briefly for async SIEM workers (including Sentinel 100ms retry backoff)
    for _ in 0..40 {
        let sp_len = splunk_events.lock().await.len();
        let se_len = sentinel_records.lock().await.len();
        let cf_len = cef_lines.lock().await.len();
        if sp_len >= 1 && se_len >= 1 && cf_len >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Verify Splunk HEC received the exact CDR rebuild event with token + metadata
    {
        let evs = splunk_events.lock().await;
        assert!(!evs.is_empty(), "Splunk HEC must receive CDR rebuild event");
        let (auth, body) = &evs[0];
        assert_eq!(auth, "Splunk splunk-secret-token-42");
        assert_eq!(body["index"], "gantry_cdr");
        assert_eq!(body["sourcetype"], "gantry:cdr");
        assert_eq!(body["event"]["event_type"], "cdr_rebuild");
        assert_eq!(body["event"]["metadata"]["original_sha256"], orig_sha);
        assert_eq!(body["event"]["metadata"]["sanitized_sha256"], san_sha);
        assert_eq!(body["event"]["metadata"]["cdr_outcome"], "sanitised");
    }

    // Verify Flaky Sentinel Webhook succeeded via automatic retry AND recorded retried_count >= 1
    {
        assert!(sentinel_attempts.load(Ordering::SeqCst) >= 2);
        let recs = sentinel_records.lock().await;
        assert!(!recs.is_empty(), "Sentinel must receive event after retry");
        assert_eq!(recs[0][0]["EventType"], "cdr_rebuild");
        assert_eq!(recs[0][0]["Metadata"]["sanitized_sha256"], san_sha);
    }

    // The mock sees the request before Gantry sees the reply and counts it, so allow a moment.
    let deadline = Instant::now() + Duration::from_secs(5);
    let sentinel_stat = loop {
        let sinks_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v4/system/sinks")
                    .header(header::COOKIE, &cookie)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let sinks_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(sinks_resp.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        let sinks_arr = sinks_json["api_response"].as_array().unwrap();
        let stat = sinks_arr
            .iter()
            .find(|s| s["id"] == "siem-sentinel")
            .expect("sentinel sink status")
            .clone();
        if stat["sent_count"].as_u64().unwrap() >= 1 || Instant::now() >= deadline {
            break stat;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert!(sentinel_stat["sent_count"].as_u64().unwrap() >= 1);
    assert!(sentinel_stat["retried_count"].as_u64().unwrap() >= 1);

    // Verify CEF Syslog UDP received RFC 5424 CDR_REBUILD CEF line
    {
        let lines = cef_lines.lock().await;
        assert!(!lines.is_empty());
        assert!(lines[0].contains("CDR_REBUILD"));
        assert!(lines[0].contains("CEF:0|Gantry|FileTriage|"));
        assert!(lines[0].contains(&orig_sha));
    }

    // Verify Elastic ECS NDJSON file contains the CDR rebuild ECS document
    let ndjson_path = dir.path().join("sinks").join("cdr-siem.ndjson");
    let ndjson_raw = std::fs::read_to_string(&ndjson_path).expect("ECS NDJSON file must exist");
    let ecs_doc: Value = serde_json::from_str(ndjson_raw.lines().next().unwrap()).unwrap();
    assert_eq!(ecs_doc["event"]["action"], "file-cdr-rebuild");
    assert_eq!(ecs_doc["file"]["hash"]["sha256"], orig_sha);

    // ------------------------------------------------------------------------
    // 6. RFC 5425 Syslog over TLS (octet-counting framed RFC 5424 CEF over rustls)
    //    Generate a real CA cert + CA-signed localhost server leaf cert.
    // ------------------------------------------------------------------------
    let ca_cert_path = dir.path().join("syslog-ca.pem");
    let ca_key_path = dir.path().join("syslog-ca-key.pem");
    let csr_path = dir.path().join("syslog-srv.csr");
    let cert_path = dir.path().join("syslog-srv.pem");
    let key_path = dir.path().join("syslog-srv-key.pem");
    let ext_path = dir.path().join("syslog-srv.ext");
    std::fs::write(
        &ext_path,
        "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
    )
    .unwrap();

    let ca_ok = std::process::Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            ca_key_path.to_str().unwrap(),
            "-out",
            ca_cert_path.to_str().unwrap(),
            "-days",
            "2",
            "-nodes",
            "-subj",
            "/CN=Gantry Test Syslog CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    assert!(ca_ok, "openssl must generate test CA cert");

    let csr_ok = std::process::Command::new("openssl")
        .args([
            "req",
            "-newkey",
            "rsa:2048",
            "-keyout",
            key_path.to_str().unwrap(),
            "-out",
            csr_path.to_str().unwrap(),
            "-nodes",
            "-subj",
            "/CN=localhost",
        ])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    assert!(csr_ok, "openssl must generate server CSR");

    let sign_ok = std::process::Command::new("openssl")
        .args([
            "x509",
            "-req",
            "-in",
            csr_path.to_str().unwrap(),
            "-CA",
            ca_cert_path.to_str().unwrap(),
            "-CAkey",
            ca_key_path.to_str().unwrap(),
            "-CAcreateserial",
            "-out",
            cert_path.to_str().unwrap(),
            "-days",
            "2",
            "-extfile",
            ext_path.to_str().unwrap(),
        ])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    assert!(sign_ok, "openssl must sign server leaf cert with CA");

    let ca_pem = std::fs::read_to_string(&ca_cert_path).unwrap();
    let tls_acceptor = load_icap_tls_acceptor(&cert_path, &key_path).unwrap();
    let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_port = tls_listener.local_addr().unwrap().port();

    let tls_rx_task = tokio::spawn(async move {
        let (tcp, _) = tls_listener.accept().await.unwrap();
        let mut tls_stream = tls_acceptor.accept(tcp).await.unwrap();
        let mut buf = Vec::new();
        tls_stream.read_to_end(&mut buf).await.unwrap();
        String::from_utf8(buf).unwrap()
    });

    let tls_mgr = gantry_core::SinkManager::new();
    tls_mgr.add_sink(SinkConfig {
        id: "tls-syslog-1".to_string(),
        name: "SOC RFC 5425 TLS Syslog".to_string(),
        enabled: true,
        audit_events: false,
        kind: SinkKind::CefSyslog {
            host: "127.0.0.1".to_string(),
            port: tls_port,
            protocol: SyslogProtocol::Tls,
            min_score: 0,
            ca_cert_pem: Some(ca_pem),
            tls_server_name: Some("localhost".to_string()),
        },
    });
    let mut sample_ev = SinkEvent::synthetic_test();
    sample_ev.event_type = "cdr_rebuild".to_string();
    tls_mgr.dispatch_event(&sample_ev).await;
    let tls_status = tls_mgr.get_status("tls-syslog-1").unwrap();
    assert_eq!(
        tls_status.sent_count, 1,
        "TLS syslog delivery failed: last_error={:?}",
        tls_status.last_error
    );

    let framed_tls_msg = tokio::time::timeout(Duration::from_secs(5), tls_rx_task)
        .await
        .unwrap()
        .unwrap();
    // RFC 5425 octet-counting frame: `<len> <RFC5424-CEF>`
    let (len_prefix, payload) = framed_tls_msg
        .split_once(' ')
        .expect("RFC 5425 octet-counting length prefix");
    assert_eq!(len_prefix.parse::<usize>().unwrap(), payload.len());
    assert!(payload.contains("CDR_REBUILD"));
    assert!(payload.contains("CEF:0|Gantry|FileTriage|"));

    splunk_srv.abort();
    sentinel_srv.abort();
    cef_task.abort();
}
