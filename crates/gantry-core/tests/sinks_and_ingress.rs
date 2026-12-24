use std::collections::BTreeMap;
use std::time::Duration;

use chrono::Utc;
use gantry_core::{
    escape_cef_extension, escape_cef_header, format_cef_line, format_ecs_document,
    format_sentinel_record, EngineConfig, GantryEngine, IngressOptions, PersistMode, SinkConfig,
    SinkEvent, SinkKind, SinkManager, SyslogProtocol,
};
use gantry_markings::ClassificationEngine;
use gantry_models::{SubmissionParams, Verdict};
use gantry_store::Storage;
use serde_json::{json, Value};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

const EICAR_BYTES: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

fn setup_engine() -> (tempfile::TempDir, GantryEngine) {
    let dir = tempdir().expect("tempdir");
    let storage = Storage::in_memory(
        dir.path().join("filestore"),
        ClassificationEngine::default(),
    )
    .expect("storage");
    let engine = GantryEngine::with_defaults(storage);
    engine.bootstrap().expect("bootstrap");
    (dir, engine)
}

fn sample_malicious_event() -> SinkEvent {
    let mut metadata = BTreeMap::new();
    metadata.insert("source".to_string(), "postfix-milter-01".to_string());
    SinkEvent {
        event_id: "alert-001".to_string(),
        event_type: "alert_created".to_string(),
        timestamp: Utc::now(),
        submission_id: "sid-abc123".to_string(),
        alert_id: Some("alert-001".to_string()),
        verdict: "highly_malicious".to_string(),
        score: 1200,
        classification: "TLP:AMBER".to_string(),
        priority: Some("CRITICAL".to_string()),
        file_name: "invoice|2026\\test=1\nline2.docm".to_string(),
        file_size: 48128,
        file_type: "document/office/word".to_string(),
        mime_type: Some(
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document".to_string(),
        ),
        sha256: "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f".to_string(),
        sha1: "3395856ce81f2b7382dee72602f798b642f14140".to_string(),
        md5: "44d88612fea8a8f36de82e1278abb02f".to_string(),
        signatures: vec!["EICAR_Test_File".to_string(), "VBA_AutoOpen".to_string()],
        heuristics: vec!["YARA_001".to_string()],
        indicators: vec![
            "198.51.100.42".to_string(),
            "evil.example".to_string(),
            "http://evil.example/stage2.ps1".to_string(),
        ],
        ips: vec!["198.51.100.42".to_string()],
        domains: vec!["evil.example".to_string()],
        uris: vec!["http://evil.example/stage2.ps1".to_string()],
        mitre_attack: vec!["T1204.002".to_string(), "T1059.005".to_string()],
        attack_categories: vec!["Execution".to_string()],
        labels: vec!["email".to_string()],
        source_host: "gantry-node-01".to_string(),
        metadata,
    }
}

/// Spawn a minimal single-request HTTP/1.1 mock listener returning `(status_code, ok_body)`
/// and capturing the raw HTTP request (headers + full body).
async fn spawn_mock_http_server(
    status_line: &'static str,
) -> (String, tokio::task::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock tcp listener");
    let addr = listener.local_addr().expect("local addr");
    let url = format!("http://{addr}");

    let handle = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept mock client");
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let mut expected_total: Option<usize> = None;

        loop {
            let n = socket.read(&mut tmp).await.expect("read request");
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);

            if expected_total.is_none() {
                if let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let hdr_str = String::from_utf8_lossy(&buf[..hdr_end]);
                    let content_len = hdr_str
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            if k.eq_ignore_ascii_case("content-length") {
                                v.trim().parse::<usize>().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    expected_total = Some(hdr_end + 4 + content_len);
                }
            }

            if let Some(total) = expected_total {
                if buf.len() >= total {
                    break;
                }
            }
        }

        let resp =
            format!("HTTP/1.1 {status_line}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK");
        socket
            .write_all(resp.as_bytes())
            .await
            .expect("write mock response");
        let _ = socket.shutdown().await;
        String::from_utf8_lossy(&buf).into_owned()
    });

    (url, handle)
}

#[test]
fn cef_escaping_and_rfc5424_format_maps_sentinel_fields() {
    assert_eq!(escape_cef_header("a|b\\c\nd\re"), "a\\|b\\\\c d e");
    assert_eq!(escape_cef_extension("k=v\\x\ny\rz"), "k\\=v\\\\x\\ny\\rz");

    let event = sample_malicious_event();
    let line = format_cef_line(&event);

    // RFC 5424 prefix: facility local4 (20) * 8 + crit (2) = 162
    assert!(
        line.starts_with("<162>1 "),
        "expected RFC 5424 PRI <162>1, got: {line}"
    );
    assert!(line.contains(" gantry-node-01 Gantry "));
    assert!(line.contains(" ALERT_CREATED - CEF:0|Gantry|FileTriage|0.1.0|YARA_001|"));
    // Pipe, backslash, and newline in filename escaped in CEF header
    assert!(
        line.contains("invoice\\|2026\\\\test=1 line2.docm|10|"),
        "expected properly escaped CEF header name: {line}"
    );
    // Extension escaping and Microsoft Sentinel CommonSecurityLog fields
    assert!(line.contains("shost=gantry-node-01"));
    assert!(line.contains(&format!("fileHash={}", event.sha256)));
    assert!(line.contains("fname=invoice|2026\\\\test\\=1\\nline2.docm"));
    assert!(line.contains("fsize=48128"));
    assert!(line.contains("fileType=document/office/word"));
    assert!(line.contains("cat=alert"));
    assert!(line.contains("cs1=highly_malicious cs1Label=Verdict"));
    assert!(line.contains("cn1=1200 cn1Label=GantryScore"));
    assert!(line.contains("cs2=TLP:AMBER cs2Label=Classification"));
    assert!(line.contains("cs3=sid-abc123 cs3Label=SubmissionId"));
    assert!(line.contains("cs4=EICAR_Test_File,VBA_AutoOpen cs4Label=Signatures"));
    assert!(line.contains("cs5=T1204.002,T1059.005 cs5Label=MitreAttack"));
}

#[tokio::test]
async fn cef_syslog_udp_delivery_and_status_metrics() {
    let udp_receiver = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind local udp socket");
    let recv_addr = udp_receiver.local_addr().expect("udp local addr");

    let manager = SinkManager::new();
    let added = manager.add_sink(SinkConfig {
        id: "udp-cef-1".to_string(),
        name: "Local Sentinel AMA UDP".to_string(),
        enabled: true,
        audit_events: false,
        kind: SinkKind::CefSyslog {
            host: "127.0.0.1".to_string(),
            port: recv_addr.port(),
            protocol: SyslogProtocol::Udp,
            min_score: 500,
            ca_cert_pem: None,
            tls_server_name: None,
        },
    });
    assert_eq!(added.id, "udp-cef-1");
    assert_eq!(added.kind, "cef_syslog");
    assert_eq!(added.sent_count, 0);

    // Below min_score -> skipped (sent_count remains 0)
    let mut benign = sample_malicious_event();
    benign.score = 100;
    manager.dispatch_event(&benign).await;
    assert_eq!(manager.get_status("udp-cef-1").unwrap().sent_count, 0);

    // Above min_score -> delivered over live UDP socket
    let malicious = sample_malicious_event();
    manager.dispatch_event(&malicious).await;

    let mut buf = vec![0u8; 8192];
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), udp_receiver.recv_from(&mut buf))
        .await
        .expect("udp recv timed out")
        .expect("udp recv");
    let received = String::from_utf8_lossy(&buf[..n]).into_owned();
    assert!(received.starts_with("<162>1 "));
    assert!(received.contains("CEF:0|Gantry|FileTriage|"));
    assert!(received.contains(&format!("fileHash={}", malicious.sha256)));
    assert!(received.contains("cs3=sid-abc123"));

    let st = manager.get_status("udp-cef-1").unwrap();
    assert_eq!(st.sent_count, 1);
    assert_eq!(st.error_count, 0);
    assert!(st.last_sent.is_some());
    assert!(st.last_error.is_none());
}

#[tokio::test]
async fn elastic_ecs_ndjson_file_sink_and_bulk_http() {
    let dir = tempdir().expect("tempdir");
    let ndjson_path = dir.path().join("siem").join("gantry-ecs.ndjson");
    let (mock_es_url, es_handle) = spawn_mock_http_server("200 OK").await;

    let manager = SinkManager::new();
    manager.add_sink(SinkConfig {
        id: "ecs-dual".to_string(),
        name: "Elastic ECS Dual".to_string(),
        enabled: true,
        audit_events: false,
        kind: SinkKind::ElasticEcs {
            url: Some(mock_es_url.clone()),
            index: "logs-gantry.triage-prod".to_string(),
            ndjson_path: Some(ndjson_path.clone()),
            api_key: Some("super-secret-elastic-key".to_string()),
            min_score: 0,
        },
    });

    // Verify list_sinks redacts the API key
    let listed = manager.list_sinks();
    assert_eq!(listed.len(), 1);
    let listed_json = serde_json::to_string(&listed).unwrap();
    assert!(!listed_json.contains("super-secret-elastic-key"));
    assert!(listed_json.contains("[REDACTED]"));

    let event = sample_malicious_event();
    manager.dispatch_event(&event).await;

    // 1. Verify NDJSON file contents conform to ECS 8.11
    let file_contents = tokio::fs::read_to_string(&ndjson_path)
        .await
        .expect("read ndjson file");
    let lines: Vec<&str> = file_contents.lines().collect();
    assert_eq!(lines.len(), 1);
    let doc: serde_json::Value = serde_json::from_str(lines[0]).expect("valid ECS JSON");
    assert_eq!(doc["ecs"]["version"], "8.11.0");
    assert!(doc["@timestamp"].as_str().is_some());
    assert_eq!(doc["event"]["kind"], "alert");
    assert_eq!(doc["event"]["action"], "file-triage-alert");
    assert_eq!(doc["event"]["risk_score"], 100.0);
    assert_eq!(doc["file"]["name"], event.file_name);
    assert_eq!(doc["file"]["size"], event.file_size);
    assert_eq!(doc["file"]["hash"]["sha256"], event.sha256);
    assert_eq!(doc["threat"]["indicator"]["type"], "file");
    assert_eq!(doc["gantry"]["sid"], "sid-abc123");
    assert_eq!(doc["gantry"]["verdict"], "highly_malicious");
    assert_eq!(doc["gantry"]["classification"], "TLP:AMBER");

    // 2. Verify Elastic _bulk HTTP POST
    let raw_req = tokio::time::timeout(Duration::from_secs(3), es_handle)
        .await
        .expect("mock es timed out")
        .expect("mock es join");
    assert!(raw_req.starts_with("POST /_bulk HTTP/1.1"));
    assert!(raw_req
        .to_ascii_lowercase()
        .contains("authorization: apikey super-secret-elastic-key"));
    assert!(raw_req.contains(r#"{"create":{"_index":"logs-gantry.triage-prod"}}"#));

    let direct_ecs = format_ecs_document(&event);
    assert_eq!(direct_ecs["ecs"]["version"], "8.11.0");
}

#[tokio::test]
async fn sentinel_and_generic_webhooks_post_expected_payloads_and_headers() {
    let (sentinel_url, sentinel_handle) = spawn_mock_http_server("204 No Content").await;
    let (generic_url, generic_handle) = spawn_mock_http_server("200 OK").await;

    let manager = SinkManager::new();
    manager.add_sink(SinkConfig {
        id: "sentinel-1".to_string(),
        name: "Sentinel DCR".to_string(),
        enabled: true,
        audit_events: false,
        kind: SinkKind::SentinelWebhook {
            url: format!("{sentinel_url}/dataCollectionRules/dcr-1/streams/Custom-Gantry_CL"),
            bearer_token: Some("entra-bearer-secret-token".to_string()),
            min_score: 0,
        },
    });
    manager.add_sink(SinkConfig {
        id: "soar-1".to_string(),
        name: "SOAR Generic".to_string(),
        enabled: true,
        audit_events: false,
        kind: SinkKind::GenericWebhook {
            url: format!("{generic_url}/webhook/triage"),
            secret_header: Some("X-Soar-Token: top-secret-soar".to_string()),
            min_score: 0,
        },
    });

    // Verify redaction on both sinks
    let serialized = serde_json::to_string(&manager.list_sinks()).unwrap();
    assert!(!serialized.contains("entra-bearer-secret-token"));
    assert!(!serialized.contains("top-secret-soar"));
    assert!(serialized.contains("[REDACTED]"));

    let event = sample_malicious_event();
    manager.dispatch_event(&event).await;

    // Inspect Sentinel HTTP request
    let sentinel_req = tokio::time::timeout(Duration::from_secs(3), sentinel_handle)
        .await
        .expect("sentinel mock timed out")
        .expect("sentinel mock join");
    assert!(sentinel_req.contains("POST /dataCollectionRules/dcr-1/streams/Custom-Gantry_CL"));
    assert!(sentinel_req
        .to_ascii_lowercase()
        .contains("authorization: bearer entra-bearer-secret-token"));
    let sentinel_body = sentinel_req
        .split_once("\r\n\r\n")
        .map(|(_, b)| b)
        .expect("http body separator");
    let sentinel_json: serde_json::Value =
        serde_json::from_str(sentinel_body).expect("valid Sentinel JSON array");
    let arr = sentinel_json
        .as_array()
        .expect("Sentinel DCR expects JSON array");
    assert_eq!(arr.len(), 1);
    let rec = &arr[0];
    assert!(rec["TimeGenerated"].as_str().is_some());
    assert_eq!(rec["SubmissionId"], "sid-abc123");
    assert_eq!(rec["Sha256"], event.sha256);
    assert_eq!(rec["FileName"], event.file_name);
    assert_eq!(rec["FileType"], "document/office/word");
    assert_eq!(rec["Score"], 1200);
    assert_eq!(rec["Verdict"], "highly_malicious");
    assert_eq!(rec["Classification"], "TLP:AMBER");
    assert_eq!(rec["Signatures"][0], "EICAR_Test_File");
    assert_eq!(rec["Indicators"][0], "198.51.100.42");
    assert_eq!(rec["MitreAttack"][0], "T1204.002");

    // Verify format_sentinel_record helper matches
    let direct_rec = format_sentinel_record(&event);
    assert_eq!(direct_rec["SubmissionId"], "sid-abc123");

    // Inspect Generic Webhook HTTP request
    let generic_req = tokio::time::timeout(Duration::from_secs(3), generic_handle)
        .await
        .expect("generic mock timed out")
        .expect("generic mock join");
    assert!(generic_req.contains("POST /webhook/triage"));
    assert!(generic_req
        .to_ascii_lowercase()
        .contains("x-soar-token: top-secret-soar"));
    let generic_body = generic_req
        .split_once("\r\n\r\n")
        .map(|(_, b)| b)
        .expect("generic http body separator");
    let generic_json: serde_json::Value =
        serde_json::from_str(generic_body).expect("valid generic JSON");
    assert_eq!(generic_json["submission_id"], "sid-abc123");
    assert_eq!(generic_json["score"], 1200);

    // Check counters + test_sink_by_id + remove_sink
    assert_eq!(manager.get_status("sentinel-1").unwrap().sent_count, 1);
    assert_eq!(manager.get_status("soar-1").unwrap().sent_count, 1);
    assert!(manager.remove_sink("soar-1"));
    assert!(!manager.remove_sink("soar-1"));
    assert_eq!(manager.list_sinks().len(), 1);
}

#[tokio::test]
async fn engine_live_sink_listener_dispatches_eicar_alert_end_to_end() {
    let (dir, engine) = setup_engine();
    let ndjson_path = dir.path().join("live-ecs.ndjson");

    let udp_receiver = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp");
    let udp_port = udp_receiver.local_addr().unwrap().port();

    engine.sinks().add_sink(SinkConfig {
        id: "live-cef".to_string(),
        name: "Live CEF".to_string(),
        enabled: true,
        audit_events: false,
        kind: SinkKind::CefSyslog {
            host: "127.0.0.1".to_string(),
            port: udp_port,
            protocol: SyslogProtocol::Udp,
            min_score: 500,
            ca_cert_pem: None,
            tls_server_name: None,
        },
    });
    engine.sinks().add_sink(SinkConfig {
        id: "live-ecs".to_string(),
        name: "Live ECS".to_string(),
        enabled: true,
        audit_events: false,
        kind: SinkKind::ElasticEcs {
            url: None,
            index: "logs-gantry.triage-default".to_string(),
            ndjson_path: Some(ndjson_path.clone()),
            api_key: None,
            min_score: 500,
        },
    });

    engine.start_sinks();

    let sub = engine
        .submit_and_wait(
            EICAR_BYTES.to_vec(),
            "eicar.com",
            SubmissionParams::default(),
            "analyst",
        )
        .await
        .expect("submit eicar");
    assert!(sub.max_score >= 500);

    // Receive live CEF UDP packet triggered by EventHub
    let mut buf = vec![0u8; 8192];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), udp_receiver.recv_from(&mut buf))
        .await
        .expect("live UDP CEF timed out")
        .expect("live UDP recv");
    let cef_msg = String::from_utf8_lossy(&buf[..n]).into_owned();
    assert!(cef_msg.contains("CEF:0|Gantry|FileTriage|"));
    assert!(cef_msg.contains(&format!("cs3={}", sub.sid)));

    // Wait briefly for ECS file flush
    let mut ecs_ok = false;
    for _ in 0..20 {
        if let Ok(content) = tokio::fs::read_to_string(&ndjson_path).await {
            if content.contains(&sub.sid) {
                ecs_ok = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        ecs_ok,
        "expected live ECS NDJSON file to record submission {}",
        sub.sid
    );

    engine.stop_sinks().await;
}

#[tokio::test]
async fn strelka_scan_ingress_benign_malicious_only_does_not_persist() {
    let (_dir, engine) = setup_engine();

    let mut metadata = BTreeMap::new();
    metadata.insert(
        "smtp_mail_from".to_string(),
        "alice@example.com".to_string(),
    );

    let ev = engine
        .scan_ingress(
            b"Hello from a benign newsletter email attachment.".to_vec(),
            IngressOptions {
                filename: "newsletter.txt".to_string(),
                source: Some("postfix-milter-01".to_string()),
                classification: Some("TLP:CLEAR".to_string()),
                persist: PersistMode::MaliciousOnly,
                timeout_secs: 30,
                metadata,
                ..Default::default()
            },
            "milter",
        )
        .await
        .expect("scan_ingress benign");

    assert!(!ev.scan.malicious, "benign text should not be malicious");
    assert!(ev.scan.score < engine.config().alert_threshold);
    assert!(
        ev.submission_id.is_none(),
        "clean MaliciousOnly scan must NOT persist"
    );
    assert!(!ev.alert_created);
    assert_eq!(ev.file.name, "newsletter.txt");
    assert_eq!(ev.file.file_type, "text/plain");
    assert_eq!(ev.source.as_deref(), Some("postfix-milter-01"));
    assert!(!ev.scan.services_run.is_empty());

    // Confirm database has ZERO persisted submissions and ZERO alerts!
    let counts = engine.db().system_counts().unwrap();
    assert_eq!(counts.submissions, 0);
    assert_eq!(counts.alerts, 0);
}

#[tokio::test]
async fn strelka_scan_ingress_eicar_persists_alerts_and_returns_yara_signature() {
    let (_dir, engine) = setup_engine();

    let mut metadata = BTreeMap::new();
    metadata.insert("src_ip".to_string(), "198.51.100.77".to_string());

    let ev = engine
        .scan_ingress(
            EICAR_BYTES.to_vec(),
            IngressOptions {
                filename: "eicar.com".to_string(),
                source: Some("zeek-edge-dmz".to_string()),
                classification: None,
                persist: PersistMode::MaliciousOnly,
                timeout_secs: 30,
                metadata,
                ..Default::default()
            },
            "zeek",
        )
        .await
        .expect("scan_ingress eicar");

    assert!(ev.scan.malicious, "EICAR must be flagged malicious");
    assert!(
        ev.scan.score >= 500,
        "expected EICAR score >= 500, got {}",
        ev.scan.score
    );
    assert!(ev.scan.verdict >= Verdict::Malicious);
    assert!(
        ev.scan
            .signatures
            .iter()
            .any(|s| s.contains("EICAR_Test_File")),
        "expected EICAR_Test_File in signatures: {:?}",
        ev.scan.signatures
    );
    assert!(ev.scan.services_run.iter().any(|s| s == "YaraScanner"));
    assert!(ev.alert_created, "expected alert_created = true for EICAR");

    let sid = ev
        .submission_id
        .as_deref()
        .expect("malicious scan must persist submission_id");

    // Verify both submission and alert are stored in SQLite
    let persisted_sub = engine
        .db()
        .get_submission(sid)
        .unwrap()
        .expect("persisted submission");
    assert_eq!(
        persisted_sub.metadata.get("src_ip").map(String::as_str),
        Some("198.51.100.77")
    );

    let persisted_alert = engine
        .db()
        .get_alert(sid)
        .unwrap()
        .expect("persisted alert");
    assert!(persisted_alert.score >= 500);

    // Also confirm PersistMode::Never cleans up even EICAR
    let ephemeral = engine
        .scan_ingress(
            EICAR_BYTES.to_vec(),
            IngressOptions {
                filename: "eicar-ephemeral.com".to_string(),
                source: Some("squid-icap".to_string()),
                classification: None,
                persist: PersistMode::Never,
                timeout_secs: 30,
                metadata: BTreeMap::new(),
                ..Default::default()
            },
            "icap",
        )
        .await
        .expect("scan_ingress ephemeral eicar");

    assert!(ephemeral.scan.malicious);
    assert!(ephemeral.submission_id.is_none());
    assert!(!ephemeral.alert_created);
    let counts = engine.db().system_counts().unwrap();
    assert_eq!(
        counts.submissions, 1,
        "ephemeral scan must not add a second submission"
    );
    assert_eq!(
        counts.alerts, 1,
        "ephemeral scan must not add a second alert"
    );
}

#[tokio::test]
async fn siem_sinks_persist_across_restart_and_deliver_via_bounded_worker_queue() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("sinks.db");
    let ndjson_path = dir.path().join("queued.ndjson");

    {
        let db = std::sync::Arc::new(gantry_store::Datastore::open(&db_path).unwrap());
        let mgr = SinkManager::with_datastore(Some(db));
        mgr.add_sink(SinkConfig {
            id: "persisted-ecs".to_string(),
            name: "Persisted Elastic NDJSON".to_string(),
            enabled: true,
            audit_events: false,
            kind: SinkKind::ElasticEcs {
                url: None,
                index: "logs-gantry.triage-test".to_string(),
                ndjson_path: Some(ndjson_path.clone()),
                api_key: None,
                min_score: 0,
            },
        });
        assert_eq!(mgr.list_sinks().len(), 1);
    }

    // Reopen SQLite in a brand-new SinkManager and verify the sink was restored automatically
    let db2 = std::sync::Arc::new(gantry_store::Datastore::open(&db_path).unwrap());
    let mgr2 = SinkManager::with_datastore(Some(db2));
    let restored = mgr2.list_sinks();
    assert_eq!(restored.len(), 1);
    assert_eq!(restored[0].id, "persisted-ecs");

    // Non-blocking enqueue_event delivers through the dedicated bounded worker task
    let ev = sample_malicious_event();
    mgr2.enqueue_event(&ev);

    let mut delivered = false;
    for _ in 0..40 {
        if mgr2
            .get_status("persisted-ecs")
            .is_some_and(|st| st.sent_count == 1 && st.dropped_count == 0)
        {
            delivered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        delivered,
        "bounded sink worker did not deliver event in time"
    );
    let content = tokio::fs::read_to_string(&ndjson_path).await.unwrap();
    assert_eq!(content.lines().count(), 1);

    // Removing the sink deletes it from SQLite as well
    assert!(mgr2.remove_sink("persisted-ecs"));
    let db3 = std::sync::Arc::new(gantry_store::Datastore::open(&db_path).unwrap());
    let mgr3 = SinkManager::with_datastore(Some(db3));
    assert!(mgr3.list_sinks().is_empty());
}

#[tokio::test]
async fn audit_entries_are_forwarded_without_what_may_be_classified() {
    let dir = tempdir().unwrap();
    let storage = Storage::open(dir.path().join("data"), Default::default()).unwrap();
    let engine = GantryEngine::new(storage, EngineConfig::default());
    let add_sink = |name: &str, audit_events| {
        let path = dir.path().join(name);
        engine.sinks().add_sink(SinkConfig {
            id: name.to_string(),
            name: name.to_string(),
            enabled: true,
            audit_events,
            kind: SinkKind::ElasticEcs {
                url: None,
                ndjson_path: Some(path.clone()),
                index: "gantry".to_string(),
                api_key: None,
                min_score: 5000,
            },
        });
        path
    };
    let audited = add_sink("audited.ndjson", true);
    let other = add_sink("other.ndjson", false);

    let detail =
        json!({ "client_ip": "192.0.2.7", "reason": "invalid_password", "note": "SECRET" });
    let sign_in = engine
        .db()
        .append_audit_log("jo", "auth.login", "jo", "failure", detail)
        .unwrap();
    let forwarded = engine
        .db()
        .append_audit_log(
            "sam",
            "smtp.gateway.forward",
            "SECRET plan.docx",
            "success",
            json!({ "filename": "SECRET plan.docx" }),
        )
        .unwrap();

    let mut lines = Vec::new();
    for _ in 0..200 {
        let text = tokio::fs::read_to_string(&audited)
            .await
            .unwrap_or_default();
        assert!(!text.contains("SECRET"), "{text}");
        lines = text.lines().map(str::to_string).collect::<Vec<_>>();
        if lines.len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let documents: Vec<Value> = lines
        .iter()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(documents.len(), 2);
    let [first, second] = &documents[..] else {
        unreachable!()
    };
    assert_eq!(first["event"]["action"], "auth.login");
    assert_eq!(first["event"]["outcome"], "failure");
    assert_eq!(first["event"]["reason"], "invalid_password");
    assert_eq!(first["user"]["name"], "jo");
    assert_eq!(first["source"]["ip"], "192.0.2.7");
    assert_eq!(first["gantry"]["audit"]["audit_hash"], sign_in.entry_hash);
    assert_eq!(second["event"]["outcome"], "success");
    assert_eq!(second["event"]["id"], format!("aud-{}", forwarded.id));
    assert!(!other.exists());

    let line = format_cef_line(&SinkEvent::from_audit_entry(&sign_in));
    for part in [
        "|auth.login|auth.login failure|",
        " act=auth.login outcome=failure suser=jo duser=jo src=192.0.2.7 reason=invalid_password ",
        &format!("cs1={} cs1Label=AuditHash", sign_in.entry_hash),
    ] {
        assert!(line.contains(part), "{part} is not in {line}");
    }
}
