mod support;

use std::net::TcpListener as StdTcpListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use gantry_core::{encode_diode_udp_fec_frames, receive_diode_bundle_udp_fec};
use reqwest::header;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

use support::assurance_corpus::build_100_file_corpus;

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_loopback_port() -> u16 {
    let l = StdTcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    l.local_addr().unwrap().port()
}

fn gantry_bin() -> &'static str {
    env!("CARGO_BIN_EXE_gantry")
}

fn run_openssl(dir: &Path, args: &[&str]) {
    let out = Command::new("openssl")
        .current_dir(dir)
        .args(args)
        .output()
        .expect("invoke openssl CLI");
    assert!(
        out.status.success(),
        "openssl {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn generate_mtls_pki(dir: &Path) {
    // 1. Trusted CA
    run_openssl(
        dir,
        &[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            "ca.key",
            "-out",
            "ca.crt",
            "-days",
            "2",
            "-subj",
            "/CN=Gantry Assurance Root CA",
        ],
    );

    // 2. Server cert with SAN=IP:127.0.0.1,DNS:localhost
    std::fs::write(
        dir.join("server.ext"),
        "subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n",
    )
    .unwrap();
    run_openssl(
        dir,
        &[
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            "server.key",
            "-out",
            "server.csr",
            "-subj",
            "/CN=127.0.0.1",
        ],
    );
    run_openssl(
        dir,
        &[
            "x509",
            "-req",
            "-in",
            "server.csr",
            "-CA",
            "ca.crt",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-out",
            "server.crt",
            "-days",
            "2",
            "-extfile",
            "server.ext",
        ],
    );

    // 3. Valid client cert signed by Trusted CA
    std::fs::write(
        dir.join("client.ext"),
        "extendedKeyUsage=clientAuth\nbasicConstraints=CA:FALSE\n",
    )
    .unwrap();
    run_openssl(
        dir,
        &[
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            "client.key",
            "-out",
            "client.csr",
            "-subj",
            "/CN=authorized-client",
        ],
    );
    run_openssl(
        dir,
        &[
            "x509",
            "-req",
            "-in",
            "client.csr",
            "-CA",
            "ca.crt",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-out",
            "client.crt",
            "-days",
            "2",
            "-extfile",
            "client.ext",
        ],
    );

    // 4. Rogue untrusted CA + rogue client cert
    run_openssl(
        dir,
        &[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            "rogue_ca.key",
            "-out",
            "rogue_ca.crt",
            "-days",
            "2",
            "-subj",
            "/CN=Rogue Untrusted CA",
        ],
    );
    run_openssl(
        dir,
        &[
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            "rogue_client.key",
            "-out",
            "rogue_client.csr",
            "-subj",
            "/CN=rogue-client",
        ],
    );
    run_openssl(
        dir,
        &[
            "x509",
            "-req",
            "-in",
            "rogue_client.csr",
            "-CA",
            "rogue_ca.crt",
            "-CAkey",
            "rogue_ca.key",
            "-CAcreateserial",
            "-out",
            "rogue_client.crt",
            "-days",
            "2",
            "-extfile",
            "client.ext",
        ],
    );
}

async fn login_cookie(client: &reqwest::Client, base: &str, user: &str, pass: &str) -> String {
    let resp = client
        .post(format!("{base}/api/v4/auth/login"))
        .json(&json!({ "user": user, "password": pass }))
        .send()
        .await
        .expect("login");
    assert_eq!(resp.status(), 200, "login failed for {user}");
    resp.headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|s| {
            let part = s.split(';').next()?.trim();
            part.starts_with("gantry_session=")
                .then(|| part.to_string())
        })
        .expect("session cookie")
}

#[tokio::test]
async fn mtls_https_and_icaps_tls13_positive_and_negative_certs_e2e() {
    let pki_dir = TempDir::new().unwrap();
    generate_mtls_pki(pki_dir.path());

    let data_dir = TempDir::new().unwrap();
    let https_port = free_loopback_port();
    let icaps_port = free_loopback_port();

    let child = Command::new(gantry_bin())
        .args([
            "--bind",
            &format!("127.0.0.1:{https_port}"),
            "--tls-cert",
            pki_dir.path().join("server.crt").to_str().unwrap(),
            "--tls-key",
            pki_dir.path().join("server.key").to_str().unwrap(),
            "--tls-client-ca",
            pki_dir.path().join("ca.crt").to_str().unwrap(),
            "--icap-bind",
            &format!("127.0.0.1:{icaps_port}"),
            "--icap-tls-cert",
            pki_dir.path().join("server.crt").to_str().unwrap(),
            "--icap-tls-key",
            pki_dir.path().join("server.key").to_str().unwrap(),
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "--admin-password",
            "Mtls-Assurance-2026!",
            "--api-rate-limit-rpm",
            "0",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn mTLS gantry");
    let _guard = ChildGuard(child);

    let ca_pem = std::fs::read(pki_dir.path().join("ca.crt")).unwrap();
    let ca_cert = reqwest::Certificate::from_pem(&ca_pem).unwrap();

    // Valid client identity (cert + key concatenated for reqwest Identity::from_pem)
    let mut valid_id_pem = std::fs::read(pki_dir.path().join("client.crt")).unwrap();
    valid_id_pem.extend_from_slice(&std::fs::read(pki_dir.path().join("client.key")).unwrap());
    let valid_identity = reqwest::Identity::from_pem(&valid_id_pem).unwrap();

    let mut rogue_id_pem = std::fs::read(pki_dir.path().join("rogue_client.crt")).unwrap();
    rogue_id_pem
        .extend_from_slice(&std::fs::read(pki_dir.path().join("rogue_client.key")).unwrap());
    let rogue_identity = reqwest::Identity::from_pem(&rogue_id_pem).unwrap();

    let valid_client = reqwest::Client::builder()
        .use_rustls_tls()
        .add_root_certificate(ca_cert.clone())
        .identity(valid_identity)
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let no_cert_client = reqwest::Client::builder()
        .use_rustls_tls()
        .add_root_certificate(ca_cert.clone())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let rogue_client = reqwest::Client::builder()
        .use_rustls_tls()
        .add_root_certificate(ca_cert)
        .identity(rogue_identity)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let https_base = format!("https://127.0.0.1:{https_port}");
    let mut ready = false;
    for _ in 0..80 {
        if let Ok(r) = valid_client
            .get(format!("{https_base}/readyz"))
            .send()
            .await
        {
            if r.status() == 200 {
                ready = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "mTLS HTTPS server never became ready");

    // 1. Valid client cert succeeds
    let r_ok = valid_client
        .get(format!("{https_base}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_ok.status(), 200);

    // 2. Missing client cert MUST be rejected at TLS layer
    let r_no_cert = no_cert_client
        .get(format!("{https_base}/healthz"))
        .send()
        .await;
    assert!(
        r_no_cert.is_err(),
        "mTLS MUST reject connection without client certificate"
    );

    // 3. Untrusted rogue-CA client cert MUST be rejected at TLS layer
    let r_rogue = rogue_client
        .get(format!("{https_base}/healthz"))
        .send()
        .await;
    assert!(
        r_rogue.is_err(),
        "mTLS MUST reject client certificate signed by untrusted CA"
    );

    // 4. ICAPS (ICAP over TLS 1.3) OPTIONS + RESPMOD dirty HTML sanitization
    let ca_ders: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(pki_dir.path().join("ca.crt"))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
    let mut root_store = RootCertStore::empty();
    for c in ca_ders {
        root_store.add(c).unwrap();
    }
    let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
    let tls_cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(tls_cfg));

    let icaps_addr = format!("127.0.0.1:{icaps_port}");
    let tcp = TcpStream::connect(&icaps_addr).await.unwrap();
    let server_name = ServerName::try_from("127.0.0.1").unwrap();
    let mut tls = connector.connect(server_name, tcp).await.unwrap();

    let dirty_html = b"<html><body><script>icaps_xss()</script><p>ICAPS TLS13 OK</p></body></html>";
    let req_hdr = "GET /icaps.html HTTP/1.1\r\nHost: secure.local\r\n\r\n";
    let res_hdr = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Disposition: attachment; filename=\"icaps.html\"\r\nContent-Length: {}\r\n\r\n",
        dirty_html.len()
    );
    let icap_hdr = format!(
        "RESPMOD icaps://{icaps_addr}/respmod ICAP/1.0\r\nHost: {icaps_addr}\r\nEncapsulated: req-hdr=0, res-hdr={}, res-body={}\r\n\r\n",
        req_hdr.len(),
        req_hdr.len() + res_hdr.len()
    );
    let mut frame = Vec::new();
    frame.extend_from_slice(icap_hdr.as_bytes());
    frame.extend_from_slice(req_hdr.as_bytes());
    frame.extend_from_slice(res_hdr.as_bytes());
    frame.extend_from_slice(format!("{:x}\r\n", dirty_html.len()).as_bytes());
    frame.extend_from_slice(dirty_html);
    frame.extend_from_slice(b"\r\n0\r\n\r\n");

    tls.write_all(&frame).await.unwrap();
    tls.shutdown().await.unwrap();
    let mut resp_bytes = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), tls.read_to_end(&mut resp_bytes)).await;
    let resp_str = String::from_utf8_lossy(&resp_bytes);
    assert!(
        resp_str.starts_with("ICAP/1.0 200 OK"),
        "ICAPS RESPMOD failed: {resp_str}"
    );
    assert!(resp_str.contains("X-Gantry-CDR-Outcome: sanitised"));
    assert!(!resp_str.contains("icaps_xss"));
    assert!(resp_str.contains("ICAPS TLS13 OK"));

    eprintln!("=== mTLS HTTPS (valid/missing/rogue certs) + ICAPS TLS 1.3 E2E: PASSED ===");
}

#[tokio::test]
async fn two_node_airgap_udp_fec_diode_with_packet_loss_and_tamper_e2e() {
    let low_dir = TempDir::new().unwrap();
    let high_dir = TempDir::new().unwrap();
    let low_port = free_loopback_port();
    let high_port = free_loopback_port();
    let pw = "Diode-Assurance-2026!";

    let spawn_node = |port: u16, dir: &Path| {
        ChildGuard(
            Command::new(gantry_bin())
                .args([
                    "--bind",
                    &format!("127.0.0.1:{port}"),
                    "--data-dir",
                    dir.to_str().unwrap(),
                    "--classification-preset",
                    "au_pspf_ism",
                    "--admin-password",
                    pw,
                    "--encrypt-at-rest",
                    "--api-rate-limit-rpm",
                    "0",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn diode node"),
        )
    };
    let _low_guard = spawn_node(low_port, low_dir.path());
    let _high_guard = spawn_node(high_port, high_dir.path());

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()
        .unwrap();
    let low_base = format!("http://127.0.0.1:{low_port}");
    let high_base = format!("http://127.0.0.1:{high_port}");

    for base in [&low_base, &high_base] {
        let mut up = false;
        for _ in 0..80 {
            if let Ok(r) = client.get(format!("{base}/readyz")).send().await {
                if r.status() == 200 {
                    up = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(up, "node {base} did not start");
    }

    let low_cookie = login_cookie(&client, &low_base, "admin", pw).await;
    let high_cookie = login_cookie(&client, &high_base, "admin", pw).await;

    // 1. Low-side sender cleans & releases a multi-KB SVG (large enough for multi-chunk UDP/FEC)
    let mut big_svg = String::from(
        r#"<svg xmlns="http://www.w3.org/2000/svg" onload="diode_ev()"><script>alert('diode_xss')</script>"#,
    );
    for i in 0..180 {
        big_svg.push_str(&format!(
            r#"<rect x="{i}" y="{i}" width="10" height="10" fill="blue"/>"#
        ));
    }
    big_svg.push_str("</svg>");

    // Configure L2H auto-release policy on low-side node
    let pol_st = client
        .put(format!("{low_base}/api/v4/transfer/policy/diode-l2h"))
        .header(header::COOKIE, &low_cookie)
        .json(&json!({
            "name": "diode-l2h",
            "source_domain": "OFFICIAL",
            "target_domain": "PROTECTED",
            "allow_low_to_high": true,
            "allow_high_to_low": false,
            "allow_lateral": true,
            "require_human_approval_low_to_high": false,
            "require_cdr_before_release": true,
            "require_dlp_clean": true,
            "max_target_classification": "SECRET"
        }))
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(pol_st, 200);

    let tx: Value = client
        .post(format!("{low_base}/api/v4/transfer/submit"))
        .header(header::COOKIE, &low_cookie)
        .json(&json!({
            "filename": "diode_telemetry.svg",
            "content_base64": STANDARD.encode(big_svg.as_bytes()),
            "policy": "diode-l2h",
            "profile": "default",
            "classification": "OFFICIAL",
            "target_classification": "PROTECTED",
            "run_scan": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tx["api_response"]["released"], true);
    let tx_id = tx["api_response"]["transfer"]["id"].as_str().unwrap();

    // 2. Package signed diode bundle on Low-Side Sender
    let pkg: Value = client
        .post(format!("{low_base}/api/v4/diode/package"))
        .header(header::COOKIE, &low_cookie)
        .json(&json!({
            "transfer_id": tx_id,
            "channel_id": "optical-diode-01"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bundle_bytes = STANDARD
        .decode(pkg["api_response"]["bundle_base64"].as_str().unwrap())
        .unwrap();
    let sender_pub_pem = pkg["api_response"]["receipt"]["public_key_pem"]
        .as_str()
        .unwrap()
        .to_string();
    let seq_num = pkg["api_response"]["sequence_number"].as_u64().unwrap();

    // 3. Transmit over ONE-WAY UDP/FEC dropping 1 data chunk per FEC group (zero return channel!)
    let (frames, data_chunks, _groups) =
        encode_diode_udp_fec_frames(seq_num, &bundle_bytes, 4).unwrap();
    assert!(
        data_chunks >= 3,
        "expected multi-chunk FEC bundle, got {data_chunks} chunks"
    );

    let rx_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let rx_addr = rx_sock.local_addr().unwrap();
    let rx_handle = tokio::spawn(async move {
        receive_diode_bundle_udp_fec(&rx_sock, Duration::from_secs(5)).await
    });

    let tx_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut dropped_data_packets = 0usize;
    for (i, frame) in frames.iter().enumerate() {
        // Deliberately drop the first data frame of every FEC group (flags == 0 && idx % 4 == 0)
        let is_data = frame.len() >= 32 && frame[28] == 0;
        let idx = if frame.len() >= 28 {
            u32::from_be_bytes(frame[24..28].try_into().unwrap())
        } else {
            0
        };
        if is_data && idx % 4 == 0 {
            dropped_data_packets += 1;
            continue;
        }
        tx_sock.send_to(frame, rx_addr).await.unwrap();
        if i % 4 == 3 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
    assert!(dropped_data_packets >= 1, "expected simulated packet loss");

    let (reconstructed, stats) = rx_handle.await.unwrap().expect("FEC UDP recovery");
    assert_eq!(reconstructed, bundle_bytes);
    assert_eq!(
        stats.chunks_recovered_via_fec as usize,
        dropped_data_packets
    );

    // 4. High-Side Receiver ingests the FEC-reconstructed bundle & verifies Ed25519 signature
    let ingest: Value = client
        .post(format!("{high_base}/api/v4/diode/ingest"))
        .header(header::COOKIE, &high_cookie)
        .json(&json!({
            "bundle_base64": STANDARD.encode(&reconstructed),
            "trusted_public_key_pem": sender_pub_pem,
            "channel_id": "optical-diode-01"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        ingest["api_status_code"], 200,
        "high-side diode ingest failed: {ingest}"
    );
    assert_eq!(ingest["api_response"]["accepted"], true);

    // 4b. Duplicate sequence replay MUST be rejected 409 Conflict
    let replay_st = client
        .post(format!("{high_base}/api/v4/diode/ingest"))
        .header(header::COOKIE, &high_cookie)
        .json(&json!({
            "bundle_base64": STANDARD.encode(&reconstructed),
            "trusted_public_key_pem": sender_pub_pem,
            "channel_id": "optical-diode-01"
        }))
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(replay_st, 409, "replayed diode sequence must return 409");

    // 5. Negative check: 1-byte tampered bundle MUST fail closed on High-Side Receiver!
    let mut tampered = reconstructed.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0xFF;
    let bad_resp = client
        .post(format!("{high_base}/api/v4/diode/ingest"))
        .header(header::COOKIE, &high_cookie)
        .json(&json!({
            "bundle_base64": STANDARD.encode(&tampered),
            "trusted_public_key_pem": sender_pub_pem,
            "channel_id": "optical-diode-01"
        }))
        .send()
        .await
        .unwrap();
    assert!(
        !bad_resp.status().is_success(),
        "SECURITY FAILURE: high-side node accepted tampered diode bundle!"
    );

    eprintln!(
        "=== TWO-NODE AIR-GAP UDP/FEC DIODE E2E: PASSED ({} chunks, {} dropped & FEC-recovered, tamper rejected) ===",
        data_chunks, stats.chunks_recovered_via_fec
    );
}

#[tokio::test]
async fn concurrency_resource_bombs_and_sigkill_crash_durability_e2e() {
    let data_dir = TempDir::new().unwrap();
    let port = free_loopback_port();
    let pw = "Chaos-Assurance-2026!";

    let spawn_server = || {
        ChildGuard(
            Command::new(gantry_bin())
                .args([
                    "--bind",
                    &format!("127.0.0.1:{port}"),
                    "--data-dir",
                    data_dir.path().to_str().unwrap(),
                    "--classification-preset",
                    "au_pspf_ism",
                    "--admin-password",
                    pw,
                    "--encrypt-at-rest",
                    "--api-rate-limit-rpm",
                    "0",
                ])
                .env("GANTRY_CDR_SANDBOX", "true")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn chaos server"),
        )
    };

    let mut guard = spawn_server();
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap();

    for _ in 0..80 {
        if client
            .get(format!("{base}/readyz"))
            .send()
            .await
            .map(|r| r.status() == 200)
            .unwrap_or(false)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let admin_cookie = login_cookie(&client, &base, "admin", pw).await;
    let corpus = build_100_file_corpus();
    let by_id = |id: &str| corpus.iter().find(|c| c.id == id).unwrap();

    // 1. Concurrent storm: 24 parallel mixed hostile bombs (real 1000:1 ZIP bomb, F036 XXE, F012 corrupt PDF, F037 polyglot) + dirty docs + clean files
    let zip_bomb_bytes = {
        let mut cur = std::io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cur);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            zw.start_file("zeros.txt", opts).unwrap();
            let block = vec![b'A'; 65_536];
            for _ in 0..320 {
                std::io::Write::write_all(&mut zw, &block).unwrap();
            }
            zw.finish().unwrap();
        }
        cur.into_inner()
    };

    let storm_ids = [
        "BOMB", "F036", "F012", "F037", "F001", "F033", "F093", "F097", "BOMB", "F036", "F012",
        "F037", "F001", "F033", "F093", "F097", "BOMB", "F036", "F012", "F037", "F001", "F033",
        "F093", "F097",
    ];
    let mut set = tokio::task::JoinSet::new();
    let storm_start = Instant::now();
    for id in storm_ids {
        let (fname, bytes) = if id == "BOMB" {
            ("zip_bomb_20mb.zip".to_string(), zip_bomb_bytes.clone())
        } else {
            let case = by_id(id);
            (case.filename.to_string(), case.bytes.clone())
        };
        let is_bomb_or_corrupt = matches!(id, "BOMB" | "F036" | "F012" | "F037");
        let cli = client.clone();
        let b = base.clone();
        let ck = admin_cookie.clone();
        set.spawn(async move {
            let t0 = Instant::now();
            let resp = cli
                .post(format!(
                    "{b}/api/v4/cdr/protect?policy=default&format=binary&name={fname}"
                ))
                .header(header::COOKIE, ck)
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .body(bytes)
                .send()
                .await
                .expect("storm request");
            let st = resp.status().as_u16();
            let ms = t0.elapsed().as_millis();
            (id, is_bomb_or_corrupt, st, ms)
        });
    }

    let mut latencies_ms = Vec::new();
    while let Some(res) = set.join_next().await {
        let (id, is_bad, st, ms) = res.unwrap();
        latencies_ms.push(ms);
        if is_bad {
            assert_eq!(st, 422, "hostile/bomb {id} must fail closed 422, got {st}");
        } else {
            assert_eq!(st, 200, "legitimate {id} failed during bomb storm: {st}");
        }
    }
    latencies_ms.sort_unstable();
    let p95 = latencies_ms[(latencies_ms.len() * 95 / 100).min(latencies_ms.len() - 1)];

    // 2. Submit H2L held transfer before hard SIGKILL crash
    assert_eq!(
        client
            .put(format!("{base}/api/v4/transfer/policy/chaos-h2l"))
            .header(header::COOKIE, &admin_cookie)
            .json(&json!({
                "name": "chaos-h2l",
                "source_domain": "SECRET",
                "target_domain": "OFFICIAL",
                "allow_low_to_high": false,
                "allow_high_to_low": true,
                "allow_lateral": true,
                "require_human_approval_high_to_low": true,
                "require_cdr_before_release": true,
                "require_dlp_clean": true,
                "max_target_classification": "TOP SECRET"
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let f093 = by_id("F093");
    let tx: Value = client
        .post(format!("{base}/api/v4/transfer/submit"))
        .header(header::COOKIE, &admin_cookie)
        .json(&json!({
            "filename": f093.filename,
            "content_base64": STANDARD.encode(&f093.bytes),
            "policy": "chaos-h2l",
            "profile": "default",
            "classification": "SECRET",
            "target_classification": "OFFICIAL",
            "run_scan": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tx["api_response"]["released"], false);
    let qid = tx["api_response"]["transfer"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // 3. Hard SIGKILL crash and clean restart on the same data directory
    guard.0.kill().expect("SIGKILL gantry");
    let _ = guard.0.wait();

    let mut restarted = spawn_server();
    let mut recovered = false;
    for _ in 0..80 {
        if client
            .get(format!("{base}/readyz"))
            .send()
            .await
            .map(|r| r.status() == 200)
            .unwrap_or(false)
        {
            recovered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(recovered, "server failed to recover after SIGKILL");

    let post_cookie = login_cookie(&client, &base, "admin", pw).await;
    let q_item: Value = client
        .get(format!("{base}/api/v4/transfer/quarantine/{qid}"))
        .header(header::COOKIE, &post_cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        q_item["api_response"]["status"], "pending_review",
        "H2L transfer state corrupted after SIGKILL: {q_item}"
    );
    // Download of unapproved H2L item MUST remain 403 after crash recovery
    let dl_st = client
        .get(format!("{base}/api/v4/transfer/quarantine/{qid}/download"))
        .header(header::COOKIE, &post_cookie)
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(dl_st, 403);

    // Stop server & verify tamper-evident audit chain via offline CLI
    let _ = restarted.0.kill();
    let _ = restarted.0.wait();
    let audit_out = Command::new(gantry_bin())
        .args([
            "--verify-audit-log",
            "--data-dir",
            data_dir.path().to_str().unwrap(),
        ])
        .output()
        .expect("verify audit log after crash");
    assert!(audit_out.status.success());
    let audit_json: Value = serde_json::from_slice(&audit_out.stdout).unwrap();
    assert_eq!(audit_json["valid"], true);

    eprintln!(
        "=== CONCURRENCY BOMB STORM (24 parallel in {}ms, p95={}ms) + SIGKILL CRASH DURABILITY E2E: PASSED ===",
        storm_start.elapsed().as_millis(),
        p95
    );
}
