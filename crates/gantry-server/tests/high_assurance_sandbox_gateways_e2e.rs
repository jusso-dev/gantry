mod support;

use std::net::TcpListener as StdTcpListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use reqwest::header;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

use support::assurance_corpus::{build_100_file_corpus, ExpectedCdr, POLICY_DECRYPT_PASSWORD};

fn contains_subsequence(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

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

type CapturedEmails = Arc<Mutex<Vec<(String, Vec<String>, Vec<u8>)>>>;

/// Spawn a minimal RFC 5321 mock upstream SMTP MTA that accepts messages (`250 OK`)
/// and records every `(mail_from, rcpt_to, raw_data)` received so we can prove:
/// - Clean/CDR-sanitised emails ARE forwarded with `X-Gantry-Gateway` and rebuilt attachments, and
/// - Quarantined/blocked emails NEVER touch the upstream MTA.
async fn spawn_mock_upstream_mta() -> (u16, CapturedEmails) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let received: CapturedEmails = Arc::new(Mutex::new(Vec::new()));
    let received_bg = Arc::clone(&received);

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let received_conn = Arc::clone(&received_bg);
            tokio::spawn(async move {
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let _ = w
                    .write_all(b"220 mock-upstream.local ESMTP Ready\r\n")
                    .await;
                let mut line = String::new();
                let mut mail_from = String::new();
                let mut rcpt_to = Vec::new();
                loop {
                    line.clear();
                    let Ok(n) = reader.read_line(&mut line).await else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    let upper = line.trim().to_ascii_uppercase();
                    if upper.starts_with("EHLO") || upper.starts_with("HELO") {
                        let _ = w
                            .write_all(b"250-mock-upstream.local\r\n250 SIZE 26214400\r\n")
                            .await;
                    } else if upper.starts_with("MAIL FROM:") {
                        mail_from = line.trim().to_string();
                        let _ = w.write_all(b"250 2.1.0 OK\r\n").await;
                    } else if upper.starts_with("RCPT TO:") {
                        rcpt_to.push(line.trim().to_string());
                        let _ = w.write_all(b"250 2.1.5 OK\r\n").await;
                    } else if upper == "DATA" {
                        let _ = w
                            .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                            .await;
                        let mut msg = Vec::new();
                        loop {
                            let mut data_line = String::new();
                            let Ok(dn) = reader.read_line(&mut data_line).await else {
                                break;
                            };
                            if dn == 0 || data_line == ".\r\n" || data_line == ".\n" {
                                break;
                            }
                            if let Some(unstuffed) = data_line.strip_prefix("..") {
                                msg.extend_from_slice(b".");
                                msg.extend_from_slice(unstuffed.as_bytes());
                            } else {
                                msg.extend_from_slice(data_line.as_bytes());
                            }
                        }
                        received_conn
                            .lock()
                            .await
                            .push((mail_from.clone(), rcpt_to.clone(), msg));
                        let _ = w.write_all(b"250 2.0.0 Queued\r\n").await;
                    } else if upper == "QUIT" {
                        let _ = w.write_all(b"221 2.0.0 Bye\r\n").await;
                        break;
                    } else if upper == "RSET" {
                        mail_from.clear();
                        rcpt_to.clear();
                        let _ = w.write_all(b"250 2.0.0 Reset\r\n").await;
                    } else {
                        let _ = w.write_all(b"250 OK\r\n").await;
                    }
                }
            });
        }
    });

    (port, received)
}

async fn send_raw_icap(addr: &str, payload: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(addr).await.expect("connect icap");
    stream.write_all(payload).await.expect("write icap");
    let _ = stream.shutdown().await;
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(15), stream.read_to_end(&mut out))
        .await
        .expect("icap read timeout")
        .expect("icap read");
    out
}

fn build_icap_respmod_request(
    icap_addr: &str,
    policy_query: &str,
    filename: &str,
    content_type: &str,
    body: &[u8],
    allow_204: bool,
) -> Vec<u8> {
    let req_hdr = format!("GET /{filename} HTTP/1.1\r\nHost: files.example.invalid\r\n\r\n");
    let res_hdr = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Disposition: attachment; filename=\"{filename}\"\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let res_hdr_off = req_hdr.len();
    let res_body_off = res_hdr_off + res_hdr.len();
    let allow_hdr = if allow_204 { "Allow: 204\r\n" } else { "" };
    let icap_hdr = format!(
        "RESPMOD icap://{icap_addr}/respmod{policy_query} ICAP/1.0\r\n\
         Host: {icap_addr}\r\n\
         {allow_hdr}\
         Encapsulated: req-hdr=0, res-hdr={res_hdr_off}, res-body={res_body_off}\r\n\r\n"
    );
    let mut frame =
        Vec::with_capacity(icap_hdr.len() + req_hdr.len() + res_hdr.len() + body.len() + 32);
    frame.extend_from_slice(icap_hdr.as_bytes());
    frame.extend_from_slice(req_hdr.as_bytes());
    frame.extend_from_slice(res_hdr.as_bytes());
    frame.extend_from_slice(format!("{:x}\r\n", body.len()).as_bytes());
    frame.extend_from_slice(body);
    frame.extend_from_slice(b"\r\n0\r\n\r\n");
    frame
}

async fn send_smtp_message(
    smtp_addr: &str,
    mail_from: &str,
    rcpt_to: &str,
    raw_rfc5322: &[u8],
) -> String {
    let stream = TcpStream::connect(smtp_addr).await.expect("connect smtp");
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);

    async fn read_reply(reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> String {
        let mut full = String::new();
        loop {
            let mut line = String::new();
            let n = tokio::time::timeout(Duration::from_secs(15), reader.read_line(&mut line))
                .await
                .expect("smtp read timeout")
                .expect("smtp read");
            if n == 0 {
                break;
            }
            full.push_str(&line);
            if line.len() >= 4 && line.as_bytes()[3] == b' ' {
                break;
            }
        }
        full
    }

    let banner = read_reply(&mut reader).await;
    assert!(
        banner.starts_with("220"),
        "unexpected SMTP banner: {banner}"
    );

    w.write_all(b"EHLO assurance-client.local\r\n")
        .await
        .unwrap();
    let ehlo = read_reply(&mut reader).await;
    assert!(ehlo.contains("250"), "EHLO failed: {ehlo}");

    w.write_all(format!("MAIL FROM:<{mail_from}>\r\n").as_bytes())
        .await
        .unwrap();
    let mf = read_reply(&mut reader).await;
    assert!(mf.starts_with("250"), "MAIL FROM failed: {mf}");

    w.write_all(format!("RCPT TO:<{rcpt_to}>\r\n").as_bytes())
        .await
        .unwrap();
    let rt = read_reply(&mut reader).await;
    assert!(rt.starts_with("250"), "RCPT TO failed: {rt}");

    w.write_all(b"DATA\r\n").await.unwrap();
    let data_go = read_reply(&mut reader).await;
    assert!(data_go.starts_with("354"), "DATA not accepted: {data_go}");

    // Dot-stuff lines beginning with '.'
    for line in raw_rfc5322.split_inclusive(|&b| b == b'\n') {
        if line.starts_with(b".") {
            w.write_all(b".").await.unwrap();
        }
        w.write_all(line).await.unwrap();
    }
    if !raw_rfc5322.ends_with(b"\n") {
        w.write_all(b"\r\n").await.unwrap();
    }
    w.write_all(b".\r\n").await.unwrap();
    let data_reply = read_reply(&mut reader).await;

    let _ = w.write_all(b"QUIT\r\n").await;
    let _ = read_reply(&mut reader).await;
    data_reply
}

fn build_mime_email_with_attachments(
    subject: &str,
    body_text: &str,
    attachments: &[(&str, &str, &[u8])],
) -> Vec<u8> {
    let boundary = "----GantryAssuranceBoundary2026";
    let mut msg = format!(
        "From: sender@low.example.invalid\r\n\
         To: recipient@high.example.invalid\r\n\
         Subject: {subject}\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n\
         --{boundary}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\r\n\
         {body_text}\r\n"
    );
    for (filename, content_type, bytes) in attachments {
        let b64 = STANDARD.encode(bytes);
        msg.push_str(&format!(
            "--{boundary}\r\n\
             Content-Type: {content_type}; name=\"{filename}\"\r\n\
             Content-Disposition: attachment; filename=\"{filename}\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n\
             {b64}\r\n"
        ));
    }
    msg.push_str(&format!("--{boundary}--\r\n"));
    msg.into_bytes()
}

fn collect_files_recursive(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                collect_files_recursive(&p, out);
            } else if p.is_file() {
                out.push(p);
            }
        }
    }
}

async fn login_cookie(client: &reqwest::Client, base: &str, user: &str, pass: &str) -> String {
    let resp = client
        .post(format!("{base}/api/v4/auth/login"))
        .json(&json!({ "user": user, "password": pass }))
        .send()
        .await
        .expect("login request");
    assert_eq!(resp.status(), 200, "login failed for {user}");
    let cookie = resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|s| {
            let part = s.split(';').next()?.trim();
            part.starts_with("gantry_session=")
                .then(|| part.to_string())
        })
        .expect("gantry_session cookie");
    cookie
}

/// Whoever upgrades a server puts the new program in place of the old one, and then restarts it.
/// Until then files still have to be cleaned.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn files_are_cleaned_while_the_program_is_being_replaced() {
    let folder = TempDir::new().unwrap();
    let program = folder.path().join("gantry");
    std::fs::copy(gantry_bin(), &program).unwrap();
    let base = format!("http://127.0.0.1:{}", free_loopback_port());
    let password = "Gantry-High-Assurance-2026!";
    let child = Command::new(&program)
        .args(["--bind", base.trim_start_matches("http://")])
        .args(["--data-dir", folder.path().join("data").to_str().unwrap()])
        .args(["--admin-password", password])
        .env("GANTRY_CDR_SANDBOX", "true")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _server = ChildGuard(child);
    let client = reqwest::Client::new();
    for _ in 0..100 {
        let ready = client.get(format!("{base}/readyz")).send().await;
        if ready.is_ok_and(|reply| reply.status() == 200) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let cookie = login_cookie(&client, &base, "admin", password).await;

    std::fs::remove_file(&program).unwrap();
    let reply = client
        .post(format!(
            "{base}/api/v4/cdr/protect?policy=default&format=binary&name=page.html"
        ))
        .header(header::COOKIE, &cookie)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body("<html><body><p>Hello</p><script>run()</script></body></html>")
        .send()
        .await
        .unwrap();
    let (status, page) = (reply.status(), reply.text().await.unwrap());
    assert_eq!(status, 200, "{page}");
    assert!(page.contains("Hello") && !page.contains("run()"), "{page}");
}

#[tokio::test]
async fn live_binary_sandbox_icap_smtp_structured_mcp_and_encrypted_storage_e2e() {
    // -------------------------------------------------------------------------
    // 1. Verify standalone `--sandbox-selftest` subprocess exits cleanly
    // -------------------------------------------------------------------------
    let selftest_out = Command::new(gantry_bin())
        .arg("--sandbox-selftest")
        .output()
        .expect("run gantry --sandbox-selftest");
    assert!(
        selftest_out.status.success(),
        "--sandbox-selftest failed (status={:?}): stdout={}, stderr={}",
        selftest_out.status,
        String::from_utf8_lossy(&selftest_out.stdout),
        String::from_utf8_lossy(&selftest_out.stderr)
    );

    // -------------------------------------------------------------------------
    // 2. Spawn mock upstream SMTP MTA + real `gantry` server binary with
    //    `--cdr-sandbox` + `--encrypt-at-rest` + `--ism-password-policy` + ICAP + SMTP
    // -------------------------------------------------------------------------
    let (mock_mta_port, mta_received) = spawn_mock_upstream_mta().await;
    let http_port = free_loopback_port();
    let icap_port = free_loopback_port();
    let smtp_port = free_loopback_port();

    let data_dir = TempDir::new().unwrap();
    let admin_pw = "Gantry-High-Assurance-2026!";

    let child = Command::new(gantry_bin())
        .args([
            "--bind",
            &format!("127.0.0.1:{http_port}"),
            "--icap-bind",
            &format!("127.0.0.1:{icap_port}"),
            "--icap-policy",
            "default",
            "--smtp-bind",
            &format!("127.0.0.1:{smtp_port}"),
            "--smtp-upstream",
            &format!("127.0.0.1:{mock_mta_port}"),
            "--smtp-policy",
            "smtp-assurance-policy",
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "--classification-preset",
            "au_pspf_ism",
            "--admin-password",
            admin_pw,
            "--encrypt-at-rest",
            "--ism-password-policy",
            "--api-rate-limit-rpm",
            "0",
        ])
        .env("GANTRY_CDR_SANDBOX", "true")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn real gantry binary");
    let mut server_guard = ChildGuard(child);

    let base = format!("http://127.0.0.1:{http_port}");
    let icap_addr = format!("127.0.0.1:{icap_port}");
    let smtp_addr = format!("127.0.0.1:{smtp_port}");
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap();

    // Wait for `/readyz` to report 200 OK
    let mut ready = false;
    for _ in 0..100 {
        if let Ok(r) = client.get(format!("{base}/readyz")).send().await {
            if r.status() == 200 {
                ready = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "real gantry binary never became ready on {base}");

    // Verify CLI `--healthcheck` probe against live server
    let hc_out = Command::new(gantry_bin())
        .args(["--healthcheck", &format!("{base}/readyz")])
        .output()
        .expect("run --healthcheck");
    assert!(
        hc_out.status.success(),
        "--healthcheck failed: {}",
        String::from_utf8_lossy(&hc_out.stderr)
    );

    // Verify `/healthz` and `/api/v4/openapi.json`
    assert_eq!(
        client
            .get(format!("{base}/healthz"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let openapi: Value = client
        .get(format!("{base}/api/v4/openapi.json"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(openapi["openapi"], "3.1.0");

    // -------------------------------------------------------------------------
    // 3. Authenticate, verify ISM-0421 password policy, create SoD personas
    // -------------------------------------------------------------------------
    let admin_cookie = login_cookie(&client, &base, "admin", admin_pw).await;

    // Weak password must be rejected under `--ism-password-policy`
    let weak_resp = client
        .post(format!("{base}/api/v4/user/weak_user"))
        .header(header::COOKIE, &admin_cookie)
        .json(&json!({
            "name": "Weak",
            "password": "short",
            "classification": "OFFICIAL",
            "roles": ["submitter", "user"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        weak_resp.status(),
        400,
        "ISM-0421 password policy must reject weak password"
    );

    let full_clearance = "TOP SECRET//CAB/NC/LP/PP//REL TO AUSTEO, AGAO, FVEY";
    for (uname, roles, pw) in [
        (
            "submitter_live",
            vec!["submitter", "user"],
            "Submitter-Passphrase-2026!",
        ),
        (
            "approver_live",
            vec!["approver", "user"],
            "Approver-Passphrase-2026!",
        ),
    ] {
        let r = client
            .post(format!("{base}/api/v4/user/{uname}"))
            .header(header::COOKIE, &admin_cookie)
            .json(&json!({
                "name": uname,
                "email": format!("{uname}@assurance.local"),
                "password": pw,
                "classification": full_clearance,
                "roles": roles,
                "is_active": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200, "create user {uname} failed");
    }
    let alice_cookie = login_cookie(
        &client,
        &base,
        "submitter_live",
        "Submitter-Passphrase-2026!",
    )
    .await;
    let bob_cookie =
        login_cookie(&client, &base, "approver_live", "Approver-Passphrase-2026!").await;

    // Configure directional policies for live sandboxed L2H, H2L, and SMTP gateway
    for (name, body) in [
        (
            "l2h-live-sandbox",
            json!({
                "name": "l2h-live-sandbox",
                "source_domain": "OFFICIAL",
                "target_domain": "PROTECTED",
                "allow_low_to_high": true,
                "allow_high_to_low": false,
                "allow_lateral": true,
                "require_human_approval_low_to_high": false,
                "require_human_approval_high_to_low": true,
                "require_cdr_before_release": true,
                "require_dlp_clean": true,
                "max_target_classification": "SECRET",
                "enforce_content_marking_match": true,
                "decryption_passwords": [POLICY_DECRYPT_PASSWORD]
            }),
        ),
        (
            "h2l-live-sandbox",
            json!({
                "name": "h2l-live-sandbox",
                "source_domain": "SECRET",
                "target_domain": "OFFICIAL",
                "allow_low_to_high": false,
                "allow_high_to_low": true,
                "allow_lateral": true,
                "require_human_approval_high_to_low": true,
                "require_cdr_before_release": true,
                "require_dlp_clean": true,
                "required_approvals": 1,
                "max_target_classification": "TOP SECRET"
            }),
        ),
        (
            "smtp-assurance-policy",
            json!({
                "name": "smtp-assurance-policy",
                "source_domain": "OFFICIAL",
                "target_domain": "OFFICIAL",
                "allow_low_to_high": true,
                "allow_high_to_low": false,
                "allow_lateral": true,
                "require_human_approval_low_to_high": false,
                "require_cdr_before_release": true,
                "require_dlp_clean": true,
                "enforce_content_marking_match": true,
                "dirty_words": ["Project Falcon"],
                "blocked_caveats": ["AUSTEO", "AGAO"],
                "decryption_passwords": [POLICY_DECRYPT_PASSWORD]
            }),
        ),
    ] {
        let r = client
            .put(format!("{base}/api/v4/transfer/policy/{name}"))
            .header(header::COOKIE, &admin_cookie)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200, "put policy {name} failed");
    }

    let corpus = build_100_file_corpus();
    let by_id = |id: &str| corpus.iter().find(|c| c.id == id).unwrap();

    // -------------------------------------------------------------------------
    // 4. Real out-of-process `gantry --cdr-worker` sandbox CDR verification
    // -------------------------------------------------------------------------
    for id in ["F001", "F013", "F033", "F049"] {
        let case = by_id(id);
        let r = client
            .post(format!(
                "{base}/api/v4/cdr/protect?policy=default&format=json&name={}",
                case.filename
            ))
            .header(header::COOKIE, &admin_cookie)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(case.bytes.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200, "sandboxed CDR protect failed for {id}");
        let body: Value = r.json().await.unwrap();
        assert_eq!(
            body["api_response"]["report"]["outcome"], "sanitised",
            "expected sanitised via --cdr-worker for {id}"
        );
        let clean = STANDARD
            .decode(body["api_response"]["sanitized_base64"].as_str().unwrap())
            .unwrap();
        for needle in case.forbidden_after_cdr {
            assert!(
                !contains_subsequence(&clean, needle.as_bytes()),
                "sandboxed CDR left '{needle}' in {id}"
            );
        }
        // Pass-2 idempotency inside `--cdr-worker`
        let san_name = body["api_response"]["report"]["sanitized_filename"]
            .as_str()
            .unwrap_or(case.filename);
        let r2 = client
            .post(format!(
                "{base}/api/v4/cdr/protect?policy=default&format=json&name={san_name}"
            ))
            .header(header::COOKIE, &admin_cookie)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(clean)
            .send()
            .await
            .unwrap();
        assert_eq!(r2.status(), 200);
        let body2: Value = r2.json().await.unwrap();
        assert_eq!(
            body2["api_response"]["report"]["outcome"], "clean",
            "sandboxed CDR pass-2 not idempotent for {id}"
        );
    }

    // Fail-closed malformed/polyglot files through `--cdr-worker` binary mode -> HTTP 422
    for id in ["F012", "F037"] {
        let case = by_id(id);
        let r = client
            .post(format!(
                "{base}/api/v4/cdr/protect?policy=default&format=binary&name={}",
                case.filename
            ))
            .header(header::COOKIE, &admin_cookie)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(case.bytes.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(
            r.status(),
            422,
            "sandboxed CDR must return 422 fail-closed for {id}"
        );
    }

    // -------------------------------------------------------------------------
    // 5. Real sandboxed L2H auto-release + H2L SoD approval + Ed25519 receipt
    //    + AES-256-GCM at-rest encryption verification on disk
    // -------------------------------------------------------------------------
    let f093 = by_id("F093");
    let l2h_r: Value = client
        .post(format!("{base}/api/v4/transfer/submit"))
        .header(header::COOKIE, &alice_cookie)
        .json(&json!({
            "filename": f093.filename,
            "content_base64": STANDARD.encode(&f093.bytes),
            "policy": "l2h-live-sandbox",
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
    assert_eq!(l2h_r["api_response"]["released"], true);

    let f033_h2l = by_id("F033");
    let h2l_r: Value = client
        .post(format!("{base}/api/v4/transfer/submit"))
        .header(header::COOKIE, &alice_cookie)
        .json(&json!({
            "filename": f033_h2l.filename,
            "content_base64": STANDARD.encode(&f033_h2l.bytes),
            "policy": "h2l-live-sandbox",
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
    assert_eq!(h2l_r["api_response"]["released"], false);
    let h2l_id = h2l_r["api_response"]["transfer"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Submitter self-approval MUST fail 403 (SoD)
    let self_rev = client
        .post(format!("{base}/api/v4/transfer/quarantine/{h2l_id}/review"))
        .header(header::COOKIE, &alice_cookie)
        .json(&json!({ "action": "approve", "justification": "self attempt" }))
        .send()
        .await
        .unwrap();
    assert_eq!(self_rev.status(), 403);

    // Independent approver approves -> released + clean SVG + valid Ed25519 receipt
    let bob_rev = client
        .post(format!("{base}/api/v4/transfer/quarantine/{h2l_id}/review"))
        .header(header::COOKIE, &bob_cookie)
        .json(&json!({ "action": "approve", "justification": "independent live high-assurance approval" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bob_rev.status(), 200);

    let dl_svg = client
        .get(format!(
            "{base}/api/v4/transfer/quarantine/{h2l_id}/download"
        ))
        .header(header::COOKIE, &bob_cookie)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert!(contains_subsequence(&dl_svg, b"<svg"));
    assert!(!contains_subsequence(&dl_svg, b"svg_xss"));
    assert!(!contains_subsequence(&dl_svg, b"<script"));

    let receipt: Value = client
        .get(format!(
            "{base}/api/v4/transfer/quarantine/{h2l_id}/receipt"
        ))
        .header(header::COOKIE, &admin_cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let verify: Value = client
        .post(format!("{base}/api/v4/transfer/receipt/verify"))
        .header(header::COOKIE, &admin_cookie)
        .json(&json!({ "receipt": receipt["api_response"] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(verify["api_response"]["valid"], true);

    // Verify AES-256-GCM at-rest encryption on filestore blobs on disk
    let mut stored_blobs = Vec::new();
    collect_files_recursive(&data_dir.path().join("filestore"), &mut stored_blobs);
    assert!(
        !stored_blobs.is_empty(),
        "expected filestore blobs written during live transfers"
    );
    for blob_path in &stored_blobs {
        let raw = std::fs::read(blob_path).unwrap();
        assert!(
            !raw.starts_with(b"%PDF-")
                && !contains_subsequence(&raw, b"svg_xss")
                && !contains_subsequence(&raw, b"<svg"),
            "filestore blob {:?} must be AES-256-GCM encrypted at rest (no plaintext PDF/SVG!)",
            blob_path
        );
    }

    // -------------------------------------------------------------------------
    // 6. Live RFC 3507 ICAP Server E2E (with `--cdr-sandbox` active)
    // -------------------------------------------------------------------------
    let opt_req =
        format!("OPTIONS icap://{icap_addr}/respmod ICAP/1.0\r\nHost: {icap_addr}\r\n\r\n");
    let opt_resp =
        String::from_utf8_lossy(&send_raw_icap(&icap_addr, opt_req.as_bytes()).await).into_owned();
    assert!(
        opt_resp.starts_with("ICAP/1.0 200 OK"),
        "ICAP OPTIONS failed: {opt_resp}"
    );
    assert!(opt_resp.contains("Methods: RESPMOD, REQMOD"));

    // Clean HTML with Allow: 204 -> 204 No Modifications Needed
    let clean_html = b"<html><head><title>Clean</title></head><body><p>Clean ICAP Assurance Page</p></body></html>";
    let clean_req = build_icap_respmod_request(
        &icap_addr,
        "",
        "clean_assurance.html",
        "text/html",
        clean_html,
        true,
    );
    let clean_resp =
        String::from_utf8_lossy(&send_raw_icap(&icap_addr, &clean_req).await).into_owned();
    assert!(
        clean_resp.starts_with("ICAP/1.0 204"),
        "expected ICAP 204 for clean HTML, got: {clean_resp}"
    );

    // Dirty XSS HTML (F029) -> 200 OK, X-Gantry-CDR-Outcome: sanitised, <script stripped
    let f029 = by_id("F029");
    let html_req = build_icap_respmod_request(
        &icap_addr,
        "",
        f029.filename,
        "text/html",
        &f029.bytes,
        false,
    );
    let html_resp = send_raw_icap(&icap_addr, &html_req).await;
    let html_str = String::from_utf8_lossy(&html_resp);
    assert!(
        html_str.starts_with("ICAP/1.0 200 OK"),
        "ICAP HTML failed: {html_str}"
    );
    assert!(html_str.contains("X-Gantry-CDR-Outcome: sanitised"));
    for needle in f029.forbidden_after_cdr {
        assert!(!html_str.contains(needle), "ICAP HTML left '{needle}'");
    }
    for keep in f029.preserved_after_cdr {
        assert!(html_str.contains(keep), "ICAP HTML missing '{keep}'");
    }

    // Dirty SVG (F033) -> 200 OK, sanitised, svg_xss stripped
    let f033 = by_id("F033");
    let svg_req = build_icap_respmod_request(
        &icap_addr,
        "",
        f033.filename,
        "image/svg+xml",
        &f033.bytes,
        false,
    );
    let svg_resp = send_raw_icap(&icap_addr, &svg_req).await;
    let svg_str = String::from_utf8_lossy(&svg_resp);
    assert!(svg_str.starts_with("ICAP/1.0 200 OK"));
    assert!(svg_str.contains("X-Gantry-CDR-Outcome: sanitised"));
    assert!(!svg_str.contains("svg_xss"));

    // Dirty PDF (F001) -> 200 OK, sanitised, pdf-openaction stripped
    let f001 = by_id("F001");
    let pdf_req = build_icap_respmod_request(
        &icap_addr,
        "",
        f001.filename,
        "application/pdf",
        &f001.bytes,
        false,
    );
    let pdf_resp = send_raw_icap(&icap_addr, &pdf_req).await;
    assert!(pdf_resp.starts_with(b"ICAP/1.0 200 OK"));
    assert!(contains_subsequence(
        &pdf_resp,
        b"X-Gantry-CDR-Outcome: sanitised"
    ));
    assert!(!contains_subsequence(&pdf_resp, b"pdf-openaction"));

    // Disallowed XXE XML (F036) & corrupt PDF (F012) -> ICAP 200 OK with HTTP 403 block response
    for (id, mime) in [("F036", "application/xml"), ("F012", "application/pdf")] {
        let case = by_id(id);
        let req =
            build_icap_respmod_request(&icap_addr, "", case.filename, mime, &case.bytes, false);
        let resp = String::from_utf8_lossy(&send_raw_icap(&icap_addr, &req).await).into_owned();
        assert!(
            resp.starts_with("ICAP/1.0 200 OK"),
            "ICAP disallowed {id} unexpected: {resp}"
        );
        assert!(
            resp.contains("X-Gantry-CDR-Outcome: disallowed") && resp.contains("403 Forbidden"),
            "ICAP must block disallowed {id} with 403, got: {resp}"
        );
    }

    // Verify `/api/v4/system/icap` telemetry matches live ICAP traffic
    let icap_stat: Value = client
        .get(format!("{base}/api/v4/system/icap"))
        .header(header::COOKIE, &admin_cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(icap_stat["api_response"]["enabled"], true);
    assert!(
        icap_stat["api_response"]["requests_total"]
            .as_u64()
            .unwrap_or(0)
            >= 6
    );
    assert!(
        icap_stat["api_response"]["sanitised_count"]
            .as_u64()
            .unwrap_or(0)
            >= 3
    );
    assert!(
        icap_stat["api_response"]["disallowed_count"]
            .as_u64()
            .unwrap_or(0)
            >= 2
    );

    // -------------------------------------------------------------------------
    // 7. Live RFC 5321 SMTP Email Gateway Relay E2E (sanitize-and-forward vs quarantine-550)
    // -------------------------------------------------------------------------
    // Case A: Dirty XSS HTML + dirty SVG attachments -> CDR-rebuilt in place, stamped, forwarded!
    let cleanable_eml = build_mime_email_with_attachments(
        "Assurance Briefing Attachments",
        "Please review the attached disarmed reports.",
        &[
            (f029.filename, "text/html", &f029.bytes),
            (f033.filename, "image/svg+xml", &f033.bytes),
        ],
    );
    let reply_a = send_smtp_message(
        &smtp_addr,
        "sender@low.example.invalid",
        "recipient@high.example.invalid",
        &cleanable_eml,
    )
    .await;
    assert!(
        reply_a.starts_with("250"),
        "expected SMTP 250 for sanitised email relay, got: {reply_a}"
    );
    {
        let msgs = mta_received.lock().await;
        assert_eq!(
            msgs.len(),
            1,
            "mock upstream MTA should receive 1 clean email"
        );
        let forwarded_str = String::from_utf8_lossy(&msgs[0].2);
        assert!(
            forwarded_str.contains("X-Gantry-Gateway:"),
            "forwarded email missing X-Gantry-Gateway header"
        );
        // Extract base64 parts and verify XSS payloads were completely removed
        for line in forwarded_str.lines() {
            if let Ok(decoded) = STANDARD.decode(line.trim()) {
                assert!(!contains_subsequence(&decoded, b"xss_canary"));
                assert!(!contains_subsequence(&decoded, b"svg_xss"));
            }
        }
    }

    // Case B: Encrypted unknown-password ZIP (F085) -> rejected 550 5.7.1 & quarantined (NOT forwarded!)
    let f085 = by_id("F085");
    let enc_eml = build_mime_email_with_attachments(
        "Encrypted Bundle",
        "Cannot be decrypted",
        &[(f085.filename, "application/zip", &f085.bytes)],
    );
    let reply_b = send_smtp_message(
        &smtp_addr,
        "sender@low.example.invalid",
        "recipient@high.example.invalid",
        &enc_eml,
    )
    .await;
    assert!(
        reply_b.starts_with("550"),
        "expected SMTP 550 fail-closed for encrypted unknown-pw ZIP, got: {reply_b}"
    );

    // Case C: Dirty word (F091) & blocked AUSTEO caveat (F092) -> rejected 550 5.7.1 (NOT forwarded!)
    for (id, subj) in [("F091", "Dirty word test"), ("F092", "AUSTEO caveat test")] {
        let case = by_id(id);
        let eml = build_mime_email_with_attachments(
            subj,
            "Body text",
            &[(case.filename, "text/plain", &case.bytes)],
        );
        let reply = send_smtp_message(
            &smtp_addr,
            "sender@low.example.invalid",
            "recipient@high.example.invalid",
            &eml,
        )
        .await;
        assert!(
            reply.starts_with("550"),
            "expected SMTP 550 fail-closed for {id}, got: {reply}"
        );
    }

    // Confirm mock upstream MTA STILL has only 1 message (zero blocked emails leaked!)
    assert_eq!(
        mta_received.lock().await.len(),
        1,
        "SECURITY FAILURE: blocked SMTP email leaked to upstream MTA!"
    );

    // -------------------------------------------------------------------------
    // 8. Live Structured Data Guard (XML / JSON / Fixed CSV validate & canonicalize)
    // -------------------------------------------------------------------------
    let xml_rule = json!({
        "name": "order-xml-v1",
        "kind": "xml",
        "allowed_elements": ["order", "item"],
        "allowed_attributes": ["id"],
        "forbid_dtd_and_entities": true
    });
    // XML with covert comment -> valid + canonically reconstructed without comment
    let xml_san: Value = client
        .post(format!("{base}/api/v4/gatekeeper/structured/sanitize"))
        .header(header::COOKIE, &admin_cookie)
        .json(&json!({
            "rule": xml_rule,
            "content": "<order id=\"1\"><!-- covert channel exfil --><item>Widget</item></order>"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(xml_san["api_response"]["valid"], true);
    let xml_out = STANDARD
        .decode(
            xml_san["api_response"]["canonical_output_base64"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    assert!(!contains_subsequence(&xml_out, b"covert channel"));
    assert!(contains_subsequence(&xml_out, b"Widget"));

    // XML with XXE DTD (F036) -> fail closed (`valid: false`, no canonical output)
    let f036 = by_id("F036");
    let xxe_san: Value = client
        .post(format!("{base}/api/v4/gatekeeper/structured/sanitize"))
        .header(header::COOKIE, &admin_cookie)
        .json(&json!({
            "rule": xml_rule,
            "content_base64": STANDARD.encode(&f036.bytes)
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(xxe_san["api_response"]["valid"], false);
    assert!(xxe_san["api_response"]["canonical_output_base64"].is_null());

    // JSON schema strict allow-list + key canonicalization
    let json_rule = json!({
        "name": "telemetry-json-v1",
        "kind": "json",
        "json_schema": {
            "type": "object",
            "required": ["sensor", "value"],
            "additionalProperties": false,
            "properties": {
                "sensor": { "type": "string" },
                "value": { "type": "integer" }
            }
        }
    });
    let json_ok: Value = client
        .post(format!("{base}/api/v4/gatekeeper/structured/sanitize"))
        .header(header::COOKIE, &admin_cookie)
        .json(&json!({
            "rule": json_rule,
            "content": "{ \"value\": 42,   \"sensor\": \"alpha\" }"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(json_ok["api_response"]["valid"], true);
    let json_bad: Value = client
        .post(format!("{base}/api/v4/gatekeeper/structured/validate"))
        .header(header::COOKIE, &admin_cookie)
        .json(&json!({
            "rule": json_rule,
            "content": "{ \"sensor\": \"alpha\", \"value\": 42, \"covert_field\": \"exfil\" }"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(json_bad["api_response"]["valid"], false);

    // Fixed-layout CSV formula-injection fail-closed vs clean canonicalization
    let csv_rule = json!({
        "name": "ledger-csv-v1",
        "kind": "csv",
        "csv_expected_headers": ["id", "name", "amount"],
        "csv_column_types": ["integer", "string", "decimal"],
        "csv_forbid_formula_prefixes": true
    });
    let csv_bad: Value = client
        .post(format!("{base}/api/v4/gatekeeper/structured/sanitize"))
        .header(header::COOKIE, &admin_cookie)
        .json(&json!({
            "rule": csv_rule,
            "content": "id,name,amount\n1,=CMD|' /C calc'!A0,10.50\n"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(csv_bad["api_response"]["valid"], false);
    let csv_ok: Value = client
        .post(format!("{base}/api/v4/gatekeeper/structured/sanitize"))
        .header(header::COOKIE, &admin_cookie)
        .json(&json!({
            "rule": csv_rule,
            "content": "id,name,amount\n1,Alice,10.50\n"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(csv_ok["api_response"]["valid"], true);

    // -------------------------------------------------------------------------
    // 9. Built-in MCP JSON-RPC 2.0 Server E2E
    // -------------------------------------------------------------------------
    let mcp_init: Value = client
        .post(format!("{base}/api/v4/mcp"))
        .header(header::COOKIE, &admin_cookie)
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mcp_init["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(mcp_init["result"]["serverInfo"]["name"], "gantry");

    let mcp_tools: Value = client
        .post(format!("{base}/api/v4/mcp"))
        .header(header::COOKIE, &admin_cookie)
        .json(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        mcp_tools["result"]["tools"]
            .as_array()
            .map(|a| !a.is_empty())
            .unwrap_or(false),
        "MCP tools/list should return tools"
    );

    // -------------------------------------------------------------------------
    // 10. Stop server & run standalone offline CLI `--verify-audit-log`
    // -------------------------------------------------------------------------
    let _ = server_guard.0.kill();
    let _ = server_guard.0.wait();

    let audit_cli = Command::new(gantry_bin())
        .args([
            "--verify-audit-log",
            "--data-dir",
            data_dir.path().to_str().unwrap(),
        ])
        .output()
        .expect("run --verify-audit-log");
    assert!(
        audit_cli.status.success(),
        "--verify-audit-log failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&audit_cli.stdout),
        String::from_utf8_lossy(&audit_cli.stderr)
    );
    let audit_json: Value = serde_json::from_slice(&audit_cli.stdout).expect("audit cli json");
    assert_eq!(audit_json["valid"], true);
    assert!(
        audit_json["verified_entries"].as_u64().unwrap_or(0) >= 10,
        "expected >= 10 verified audit chain entries from live E2E run, got {audit_json}"
    );

    eprintln!(
        "\n=== GANTRY LIVE BINARY SANDBOX / ICAP / SMTP / STRUCTURED / MCP / AT-REST ENCRYPTION E2E: ALL PASSED ({} verified audit entries) ===\n",
        audit_json["verified_entries"]
    );
}

/// Optional live-stack 100-file E2E runner targeting a running `docker-compose.assurance.yml`
/// deployment (including Linux kernel `seccomp-bpf` `--cdr-worker` + live ClamAV `clamd`).
///
/// Invoke with:
///   GANTRY_LIVE_URL=http://127.0.0.1:18080 \
///   GANTRY_LIVE_ADMIN_PASSWORD=Gantry-Assurance-Lab-2026! \
///   cargo test -p gantry-server --test high_assurance_sandbox_gateways_e2e \
///     live_external_stack_100_file_e2e -- --ignored --nocapture
#[tokio::test]
#[ignore = "targets a live running docker-compose.assurance.yml stack via GANTRY_LIVE_URL"]
async fn live_external_stack_100_file_e2e() {
    let base = std::env::var("GANTRY_LIVE_URL")
        .unwrap_or_else(|_| "http://127.0.0.1:18080".to_string())
        .trim_end_matches('/')
        .to_string();
    let admin_pw = std::env::var("GANTRY_LIVE_ADMIN_PASSWORD")
        .unwrap_or_else(|_| "Gantry-Assurance-Lab-2026!".to_string());

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .build()
        .unwrap();

    assert_eq!(
        client
            .get(format!("{base}/readyz"))
            .send()
            .await
            .expect("live /readyz")
            .status(),
        200
    );

    let admin_cookie = login_cookie(&client, &base, "admin", &admin_pw).await;

    let full_clearance = "TOP SECRET//CAB/NC/LP/PP//REL TO AUSTEO, AGAO, FVEY";
    for (uname, roles, pw) in [
        (
            "corpus_live_submitter",
            vec!["submitter", "user"],
            "Corpus-Submitter-2026!",
        ),
        (
            "corpus_live_approver",
            vec!["approver", "user"],
            "Corpus-Approver-2026!",
        ),
    ] {
        let r = client
            .post(format!("{base}/api/v4/user/{uname}"))
            .header(header::COOKIE, &admin_cookie)
            .json(&json!({
                "name": uname,
                "email": format!("{uname}@assurance.local"),
                "password": pw,
                "classification": full_clearance,
                "roles": roles,
                "is_active": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200, "create {uname} failed");
    }
    let alice_cookie = login_cookie(
        &client,
        &base,
        "corpus_live_submitter",
        "Corpus-Submitter-2026!",
    )
    .await;
    let bob_cookie = login_cookie(
        &client,
        &base,
        "corpus_live_approver",
        "Corpus-Approver-2026!",
    )
    .await;

    // Provision strict L2H & H2L policies on the live container
    for (name, body) in [
        (
            "live-corpus-l2h",
            json!({
                "name": "live-corpus-l2h",
                "source_domain": "OFFICIAL",
                "target_domain": "PROTECTED",
                "allow_low_to_high": true,
                "allow_high_to_low": false,
                "allow_lateral": true,
                "require_human_approval_low_to_high": false,
                "require_human_approval_high_to_low": true,
                "require_cdr_before_release": true,
                "require_dlp_clean": true,
                "max_target_classification": "SECRET",
                "enforce_content_marking_match": true,
                "dirty_words": ["Project Falcon"],
                "blocked_caveats": ["AUSTEO", "AGAO"],
                "mip_label_map": { "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee": "SECRET" },
                "rms_encrypted_policy": "hold",
                "decryption_passwords": [POLICY_DECRYPT_PASSWORD]
            }),
        ),
        (
            "live-corpus-h2l",
            json!({
                "name": "live-corpus-h2l",
                "source_domain": "SECRET",
                "target_domain": "OFFICIAL",
                "allow_low_to_high": false,
                "allow_high_to_low": true,
                "allow_lateral": true,
                "require_human_approval_high_to_low": true,
                "require_cdr_before_release": true,
                "require_dlp_clean": true,
                "required_approvals": 1,
                "max_target_classification": "TOP SECRET",
                "enforce_content_marking_match": true,
                "dirty_words": ["Project Falcon"],
                "blocked_caveats": ["AUSTEO", "AGAO"],
                "mip_label_map": { "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee": "SECRET" },
                "rms_encrypted_policy": "hold",
                "decryption_passwords": [POLICY_DECRYPT_PASSWORD]
            }),
        ),
    ] {
        let r = client
            .put(format!("{base}/api/v4/transfer/policy/{name}"))
            .header(header::COOKIE, &admin_cookie)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200, "put policy {name} failed");
    }

    let corpus = build_100_file_corpus();
    assert_eq!(corpus.len(), 100);

    // 1. ALL 100 files through live Linux seccomp-bpf Direct CDR + Pass-2 idempotency
    let mut cdr_failures = Vec::new();
    for case in &corpus {
        let mut req = client
            .post(format!(
                "{base}/api/v4/cdr/protect?policy=default&format=json&name={}",
                case.filename
            ))
            .header(header::COOKIE, &admin_cookie)
            .header(header::CONTENT_TYPE, "application/octet-stream");
        if let Some(pw) = case.direct_cdr_password {
            req = req.header("x-file-password", pw);
        }
        let resp = req.body(case.bytes.clone()).send().await.unwrap();
        if resp.status() != 200 {
            cdr_failures.push(format!("{}: HTTP {}", case.id, resp.status()));
            continue;
        }
        let body: Value = resp.json().await.unwrap();
        let outcome = body["api_response"]["report"]["outcome"]
            .as_str()
            .unwrap_or("unknown");
        let outcome_ok = match case.expected_cdr {
            ExpectedCdr::Sanitised => outcome == "sanitised",
            ExpectedCdr::CleanOrSanitised => matches!(outcome, "clean" | "sanitised"),
            ExpectedCdr::FailClosed => matches!(outcome, "disallowed" | "unsupported" | "failed"),
        };
        if !outcome_ok {
            cdr_failures.push(format!(
                "{} ({}): expected {:?}, got '{outcome}'",
                case.id, case.filename, case.expected_cdr
            ));
            continue;
        }
        if matches!(outcome, "sanitised" | "clean") {
            let clean = STANDARD
                .decode(
                    body["api_response"]["sanitized_base64"]
                        .as_str()
                        .unwrap_or(""),
                )
                .unwrap_or_default();
            for needle in case.forbidden_after_cdr {
                if contains_subsequence(&clean, needle.as_bytes()) {
                    cdr_failures.push(format!("{}: forbidden '{}' survived CDR", case.id, needle));
                }
            }
            for keep in case.preserved_after_cdr {
                if !contains_subsequence(&clean, keep.as_bytes()) {
                    cdr_failures.push(format!("{}: preserved '{}' missing", case.id, keep));
                }
            }
            if case.check_pass2_idempotent {
                let san_name = body["api_response"]["report"]["sanitized_filename"]
                    .as_str()
                    .unwrap_or(case.filename);
                let resp2: Value = client
                    .post(format!(
                        "{base}/api/v4/cdr/protect?policy=default&format=json&name={san_name}"
                    ))
                    .header(header::COOKIE, &admin_cookie)
                    .header(header::CONTENT_TYPE, "application/octet-stream")
                    .body(clean)
                    .send()
                    .await
                    .unwrap()
                    .json()
                    .await
                    .unwrap();
                let o2 = resp2["api_response"]["report"]["outcome"]
                    .as_str()
                    .unwrap_or("");
                if o2 != "clean" {
                    cdr_failures.push(format!("{}: Pass-2 not idempotent (got '{o2}')", case.id));
                }
            }
        }
    }
    assert!(
        cdr_failures.is_empty(),
        "Live container 100-file CDR had {} failures:\n{}",
        cdr_failures.len(),
        cdr_failures.join("\n")
    );
    eprintln!(
        "[LIVE CONTAINER 1/3] 100/100 Direct Linux seccomp-bpf CDR + Pass-2 idempotency PASSED!"
    );

    // 2. ALL 100 files through live L2H (OFFICIAL -> PROTECTED) with live ClamAV
    let mut l2h_released = 0usize;
    let mut l2h_held = 0usize;
    let mut l2h_promoted = 0usize;
    let mut l2h_failures = Vec::new();
    for case in &corpus {
        let r = client
            .post(format!("{base}/api/v4/transfer/submit"))
            .header(header::COOKIE, &alice_cookie)
            .json(&json!({
                "filename": case.filename,
                "content_base64": STANDARD.encode(&case.bytes),
                "policy": "live-corpus-l2h",
                "profile": "default",
                "classification": "OFFICIAL",
                "target_classification": "PROTECTED",
                "run_scan": true
            }))
            .send()
            .await
            .unwrap();
        if r.status() != 200 {
            l2h_failures.push(format!("{}: L2H HTTP {}", case.id, r.status()));
            continue;
        }
        let body: Value = r.json().await.unwrap();
        let released = body["api_response"]["released"].as_bool().unwrap_or(false);
        let dir = body["api_response"]["transfer"]["direction"]
            .as_str()
            .unwrap_or("");
        if matches!(case.id, "F089" | "F090") {
            if dir != "high_to_low" || released {
                l2h_failures.push(format!(
                    "{}: expected auto-promotion to high_to_low & held, got dir={dir} released={released}",
                    case.id
                ));
            } else {
                l2h_promoted += 1;
            }
            continue;
        }
        if !case.expected_l2h_released && released {
            l2h_failures.push(format!(
                "{} ({}): SECURITY FAILURE — hazardous file released on live L2H!",
                case.id, case.filename
            ));
            continue;
        }
        if (case.category == "clean_baseline" || case.id == "F086") && !released {
            l2h_failures.push(format!(
                "{} ({}): clean/decrypted file failed to release on live L2H (reasons={})",
                case.id, case.filename, body["api_response"]["transfer"]["reasons"]
            ));
            continue;
        }
        if released {
            l2h_released += 1;
        } else {
            l2h_held += 1;
        }
    }
    assert!(
        l2h_failures.is_empty(),
        "Live container 100-file L2H had {} failures:\n{}",
        l2h_failures.len(),
        l2h_failures.join("\n")
    );
    eprintln!(
        "[LIVE CONTAINER 2/3] 100/100 L2H (with live ClamAV + seccomp-bpf) PASSED! ({l2h_released} released, {l2h_held} held, {l2h_promoted} promoted H2L)"
    );

    // 3. ALL 100 files through live H2L (SECRET -> OFFICIAL) + SoD + approvals + receipts + audit verify
    let mut h2l_ids: std::collections::HashMap<&'static str, String> =
        std::collections::HashMap::new();
    for case in &corpus {
        let r = client
            .post(format!("{base}/api/v4/transfer/submit"))
            .header(header::COOKIE, &alice_cookie)
            .json(&json!({
                "filename": case.filename,
                "content_base64": STANDARD.encode(&case.bytes),
                "policy": "live-corpus-h2l",
                "profile": "default",
                "classification": "SECRET",
                "target_classification": "OFFICIAL",
                "run_scan": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200, "live H2L submit failed for {}", case.id);
        let body: Value = r.json().await.unwrap();
        assert_eq!(
            body["api_response"]["released"], false,
            "SECURITY FAILURE: H2L {} auto-released without human approval!",
            case.id
        );
        h2l_ids.insert(
            case.id,
            body["api_response"]["transfer"]["id"]
                .as_str()
                .unwrap()
                .to_string(),
        );
    }

    // SoD check + independent approval + clean download + Ed25519 receipt verification on representative H2L items
    for id in ["F033", "F093", "F097"] {
        let qid = &h2l_ids[id];
        let self_st = client
            .post(format!("{base}/api/v4/transfer/quarantine/{qid}/review"))
            .header(header::COOKIE, &alice_cookie)
            .json(&json!({ "action": "approve", "justification": "self approve attempt" }))
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(self_st, 403, "SoD failed on live H2L {id}");

        let ok_st = client
            .post(format!("{base}/api/v4/transfer/quarantine/{qid}/review"))
            .header(header::COOKIE, &bob_cookie)
            .json(&json!({ "action": "approve", "justification": format!("live H2L approval for {id}") }))
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(ok_st, 200, "approver review failed on live H2L {id}");

        let rc: Value = client
            .get(format!("{base}/api/v4/transfer/quarantine/{qid}/receipt"))
            .header(header::COOKIE, &admin_cookie)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let vr: Value = client
            .post(format!("{base}/api/v4/transfer/receipt/verify"))
            .header(header::COOKIE, &admin_cookie)
            .json(&json!({ "receipt": rc["api_response"] }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(vr["api_response"]["valid"], true);
    }

    let audit: Value = client
        .get(format!("{base}/api/v4/system/audit/verify"))
        .header(header::COOKIE, &admin_cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(audit["api_response"]["valid"], true);
    assert!(
        audit["api_response"]["verified_entries"]
            .as_u64()
            .unwrap_or(0)
            >= 200
    );
    eprintln!(
        "[LIVE CONTAINER 3/3] 100/100 H2L HELD + SoD + Receipts + Audit Chain ({} verified entries) PASSED!",
        audit["api_response"]["verified_entries"]
    );
}
