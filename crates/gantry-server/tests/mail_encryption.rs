//! The mail gateway encrypts on both sides, and nothing gets through if it cannot.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use gantry_core::{GantryEngine, MailServer};
use gantry_server::{
    load_smtp_tls_acceptor, serve_smtp_gateway, SmtpGatewayConfig, SmtpGatewayMetrics, SmtpTls,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

const MESSAGE: &str = "From: a@x.test\r\nTo: b@y.test\r\nSubject: t\r\n\r\nhello\r\n.";

fn openssl(dir: &Path, arguments: &str) {
    let made = Command::new("openssl")
        .current_dir(dir)
        .args(arguments.split(' '))
        .output()
        .unwrap();
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );
}

/// An authority, and a certificate from it for `localhost`.
fn certificate(dir: &Path, name: &str) -> (PathBuf, PathBuf, PathBuf) {
    let key = "-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes";
    std::fs::write(
        dir.join("names"),
        "subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE",
    )
    .unwrap();
    openssl(
        dir,
        &format!(
            "req -x509 {key} -days 2 -subj /CN={name}-CA -keyout {name}-ca.key -out {name}-ca.pem"
        ),
    );
    openssl(
        dir,
        &format!("req {key} -subj /CN=localhost -keyout {name}.key -out {name}.csr"),
    );
    openssl(
        dir,
        &format!("x509 -req -in {name}.csr -CA {name}-ca.pem -CAkey {name}-ca.key -CAcreateserial -days 2 -extfile names -out {name}.pem"),
    );
    let file = |suffix: &str| dir.join(format!("{name}{suffix}"));
    (file("-ca.pem"), file(".pem"), file(".key"))
}

/// A mail server that takes everything. `extra` follows its reply to STARTTLS.
async fn mailbox(extra: Option<&'static str>) -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mails = Arc::new(Mutex::new(Vec::new()));
    let kept = mails.clone();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let kept = kept.clone();
            tokio::spawn(async move {
                let mut stream = BufReader::new(tcp);
                stream.write_all(b"220 hi\r\n").await?;
                let (mut mail, mut in_mail) = (String::new(), false);
                loop {
                    let mut line = String::new();
                    if stream.read_line(&mut line).await? == 0 {
                        return std::io::Result::Ok(());
                    }
                    let reply = match line.trim_end() {
                        "." if in_mail => {
                            in_mail = false;
                            kept.lock().unwrap().push(std::mem::take(&mut mail));
                            "250 ok\r\n".to_string()
                        }
                        _ if in_mail => {
                            mail.push_str(&line);
                            continue;
                        }
                        "DATA" => {
                            in_mail = true;
                            "354 go\r\n".to_string()
                        }
                        "STARTTLS" => format!("220 go\r\n{}", extra.unwrap_or("")),
                        _ if line.starts_with("EHLO") && extra.is_some() => {
                            "250-hi\r\n250 STARTTLS\r\n".to_string()
                        }
                        _ => "250 ok\r\n".to_string(),
                    };
                    stream.write_all(reply.as_bytes()).await?;
                }
            });
        }
    });
    (port, mails)
}

struct Gateway {
    port: u16,
    _dir: tempfile::TempDir,
}

async fn gateway(upstream: MailServer, tls: Option<SmtpTls>) -> Gateway {
    let dir = tempfile::tempdir().unwrap();
    let storage = gantry_store::Storage::open(dir.path(), Default::default()).unwrap();
    let engine = GantryEngine::with_defaults(storage);
    engine.bootstrap().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = SmtpGatewayConfig {
        upstream: Some(upstream),
        tls,
        cdr_sandbox: false,
        ..Default::default()
    };
    let metrics = Arc::new(SmtpGatewayMetrics::new());
    tokio::spawn(serve_smtp_gateway(
        listener,
        engine,
        metrics,
        config,
        std::future::pending(),
    ));
    Gateway { port, _dir: dir }
}

/// Say `lines` without encryption, and return the last reply to each.
async fn say(port: u16, lines: &[&str]) -> Vec<String> {
    let mut stream = BufReader::new(TcpStream::connect(("127.0.0.1", port)).await.unwrap());
    let mut replies = Vec::new();
    for line in std::iter::once(&"").chain(lines) {
        if !line.is_empty() {
            let _ = stream.write_all(format!("{line}\r\n").as_bytes()).await;
        }
        let mut reply = String::new();
        while stream.read_line(&mut reply).await.unwrap_or(0) > 0 {
            let last = reply.lines().last().unwrap_or("");
            if last.as_bytes().get(3) != Some(&b'-') {
                break;
            }
        }
        replies.push(reply);
    }
    replies.remove(0);
    replies
}

async fn send(port: u16) -> String {
    let lines = [
        "EHLO test",
        "MAIL FROM:<a@x.test>",
        "RCPT TO:<b@y.test>",
        "DATA",
        MESSAGE,
    ];
    let replies = say(port, &lines).await;
    // Without a recipient, the rest is refused as well.
    let failed = replies.iter().find(|r| r.starts_with(['4', '5']));
    failed.unwrap_or(&replies[4]).clone()
}

#[tokio::test]
async fn mail_is_encrypted_between_two_gateways() {
    let dir = tempfile::tempdir().unwrap();
    let (ca, cert, key) = certificate(dir.path(), "good");
    let (other_ca, ..) = certificate(dir.path(), "other");
    let tls = SmtpTls {
        acceptor: load_smtp_tls_acceptor(&cert, &key).unwrap(),
        required: true,
    };
    let (mailbox_port, mails) = mailbox(None).await;
    let plain_mailbox = || MailServer::plain(format!("127.0.0.1:{mailbox_port}"));
    let inner = gateway(plain_mailbox(), Some(tls)).await;

    let refused = send(inner.port).await;
    assert!(refused.starts_with("530 5.7.0"), "{refused}");

    let to_inner = |host: &str, ca: &Path| {
        MailServer::encrypted_with(format!("{host}:{}", inner.port), Some(ca)).unwrap()
    };
    let outer = gateway(to_inner("localhost", &ca), None).await;
    let accepted = send(outer.port).await;
    assert!(accepted.starts_with("250 "), "{accepted}");
    let mail = mails.lock().unwrap().pop().unwrap();
    assert!(mail.contains("by gantry.local with ESMTPS; "), "{mail}");
    assert!(mail.contains("by gantry.local with ESMTP; "), "{mail}");
    assert!(mail.ends_with("\r\n\r\nhello\r\n"), "{mail}");

    // Another authority, another name, no encryption at all, and a server that has to be told that
    // encryption is needed: the sender has to try again, and nothing is sent.
    for upstream in [
        to_inner("localhost", &other_ca),
        to_inner("127.0.0.1", &ca),
        MailServer::encrypted_with(format!("localhost:{mailbox_port}"), Some(&ca)).unwrap(),
        MailServer::plain(format!("127.0.0.1:{}", inner.port)),
    ] {
        let shown = format!("{upstream:?}");
        let outer = gateway(upstream, None).await;
        let reply = send(outer.port).await;
        assert!(reply.starts_with("451 4.4.1"), "{shown}: {reply}");
    }
    assert!(mails.lock().unwrap().is_empty());
}

#[tokio::test]
async fn nothing_from_before_the_encryption_counts() {
    let dir = tempfile::tempdir().unwrap();
    let (ca, cert, key) = certificate(dir.path(), "good");
    let tls = SmtpTls {
        acceptor: load_smtp_tls_acceptor(&cert, &key).unwrap(),
        required: false,
    };
    // The reply to STARTTLS has more in it, which somebody in between could have added.
    let (port, mails) = mailbox(Some("250 trust me\r\n")).await;
    let upstream = MailServer::encrypted_with(format!("localhost:{port}"), Some(&ca)).unwrap();
    let gateway = gateway(upstream, Some(tls)).await;
    let reply = send(gateway.port).await;
    assert!(reply.starts_with("451 4.4.1"), "{reply}");
    assert!(mails.lock().unwrap().is_empty());

    // So could a command after STARTTLS. The connection is closed.
    let replies = say(
        gateway.port,
        &["EHLO test", "STARTTLS\r\nMAIL FROM:<x@y.test>", "NOOP"],
    )
    .await;
    assert!(replies[0].contains("250-STARTTLS\r\n"), "{replies:?}");
    assert!(replies[1].starts_with("501 "), "{replies:?}");
    assert_eq!(replies[2], "");
}
