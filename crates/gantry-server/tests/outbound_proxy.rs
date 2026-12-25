//! Where servers have no direct way out, everything outside is reached through a proxy.

#[path = "support/certificates.rs"]
mod certificates;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::routing::any;
use axum::{Json, Router};
use certificates::Certificate;
use gantry_core::deliver_status_callback;
use gantry_server::{load_http_tls_acceptor, RustlsTcpListener};
use gantry_services::net_guard::{client_for, http_client, trust_authorities};
use gantry_services::outbound_proxy::use_outbound_proxy;
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

/// A web proxy that knows where the hosts of this test are, and keeps what it was asked.
async fn proxy(server: u16) -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let kept = asked.clone();
    tokio::spawn(async move {
        loop {
            let mut client = BufReader::new(listener.accept().await.unwrap().0);
            let kept = kept.clone();
            tokio::spawn(async move {
                let mut request = String::new();
                while !request.ends_with("\r\n\r\n") {
                    if client.read_line(&mut request).await.unwrap() == 0 {
                        return;
                    }
                }
                kept.lock().unwrap().push(request);
                let mut server = TcpStream::connect(("127.0.0.1", server)).await.unwrap();
                client.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
            });
        }
    });
    (port, asked)
}

#[tokio::test]
async fn what_is_outside_is_reached_through_the_proxy_and_nothing_else() {
    let dir = tempfile::tempdir().unwrap();
    let hosts = ["*.outside.test", "localhost"];
    let made = Certificate::new(dir.path(), "all", &hosts);
    trust_authorities(std::fs::read(&made.authority).unwrap()).unwrap();
    let acceptor = load_http_tls_acceptor(&made.chain, &made.key, None).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = listener.local_addr().unwrap().port();
    let app = Router::new().fallback(any(|| async { Json(json!({ "it": "works" })) }));
    tokio::spawn(async move {
        axum::serve(RustlsTcpListener::new(listener, acceptor), app)
            .await
            .unwrap();
    });
    let (port, asked) = proxy(server).await;
    let asked = || std::mem::take(&mut *asked.lock().unwrap());
    let address = format!("http://gantry:s%40cret@127.0.0.1:{port}");
    use_outbound_proxy(&address, ".inside.test").unwrap();

    // Names that no name server knows, as is usual behind a proxy.
    let url = "https://api.outside.test/v1";
    let client = http_client().build().unwrap();
    let answer = client.get(url).send().await.unwrap();
    assert!(answer.text().await.unwrap().contains("works"));
    let requests = asked();
    assert!(requests[0].starts_with("CONNECT api.outside.test:443 "));
    // `gantry:s@cret`
    let login = "proxy-authorization: Basic Z2FudHJ5OnNAY3JldA==".to_ascii_lowercase();
    assert!(requests[0].to_ascii_lowercase().contains(&login));

    let (client, is_own_network) = client_for(url, Duration::from_secs(5)).await.unwrap();
    assert!(!is_own_network);
    client.get(url).send().await.unwrap();
    assert_eq!(asked().len(), 1);

    std::env::set_var("GANTRY_CALLBACK_ALLOWED_HOSTS", "hooks.outside.test");
    let hook = "https://hooks.outside.test/done";
    let status = deliver_status_callback(hook, None, &json!({})).await;
    assert_eq!(status.unwrap(), 200);
    assert!(asked()[0].starts_with("CONNECT hooks.outside.test:443 "));

    // Inside, the proxy is not asked, whether or not there is an answer.
    let near = format!("https://localhost:{server}/");
    let (client, is_own_network) = client_for(&near, Duration::from_secs(5)).await.unwrap();
    assert!(is_own_network);
    client.get(&near).send().await.unwrap();
    let inside = http_client().build().unwrap();
    let inside = inside.get("https://siem.inside.test/").send().await;
    assert!(inside.is_err());
    assert_eq!(asked(), [""; 0]);
}
