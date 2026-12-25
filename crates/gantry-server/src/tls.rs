//! TLS for everything that Gantry listens on, the HTTPS listener for Axum (`ISM-1139` /
//! `ISM-1446`), and the built-in health check (`gantry --healthcheck`).

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use axum::serve::Listener;
use rustls_pki_types::pem::{Error as PemError, PemObject};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::rustls::server::WebPkiClientVerifier;
use tokio_rustls::rustls::{RootCertStore, ServerConfig};
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;
use tracing::warn;

pub(crate) const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// TLS for the web server, with client certificates (mTLS) if `client_ca_path` is given.
pub fn load_http_tls_acceptor(
    cert_path: &Path,
    key_path: &Path,
    client_ca_path: Option<&Path>,
) -> anyhow::Result<TlsAcceptor> {
    load_tls_acceptor(cert_path, key_path, client_ca_path, &[b"http/1.1"])
}

/// TLS for the mail gateway (STARTTLS).
pub fn load_smtp_tls_acceptor(cert_path: &Path, key_path: &Path) -> anyhow::Result<TlsAcceptor> {
    load_tls_acceptor(cert_path, key_path, None, &[])
}

/// TLS with the PEM certificate chain and private key at these paths. `protocols` are offered with
/// ALPN.
pub(crate) fn load_tls_acceptor(
    cert_path: &Path,
    key_path: &Path,
    client_ca_path: Option<&Path>,
    protocols: &[&[u8]],
) -> anyhow::Result<TlsAcceptor> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .with_context(|| format!("Failed opening TLS cert '{}'", cert_path.display()))?
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("Invalid PEM certificate in '{}'", cert_path.display()))?;
    if certs.is_empty() {
        anyhow::bail!("No PEM certificates found in '{}'", cert_path.display());
    }

    let key = PrivateKeyDer::from_pem_file(key_path).map_err(|e| match e {
        PemError::NoItemsFound => {
            anyhow::anyhow!("No private key found in '{}'", key_path.display())
        }
        PemError::Io(io_err) => {
            anyhow::anyhow!("Failed reading TLS key '{}': {io_err}", key_path.display())
        }
        e => anyhow::anyhow!("Invalid PEM private key in '{}': {e}", key_path.display()),
    })?;

    let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow::anyhow!("Failed configuring TLS protocol versions: {e}"))?;

    let mut server_cfg = if let Some(ca_path) = client_ca_path {
        let ca_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(ca_path)
            .with_context(|| format!("Failed opening mTLS client CA '{}'", ca_path.display()))?
            .collect::<Result<Vec<_>, _>>()
            .with_context(|| format!("Invalid PEM CA cert in '{}'", ca_path.display()))?;
        if ca_certs.is_empty() {
            anyhow::bail!("No PEM CA certificates found in '{}'", ca_path.display());
        }
        let mut root_store = RootCertStore::empty();
        for c in ca_certs {
            root_store
                .add(c)
                .map_err(|e| anyhow::anyhow!("Failed adding mTLS client CA cert: {e}"))?;
        }
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(root_store), provider)
            .build()
            .map_err(|e| anyhow::anyhow!("Failed building mTLS client verifier: {e}"))?;
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .map_err(|e| anyhow::anyhow!("Failed building mTLS configuration: {e}"))?
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| anyhow::anyhow!("Failed building TLS configuration: {e}"))?
    };

    server_cfg.alpn_protocols = protocols.iter().map(|p| p.to_vec()).collect();
    Ok(TlsAcceptor::from(Arc::new(server_cfg)))
}

/// Handshakes allowed to be in progress at once. Further clients wait in the TCP backlog.
const MAX_PENDING_TLS_HANDSHAKES: usize = 256;

/// Axum `Listener` wrapping a `TcpListener` with `tokio-rustls` TLS / mTLS termination.
///
/// Each handshake runs in its own task. Awaiting it inside `accept` would let one client that
/// connects and stays silent hold up every other new connection.
pub struct RustlsTcpListener {
    local_addr: std::io::Result<SocketAddr>,
    ready: tokio::sync::mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)>,
    accept_task: tokio::task::JoinHandle<()>,
}

impl RustlsTcpListener {
    pub fn new(inner: TcpListener, acceptor: TlsAcceptor) -> Self {
        let local_addr = inner.local_addr();
        let (tx, ready) = tokio::sync::mpsc::channel(32);
        let accept_task = tokio::spawn(async move {
            let slots = Arc::new(tokio::sync::Semaphore::new(MAX_PENDING_TLS_HANDSHAKES));
            loop {
                let Ok(permit) = slots.clone().acquire_owned().await else {
                    return;
                };
                let (tcp, peer) = match inner.accept().await {
                    Ok(pair) => pair,
                    Err(err) => {
                        warn!(error = %err, "HTTPS TCP accept error");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let acceptor = acceptor.clone();
                let tx = tx.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = tcp.set_nodelay(true);
                    match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
                        Ok(Ok(tls_stream)) => {
                            let _ = tx.send((tls_stream, peer)).await;
                        }
                        Ok(Err(err)) => {
                            warn!(peer = %peer, error = %err, "HTTPS TLS/mTLS handshake rejected");
                        }
                        Err(_) => warn!(peer = %peer, "HTTPS TLS handshake timed out"),
                    }
                });
            }
        });
        Self {
            local_addr,
            ready,
            accept_task,
        }
    }
}

impl Drop for RustlsTcpListener {
    fn drop(&mut self) {
        self.accept_task.abort();
    }
}

impl Listener for RustlsTcpListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.ready.recv().await {
            Some(pair) => pair,
            // The accept task only ends when this listener is dropped.
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        match &self.local_addr {
            Ok(addr) => Ok(*addr),
            Err(err) => Err(std::io::Error::new(err.kind(), err.to_string())),
        }
    }
}

/// Peer socket address extracted by Axum's `ConnectInfo` for native TLS 1.3 / mTLS connections.
#[derive(Debug, Clone, Copy)]
pub struct TlsPeerAddr(pub SocketAddr);

impl axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, RustlsTcpListener>>
    for TlsPeerAddr
{
    fn connect_info(stream: axum::serve::IncomingStream<'_, RustlsTcpListener>) -> Self {
        Self(*stream.remote_addr())
    }
}

/// Built-in container readiness probe (`gantry --healthcheck [URL]`) eliminating the need for
/// `curl` or a shell in minimal hardened runtime containers.
pub async fn run_healthcheck(target_url: &str) -> anyhow::Result<()> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let resp = client.get(target_url).send().await?;
    if resp.status().is_success() {
        Ok(())
    } else {
        anyhow::bail!(
            "healthcheck probe {} returned HTTP {}",
            target_url,
            resp.status().as_u16()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpStream as Client;

    /// A client that connects and says nothing must not delay anyone else's connection.
    #[tokio::test]
    async fn silent_client_does_not_block_others() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
        let made = std::process::Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
            ])
            .args(["-nodes", "-days", "2", "-subj", "/CN=localhost", "-keyout"])
            .arg(&key)
            .arg("-out")
            .arg(&cert)
            .output()
            .unwrap();
        assert!(made.status.success());
        let acceptor = load_http_tls_acceptor(&cert, &key, None).unwrap();
        let inner = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = inner.local_addr().unwrap();
        let mut listener = RustlsTcpListener::new(inner, acceptor);

        let _silent = Client::connect(addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let http = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .build()
            .unwrap();
        let request =
            tokio::spawn(async move { http.get(format!("https://{addr}/")).send().await });
        tokio::time::timeout(Duration::from_secs(3), listener.accept())
            .await
            .expect("a silent client held up the next connection");
        request.abort();
    }
}
