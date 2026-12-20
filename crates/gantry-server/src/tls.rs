//! Native HTTP TLS 1.3 / mTLS listener for Axum (`ISM-1139` / `ISM-1446`) and built-in
//! zero-dependency container healthcheck probe (`gantry --healthcheck`).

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

const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Load PEM server certificate chain, private key, and optional client CA bundle for native
/// HTTP TLS 1.3 / optional mutual TLS (mTLS) client-certificate authentication.
pub fn load_http_tls_acceptor(
    cert_path: &Path,
    key_path: &Path,
    client_ca_path: Option<&Path>,
) -> anyhow::Result<TlsAcceptor> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .with_context(|| format!("Failed opening HTTP TLS cert '{}'", cert_path.display()))?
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
            anyhow::anyhow!(
                "Failed reading HTTP TLS key '{}': {io_err}",
                key_path.display()
            )
        }
        e => anyhow::anyhow!("Invalid PEM private key in '{}': {e}", key_path.display()),
    })?;

    let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow::anyhow!("Failed configuring HTTP TLS protocol versions: {e}"))?;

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
            .map_err(|e| anyhow::anyhow!("Failed building mTLS rustls ServerConfig: {e}"))?
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| anyhow::anyhow!("Failed building HTTP TLS rustls ServerConfig: {e}"))?
    };

    server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(server_cfg)))
}

/// Axum `Listener` wrapping a `TcpListener` with `tokio-rustls` TLS 1.3 / mTLS termination.
pub struct RustlsTcpListener {
    inner: TcpListener,
    acceptor: TlsAcceptor,
}

impl RustlsTcpListener {
    pub fn new(inner: TcpListener, acceptor: TlsAcceptor) -> Self {
        Self { inner, acceptor }
    }
}

impl Listener for RustlsTcpListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (tcp, peer) = match self.inner.accept().await {
                Ok(pair) => pair,
                Err(err) => {
                    warn!(error = %err, "HTTPS TCP accept error");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let _ = tcp.set_nodelay(true);
            match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, self.acceptor.accept(tcp)).await {
                Ok(Ok(tls_stream)) => return (tls_stream, peer),
                Ok(Err(err)) => {
                    warn!(peer = %peer, error = %err, "HTTPS TLS/mTLS handshake rejected");
                }
                Err(_) => {
                    warn!(peer = %peer, "HTTPS TLS handshake timed out");
                }
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.inner.local_addr()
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
