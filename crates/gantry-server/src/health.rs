//! The health check (`gantry --healthcheck`), for containers without `curl` or a shell.
//!
//! It asks through a socket in the data directory. So it works whatever address the web server
//! listens on, and with certificates and client certificates.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{ensure, Context, Result};

use crate::state::AppState;

const TIMEOUT: Duration = Duration::from_secs(5);

fn socket_path(data_dir: &Path) -> PathBuf {
    data_dir.join("health.sock")
}

/// Answers health checks until it is dropped.
pub struct HealthSocket {
    path: PathBuf,
    task: tokio::task::JoinHandle<()>,
}

impl HealthSocket {
    #[cfg(unix)]
    pub fn open(data_dir: &Path, state: AppState) -> std::io::Result<Self> {
        use std::os::unix::fs::PermissionsExt;
        let path = socket_path(data_dir);
        // Left behind if Gantry did not get to stop in an orderly way.
        let _ = std::fs::remove_file(&path);
        let listener = tokio::net::UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let ready = axum::routing::get(crate::routes::system::readyz);
        let app = axum::Router::new()
            .route("/readyz", ready)
            .with_state(state);
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Ok(Self { path, task })
    }

    #[cfg(not(unix))]
    pub fn open(_: &Path, _: AppState) -> std::io::Result<Self> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

impl Drop for HealthSocket {
    fn drop(&mut self) {
        self.task.abort();
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Whether the Gantry that uses `data_dir` is ready. If it has no socket there, ask on `bind`.
pub async fn check(data_dir: &Path, bind: &str) -> Result<()> {
    let socket = socket_path(data_dir);
    if !socket.exists() {
        let port = bind.rsplit_once(':').map_or("8080", |(_, port)| port);
        return run_healthcheck(&format!("http://127.0.0.1:{port}/readyz")).await;
    }
    let status = tokio::time::timeout(TIMEOUT, ask(&socket))
        .await
        .context("Gantry did not answer in time")?
        .with_context(|| format!("Gantry does not answer on {}", socket.display()))?;
    ensure!(
        status.contains(" 200 "),
        "Gantry is not ready: {}",
        status.trim()
    );
    Ok(())
}

/// The first line of the answer.
#[cfg(unix)]
async fn ask(socket: &Path) -> std::io::Result<String> {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    let mut stream = tokio::net::UnixStream::connect(socket).await?;
    stream
        .write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await?;
    let mut line = String::new();
    BufReader::new(stream.take(1024))
        .read_line(&mut line)
        .await?;
    Ok(line)
}

#[cfg(not(unix))]
async fn ask(_: &Path) -> std::io::Result<String> {
    Err(std::io::ErrorKind::Unsupported.into())
}

/// Whether `url` answers with success.
pub async fn run_healthcheck(url: &str) -> Result<()> {
    let client = reqwest::Client::builder()
        .timeout(TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let status = client.get(url).send().await?.status();
    ensure!(status.is_success(), "{url} answered with {status}");
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use gantry_core::GantryEngine;
    use gantry_store::Storage;

    #[tokio::test]
    async fn the_health_check_needs_neither_address_nor_certificate() {
        let dir = tempfile::tempdir().unwrap();
        // Nothing listens on port 1, so an answer can only come from the socket.
        let bind = "0.0.0.0:1";
        assert!(check(dir.path(), bind).await.is_err());
        let storage = Storage::open(dir.path(), Default::default()).unwrap();
        let state = AppState::new(GantryEngine::with_defaults(storage), false, None, 500);
        let socket = HealthSocket::open(dir.path(), state.clone()).unwrap();
        check(dir.path(), bind).await.unwrap();

        // One that is left behind does not get in the way, but does not count as healthy either.
        socket.task.abort();
        std::mem::forget(socket);
        tokio::task::yield_now().await;
        let err = check(dir.path(), bind).await.unwrap_err();
        assert!(err.to_string().contains("does not answer on"), "{err}");
        let socket = HealthSocket::open(dir.path(), state).unwrap();
        check(dir.path(), bind).await.unwrap();

        std::fs::remove_dir_all(dir.path().join("filestore")).unwrap();
        let err = check(dir.path(), bind).await.unwrap_err();
        assert!(err.to_string().contains("503"), "{err}");
        drop(socket);
        assert!(!socket_path(dir.path()).exists());
    }
}
