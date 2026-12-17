use anyhow::Context;
use clap::Parser;
use gantry_core::{EngineConfig, GantryEngine};
use gantry_markings::ClassificationEngine;
use gantry_models::API_SERVER_VERSION;
use gantry_server::{build_router, AppState, ServerConfig};
use gantry_store::Storage;
use tokio::net::TcpListener;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cfg = ServerConfig::parse();

    let env_filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(cfg.log_level.clone()));
    tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(true)
        .init();

    let markings = ClassificationEngine::default();
    let storage = Storage::open(&cfg.data_dir, markings)
        .with_context(|| format!("failed to open Gantry storage at {:?}", cfg.data_dir))?;

    let seeded_admin = storage
        .db
        .seed_default_admin(&cfg.admin_password, storage.markings.restricted())
        .context("failed to seed default admin account")?;

    if seeded_admin {
        info!(
            username = "admin",
            password = %cfg.admin_password,
            clearance = %storage.markings.restricted(),
            "seeded default administrator account (change password or set GANTRY_ADMIN_PASSWORD in production)"
        );
    }

    let engine_cfg = EngineConfig {
        alert_threshold: cfg.alert_threshold,
        ..EngineConfig::default()
    };
    let engine = GantryEngine::new(storage, engine_cfg);
    engine
        .bootstrap()
        .context("failed to bootstrap Gantry services, heuristics, and signatures")?;
    engine.start_housekeeping();

    let state = AppState::new(
        engine.clone(),
        cfg.no_auth,
        cfg.static_dir.clone(),
        cfg.alert_threshold,
    );
    let app = build_router(state);

    let listener = TcpListener::bind(&cfg.bind)
        .await
        .with_context(|| format!("failed to bind TCP listener on {}", cfg.bind))?;
    let local_addr = listener.local_addr()?;

    let auth_mode = if cfg.no_auth {
        "disabled (--no-auth: auto-authenticated as admin)"
    } else {
        "enabled (session cookie / X-User+X-Apikey / Bearer)"
    };
    let spa_mode = cfg
        .static_dir
        .as_ref()
        .map(|p| format!("disk ({})", p.display()))
        .unwrap_or_else(|| "embedded (rust-embed)".to_string());

    info!(
        version = API_SERVER_VERSION,
        url = %format!("http://{local_addr}"),
        auth = auth_mode,
        data_dir = %cfg.data_dir.display(),
        frontend = %spa_mode,
        alert_threshold = cfg.alert_threshold,
        "Gantry server started and ready"
    );

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("Gantry HTTP server exited with error")?;

    info!("Shutting down background housekeeping...");
    engine.stop_housekeeping().await;
    info!("Gantry server stopped cleanly");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {
            info!("Received Ctrl-C signal, initiating graceful shutdown");
        }
        _ = terminate => {
            info!("Received SIGTERM signal, initiating graceful shutdown");
        }
    }
}
