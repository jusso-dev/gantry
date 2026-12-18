use std::sync::Arc;

use anyhow::Context;
use clap::Parser;
use gantry_core::{EngineConfig, GantryEngine};
use gantry_markings::ClassificationEngine;
use gantry_models::API_SERVER_VERSION;
use gantry_server::{
    build_router, serve_icap, AppState, IcapMetrics, IcapRuntimeConfig, ServerConfig,
};
use gantry_store::Storage;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{info, warn};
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
        let is_default_pw = cfg.admin_password == "gantry-admin";
        if is_default_pw {
            warn!(
                username = "admin",
                clearance = %storage.markings.restricted(),
                "seeded default administrator account using factory dev password; change immediately or set GANTRY_ADMIN_PASSWORD in production"
            );
        } else {
            info!(
                username = "admin",
                clearance = %storage.markings.restricted(),
                "seeded administrator account from GANTRY_ADMIN_PASSWORD"
            );
        }
    }

    let storage_for_icap = Arc::new(storage.clone());

    let engine_cfg = EngineConfig {
        alert_threshold: cfg.alert_threshold,
        ..EngineConfig::default()
    };
    let engine = GantryEngine::new(storage, engine_cfg);
    engine
        .bootstrap()
        .context("failed to bootstrap Gantry services, heuristics, and signatures")?;
    engine.start_housekeeping();

    let (shutdown_tx, mut http_shutdown_rx) = watch::channel(false);
    let icap_metrics = Arc::new(IcapMetrics::new());

    let icap_bind_trimmed = cfg
        .icap_bind
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let (icap_config, icap_handle) = if let Some(bind_addr) = icap_bind_trimmed {
        let icap_listener = TcpListener::bind(&bind_addr)
            .await
            .with_context(|| format!("failed to bind ICAP TCP listener on {bind_addr}"))?;
        let icap_local = icap_listener.local_addr()?.to_string();
        let mut icap_shutdown_rx = shutdown_tx.subscribe();
        let metrics_clone = icap_metrics.clone();
        let default_policy = cfg.icap_policy.clone();

        let handle = tokio::spawn(async move {
            let shutdown_fut = async move {
                while !*icap_shutdown_rx.borrow() {
                    if icap_shutdown_rx.changed().await.is_err() {
                        break;
                    }
                }
            };
            if let Err(err) = serve_icap(
                icap_listener,
                storage_for_icap,
                metrics_clone,
                default_policy,
                shutdown_fut,
            )
            .await
            {
                warn!(error = %err, "ICAP server exited with error");
            }
        });

        (
            IcapRuntimeConfig {
                enabled: true,
                bind: Some(icap_local),
                default_policy: cfg.icap_policy.clone(),
            },
            Some(handle),
        )
    } else {
        (
            IcapRuntimeConfig {
                enabled: false,
                bind: None,
                default_policy: cfg.icap_policy.clone(),
            },
            None,
        )
    };

    let cors_origins: Vec<String> = cfg
        .cors_origins
        .as_deref()
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();

    let state = AppState::new(
        engine.clone(),
        cfg.no_auth,
        cfg.static_dir.clone(),
        cfg.alert_threshold,
    )
    .with_icap(icap_config.clone(), icap_metrics)
    .with_security(cors_origins, cfg.service_api_key.clone(), cfg.cookie_secure);
    let app = build_router(state);

    let listener = TcpListener::bind(&cfg.bind)
        .await
        .with_context(|| format!("failed to bind TCP listener on {}", cfg.bind))?;
    let local_addr = listener.local_addr()?;

    if cfg.no_auth && !local_addr.ip().is_loopback() {
        warn!(
            bind = %local_addr,
            "SECURITY WARNING: --no-auth is enabled on a non-loopback address; all network callers have full administrator privileges!"
        );
    }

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
    let icap_mode = icap_config
        .bind
        .as_deref()
        .map(|b| format!("icap://{b} (policy={})", icap_config.default_policy))
        .unwrap_or_else(|| "disabled".to_string());

    info!(
        version = API_SERVER_VERSION,
        url = %format!("http://{local_addr}"),
        icap = %icap_mode,
        auth = auth_mode,
        data_dir = %cfg.data_dir.display(),
        frontend = %spa_mode,
        alert_threshold = cfg.alert_threshold,
        "Gantry server started and ready"
    );

    let signal_tx = shutdown_tx.clone();
    tokio::spawn(async move {
        shutdown_signal().await;
        let _ = signal_tx.send(true);
    });

    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            while !*http_shutdown_rx.borrow() {
                if http_shutdown_rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await
        .context("Gantry HTTP server exited with error")?;

    let _ = shutdown_tx.send(true);
    if let Some(handle) = icap_handle {
        info!("Waiting for ICAP server to shut down...");
        let _ = handle.await;
    }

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
