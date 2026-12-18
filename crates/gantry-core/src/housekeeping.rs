use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use gantry_models::LiveEvent;
use gantry_store::Storage;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::config::EngineConfig;
use crate::registry::ExternalTaskQueue;

/// Handle controlling the periodic housekeeping & heartbeat background task.
pub struct HousekeepingHandle {
    shutdown_tx: watch::Sender<bool>,
    join_handle: Option<JoinHandle<()>>,
}

impl HousekeepingHandle {
    /// Signal graceful cancellation and wait for the background task to finish.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.await;
        }
    }

    /// Trigger cancellation without awaiting task completion.
    pub fn cancel(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl Drop for HousekeepingHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.join_handle.take() {
            handle.abort();
        }
    }
}

/// Spawn the background housekeeping & live heartbeat broadcaster task.
///
/// Periodically executes:
/// - `Storage::purge_expired(Utc::now())` + `EventHub::cleanup_idle_submissions()`
/// - `LiveEvent::Heartbeat` system metrics broadcast
pub fn spawn_housekeeping(
    storage: Storage,
    config: EngineConfig,
    started_at: Instant,
    active_submissions: Arc<AtomicUsize>,
    external_queue: Arc<ExternalTaskQueue>,
) -> HousekeepingHandle {
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let housekeeping_period = Duration::from_secs(config.housekeeping_interval_secs.max(1));
    let heartbeat_period = Duration::from_secs(config.heartbeat_interval_secs.max(1));

    let join_handle = tokio::spawn(async move {
        let mut housekeeping_tick = tokio::time::interval(housekeeping_period);
        housekeeping_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Consume the immediate first tick for housekeeping so startup doesn't stall.
        housekeeping_tick.tick().await;

        let mut heartbeat_tick = tokio::time::interval(heartbeat_period);
        heartbeat_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        debug!("housekeeping background task shutting down");
                        break;
                    }
                }
                _ = housekeeping_tick.tick() => {
                    run_housekeeping_once(&storage).await;
                }
                _ = heartbeat_tick.tick() => {
                    publish_heartbeat(&storage, started_at, &active_submissions, &external_queue);
                }
            }
        }
    });

    HousekeepingHandle {
        shutdown_tx,
        join_handle: Some(join_handle),
    }
}

/// Execute a single expiry purge + session cleanup + idle channel cleanup pass.
pub async fn run_housekeeping_once(storage: &Storage) {
    let now = Utc::now();
    match storage.purge_expired(now).await {
        Ok(report) => {
            if report.submissions > 0
                || report.files > 0
                || report.results > 0
                || report.alerts > 0
                || report.sessions > 0
            {
                debug!(
                    submissions = report.submissions,
                    files = report.files,
                    results = report.results,
                    alerts = report.alerts,
                    sessions = report.sessions,
                    "purged expired records during housekeeping"
                );
            }
        }
        Err(err) => {
            warn!(error = %err, "housekeeping purge_expired failed");
        }
    }

    if let Err(err) = storage.db.purge_expired_sessions(now) {
        warn!(error = %err, "housekeeping purge_expired_sessions failed");
    }
    if let Err(err) = storage.db.expire_quarantine_items() {
        warn!(error = %err, "housekeeping expire_quarantine_items failed");
    }
    if let Err(err) = storage.db.purge_expired_idempotency_keys() {
        warn!(error = %err, "housekeeping purge_expired_idempotency_keys failed");
    }
    if let Err(err) = storage.db.purge_expired_intel_cache() {
        warn!(error = %err, "housekeeping purge_expired_intel_cache failed");
    }
    if let Err(err) = storage.db.purge_expired_oidc_states() {
        warn!(error = %err, "housekeeping purge_expired_oidc_states failed");
    }
    let cleaned = storage.events.cleanup_idle_submissions();
    if cleaned > 0 {
        debug!(cleaned, "cleaned idle submission event channels");
    }
}

/// Build and broadcast a `LiveEvent::Heartbeat` system telemetry payload.
pub fn publish_heartbeat(
    storage: &Storage,
    started_at: Instant,
    active_submissions: &AtomicUsize,
    external_queue: &ExternalTaskQueue,
) {
    let active = active_submissions.load(Ordering::Relaxed);
    let ext_depth = external_queue.queue_depth();
    let counts = storage.db.system_counts().ok();
    let payload = serde_json::json!({
        "timestamp": Utc::now().to_rfc3339(),
        "uptime_secs": started_at.elapsed().as_secs(),
        "active_submissions": active,
        "external_queue_depth": ext_depth,
        "queue_depth": active.saturating_add(ext_depth),
        "live_subscribers": storage.events.live_subscriber_count(),
        "counts": counts,
    });
    storage.events.publish_live(LiveEvent::Heartbeat(payload));
}
