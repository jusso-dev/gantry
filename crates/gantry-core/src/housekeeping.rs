use std::path::{Component, Path};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{Duration as ChronoDuration, Utc};
use gantry_models::LiveEvent;
use gantry_store::Storage;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::config::EngineConfig;
use crate::directional::resolve_confined_transfer_dir;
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

// TRUSTED: cancels and aborts the background housekeeping Tokio task on drop; never touched by verified directional/SSRF predicates.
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

/// Execute a single expiry purge + quarantine/share reclamation + session cleanup + idle channel cleanup pass.
pub async fn run_housekeeping_once(storage: &Storage) {
    let now = Utc::now();

    // 1. Transition expired quarantine items BEFORE blob reclamation so newly expired items
    //    have their derived external shares revoked and their unreferenced blobs reclaimed in
    //    the same housekeeping pass.
    if let Err(err) = storage.db.expire_quarantine_items() {
        warn!(error = %err, "housekeeping expire_quarantine_items failed");
    }

    let data_dir = storage.filestore.root().parent();
    for status in ["expired", "rejected"] {
        match storage.db.list_quarantine_items(Some(status), 500) {
            Ok(items) => {
                for item in items {
                    if let Err(err) = storage.db.revoke_shares_for_quarantine(&item.id) {
                        warn!(
                            error = %err,
                            quarantine_id = %item.id,
                            "housekeeping revoke_shares_for_quarantine failed"
                        );
                    }
                    if let (Some(base_dir), Some(rel)) =
                        (data_dir, item.quarantine_file_rel.as_deref())
                    {
                        remove_confined_quarantine_file(base_dir, rel);
                    }
                }
            }
            Err(err) => {
                warn!(error = %err, status, "housekeeping list_quarantine_items failed");
            }
        }
    }

    // 2. Purge expired database records and reclaim unreferenced filestore blobs (including
    //    blobs from expired files, expired/rejected transfer quarantine items, and expired/revoked
    //    external shares).
    match storage.purge_expired(now).await {
        Ok(report) => {
            if report.submissions > 0
                || report.files > 0
                || report.results > 0
                || report.alerts > 0
                || report.sessions > 0
                || !report.expired_file_sha256s.is_empty()
            {
                debug!(
                    submissions = report.submissions,
                    files = report.files,
                    results = report.results,
                    alerts = report.alerts,
                    sessions = report.sessions,
                    reclaimed_blobs = report.expired_file_sha256s.len(),
                    "purged expired records and reclaimed blobs during housekeeping"
                );
            }
        }
        Err(err) => {
            warn!(error = %err, "housekeeping purge_expired failed");
        }
    }

    if let Err(err) = storage
        .db
        .purge_stale_external_shares(now - ChronoDuration::days(30))
    {
        warn!(error = %err, "housekeeping purge_stale_external_shares failed");
    }
    if let Err(err) = storage.db.purge_expired_sessions(now) {
        warn!(error = %err, "housekeeping purge_expired_sessions failed");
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

/// Safely delete an expired quarantine disk copy strictly confined under `{data_dir}/transfers/`.
fn remove_confined_quarantine_file(data_dir: &Path, rel: &str) {
    let trimmed = rel.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || trimmed.contains('\\')
    {
        return;
    }

    let rel_path = Path::new(trimmed);
    let mut parts: Vec<&str> = Vec::new();
    for comp in rel_path.components() {
        match comp {
            Component::Normal(os) => {
                let Some(s) = os.to_str() else {
                    return;
                };
                if s.is_empty() || s == "." || s == ".." {
                    return;
                }
                parts.push(s);
            }
            _ => return,
        }
    }
    let Some((file_name, parent_parts)) = parts.split_last() else {
        return;
    };

    let target_path = if parent_parts.is_empty() {
        let transfers_root = data_dir.join("transfers");
        if std::fs::symlink_metadata(&transfers_root)
            .is_ok_and(|meta| meta.file_type().is_symlink())
        {
            return;
        }
        transfers_root.join(file_name)
    } else {
        let parent_rel = parent_parts.join("/");
        let Ok(confined_dir) = resolve_confined_transfer_dir(data_dir, &parent_rel) else {
            return;
        };
        confined_dir.join(file_name)
    };

    match std::fs::symlink_metadata(&target_path) {
        Ok(meta) if meta.file_type().is_file() => {
            if let Err(err) = std::fs::remove_file(&target_path) {
                warn!(
                    error = %err,
                    path = %target_path.display(),
                    "failed to remove expired quarantine file"
                );
            }
        }
        _ => {}
    }
}

/// Build and broadcast a `LiveEvent::Heartbeat` system telemetry payload.
///
/// Omits global unscoped `system_counts` so lower-clearance WebSocket subscribers
/// cannot infer higher-classified submission, alert, or file activity.
pub fn publish_heartbeat(
    storage: &Storage,
    started_at: Instant,
    active_submissions: &AtomicUsize,
    external_queue: &ExternalTaskQueue,
) {
    let active = active_submissions.load(Ordering::Relaxed);
    let ext_depth = external_queue.queue_depth();
    let payload = serde_json::json!({
        "timestamp": Utc::now().to_rfc3339(),
        "uptime_secs": started_at.elapsed().as_secs(),
        "active_submissions": active,
        "external_queue_depth": ext_depth,
        "queue_depth": active.saturating_add(ext_depth),
        "live_subscribers": storage.events.live_subscriber_count(),
    });
    storage.events.publish_live(LiveEvent::Heartbeat(payload));
}
