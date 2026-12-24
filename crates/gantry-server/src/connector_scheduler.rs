//! Runs enabled transfer connectors on their configured poll interval.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::time::Duration;

use chrono::{DateTime, Utc};
use gantry_core::is_connector_due;
use gantry_models::TransferConnector;
use tokio::sync::watch;
use tokio::task::{JoinError, JoinHandle, JoinSet};
use tracing::{info, warn};

use crate::error::ApiError;
use crate::routes::transfers::{sweep_connector, SweepRun};
use crate::state::AppState;

/// How often to look for connectors that are due.
pub const DEFAULT_TICK: Duration = Duration::from_secs(5);
const MAX_CONCURRENT_SWEEPS: usize = 4;
/// Longest wait between attempts for a connector that keeps failing.
const MAX_BACKOFF_SECS: i64 = 15 * 60;
/// How long shutdown waits for sweeps already under way.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(30);

struct Failure {
    consecutive: u32,
    retry_at: DateTime<Utc>,
}

/// Start the scheduler. It stops starting sweeps once `shutdown` turns true, then lets running
/// ones finish.
pub fn spawn_connector_scheduler(
    state: AppState,
    tick: Duration,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        info!("transfer connector scheduler started");
        let mut scheduler = Scheduler::new(state);
        let mut ticker = tokio::time::interval(tick);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => scheduler.start_due_sweeps(),
                Some(done) = scheduler.sweeps.join_next_with_id() => scheduler.finished(done),
            }
        }
        let drain = async { while scheduler.sweeps.join_next().await.is_some() {} };
        if tokio::time::timeout(SHUTDOWN_GRACE, drain).await.is_err() {
            warn!("stopped while connector sweeps were still running; they resume at next start");
        }
    })
}

struct Scheduler {
    state: AppState,
    running: HashSet<String>,
    failures: HashMap<String, Failure>,
    sweeps: JoinSet<Result<(), ApiError>>,
    /// Which connector each task is for. A task that crashes cannot say so itself.
    tasks: HashMap<tokio::task::Id, String>,
}

impl Scheduler {
    fn new(state: AppState) -> Self {
        Self {
            state,
            running: HashSet::new(),
            failures: HashMap::new(),
            sweeps: JoinSet::new(),
            tasks: HashMap::new(),
        }
    }

    fn is_due(&self, conn: &TransferConnector, now: DateTime<Utc>) -> bool {
        if !conn.enabled || self.running.contains(&conn.id) {
            return false;
        }
        // Saving a connector clears its error, which also ends any backoff.
        if conn.last_error.is_some() {
            if let Some(failure) = self.failures.get(&conn.id) {
                return now >= failure.retry_at;
            }
        }
        is_connector_due(conn.last_run, conn.poll_interval_secs, now)
    }

    fn start_due_sweeps(&mut self) {
        let connectors = match self.state.db().list_transfer_connectors() {
            Ok(connectors) => connectors,
            Err(err) => {
                warn!(error = %err, "could not read transfer connectors");
                return;
            }
        };
        let now = Utc::now();
        let mut due: Vec<_> = connectors
            .into_iter()
            .filter(|c| self.is_due(c, now))
            .collect();
        // Longest-waiting first, so a busy set of connectors cannot starve one of them.
        due.sort_by_key(|c| c.last_run);
        for conn in due {
            if self.running.len() >= MAX_CONCURRENT_SWEEPS {
                break;
            }
            let state = self.state.clone();
            self.start(conn.id.clone(), async move {
                run_scheduled(&state, &conn).await
            });
        }
    }

    fn start(
        &mut self,
        id: String,
        sweep: impl Future<Output = Result<(), ApiError>> + Send + 'static,
    ) {
        self.running.insert(id.clone());
        let task = self.sweeps.spawn(sweep);
        self.tasks.insert(task.id(), id);
    }

    fn finished(&mut self, done: Result<(tokio::task::Id, Result<(), ApiError>), JoinError>) {
        let (task, result) = match done {
            Ok(done) => done,
            Err(crash) => {
                let problem = format!("The sweep stopped unexpectedly: {crash}");
                (crash.id(), Err(ApiError::Internal(problem)))
            }
        };
        let Some(id) = self.tasks.remove(&task) else {
            return;
        };
        // A sweep records its own problems, unless it never got that far.
        if let Err(ApiError::Internal(problem)) = &result {
            let db = self.state.db();
            if let Err(err) = db.set_transfer_connector_error(&id, Some(problem)) {
                warn!(connector_id = id, error = %err, "could not record connector problem");
            }
        }
        self.finish(&id, result);
    }

    fn finish(&mut self, id: &str, result: Result<(), ApiError>) {
        self.running.remove(id);
        match result {
            Ok(()) => {
                self.failures.remove(id);
            }
            // Someone pressed "Run now"; that sweep records its own outcome.
            Err(ApiError::Conflict(_)) => {}
            Err(err) => {
                let consecutive = self.failures.get(id).map_or(1, |f| f.consecutive + 1);
                let wait = backoff_secs(consecutive);
                warn!(connector_id = id, error = %err, consecutive, retry_in_secs = wait, "scheduled connector sweep failed");
                self.failures.insert(
                    id.to_string(),
                    Failure {
                        consecutive,
                        retry_at: Utc::now() + chrono::Duration::seconds(wait),
                    },
                );
            }
        }
    }
}

/// 30 seconds, doubling up to the maximum, so a wrong password does not lock out an account.
fn backoff_secs(consecutive: u32) -> i64 {
    30i64
        .saturating_mul(1 << consecutive.saturating_sub(1).min(10))
        .min(MAX_BACKOFF_SECS)
}

async fn run_scheduled(state: &AppState, conn: &TransferConnector) -> Result<(), ApiError> {
    let run = SweepRun {
        actor: format!("connector:{}", conn.id),
        clearance: state.markings().restricted().to_string(),
        sponsor: None,
        scheduled: true,
    };
    sweep_connector(state, &conn.id, &run).await.map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_sweep_that_crashes_does_not_stop_its_connector_for_good() {
        let dir = tempfile::tempdir().unwrap();
        let storage = gantry_store::Storage::open(
            dir.path(),
            gantry_markings::ClassificationEngine::default(),
        )
        .unwrap();
        let engine = gantry_core::GantryEngine::with_defaults(storage);
        let mut scheduler = Scheduler::new(AppState::new(engine, false, None, 500));

        scheduler.start("drop".to_string(), async { panic!("bug in a parser") });
        assert!(scheduler.running.contains("drop"));
        let done = scheduler.sweeps.join_next_with_id().await.unwrap();
        scheduler.finished(done);
        assert!(scheduler.running.is_empty());
        assert!(
            scheduler.failures["drop"].retry_at > Utc::now(),
            "but it waits first"
        );
    }

    #[test]
    fn backoff_doubles_and_is_capped() {
        assert_eq!(backoff_secs(1), 30);
        assert_eq!(backoff_secs(2), 60);
        assert_eq!(backoff_secs(5), 480);
        assert_eq!(backoff_secs(6), MAX_BACKOFF_SECS);
        assert_eq!(backoff_secs(u32::MAX), MAX_BACKOFF_SECS);
    }
}
