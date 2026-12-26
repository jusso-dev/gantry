use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use dashmap::DashMap;
use futures::FutureExt;
use gantry_identify::identify_bytes_with_name;
use gantry_markings::ClassificationEngine;
use gantry_models::{
    generate_sid, Alert, FileTreeNode, LiveEvent, Submission, SubmissionEvent, SubmissionFile,
    SubmissionFull, SubmissionParams, SubmissionState, SubmissionSummary, SubmissionTimes,
    SubmissionVerdictVotes, Verdict, MOST_EXTRACTED,
};
use gantry_store::{
    BlobStore, Datastore, DeletedSubmission, EventHub, LocalFileStore, Storage, SubmissionFileEdge,
};
use parking_lot::Mutex;
use tokio::sync::{broadcast, Notify, Semaphore};
use tracing::{error, info, warn};

use crate::adapters::{StoreListLookup, StoreSignatureProvider};
use crate::alerter::Alerter;
use crate::config::EngineConfig;
use crate::dispatcher::{compute_expiry_ts, file_info_from_ident, Dispatcher};
use crate::error::{CoreError, CoreResult};
use crate::housekeeping::{spawn_housekeeping, HousekeepingHandle};
use crate::registry::{ExternalTaskQueue, ServiceRegistry};
use crate::sinks::{SinkHandle, SinkManager};
use crate::workflow::WorkflowEngine;

const SLOT_POLL_INTERVAL: Duration = Duration::from_millis(50);
/// How many restarts may interrupt a submission before it is marked failed.
const MAX_RECOVERY_ATTEMPTS: u32 = 3;
const RECOVERY_ATTEMPTS_KEY: &str = "gantry.recovery_attempts";
const FAILURE_REASON_KEY: &str = "gantry.failure_reason";

/// RAII guard tracking a reserved slot in `GantryEngine::active_submissions` so early errors,
/// cancellations, or panics can never leak queued-submission capacity.
pub(crate) struct SubmissionSlotGuard {
    counter: Arc<AtomicUsize>,
    released: bool,
}

impl SubmissionSlotGuard {
    fn new(counter: Arc<AtomicUsize>) -> Self {
        Self {
            counter,
            released: false,
        }
    }

    fn disarm(mut self) {
        self.released = true;
    }
}

// TRUSTED: decrements the active submission concurrency counter on drop unless disarmed; never touched by verified directional/SSRF predicates.
impl Drop for SubmissionSlotGuard {
    fn drop(&mut self) {
        if !self.released {
            self.counter.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

struct InflightTaskCleanup {
    sid: String,
    active_counter: Arc<AtomicUsize>,
    waiters: Arc<DashMap<String, Arc<Notify>>>,
    cancellations: Arc<DashMap<String, Arc<AtomicBool>>>,
    waiter: Arc<Notify>,
}

// TRUSTED: decrements inflight counters and wakes waiters on drop; never touched by verified directional/SSRF predicates.
impl Drop for InflightTaskCleanup {
    fn drop(&mut self) {
        self.active_counter.fetch_sub(1, Ordering::AcqRel);
        self.cancellations.remove(&self.sid);
        self.waiters.remove(&self.sid);
        self.waiter.notify_waiters();
    }
}

/// Central Gantry async orchestration engine unifying submission ingestion,
/// multi-stage DAG dispatching, native & external services, alerting, workflows,
/// and periodic housekeeping.
#[derive(Clone)]
pub struct GantryEngine {
    storage: Storage,
    config: EngineConfig,
    registry: Arc<ServiceRegistry>,
    lists: Arc<StoreListLookup>,
    signatures: Arc<StoreSignatureProvider>,
    dispatcher: Dispatcher,
    alerter: Alerter,
    workflows: WorkflowEngine,
    started_at: Instant,
    active_submissions: Arc<AtomicUsize>,
    inflight_waiters: Arc<DashMap<String, Arc<Notify>>>,
    inflight_cancellations: Arc<DashMap<String, Arc<AtomicBool>>>,
    submission_semaphore: Arc<Semaphore>,
    housekeeping: Arc<Mutex<Option<HousekeepingHandle>>>,
    sinks: Arc<SinkManager>,
    sink_handle: Arc<Mutex<Option<SinkHandle>>>,
}

impl GantryEngine {
    /// Construct a new `GantryEngine` backed by `storage` and `config`.
    /// Call `bootstrap()` on startup to sync built-in services, heuristics, and signatures.
    pub fn new(storage: Storage, config: EngineConfig) -> Self {
        let registry = Arc::new(ServiceRegistry::new(storage.db.clone()));
        let lists = Arc::new(StoreListLookup::new(storage.db.clone()));
        let signatures = Arc::new(StoreSignatureProvider::new(storage.db.clone()));
        let dispatcher = Dispatcher::new(
            storage.clone(),
            config.clone(),
            registry.clone(),
            lists.clone(),
            signatures.clone(),
        );
        let alerter = Alerter::new(storage.clone(), config.clone());
        let workflows = WorkflowEngine::new(storage.clone());
        let submission_semaphore =
            Arc::new(Semaphore::new(config.max_concurrent_submissions.max(1)));
        let sinks = Arc::new(SinkManager::from_env(Some(storage.db.clone())));
        // Weak, because the sinks hold the database.
        let weak_sinks = Arc::downgrade(&sinks);
        storage.db.on_audit(move |entry| {
            if let Some(sinks) = weak_sinks.upgrade() {
                sinks.forward_audit(entry);
            }
        });

        Self {
            storage,
            config,
            registry,
            lists,
            signatures,
            dispatcher,
            alerter,
            workflows,
            started_at: Instant::now(),
            active_submissions: Arc::new(AtomicUsize::new(0)),
            inflight_waiters: Arc::new(DashMap::new()),
            inflight_cancellations: Arc::new(DashMap::new()),
            submission_semaphore,
            housekeeping: Arc::new(Mutex::new(None)),
            sinks,
            sink_handle: Arc::new(Mutex::new(None)),
        }
    }

    /// Construct a `GantryEngine` with `EngineConfig::default()`.
    pub fn with_defaults(storage: Storage) -> Self {
        Self::new(storage, EngineConfig::default())
    }

    /// Sync all 7 built-in services, their heuristics, and default YARA signatures into
    /// `Datastore`, preserving existing user overrides.
    pub fn bootstrap(&self) -> CoreResult<()> {
        self.registry.bootstrap()?;
        Ok(())
    }

    /// Start the periodic background housekeeping, live heartbeat broadcaster, and SIEM sink listener tasks.
    /// Idempotent: calling twice replaces any previously running handles cleanly.
    pub fn start_housekeeping(&self) {
        let handle = spawn_housekeeping(
            self.storage.clone(),
            self.config.clone(),
            self.started_at,
            self.active_submissions.clone(),
            self.registry.external_queue(),
        );
        let mut guard = self.housekeeping.lock();
        if let Some(old) = guard.replace(handle) {
            old.cancel();
        }
        drop(guard);
        self.start_sinks();
        info!("Gantry background housekeeping started");
    }

    /// Gracefully stop the background housekeeping and SIEM sink listener tasks if running.
    pub async fn stop_housekeeping(&self) {
        let handle = self.housekeeping.lock().take();
        if let Some(h) = handle {
            h.shutdown().await;
        }
        self.stop_sinks().await;
    }

    /// Start the background SIEM / Sentinel / Elastic output sink listener subscribed to `EventHub`.
    /// Idempotent: calling twice replaces any previously running listener cleanly.
    pub fn start_sinks(&self) {
        let handle = self.sinks.spawn_listener(self.storage.events.clone());
        let mut guard = self.sink_handle.lock();
        if let Some(old) = guard.replace(handle) {
            old.cancel();
        }
    }

    /// Gracefully stop the background SIEM sink listener task if running.
    pub async fn stop_sinks(&self) {
        let handle = self.sink_handle.lock().take();
        if let Some(h) = handle {
            h.shutdown().await;
        }
    }

    // =========================================================================
    // Accessors & Runtime Telemetry
    // =========================================================================

    pub fn storage(&self) -> &Storage {
        &self.storage
    }

    pub fn db(&self) -> &Arc<Datastore> {
        &self.storage.db
    }

    pub fn filestore(&self) -> &Arc<LocalFileStore> {
        &self.storage.filestore
    }

    pub fn events(&self) -> &Arc<EventHub> {
        &self.storage.events
    }

    pub fn markings(&self) -> &Arc<ClassificationEngine> {
        &self.storage.markings
    }

    pub fn registry(&self) -> &Arc<ServiceRegistry> {
        &self.registry
    }

    pub fn lists(&self) -> &Arc<StoreListLookup> {
        &self.lists
    }

    pub fn signatures(&self) -> &Arc<StoreSignatureProvider> {
        &self.signatures
    }

    pub fn external_queue(&self) -> Arc<ExternalTaskQueue> {
        self.registry.external_queue()
    }

    pub fn config(&self) -> &EngineConfig {
        &self.config
    }

    pub fn dispatcher(&self) -> &Dispatcher {
        &self.dispatcher
    }

    pub fn alerter(&self) -> &Alerter {
        &self.alerter
    }

    pub fn workflows(&self) -> &WorkflowEngine {
        &self.workflows
    }

    pub fn sinks(&self) -> &Arc<SinkManager> {
        &self.sinks
    }

    /// Number of submissions currently executing or queued plus pending external worker tasks.
    pub fn queue_depth(&self) -> usize {
        self.active_submissions
            .load(Ordering::Relaxed)
            .saturating_add(self.registry.external_queue().queue_depth())
    }

    /// Number of submissions currently active in the dispatcher.
    pub fn active_submissions(&self) -> usize {
        self.active_submissions.load(Ordering::Relaxed)
    }

    /// Engine uptime in whole seconds since construction.
    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    /// Maximum bounded backlog of queued + running submissions before new requests are rejected.
    pub fn max_queued_submissions(&self) -> usize {
        self.config
            .max_concurrent_submissions
            .max(1)
            .saturating_mul(4)
            .max(64)
    }

    pub(crate) fn submission_semaphore(&self) -> &Arc<Semaphore> {
        &self.submission_semaphore
    }

    pub(crate) fn try_reserve_submission_slot(&self) -> CoreResult<SubmissionSlotGuard> {
        let cap = self.max_queued_submissions();
        let mut current = self.active_submissions.load(Ordering::Acquire);
        loop {
            if current >= cap {
                return Err(CoreError::Busy(format!(
                    "Gantry is busy: {current} of {cap} places in the queue are taken. Try again in a few seconds."
                )));
            }
            match self.active_submissions.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(SubmissionSlotGuard::new(self.active_submissions.clone())),
                Err(observed) => current = observed,
            }
        }
    }

    /// Wait up to `timeout` for a submission slot, so short bursts queue instead of failing.
    pub(crate) async fn reserve_submission_slot_within(
        &self,
        timeout: Duration,
    ) -> CoreResult<SubmissionSlotGuard> {
        let deadline = Instant::now() + timeout;
        loop {
            match self.try_reserve_submission_slot() {
                Ok(slot) => return Ok(slot),
                Err(err) if Instant::now() >= deadline => return Err(err),
                Err(_) => tokio::time::sleep(SLOT_POLL_INTERVAL).await,
            }
        }
    }

    // =========================================================================
    // Restart Recovery
    // =========================================================================

    /// Resume submissions that a previous process accepted but never finished.
    ///
    /// Call once at startup, before accepting new submissions: anything still marked `Submitted`
    /// then belongs to a process that has exited. Work continues in the background and returns
    /// the number of submissions found.
    pub fn recover_interrupted_submissions(&self) -> CoreResult<usize> {
        let sids = self.storage.db.list_unfinished_submission_ids()?;
        let found = sids.len();
        if found == 0 {
            return Ok(0);
        }
        info!(
            count = found,
            "resuming submissions interrupted by a restart"
        );
        let _ = self.storage.db.append_audit_log(
            "system",
            "system.crash_recovery",
            "submissions",
            "recovered",
            serde_json::json!({ "stranded_submissions_recovered": found }),
        );
        let engine = self.clone();
        tokio::spawn(async move {
            for sid in sids {
                // Leave at least half the queue free for new work.
                while engine.active_submissions() >= engine.max_queued_submissions() / 2 {
                    tokio::time::sleep(SLOT_POLL_INTERVAL).await;
                }
                if let Err(err) = engine.recover_submission(&sid).await {
                    error!(sid = %sid, error = %err, "failed resuming interrupted submission");
                }
            }
        });
        Ok(found)
    }

    async fn recover_submission(&self, sid: &str) -> CoreResult<()> {
        let Some(mut submission) = self.storage.db.get_submission(sid)? else {
            return Ok(());
        };
        if submission.state != SubmissionState::Submitted {
            return Ok(());
        }

        // Count attempts durably before dispatching, so a file that crashes the process cannot
        // keep it in a restart loop.
        let attempts = submission
            .metadata
            .get(RECOVERY_ATTEMPTS_KEY)
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(0);
        if attempts >= MAX_RECOVERY_ATTEMPTS {
            return self.fail_submission(
                sid,
                &format!("analysis was interrupted by {} restarts", attempts + 1),
            );
        }
        for file in &submission.files {
            // Read a byte rather than checking existence: a file that host antivirus has locked
            // would otherwise finish as "completed, nothing found".
            match self.storage.filestore.get_range(&file.sha256, 0, 1).await {
                Ok(Some(_)) => {}
                Ok(None) => {
                    return self.fail_submission(sid, "the submitted file is no longer stored")
                }
                Err(err) => {
                    return self
                        .fail_submission(sid, &format!("the submitted file is unreadable: {err}"))
                }
            }
        }
        submission.metadata.insert(
            RECOVERY_ATTEMPTS_KEY.to_string(),
            (attempts + 1).to_string(),
        );
        // New work may have filled the queue meanwhile. Giving up here would strand the submission
        // until the next restart.
        let slot = loop {
            match self.try_reserve_submission_slot() {
                Ok(slot) => break slot,
                Err(_) => tokio::time::sleep(SLOT_POLL_INTERVAL).await,
            }
        };
        if self.storage.db.update_submission_if_exists(&submission)? {
            self.spawn_dispatch(submission, HashMap::new(), slot);
        }
        Ok(())
    }

    /// Mark an unfinished submission as failed and tell anyone watching it.
    fn fail_submission(&self, sid: &str, reason: &str) -> CoreResult<()> {
        let Some(mut failed) = self.storage.db.get_submission(sid)? else {
            return Ok(());
        };
        warn!(sid, reason, "submission could not be completed");
        failed.state = SubmissionState::Error;
        failed.times.completed = Some(Utc::now());
        failed
            .metadata
            .insert(FAILURE_REASON_KEY.to_string(), reason.to_string());
        if self.storage.db.update_submission_if_exists(&failed)? {
            self.storage.events.publish_submission(
                sid,
                SubmissionEvent::Completed {
                    sid: sid.to_string(),
                    submission: Box::new(failed.clone()),
                },
            );
            self.storage
                .events
                .publish_live(LiveEvent::SubmissionCompleted(Box::new(failed)));
        }
        Ok(())
    }

    /// Signal cancellation for an in-flight submission so its dispatcher task aborts cleanly
    /// without committing a finalized row, creating alerts, or publishing `SubmissionCompleted`.
    pub fn cancel_submission(&self, sid: &str) -> bool {
        let cancelled = if let Some(flag) = self.inflight_cancellations.get(sid) {
            flag.store(true, Ordering::Release);
            true
        } else {
            false
        };
        if let Some(waiter) = self.inflight_waiters.get(sid) {
            waiter.notify_waiters();
        }
        cancelled
    }

    /// Stop the analysis of `sid` if it is running, and delete the submission with its alerts,
    /// results, and files. Files that something else uses are kept, and with `keep_evidence` also
    /// those of a submission that raised an alert.
    pub async fn delete_submission(
        &self,
        sid: &str,
        keep_evidence: bool,
    ) -> CoreResult<DeletedSubmission> {
        let root_files = self.root_files_of(sid)?;
        self.cancel_submission(sid);
        let storage = &self.storage;
        Ok(storage
            .delete_submission(sid, &root_files, keep_evidence)
            .await?)
    }

    fn root_files_of(&self, sid: &str) -> CoreResult<Vec<String>> {
        let submission = self.storage.db.get_submission(sid)?;
        Ok(submission
            .map(|s| s.files.into_iter().map(|f| f.sha256).collect())
            .unwrap_or_default())
    }

    // =========================================================================
    // Ingester & Submission Entry Points
    // =========================================================================

    /// Submit a single in-memory byte buffer for asynchronous pipeline analysis.
    /// Returns the newly created `Submission` (`state = Submitted`) immediately while
    /// dispatching execution on Tokio.
    pub async fn submit_bytes(
        &self,
        bytes: Vec<u8>,
        filename: impl Into<String>,
        params: SubmissionParams,
        username: impl Into<String>,
    ) -> CoreResult<Submission> {
        self.submit_files(vec![(filename.into(), bytes)], params, username)
            .await
    }

    /// Submit a single in-memory byte buffer and also return a pre-subscribed
    /// `SubmissionEvent` broadcast receiver guaranteed to see `Start` through `Completed`.
    pub async fn submit_bytes_with_stream(
        &self,
        bytes: Vec<u8>,
        filename: impl Into<String>,
        params: SubmissionParams,
        username: impl Into<String>,
    ) -> CoreResult<(Submission, broadcast::Receiver<SubmissionEvent>)> {
        self.submit_files_with_stream(vec![(filename.into(), bytes)], params, username)
            .await
    }

    /// Submit one or more `(filename, bytes)` files as a single submission for async analysis.
    pub async fn submit_files(
        &self,
        files: Vec<(String, Vec<u8>)>,
        params: SubmissionParams,
        username: impl Into<String>,
    ) -> CoreResult<Submission> {
        let (submission, _rx) = self
            .submit_files_with_stream(files, params, username)
            .await?;
        Ok(submission)
    }

    /// Submit one or more `(filename, bytes)` files and return both the initial `Submission`
    /// and a pre-subscribed `SubmissionEvent` stream guaranteed to capture `Start` first.
    pub async fn submit_files_with_stream(
        &self,
        files: Vec<(String, Vec<u8>)>,
        params: SubmissionParams,
        username: impl Into<String>,
    ) -> CoreResult<(Submission, broadcast::Receiver<SubmissionEvent>)> {
        self.submit_files_with_metadata_and_stream(files, params, BTreeMap::new(), username)
            .await
    }

    /// Submit one or more `(filename, bytes)` files with caller-supplied `metadata` and return
    /// both the initial `Submission` and a pre-subscribed `SubmissionEvent` stream.
    pub async fn submit_files_with_metadata_and_stream(
        &self,
        files: Vec<(String, Vec<u8>)>,
        mut params: SubmissionParams,
        metadata: BTreeMap<String, String>,
        username: impl Into<String>,
    ) -> CoreResult<(Submission, broadcast::Receiver<SubmissionEvent>)> {
        if files.is_empty() {
            return Err(CoreError::InvalidInput(
                "submission must include at least one file".to_string(),
            ));
        }

        // Enforce bounded queued submission backlog before persisting blobs or spawning tasks.
        let slot_guard = self.try_reserve_submission_slot()?;

        let username = username.into();
        if !username.trim().is_empty() {
            params.submitter = username;
        }

        let normalized_c12n = self.normalize_submission_classification(&params.classification)?;
        params.classification = normalized_c12n.clone();

        let now = Utc::now();
        let expiry_ts = compute_expiry_ts(params.ttl, self.config.default_submission_ttl_days, now);

        let mut submission_files = Vec::with_capacity(files.len());
        let mut prefetched_blobs: HashMap<String, Arc<Vec<u8>>> = HashMap::new();
        let mut prefetched_total_bytes: usize = 0;
        const MAX_PREFETCH_SINGLE_FILE: usize = 256 * 1024;
        const MAX_PREFETCH_SUBMISSION_TOTAL: usize = 1024 * 1024;
        for (raw_name, bytes) in files {
            let size = bytes.len() as u64;
            if !params.ignore_size && size > self.config.max_file_size {
                return Err(CoreError::FileTooLarge {
                    size,
                    max_size: self.config.max_file_size,
                });
            }

            let filename = if raw_name.trim().is_empty() {
                "unnamed.bin".to_string()
            } else {
                raw_name
            };

            let ident = identify_bytes_with_name(&bytes, Some(&filename));
            let sha256 = ident.sha256.to_ascii_lowercase();

            // Persist blob to filestore. Drop large in-memory buffers immediately on success so
            // queued submissions waiting on `submission_semaphore` never pin 100 MiB buffers in
            // RAM, while retaining small freshly-ingested buffers (<= 256 KiB, capped at 1 MiB
            // per submission and evicted on first analysis) to avoid redundant disk reads and host
            // AV EPERM races on freshly written malware samples (e.g. EICAR).
            match self.storage.filestore.put(&sha256, &bytes).await {
                Ok(()) => {
                    if bytes.len() <= MAX_PREFETCH_SINGLE_FILE
                        && prefetched_total_bytes.saturating_add(bytes.len())
                            <= MAX_PREFETCH_SUBMISSION_TOTAL
                    {
                        prefetched_total_bytes = prefetched_total_bytes.saturating_add(bytes.len());
                        prefetched_blobs.insert(sha256.clone(), Arc::new(bytes));
                    } else {
                        drop(bytes);
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        sha256 = %sha256,
                        "filestore.put failed during submission; proceeding with in-memory blob fallback"
                    );
                    prefetched_blobs.insert(sha256.clone(), Arc::new(bytes));
                }
            }

            let file_info = file_info_from_ident(ident, &normalized_c12n, expiry_ts, false, now);
            self.storage
                .db
                .save_or_freshen_file(&file_info, Some(&self.storage.markings))?;

            submission_files.push(SubmissionFile {
                name: filename,
                sha256,
                size,
            });
        }

        if params.description.trim().is_empty() {
            params.description = submission_files
                .first()
                .map(|f| format!("Inspection of file: {}", f.name))
                .unwrap_or_default();
        }

        let submission = self.create_and_spawn_submission(
            submission_files,
            params,
            metadata,
            now,
            expiry_ts,
            prefetched_blobs,
            slot_guard,
        )?;
        Ok(submission)
    }

    /// Submit an already-stored file by its SHA-256 hash.
    pub async fn submit_hash(
        &self,
        sha256: &str,
        mut params: SubmissionParams,
        username: impl Into<String>,
    ) -> CoreResult<Submission> {
        let sha_lower = sha256.trim().to_ascii_lowercase();
        if sha_lower.len() != 64 || !sha_lower.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CoreError::InvalidInput(format!(
                "invalid SHA-256 hash: {sha256:?}"
            )));
        }

        // Reserve a bounded submission slot up front.
        let slot_guard = self.try_reserve_submission_slot()?;

        let username = username.into();
        let trimmed_user = username.trim();
        if !trimmed_user.is_empty() {
            params.submitter = username.clone();
        }

        // Resolve caller clearance strictly (propagate DB errors; deny inactive or empty-clearance
        // users; fail closed to unrestricted clearance if user row is absent).
        let caller_c12n: Option<String> = if trimmed_user.is_empty() {
            Some(self.storage.markings.unrestricted().to_string())
        } else {
            match self.storage.db.get_user(trimmed_user)? {
                Some(caller) => {
                    if !caller.is_active || caller.classification.trim().is_empty() {
                        None
                    } else {
                        Some(caller.classification)
                    }
                }
                None => Some(self.storage.markings.unrestricted().to_string()),
            }
        };

        let uniform_not_found = || CoreError::NotFound(format!("file '{sha_lower}' not found"));

        if !self.storage.filestore.exists(&sha_lower).await? {
            return Err(uniform_not_found());
        }

        let Some(existing_file) = self.storage.db.get_file(&sha_lower)? else {
            return Err(uniform_not_found());
        };

        // Enforce classification clearance against the existing file record using a uniform
        // NotFound error so lower-clearance callers cannot probe whether a higher-classified
        // SHA-256 exists in Gantry.
        if self.storage.markings.enforce() {
            let can_access = caller_c12n.as_deref().is_some_and(|c| {
                self.storage
                    .markings
                    .is_accessible(c, &existing_file.classification)
                    .unwrap_or(false)
            });
            if !can_access {
                return Err(uniform_not_found());
            }
        }

        let default_name = sha_lower.clone();

        let requested_c12n = self.normalize_submission_classification(&params.classification)?;
        // Never allow hash-only resubmission to downgrade an existing file's classification;
        // fail closed to restricted() on disjoint/incompatible markings.
        let effective_c12n = self
            .storage
            .markings
            .max_classification(&existing_file.classification, &requested_c12n)
            .unwrap_or_else(|_| self.storage.markings.restricted().to_string());
        if self.storage.markings.enforce() {
            let can_access_eff = caller_c12n.as_deref().is_some_and(|c| {
                self.storage
                    .markings
                    .is_accessible(c, &effective_c12n)
                    .unwrap_or(false)
            });
            if !can_access_eff {
                return Err(uniform_not_found());
            }
        }
        params.classification = effective_c12n.clone();

        let now = Utc::now();
        let expiry_ts = compute_expiry_ts(params.ttl, self.config.default_submission_ttl_days, now);

        let mut file_info = existing_file;
        file_info.seen_last = now;
        file_info.classification = effective_c12n;
        file_info.expiry_ts = expiry_ts;
        let saved = self
            .storage
            .db
            .save_or_freshen_file(&file_info, Some(&self.storage.markings))?;

        if params.description.trim().is_empty() {
            params.description = format!("Inspection of hash: {sha_lower}");
        }

        let submission_files = vec![SubmissionFile {
            name: default_name,
            sha256: saved.sha256.clone(),
            size: saved.size,
        }];

        // Blob already resides in filestore; avoid pinning it in RAM while waiting on semaphore.
        let (submission, _rx) = self.create_and_spawn_submission(
            submission_files,
            params,
            BTreeMap::new(),
            now,
            expiry_ts,
            HashMap::new(),
            slot_guard,
        )?;
        Ok(submission)
    }

    /// Re-submit the root file(s) of an existing submission `sid`, linking `psid = Some(sid)`.
    ///
    /// Automatically looks up the caller's user record to sanitize privileged `SubmissionParams`
    /// (`service_spec`, `ignore_size`, `groups`, resource bounds) for non-admin callers.
    pub async fn resubmit(&self, sid: &str, username: impl Into<String>) -> CoreResult<Submission> {
        let user = username.into();
        let trimmed = user.trim();
        let (is_admin, user_groups, caller_c12n) = if trimmed.is_empty() {
            (
                false,
                Vec::new(),
                Some(self.storage.markings.unrestricted().to_string()),
            )
        } else {
            match self.storage.db.get_user(trimmed)? {
                Some(u) => {
                    if !u.is_active {
                        return Err(CoreError::ClassificationDenied(format!(
                            "user '{trimmed}' is inactive"
                        )));
                    }
                    let c12n = if u.classification.trim().is_empty() {
                        None
                    } else {
                        Some(u.classification)
                    };
                    (u.is_admin, u.groups, c12n)
                }
                None => (
                    false,
                    Vec::new(),
                    Some(self.storage.markings.unrestricted().to_string()),
                ),
            }
        };

        self.resubmit_inner(sid, user, is_admin, user_groups, caller_c12n)
            .await
    }

    /// Re-submit the root file(s) of an existing submission `sid` with explicit caller
    /// authorization flags (`is_admin` and `user_groups`), sanitizing cloned `SubmissionParams`
    /// so non-admin callers can never replay admin `service_spec`, `ignore_size`, or `groups`.
    pub async fn resubmit_as(
        &self,
        sid: &str,
        username: impl Into<String>,
        is_admin: bool,
        user_groups: Vec<String>,
    ) -> CoreResult<Submission> {
        let user = username.into();
        let trimmed = user.trim();
        let caller_c12n = if trimmed.is_empty() {
            Some(self.storage.markings.unrestricted().to_string())
        } else {
            match self.storage.db.get_user(trimmed)? {
                Some(u) => {
                    if !u.is_active || u.classification.trim().is_empty() {
                        None
                    } else {
                        Some(u.classification)
                    }
                }
                None => Some(self.storage.markings.unrestricted().to_string()),
            }
        };
        self.resubmit_inner(sid, user, is_admin, user_groups, caller_c12n)
            .await
    }

    async fn resubmit_inner(
        &self,
        sid: &str,
        user: String,
        is_admin: bool,
        user_groups: Vec<String>,
        caller_c12n: Option<String>,
    ) -> CoreResult<Submission> {
        let slot_guard = self.try_reserve_submission_slot()?;

        let Some(orig) = self.storage.db.get_submission(sid)? else {
            return Err(CoreError::NotFound(format!("submission '{sid}' not found")));
        };
        if self.storage.markings.enforce() {
            let can_access = caller_c12n.as_deref().is_some_and(|c| {
                self.storage
                    .markings
                    .is_accessible(c, &orig.classification)
                    .unwrap_or(false)
            });
            if !can_access {
                return Err(CoreError::ClassificationDenied(format!(
                    "user '{}' lacks clearance for submission '{sid}'",
                    user
                )));
            }
        }
        if orig.files.is_empty() {
            return Err(CoreError::InvalidInput(format!(
                "submission '{sid}' has no root files to resubmit"
            )));
        }

        // Verify all root blobs exist in filestore.
        for f in &orig.files {
            let sha = f.sha256.to_ascii_lowercase();
            if !self.storage.filestore.exists(&sha).await? {
                return Err(CoreError::NotFound(format!(
                    "blob for root file '{sha}' is no longer present in filestore"
                )));
            }
        }

        let mut params = orig.params.clone();
        if !user.trim().is_empty() {
            params.submitter = user;
        }
        params.psid = Some(orig.sid.clone());
        // Sanitize cloned params for the resubmitting caller so non-admin callers cannot
        // replay privileged admin `service_spec`, `ignore_size`, `groups`, or unbounded limits.
        params.groups = user_groups;
        params.max_depth = params.max_depth.clamp(1, 10);
        params.max_extracted = params.max_extracted.clamp(1, MOST_EXTRACTED);
        params.max_supplementary = params.max_supplementary.clamp(1, 500);
        params.ttl = params.ttl.min(3650);
        if !is_admin {
            params.service_spec.clear();
            params.ignore_size = false;
        }

        let norm_param_c12n = self.normalize_submission_classification(&params.classification)?;
        params.classification = self
            .storage
            .markings
            .max_classification(&orig.classification, &norm_param_c12n)
            .unwrap_or_else(|_| self.storage.markings.restricted().to_string());

        let now = Utc::now();
        let expiry_ts = compute_expiry_ts(params.ttl, self.config.default_submission_ttl_days, now);

        let (submission, _rx) = self.create_and_spawn_submission(
            orig.files,
            params,
            orig.metadata,
            now,
            expiry_ts,
            HashMap::new(),
            slot_guard,
        )?;
        Ok(submission)
    }

    /// Submit a single byte buffer and await full pipeline completion (convenience for tests & sync callers).
    pub async fn submit_and_wait(
        &self,
        bytes: Vec<u8>,
        filename: impl Into<String>,
        params: SubmissionParams,
        username: impl Into<String>,
    ) -> CoreResult<Submission> {
        self.submit_files_and_wait(vec![(filename.into(), bytes)], params, username)
            .await
    }

    /// Submit multiple files and await full pipeline completion.
    pub async fn submit_files_and_wait(
        &self,
        files: Vec<(String, Vec<u8>)>,
        params: SubmissionParams,
        username: impl Into<String>,
    ) -> CoreResult<Submission> {
        let sub = self.submit_files(files, params, username).await?;
        self.wait_for_submission(&sub.sid, Duration::from_secs(120))
            .await
    }

    /// Await completion of an in-flight (or already completed) submission up to `timeout`.
    pub async fn wait_for_submission(
        &self,
        sid: &str,
        timeout: Duration,
    ) -> CoreResult<Submission> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            // Listen before reading the row, or a completion in between would go unnoticed.
            let waiter = self.inflight_waiters.get(sid).map(|e| e.value().clone());
            let finished = waiter.as_ref().map(|w| w.notified());

            match self.storage.db.get_submission(sid)? {
                Some(sub) if sub.state != SubmissionState::Submitted => return Ok(sub),
                None if waiter.is_none() => {
                    return Err(CoreError::NotFound(format!("submission '{sid}' not found")))
                }
                _ => {}
            }

            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(CoreError::Timeout);
            }
            match finished {
                Some(finished) => {
                    let _ = tokio::time::timeout(remaining, finished).await;
                }
                // Queued for recovery after a restart, so nothing announces its completion yet.
                None => tokio::time::sleep(SLOT_POLL_INTERVAL.min(remaining)).await,
            }
        }
    }

    pub(crate) fn normalize_submission_classification(&self, raw: &str) -> CoreResult<String> {
        let trimmed = raw.trim();
        let candidate = if trimmed.is_empty() {
            self.storage.markings.unrestricted()
        } else {
            trimmed
        };
        Ok(self
            .storage
            .markings
            .normalize_classification(candidate, true)?)
    }

    #[allow(clippy::too_many_arguments)]
    fn create_and_spawn_submission(
        &self,
        files: Vec<SubmissionFile>,
        params: SubmissionParams,
        metadata: BTreeMap<String, String>,
        now: chrono::DateTime<Utc>,
        expiry_ts: Option<chrono::DateTime<Utc>>,
        prefetched_blobs: HashMap<String, Arc<Vec<u8>>>,
        slot_guard: SubmissionSlotGuard,
    ) -> CoreResult<(Submission, broadcast::Receiver<SubmissionEvent>)> {
        let sid = generate_sid();
        let submission = Submission {
            sid: sid.clone(),
            classification: params.classification.clone(),
            state: SubmissionState::Submitted,
            file_count: files.len() as u32,
            files: files.clone(),
            max_score: 0,
            per_file_scores: BTreeMap::new(),
            verdict: Verdict::Info,
            verdict_votes: SubmissionVerdictVotes::default(),
            error_count: 0,
            errors: Vec::new(),
            results: Vec::new(),
            metadata,
            params,
            times: SubmissionTimes {
                submitted: now,
                completed: None,
            },
            expiry_ts,
            archived: false,
        };

        self.storage.db.put_submission(&submission)?;

        for root in &files {
            self.storage
                .db
                .upsert_submission_file_edge(&SubmissionFileEdge {
                    sid: sid.clone(),
                    sha256: root.sha256.to_ascii_lowercase(),
                    parent_sha256: None,
                    name: root.name.clone(),
                    depth: 0,
                    is_supplementary: false,
                    result_keys: Vec::new(),
                })?;
        }

        // Pre-subscribe before emitting `Start` so stream callers never miss the initial event.
        let rx = self.storage.events.subscribe_submission(&sid);

        self.storage
            .events
            .publish_live(LiveEvent::SubmissionCreated(Box::new(submission.clone())));
        self.storage
            .events
            .publish_submission(&sid, SubmissionEvent::Start { sid: sid.clone() });

        self.spawn_dispatch(submission.clone(), prefetched_blobs, slot_guard);

        Ok((submission, rx))
    }

    /// Run the pipeline for a stored submission in the background.
    fn spawn_dispatch(
        &self,
        submission: Submission,
        prefetched_blobs: HashMap<String, Arc<Vec<u8>>>,
        slot_guard: SubmissionSlotGuard,
    ) {
        let sid = submission.sid.clone();
        let waiter = Arc::new(Notify::new());
        let cancel_flag = Arc::new(AtomicBool::new(false));
        self.inflight_waiters.insert(sid.clone(), waiter.clone());
        self.inflight_cancellations
            .insert(sid.clone(), cancel_flag.clone());

        // Transfer ownership of the reserved `active_submissions` slot to the spawned task's
        // RAII cleanup guard.
        slot_guard.disarm();

        let engine = self.clone();
        let dispatcher = self.dispatcher.clone();
        let active_counter = self.active_submissions.clone();
        let waiters = self.inflight_waiters.clone();
        let cancellations = self.inflight_cancellations.clone();
        let sem = self.submission_semaphore.clone();

        tokio::spawn(async move {
            let sid_task = submission.sid.clone();
            let root_files: Vec<String> =
                submission.files.iter().map(|f| f.sha256.clone()).collect();
            let _cleanup = InflightTaskCleanup {
                sid: sid_task.clone(),
                active_counter,
                waiters,
                cancellations,
                waiter,
            };

            if cancel_flag.load(Ordering::Acquire) {
                return;
            }
            let _permit = sem.acquire_owned().await.ok();
            if cancel_flag.load(Ordering::Acquire) {
                return;
            }

            // A panic anywhere in dispatch must still finish the submission as `Error`; otherwise it
            // stays in `submitted` until the next restart.
            let result = std::panic::AssertUnwindSafe(dispatcher.dispatch_submission_with_cancel(
                submission,
                prefetched_blobs,
                Some(cancel_flag.clone()),
            ))
            .catch_unwind()
            .await
            .unwrap_or_else(|_| Err(CoreError::Service("dispatch panicked".to_string())));

            if let Err(err) = result {
                error!(sid = %sid_task, error = %err, "fatal error while dispatching submission");
                if !cancel_flag.load(Ordering::Acquire) {
                    let _ = engine.fail_submission(&sid_task, "analysis failed; see server log");
                }
            }
            // Deleted while it was analysed: also delete what was written since.
            if matches!(engine.storage.db.get_submission(&sid_task), Ok(None)) {
                if let Err(err) = engine
                    .storage
                    .delete_submission(&sid_task, &root_files, false)
                    .await
                {
                    error!(sid = %sid_task, error = %err, "failed to remove the rest of a deleted submission");
                }
            }
        });
    }

    // =========================================================================
    // Convenience Delegations for API Layer
    // =========================================================================

    pub fn build_submission_full(
        &self,
        sid: &str,
        user_classification: Option<&str>,
    ) -> CoreResult<Option<SubmissionFull>> {
        self.dispatcher
            .build_submission_full(sid, user_classification)
    }

    pub fn build_file_tree(
        &self,
        sid: &str,
        user_classification: Option<&str>,
    ) -> CoreResult<Vec<FileTreeNode>> {
        self.dispatcher.build_file_tree(sid, user_classification)
    }

    pub fn build_submission_summary(
        &self,
        sid: &str,
        user_classification: Option<&str>,
    ) -> CoreResult<SubmissionSummary> {
        self.dispatcher
            .build_submission_summary(sid, user_classification)
    }

    pub fn create_alert_from_submission(&self, submission: &Submission) -> CoreResult<Alert> {
        self.alerter.create_alert_from_submission(submission)
    }

    pub fn evaluate_workflows_for_alert(&self, alert_id: &str) -> CoreResult<Option<Alert>> {
        self.workflows.evaluate_alert(alert_id)
    }

    pub fn run_workflow_retroactive(&self, workflow_id: &str) -> CoreResult<(u64, u64)> {
        self.workflows.run_workflow_retroactive(workflow_id)
    }

    pub fn run_workflow_retroactive_as(
        &self,
        workflow_id: &str,
        caller_classification: Option<&str>,
    ) -> CoreResult<(u64, u64)> {
        self.workflows
            .run_workflow_retroactive_as(workflow_id, caller_classification)
    }
}
