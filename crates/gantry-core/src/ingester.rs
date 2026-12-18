use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use dashmap::DashMap;
use gantry_identify::identify_bytes_with_name;
use gantry_markings::ClassificationEngine;
use gantry_models::{
    generate_sid, Alert, FileTreeNode, LiveEvent, Submission, SubmissionEvent, SubmissionFile,
    SubmissionFull, SubmissionParams, SubmissionState, SubmissionSummary, SubmissionTimes,
    SubmissionVerdictVotes, Verdict,
};
use gantry_store::{BlobStore, Datastore, EventHub, LocalFileStore, Storage, SubmissionFileEdge};
use parking_lot::Mutex;
use tokio::sync::{broadcast, Notify, Semaphore};
use tracing::{error, info};

use crate::adapters::{StoreListLookup, StoreSignatureProvider};
use crate::alerter::Alerter;
use crate::config::EngineConfig;
use crate::dispatcher::{compute_expiry_ts, file_info_from_ident, Dispatcher};
use crate::error::{CoreError, CoreResult};
use crate::housekeeping::{spawn_housekeeping, HousekeepingHandle};
use crate::registry::{ExternalTaskQueue, ServiceRegistry};
use crate::sinks::{SinkHandle, SinkManager};
use crate::workflow::WorkflowEngine;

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
        self.registry.bootstrap()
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

        let username = username.into();
        if !username.trim().is_empty() {
            params.submitter = username;
        }

        let normalized_c12n = self.normalize_submission_classification(&params.classification)?;
        params.classification = normalized_c12n.clone();

        let now = Utc::now();
        let expiry_ts = compute_expiry_ts(params.ttl, self.config.default_submission_ttl_days, now);

        let mut submission_files = Vec::with_capacity(files.len());
        let mut prefetched_blobs: HashMap<String, Arc<Vec<u8>>> =
            HashMap::with_capacity(files.len());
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

            if let Err(err) = self.storage.filestore.put(&sha256, &bytes).await {
                tracing::warn!(
                    error = %err,
                    sha256 = %sha256,
                    "filestore.put failed during submission; proceeding with in-memory blob"
                );
            }
            prefetched_blobs.insert(sha256.clone(), Arc::new(bytes));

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

        let Some(bytes) = self.storage.filestore.get(&sha_lower).await? else {
            return Err(CoreError::NotFound(format!(
                "file blob for sha256 '{sha_lower}' not found in filestore"
            )));
        };

        let Some(existing_file) = self.storage.db.get_file(&sha_lower)? else {
            return Err(CoreError::NotFound(format!(
                "file metadata for sha256 '{sha_lower}' not found"
            )));
        };
        let default_name = sha_lower.clone();

        let username = username.into();
        if !username.trim().is_empty() {
            params.submitter = username.clone();
        }

        // Enforce classification clearance against the existing file record so a
        // lower-clearance caller can never access or downgrade a higher-classified blob via hash.
        if !username.trim().is_empty() {
            if let Ok(Some(caller)) = self.storage.db.get_user(&username) {
                if !caller.classification.is_empty()
                    && !self
                        .storage
                        .markings
                        .is_accessible(&caller.classification, &existing_file.classification)
                        .unwrap_or(false)
                {
                    return Err(CoreError::ClassificationDenied(format!(
                        "user '{}' lacks clearance for file '{}'",
                        username, sha_lower
                    )));
                }
            }
        }

        let requested_c12n = self.normalize_submission_classification(&params.classification)?;
        // Never allow hash-only resubmission to downgrade an existing file's classification.
        let effective_c12n = self
            .storage
            .markings
            .max_classification(&existing_file.classification, &requested_c12n)
            .unwrap_or_else(|_| existing_file.classification.clone());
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

        let mut prefetched = HashMap::new();
        prefetched.insert(saved.sha256, Arc::new(bytes));
        let (submission, _rx) = self.create_and_spawn_submission(
            submission_files,
            params,
            BTreeMap::new(),
            now,
            expiry_ts,
            prefetched,
        )?;
        Ok(submission)
    }

    /// Re-submit the root file(s) of an existing submission `sid`, linking `psid = Some(sid)`.
    pub async fn resubmit(&self, sid: &str, username: impl Into<String>) -> CoreResult<Submission> {
        let Some(orig) = self.storage.db.get_submission(sid)? else {
            return Err(CoreError::NotFound(format!("submission '{sid}' not found")));
        };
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
        let user = username.into();
        if !user.trim().is_empty() {
            params.submitter = user;
        }
        params.psid = Some(orig.sid.clone());
        params.classification = self.normalize_submission_classification(&params.classification)?;

        let now = Utc::now();
        let expiry_ts = compute_expiry_ts(params.ttl, self.config.default_submission_ttl_days, now);

        let (submission, _rx) = self.create_and_spawn_submission(
            orig.files,
            params,
            orig.metadata,
            now,
            expiry_ts,
            HashMap::new(),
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
            let notify = self.inflight_waiters.get(sid).map(|e| e.value().clone());

            if let Some(sub) = self.storage.db.get_submission(sid)? {
                if sub.state != SubmissionState::Submitted {
                    return Ok(sub);
                }
            } else if notify.is_none() {
                return Err(CoreError::NotFound(format!("submission '{sid}' not found")));
            }

            let Some(notify) = notify else {
                // Race window where waiter was removed right after completion; re-read DB once.
                if let Some(sub) = self.storage.db.get_submission(sid)? {
                    return Ok(sub);
                }
                return Err(CoreError::NotFound(format!("submission '{sid}' not found")));
            };

            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(CoreError::Timeout);
            }
            let _ = tokio::time::timeout(remaining, notify.notified()).await;
        }
    }

    fn normalize_submission_classification(&self, raw: &str) -> CoreResult<String> {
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

    fn create_and_spawn_submission(
        &self,
        files: Vec<SubmissionFile>,
        params: SubmissionParams,
        metadata: BTreeMap<String, String>,
        now: chrono::DateTime<Utc>,
        expiry_ts: Option<chrono::DateTime<Utc>>,
        prefetched_blobs: HashMap<String, Arc<Vec<u8>>>,
    ) -> CoreResult<(Submission, broadcast::Receiver<SubmissionEvent>)> {
        let sid = generate_sid();
        let submission = Submission {
            sid: sid.clone(),
            classification: params.classification.clone(),
            state: SubmissionState::Submitted,
            file_count: files.len() as u32,
            files: files.clone(),
            max_score: 0,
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

        let waiter = Arc::new(Notify::new());
        self.inflight_waiters.insert(sid.clone(), waiter.clone());
        self.active_submissions.fetch_add(1, Ordering::Relaxed);

        let dispatcher = self.dispatcher.clone();
        let db = self.storage.db.clone();
        let events = self.storage.events.clone();
        let active_counter = self.active_submissions.clone();
        let waiters = self.inflight_waiters.clone();
        let sem = self.submission_semaphore.clone();
        let sub_for_task = submission.clone();

        tokio::spawn(async move {
            let _permit = sem.acquire_owned().await.ok();
            let sid_task = sub_for_task.sid.clone();
            let result = dispatcher
                .dispatch_submission_with_blobs(sub_for_task.clone(), prefetched_blobs)
                .await;

            if let Err(err) = result {
                error!(sid = %sid_task, error = %err, "fatal error while dispatching submission");
                let mut failed = db
                    .get_submission(&sid_task)
                    .ok()
                    .flatten()
                    .unwrap_or(sub_for_task);
                failed.state = SubmissionState::Error;
                failed.times.completed = Some(Utc::now());
                let _ = db.put_submission(&failed);
                events.publish_submission(
                    &sid_task,
                    SubmissionEvent::Completed {
                        sid: sid_task.clone(),
                        submission: Box::new(failed.clone()),
                    },
                );
                events.publish_live(LiveEvent::SubmissionCompleted(Box::new(failed)));
            }

            active_counter.fetch_sub(1, Ordering::Relaxed);
            waiters.remove(&sid_task);
            waiter.notify_waiters();
        });

        Ok((submission, rx))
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
