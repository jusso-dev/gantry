use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use dashmap::DashMap;
use gantry_models::{ErrorType, ExtractedFile, ResultSection, ServiceSpec};
use gantry_services::{builtin_services, default_signatures, GantryService};
use gantry_store::Datastore;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::sync::{oneshot, Notify};
use tracing::{debug, info};
use uuid::Uuid;

use crate::error::{CoreError, CoreResult};

/// Task dispatched to an external worker via `/api/v1/service/task/`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalTask {
    pub task_id: String,
    pub sid: String,
    pub sha256: String,
    pub file_name: String,
    pub file_type: String,
    pub service_name: String,
    pub depth: u32,
    pub max_depth: u32,
    pub deep_scan: bool,
    #[serde(default)]
    pub service_params: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub temp_data: BTreeMap<String, serde_json::Value>,
    pub created: DateTime<Utc>,
}

/// Error payload returned by an external service worker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalTaskError {
    #[serde(default)]
    pub error_type: ErrorType,
    pub message: String,
    #[serde(default)]
    pub recoverable: bool,
}

/// Result or error submitted by an external worker via `POST /api/v1/service/task/`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalTaskResult {
    pub task_id: String,
    pub service_name: String,
    #[serde(default)]
    pub service_version: Option<String>,
    #[serde(default)]
    pub service_tool_version: Option<String>,
    #[serde(default)]
    pub classification: Option<String>,
    #[serde(default)]
    pub sections: Vec<ResultSection>,
    #[serde(default)]
    pub extracted: Vec<ExtractedFile>,
    #[serde(default)]
    pub supplementary: Vec<ExtractedFile>,
    #[serde(default)]
    pub drop_file: bool,
    #[serde(default)]
    pub temp_submission_data: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub error: Option<ExternalTaskError>,
}

struct InFlightExternal {
    service_name: String,
    responder: oneshot::Sender<ExternalTaskResult>,
}

/// In-memory task broker for external service workers (`/api/v1/service/...`).
///
/// Supports per-service FIFO queues, async long-polling via `Notify`, and
/// oneshot completion delivery back into the waiting `Dispatcher` stage.
#[derive(Default)]
pub struct ExternalTaskQueue {
    queues: DashMap<String, Arc<Mutex<VecDeque<ExternalTask>>>>,
    notifiers: DashMap<String, Arc<Notify>>,
    in_flight: DashMap<String, InFlightExternal>,
}

impl ExternalTaskQueue {
    pub fn new() -> Self {
        Self::default()
    }

    fn queue_for(&self, service_name: &str) -> Arc<Mutex<VecDeque<ExternalTask>>> {
        self.queues
            .entry(service_name.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(VecDeque::new())))
            .clone()
    }

    fn notifier_for(&self, service_name: &str) -> Arc<Notify> {
        self.notifiers
            .entry(service_name.to_string())
            .or_insert_with(|| Arc::new(Notify::new()))
            .clone()
    }

    /// Enqueue a task for `task.service_name` and return a receiver that resolves
    /// when an external worker submits the result or error.
    pub fn enqueue(
        &self,
        mut task: ExternalTask,
    ) -> (String, oneshot::Receiver<ExternalTaskResult>) {
        if task.task_id.is_empty() {
            task.task_id = Uuid::new_v4().to_string();
        }
        let task_id = task.task_id.clone();
        let service_name = task.service_name.clone();
        let (tx, rx) = oneshot::channel();

        self.in_flight.insert(
            task_id.clone(),
            InFlightExternal {
                service_name: service_name.clone(),
                responder: tx,
            },
        );

        let queue = self.queue_for(&service_name);
        queue.lock().push_back(task);

        let notify = self.notifier_for(&service_name);
        notify.notify_one();

        (task_id, rx)
    }

    /// Pop the next queued task for `service_name`, optionally long-polling up to `wait_timeout`.
    pub async fn poll_task(
        &self,
        service_name: &str,
        wait_timeout: Duration,
    ) -> Option<ExternalTask> {
        let queue = self.queue_for(service_name);
        if let Some(task) = queue.lock().pop_front() {
            return Some(task);
        }

        if wait_timeout.is_zero() {
            return None;
        }

        let notify = self.notifier_for(service_name);
        let deadline = tokio::time::Instant::now() + wait_timeout;

        loop {
            let notified = notify.notified();
            // Double-check after registering notification to avoid missed wakeups.
            if let Some(task) = queue.lock().pop_front() {
                return Some(task);
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return None;
            }
            if tokio::time::timeout(remaining, notified).await.is_err() {
                return queue.lock().pop_front();
            }
            if let Some(task) = queue.lock().pop_front() {
                return Some(task);
            }
        }
    }

    /// Deliver an external worker's completed result (or error) to the waiting dispatcher.
    /// Returns `Ok(true)` if the task was active and received the response, `Ok(false)` if unknown/expired.
    pub fn complete_task(&self, result: ExternalTaskResult) -> CoreResult<bool> {
        if let Some((_, inflight)) = self.in_flight.remove(&result.task_id) {
            let _ = inflight.responder.send(result);
            return Ok(true);
        }
        Ok(false)
    }

    /// Convenience helper for an external worker to fail a task with an explicit error.
    pub fn fail_task(
        &self,
        task_id: impl Into<String>,
        service_name: impl Into<String>,
        error_type: ErrorType,
        message: impl Into<String>,
        recoverable: bool,
    ) -> CoreResult<bool> {
        self.complete_task(ExternalTaskResult {
            task_id: task_id.into(),
            service_name: service_name.into(),
            service_version: None,
            service_tool_version: None,
            classification: None,
            sections: Vec::new(),
            extracted: Vec::new(),
            supplementary: Vec::new(),
            drop_file: false,
            temp_submission_data: BTreeMap::new(),
            error: Some(ExternalTaskError {
                error_type,
                message: message.into(),
                recoverable,
            }),
        })
    }

    /// Cancel an active or queued task (e.g. on dispatcher timeout).
    pub fn cancel_task(&self, task_id: &str) {
        if let Some((_, inflight)) = self.in_flight.remove(task_id) {
            if let Some(queue) = self.queues.get(&inflight.service_name) {
                let mut q = queue.lock();
                q.retain(|t| t.task_id != task_id);
            }
        }
    }

    /// Total number of tasks currently queued or awaiting completion across all external services.
    pub fn queue_depth(&self) -> usize {
        self.in_flight.len()
    }

    /// Number of tasks currently waiting in the queue for a specific external service.
    pub fn service_queue_depth(&self, service_name: &str) -> usize {
        self.queues
            .get(service_name)
            .map(|q| q.lock().len())
            .unwrap_or(0)
    }
}

/// Central registry managing native Rust services, external worker manifests,
/// datastore synchronization, and execution statistics.
pub struct ServiceRegistry {
    native: DashMap<String, Arc<dyn GantryService>>,
    specs: DashMap<String, ServiceSpec>,
    external_queue: Arc<ExternalTaskQueue>,
    db: Arc<Datastore>,
}

impl ServiceRegistry {
    pub fn new(db: Arc<Datastore>) -> Self {
        Self {
            native: DashMap::new(),
            specs: DashMap::new(),
            external_queue: Arc::new(ExternalTaskQueue::new()),
            db,
        }
    }

    /// Register a custom native `GantryService` implementation in memory.
    pub fn register_native(&self, service: Arc<dyn GantryService>) {
        let spec = service.spec();
        let name = spec.name.clone();
        self.native.insert(name.clone(), service);
        self.specs.entry(name).or_insert(spec);
    }

    /// Synchronize all 7 built-in services, their heuristics, and default YARA signatures
    /// into `Datastore`, preserving any existing user overrides (`enabled`, `timeout`,
    /// `config`, `disable_cache`, `default_result_classification`, `stats`, parameter values,
    /// and signature status/edits).
    pub fn bootstrap(&self) -> CoreResult<()> {
        for svc in builtin_services() {
            let name = svc.spec().name.clone();
            self.native.entry(name).or_insert(svc);
        }

        // Sync every registered native service into Datastore without clobbering user overrides.
        let native_list: Vec<Arc<dyn GantryService>> =
            self.native.iter().map(|e| e.value().clone()).collect();

        for svc in native_list {
            let mut spec = svc.spec();
            if let Some(existing) = self.db.get_service(&spec.name)? {
                spec.enabled = existing.enabled;
                spec.timeout = existing.timeout;
                spec.config = existing.config;
                spec.disable_cache = existing.disable_cache;
                spec.default_result_classification = existing.default_result_classification;
                spec.stats = existing.stats;
                // Preserve user-customized submission_param values when parameter names match.
                for param in &mut spec.submission_params {
                    if let Some(prev) = existing
                        .submission_params
                        .iter()
                        .find(|p| p.name == param.name)
                    {
                        param.value = prev.value.clone();
                    }
                }
            }

            // Sync service heuristics, preserving existing stats and custom score overrides.
            for heur in &spec.heuristics {
                let mut merged = heur.clone();
                if let Some(existing_h) = self.db.get_heuristic(&heur.heur_id)? {
                    merged.stats = existing_h.stats;
                    merged.score = existing_h.score;
                    merged.max_score = existing_h.max_score;
                    if !existing_h.signature_score_map.is_empty() {
                        merged.signature_score_map = existing_h.signature_score_map;
                    }
                }
                self.db.put_heuristic(&merged)?;
            }

            self.db.put_service(&spec)?;
            self.specs.insert(spec.name.clone(), spec);
        }

        // Load any other persisted services (such as previously registered external services).
        for persisted in self.db.list_services()? {
            self.specs
                .entry(persisted.name.clone())
                .or_insert(persisted);
        }

        // Seed default built-in YARA signatures only if missing (preserve user edits/status).
        let mut seeded_sigs = 0usize;
        for sig in default_signatures() {
            if self.db.get_signature(&sig.id)?.is_none() {
                self.db.put_signature(&sig)?;
                seeded_sigs += 1;
            }
        }

        info!(
            services = self.specs.len(),
            native = self.native.len(),
            seeded_sigs,
            "Gantry service registry bootstrapped"
        );
        Ok(())
    }

    /// Register or update an external worker service (`is_external = true`).
    pub fn register_external(&self, mut spec: ServiceSpec) -> CoreResult<ServiceSpec> {
        if self.native.contains_key(&spec.name) {
            return Err(CoreError::InvalidInput(format!(
                "cannot register external worker using built-in native service name '{}'",
                spec.name
            )));
        }
        if !spec.accepts.is_empty() && regex::Regex::new(&spec.accepts).is_err() {
            return Err(CoreError::InvalidInput(format!(
                "invalid 'accepts' regex pattern: '{}'",
                spec.accepts
            )));
        }
        if let Some(ref rej) = spec.rejects {
            if !rej.is_empty() && regex::Regex::new(rej).is_err() {
                return Err(CoreError::InvalidInput(format!(
                    "invalid 'rejects' regex pattern: '{rej}'"
                )));
            }
        }
        spec.is_external = true;
        if let Some(existing) = self.db.get_service(&spec.name)? {
            spec.stats = existing.stats;
            if spec.config.is_empty() {
                spec.config = existing.config;
            }
        }
        for heur in &spec.heuristics {
            let mut merged = heur.clone();
            if merged.service_name.is_empty() {
                merged.service_name = spec.name.clone();
            }
            if let Some(existing_h) = self.db.get_heuristic(&merged.heur_id)? {
                merged.stats = existing_h.stats;
            }
            self.db.put_heuristic(&merged)?;
        }
        self.db.put_service(&spec)?;
        self.specs.insert(spec.name.clone(), spec.clone());
        debug!(service = %spec.name, version = %spec.version, "registered external service");
        Ok(spec)
    }

    /// Persist updated service configuration (e.g. from `PUT /api/v4/service/{name}/`).
    pub fn update_service_spec(&self, spec: ServiceSpec) -> CoreResult<()> {
        self.db.put_service(&spec)?;
        self.specs.insert(spec.name.clone(), spec);
        Ok(())
    }

    /// Look up a native in-process service implementation by name.
    pub fn get_native(&self, name: &str) -> Option<Arc<dyn GantryService>> {
        self.native.get(name).map(|e| e.value().clone())
    }

    /// Fetch the authoritative `ServiceSpec` by name (reading from datastore so API updates apply immediately).
    pub fn get_spec(&self, name: &str) -> CoreResult<Option<ServiceSpec>> {
        if let Some(spec) = self.db.get_service(name)? {
            self.specs.insert(spec.name.clone(), spec.clone());
            return Ok(Some(spec));
        }
        Ok(self.specs.get(name).map(|e| e.value().clone()))
    }

    /// List all services (refreshing from datastore so live toggle/config edits take effect).
    pub fn list_specs(&self) -> CoreResult<Vec<ServiceSpec>> {
        let db_specs = self.db.list_services()?;
        for spec in &db_specs {
            self.specs.insert(spec.name.clone(), spec.clone());
        }
        if !db_specs.is_empty() {
            return Ok(db_specs);
        }
        let mut fallback: Vec<ServiceSpec> = self.specs.iter().map(|e| e.value().clone()).collect();
        fallback.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(fallback)
    }

    /// Update runtime execution stats (`runs`, `errors`, `avg_ms`, `last_run`) for a service.
    pub fn record_run_stats(&self, service_name: &str, elapsed_ms: f64, is_error: bool) {
        let Ok(Some(mut spec)) = self.get_spec(service_name) else {
            return;
        };
        let prev_runs = spec.stats.runs;
        let new_runs = prev_runs.saturating_add(1);
        spec.stats.runs = new_runs;
        if is_error {
            spec.stats.errors = spec.stats.errors.saturating_add(1);
        }
        spec.stats.avg_ms = if prev_runs == 0 {
            elapsed_ms
        } else {
            ((spec.stats.avg_ms * prev_runs as f64) + elapsed_ms) / new_runs as f64
        };
        spec.stats.last_run = Some(Utc::now());

        let _ = self.db.put_service(&spec);
        self.specs.insert(spec.name.clone(), spec);
    }

    /// Access the external worker task queue.
    pub fn external_queue(&self) -> Arc<ExternalTaskQueue> {
        self.external_queue.clone()
    }
}
