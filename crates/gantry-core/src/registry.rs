use std::collections::{BTreeMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use dashmap::DashMap;
use gantry_markings::ClassificationEngine;
use gantry_models::{ErrorType, ExtractedFile, ResultSection, ServiceSpec};
use gantry_services::{
    builtin_services, default_signatures, superseded_builtin_signature_bodies, GantryService,
};
use gantry_store::Datastore;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::sync::{oneshot, Notify};
use tracing::{debug, info};
use uuid::Uuid;

use crate::error::{CoreError, CoreResult};

const MIN_EXTERNAL_TIMEOUT_SECS: u64 = 5;
const MAX_EXTERNAL_TIMEOUT_SECS: u64 = 300;
const MAX_EXTERNAL_SECTIONS: usize = 256;
const MAX_EXTERNAL_SECTION_DEPTH: usize = 16;
const MAX_EXTERNAL_FILES: usize = 256;
const REDACTED_CONFIG_VALUE: &str = "[REDACTED]";

fn active_classification_engine() -> ClassificationEngine {
    if let Ok(preset) = std::env::var("GANTRY_CLASSIFICATION_PRESET") {
        let trimmed = preset.trim();
        if !trimmed.is_empty() {
            if let Some(cfg) = gantry_markings::config_from_preset(trimmed) {
                if let Ok(engine) = ClassificationEngine::new(cfg) {
                    return engine;
                }
            }
        }
    }
    ClassificationEngine::default()
}

fn validate_and_normalize_sections(
    sections: &mut [ResultSection],
    depth: usize,
    total_count: &mut usize,
    engine: &ClassificationEngine,
) -> CoreResult<()> {
    if depth > MAX_EXTERNAL_SECTION_DEPTH {
        return Err(CoreError::InvalidInput(format!(
            "external task result section nesting exceeds maximum depth of {MAX_EXTERNAL_SECTION_DEPTH}"
        )));
    }
    for sec in sections.iter_mut() {
        *total_count = total_count.saturating_add(1);
        if *total_count > MAX_EXTERNAL_SECTIONS {
            return Err(CoreError::InvalidInput(format!(
                "external task result exceeds maximum section count of {MAX_EXTERNAL_SECTIONS}"
            )));
        }
        let trimmed_cls = sec.classification.trim();
        if !trimmed_cls.is_empty() {
            sec.classification =
                engine
                    .normalize_classification(trimmed_cls, true)
                    .map_err(|e| {
                        CoreError::InvalidInput(format!(
                            "invalid section classification '{trimmed_cls}': {e}"
                        ))
                    })?;
        }
        if !sec.subsections.is_empty() {
            validate_and_normalize_sections(&mut sec.subsections, depth + 1, total_count, engine)?;
        }
    }
    Ok(())
}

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
    db: Option<Arc<Datastore>>,
    specs: Option<Arc<DashMap<String, ServiceSpec>>>,
}

impl ExternalTaskQueue {
    pub fn new() -> Self {
        Self::default()
    }

    fn with_registry(db: Arc<Datastore>, specs: Arc<DashMap<String, ServiceSpec>>) -> Self {
        Self {
            queues: DashMap::new(),
            notifiers: DashMap::new(),
            in_flight: DashMap::new(),
            db: Some(db),
            specs: Some(specs),
        }
    }

    /// Verify that `service_name` is a registered, enabled external service when backed by
    /// `ServiceRegistry`. Prevents unregistered polling from allocating unbounded `DashMap`
    /// entries and prevents disabled external services from polling or completing tasks.
    fn is_external_service_enabled(&self, service_name: &str) -> bool {
        let trimmed = service_name.trim();
        if trimmed.is_empty() {
            return false;
        }
        if let Some(ref db) = self.db {
            if let Ok(Some(spec)) = db.get_service(trimmed) {
                return spec.is_external && spec.enabled;
            }
            if let Some(ref specs) = self.specs {
                if let Some(spec) = specs.get(trimmed) {
                    return spec.is_external && spec.enabled;
                }
            }
            return false;
        }
        if let Some(ref specs) = self.specs {
            return specs
                .get(trimmed)
                .is_some_and(|s| s.is_external && s.enabled);
        }
        true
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

        if !self.is_external_service_enabled(&service_name) {
            drop(tx);
            return (task_id, rx);
        }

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
    /// Rejects unregistered or disabled service names immediately without inserting `DashMap` state.
    pub async fn poll_task(
        &self,
        service_name: &str,
        wait_timeout: Duration,
    ) -> Option<ExternalTask> {
        if !self.is_external_service_enabled(service_name) {
            return None;
        }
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
            if !self.is_external_service_enabled(service_name) {
                return None;
            }
            // Double-check after registering notification to avoid missed wakeups.
            if let Some(task) = queue.lock().pop_front() {
                return Some(task);
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return None;
            }
            if tokio::time::timeout(remaining, notified).await.is_err() {
                if !self.is_external_service_enabled(service_name) {
                    return None;
                }
                return queue.lock().pop_front();
            }
            if !self.is_external_service_enabled(service_name) {
                return None;
            }
            if let Some(task) = queue.lock().pop_front() {
                return Some(task);
            }
        }
    }

    /// Deliver an external worker's completed result (or error) to the waiting dispatcher.
    /// Validates `service_name`, service enabled state, classification markings, and section bounds
    /// before delivering (`X-e89d7ccb87`, `X-4d94360abf`).
    /// Returns `Ok(true)` if the task was active and received the response, `Ok(false)` if unknown/expired.
    pub fn complete_task(&self, mut result: ExternalTaskResult) -> CoreResult<bool> {
        let expected_service = {
            let Some(inflight_ref) = self.in_flight.get(&result.task_id) else {
                return Ok(false);
            };
            inflight_ref.service_name.clone()
        };

        if result.service_name.trim() != expected_service {
            return Err(CoreError::InvalidInput(format!(
                "task '{}' belongs to service '{}', not '{}'",
                result.task_id, expected_service, result.service_name
            )));
        }

        if !self.is_external_service_enabled(&expected_service) {
            self.cancel_task(&result.task_id);
            return Err(CoreError::InvalidInput(format!(
                "external service '{}' is disabled or unregistered",
                expected_service
            )));
        }

        if result.extracted.len() > MAX_EXTERNAL_FILES
            || result.supplementary.len() > MAX_EXTERNAL_FILES
        {
            return Err(CoreError::InvalidInput(format!(
                "external task result exceeds maximum extracted/supplementary file count ({MAX_EXTERNAL_FILES})"
            )));
        }

        let engine = active_classification_engine();
        if let Some(ref cls) = result.classification {
            let trimmed = cls.trim();
            if !trimmed.is_empty() {
                let normalized = engine
                    .normalize_classification(trimmed, true)
                    .map_err(|e| {
                        CoreError::InvalidInput(format!(
                            "invalid external task classification '{trimmed}': {e}"
                        ))
                    })?;
                result.classification = Some(normalized);
            } else {
                result.classification = None;
            }
        }

        let mut total_sections = 0usize;
        validate_and_normalize_sections(&mut result.sections, 0, &mut total_sections, &engine)?;
        result.service_name = expected_service;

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

    /// Cancel and drain all queued and in-flight tasks for `service_name` (called when an
    /// administrator disables an external service via `update_service_spec`, `X-4d94360abf`).
    pub fn drain_service(&self, service_name: &str) {
        if let Some((_, queue)) = self.queues.remove(service_name) {
            queue.lock().clear();
        }
        let to_cancel: Vec<String> = self
            .in_flight
            .iter()
            .filter(|e| e.value().service_name == service_name)
            .map(|e| e.key().clone())
            .collect();
        for task_id in to_cancel {
            // Dropping `responder` unblocks any awaiting Dispatcher stage immediately.
            let _ = self.in_flight.remove(&task_id);
        }
        if let Some((_, notify)) = self.notifiers.remove(service_name) {
            notify.notify_waiters();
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
    specs: Arc<DashMap<String, ServiceSpec>>,
    external_queue: Arc<ExternalTaskQueue>,
    db: Arc<Datastore>,
}

impl ServiceRegistry {
    pub fn new(db: Arc<Datastore>) -> Self {
        let specs = Arc::new(DashMap::new());
        let external_queue = Arc::new(ExternalTaskQueue::with_registry(
            Arc::clone(&db),
            Arc::clone(&specs),
        ));
        Self {
            native: DashMap::new(),
            specs,
            external_queue,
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
    /// into `Datastore`, preserving any existing user overrides (`enabled`, `timeout`, `accepts`,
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
                spec.keep_customized(&existing);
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
        // A stored built-in whose rule body still matches a superseded shipped version is
        // upgraded in place (status/order/classification kept); user-edited bodies are untouched.
        let mut seeded_sigs = 0usize;
        let mut upgraded_sigs = 0usize;
        let superseded = superseded_builtin_signature_bodies();
        for sig in default_signatures() {
            match self.db.get_signature(&sig.id)? {
                None => {
                    self.db.put_signature(&sig)?;
                    seeded_sigs += 1;
                }
                Some(mut stored) => {
                    let is_stale = superseded
                        .iter()
                        .any(|(id, old)| *id == sig.id && stored.data.trim() == old.trim());
                    if is_stale && stored.data != sig.data {
                        stored.data = sig.data.clone();
                        stored.last_modified = Utc::now();
                        self.db.put_signature(&stored)?;
                        upgraded_sigs += 1;
                    }
                }
            }
        }

        info!(
            services = self.specs.len(),
            native = self.native.len(),
            seeded_sigs,
            upgraded_sigs,
            "Gantry service registry bootstrapped"
        );
        Ok(())
    }

    /// Register or update an external worker service (`is_external = true`).
    ///
    /// Security invariants enforced:
    /// - Rejects case-insensitive collisions with built-in native services (`X-87f37d3fb5`)
    ///   and casing-shadow collisions with existing services.
    /// - Clamps `timeout` to `5..=300` seconds and normalizes `default_result_classification` (`X-e89d7ccb87`).
    /// - Preserves admin-configured policy fields (`enabled`, `default_result_classification`, `stage`,
    ///   `accepts`, `rejects`, `timeout`, `disable_cache`, `config`, `stats`, parameter values) when
    ///   updating an existing service, and redacts `config` values in the returned spec (`X-4d94360abf`).
    /// - Prevents overwriting heuristics owned by native or other services (`F-41cd9a260a`).
    pub fn register_external(&self, mut spec: ServiceSpec) -> CoreResult<ServiceSpec> {
        spec.name = spec.name.trim().to_string();
        if spec.name.is_empty()
            || spec.name.len() > 128
            || spec.name.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(CoreError::InvalidInput(
                "external service name must be non-empty, <= 128 bytes, and contain no control characters"
                    .to_string(),
            ));
        }

        // X-87f37d3fb5: Reject case-insensitive native service name collisions.
        if self
            .native
            .iter()
            .any(|entry| entry.key().eq_ignore_ascii_case(&spec.name))
        {
            return Err(CoreError::InvalidInput(format!(
                "cannot register external worker using built-in native service name '{}'",
                spec.name
            )));
        }

        // Prevent case-insensitive shadowing of another existing service with different casing.
        for persisted in self.db.list_services()? {
            if persisted.name != spec.name && persisted.name.eq_ignore_ascii_case(&spec.name) {
                return Err(CoreError::InvalidInput(format!(
                    "external service name '{}' conflicts case-insensitively with existing service '{}'",
                    spec.name, persisted.name
                )));
            }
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

        let engine = active_classification_engine();
        spec.timeout = spec
            .timeout
            .clamp(MIN_EXTERNAL_TIMEOUT_SECS, MAX_EXTERNAL_TIMEOUT_SECS);
        let raw_cls = spec.default_result_classification.trim();
        spec.default_result_classification = if raw_cls.is_empty() {
            engine.unrestricted().to_string()
        } else {
            engine
                .normalize_classification(raw_cls, true)
                .map_err(|e| {
                    CoreError::InvalidInput(format!(
                        "invalid default_result_classification '{raw_cls}': {e}"
                    ))
                })?
        };
        spec.is_external = true;

        // X-4d94360abf: Preserve all admin-controlled policy fields on existing services.
        if let Some(existing) = self.db.get_service(&spec.name)? {
            spec.enabled = existing.enabled;
            spec.default_result_classification = existing.default_result_classification;
            spec.stage = existing.stage;
            spec.accepts = existing.accepts;
            spec.rejects = existing.rejects;
            spec.timeout = existing
                .timeout
                .clamp(MIN_EXTERNAL_TIMEOUT_SECS, MAX_EXTERNAL_TIMEOUT_SECS);
            spec.disable_cache = existing.disable_cache;
            spec.config = existing.config;
            spec.stats = existing.stats;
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

        // F-41cd9a260a: Protect native and other-service heuristics from overwrite and bind all
        // heuristics unconditionally to `spec.name`.
        let native_heur_ids: HashSet<String> = self
            .native
            .iter()
            .flat_map(|entry| {
                entry
                    .value()
                    .spec()
                    .heuristics
                    .into_iter()
                    .map(|h| h.heur_id)
            })
            .collect();

        for heur in &spec.heuristics {
            let heur_id = heur.heur_id.trim();
            if heur_id.is_empty() {
                return Err(CoreError::InvalidInput(
                    "external service heuristic must include a non-empty 'heur_id'".to_string(),
                ));
            }
            if native_heur_ids
                .iter()
                .any(|native_id| native_id.eq_ignore_ascii_case(heur_id))
            {
                return Err(CoreError::InvalidInput(format!(
                    "cannot overwrite built-in native heuristic '{heur_id}'"
                )));
            }
            let mut merged = heur.clone();
            merged.heur_id = heur_id.to_string();
            merged.service_name = spec.name.clone();
            if let Some(existing_h) = self.db.get_heuristic(&merged.heur_id)? {
                let owned_by_native = self
                    .native
                    .iter()
                    .any(|e| e.key().eq_ignore_ascii_case(&existing_h.service_name));
                if owned_by_native || !existing_h.service_name.eq_ignore_ascii_case(&spec.name) {
                    return Err(CoreError::InvalidInput(format!(
                        "cannot overwrite heuristic '{}' owned by service '{}'",
                        merged.heur_id, existing_h.service_name
                    )));
                }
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
        self.specs.insert(spec.name.clone(), spec.clone());
        debug!(service = %spec.name, version = %spec.version, "registered external service");

        // X-4d94360abf: Never return unredacted admin `config` secrets in registration responses.
        let mut response_spec = spec;
        for val in response_spec.config.values_mut() {
            *val = serde_json::Value::String(REDACTED_CONFIG_VALUE.to_string());
        }
        Ok(response_spec)
    }

    /// Persist updated service configuration (e.g. from `PUT /api/v4/service/{name}/`).
    /// When a service is disabled, immediately cancels and drains any queued/in-flight external tasks.
    pub fn update_service_spec(&self, mut spec: ServiceSpec) -> CoreResult<()> {
        if let Some(native) = self.get_native(&spec.name) {
            spec.customized = spec.changed_from(&native.spec());
        }
        let disabled = !spec.enabled;
        let name = spec.name.clone();
        self.db.put_service(&spec)?;
        self.specs.insert(name.clone(), spec);
        if disabled {
            self.external_queue.drain_service(&name);
        }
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

    /// Atomically update runtime execution stats (`runs`, `errors`, `avg_ms`, `last_run`) for a
    /// service inside an IMMEDIATE SQLite transaction without clobbering concurrent admin edits
    /// (`X-fee465e826`).
    pub fn record_run_stats(&self, service_name: &str, elapsed_ms: f64, is_error: bool) {
        let errors_delta = if is_error { 1u64 } else { 0u64 };
        let total_ms_delta = if elapsed_ms.is_finite() && elapsed_ms > 0.0 {
            elapsed_ms.round() as u64
        } else {
            0u64
        };
        if let Ok(true) =
            self.db
                .update_service_stats_atomic(service_name, 1, errors_delta, total_ms_delta)
        {
            if let Ok(Some(fresh)) = self.db.get_service(service_name) {
                self.specs.insert(fresh.name.clone(), fresh);
            }
        }
    }

    /// Access the external worker task queue.
    pub fn external_queue(&self) -> Arc<ExternalTaskQueue> {
        self.external_queue.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gantry_models::{Heuristic, ServiceStage};

    fn make_ext_spec(name: &str) -> ServiceSpec {
        ServiceSpec {
            name: name.to_string(),
            version: "1.0.0".to_string(),
            description: "Test external worker".to_string(),
            category: "External".to_string(),
            stage: ServiceStage::Secondary,
            enabled: true,
            is_external: true,
            accepts: ".*".to_string(),
            rejects: None,
            timeout: 30,
            disable_cache: false,
            default_result_classification: "TLP:CLEAR".to_string(),
            submission_params: Vec::new(),
            config: BTreeMap::new(),
            heuristics: Vec::new(),
            stats: Default::default(),
            customized: Vec::new(),
        }
    }

    #[tokio::test]
    async fn registry_protects_native_names_heuristics_admin_fields_and_queue_bounds() {
        let db = Arc::new(Datastore::in_memory().unwrap());
        let reg = ServiceRegistry::new(Arc::clone(&db));
        reg.bootstrap().unwrap();

        // X-87f37d3fb5: case-insensitive native name collision rejected
        assert!(reg.register_external(make_ext_spec("yarascanner")).is_err());
        assert!(reg.register_external(make_ext_spec("YARASCANNER")).is_err());

        // F-41cd9a260a: overwriting native heuristic rejected
        let mut bad_heur_spec = make_ext_spec("ExtWorkerA");
        let native_heur_id = reg.get_spec("YaraScanner").unwrap().unwrap().heuristics[0]
            .heur_id
            .clone();
        bad_heur_spec.heuristics.push(Heuristic {
            heur_id: native_heur_id,
            name: "Tampered".to_string(),
            service_name: "ExtWorkerA".to_string(),
            description: String::new(),
            score: 0,
            max_score: Some(0),
            filetype: ".*".to_string(),
            classification: "TLP:CLEAR".to_string(),
            attack_id: Vec::new(),
            signature_score_map: BTreeMap::new(),
            stats: Default::default(),
        });
        assert!(reg.register_external(bad_heur_spec).is_err());

        // X-e89d7ccb87: timeout clamped to 5..=300
        let mut ext = make_ext_spec("ExtWorkerB");
        ext.timeout = u64::MAX;
        let registered = reg.register_external(ext).unwrap();
        assert_eq!(registered.timeout, MAX_EXTERNAL_TIMEOUT_SECS);

        // X-4d94360abf: admin sets enabled=false, secret config, classification; re-registration
        // preserves admin overrides and redacts config in response
        let mut admin_edit = reg.get_spec("ExtWorkerB").unwrap().unwrap();
        admin_edit.enabled = false;
        admin_edit.default_result_classification = "TLP:RED".to_string();
        admin_edit.stage = ServiceStage::Post;
        admin_edit
            .config
            .insert("api_secret".to_string(), serde_json::json!("super-secret"));
        reg.update_service_spec(admin_edit).unwrap();

        let mut re_reg = make_ext_spec("ExtWorkerB");
        re_reg.enabled = true;
        re_reg.stage = ServiceStage::Filter;
        re_reg.default_result_classification = "TLP:CLEAR".to_string();
        let re_resp = reg.register_external(re_reg).unwrap();
        assert!(!re_resp.enabled);
        assert_eq!(re_resp.stage, ServiceStage::Post);
        assert_eq!(re_resp.default_result_classification, "TLP:RED");
        assert_eq!(
            re_resp.config.get("api_secret"),
            Some(&serde_json::json!(REDACTED_CONFIG_VALUE))
        );
        // Persisted secret remains intact in datastore
        let persisted = reg.get_spec("ExtWorkerB").unwrap().unwrap();
        assert_eq!(
            persisted.config.get("api_secret"),
            Some(&serde_json::json!("super-secret"))
        );

        // Unregistered service poll does not allocate DashMap entry
        let q = reg.external_queue();
        assert!(q
            .poll_task("NonExistentSvc", Duration::from_millis(1))
            .await
            .is_none());
        assert_eq!(q.queues.len(), 0);
        // Disabled service poll returns None
        assert!(q
            .poll_task("ExtWorkerB", Duration::from_millis(1))
            .await
            .is_none());
    }

    #[test]
    fn bootstrap_upgrades_stale_builtin_signature_but_keeps_user_edits() {
        use gantry_models::SignatureStatus;
        let (sig_id, old_body) = superseded_builtin_signature_bodies()[0];
        let current = default_signatures()
            .into_iter()
            .find(|s| s.id == sig_id)
            .unwrap();

        // 1. Stored copy is the old shipped body (disabled by admin): body upgraded,
        //    admin-controlled status preserved.
        let db = Arc::new(Datastore::in_memory().unwrap());
        let mut stale = current.clone();
        stale.data = old_body.trim().to_string();
        stale.status = SignatureStatus::Disabled;
        db.put_signature(&stale).unwrap();
        ServiceRegistry::new(Arc::clone(&db)).bootstrap().unwrap();
        let got = db.get_signature(sig_id).unwrap().unwrap();
        assert_eq!(got.data, current.data);
        assert_eq!(got.status, SignatureStatus::Disabled);

        // 2. User-edited body is never overwritten.
        let db2 = Arc::new(Datastore::in_memory().unwrap());
        let mut edited = current.clone();
        edited.data = format!("{}\n// local tweak", old_body.trim());
        db2.put_signature(&edited).unwrap();
        ServiceRegistry::new(Arc::clone(&db2)).bootstrap().unwrap();
        assert_eq!(
            db2.get_signature(sig_id).unwrap().unwrap().data,
            edited.data
        );
    }
}
