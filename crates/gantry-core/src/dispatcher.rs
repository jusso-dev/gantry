use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use futures::future::join_all;
use futures::FutureExt;
use gantry_identify::identify_bytes_with_name;
use gantry_markings::ClassificationEngine;
use gantry_models::{
    error_cache_key, hash_params, lookup_attack, result_cache_key, AnalysisError, AnalysisResult,
    BodyFormat, ErrorType, ExtractedFile, FileInfo, FileTreeNode, LiveEvent, OntologyFile,
    OntologyHeuristic, OntologyNetwork, OntologyRecord, OntologyResults, OntologyService,
    OntologySubmission, ResultSection, SectionHeuristic, ServiceSpec, ServiceStage, Signature,
    Submission, SubmissionEvent, SubmissionFull, SubmissionParams, SubmissionState,
    SubmissionSummary, SummaryAttack, SummaryHeuristic, SummaryTag, Verdict, MOST_EXTRACTED,
};
use gantry_services::{
    ExtractedArtifact, ListLookup, ListMatch, ServiceRequest, SignatureProvider,
    StaticSignatureProvider,
};
use gantry_store::{redact_analysis_result, BlobStore, Storage, SubmissionFileEdge};
use regex::Regex;
use tokio::sync::Semaphore;
use tracing::{debug, warn};
use uuid::Uuid;

use crate::adapters::{ScopedListLookup, StoreListLookup, StoreSignatureProvider};
use crate::alerter::Alerter;
use crate::config::EngineConfig;
use crate::error::{CoreError, CoreResult};
use crate::registry::{ExternalTask, ServiceRegistry};

/// Maximum total in-memory bytes cached in `prefetched_blobs` during a single dispatch.
const MAX_PREFETCHED_BLOBS_BYTES: usize = 64 * 1024 * 1024;
/// Maximum TTL in days accepted by `compute_expiry_ts` (10 years; prevents DateTime overflow).
const MAX_TTL_DAYS: u32 = 3650;

/// Multi-stage Assemblyline-compatible DAG dispatcher, result post-processor,
/// and hydrated submission view builder (`SubmissionFull`, `FileTreeNode`, `SubmissionSummary`).
#[derive(Clone)]
pub struct Dispatcher {
    storage: Storage,
    config: EngineConfig,
    registry: Arc<ServiceRegistry>,
    lists: Arc<StoreListLookup>,
    signatures: Arc<StoreSignatureProvider>,
    alerter: Alerter,
}

/// Complete in-memory output of an ephemeral (`PersistMode::Never` or pre-verdict
/// `PersistMode::MaliciousOnly`) dispatch that has NOT been written to SQLite or filestore.
pub(crate) struct EphemeralDispatchResult {
    pub submission: Submission,
    pub files: BTreeMap<String, FileInfo>,
    pub file_blobs: HashMap<String, Arc<Vec<u8>>>,
    pub results: BTreeMap<String, AnalysisResult>,
    pub errors: BTreeMap<String, AnalysisError>,
    pub edges: Vec<SubmissionFileEdge>,
    pub ontologies: Vec<(String, OntologyRecord)>,
}

enum DispatchBackend {
    Persistent {
        cancel_flag: Option<Arc<AtomicBool>>,
    },
    Ephemeral {
        cancel_flag: Arc<AtomicBool>,
        files: BTreeMap<String, FileInfo>,
        blobs: HashMap<String, Arc<Vec<u8>>>,
        results: BTreeMap<String, AnalysisResult>,
        errors: BTreeMap<String, AnalysisError>,
        edges: Vec<SubmissionFileEdge>,
        ontologies: Vec<(String, OntologyRecord)>,
    },
}

impl DispatchBackend {
    fn is_ephemeral(&self) -> bool {
        matches!(self, Self::Ephemeral { .. })
    }

    fn is_cancelled(&self) -> bool {
        match self {
            Self::Persistent { cancel_flag } => cancel_flag
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::Acquire)),
            Self::Ephemeral { cancel_flag, .. } => cancel_flag.load(Ordering::Acquire),
        }
    }

    fn cancel_flag_arc(&self) -> Option<Arc<AtomicBool>> {
        match self {
            Self::Persistent { cancel_flag } => cancel_flag.clone(),
            Self::Ephemeral { cancel_flag, .. } => Some(cancel_flag.clone()),
        }
    }
}

struct WorkItem {
    sha256: String,
    file_name: String,
    depth: u32,
    ancestors: HashSet<String>,
    temp_data: Arc<BTreeMap<String, serde_json::Value>>,
}

struct ExecutedServiceData {
    spec: ServiceSpec,
    params_hash: String,
    tool_version: Option<String>,
    list_gen: String,
    cache_key_blocked: bool,
    classification_override: Option<String>,
    sections: Vec<ResultSection>,
    native_extracted: Vec<ExtractedArtifact>,
    external_extracted: Vec<ExtractedFile>,
    external_supplementary: Vec<ExtractedFile>,
    drop_file: bool,
    temp_data_updates: BTreeMap<String, serde_json::Value>,
}

#[allow(clippy::large_enum_variant)]
enum StageExecOutcome {
    CacheHit(AnalysisResult),
    Executed(ExecutedServiceData),
    Failed(AnalysisError),
    Cancelled,
}

/// What the content of a file says about it, without when, how often, or as what it was submitted
/// before.
fn own_copy(file: FileInfo, classification: &str, submission: &Submission) -> FileInfo {
    FileInfo {
        classification: classification.to_string(),
        expiry_ts: submission.expiry_ts,
        seen_first: submission.times.submitted,
        seen_last: submission.times.submitted,
        seen_count: 1,
        labels: Vec::new(),
        uri_info: None,
        ..file
    }
}

struct ChildEdgeGroup {
    sha256: String,
    names: Vec<String>,
    is_supplementary: bool,
}

impl Dispatcher {
    pub fn new(
        storage: Storage,
        config: EngineConfig,
        registry: Arc<ServiceRegistry>,
        lists: Arc<StoreListLookup>,
        signatures: Arc<StoreSignatureProvider>,
    ) -> Self {
        let alerter = Alerter::new(storage.clone(), config.clone());
        Self {
            storage,
            config,
            registry,
            lists,
            signatures,
            alerter,
        }
    }

    /// Execute the full multi-stage recursive pipeline for `submission`, persist results,
    /// errors, ontologies, file tree edges, finalized submission, trigger alerts/workflows,
    /// and emit all `SubmissionEvent` / `LiveEvent` notifications.
    pub async fn dispatch_submission(&self, submission: Submission) -> CoreResult<Submission> {
        self.dispatch_submission_with_cancel(submission, HashMap::new(), None)
            .await
    }

    /// Execute the full multi-stage recursive pipeline for `submission` with optional
    /// in-memory `prefetched_blobs`.
    pub async fn dispatch_submission_with_blobs(
        &self,
        submission: Submission,
        prefetched_blobs: HashMap<String, Arc<Vec<u8>>>,
    ) -> CoreResult<Submission> {
        self.dispatch_submission_with_cancel(submission, prefetched_blobs, None)
            .await
    }

    /// Execute the persistent pipeline with an optional cancellation flag checked throughout
    /// dispatch so deleted/cancelled in-flight submissions abort cleanly without resurrecting rows.
    pub(crate) async fn dispatch_submission_with_cancel(
        &self,
        submission: Submission,
        prefetched_blobs: HashMap<String, Arc<Vec<u8>>>,
        cancel_flag: Option<Arc<AtomicBool>>,
    ) -> CoreResult<Submission> {
        let mut backend = DispatchBackend::Persistent { cancel_flag };
        self.dispatch_internal(submission, prefetched_blobs, None, &mut backend)
            .await
    }

    /// Execute the full multi-stage pipeline completely in-memory without writing to SQLite
    /// (`submissions`, `files`, `results`, `errors`, `ontologies`, `alerts`), `filestore`,
    /// or `EventHub`. Used for `PersistMode::Never` and pre-verdict `PersistMode::MaliciousOnly`
    /// ingress/transfer/gatekeeper scans.
    pub(crate) async fn dispatch_ephemeral(
        &self,
        submission: Submission,
        root_files: HashMap<String, (FileInfo, Arc<Vec<u8>>)>,
        submitter_c12n_override: Option<String>,
        cancel_flag: Arc<AtomicBool>,
    ) -> CoreResult<EphemeralDispatchResult> {
        let mut files = BTreeMap::new();
        let mut blobs = HashMap::new();
        let mut edges = Vec::new();
        for (sha, (info, data)) in root_files {
            let lower = sha.to_ascii_lowercase();
            files.insert(lower.clone(), info);
            blobs.insert(lower, data);
        }
        for root in &submission.files {
            edges.push(SubmissionFileEdge {
                sid: submission.sid.clone(),
                sha256: root.sha256.to_ascii_lowercase(),
                parent_sha256: None,
                name: root.name.clone(),
                depth: 0,
                is_supplementary: false,
                result_keys: Vec::new(),
            });
        }
        let mut backend = DispatchBackend::Ephemeral {
            cancel_flag,
            files,
            blobs,
            results: BTreeMap::new(),
            errors: BTreeMap::new(),
            edges,
            ontologies: Vec::new(),
        };
        let completed = self
            .dispatch_internal(
                submission,
                HashMap::new(),
                submitter_c12n_override,
                &mut backend,
            )
            .await?;

        match backend {
            DispatchBackend::Ephemeral {
                files,
                blobs,
                results,
                errors,
                edges,
                ontologies,
                ..
            } => Ok(EphemeralDispatchResult {
                submission: completed,
                files,
                file_blobs: blobs,
                results,
                errors,
                edges,
                ontologies,
            }),
            DispatchBackend::Persistent { .. } => unreachable!(),
        }
    }

    /// Persist a completed `EphemeralDispatchResult` (e.g. a `PersistMode::MaliciousOnly`
    /// ingress scan whose score met `alert_threshold`) to `filestore`, SQLite, `Alerter`,
    /// and `EventHub`. Returns `Ok(true)` if an alert was created/persisted.
    pub(crate) async fn persist_ephemeral_result(
        &self,
        ephemeral: &EphemeralDispatchResult,
    ) -> CoreResult<bool> {
        for (sha, data) in &ephemeral.file_blobs {
            if let Err(err) = self.storage.filestore.put(sha, data).await {
                warn!(error = %err, sha256 = %sha, "failed to persist ingress blob to filestore");
            }
        }
        for info in ephemeral.files.values() {
            let _ = self
                .storage
                .db
                .save_or_freshen_file(info, Some(&self.storage.markings));
        }

        self.storage.db.put_submission(&ephemeral.submission)?;

        for edge in &ephemeral.edges {
            let _ = self.storage.db.upsert_submission_file_edge(edge);
        }

        let now = Utc::now();
        for res in ephemeral.results.values() {
            if let Err(err) = self.storage.db.put_result(res) {
                warn!(error = %err, key = %res.key, "failed to persist ingress analysis result");
            }
            self.update_heuristic_stats(&res.classification, &res.sections, now);
        }
        for err_doc in ephemeral.errors.values() {
            let _ = self.storage.db.put_error(err_doc);
        }
        for (ont_key, ontology) in &ephemeral.ontologies {
            if let Err(err) = self.storage.db.put_ontology(ont_key, ontology) {
                warn!(error = %err, key = %ont_key, "failed to persist ingress ontology record");
            }
        }

        let mut alert_created = false;
        if ephemeral.submission.params.generate_alert
            || ephemeral.submission.max_score >= self.config.alert_threshold
        {
            match self
                .alerter
                .create_alert_from_submission(&ephemeral.submission)
            {
                Ok(_) => {
                    alert_created = true;
                }
                Err(err) => {
                    warn!(
                        sid = %ephemeral.submission.sid,
                        error = %err,
                        "failed to generate alert for persisted ingress submission"
                    );
                }
            }
        }

        self.storage
            .events
            .publish_live(LiveEvent::SubmissionCreated(Box::new(
                ephemeral.submission.clone(),
            )));
        self.storage
            .events
            .publish_live(LiveEvent::SubmissionCompleted(Box::new(
                ephemeral.submission.clone(),
            )));

        Ok(alert_created)
    }

    async fn dispatch_internal(
        &self,
        mut submission: Submission,
        mut prefetched_blobs: HashMap<String, Arc<Vec<u8>>>,
        submitter_c12n_override: Option<String>,
        backend: &mut DispatchBackend,
    ) -> CoreResult<Submission> {
        let sid = submission.sid.clone();
        let is_ephemeral = backend.is_ephemeral();
        let max_depth = if submission.params.max_depth == 0 {
            self.config.default_max_extraction_depth
        } else {
            submission.params.max_depth.min(10)
        };
        let max_extracted = if submission.params.max_extracted == 0 {
            self.config.default_max_extracted
        } else {
            submission.params.max_extracted.min(MOST_EXTRACTED)
        };
        let max_supplementary = submission.params.max_supplementary.min(500);
        let max_total_extracted_bytes = self
            .config
            .max_file_size
            .saturating_mul(2)
            .max(256 * 1024 * 1024);

        let mut init_td: BTreeMap<String, serde_json::Value> = submission
            .params
            .initial_data
            .as_deref()
            .and_then(|raw| serde_json::from_str::<BTreeMap<String, serde_json::Value>>(raw).ok())
            .unwrap_or_default();
        if !submission.params.file_passwords.is_empty() {
            let mut merged_pw: Vec<serde_json::Value> = init_td
                .get("passwords")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            for pw in &submission.params.file_passwords {
                let trimmed = pw.trim();
                if !trimmed.is_empty()
                    && trimmed.len() <= 256
                    && merged_pw.len() < 8
                    && !merged_pw.iter().any(|v| v.as_str() == Some(trimmed))
                {
                    merged_pw.push(serde_json::Value::String(trimmed.to_string()));
                }
            }
            if !merged_pw.is_empty() {
                init_td.insert("passwords".to_string(), serde_json::Value::Array(merged_pw));
            }
        }
        let initial_temp_data: Arc<BTreeMap<String, serde_json::Value>> = Arc::new(init_td);

        let submitter_c12n = submitter_c12n_override
            .unwrap_or_else(|| self.resolve_submitter_classification(&submission));

        let mut effective_sub_c12n = if submission.classification.trim().is_empty() {
            self.storage.markings.unrestricted().to_string()
        } else {
            submission.classification.clone()
        };

        let mut analyzed_files: HashSet<String> = HashSet::new();
        let mut all_file_shas: HashSet<String> = HashSet::new();
        let mut total_extracted: u32 = 0;
        let mut total_supplementary: u32 = 0;
        let mut total_extracted_bytes: u64 = 0;
        let mut prefetched_bytes: usize = prefetched_blobs.values().map(|b| b.len()).sum();
        let mut result_keys: Vec<String> = Vec::new();
        let mut result_keys_set: HashSet<String> = HashSet::new();
        let mut error_keys: Vec<String> = Vec::new();
        let mut error_keys_set: HashSet<String> = HashSet::new();
        let mut per_file_scores: BTreeMap<String, i32> = BTreeMap::new();
        let mut work_queue: VecDeque<WorkItem> = VecDeque::new();
        // Files whose content came with this submission, and what they are marked here. Somebody
        // may have submitted the same content with a higher marking, which this submitter must not
        // learn about, but their own copy still has to be scanned.
        let mut own_files: HashMap<String, String> = HashMap::new();

        // Deduplicate root files by lowercase SHA-256 before queuing.
        let mut seen_roots: HashSet<String> = HashSet::new();
        for root in &submission.files {
            let sha = root.sha256.to_ascii_lowercase();
            if !is_valid_sha256(&sha) || !seen_roots.insert(sha.clone()) {
                continue;
            }
            all_file_shas.insert(sha.clone());
            own_files.insert(sha.clone(), effective_sub_c12n.clone());
            let mut ancestors = HashSet::new();
            ancestors.insert(sha.clone());
            work_queue.push_back(WorkItem {
                sha256: sha,
                file_name: root.name.clone(),
                depth: 0,
                ancestors,
                temp_data: Arc::clone(&initial_temp_data),
            });
        }

        let service_sem = Arc::new(Semaphore::new(
            self.config.max_concurrent_services_per_file.max(1),
        ));

        while let Some(item) = work_queue.pop_front() {
            if backend.is_cancelled() {
                debug!(sid = %sid, "submission cancelled; aborting dispatch loop");
                break;
            }
            if !analyzed_files.insert(item.sha256.clone()) {
                continue;
            }

            let file_info_opt = match backend {
                DispatchBackend::Ephemeral { files, .. } => files.get(&item.sha256).cloned(),
                DispatchBackend::Persistent { .. } => self.storage.db.get_file(&item.sha256)?,
            };
            let Some(mut file_info) = file_info_opt else {
                self.record_dispatch_error(
                    backend,
                    &sid,
                    &item.sha256,
                    "Dispatcher",
                    "0.1.0",
                    ErrorType::Exception,
                    format!("file metadata missing for {}", item.sha256),
                    &submission.classification,
                    &mut error_keys,
                    &mut error_keys_set,
                );
                continue;
            };

            // Enforce clearance on files that are only referred to, before loading raw bytes or
            // running services, so an injected reference to an existing higher-classified file can
            // never be analyzed.
            if let Some(own_c12n) = own_files.get(&item.sha256) {
                let known_as = file_info.classification.clone();
                // Somebody who may know about the higher marking gets it for their submission too.
                if !is_ephemeral
                    && !self.is_item_allowed_for_submission(own_c12n, own_c12n, &known_as)
                    && !self.is_accessible(&known_as, Some(&submitter_c12n))
                {
                    file_info = own_copy(file_info, own_c12n, &submission);
                    let _ = self.storage.db.append_audit_log(
                        &submission.params.submitter,
                        "submission.marked_higher_before",
                        &sid,
                        "notice",
                        serde_json::json!({
                            "sha256": item.sha256,
                            "submitted_as": own_c12n,
                            "known_as": known_as,
                        }),
                    );
                }
            } else if !self.is_item_allowed_for_submission(
                &submission.classification,
                &submitter_c12n,
                &file_info.classification,
            ) {
                warn!(
                    sid = %sid,
                    sha256 = %item.sha256,
                    file_c12n = %file_info.classification,
                    sub_c12n = %submission.classification,
                    "skipping extracted file whose classification exceeds submission/submitter clearance"
                );
                continue;
            }

            let file_bytes_res: Result<Option<Arc<Vec<u8>>>, String> = match backend {
                DispatchBackend::Ephemeral { blobs, .. } => {
                    Ok(blobs.get(&item.sha256).map(Arc::clone))
                }
                DispatchBackend::Persistent { .. } => {
                    // Evict from `prefetched_blobs` immediately on first (and only) analysis
                    // so completed file buffers are never pinned in RAM for the rest of dispatch.
                    if let Some(cached_blob) = prefetched_blobs.remove(&item.sha256) {
                        prefetched_bytes = prefetched_bytes.saturating_sub(cached_blob.len());
                        Ok(Some(cached_blob))
                    } else {
                        match self.storage.filestore.get(&item.sha256).await {
                            Ok(Some(b)) => Ok(Some(Arc::new(b))),
                            Ok(None) => Ok(None),
                            Err(err) => Err(err.to_string()),
                        }
                    }
                }
            };
            let file_bytes = match file_bytes_res {
                Ok(Some(b)) => b,
                Ok(None) => {
                    self.record_dispatch_error(
                        backend,
                        &sid,
                        &item.sha256,
                        "Dispatcher",
                        "0.1.0",
                        ErrorType::Exception,
                        format!("file blob missing for {}", item.sha256),
                        &submission.classification,
                        &mut error_keys,
                        &mut error_keys_set,
                    );
                    continue;
                }
                Err(err) => {
                    self.record_dispatch_error(
                        backend,
                        &sid,
                        &item.sha256,
                        "Dispatcher",
                        "0.1.0",
                        ErrorType::Exception,
                        format!("failed reading file blob for {}: {err}", item.sha256),
                        &submission.classification,
                        &mut error_keys,
                        &mut error_keys_set,
                    );
                    continue;
                }
            };

            let effective_file_type = if item.depth == 0 {
                submission
                    .params
                    .filetype_override
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(&file_info.file_type)
                    .to_string()
            } else {
                file_info.file_type.clone()
            };

            let schedule = self.build_stage_schedule(
                &submission.params,
                &effective_file_type,
                &submitter_c12n,
            )?;

            let mut file_temp_data = Arc::clone(&item.temp_data);
            let mut file_dropped = false;

            for (stage_idx, stage) in ServiceStage::ALL.iter().enumerate() {
                if backend.is_cancelled() {
                    break;
                }
                let stage_services: Vec<&ServiceSpec> = schedule[stage_idx]
                    .iter()
                    .filter(|spec| !(is_ephemeral && spec.is_external))
                    .collect();
                if stage_services.is_empty() {
                    continue;
                }

                let cancel_for_stage = backend.cancel_flag_arc();
                // Execute all services in this stage concurrently (bounded by semaphore).
                let futs = stage_services.into_iter().map(|spec| {
                    let spec = spec.clone();
                    let sid = sid.clone();
                    let sha256 = item.sha256.clone();
                    let file_name = item.file_name.clone();
                    let file_info = file_info.clone();
                    let file_bytes = file_bytes.clone();
                    let temp_data = (*file_temp_data).clone();
                    let params = submission.params.clone();
                    let sub_c12n = submission.classification.clone();
                    let sub_user_c12n = submitter_c12n.clone();
                    let depth = item.depth;
                    let sem = service_sem.clone();
                    let cancel_flag = cancel_for_stage.clone();
                    async move {
                        if cancel_flag
                            .as_ref()
                            .is_some_and(|f| f.load(Ordering::Acquire))
                        {
                            return StageExecOutcome::Cancelled;
                        }
                        let _permit = sem.acquire_owned().await.ok();
                        self.run_or_fetch_service(
                            is_ephemeral,
                            &sid,
                            &sha256,
                            &file_name,
                            file_info,
                            file_bytes,
                            depth,
                            max_depth,
                            &params,
                            &sub_c12n,
                            &sub_user_c12n,
                            temp_data,
                            spec,
                            cancel_flag,
                        )
                        .await
                    }
                });

                let outcomes = join_all(futs).await;

                for outcome in outcomes {
                    if backend.is_cancelled() {
                        break;
                    }
                    match outcome {
                        StageExecOutcome::Cancelled => {}
                        StageExecOutcome::CacheHit(cached) => {
                            if !cached.temp_submission_data.is_empty() {
                                let td = Arc::make_mut(&mut file_temp_data);
                                for (k, v) in &cached.temp_submission_data {
                                    td.insert(k.clone(), v.clone());
                                }
                            }

                            effective_sub_c12n = self
                                .max_c12n_fail_closed(&effective_sub_c12n, &cached.classification);

                            if result_keys_set.insert(cached.key.clone()) {
                                result_keys.push(cached.key.clone());
                                *per_file_scores.entry(item.sha256.clone()).or_insert(0) =
                                    per_file_scores
                                        .get(&item.sha256)
                                        .copied()
                                        .unwrap_or(0)
                                        .saturating_add(cached.score);
                            }

                            if !backend.is_ephemeral() {
                                self.extend_cached_result_expiry(&cached, submission.expiry_ts);
                            }

                            match backend {
                                DispatchBackend::Persistent { .. } => {
                                    let _ = self.storage.db.append_result_key_to_edge(
                                        &sid,
                                        &item.sha256,
                                        &cached.key,
                                    );
                                    self.storage.events.publish_submission(
                                        &sid,
                                        SubmissionEvent::Result {
                                            sid: sid.clone(),
                                            sha256: item.sha256.clone(),
                                            service: cached.service_name.clone(),
                                            score: cached.score,
                                            key: cached.key.clone(),
                                        },
                                    );
                                }
                                DispatchBackend::Ephemeral { results, edges, .. } => {
                                    results.insert(cached.key.clone(), cached.clone());
                                    append_ephemeral_edge_result(edges, &item.sha256, &cached.key);
                                }
                            }

                            // Schedule cached extracted children & record supplementary edges.
                            for supp in &cached.supplementary {
                                let supp_sha = supp.sha256.to_ascii_lowercase();
                                if !is_valid_sha256(&supp_sha) {
                                    continue;
                                }
                                let edge = SubmissionFileEdge {
                                    sid: sid.clone(),
                                    sha256: supp_sha,
                                    parent_sha256: Some(item.sha256.clone()),
                                    name: supp.name.clone(),
                                    depth: item.depth.saturating_add(1),
                                    is_supplementary: true,
                                    result_keys: Vec::new(),
                                };
                                match backend {
                                    DispatchBackend::Persistent { .. } => {
                                        let _ = self.storage.db.upsert_submission_file_edge(&edge);
                                    }
                                    DispatchBackend::Ephemeral { edges, .. } => {
                                        edges.push(edge);
                                    }
                                }
                            }

                            for ext in &cached.extracted {
                                self.schedule_extracted_child(
                                    backend,
                                    &sid,
                                    &item,
                                    &ext.sha256,
                                    &ext.name,
                                    &cached.service_name,
                                    &cached.service_version,
                                    max_depth,
                                    max_extracted,
                                    &submission.classification,
                                    &submitter_c12n,
                                    &file_temp_data,
                                    &own_files,
                                    &mut all_file_shas,
                                    &mut total_extracted,
                                    &mut work_queue,
                                    &mut error_keys,
                                    &mut error_keys_set,
                                );
                            }

                            if *stage == ServiceStage::Filter
                                && cached.drop_file
                                && !submission.params.deep_scan
                                && !submission.params.ignore_filtering
                            {
                                file_dropped = true;
                            }
                        }
                        StageExecOutcome::Executed(mut exec) => {
                            let mut note = |key: &str| {
                                exec.temp_data_updates.remove(key).map(|v| {
                                    v.as_str().unwrap_or("content was skipped").to_string()
                                })
                            };
                            let incomplete_reason = note(gantry_services::SCAN_INCOMPLETE_KEY);
                            let mut unavailable_reason =
                                note(gantry_services::SCAN_UNAVAILABLE_KEY);
                            let is_final = note(gantry_services::RESULT_NOT_FINAL_KEY).is_none();
                            if !exec.temp_data_updates.is_empty() {
                                let td = Arc::make_mut(&mut file_temp_data);
                                for (k, v) in &exec.temp_data_updates {
                                    td.insert(k.clone(), v.clone());
                                }
                            }

                            // 1. Post-process sections FIRST (clearance-scoped ATT&CK enrichment,
                            //    badlist-before-safelist evaluation, score floor >= 0).
                            let lists_checked = self
                                .post_process_sections(
                                    &exec.spec.name,
                                    &submission.classification,
                                    &submitter_c12n,
                                    &mut exec.sections,
                                )
                                .await;
                            if lists_checked.is_err() && unavailable_reason.is_none() {
                                unavailable_reason =
                                    Some("the badlist could not be checked".to_string());
                            }

                            // 2. Compute fail-closed `final_c12n` across:
                            //    submission.classification, file_info.classification,
                            //    spec.default_result_classification, normalized classification_override
                            //    (NEVER allowing an override to lower spec.default_result_classification),
                            //    AND every section/subsection classification.
                            let mut final_c12n = self.max_c12n_fail_closed(
                                &submission.classification,
                                &file_info.classification,
                            );
                            final_c12n = self.max_c12n_fail_closed(
                                &final_c12n,
                                &exec.spec.default_result_classification,
                            );
                            if let Some(ref raw_override) = exec.classification_override {
                                let trimmed = raw_override.trim();
                                if !trimmed.is_empty() {
                                    let norm_override = self
                                        .storage
                                        .markings
                                        .normalize_classification(trimmed, true)
                                        .unwrap_or_else(|_| {
                                            self.storage.markings.restricted().to_string()
                                        });
                                    final_c12n =
                                        self.max_c12n_fail_closed(&final_c12n, &norm_override);
                                }
                            }
                            final_c12n =
                                self.section_max_c12n_fail_closed(&final_c12n, &exec.sections);

                            // 3. Validate external worker extracted/supplementary SHA-256 references
                            //    against clearance to prevent cross-clearance reference injection.
                            let mut extracted_files = self.validate_external_artifacts(
                                exec.external_extracted,
                                &submission.classification,
                                &submitter_c12n,
                                &final_c12n,
                                &exec.spec.name,
                            );
                            let mut supplementary_files = self.validate_external_artifacts(
                                exec.external_supplementary,
                                &submission.classification,
                                &submitter_c12n,
                                &final_c12n,
                                &exec.spec.name,
                            );

                            // 4. Enforce depth/count/byte caps BEFORE identifying, hashing, writing
                            //    to filestore/DB, or buffering native extracted artifacts.
                            let mut batch_new_extracted: u32 = 0;
                            let mut truncated = false;
                            for (reason, error_type) in [
                                (incomplete_reason, ErrorType::MaxFilesReached),
                                (unavailable_reason, ErrorType::ServiceDown),
                            ] {
                                let Some(reason) = reason else { continue };
                                truncated = true;
                                self.record_dispatch_error(
                                    backend,
                                    &sid,
                                    &item.sha256,
                                    &exec.spec.name,
                                    &exec.spec.version,
                                    error_type,
                                    reason,
                                    &final_c12n,
                                    &mut error_keys,
                                    &mut error_keys_set,
                                );
                            }
                            for art in exec.native_extracted {
                                if art.data.is_empty() {
                                    continue;
                                }
                                let art_len = art.data.len() as u64;
                                if (!submission.params.ignore_size
                                    && art_len > self.config.max_file_size)
                                    || total_extracted_bytes.saturating_add(art_len)
                                        > max_total_extracted_bytes
                                {
                                    self.record_dispatch_error(
                                        backend,
                                        &sid,
                                        &item.sha256,
                                        &exec.spec.name,
                                        &exec.spec.version,
                                        ErrorType::MaxFilesReached,
                                        format!(
                                            "extracted artifact '{}' ({art_len} bytes) exceeded submission byte limit",
                                            art.name
                                        ),
                                        &final_c12n,
                                        &mut error_keys,
                                        &mut error_keys_set,
                                    );
                                    truncated = true;
                                    continue;
                                }

                                if art.is_supplementary {
                                    if total_supplementary >= max_supplementary {
                                        truncated = true;
                                        continue;
                                    }
                                    total_supplementary = total_supplementary.saturating_add(1);
                                } else {
                                    if item.depth >= max_depth {
                                        self.record_dispatch_error(
                                            backend,
                                            &sid,
                                            &item.sha256,
                                            &exec.spec.name,
                                            &exec.spec.version,
                                            ErrorType::MaxDepthReached,
                                            format!(
                                                "max extraction depth ({max_depth}) reached while extracting '{}'",
                                                art.name
                                            ),
                                            &final_c12n,
                                            &mut error_keys,
                                            &mut error_keys_set,
                                        );
                                        truncated = true;
                                        continue;
                                    }
                                    if total_extracted.saturating_add(batch_new_extracted)
                                        >= max_extracted
                                    {
                                        self.record_dispatch_error(
                                            backend,
                                            &sid,
                                            &item.sha256,
                                            &exec.spec.name,
                                            &exec.spec.version,
                                            ErrorType::MaxFilesReached,
                                            format!(
                                                "max extracted files ({max_extracted}) reached while extracting '{}'",
                                                art.name
                                            ),
                                            &final_c12n,
                                            &mut error_keys,
                                            &mut error_keys_set,
                                        );
                                        truncated = true;
                                        continue;
                                    }
                                    batch_new_extracted = batch_new_extracted.saturating_add(1);
                                }
                                total_extracted_bytes =
                                    total_extracted_bytes.saturating_add(art_len);

                                let ident = identify_bytes_with_name(&art.data, Some(&art.name));
                                let child_sha = ident.sha256.to_ascii_lowercase();
                                // Lift extracted child classification against producing service's `final_c12n`
                                // (never lower than `submission.classification`, `file_info.classification`,
                                // or the producing service's classification).
                                let child_c12n = match art
                                    .classification
                                    .as_deref()
                                    .map(str::trim)
                                    .filter(|c| !c.is_empty())
                                {
                                    Some(raw_c) => {
                                        let norm_c = self
                                            .storage
                                            .markings
                                            .normalize_classification(raw_c, true)
                                            .unwrap_or_else(|_| {
                                                self.storage.markings.restricted().to_string()
                                            });
                                        self.max_c12n_fail_closed(&final_c12n, &norm_c)
                                    }
                                    None => final_c12n.clone(),
                                };

                                if !art.is_supplementary {
                                    own_files
                                        .entry(child_sha.clone())
                                        .and_modify(|c| {
                                            *c = self.max_c12n_fail_closed(c, &child_c12n)
                                        })
                                        .or_insert_with(|| child_c12n.clone());
                                }

                                let now = Utc::now();
                                let child_info = file_info_from_ident(
                                    ident,
                                    &child_c12n,
                                    submission.expiry_ts,
                                    art.is_supplementary,
                                    now,
                                );

                                match backend {
                                    DispatchBackend::Persistent { .. } => {
                                        let put_ok = match self
                                            .storage
                                            .filestore
                                            .put(&child_sha, &art.data)
                                            .await
                                        {
                                            Ok(()) => true,
                                            Err(err) => {
                                                warn!(error = %err, sha256 = %child_sha, "failed to store extracted blob");
                                                false
                                            }
                                        };
                                        // Never buffer supplementary artifacts in `prefetched_blobs`;
                                        // only buffer non-supplementary children when within the RAM cap
                                        // or as fallback if filestore write failed.
                                        if !art.is_supplementary
                                            && (!put_ok
                                                || prefetched_bytes.saturating_add(art.data.len())
                                                    <= MAX_PREFETCHED_BLOBS_BYTES)
                                        {
                                            let data_len = art.data.len();
                                            let mut inserted = false;
                                            prefetched_blobs
                                                .entry(child_sha.clone())
                                                .or_insert_with(|| {
                                                    inserted = true;
                                                    Arc::new(art.data)
                                                });
                                            if inserted {
                                                prefetched_bytes =
                                                    prefetched_bytes.saturating_add(data_len);
                                            }
                                        }
                                        let _ = self.storage.db.save_or_freshen_file(
                                            &child_info,
                                            Some(&self.storage.markings),
                                        );
                                    }
                                    DispatchBackend::Ephemeral { files, blobs, .. } => {
                                        files.entry(child_sha.clone()).or_insert(child_info);
                                        blobs
                                            .entry(child_sha.clone())
                                            .or_insert_with(|| Arc::new(art.data));
                                    }
                                }

                                let ext_rec = ExtractedFile {
                                    name: art.name.clone(),
                                    sha256: child_sha.clone(),
                                    description: art.description.clone(),
                                    classification: child_c12n,
                                    is_section_image: false,
                                    parent_relation: if art.is_supplementary {
                                        "SUPPLEMENTARY".to_string()
                                    } else {
                                        "EXTRACTED".to_string()
                                    },
                                };

                                if art.is_supplementary {
                                    let edge = SubmissionFileEdge {
                                        sid: sid.clone(),
                                        sha256: child_sha.clone(),
                                        parent_sha256: Some(item.sha256.clone()),
                                        name: art.name.clone(),
                                        depth: item.depth.saturating_add(1),
                                        is_supplementary: true,
                                        result_keys: Vec::new(),
                                    };
                                    match backend {
                                        DispatchBackend::Persistent { .. } => {
                                            let _ =
                                                self.storage.db.upsert_submission_file_edge(&edge);
                                        }
                                        DispatchBackend::Ephemeral { edges, .. } => {
                                            edges.push(edge);
                                        }
                                    }
                                    supplementary_files.push(ext_rec);
                                } else {
                                    extracted_files.push(ext_rec);
                                }
                            }

                            // Handle validated external supplementary edges.
                            for supp in &supplementary_files {
                                let supp_sha = supp.sha256.to_ascii_lowercase();
                                if !is_valid_sha256(&supp_sha) {
                                    continue;
                                }
                                let edge = SubmissionFileEdge {
                                    sid: sid.clone(),
                                    sha256: supp_sha,
                                    parent_sha256: Some(item.sha256.clone()),
                                    name: supp.name.clone(),
                                    depth: item.depth.saturating_add(1),
                                    is_supplementary: true,
                                    result_keys: Vec::new(),
                                };
                                match backend {
                                    DispatchBackend::Persistent { .. } => {
                                        let _ = self.storage.db.upsert_submission_file_edge(&edge);
                                    }
                                    DispatchBackend::Ephemeral { edges, .. } => {
                                        edges.push(edge);
                                    }
                                }
                            }

                            let score = exec
                                .sections
                                .iter()
                                .map(ResultSection::total_score)
                                .fold(0i32, i32::saturating_add);

                            // 5. Build deterministic or cache-busted key and persist AnalysisResult.
                            //    Salt if cache is disabled/ignored, if a higher-classified entry
                            //    occupied the deterministic key, if `final_c12n` rose above
                            //    `submission.classification`, or if badlist/safelist changed mid-run.
                            let list_gen_changed = self
                                .storage
                                .db
                                .list_generation_fingerprint()
                                .ok()
                                .as_deref()
                                != Some(exec.list_gen.as_str());
                            let must_salt = submission.params.ignore_cache
                                || exec.spec.disable_cache
                                || never_cached(&exec.spec.name)
                                || (exec.sections.is_empty() && is_online_engine(&exec.spec.name))
                                || exec.cache_key_blocked
                                || list_gen_changed
                                || !is_final
                                || truncated
                                || final_c12n != submission.classification;
                            let effective_params_hash = if must_salt {
                                let salt = &Uuid::new_v4().simple().to_string()[..8];
                                format!("{}_{salt}", exec.params_hash)
                            } else {
                                exec.params_hash.clone()
                            };

                            let res_key = result_cache_key(
                                &item.sha256,
                                &exec.spec.name,
                                &exec.spec.version,
                                &effective_params_hash,
                            );

                            effective_sub_c12n =
                                self.max_c12n_fail_closed(&effective_sub_c12n, &final_c12n);

                            let now = Utc::now();
                            let analysis_result = AnalysisResult {
                                key: res_key.clone(),
                                sha256: item.sha256.clone(),
                                service_name: exec.spec.name.clone(),
                                service_version: exec.spec.version.clone(),
                                service_tool_version: exec.tool_version.clone(),
                                classification: final_c12n.clone(),
                                created: now,
                                expiry_ts: submission.expiry_ts,
                                score,
                                sections: exec.sections,
                                extracted: extracted_files.clone(),
                                supplementary: supplementary_files,
                                drop_file: exec.drop_file,
                                temp_submission_data: {
                                    // Used by later stages of this submission only. Passwords are
                                    // never written to the results table.
                                    let mut stored = exec.temp_data_updates;
                                    stored.remove("last_archive_password");
                                    stored
                                },
                                partial: false,
                                service_context: None,
                            };

                            let ontology = build_ontology_record(
                                &self.storage.markings,
                                &submission,
                                &file_info,
                                &item.file_name,
                                &analysis_result,
                            );
                            let ont_key = format!("{sid}.{res_key}");

                            if result_keys_set.insert(res_key.clone()) {
                                result_keys.push(res_key.clone());
                                *per_file_scores.entry(item.sha256.clone()).or_insert(0) =
                                    per_file_scores
                                        .get(&item.sha256)
                                        .copied()
                                        .unwrap_or(0)
                                        .saturating_add(score);
                            }

                            let cancelled_now = backend.is_cancelled();
                            match backend {
                                DispatchBackend::Persistent { .. } => {
                                    if !cancelled_now {
                                        if let Err(err) =
                                            self.storage.db.put_result(&analysis_result)
                                        {
                                            warn!(error = %err, key = %res_key, "failed to persist analysis result");
                                        }
                                        // Update heuristic hit statistics only when accessible at def.classification.
                                        self.update_heuristic_stats(
                                            &analysis_result.classification,
                                            &analysis_result.sections,
                                            now,
                                        );
                                        if let Err(err) =
                                            self.storage.db.put_ontology(&ont_key, &ontology)
                                        {
                                            warn!(error = %err, key = %ont_key, "failed to persist ontology record");
                                        }
                                        let _ = self.storage.db.append_result_key_to_edge(
                                            &sid,
                                            &item.sha256,
                                            &res_key,
                                        );
                                        self.storage.events.publish_submission(
                                            &sid,
                                            SubmissionEvent::Result {
                                                sid: sid.clone(),
                                                sha256: item.sha256.clone(),
                                                service: exec.spec.name.clone(),
                                                score,
                                                key: res_key,
                                            },
                                        );
                                    }
                                }
                                DispatchBackend::Ephemeral {
                                    results,
                                    edges,
                                    ontologies,
                                    ..
                                } => {
                                    results.insert(res_key.clone(), analysis_result.clone());
                                    ontologies.push((ont_key, ontology));
                                    append_ephemeral_edge_result(edges, &item.sha256, &res_key);
                                }
                            }

                            // 6. Schedule extracted children for recursive analysis.
                            for ext in &extracted_files {
                                self.schedule_extracted_child(
                                    backend,
                                    &sid,
                                    &item,
                                    &ext.sha256,
                                    &ext.name,
                                    &exec.spec.name,
                                    &exec.spec.version,
                                    max_depth,
                                    max_extracted,
                                    &final_c12n,
                                    &submitter_c12n,
                                    &file_temp_data,
                                    &own_files,
                                    &mut all_file_shas,
                                    &mut total_extracted,
                                    &mut work_queue,
                                    &mut error_keys,
                                    &mut error_keys_set,
                                );
                            }

                            if *stage == ServiceStage::Filter
                                && analysis_result.drop_file
                                && !submission.params.deep_scan
                                && !submission.params.ignore_filtering
                            {
                                file_dropped = true;
                            }
                        }
                        StageExecOutcome::Failed(err_doc) => {
                            effective_sub_c12n = self
                                .max_c12n_fail_closed(&effective_sub_c12n, &err_doc.classification);
                            if error_keys_set.insert(err_doc.key.clone()) {
                                error_keys.push(err_doc.key.clone());
                            }
                            let cancelled_now = backend.is_cancelled();
                            match backend {
                                DispatchBackend::Persistent { .. } => {
                                    if !cancelled_now {
                                        let _ = self.storage.db.put_error(&err_doc);
                                        self.storage.events.publish_submission(
                                            &sid,
                                            SubmissionEvent::Error {
                                                sid: sid.clone(),
                                                sha256: err_doc.sha256.clone(),
                                                service: err_doc.service_name.clone(),
                                                key: err_doc.key.clone(),
                                                message: err_doc.message.clone(),
                                            },
                                        );
                                    }
                                }
                                DispatchBackend::Ephemeral { errors, .. } => {
                                    errors.insert(err_doc.key.clone(), err_doc);
                                }
                            }
                        }
                    }
                }

                if file_dropped {
                    debug!(sid = %sid, sha256 = %item.sha256, "file dropped by Filter stage; skipping remaining stages");
                    break;
                }
            }
        }

        // Finalize submission document.
        let max_score = per_file_scores.values().copied().max().unwrap_or(0);
        submission.classification = effective_sub_c12n;
        submission.max_score = max_score;
        submission.per_file_scores = per_file_scores;
        submission.verdict = Verdict::from_score(max_score);
        submission.file_count = all_file_shas.len().max(submission.files.len()) as u32;
        submission.results = result_keys;
        submission.errors = error_keys;
        submission.error_count = submission.errors.len() as u32;
        submission.state = SubmissionState::Completed;
        submission.times.completed = Some(Utc::now());

        if backend.is_ephemeral() {
            return Ok(submission);
        }

        if backend.is_cancelled() {
            debug!(sid = %sid, "submission cancelled prior to finalization; skipping commit/alert/events");
            return Ok(submission);
        }

        // Only update the submission row if it still exists in SQLite (prevents resurrecting
        // submissions deleted via `DELETE /api/v4/submission/{sid}` while in-flight).
        let still_exists = self.storage.db.update_submission_if_exists(&submission)?;
        if !still_exists {
            debug!(sid = %sid, "submission was deleted while in-flight; skipping alert and LiveEvent");
            return Ok(submission);
        }

        // Trigger Alerter if requested or score meets threshold (runs before Completed event
        // so synchronous callers / `submit_and_wait` immediately observe the alert).
        if submission.params.generate_alert || submission.max_score >= self.config.alert_threshold {
            if let Err(err) = self.alerter.create_alert_from_submission(&submission) {
                warn!(sid = %sid, error = %err, "failed to generate alert for completed submission");
            }
        }

        self.storage.events.publish_submission(
            &sid,
            SubmissionEvent::Completed {
                sid: sid.clone(),
                submission: Box::new(submission.clone()),
            },
        );
        self.storage
            .events
            .publish_live(LiveEvent::SubmissionCompleted(Box::new(submission.clone())));

        Ok(submission)
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_or_fetch_service(
        &self,
        is_ephemeral: bool,
        sid: &str,
        sha256: &str,
        file_name: &str,
        mut file_info: FileInfo,
        file_bytes: Arc<Vec<u8>>,
        depth: u32,
        max_depth: u32,
        params: &SubmissionParams,
        submission_c12n: &str,
        submitter_c12n: &str,
        temp_data: BTreeMap<String, serde_json::Value>,
        spec: ServiceSpec,
        cancel_flag: Option<Arc<AtomicBool>>,
    ) -> StageExecOutcome {
        if cancel_flag
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Acquire))
        {
            return StageExecOutcome::Cancelled;
        }

        // Lift `file_info.classification` to at least `submission_c12n` (fail-closed) BEFORE
        // passing `ServiceRequest` to any service so outbound TLP:RED egress guardrails can
        // never be bypassed by a lower prior `files.classification`.
        file_info.classification =
            self.max_c12n_fail_closed(&file_info.classification, submission_c12n);

        let effective_params = build_effective_service_params(&spec, params);
        let list_gen = self
            .storage
            .db
            .list_generation_fingerprint()
            .unwrap_or_else(|_| Uuid::new_v4().to_string());

        // Pin a single clearance-filtered YARA signature snapshot for BOTH `tool_version`
        // computation AND `YaraScannerService::execute`, eliminating the TOCTOU cache-poisoning
        // race and preventing higher-classified YARA rules from running on lower-classified scans.
        let (tool_version, req_signatures): (Option<String>, Arc<dyn SignatureProvider>) =
            if spec.name.eq_ignore_ascii_case("YaraScanner") {
                let sigs = match self.signatures.deployed_signatures_for_clearance(
                    &self.storage.markings,
                    submission_c12n,
                    submitter_c12n,
                ) {
                    Ok(sigs) => sigs,
                    // Scanning with no rules would report every file as clean.
                    Err(err) => {
                        warn!(error = %err, "failed to load deployed signatures");
                        return StageExecOutcome::Failed(make_analysis_error(
                            sha256,
                            &spec,
                            "",
                            ErrorType::Exception,
                            "the deployed signatures could not be read".to_string(),
                            true,
                            submission_c12n,
                        ));
                    }
                };
                let tv = compute_yara_tool_version(&sigs);
                (Some(tv), Arc::new(StaticSignatureProvider::new(sigs)))
            } else {
                (None, self.signatures.clone())
            };

        let mut cache_hash_map = effective_params.clone();
        cache_hash_map.insert(
            "__deep_scan".to_string(),
            serde_json::Value::Bool(params.deep_scan),
        );
        cache_hash_map.insert(
            "__classification".to_string(),
            serde_json::Value::String(submission_c12n.to_string()),
        );
        cache_hash_map.insert(
            "__file_name".to_string(),
            serde_json::Value::String(file_name.to_string()),
        );
        cache_hash_map.insert(
            "__list_gen".to_string(),
            serde_json::Value::String(list_gen.clone()),
        );
        // `temp_data` (archive passwords, findings from earlier services) and an exhausted
        // extraction depth both change what a service returns, so they must change the key.
        cache_hash_map.insert(
            "__temp_data".to_string(),
            serde_json::to_value(&temp_data).unwrap_or_default(),
        );
        cache_hash_map.insert(
            "__depth_exhausted".to_string(),
            serde_json::Value::Bool(depth >= max_depth),
        );

        let params_hash = hash_params(tool_version.as_deref(), &cache_hash_map);

        // Result cache check (unless ignore_cache or service.disable_cache).
        // Enforce BOTH document-to-document lattice dominance (`document_dominates`) AND
        // active submitter clearance (`is_accessible`) across the result, all sections/subsections,
        // and all extracted/supplementary file records so disjunctive group expansion or stale
        // caches can never leak classified findings.
        let mut cache_key_blocked = false;
        if !params.ignore_cache && !spec.disable_cache && !never_cached(&spec.name) {
            let candidate_key = result_cache_key(sha256, &spec.name, &spec.version, &params_hash);
            let usable =
                |r: &AnalysisResult| !(r.sections.is_empty() && is_online_engine(&spec.name));
            if let Some(cached) = self
                .storage
                .db
                .get_result(&candidate_key)
                .ok()
                .flatten()
                .filter(usable)
            {
                let c12n_ok = self.is_item_allowed_for_submission(
                    submission_c12n,
                    submitter_c12n,
                    &cached.classification,
                ) && self.all_sections_allowed_for_submission(
                    &cached.sections,
                    submission_c12n,
                    submitter_c12n,
                );
                // Inline scans hold child files in memory only. A cached result names its children
                // but does not carry their bytes, so reusing it would leave them unscanned.
                let children_available = !is_ephemeral || cached.extracted.is_empty();
                if c12n_ok
                    && children_available
                    && self
                        .verify_cached_result_integrity(&cached, submission_c12n, submitter_c12n)
                        .await
                {
                    debug!(
                        sid,
                        sha256,
                        service = %spec.name,
                        key = %candidate_key,
                        "reusing cached service result"
                    );
                    return StageExecOutcome::CacheHit(cached);
                } else if !c12n_ok {
                    cache_key_blocked = true;
                }
            }
        }

        let timeout = Duration::from_secs(spec.timeout.max(1));
        let start = Instant::now();

        if let Some(native_svc) = self.registry.get_native(&spec.name) {
            let scoped_lists: Arc<dyn ListLookup> = Arc::new(self.lists.scoped(
                self.storage.markings.clone(),
                submission_c12n,
                submitter_c12n,
            ));
            let req = ServiceRequest {
                sid: sid.to_string(),
                sha256: sha256.to_string(),
                file_name: file_name.to_string(),
                file_bytes,
                file_info,
                depth,
                max_depth,
                deep_scan: params.deep_scan,
                service_params: effective_params,
                temp_data,
                lists: scoped_lists,
                signatures: req_signatures,
            };

            // Offload purely synchronous CPU-bound native services onto Tokio's blocking pool
            // so `tokio::time::timeout` can fire on schedule and Tokio async worker threads are
            // never starved.
            let res: Result<anyhow::Result<gantry_services::ServiceOutput>, ()> =
                if is_sync_cpu_bound_native_service(&spec.name) {
                    let svc_clone = Arc::clone(&native_svc);
                    let handle = tokio::task::spawn_blocking(move || {
                        futures::executor::block_on(svc_clone.execute(&req))
                    });
                    match tokio::time::timeout(timeout, handle).await {
                        Ok(Ok(inner)) => Ok(inner),
                        Ok(Err(join_err)) => Ok(Err(anyhow::anyhow!(
                            "blocking service task panicked: {join_err}"
                        ))),
                        Err(_) => Err(()),
                    }
                } else {
                    // A panicking service must fail this one scan, not strand the submission.
                    let guarded = std::panic::AssertUnwindSafe(native_svc.execute(&req));
                    match tokio::time::timeout(timeout, guarded.catch_unwind()).await {
                        Ok(Ok(inner)) => Ok(inner),
                        Ok(Err(_)) => Ok(Err(anyhow::anyhow!("service panicked"))),
                        Err(_) => Err(()),
                    }
                };
            let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;

            match res {
                Ok(Ok(output)) => {
                    self.registry
                        .record_run_stats(&spec.name, elapsed_ms, false);
                    StageExecOutcome::Executed(ExecutedServiceData {
                        spec,
                        params_hash,
                        tool_version,
                        list_gen,
                        cache_key_blocked,
                        classification_override: None,
                        sections: output.sections,
                        native_extracted: output.extracted,
                        external_extracted: Vec::new(),
                        external_supplementary: Vec::new(),
                        drop_file: output.drop_file,
                        temp_data_updates: output.temp_data_updates,
                    })
                }
                Ok(Err(err)) => {
                    self.registry.record_run_stats(&spec.name, elapsed_ms, true);
                    StageExecOutcome::Failed(make_analysis_error(
                        sha256,
                        &spec,
                        &params_hash,
                        ErrorType::Exception,
                        err.to_string(),
                        false,
                        submission_c12n,
                    ))
                }
                Err(_) => {
                    self.registry.record_run_stats(&spec.name, elapsed_ms, true);
                    StageExecOutcome::Failed(make_analysis_error(
                        sha256,
                        &spec,
                        &params_hash,
                        ErrorType::ServiceBusy,
                        format!("service '{}' timed out after {}s", spec.name, spec.timeout),
                        true,
                        submission_c12n,
                    ))
                }
            }
        } else if spec.is_external {
            let ext_task = ExternalTask {
                task_id: Uuid::new_v4().to_string(),
                sid: sid.to_string(),
                sha256: sha256.to_string(),
                file_name: file_name.to_string(),
                file_type: file_info.file_type.clone(),
                service_name: spec.name.clone(),
                depth,
                max_depth,
                deep_scan: params.deep_scan,
                service_params: effective_params,
                temp_data,
                created: Utc::now(),
            };
            let ext_queue = self.registry.external_queue();
            let (task_id, rx) = ext_queue.enqueue(ext_task);
            let res = tokio::time::timeout(timeout, rx).await;
            let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;

            if cancel_flag
                .as_ref()
                .is_some_and(|f| f.load(Ordering::Acquire))
            {
                ext_queue.cancel_task(&task_id);
                return StageExecOutcome::Cancelled;
            }

            match res {
                Ok(Ok(ext_res)) => {
                    if let Some(err) = ext_res.error {
                        self.registry.record_run_stats(&spec.name, elapsed_ms, true);
                        return StageExecOutcome::Failed(make_analysis_error(
                            sha256,
                            &spec,
                            &params_hash,
                            err.error_type,
                            err.message,
                            err.recoverable,
                            submission_c12n,
                        ));
                    }
                    self.registry
                        .record_run_stats(&spec.name, elapsed_ms, false);
                    let mut updated_spec = spec;
                    if let Some(ver) = ext_res.service_version {
                        if !ver.is_empty() {
                            updated_spec.version = ver;
                        }
                    }
                    StageExecOutcome::Executed(ExecutedServiceData {
                        spec: updated_spec,
                        params_hash,
                        tool_version: ext_res.service_tool_version.or(tool_version),
                        list_gen,
                        cache_key_blocked,
                        classification_override: ext_res.classification,
                        sections: ext_res.sections,
                        native_extracted: Vec::new(),
                        external_extracted: ext_res.extracted,
                        external_supplementary: ext_res.supplementary,
                        drop_file: ext_res.drop_file,
                        temp_data_updates: ext_res.temp_submission_data,
                    })
                }
                Ok(Err(_)) => {
                    ext_queue.cancel_task(&task_id);
                    self.registry.record_run_stats(&spec.name, elapsed_ms, true);
                    StageExecOutcome::Failed(make_analysis_error(
                        sha256,
                        &spec,
                        &params_hash,
                        ErrorType::ServiceDown,
                        format!("external service '{}' dropped task channel", spec.name),
                        true,
                        submission_c12n,
                    ))
                }
                Err(_) => {
                    ext_queue.cancel_task(&task_id);
                    self.registry.record_run_stats(&spec.name, elapsed_ms, true);
                    StageExecOutcome::Failed(make_analysis_error(
                        sha256,
                        &spec,
                        &params_hash,
                        ErrorType::ServiceBusy,
                        format!(
                            "external service '{}' timed out after {}s",
                            spec.name, spec.timeout
                        ),
                        true,
                        submission_c12n,
                    ))
                }
            }
        } else {
            StageExecOutcome::Failed(make_analysis_error(
                sha256,
                &spec,
                &params_hash,
                ErrorType::ServiceDown,
                format!("service '{}' has no native or external handler", spec.name),
                false,
                submission_c12n,
            ))
        }
    }

    /// Keep a reused result, and the child files it names, for as long as the newest
    /// submission that relies on them.
    fn extend_cached_result_expiry(
        &self,
        cached: &AnalysisResult,
        wanted: Option<chrono::DateTime<Utc>>,
    ) {
        let outlives = |have: Option<chrono::DateTime<Utc>>| match (have, wanted) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(h), Some(w)) => h >= w,
        };
        if !outlives(cached.expiry_ts) {
            let mut extended = cached.clone();
            extended.expiry_ts = wanted;
            if let Err(err) = self.storage.db.put_result(&extended) {
                warn!(error = %err, key = %cached.key, "failed extending cached result expiry");
            }
        }
        for child in cached.extracted.iter().chain(cached.supplementary.iter()) {
            let sha = child.sha256.to_ascii_lowercase();
            if let Ok(Some(mut info)) = self.storage.db.get_file(&sha) {
                if !outlives(info.expiry_ts) {
                    info.expiry_ts = wanted;
                    let _ = self
                        .storage
                        .db
                        .save_or_freshen_file(&info, Some(&self.storage.markings));
                }
            }
        }
    }

    async fn verify_cached_result_integrity(
        &self,
        cached: &AnalysisResult,
        submission_c12n: &str,
        submitter_c12n: &str,
    ) -> bool {
        for ext in cached.extracted.iter().chain(cached.supplementary.iter()) {
            let sha = ext.sha256.to_ascii_lowercase();
            if !is_valid_sha256(&sha) {
                return false;
            }
            let Some(meta) = self.storage.db.get_file(&sha).ok().flatten() else {
                return false;
            };
            if !self.is_item_allowed_for_submission(
                submission_c12n,
                submitter_c12n,
                &meta.classification,
            ) {
                return false;
            }
            if !self.is_item_allowed_for_submission(
                submission_c12n,
                submitter_c12n,
                &ext.classification,
            ) {
                return false;
            }
            let has_blob = self.storage.filestore.exists(&sha).await.unwrap_or(false);
            if !has_blob {
                return false;
            }
        }
        true
    }

    fn max_c12n_fail_closed(&self, a: &str, b: &str) -> String {
        let a_eff = if a.trim().is_empty() {
            self.storage.markings.unrestricted()
        } else {
            a
        };
        let b_eff = if b.trim().is_empty() {
            self.storage.markings.unrestricted()
        } else {
            b
        };
        self.storage
            .markings
            .max_classification(a_eff, b_eff)
            .unwrap_or_else(|_| self.storage.markings.restricted().to_string())
    }

    fn section_max_c12n_fail_closed(&self, base: &str, sections: &[ResultSection]) -> String {
        let mut acc = base.to_string();
        for sec in sections {
            if !sec.classification.trim().is_empty() {
                acc = self.max_c12n_fail_closed(&acc, &sec.classification);
            }
            if !sec.subsections.is_empty() {
                acc = self.section_max_c12n_fail_closed(&acc, &sec.subsections);
            }
        }
        acc
    }

    fn is_item_allowed_for_submission(
        &self,
        submission_c12n: &str,
        submitter_c12n: &str,
        item_c12n: &str,
    ) -> bool {
        if !self.storage.markings.enforce() {
            return true;
        }
        let eff = if item_c12n.trim().is_empty() {
            self.storage.markings.unrestricted()
        } else {
            item_c12n
        };
        self.storage
            .markings
            .document_dominates(submission_c12n, eff)
            .unwrap_or(false)
            && self
                .storage
                .markings
                .is_accessible(submitter_c12n, eff)
                .unwrap_or(false)
    }

    fn all_sections_allowed_for_submission(
        &self,
        sections: &[ResultSection],
        submission_c12n: &str,
        submitter_c12n: &str,
    ) -> bool {
        for sec in sections {
            if !sec.classification.trim().is_empty()
                && !self.is_item_allowed_for_submission(
                    submission_c12n,
                    submitter_c12n,
                    &sec.classification,
                )
            {
                return false;
            }
            if !sec.subsections.is_empty()
                && !self.all_sections_allowed_for_submission(
                    &sec.subsections,
                    submission_c12n,
                    submitter_c12n,
                )
            {
                return false;
            }
        }
        true
    }

    /// Validate externally reported `extracted` / `supplementary` file references:
    /// each SHA-256 must be valid 64-hex, exist in datastore, and satisfy both
    /// `document_dominates(submission_c12n, file_info.classification)` and
    /// `is_accessible(submitter_c12n, file_info.classification)`.
    fn validate_external_artifacts(
        &self,
        artifacts: Vec<ExtractedFile>,
        submission_c12n: &str,
        submitter_c12n: &str,
        final_c12n: &str,
        service_name: &str,
    ) -> Vec<ExtractedFile> {
        let mut accepted = Vec::with_capacity(artifacts.len());
        for mut ext in artifacts {
            let sha = ext.sha256.trim().to_ascii_lowercase();
            if !is_valid_sha256(&sha) {
                warn!(
                    service = service_name,
                    sha256 = %ext.sha256,
                    "rejected invalid SHA-256 reference from external worker"
                );
                continue;
            }
            let Some(existing_info) = self.storage.db.get_file(&sha).ok().flatten() else {
                warn!(
                    service = service_name,
                    sha256 = %sha,
                    "rejected unknown file SHA-256 reference from external worker"
                );
                continue;
            };
            if !self.is_item_allowed_for_submission(
                submission_c12n,
                submitter_c12n,
                &existing_info.classification,
            ) {
                warn!(
                    service = service_name,
                    sha256 = %sha,
                    file_c12n = %existing_info.classification,
                    sub_c12n = submission_c12n,
                    "blocked cross-clearance SHA-256 reference injection from external worker"
                );
                continue;
            }
            ext.sha256 = sha;
            let mut ext_c12n = self.max_c12n_fail_closed(final_c12n, &existing_info.classification);
            if !ext.classification.trim().is_empty() {
                let norm = self
                    .storage
                    .markings
                    .normalize_classification(&ext.classification, true)
                    .unwrap_or_else(|_| self.storage.markings.restricted().to_string());
                ext_c12n = self.max_c12n_fail_closed(&ext_c12n, &norm);
            }
            ext.classification = ext_c12n;
            accepted.push(ext);
        }
        accepted
    }

    #[allow(clippy::too_many_arguments)]
    fn schedule_extracted_child(
        &self,
        backend: &mut DispatchBackend,
        sid: &str,
        parent: &WorkItem,
        child_sha_raw: &str,
        child_name: &str,
        service_name: &str,
        service_version: &str,
        max_depth: u32,
        max_extracted: u32,
        classification: &str,
        submitter_c12n: &str,
        temp_data: &Arc<BTreeMap<String, serde_json::Value>>,
        own_files: &HashMap<String, String>,
        all_file_shas: &mut HashSet<String>,
        total_extracted: &mut u32,
        work_queue: &mut VecDeque<WorkItem>,
        error_keys: &mut Vec<String>,
        error_keys_set: &mut HashSet<String>,
    ) {
        let child_sha = child_sha_raw.trim().to_ascii_lowercase();
        if !is_valid_sha256(&child_sha) {
            return;
        }

        // Verify existing child metadata clearance before inserting tree edges or queuing.
        let child_meta_c12n = match backend {
            _ if own_files.contains_key(&child_sha) => None,
            DispatchBackend::Ephemeral { files, .. } => {
                files.get(&child_sha).map(|f| f.classification.clone())
            }
            DispatchBackend::Persistent { .. } => self
                .storage
                .db
                .get_file(&child_sha)
                .ok()
                .flatten()
                .map(|f| f.classification),
        };
        if let Some(ref c12n) = child_meta_c12n {
            if !self.is_item_allowed_for_submission(classification, submitter_c12n, c12n) {
                warn!(
                    sid,
                    child = %child_sha,
                    child_c12n = %c12n,
                    sub_c12n = classification,
                    "blocked scheduling inaccessible extracted child file"
                );
                return;
            }
        }

        // Cycle prevention: never re-analyze a parent or ancestor hash along this lineage.
        if child_sha == parent.sha256 || parent.ancestors.contains(&child_sha) {
            debug!(
                sid,
                parent = %parent.sha256,
                child = %child_sha,
                "skipping cyclic extracted artifact"
            );
            return;
        }

        let next_depth = parent.depth.saturating_add(1);
        if parent.depth >= max_depth {
            self.record_dispatch_error(
                backend,
                sid,
                &child_sha,
                service_name,
                service_version,
                ErrorType::MaxDepthReached,
                format!(
                    "max extraction depth ({max_depth}) reached while extracting '{child_name}'"
                ),
                classification,
                error_keys,
                error_keys_set,
            );
            return;
        }

        let is_new_file = !all_file_shas.contains(&child_sha);
        if is_new_file && *total_extracted >= max_extracted {
            self.record_dispatch_error(
                backend,
                sid,
                &child_sha,
                service_name,
                service_version,
                ErrorType::MaxFilesReached,
                format!(
                    "max extracted files ({max_extracted}) reached while extracting '{child_name}'"
                ),
                classification,
                error_keys,
                error_keys_set,
            );
            return;
        }

        if all_file_shas.insert(child_sha.clone()) {
            *total_extracted = total_extracted.saturating_add(1);
        }

        let edge = SubmissionFileEdge {
            sid: sid.to_string(),
            sha256: child_sha.clone(),
            parent_sha256: Some(parent.sha256.clone()),
            name: child_name.to_string(),
            depth: next_depth,
            is_supplementary: false,
            result_keys: Vec::new(),
        };

        match backend {
            DispatchBackend::Persistent { .. } => {
                let _ = self.storage.db.upsert_submission_file_edge(&edge);
                self.storage.events.publish_submission(
                    sid,
                    SubmissionEvent::FileExtracted {
                        sid: sid.to_string(),
                        parent_sha256: parent.sha256.clone(),
                        sha256: child_sha.clone(),
                        name: child_name.to_string(),
                        service: service_name.to_string(),
                    },
                );
            }
            DispatchBackend::Ephemeral { edges, .. } => {
                edges.push(edge);
            }
        }

        let mut child_ancestors = parent.ancestors.clone();
        child_ancestors.insert(child_sha.clone());
        work_queue.push_back(WorkItem {
            sha256: child_sha,
            file_name: child_name.to_string(),
            depth: next_depth,
            ancestors: child_ancestors,
            temp_data: Arc::clone(temp_data),
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn record_dispatch_error(
        &self,
        backend: &mut DispatchBackend,
        sid: &str,
        sha256: &str,
        service_name: &str,
        service_version: &str,
        error_type: ErrorType,
        message: String,
        classification: &str,
        error_keys: &mut Vec<String>,
        error_keys_set: &mut HashSet<String>,
    ) {
        let salt = &Uuid::new_v4().simple().to_string()[..8];
        let key = error_cache_key(
            sha256,
            service_name,
            service_version,
            salt,
            error_type.code(),
        );
        let err = AnalysisError {
            key: key.clone(),
            sha256: sha256.to_ascii_lowercase(),
            service_name: service_name.to_string(),
            service_version: service_version.to_string(),
            created: Utc::now(),
            error_type,
            message: message.clone(),
            recoverable: false,
            classification: classification.to_string(),
        };
        if error_keys_set.insert(key.clone()) {
            error_keys.push(key.clone());
        }
        match backend {
            DispatchBackend::Persistent { .. } => {
                let _ = self.storage.db.put_error(&err);
                self.storage.events.publish_submission(
                    sid,
                    SubmissionEvent::Error {
                        sid: sid.to_string(),
                        sha256: err.sha256,
                        service: err.service_name,
                        key,
                        message,
                    },
                );
            }
            DispatchBackend::Ephemeral { errors, .. } => {
                errors.insert(key, err);
            }
        }
    }

    /// Build the 5-stage execution schedule for a file respecting `enabled`,
    /// `selected`, `rescan`, `excluded`, `accepts`/`rejects` regexes, and classification access.
    pub fn build_stage_schedule(
        &self,
        params: &SubmissionParams,
        file_type: &str,
        submitter_c12n: &str,
    ) -> CoreResult<[Vec<ServiceSpec>; 5]> {
        let all_specs = self.registry.list_specs()?;
        let mut schedule: [Vec<ServiceSpec>; 5] = Default::default();

        let has_selected = !params.services.selected.is_empty();
        let sub_c12n = if params.classification.trim().is_empty() {
            self.storage.markings.unrestricted()
        } else {
            params.classification.as_str()
        };

        for spec in all_specs {
            if !spec.enabled {
                continue;
            }
            if !spec.is_external && self.registry.get_native(&spec.name).is_none() {
                continue;
            }

            // Classification visibility check: require BOTH the active submitter's clearance
            // (`is_accessible`) AND `submission.classification` (`document_dominates`) to
            // satisfy `spec.default_result_classification`.
            if !self.is_item_allowed_for_submission(
                sub_c12n,
                submitter_c12n,
                &spec.default_result_classification,
            ) {
                continue;
            }

            // Service selection (`selected` U `rescan` - `excluded`) matching by name or category.
            if has_selected {
                let in_selected = matches_service_selector(&params.services.selected, &spec)
                    || matches_service_selector(&params.services.rescan, &spec);
                if !in_selected {
                    continue;
                }
            }
            if matches_service_selector(&params.services.excluded, &spec) {
                continue;
            }

            // `accepts` and `rejects` regex matching against `file_type`.
            let accepted = if spec.accepts.is_empty() || spec.accepts == ".*" {
                true
            } else {
                file_type_matches(&spec.accepts, file_type)
            };
            if !accepted {
                continue;
            }

            let rejected = spec
                .rejects
                .as_deref()
                .filter(|r| !r.is_empty())
                .is_some_and(|pat| file_type_matches(pat, file_type));
            if rejected {
                continue;
            }

            let stage_idx = stage_index(spec.stage);
            schedule[stage_idx].push(spec);
        }

        for stage_list in &mut schedule {
            stage_list.sort_by(|a, b| a.name.cmp(&b.name));
        }

        Ok(schedule)
    }

    fn resolve_submitter_classification(&self, submission: &Submission) -> String {
        let submitter = submission.params.submitter.trim();
        if !submitter.is_empty() {
            if let Ok(Some(user)) = self.storage.db.get_user(submitter) {
                if user.is_active && !user.classification.trim().is_empty() {
                    return user.classification;
                }
            }
        }
        // Fail closed to unrestricted clearance if submitter is missing, inactive, or empty.
        self.storage.markings.unrestricted().to_string()
    }

    /// Enrich heuristics with ATT&CK metadata, suppress safelisted signatures/tags,
    /// enforce non-negative score floors on non-safelist heuristics, and boost score
    /// if any extracted IOC tag matches a clearance-visible badlist entry.
    async fn post_process_sections(
        &self,
        service_name: &str,
        submission_c12n: &str,
        submitter_c12n: &str,
        sections: &mut Vec<ResultSection>,
    ) -> anyhow::Result<()> {
        let mut checked = Ok(());
        let scoped_lists = self.lists.scoped(
            self.storage.markings.clone(),
            submission_c12n,
            submitter_c12n,
        );
        let mut badlist_tag_hits: Vec<(String, String, ListMatch)> = Vec::new();
        let skip_badlist_check = service_name.eq_ignore_ascii_case("SafelistBadlist");

        for sec in sections.iter_mut() {
            let result = self
                .post_process_section_recursive(
                    sec,
                    skip_badlist_check,
                    &scoped_lists,
                    &mut badlist_tag_hits,
                )
                .await;
            checked = checked.and(result);
        }

        if !badlist_tag_hits.is_empty() {
            let mut sigs = BTreeMap::new();
            let mut rows = Vec::new();
            let mut tags: BTreeMap<String, Vec<String>> = BTreeMap::new();
            let mut seen_hits = HashSet::new();

            let mut max_badlist_c12n: Option<String> = None;

            for (tag_type, value, m) in badlist_tag_hits {
                if !seen_hits.insert((tag_type.clone(), value.clone())) {
                    continue;
                }
                if !m.classification.trim().is_empty() {
                    max_badlist_c12n = Some(match max_badlist_c12n {
                        Some(prev) => self.max_c12n_fail_closed(&prev, &m.classification),
                        None => m.classification.clone(),
                    });
                }
                sigs.insert(format!("badlist.tag.{}", m.id), 1);
                rows.push(serde_json::json!({
                    "tag_type": tag_type,
                    "value": value,
                    "entry_id": m.id,
                    "sources": m.source_names(),
                    "reasons": m.reasons(),
                }));
                let entry = tags.entry(tag_type).or_default();
                if !entry.contains(&value) {
                    entry.push(value);
                }
            }

            if !rows.is_empty() {
                let mut sec = ResultSection::new("Badlisted IOC Tag Matched");
                if let Some(c12n) = max_badlist_c12n {
                    sec.classification = c12n;
                }
                sec.body_format = BodyFormat::Table;
                sec.body = serde_json::to_string(&rows).ok();
                sec.tags = tags;
                sec.heuristic = Some(SectionHeuristic {
                    heur_id: "BL-TAG".to_string(),
                    name: "Badlisted IOC Tag Matched".to_string(),
                    score: 1000,
                    signatures: sigs,
                    attack_ids: Vec::new(),
                    description: Some(
                        "One or more extracted IOC tags matched an enabled badlist entry."
                            .to_string(),
                    ),
                    signature_id: None,
                });
                sections.push(sec);
            }
        }
        checked
    }

    fn post_process_section_recursive<'a>(
        &'a self,
        sec: &'a mut ResultSection,
        skip_badlist_check: bool,
        scoped_lists: &'a ScopedListLookup,
        badlist_hits: &'a mut Vec<(String, String, ListMatch)>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            // A failed lookup is reported once every tag has been looked at.
            let mut checked = Ok(());
            // 1. Heuristic ATT&CK enrichment, score floor/cap, and signature safelist suppression.
            if let Some(ref mut heur) = sec.heuristic {
                let allow_negative =
                    if let Ok(Some(def)) = self.storage.db.get_heuristic(&heur.heur_id) {
                        if heur.name.is_empty() {
                            heur.name = def.name;
                        }
                        for aid in def.attack_id {
                            if !heur.attack_ids.iter().any(|x| x.eq_ignore_ascii_case(&aid)) {
                                heur.attack_ids.push(aid);
                            }
                        }
                        if let Some(cap) = def.max_score {
                            if heur.score > cap {
                                heur.score = cap;
                            }
                        }
                        def.score < 0
                    } else {
                        heur.heur_id.eq_ignore_ascii_case("SB-2")
                    };

                // Enforce non-negative score floor for non-safelist heuristics so negative
                // heuristic scores can never cancel malware detections.
                if !allow_negative && heur.score < 0 {
                    heur.score = 0;
                }

                // Canonicalize ATT&CK IDs via lookup_attack.
                let mut canonical_ids = Vec::new();
                for aid in &heur.attack_ids {
                    let norm = if let Some(tech) = lookup_attack(aid) {
                        tech.id.to_string()
                    } else {
                        aid.trim().to_ascii_uppercase()
                    };
                    if !norm.is_empty() && !canonical_ids.contains(&norm) {
                        canonical_ids.push(norm);
                    }
                }
                heur.attack_ids = canonical_ids;

                // Zeroize heuristic if all triggered signatures are safelisted (within clearance)
                // and NONE are badlist signatures (`badlist.*` must never be suppressed by safelist).
                if !heur.signatures.is_empty() {
                    let has_badlist_sig = heur
                        .signatures
                        .keys()
                        .any(|sig_name| sig_name.to_ascii_lowercase().starts_with("badlist."));
                    if !has_badlist_sig {
                        let all_safe = heur.signatures.keys().all(|sig_name| {
                            scoped_lists.check_safelist_signature(sig_name).is_some()
                        });
                        if all_safe {
                            heur.score = 0;
                        }
                    }
                }
            }

            // 2. Check extracted tags against Badlist BEFORE Safelist (both clearance-scoped).
            let had_tags_originally = !sec.tags.is_empty();
            let mut kept_tags: BTreeMap<String, Vec<String>> = BTreeMap::new();

            let original_tags = std::mem::take(&mut sec.tags);
            for (tag_type, values) in original_tags {
                let mut kept_vals = Vec::new();
                for val in values {
                    let mut is_badlisted_tag = false;
                    if !skip_badlist_check
                        && tag_type != "file.rule.badlist"
                        && tag_type != "file.rule.safelist"
                    {
                        match scoped_lists.check_badlist_tag(&tag_type, &val).await {
                            Ok(Some(m)) => {
                                badlist_hits.push((tag_type.clone(), val.clone(), m));
                                is_badlisted_tag = true;
                            }
                            Ok(None) => {}
                            Err(err) => checked = Err(err),
                        }
                    }

                    if !is_badlisted_tag
                        && scoped_lists
                            .check_safelist_tag(&tag_type, &val)
                            .await
                            .is_ok_and(|found| found.is_some())
                    {
                        let sl = sec.safelisted_tags.entry(tag_type.clone()).or_default();
                        if !sl.contains(&val) {
                            sl.push(val);
                        }
                        continue;
                    }

                    if !kept_vals.contains(&val) {
                        kept_vals.push(val);
                    }
                }
                if !kept_vals.is_empty() {
                    kept_tags.insert(tag_type, kept_vals);
                }
            }
            sec.tags = kept_tags;

            // If section originally had tags and EVERY tag was safelisted, suppress positive heuristic score.
            if had_tags_originally && sec.tags.is_empty() && !sec.safelisted_tags.is_empty() {
                if let Some(ref mut heur) = sec.heuristic {
                    if heur.score > 0 {
                        heur.score = 0;
                    }
                }
            }

            // Recurse into subsections.
            for sub in &mut sec.subsections {
                let result = self
                    .post_process_section_recursive(
                        sub,
                        skip_badlist_check,
                        scoped_lists,
                        badlist_hits,
                    )
                    .await;
                checked = checked.and(result);
            }
            checked
        })
    }

    /// Count what matched, for each heuristic and signature that may say so.
    fn update_heuristic_stats(
        &self,
        parent_c12n: &str,
        sections: &[ResultSection],
        now: DateTime<Utc>,
    ) {
        for sec in sections {
            let effective_sec_c12n = if sec.classification.trim().is_empty() {
                parent_c12n.to_string()
            } else {
                self.max_c12n_fail_closed(parent_c12n, &sec.classification)
            };

            if let Some(ref h) = sec.heuristic {
                if let Ok(Some(mut def)) = self.storage.db.get_heuristic(&h.heur_id) {
                    if self.may_count_for(&def.classification, &effective_sec_c12n) {
                        def.stats.record_hit(h.score, now);
                        let _ = self.storage.db.put_heuristic(&def);
                    }
                }
                if let Some(ref id) = h.signature_id {
                    self.count_signature(id, h.score, &effective_sec_c12n, now);
                }
            }
            if !sec.subsections.is_empty() {
                self.update_heuristic_stats(&effective_sec_c12n, &sec.subsections, now);
            }
        }
    }

    fn count_signature(&self, id: &str, score: i32, c12n: &str, now: DateTime<Utc>) {
        let may_count = |marking: &str| self.may_count_for(marking, c12n);
        let counted = self
            .storage
            .db
            .record_signature_hit(id, score, now, may_count);
        if let Err(err) = counted {
            warn!(error = %err, signature = id, "failed counting a match");
        }
    }

    /// Whether those who see something with the marking `own` may know of a match with `c12n`.
    fn may_count_for(&self, own: &str, c12n: &str) -> bool {
        let markings = &self.storage.markings;
        if !markings.enforce() {
            return true;
        }
        let own = if own.trim().is_empty() {
            markings.unrestricted()
        } else {
            own
        };
        markings.document_dominates(own, c12n).unwrap_or(false)
            && markings.is_accessible(own, c12n).unwrap_or(false)
    }

    // =========================================================================
    // Hydrated Views: SubmissionFull, FileTreeNode, SubmissionSummary
    // =========================================================================

    /// Build a complete hydrated `SubmissionFull` payload for `sid`.
    pub fn build_submission_full(
        &self,
        sid: &str,
        user_classification: Option<&str>,
    ) -> CoreResult<Option<SubmissionFull>> {
        let Some(mut submission) = self.storage.db.get_submission(sid)? else {
            return Ok(None);
        };

        if !self.is_accessible(&submission.classification, user_classification) {
            return Ok(None);
        }

        let edges = self.storage.db.get_submission_tree_edges(sid)?;
        let mut sha_set: BTreeSet<String> = submission
            .files
            .iter()
            .map(|f| f.sha256.to_ascii_lowercase())
            .collect();
        for edge in &edges {
            sha_set.insert(edge.sha256.to_ascii_lowercase());
            if let Some(ref p) = edge.parent_sha256 {
                sha_set.insert(p.to_ascii_lowercase());
            }
        }
        let all_shas: Vec<String> = sha_set.into_iter().collect();
        let files = self.files_of_submission(&submission, &all_shas, user_classification)?;

        let raw_results = self.storage.db.get_results_batch(&submission.results)?;
        let raw_results_count = raw_results.len();
        let mut any_redacted = false;
        let mut results: BTreeMap<String, AnalysisResult> = BTreeMap::new();
        for (k, mut r) in raw_results {
            if !self.is_accessible(&r.classification, user_classification) {
                any_redacted = true;
                continue;
            }
            if let Some(uc) = user_classification {
                if redact_analysis_result(&mut r, uc, &self.storage.markings) {
                    any_redacted = true;
                    r.score = r
                        .sections
                        .iter()
                        .map(ResultSection::total_score)
                        .fold(0i32, i32::saturating_add);
                }
            }
            results.insert(k, r);
        }
        if results.len() != raw_results_count {
            any_redacted = true;
        }

        let raw_errors = self.storage.db.get_errors_batch(&submission.errors)?;
        let raw_errors_count = raw_errors.len();
        let errors: BTreeMap<String, AnalysisError> = raw_errors
            .into_iter()
            .filter(|(_, e)| self.is_accessible(&e.classification, user_classification))
            .collect();
        if errors.len() != raw_errors_count {
            any_redacted = true;
        }

        // Prevent hidden results/sections/errors from leaking via submission summary fields.
        if user_classification.is_some() && any_redacted {
            submission.results.retain(|k| results.contains_key(k));
            submission.errors.retain(|k| errors.contains_key(k));
            submission.error_count = submission.errors.len() as u32;
            let mut visible_scores: BTreeMap<String, i32> = BTreeMap::new();
            for res in results.values() {
                let sha = res.sha256.to_ascii_lowercase();
                let entry = visible_scores.entry(sha).or_insert(0);
                *entry = entry.saturating_add(res.score);
            }
            submission.max_score = visible_scores.values().copied().max().unwrap_or(0);
            submission.verdict = Verdict::from_score(submission.max_score);
            submission.per_file_scores = visible_scores;
        }

        let file_tree = self.build_file_tree_from_loaded(
            &submission,
            &edges,
            &files,
            &results,
            user_classification.is_some(),
        );
        let mut summary =
            self.build_summary_from_loaded(&submission, &results, user_classification);
        if any_redacted {
            summary.filtered = true;
        }

        Ok(Some(SubmissionFull {
            submission,
            files,
            results,
            errors,
            file_tree,
            summary,
        }))
    }

    /// The files of a submission that this person may see. If the same content has been submitted
    /// with a higher marking, they see the copy in this submission.
    fn files_of_submission(
        &self,
        submission: &Submission,
        sha256s: &[String],
        user_classification: Option<&str>,
    ) -> CoreResult<BTreeMap<String, FileInfo>> {
        let mut files = self.storage.db.get_files_batch(sha256s)?;
        for file in files.values_mut() {
            if !self.is_accessible(&file.classification, user_classification) {
                let copy = own_copy(file.clone(), &submission.classification, submission);
                *file = copy;
            }
        }
        Ok(files)
    }

    /// Build the cycle-safe, truncation-safe recursive `FileTreeNode` forest for `sid`.
    pub fn build_file_tree(
        &self,
        sid: &str,
        user_classification: Option<&str>,
    ) -> CoreResult<Vec<FileTreeNode>> {
        let Some(submission) = self.storage.db.get_submission(sid)? else {
            return Err(CoreError::NotFound(format!("submission '{sid}' not found")));
        };
        if !self.is_accessible(&submission.classification, user_classification) {
            return Ok(Vec::new());
        }

        let edges = self.storage.db.get_submission_tree_edges(sid)?;
        let mut sha_set: BTreeSet<String> = submission
            .files
            .iter()
            .map(|f| f.sha256.to_ascii_lowercase())
            .collect();
        for edge in &edges {
            sha_set.insert(edge.sha256.to_ascii_lowercase());
        }
        let all_shas: Vec<String> = sha_set.into_iter().collect();
        let files = self.files_of_submission(&submission, &all_shas, user_classification)?;

        let raw_results = self.storage.db.get_results_batch(&submission.results)?;
        let mut results: BTreeMap<String, AnalysisResult> = BTreeMap::new();
        for (k, mut r) in raw_results {
            if !self.is_accessible(&r.classification, user_classification) {
                continue;
            }
            if let Some(uc) = user_classification {
                if redact_analysis_result(&mut r, uc, &self.storage.markings) {
                    r.score = r
                        .sections
                        .iter()
                        .map(ResultSection::total_score)
                        .fold(0i32, i32::saturating_add);
                }
            }
            results.insert(k, r);
        }

        Ok(self.build_file_tree_from_loaded(
            &submission,
            &edges,
            &files,
            &results,
            user_classification.is_some(),
        ))
    }

    /// Build the aggregated `SubmissionSummary` (heuristics, ATT&CK matrix, tags,
    /// classification, filtered flag) for `sid`.
    pub fn build_submission_summary(
        &self,
        sid: &str,
        user_classification: Option<&str>,
    ) -> CoreResult<SubmissionSummary> {
        let Some(submission) = self.storage.db.get_submission(sid)? else {
            return Err(CoreError::NotFound(format!("submission '{sid}' not found")));
        };
        let raw_results = self.storage.db.get_results_batch(&submission.results)?;
        Ok(self.build_summary_from_loaded(&submission, &raw_results, user_classification))
    }

    fn build_file_tree_from_loaded(
        &self,
        submission: &Submission,
        edges: &[SubmissionFileEdge],
        files: &BTreeMap<String, FileInfo>,
        results: &BTreeMap<String, AnalysisResult>,
        filter_by_accessible_files: bool,
    ) -> Vec<FileTreeNode> {
        // Compute per-file score by summing all accessible results for that sha256.
        let mut file_scores: HashMap<String, i32> = HashMap::new();
        for res in results.values() {
            let sha = res.sha256.to_ascii_lowercase();
            let entry = file_scores.entry(sha).or_insert(0);
            *entry = entry.saturating_add(res.score);
        }

        // Group child edges by parent_sha256, omitting children filtered out by classification.
        let mut children_by_parent: HashMap<String, Vec<ChildEdgeGroup>> = HashMap::new();
        for edge in edges {
            let Some(ref parent_raw) = edge.parent_sha256 else {
                continue;
            };
            let parent = parent_raw.to_ascii_lowercase();
            let child = edge.sha256.to_ascii_lowercase();
            if filter_by_accessible_files && !files.contains_key(&child) {
                continue;
            }
            let list = children_by_parent.entry(parent).or_default();
            if let Some(existing) = list.iter_mut().find(|g| g.sha256 == child) {
                if !existing.names.contains(&edge.name) {
                    existing.names.push(edge.name.clone());
                }
                existing.is_supplementary = existing.is_supplementary && edge.is_supplementary;
            } else {
                list.push(ChildEdgeGroup {
                    sha256: child,
                    names: vec![edge.name.clone()],
                    is_supplementary: edge.is_supplementary,
                });
            }
        }

        // Collect root nodes preserving `submission.files` ordering, merging duplicate root SHAs.
        let mut roots: Vec<(String, Vec<String>)> = Vec::new();
        for rf in &submission.files {
            let sha = rf.sha256.to_ascii_lowercase();
            if let Some(existing) = roots.iter_mut().find(|(s, _)| *s == sha) {
                if !existing.1.contains(&rf.name) {
                    existing.1.push(rf.name.clone());
                }
            } else {
                roots.push((sha, vec![rf.name.clone()]));
            }
        }
        // Fallback: if `submission.files` is empty, pull depth-0 edges.
        if roots.is_empty() {
            for edge in edges.iter().filter(|e| e.parent_sha256.is_none()) {
                let sha = edge.sha256.to_ascii_lowercase();
                if let Some(existing) = roots.iter_mut().find(|(s, _)| *s == sha) {
                    if !existing.1.contains(&edge.name) {
                        existing.1.push(edge.name.clone());
                    }
                } else {
                    roots.push((sha, vec![edge.name.clone()]));
                }
            }
        }

        let mut expanded_globally = HashSet::new();
        let mut out = Vec::new();
        for (root_sha, names) in roots {
            let mut path_ancestors = HashSet::new();
            let node = build_tree_node_recursive(
                &root_sha,
                names,
                false,
                files,
                &file_scores,
                &children_by_parent,
                &mut path_ancestors,
                &mut expanded_globally,
            );
            out.push(node);
        }
        out
    }

    fn build_summary_from_loaded(
        &self,
        submission: &Submission,
        results: &BTreeMap<String, AnalysisResult>,
        user_classification: Option<&str>,
    ) -> SubmissionSummary {
        let mut summary = SubmissionSummary {
            classification: submission.classification.clone(),
            filtered: false,
            heuristics: BTreeMap::new(),
            attack_matrix: BTreeMap::new(),
            tags: Vec::new(),
        };

        // Trackers for deduplication.
        // heur_id -> (SummaryHeuristic)
        let mut heur_map: BTreeMap<String, SummaryHeuristic> = BTreeMap::new();
        // (tactic, attack_id) -> SummaryAttack
        let mut attack_map: BTreeMap<(String, String), SummaryAttack> = BTreeMap::new();
        // (tag_type, value, safelisted) -> SummaryTag
        let mut tag_map: BTreeMap<(String, String, bool), SummaryTag> = BTreeMap::new();

        for res in results.values() {
            if !self.is_accessible(&res.classification, user_classification) {
                summary.filtered = true;
                continue;
            }
            summary.classification =
                self.max_c12n_fail_closed(&summary.classification, &res.classification);

            for sec in &res.sections {
                self.collect_summary_section(
                    sec,
                    user_classification,
                    &mut summary.classification,
                    &mut summary.filtered,
                    &mut heur_map,
                    &mut attack_map,
                    &mut tag_map,
                );
            }
        }

        for h in heur_map.into_values() {
            let bucket = h.verdict.as_str().to_string();
            summary.heuristics.entry(bucket).or_default().push(h);
        }
        for list in summary.heuristics.values_mut() {
            list.sort_by(|a, b| {
                b.score
                    .cmp(&a.score)
                    .then_with(|| a.heur_id.cmp(&b.heur_id))
            });
        }

        for ((tactic, _), attack) in attack_map {
            summary
                .attack_matrix
                .entry(tactic)
                .or_default()
                .push(attack);
        }
        for list in summary.attack_matrix.values_mut() {
            list.sort_by(|a, b| a.attack_id.cmp(&b.attack_id));
        }

        let mut tags: Vec<SummaryTag> = tag_map.into_values().collect();
        tags.sort_by(|a, b| {
            b.verdict
                .cmp(&a.verdict)
                .then_with(|| a.tag_type.cmp(&b.tag_type))
                .then_with(|| a.value.cmp(&b.value))
        });
        summary.tags = tags;

        summary
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_summary_section(
        &self,
        sec: &ResultSection,
        user_classification: Option<&str>,
        max_c12n: &mut String,
        filtered: &mut bool,
        heur_map: &mut BTreeMap<String, SummaryHeuristic>,
        attack_map: &mut BTreeMap<(String, String), SummaryAttack>,
        tag_map: &mut BTreeMap<(String, String, bool), SummaryTag>,
    ) {
        if !self.is_accessible(&sec.classification, user_classification) {
            *filtered = true;
            return;
        }
        if !sec.classification.trim().is_empty() {
            *max_c12n = self.max_c12n_fail_closed(max_c12n, &sec.classification);
        }

        let sec_score = sec.heuristic.as_ref().map(|h| h.score).unwrap_or(0);
        let sec_verdict = Verdict::from_score(sec_score);

        if let Some(ref h) = sec.heuristic {
            let verdict = Verdict::from_score(h.score);
            heur_map
                .entry(h.heur_id.clone())
                .and_modify(|existing| {
                    existing.times = existing.times.saturating_add(1);
                    if h.score > existing.score {
                        existing.score = h.score;
                        existing.verdict = verdict;
                    }
                })
                .or_insert_with(|| SummaryHeuristic {
                    heur_id: h.heur_id.clone(),
                    name: h.name.clone(),
                    score: h.score,
                    verdict,
                    times: 1,
                });

            for aid in &h.attack_ids {
                if let Some(tech) = lookup_attack(aid) {
                    let tactics: Vec<String> =
                        tech.tactics.iter().map(|t| (*t).to_string()).collect();
                    for tactic in &tactics {
                        attack_map
                            .entry((tactic.clone(), tech.id.to_string()))
                            .and_modify(|existing| {
                                if verdict > existing.verdict {
                                    existing.verdict = verdict;
                                }
                            })
                            .or_insert_with(|| SummaryAttack {
                                attack_id: tech.id.to_string(),
                                name: tech.name.to_string(),
                                tactics: tactics.clone(),
                                verdict,
                            });
                    }
                } else {
                    let tactic = "unknown".to_string();
                    attack_map
                        .entry((tactic, aid.clone()))
                        .and_modify(|existing| {
                            if verdict > existing.verdict {
                                existing.verdict = verdict;
                            }
                        })
                        .or_insert_with(|| SummaryAttack {
                            attack_id: aid.clone(),
                            name: aid.clone(),
                            tactics: vec!["unknown".to_string()],
                            verdict,
                        });
                }
            }
        }

        for (tag_type, values) in &sec.tags {
            let short = short_tag_type(tag_type);
            for val in values {
                tag_map
                    .entry((tag_type.clone(), val.clone(), false))
                    .and_modify(|existing| {
                        if sec_verdict > existing.verdict {
                            existing.verdict = sec_verdict;
                        }
                    })
                    .or_insert_with(|| SummaryTag {
                        tag_type: tag_type.clone(),
                        short_type: short.clone(),
                        value: val.clone(),
                        verdict: sec_verdict,
                        safelisted: false,
                    });
            }
        }

        for (tag_type, values) in &sec.safelisted_tags {
            let short = short_tag_type(tag_type);
            for val in values {
                tag_map
                    .entry((tag_type.clone(), val.clone(), true))
                    .or_insert_with(|| SummaryTag {
                        tag_type: tag_type.clone(),
                        short_type: short.clone(),
                        value: val.clone(),
                        verdict: Verdict::Safe,
                        safelisted: true,
                    });
            }
        }

        for sub in &sec.subsections {
            self.collect_summary_section(
                sub,
                user_classification,
                max_c12n,
                filtered,
                heur_map,
                attack_map,
                tag_map,
            );
        }
    }

    fn is_accessible(&self, doc_c12n: &str, user_c12n: Option<&str>) -> bool {
        let Some(uc) = user_c12n else {
            return true;
        };
        if !self.storage.markings.enforce() {
            return true;
        }
        self.storage
            .markings
            .is_accessible(uc, doc_c12n)
            .unwrap_or(false)
    }
}

#[allow(clippy::too_many_arguments)]
fn build_tree_node_recursive(
    sha256: &str,
    names: Vec<String>,
    is_supplementary: bool,
    files: &BTreeMap<String, FileInfo>,
    file_scores: &HashMap<String, i32>,
    children_by_parent: &HashMap<String, Vec<ChildEdgeGroup>>,
    path_ancestors: &mut HashSet<String>,
    expanded_globally: &mut HashSet<String>,
) -> FileTreeNode {
    let info = files.get(sha256);
    let score = file_scores.get(sha256).copied().unwrap_or(0);
    let file_type = info
        .map(|f| f.file_type.clone())
        .unwrap_or_else(|| "unknown".to_string());
    let size = info.map(|f| f.size).unwrap_or(0);

    let is_cycle = path_ancestors.contains(sha256);
    let already_expanded = expanded_globally.contains(sha256);

    if is_cycle || already_expanded {
        return FileTreeNode {
            sha256: sha256.to_string(),
            name: names,
            file_type,
            size,
            score,
            verdict: Verdict::from_score(score),
            truncated: true,
            is_supplementary,
            children: Vec::new(),
        };
    }

    path_ancestors.insert(sha256.to_string());
    expanded_globally.insert(sha256.to_string());

    let mut children = Vec::new();
    if let Some(child_edges) = children_by_parent.get(sha256) {
        for edge in child_edges {
            children.push(build_tree_node_recursive(
                &edge.sha256,
                edge.names.clone(),
                edge.is_supplementary,
                files,
                file_scores,
                children_by_parent,
                path_ancestors,
                expanded_globally,
            ));
        }
    }

    path_ancestors.remove(sha256);

    FileTreeNode {
        sha256: sha256.to_string(),
        name: names,
        file_type,
        size,
        score,
        verdict: Verdict::from_score(score),
        truncated: false,
        is_supplementary,
        children,
    }
}

fn stage_index(stage: ServiceStage) -> usize {
    match stage {
        ServiceStage::Filter => 0,
        ServiceStage::Extract => 1,
        ServiceStage::Core => 2,
        ServiceStage::Secondary => 3,
        ServiceStage::Post => 4,
    }
}

fn matches_service_selector(selectors: &[String], spec: &ServiceSpec) -> bool {
    selectors.iter().any(|sel| {
        let s = sel.trim();
        !s.is_empty()
            && (s.eq_ignore_ascii_case(&spec.name) || s.eq_ignore_ascii_case(&spec.category))
    })
}

/// Antivirus engines whose answer depends on the signatures loaded now. `disable_cache` alone is not
/// enough: databases written by earlier versions hold these services with caching on.
fn never_cached(service: &str) -> bool {
    [
        "ClamAV",
        "IcapMultiAv",
        "MicrosoftDefender",
        "MetaDefenderCore",
    ]
    .iter()
    .any(|s| s.eq_ignore_ascii_case(service))
}

/// What an online reputation service does not know now, it may know later, so an empty result is not
/// worth reusing.
fn is_online_engine(service: &str) -> bool {
    [
        "MetaDefender",
        "VirusTotal",
        "MicrosoftDefenderCloud",
        "CapeSandbox",
    ]
    .iter()
    .any(|s| s.eq_ignore_ascii_case(service))
}

/// Strict per-service ALLOWLIST of safe user-overridable submission parameters.
///
/// Any parameter not explicitly allowlisted here (including `command`, `fail_closed`,
/// `tenant_id`, `client_id`, `client_secret`, `token_url`, `api_url`, `policy`, `addr`,
/// `api_key`, `base_url`, `url`, `token`, `password`, `submit_on_miss`, etc.) is rejected
/// when supplied via untrusted `params.service_spec`.
fn is_allowed_user_service_param(service_name: &str, param_key: &str) -> bool {
    let svc = service_name.trim().to_ascii_lowercase();
    let key = param_key.trim().to_ascii_lowercase();
    matches!(
        (svc.as_str(), key.as_str()),
        ("safelistbadlist", "drop_safelisted") | ("extract", "max_extracted")
    )
}

pub(crate) fn build_effective_service_params(
    spec: &ServiceSpec,
    params: &SubmissionParams,
) -> BTreeMap<String, serde_json::Value> {
    let mut map = BTreeMap::new();
    for p in &spec.submission_params {
        let val = if !p.value.is_null() {
            p.value.clone()
        } else {
            p.default.clone()
        };
        map.insert(p.name.clone(), val);
    }
    for (k, v) in &spec.config {
        map.insert(k.clone(), v.clone());
    }
    if let Some(overrides) = params.service_spec.get(&spec.name) {
        for (k, v) in overrides {
            if !is_allowed_user_service_param(&spec.name, k) {
                warn!(
                    service = %spec.name,
                    param = %k,
                    "blocked user-supplied override for non-allowlisted service parameter"
                );
                continue;
            }
            let sanitized_val = if spec.name.eq_ignore_ascii_case("Extract")
                && k.trim().eq_ignore_ascii_case("max_extracted")
            {
                let max_cap = u64::from(params.max_extracted.clamp(1, MOST_EXTRACTED));
                let clamped = v.as_u64().unwrap_or(50).clamp(1, max_cap);
                serde_json::Value::from(clamped)
            } else {
                v.clone()
            };
            map.insert(k.clone(), sanitized_val);
        }
    }
    map
}

fn is_valid_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Purely synchronous CPU-bound built-in native services that have no `.await` points
/// inside `execute()` and should be offloaded via `tokio::task::spawn_blocking`.
fn is_sync_cpu_bound_native_service(service_name: &str) -> bool {
    matches!(
        service_name,
        "Characterize"
            | "ScriptDocAnalyzer"
            | "QrCodeReader"
            | "HiddenTextAnalyzer"
            | "ModelInspector"
            | "ProactiveDlp"
            | "CdrSanitizer"
    )
}

/// Deterministic fingerprint of a pinned YARA signature snapshot used for BOTH cache keys
/// and execution (eliminating TOCTOU between `compute_tool_version` and `YaraScannerService`).
/// Match a service's `accepts` or `rejects` pattern. An invalid pattern matches nothing.
///
/// Compiled patterns are kept, because every file of an archive is checked against every service
/// and compiling took longer than scanning.
fn file_type_matches(pattern: &str, file_type: &str) -> bool {
    const MAX_CACHED_PATTERNS: usize = 256;
    static COMPILED: LazyLock<Mutex<HashMap<String, Option<Regex>>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));

    let mut compiled = COMPILED.lock().unwrap_or_else(|e| e.into_inner());
    if !compiled.contains_key(pattern) {
        if compiled.len() >= MAX_CACHED_PATTERNS {
            compiled.clear();
        }
        compiled.insert(pattern.to_string(), Regex::new(pattern).ok());
    }
    let regex = compiled[pattern].clone();
    drop(compiled);
    regex.is_some_and(|re| re.is_match(file_type))
}

fn compute_yara_tool_version(sigs: &[Signature]) -> String {
    let mut map = BTreeMap::new();
    for sig in sigs {
        map.insert(
            sig.id.clone(),
            serde_json::json!([
                sig.last_modified.timestamp_micros(),
                sig.data.len(),
                sig.classification,
                gantry_services::compute_signatures_fingerprint(std::slice::from_ref(sig)),
            ]),
        );
    }
    hash_params(Some("yara"), &map)
}

fn append_ephemeral_edge_result(edges: &mut [SubmissionFileEdge], sha256: &str, result_key: &str) {
    let sha_lower = sha256.to_ascii_lowercase();
    for edge in edges.iter_mut() {
        if edge.sha256.eq_ignore_ascii_case(&sha_lower)
            && !edge.result_keys.iter().any(|k| k == result_key)
        {
            edge.result_keys.push(result_key.to_string());
        }
    }
}

fn make_analysis_error(
    sha256: &str,
    spec: &ServiceSpec,
    params_hash: &str,
    error_type: ErrorType,
    message: String,
    recoverable: bool,
    classification: &str,
) -> AnalysisError {
    let salt = &Uuid::new_v4().simple().to_string()[..8];
    let key = error_cache_key(
        sha256,
        &spec.name,
        &spec.version,
        &format!("{params_hash}_{salt}"),
        error_type.code(),
    );
    AnalysisError {
        key,
        sha256: sha256.to_ascii_lowercase(),
        service_name: spec.name.clone(),
        service_version: spec.version.clone(),
        created: Utc::now(),
        error_type,
        message,
        recoverable,
        classification: classification.to_string(),
    }
}

fn short_tag_type(tag_type: &str) -> String {
    tag_type.rsplit('.').next().unwrap_or(tag_type).to_string()
}

pub(crate) fn file_info_from_ident(
    ident: gantry_identify::IdentifyResult,
    classification: &str,
    expiry_ts: Option<DateTime<Utc>>,
    is_supplementary: bool,
    now: DateTime<Utc>,
) -> FileInfo {
    FileInfo {
        sha256: ident.sha256.to_ascii_lowercase(),
        sha1: ident.sha1.to_ascii_lowercase(),
        md5: ident.md5.to_ascii_lowercase(),
        ssdeep: ident.ssdeep,
        tlsh: None,
        size: ident.size,
        file_type: ident.file_type,
        mime: Some(ident.mime),
        magic: ident.magic,
        entropy: ident.entropy,
        ascii: ident.ascii,
        hex: ident.hex,
        seen_first: now,
        seen_last: now,
        seen_count: 1,
        classification: classification.to_string(),
        expiry_ts,
        is_section_image: false,
        is_supplementary,
        labels: Vec::new(),
        uri_info: None,
    }
}

fn collect_ontology_sections_recursive<'a>(
    markings: &ClassificationEngine,
    result_c12n: &str,
    sections: &'a [ResultSection],
    out: &mut Vec<&'a ResultSection>,
) {
    for sec in sections {
        if markings.enforce()
            && !sec.classification.trim().is_empty()
            && !markings
                .document_dominates(result_c12n, &sec.classification)
                .unwrap_or(false)
        {
            continue;
        }
        out.push(sec);
        if !sec.subsections.is_empty() {
            collect_ontology_sections_recursive(markings, result_c12n, &sec.subsections, out);
        }
    }
}

fn build_ontology_record(
    markings: &ClassificationEngine,
    submission: &Submission,
    file_info: &FileInfo,
    file_name: &str,
    result: &AnalysisResult,
) -> OntologyRecord {
    let mut flat_sections: Vec<&ResultSection> = Vec::new();
    collect_ontology_sections_recursive(
        markings,
        &result.classification,
        &result.sections,
        &mut flat_sections,
    );

    let mut heuristics = Vec::new();
    let mut tags: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut network = Vec::new();

    for sec in &flat_sections {
        if let Some(ref h) = sec.heuristic {
            heuristics.push(OntologyHeuristic {
                heur_id: h.heur_id.clone(),
                name: h.name.clone(),
                score: h.score,
                attack_ids: h.attack_ids.clone(),
                signatures: h.signatures.clone(),
            });
        }
        for (tt, vals) in &sec.tags {
            let entry = tags.entry(tt.clone()).or_default();
            for v in vals {
                if !entry.contains(v) {
                    entry.push(v.clone());
                }
                match tt.as_str() {
                    "network.static.ip" | "network.dynamic.ip" => {
                        network.push(OntologyNetwork {
                            protocol: None,
                            src_ip: None,
                            src_port: None,
                            dest_ip: Some(v.clone()),
                            dest_port: None,
                            domain: None,
                            uri: None,
                            pid: None,
                            timestamp: Some(result.created),
                        });
                    }
                    "network.static.domain" | "network.dynamic.domain" => {
                        network.push(OntologyNetwork {
                            protocol: None,
                            src_ip: None,
                            src_port: None,
                            dest_ip: None,
                            dest_port: None,
                            domain: Some(v.clone()),
                            uri: None,
                            pid: None,
                            timestamp: Some(result.created),
                        });
                    }
                    "network.static.uri" | "network.dynamic.uri" => {
                        network.push(OntologyNetwork {
                            protocol: None,
                            src_ip: None,
                            src_port: None,
                            dest_ip: None,
                            dest_port: None,
                            domain: None,
                            uri: Some(v.clone()),
                            pid: None,
                            timestamp: Some(result.created),
                        });
                    }
                    _ => {}
                }
            }
        }
    }

    OntologyRecord {
        odm_type: "Assemblyline Result Ontology".to_string(),
        odm_version: "1.14".to_string(),
        classification: result.classification.clone(),
        file: OntologyFile {
            sha256: file_info.sha256.clone(),
            sha1: file_info.sha1.clone(),
            md5: file_info.md5.clone(),
            size: file_info.size,
            file_type: file_info.file_type.clone(),
            names: vec![file_name.to_string()],
        },
        submission: OntologySubmission {
            sid: submission.sid.clone(),
            date: Some(submission.times.submitted),
            source_system: Some("gantry".to_string()),
            metadata: submission.metadata.clone(),
        },
        service: OntologyService {
            name: result.service_name.clone(),
            version: result.service_version.clone(),
            tool_version: result.service_tool_version.clone(),
        },
        results: OntologyResults {
            score: result.score,
            verdict: Verdict::from_score(result.score),
            sections_count: flat_sections.len(),
        },
        heuristics,
        tags,
        processes: Vec::new(),
        network,
    }
}

pub(crate) fn compute_expiry_ts(
    ttl_days: u32,
    default_ttl_days: u32,
    now: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    let days = if ttl_days > 0 {
        ttl_days
    } else {
        default_ttl_days
    };
    if days > 0 {
        let clamped_days = i64::from(days.min(MAX_TTL_DAYS));
        ChronoDuration::try_days(clamped_days).and_then(|d| now.checked_add_signed(d))
    } else {
        None
    }
}
