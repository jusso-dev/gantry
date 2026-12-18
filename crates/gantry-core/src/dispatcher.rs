use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use futures::future::join_all;
use gantry_identify::identify_bytes_with_name;
use gantry_models::{
    error_cache_key, hash_params, lookup_attack, result_cache_key, AnalysisError, AnalysisResult,
    BodyFormat, ErrorType, ExtractedFile, FileInfo, FileTreeNode, LiveEvent, OntologyFile,
    OntologyHeuristic, OntologyNetwork, OntologyRecord, OntologyResults, OntologyService,
    OntologySubmission, ResultSection, SectionHeuristic, ServiceSpec, ServiceStage, Submission,
    SubmissionEvent, SubmissionFull, SubmissionParams, SubmissionState, SubmissionSummary,
    SummaryAttack, SummaryHeuristic, SummaryTag, Verdict,
};
use gantry_services::{
    ExtractedArtifact, ListLookup, ListMatch, ServiceRequest, SignatureProvider,
};
use gantry_store::{BlobStore, Storage, SubmissionFileEdge};
use regex::Regex;
use tokio::sync::Semaphore;
use tracing::{debug, warn};
use uuid::Uuid;

use crate::adapters::{StoreListLookup, StoreSignatureProvider};
use crate::alerter::Alerter;
use crate::config::EngineConfig;
use crate::error::{CoreError, CoreResult};
use crate::registry::{ExternalTask, ServiceRegistry};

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

struct WorkItem {
    sha256: String,
    file_name: String,
    depth: u32,
    ancestors: HashSet<String>,
    temp_data: BTreeMap<String, serde_json::Value>,
}

struct ExecutedServiceData {
    spec: ServiceSpec,
    params_hash: String,
    tool_version: Option<String>,
    classification_override: Option<String>,
    sections: Vec<ResultSection>,
    native_extracted: Vec<ExtractedArtifact>,
    external_extracted: Vec<ExtractedFile>,
    external_supplementary: Vec<ExtractedFile>,
    drop_file: bool,
    temp_data_updates: BTreeMap<String, serde_json::Value>,
}

enum StageExecOutcome {
    CacheHit(AnalysisResult),
    Executed(ExecutedServiceData),
    Failed(AnalysisError),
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
        self.dispatch_submission_with_blobs(submission, HashMap::new())
            .await
    }

    /// Execute the full multi-stage recursive pipeline for `submission` with optional
    /// in-memory `prefetched_blobs` (avoids redundant disk reads on the hot path and keeps
    /// live malware/EICAR samples analyzable even if host AV quarantines blobs on disk).
    pub async fn dispatch_submission_with_blobs(
        &self,
        mut submission: Submission,
        mut prefetched_blobs: HashMap<String, Arc<Vec<u8>>>,
    ) -> CoreResult<Submission> {
        let sid = submission.sid.clone();
        let max_depth = if submission.params.max_depth == 0 {
            self.config.default_max_extraction_depth
        } else {
            submission.params.max_depth
        };
        let max_extracted = if submission.params.max_extracted == 0 {
            self.config.default_max_extracted
        } else {
            submission.params.max_extracted
        };
        let max_supplementary = submission.params.max_supplementary;

        let initial_temp_data: BTreeMap<String, serde_json::Value> = submission
            .params
            .initial_data
            .as_deref()
            .and_then(|raw| serde_json::from_str::<BTreeMap<String, serde_json::Value>>(raw).ok())
            .unwrap_or_default();

        let submitter_c12n = self.resolve_submitter_classification(&submission);

        let mut analyzed_files: HashSet<String> = HashSet::new();
        let mut all_file_shas: HashSet<String> = HashSet::new();
        let mut total_extracted: u32 = 0;
        let mut total_supplementary: u32 = 0;
        let mut result_keys: Vec<String> = Vec::new();
        let mut result_keys_set: HashSet<String> = HashSet::new();
        let mut error_keys: Vec<String> = Vec::new();
        let mut error_keys_set: HashSet<String> = HashSet::new();
        let mut per_file_scores: HashMap<String, i32> = HashMap::new();
        let mut work_queue: VecDeque<WorkItem> = VecDeque::new();

        for root in &submission.files {
            let sha = root.sha256.to_ascii_lowercase();
            all_file_shas.insert(sha.clone());
            let mut ancestors = HashSet::new();
            ancestors.insert(sha.clone());
            work_queue.push_back(WorkItem {
                sha256: sha,
                file_name: root.name.clone(),
                depth: 0,
                ancestors,
                temp_data: initial_temp_data.clone(),
            });
        }

        let service_sem = Arc::new(Semaphore::new(
            self.config.max_concurrent_services_per_file.max(1),
        ));

        while let Some(item) = work_queue.pop_front() {
            if !analyzed_files.insert(item.sha256.clone()) {
                continue;
            }

            let file_info = match self.storage.db.get_file(&item.sha256)? {
                Some(f) => f,
                None => {
                    self.record_dispatch_error(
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
                }
            };

            let file_bytes = if let Some(cached_blob) = prefetched_blobs.get(&item.sha256) {
                cached_blob.clone()
            } else {
                match self.storage.filestore.get(&item.sha256).await {
                    Ok(Some(b)) => Arc::new(b),
                    Ok(None) => {
                        self.record_dispatch_error(
                            &sid,
                            &item.sha256,
                            "Dispatcher",
                            "0.1.0",
                            ErrorType::Exception,
                            format!("file blob missing in filestore for {}", item.sha256),
                            &submission.classification,
                            &mut error_keys,
                            &mut error_keys_set,
                        );
                        continue;
                    }
                    Err(err) => {
                        self.record_dispatch_error(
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

            let mut file_temp_data = item.temp_data.clone();
            let mut file_dropped = false;

            for (stage_idx, stage) in ServiceStage::ALL.iter().enumerate() {
                let stage_services = &schedule[stage_idx];
                if stage_services.is_empty() {
                    continue;
                }

                // Execute all services in this stage concurrently (bounded by semaphore).
                let futs = stage_services.iter().map(|spec| {
                    let spec = spec.clone();
                    let sid = sid.clone();
                    let sha256 = item.sha256.clone();
                    let file_name = item.file_name.clone();
                    let file_info = file_info.clone();
                    let file_bytes = file_bytes.clone();
                    let temp_data = file_temp_data.clone();
                    let params = submission.params.clone();
                    let sub_c12n = submission.classification.clone();
                    let depth = item.depth;
                    let sem = service_sem.clone();
                    async move {
                        let _permit = sem.acquire_owned().await.ok();
                        self.run_or_fetch_service(
                            &sid, &sha256, &file_name, file_info, file_bytes, depth, max_depth,
                            &params, &sub_c12n, temp_data, spec,
                        )
                        .await
                    }
                });

                let outcomes = join_all(futs).await;

                for outcome in outcomes {
                    match outcome {
                        StageExecOutcome::CacheHit(cached) => {
                            for (k, v) in &cached.temp_submission_data {
                                file_temp_data.insert(k.clone(), v.clone());
                            }

                            if result_keys_set.insert(cached.key.clone()) {
                                result_keys.push(cached.key.clone());
                                *per_file_scores.entry(item.sha256.clone()).or_insert(0) =
                                    per_file_scores
                                        .get(&item.sha256)
                                        .copied()
                                        .unwrap_or(0)
                                        .saturating_add(cached.score);
                            }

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

                            // Schedule cached extracted children & record supplementary edges for this submission.
                            for supp in &cached.supplementary {
                                let _ = self.storage.db.upsert_submission_file_edge(
                                    &SubmissionFileEdge {
                                        sid: sid.clone(),
                                        sha256: supp.sha256.to_ascii_lowercase(),
                                        parent_sha256: Some(item.sha256.clone()),
                                        name: supp.name.clone(),
                                        depth: item.depth.saturating_add(1),
                                        is_supplementary: true,
                                        result_keys: Vec::new(),
                                    },
                                );
                            }

                            for ext in &cached.extracted {
                                self.schedule_extracted_child(
                                    &sid,
                                    &item,
                                    &ext.sha256,
                                    &ext.name,
                                    &cached.service_name,
                                    &cached.service_version,
                                    max_depth,
                                    max_extracted,
                                    &submission.classification,
                                    &file_temp_data,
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
                            for (k, v) in &exec.temp_data_updates {
                                file_temp_data.insert(k.clone(), v.clone());
                            }

                            // 1. Persist native extracted/supplementary artifacts & schedule children.
                            let mut extracted_files = exec.external_extracted;
                            let mut supplementary_files = exec.external_supplementary;

                            for art in exec.native_extracted {
                                if art.data.is_empty() {
                                    continue;
                                }
                                let ident = identify_bytes_with_name(&art.data, Some(&art.name));
                                let child_sha = ident.sha256.to_ascii_lowercase();
                                let child_c12n = art
                                    .classification
                                    .as_deref()
                                    .and_then(|c| {
                                        self.storage.markings.normalize_classification(c, true).ok()
                                    })
                                    .unwrap_or_else(|| submission.classification.clone());

                                if art.is_supplementary {
                                    if total_supplementary >= max_supplementary {
                                        continue;
                                    }
                                    total_supplementary = total_supplementary.saturating_add(1);
                                }

                                if let Err(err) =
                                    self.storage.filestore.put(&child_sha, &art.data).await
                                {
                                    warn!(error = %err, sha256 = %child_sha, "failed to store extracted blob");
                                }
                                prefetched_blobs
                                    .entry(child_sha.clone())
                                    .or_insert_with(|| Arc::new(art.data));

                                let now = Utc::now();
                                let child_info = file_info_from_ident(
                                    ident,
                                    &child_c12n,
                                    submission.expiry_ts,
                                    art.is_supplementary,
                                    now,
                                );
                                let _ = self.storage.db.save_or_freshen_file(
                                    &child_info,
                                    Some(&self.storage.markings),
                                );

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
                                    let _ = self.storage.db.upsert_submission_file_edge(
                                        &SubmissionFileEdge {
                                            sid: sid.clone(),
                                            sha256: child_sha.clone(),
                                            parent_sha256: Some(item.sha256.clone()),
                                            name: art.name.clone(),
                                            depth: item.depth.saturating_add(1),
                                            is_supplementary: true,
                                            result_keys: Vec::new(),
                                        },
                                    );
                                    supplementary_files.push(ext_rec);
                                } else {
                                    extracted_files.push(ext_rec);
                                }
                            }

                            // Handle external supplementary edges.
                            for supp in &supplementary_files {
                                let _ = self.storage.db.upsert_submission_file_edge(
                                    &SubmissionFileEdge {
                                        sid: sid.clone(),
                                        sha256: supp.sha256.to_ascii_lowercase(),
                                        parent_sha256: Some(item.sha256.clone()),
                                        name: supp.name.clone(),
                                        depth: item.depth.saturating_add(1),
                                        is_supplementary: true,
                                        result_keys: Vec::new(),
                                    },
                                );
                            }

                            // 2. Post-process sections: ATT&CK enrichment, signature/tag safelist & badlist.
                            self.post_process_sections(&exec.spec.name, &mut exec.sections)
                                .await;

                            let score = exec
                                .sections
                                .iter()
                                .map(ResultSection::total_score)
                                .fold(0i32, i32::saturating_add);

                            // 3. Build deterministic or cache-busted key and persist AnalysisResult.
                            let effective_params_hash =
                                if submission.params.ignore_cache || exec.spec.disable_cache {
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

                            let res_c12n = exec
                                .classification_override
                                .as_deref()
                                .unwrap_or(&exec.spec.default_result_classification);
                            let final_c12n = self
                                .storage
                                .markings
                                .max_classification(&submission.classification, res_c12n)
                                .unwrap_or_else(|_| submission.classification.clone());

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
                                temp_submission_data: exec.temp_data_updates,
                                partial: false,
                                service_context: None,
                            };

                            if let Err(err) = self.storage.db.put_result(&analysis_result) {
                                warn!(error = %err, key = %res_key, "failed to persist analysis result");
                            }

                            // Update heuristic hit statistics in datastore.
                            self.update_heuristic_stats(&analysis_result.sections, now);

                            // Build and persist OntologyRecord.
                            let ontology = build_ontology_record(
                                &submission,
                                &file_info,
                                &item.file_name,
                                &analysis_result,
                            );
                            let ont_key = format!("{sid}.{res_key}");
                            if let Err(err) = self.storage.db.put_ontology(&ont_key, &ontology) {
                                warn!(error = %err, key = %ont_key, "failed to persist ontology record");
                            }

                            if result_keys_set.insert(res_key.clone()) {
                                result_keys.push(res_key.clone());
                                *per_file_scores.entry(item.sha256.clone()).or_insert(0) =
                                    per_file_scores
                                        .get(&item.sha256)
                                        .copied()
                                        .unwrap_or(0)
                                        .saturating_add(score);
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

                            // 4. Schedule extracted children for recursive analysis.
                            for ext in &extracted_files {
                                self.schedule_extracted_child(
                                    &sid,
                                    &item,
                                    &ext.sha256,
                                    &ext.name,
                                    &exec.spec.name,
                                    &exec.spec.version,
                                    max_depth,
                                    max_extracted,
                                    &submission.classification,
                                    &file_temp_data,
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
                            let _ = self.storage.db.put_error(&err_doc);
                            if error_keys_set.insert(err_doc.key.clone()) {
                                error_keys.push(err_doc.key.clone());
                            }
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
                }

                if file_dropped {
                    debug!(sid = %sid, sha256 = %item.sha256, "file dropped by Filter stage; skipping remaining stages");
                    break;
                }
            }
        }

        // Finalize submission document.
        let max_score = per_file_scores.values().copied().max().unwrap_or(0);
        submission.max_score = max_score;
        submission.verdict = Verdict::from_score(max_score);
        submission.file_count = all_file_shas.len().max(submission.files.len()) as u32;
        submission.results = result_keys;
        submission.errors = error_keys;
        submission.error_count = submission.errors.len() as u32;
        submission.state = SubmissionState::Completed;
        submission.times.completed = Some(Utc::now());

        self.storage.db.put_submission(&submission)?;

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
        sid: &str,
        sha256: &str,
        file_name: &str,
        file_info: FileInfo,
        file_bytes: Arc<Vec<u8>>,
        depth: u32,
        max_depth: u32,
        params: &SubmissionParams,
        submission_c12n: &str,
        temp_data: BTreeMap<String, serde_json::Value>,
        spec: ServiceSpec,
    ) -> StageExecOutcome {
        let effective_params = build_effective_service_params(&spec, params);
        let mut cache_hash_map = effective_params.clone();
        cache_hash_map.insert(
            "__deep_scan".to_string(),
            serde_json::Value::Bool(params.deep_scan),
        );

        let tool_version = self.compute_tool_version(&spec.name);
        let params_hash = hash_params(tool_version.as_deref(), &cache_hash_map);

        // Result cache check (unless ignore_cache or service.disable_cache).
        // Only reuse a cached result if its classification is accessible at the current submission's clearance
        // so higher-classified cached findings never leak into lower-classified submissions.
        if !params.ignore_cache && !spec.disable_cache {
            let candidate_key = result_cache_key(sha256, &spec.name, &spec.version, &params_hash);
            if let Ok(Some(cached)) = self.storage.db.get_result(&candidate_key) {
                let c12n_ok = self
                    .storage
                    .markings
                    .is_accessible(&params.classification, &cached.classification)
                    .unwrap_or(false);
                if c12n_ok && self.verify_cached_result_integrity(&cached).await {
                    debug!(
                        sid,
                        sha256,
                        service = %spec.name,
                        key = %candidate_key,
                        "reusing cached service result"
                    );
                    return StageExecOutcome::CacheHit(cached);
                }
            }
        }

        let timeout = Duration::from_secs(spec.timeout.max(1));
        let start = Instant::now();

        if let Some(native_svc) = self.registry.get_native(&spec.name) {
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
                lists: self.lists.clone(),
                signatures: self.signatures.clone(),
            };

            let res = tokio::time::timeout(timeout, native_svc.execute(&req)).await;
            let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;

            match res {
                Ok(Ok(output)) => {
                    self.registry
                        .record_run_stats(&spec.name, elapsed_ms, false);
                    StageExecOutcome::Executed(ExecutedServiceData {
                        spec,
                        params_hash,
                        tool_version,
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

    /// Build a deterministic `tool_version` string for signature-driven services so
    /// result caches invalidate automatically whenever deployed signatures change.
    fn compute_tool_version(&self, service_name: &str) -> Option<String> {
        if !service_name.eq_ignore_ascii_case("YaraScanner") {
            return None;
        }
        let sigs = self.signatures.deployed_signatures();
        let mut map = BTreeMap::new();
        for sig in sigs {
            map.insert(
                sig.id,
                serde_json::json!([sig.last_modified.timestamp_micros(), sig.data.len()]),
            );
        }
        Some(hash_params(Some("yara"), &map))
    }

    async fn verify_cached_result_integrity(&self, cached: &AnalysisResult) -> bool {
        for ext in cached.extracted.iter().chain(cached.supplementary.iter()) {
            let sha = ext.sha256.to_ascii_lowercase();
            let has_meta = self.storage.db.get_file(&sha).ok().flatten().is_some();
            if !has_meta {
                return false;
            }
            let has_blob = self.storage.filestore.exists(&sha).await.unwrap_or(false);
            if !has_blob {
                return false;
            }
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn schedule_extracted_child(
        &self,
        sid: &str,
        parent: &WorkItem,
        child_sha_raw: &str,
        child_name: &str,
        service_name: &str,
        service_version: &str,
        max_depth: u32,
        max_extracted: u32,
        classification: &str,
        temp_data: &BTreeMap<String, serde_json::Value>,
        all_file_shas: &mut HashSet<String>,
        total_extracted: &mut u32,
        work_queue: &mut VecDeque<WorkItem>,
        error_keys: &mut Vec<String>,
        error_keys_set: &mut HashSet<String>,
    ) {
        let child_sha = child_sha_raw.to_ascii_lowercase();
        if child_sha.is_empty() {
            return;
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

        let _ = self
            .storage
            .db
            .upsert_submission_file_edge(&SubmissionFileEdge {
                sid: sid.to_string(),
                sha256: child_sha.clone(),
                parent_sha256: Some(parent.sha256.clone()),
                name: child_name.to_string(),
                depth: next_depth,
                is_supplementary: false,
                result_keys: Vec::new(),
            });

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

        let mut child_ancestors = parent.ancestors.clone();
        child_ancestors.insert(child_sha.clone());
        work_queue.push_back(WorkItem {
            sha256: child_sha,
            file_name: child_name.to_string(),
            depth: next_depth,
            ancestors: child_ancestors,
            temp_data: temp_data.clone(),
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn record_dispatch_error(
        &self,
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
        let _ = self.storage.db.put_error(&err);
        if error_keys_set.insert(key.clone()) {
            error_keys.push(key.clone());
        }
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

        for spec in all_specs {
            if !spec.enabled {
                continue;
            }
            if !spec.is_external && self.registry.get_native(&spec.name).is_none() {
                continue;
            }

            // Classification visibility check.
            if self.storage.markings.enforce()
                && !self
                    .storage
                    .markings
                    .is_accessible(submitter_c12n, &spec.default_result_classification)
                    .unwrap_or(false)
            {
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
                Regex::new(&spec.accepts)
                    .map(|re| re.is_match(file_type))
                    .unwrap_or(false)
            };
            if !accepted {
                continue;
            }

            let rejected = spec
                .rejects
                .as_deref()
                .filter(|r| !r.is_empty())
                .and_then(|pat| Regex::new(pat).ok())
                .is_some_and(|re| re.is_match(file_type));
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
        if let Ok(Some(user)) = self.storage.db.get_user(&submission.params.submitter) {
            if !user.classification.is_empty() {
                return user.classification;
            }
        }
        submission.classification.clone()
    }

    /// Enrich heuristics with ATT&CK metadata, suppress safelisted signatures/tags,
    /// and boost score if any extracted IOC tag matches the badlist.
    async fn post_process_sections(&self, service_name: &str, sections: &mut Vec<ResultSection>) {
        let mut badlist_tag_hits: Vec<(String, String, ListMatch)> = Vec::new();
        let skip_badlist_check = service_name.eq_ignore_ascii_case("SafelistBadlist");

        for sec in sections.iter_mut() {
            self.post_process_section_recursive(sec, skip_badlist_check, &mut badlist_tag_hits)
                .await;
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
                if !m.classification.is_empty() {
                    max_badlist_c12n = Some(match max_badlist_c12n {
                        Some(prev) => self
                            .storage
                            .markings
                            .max_classification(&prev, &m.classification)
                            .unwrap_or(prev),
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
                });
                sections.push(sec);
            }
        }
    }

    fn post_process_section_recursive<'a>(
        &'a self,
        sec: &'a mut ResultSection,
        skip_badlist_check: bool,
        badlist_hits: &'a mut Vec<(String, String, ListMatch)>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            // 1. Heuristic ATT&CK enrichment & signature safelist suppression.
            if let Some(ref mut heur) = sec.heuristic {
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

                // Zeroize heuristic if all triggered signatures are safelisted.
                if !heur.signatures.is_empty() {
                    let all_safe = heur
                        .signatures
                        .keys()
                        .all(|sig_name| self.lists.check_safelist_signature(sig_name).is_some());
                    if all_safe {
                        heur.score = 0;
                    }
                }
            }

            // 2. Check extracted tags against Safelist & Badlist.
            let had_tags_originally = !sec.tags.is_empty();
            let mut kept_tags: BTreeMap<String, Vec<String>> = BTreeMap::new();

            let original_tags = std::mem::take(&mut sec.tags);
            for (tag_type, values) in original_tags {
                let mut kept_vals = Vec::new();
                for val in values {
                    if self
                        .lists
                        .check_safelist_tag(&tag_type, &val)
                        .await
                        .is_some()
                    {
                        let sl = sec.safelisted_tags.entry(tag_type.clone()).or_default();
                        if !sl.contains(&val) {
                            sl.push(val);
                        }
                        continue;
                    }

                    if !skip_badlist_check
                        && tag_type != "file.rule.badlist"
                        && tag_type != "file.rule.safelist"
                    {
                        if let Some(m) = self.lists.check_badlist_tag(&tag_type, &val).await {
                            badlist_hits.push((tag_type.clone(), val.clone(), m));
                        }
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
                self.post_process_section_recursive(sub, skip_badlist_check, badlist_hits)
                    .await;
            }
        })
    }

    fn update_heuristic_stats(&self, sections: &[ResultSection], now: DateTime<Utc>) {
        for sec in sections {
            if let Some(ref h) = sec.heuristic {
                if let Ok(Some(mut def)) = self.storage.db.get_heuristic(&h.heur_id) {
                    def.stats.record_hit(h.score, now);
                    let _ = self.storage.db.put_heuristic(&def);
                }
            }
            if !sec.subsections.is_empty() {
                self.update_heuristic_stats(&sec.subsections, now);
            }
        }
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
        let Some(submission) = self.storage.db.get_submission(sid)? else {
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
        let raw_files = self.storage.db.get_files_batch(&all_shas)?;
        let files: BTreeMap<String, FileInfo> = raw_files
            .into_iter()
            .filter(|(_, f)| self.is_accessible(&f.classification, user_classification))
            .collect();

        let raw_results = self.storage.db.get_results_batch(&submission.results)?;
        let results: BTreeMap<String, AnalysisResult> = raw_results
            .into_iter()
            .filter(|(_, r)| self.is_accessible(&r.classification, user_classification))
            .collect();

        let raw_errors = self.storage.db.get_errors_batch(&submission.errors)?;
        let errors: BTreeMap<String, AnalysisError> = raw_errors
            .into_iter()
            .filter(|(_, e)| self.is_accessible(&e.classification, user_classification))
            .collect();

        let file_tree = self.build_file_tree_from_loaded(
            &submission,
            &edges,
            &files,
            &results,
            user_classification.is_some(),
        );
        let summary = self.build_summary_from_loaded(&submission, &results, user_classification);

        Ok(Some(SubmissionFull {
            submission,
            files,
            results,
            errors,
            file_tree,
            summary,
        }))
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
        let raw_files = self.storage.db.get_files_batch(&all_shas)?;
        let files: BTreeMap<String, FileInfo> = raw_files
            .into_iter()
            .filter(|(_, f)| self.is_accessible(&f.classification, user_classification))
            .collect();

        let raw_results = self.storage.db.get_results_batch(&submission.results)?;
        let results: BTreeMap<String, AnalysisResult> = raw_results
            .into_iter()
            .filter(|(_, r)| self.is_accessible(&r.classification, user_classification))
            .collect();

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
            if let Ok(max_c) = self
                .storage
                .markings
                .max_classification(&summary.classification, &res.classification)
            {
                summary.classification = max_c;
            }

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
        if let Ok(m) = self
            .storage
            .markings
            .max_classification(max_c12n, &sec.classification)
        {
            *max_c12n = m;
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

/// Service configuration keys that control outbound endpoints, credentials, or
/// external sample upload behavior and must NEVER be overridden by untrusted submission params.
const RESTRICTED_SERVICE_PARAM_KEYS: &[&str] = &[
    "base_url",
    "url",
    "addr",
    "endpoint",
    "host",
    "port",
    "api_key",
    "apikey",
    "token",
    "bearer_token",
    "secret",
    "secret_header",
    "password",
    "submit_on_miss",
    "dangerzone_cmd",
];

fn build_effective_service_params(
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
            let lower = k.trim().to_ascii_lowercase();
            if RESTRICTED_SERVICE_PARAM_KEYS.contains(&lower.as_str()) {
                warn!(
                    service = %spec.name,
                    param = %k,
                    "blocked user-supplied override for restricted service parameter"
                );
                continue;
            }
            map.insert(k.clone(), v.clone());
        }
    }
    map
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

fn build_ontology_record(
    submission: &Submission,
    file_info: &FileInfo,
    file_name: &str,
    result: &AnalysisResult,
) -> OntologyRecord {
    let mut flat_sections = Vec::new();
    for sec in &result.sections {
        sec.flatten_into(0, &mut flat_sections);
    }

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
        Some(now + ChronoDuration::days(i64::from(days)))
    } else {
        None
    }
}
