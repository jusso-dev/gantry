use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use gantry_identify::identify_bytes_with_name;
use gantry_markings::ClassificationEngine;
use gantry_models::{
    generate_sid, AnalysisResult, ContainedFile, ResultSection, Submission, SubmissionFile,
    SubmissionParams, SubmissionState, SubmissionTimes, SubmissionVerdictVotes, Verdict,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::dispatcher::{compute_expiry_ts, file_info_from_ident, EphemeralDispatchResult};
use crate::error::{CoreError, CoreResult};
use crate::ingester::GantryEngine;
use crate::release_scan::EngineRun;

/// Most embedded files unpacked from one file during an ingress scan.
const MAX_RELEASE_SCAN_FILES: u32 = 500;

fn default_ingress_timeout_secs() -> u64 {
    30
}

/// Controls whether a fast-path ingress scan retains its submission & alert in the datastore.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersistMode {
    /// Always keep the submission record (and alert if score >= threshold).
    Always,
    /// Only persist submissions/alerts whose score meets or exceeds `alert_threshold`.
    #[default]
    MaliciousOnly,
    /// Ephemeral scan: never retain submission or alert records in SQLite.
    Never,
}

/// Options governing synchronous Strelka-style bulk/email/network fast-path scanning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngressOptions {
    pub filename: String,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub classification: Option<String>,
    #[serde(default)]
    pub persist: PersistMode,
    #[serde(default = "default_ingress_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
    /// Services to leave out of this scan, by name or category.
    #[serde(default)]
    pub excluded_services: Vec<String>,
    /// Wait for a free scan slot, up to `timeout_secs`, instead of failing when the queue is full.
    #[serde(default)]
    pub wait_for_slot: bool,
}

impl Default for IngressOptions {
    fn default() -> Self {
        Self {
            filename: "unnamed.bin".to_string(),
            source: None,
            classification: None,
            persist: PersistMode::MaliciousOnly,
            timeout_secs: default_ingress_timeout_secs(),
            metadata: BTreeMap::new(),
            excluded_services: Vec::new(),
            wait_for_slot: false,
        }
    }
}

/// Flat file metadata snapshot inside `StrelkaScanEvent`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StrelkaFileInfo {
    pub name: String,
    pub size: u64,
    pub sha256: String,
    pub sha1: String,
    pub md5: String,
    pub ssdeep: String,
    pub file_type: String,
    pub mime: String,
    pub entropy: f64,
}

/// Flat scan verdict, timing, heuristic, signature, and tag summary inside `StrelkaScanEvent`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StrelkaScanSummary {
    pub verdict: Verdict,
    pub score: i32,
    pub malicious: bool,
    pub elapsed_ms: u64,
    pub services_run: Vec<String>,
    pub heuristics: Vec<String>,
    pub signatures: Vec<String>,
    pub attack_ids: Vec<String>,
    pub tags: BTreeMap<String, Vec<String>>,
    pub extracted_count: u32,
    /// Every expected malware engine returned a verdict and all contents were inspected.
    /// When `false`, a low score does not mean the file is clean.
    #[serde(default)]
    pub complete: bool,
    #[serde(default)]
    pub engines: Vec<EngineRun>,
    #[serde(default)]
    pub incomplete_reasons: Vec<String>,
    /// The scan is incomplete for a reason that has nothing to do with the file, so trying again
    /// later may succeed.
    #[serde(skip)]
    pub outage: bool,
    /// The file scored as malicious on findings the caller is not cleared to see.
    #[serde(skip)]
    pub withheld_detection: bool,
    /// Stages that errored, timed out or skipped content. When this is not empty, `score` covers
    /// only part of the file and must never be read as a clean verdict.
    #[serde(default)]
    pub failed_services: Vec<String>,
}

impl StrelkaScanSummary {
    /// Reason to hold the file when the scan did not cover all of it.
    pub fn incomplete_reason(&self) -> Option<String> {
        (!self.failed_services.is_empty()).then(|| {
            format!(
                "Malware scan incomplete ({} failed); held fail-closed for manual review",
                self.failed_services.join(", ")
            )
        })
    }
}

/// Target Strelka-inspired flat JSON scan event returned by `GantryEngine::scan_ingress`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StrelkaScanEvent {
    pub timestamp: DateTime<Utc>,
    pub event_id: String,
    pub source: Option<String>,
    pub file: StrelkaFileInfo,
    pub scan: StrelkaScanSummary,
    pub submission_id: Option<String>,
    pub alert_created: bool,
    #[serde(default)]
    pub classification: String,
    pub metadata: BTreeMap<String, String>,
    /// The hashes of the file and of all that was unpacked from it.
    #[serde(skip)]
    pub contents: Vec<ContainedFile>,
}

/// The files that a scan saw, without pictures and text that Gantry itself made of them.
fn contents_of(scan: &EphemeralDispatchResult, name: &str) -> Vec<ContainedFile> {
    let names: HashMap<&str, &str> = scan
        .edges
        .iter()
        .map(|edge| (edge.sha256.as_str(), edge.name.as_str()))
        .collect();
    let files = scan.files.values().filter(|file| !file.is_supplementary);
    files
        .map(|file| ContainedFile {
            sha256: file.sha256.clone(),
            sha1: file.sha1.clone(),
            md5: file.md5.clone(),
            name: names.get(file.sha256.as_str()).unwrap_or(&name).to_string(),
        })
        .collect()
}

impl GantryEngine {
    /// Execute a synchronous low-latency triage scan suitable for inline email gateways,
    /// ICAP proxies, and Zeek/Suricata network taps, returning a flat `StrelkaScanEvent`.
    ///
    /// - `PersistMode::Never` and pre-verdict `PersistMode::MaliciousOnly` execute through
    ///   a pure in-memory ephemeral dispatch path that writes NOTHING to SQLite (`files`,
    ///   `results`, `errors`, `submissions`, `alerts`), `filestore`, or `EventHub`/SIEM sinks
    ///   unless persistence is explicitly confirmed (`PersistMode::MaliciousOnly` with
    ///   `score >= alert_threshold`).
    /// - Resolves the caller's actual clearance from `db.get_user(username)` (failing closed
    ///   to `unrestricted()` for non-user system actors) and enforces BOTH `is_accessible` and
    ///   `document_dominates` recursively across results, sections, and nested subsections.
    pub async fn scan_ingress(
        &self,
        bytes: Vec<u8>,
        opts: IngressOptions,
        username: &str,
    ) -> CoreResult<StrelkaScanEvent> {
        self.scan_ingress_for_user(bytes, opts, username, None)
            .await
    }

    /// Execute a synchronous low-latency triage scan with an explicit optional `caller_clearance`
    /// override (e.g. from an authenticated HTTP caller's `user.classification`).
    pub async fn scan_ingress_for_user(
        &self,
        bytes: Vec<u8>,
        opts: IngressOptions,
        username: &str,
        caller_clearance: Option<&str>,
    ) -> CoreResult<StrelkaScanEvent> {
        let started = Instant::now();
        let size = bytes.len() as u64;
        if size > self.config().max_file_size {
            return Err(CoreError::FileTooLarge {
                size,
                max_size: self.config().max_file_size,
            });
        }

        let effective_caller_c12n =
            self.resolve_ingress_caller_clearance(username, caller_clearance)?;

        let filename = if opts.filename.trim().is_empty() {
            "unnamed.bin".to_string()
        } else {
            opts.filename.clone()
        };

        let ident = identify_bytes_with_name(&bytes, Some(&filename));
        let file_snapshot = StrelkaFileInfo {
            name: filename.clone(),
            size: ident.size,
            sha256: ident.sha256.to_ascii_lowercase(),
            sha1: ident.sha1.clone(),
            md5: ident.md5.clone(),
            ssdeep: ident.ssdeep.clone(),
            file_type: ident.file_type.clone(),
            mime: ident.mime.clone(),
            entropy: ident.entropy,
        };

        let mut metadata = opts.metadata.clone();
        if let Some(ref src) = opts.source {
            if !src.trim().is_empty() {
                metadata
                    .entry("source".to_string())
                    .or_insert_with(|| src.clone());
            }
        }

        let raw_c12n = opts
            .classification
            .as_deref()
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .unwrap_or("");
        let normalized_c12n = self.normalize_submission_classification(raw_c12n)?;

        let description = match opts.source.as_deref().filter(|s| !s.trim().is_empty()) {
            Some(src) => format!("Ingress scan ({src}): {filename}"),
            None => format!("Ingress scan: {filename}"),
        };

        let mut params = SubmissionParams {
            classification: normalized_c12n.clone(),
            description,
            submission_type: "INGRESS".to_string(),
            generate_alert: false,
            // A verdict cached before an engine was configured, or before its definitions were
            // updated, is not evidence that the engine has scanned this file.
            ignore_cache: true,
            ..Default::default()
        };
        params.services.excluded = opts.excluded_services.clone();
        // The default limits suit triage. A scan that gates release has to cover large archives,
        // because anything it leaves out holds the whole file.
        params.max_extracted = MAX_RELEASE_SCAN_FILES;
        params.service_spec.insert(
            "Extract".to_string(),
            BTreeMap::from([(
                "max_extracted".to_string(),
                serde_json::Value::from(MAX_RELEASE_SCAN_FILES),
            )]),
        );
        if !username.trim().is_empty() {
            params.submitter = username.to_string();
        }

        let timeout = Duration::from_secs(opts.timeout_secs.max(1));
        let alert_threshold = self.config().alert_threshold;

        let mut failed_set: BTreeSet<String> = BTreeSet::new();
        let mut contents = Vec::new();
        let (completed, results_map, errors, edges, submission_id, alert_created) = match opts
            .persist
        {
            PersistMode::Never | PersistMode::MaliciousOnly => {
                // Reserve a bounded submission slot so ephemeral scans respect global backlog limits.
                let _slot_guard = if opts.wait_for_slot {
                    self.reserve_submission_slot_within(timeout).await?
                } else {
                    self.try_reserve_submission_slot()?
                };

                let now = Utc::now();
                let expiry_ts =
                    compute_expiry_ts(params.ttl, self.config().default_submission_ttl_days, now);
                let sha256 = ident.sha256.to_ascii_lowercase();
                let file_info =
                    file_info_from_ident(ident, &normalized_c12n, expiry_ts, false, now);

                let sid = generate_sid();
                let sub = Submission {
                    sid: sid.clone(),
                    classification: normalized_c12n.clone(),
                    state: SubmissionState::Submitted,
                    file_count: 1,
                    files: vec![SubmissionFile {
                        name: filename.clone(),
                        sha256: sha256.clone(),
                        size,
                    }],
                    max_score: 0,
                    per_file_scores: BTreeMap::new(),
                    verdict: Verdict::Info,
                    verdict_votes: SubmissionVerdictVotes::default(),
                    error_count: 0,
                    errors: Vec::new(),
                    results: Vec::new(),
                    metadata: metadata.clone(),
                    params,
                    times: SubmissionTimes {
                        submitted: now,
                        completed: None,
                    },
                    expiry_ts,
                    archived: false,
                };

                let mut root_files = HashMap::with_capacity(1);
                root_files.insert(sha256, (file_info, Arc::new(bytes)));

                let cancel_flag = Arc::new(AtomicBool::new(false));
                let sem = self.submission_semaphore().clone();
                let dispatcher = self.dispatcher().clone();
                let caller_override = effective_caller_c12n.clone();
                let cancel_for_task = cancel_flag.clone();

                let dispatch_fut = async move {
                    let _permit = sem.acquire_owned().await.map_err(|_| {
                        CoreError::Service("submission semaphore closed".to_string())
                    })?;
                    dispatcher
                        .dispatch_ephemeral(sub, root_files, Some(caller_override), cancel_for_task)
                        .await
                };

                let ephemeral = match tokio::time::timeout(timeout, dispatch_fut).await {
                    Ok(res) => res?,
                    Err(_) => {
                        // Signal cooperative cancellation; because ephemeral dispatch wrote
                        // nothing to SQLite or filestore, zero artifacts are left behind.
                        cancel_flag.store(true, Ordering::Release);
                        return Err(CoreError::Timeout);
                    }
                };

                let should_persist = opts.persist == PersistMode::MaliciousOnly
                    && ephemeral.submission.max_score >= alert_threshold;

                let (sub_id, has_alert) = if should_persist {
                    let created_alert = self
                        .dispatcher()
                        .persist_ephemeral_result(&ephemeral)
                        .await?;
                    (Some(ephemeral.submission.sid.clone()), created_alert)
                } else {
                    (None, false)
                };

                failed_set.extend(ephemeral.errors.values().map(|e| e.service_name.clone()));
                contents = contents_of(&ephemeral, &file_snapshot.name);
                (
                    ephemeral.submission,
                    ephemeral.results,
                    ephemeral.errors.into_values().collect::<Vec<_>>(),
                    ephemeral.edges,
                    sub_id,
                    has_alert,
                )
            }
            PersistMode::Always => {
                let (sub, _rx) = self
                    .submit_files_with_metadata_and_stream(
                        vec![(filename, bytes)],
                        params,
                        metadata.clone(),
                        username,
                    )
                    .await?;

                let completed = match self.wait_for_submission(&sub.sid, timeout).await {
                    Ok(s) => s,
                    Err(err) => {
                        self.cancel_submission(&sub.sid);
                        return Err(err);
                    }
                };

                let results_map = self.db().get_results_batch(&completed.results)?;
                let errors = self
                    .db()
                    .get_errors_batch(&completed.errors)?
                    .into_values()
                    .collect();
                let edges = self.db().get_submission_tree_edges(&completed.sid)?;
                let has_alert = self.db().get_alert(&completed.sid)?.is_some();
                let sid_opt = Some(completed.sid.clone());
                for key in &completed.errors {
                    let name = self.db().get_error(key)?.map(|e| e.service_name);
                    failed_set.insert(name.unwrap_or_else(|| "Dispatcher".to_string()));
                }
                (completed, results_map, errors, edges, sid_opt, has_alert)
            }
        };

        if completed.state != SubmissionState::Completed || completed.error_count > 0 {
            // Never lose the failure even when its error record cannot be named.
            if failed_set.is_empty() {
                failed_set.insert("Dispatcher".to_string());
            }
        }

        // Aggregate per-service results, heuristics, signatures, ATT&CK IDs, and tags,
        // enforcing BOTH caller clearance (`is_accessible`) AND document-to-document lattice
        // dominance (`document_dominates`) recursively across results, sections, and subsections.
        let markings = self.markings();
        let mut services_set = BTreeSet::new();
        let mut heuristics_set = BTreeSet::new();
        let mut signatures_set = BTreeSet::new();
        let mut attack_ids_set = BTreeSet::new();
        let mut tags_sets: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut any_filtered = false;
        let mut visible_per_file_scores: BTreeMap<String, i32> = BTreeMap::new();

        for res in results_map.values() {
            if !is_ingress_item_visible(
                markings,
                &effective_caller_c12n,
                &completed.classification,
                &res.classification,
            ) {
                any_filtered = true;
                continue;
            }
            services_set.insert(res.service_name.clone());
            let res_visible_score = collect_result_visible_summary(
                markings,
                &effective_caller_c12n,
                &completed.classification,
                res,
                &mut any_filtered,
                &mut heuristics_set,
                &mut signatures_set,
                &mut attack_ids_set,
                &mut tags_sets,
            );
            let sha = res.sha256.to_ascii_lowercase();
            let entry = visible_per_file_scores.entry(sha).or_insert(0);
            *entry = entry.saturating_add(res_visible_score);
        }

        let extracted_count = edges
            .iter()
            .filter(|e| e.depth > 0 && !e.is_supplementary)
            .count() as u32;

        let score = if any_filtered {
            visible_per_file_scores.values().copied().max().unwrap_or(0)
        } else {
            completed.max_score
        };
        let verdict = Verdict::from_score(score);
        let malicious = score >= alert_threshold;
        let withheld_detection = !malicious && completed.max_score >= alert_threshold;
        let coverage = self.assess_scan_coverage(&completed, &results_map, &errors)?;

        let tags: BTreeMap<String, Vec<String>> = tags_sets
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect();

        let elapsed_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;

        Ok(StrelkaScanEvent {
            timestamp: Utc::now(),
            event_id: Uuid::new_v4().to_string(),
            source: opts.source,
            file: file_snapshot,
            scan: StrelkaScanSummary {
                verdict,
                score,
                malicious,
                elapsed_ms,
                services_run: services_set.into_iter().collect(),
                heuristics: heuristics_set.into_iter().collect(),
                signatures: signatures_set.into_iter().collect(),
                attack_ids: attack_ids_set.into_iter().collect(),
                tags,
                extracted_count,
                complete: coverage.incomplete_reasons.is_empty(),
                engines: coverage.engines,
                incomplete_reasons: coverage.incomplete_reasons,
                outage: coverage.outage,
                withheld_detection,
                failed_services: failed_set.into_iter().collect(),
            },
            submission_id,
            alert_created,
            classification: completed.classification,
            metadata,
            contents,
        })
    }

    fn resolve_ingress_caller_clearance(
        &self,
        username: &str,
        caller_clearance: Option<&str>,
    ) -> CoreResult<String> {
        if let Some(raw) = caller_clearance.map(str::trim).filter(|c| !c.is_empty()) {
            return Ok(self.markings().normalize_classification(raw, true)?);
        }
        let trimmed = username.trim();
        if !trimmed.is_empty() {
            if let Some(user) = self.db().get_user(trimmed)? {
                if !user.is_active {
                    return Err(CoreError::ClassificationDenied(format!(
                        "user '{trimmed}' is inactive"
                    )));
                }
                if !user.classification.trim().is_empty() {
                    return Ok(user.classification);
                }
            }
        }
        Ok(self.markings().unrestricted().to_string())
    }
}

fn is_ingress_item_visible(
    markings: &ClassificationEngine,
    caller_c12n: &str,
    doc_c12n: &str,
    item_c12n: &str,
) -> bool {
    if !markings.enforce() {
        return true;
    }
    let eff = if item_c12n.trim().is_empty() {
        markings.unrestricted()
    } else {
        item_c12n
    };
    markings.is_accessible(caller_c12n, eff).unwrap_or(false)
        && markings.document_dominates(doc_c12n, eff).unwrap_or(false)
}

#[allow(clippy::too_many_arguments)]
fn collect_result_visible_summary(
    markings: &ClassificationEngine,
    caller_c12n: &str,
    doc_c12n: &str,
    res: &AnalysisResult,
    any_filtered: &mut bool,
    heuristics: &mut BTreeSet<String>,
    signatures: &mut BTreeSet<String>,
    attack_ids: &mut BTreeSet<String>,
    tags: &mut BTreeMap<String, BTreeSet<String>>,
) -> i32 {
    let mut visible_score = 0i32;
    for sec in &res.sections {
        visible_score = visible_score.saturating_add(collect_section_summary(
            markings,
            caller_c12n,
            doc_c12n,
            sec,
            any_filtered,
            heuristics,
            signatures,
            attack_ids,
            tags,
        ));
    }
    visible_score
}

#[allow(clippy::too_many_arguments)]
fn collect_section_summary(
    markings: &ClassificationEngine,
    caller_c12n: &str,
    doc_c12n: &str,
    sec: &ResultSection,
    any_filtered: &mut bool,
    heuristics: &mut BTreeSet<String>,
    signatures: &mut BTreeSet<String>,
    attack_ids: &mut BTreeSet<String>,
    tags: &mut BTreeMap<String, BTreeSet<String>>,
) -> i32 {
    if !is_ingress_item_visible(markings, caller_c12n, doc_c12n, &sec.classification) {
        *any_filtered = true;
        return 0;
    }

    let mut score = 0i32;
    if let Some(ref heur) = sec.heuristic {
        score = score.saturating_add(heur.score);
        if !heur.heur_id.is_empty() {
            heuristics.insert(heur.heur_id.clone());
        } else if !heur.name.is_empty() {
            heuristics.insert(heur.name.clone());
        }
        for aid in &heur.attack_ids {
            if !aid.is_empty() {
                attack_ids.insert(aid.clone());
            }
        }
        for sig_name in heur.signatures.keys() {
            if !sig_name.is_empty() {
                signatures.insert(sig_name.clone());
            }
        }
    }

    for (tag_type, values) in &sec.tags {
        let entry = tags.entry(tag_type.clone()).or_default();
        for val in values {
            if val.is_empty() {
                continue;
            }
            entry.insert(val.clone());
            if tag_type == "file.rule.yara" || tag_type == "av.virus_name" {
                signatures.insert(val.clone());
            }
        }
    }

    for sub in &sec.subsections {
        score = score.saturating_add(collect_section_summary(
            markings,
            caller_c12n,
            doc_c12n,
            sub,
            any_filtered,
            heuristics,
            signatures,
            attack_ids,
            tags,
        ));
    }

    score
}
