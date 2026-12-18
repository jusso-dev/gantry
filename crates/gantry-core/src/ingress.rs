use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use gantry_identify::identify_bytes_with_name;
use gantry_models::{ResultSection, SubmissionParams, Verdict};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{CoreError, CoreResult};
use crate::ingester::GantryEngine;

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
}

impl GantryEngine {
    /// Execute a synchronous low-latency triage scan suitable for inline email gateways,
    /// ICAP proxies, and Zeek/Suricata network taps, returning a flat `StrelkaScanEvent`.
    ///
    /// Respects `opts.timeout_secs` and cleans up temporary submission records when
    /// `opts.persist == PersistMode::Never` or (`opts.persist == PersistMode::MaliciousOnly`
    /// and `score < self.config().alert_threshold`).
    pub async fn scan_ingress(
        &self,
        bytes: Vec<u8>,
        opts: IngressOptions,
        username: &str,
    ) -> CoreResult<StrelkaScanEvent> {
        let started = Instant::now();
        let size = bytes.len() as u64;
        if size > self.config().max_file_size {
            return Err(CoreError::FileTooLarge {
                size,
                max_size: self.config().max_file_size,
            });
        }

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
            sha1: ident.sha1,
            md5: ident.md5,
            ssdeep: ident.ssdeep,
            file_type: ident.file_type,
            mime: ident.mime,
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

        let classification = opts
            .classification
            .clone()
            .filter(|c| !c.trim().is_empty())
            .unwrap_or_else(|| self.markings().unrestricted().to_string());

        let description = match opts.source.as_deref().filter(|s| !s.trim().is_empty()) {
            Some(src) => format!("Ingress scan ({src}): {filename}"),
            None => format!("Ingress scan: {filename}"),
        };

        let params = SubmissionParams {
            classification,
            description,
            submission_type: "INGRESS".to_string(),
            generate_alert: false,
            ..Default::default()
        };

        let (sub, _rx) = self
            .submit_files_with_metadata_and_stream(
                vec![(filename, bytes)],
                params,
                metadata.clone(),
                username,
            )
            .await?;

        let timeout = Duration::from_secs(opts.timeout_secs.max(1));
        let completed = match self.wait_for_submission(&sub.sid, timeout).await {
            Ok(s) => s,
            Err(err) => {
                if opts.persist == PersistMode::Never {
                    let _ = self.db().delete_submission(&sub.sid);
                    let _ = self.db().delete_alert(&sub.sid);
                }
                return Err(err);
            }
        };

        // Aggregate per-service results, heuristics, signatures, ATT&CK IDs, and tags.
        let results_map = self.db().get_results_batch(&completed.results)?;
        let edges = self.db().get_submission_tree_edges(&completed.sid)?;

        let mut services_set = BTreeSet::new();
        let mut heuristics_set = BTreeSet::new();
        let mut signatures_set = BTreeSet::new();
        let mut attack_ids_set = BTreeSet::new();
        let mut tags_sets: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

        for res in results_map.values() {
            if !self
                .storage()
                .markings
                .is_accessible(&completed.classification, &res.classification)
                .unwrap_or(false)
            {
                continue;
            }
            services_set.insert(res.service_name.clone());
            for sec in &res.sections {
                if !sec.classification.is_empty()
                    && !self
                        .storage()
                        .markings
                        .is_accessible(&completed.classification, &sec.classification)
                        .unwrap_or(false)
                {
                    continue;
                }
                collect_section_summary(
                    sec,
                    &mut heuristics_set,
                    &mut signatures_set,
                    &mut attack_ids_set,
                    &mut tags_sets,
                );
            }
        }

        let extracted_count = edges
            .iter()
            .filter(|e| e.depth > 0 && !e.is_supplementary)
            .count() as u32;

        let score = completed.max_score;
        let verdict = completed.verdict;
        let alert_threshold = self.config().alert_threshold;
        let malicious = score >= alert_threshold;

        let should_persist = match opts.persist {
            PersistMode::Always => true,
            PersistMode::MaliciousOnly => score >= alert_threshold,
            PersistMode::Never => false,
        };

        let (submission_id, alert_created) = if should_persist {
            let has_alert = self.db().get_alert(&completed.sid)?.is_some();
            (Some(completed.sid.clone()), has_alert)
        } else {
            let _ = self.db().delete_submission(&completed.sid);
            let _ = self.db().delete_alert(&completed.sid);
            (None, false)
        };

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
            },
            submission_id,
            alert_created,
            classification: completed.classification,
            metadata,
        })
    }
}

fn collect_section_summary(
    sec: &ResultSection,
    heuristics: &mut BTreeSet<String>,
    signatures: &mut BTreeSet<String>,
    attack_ids: &mut BTreeSet<String>,
    tags: &mut BTreeMap<String, BTreeSet<String>>,
) {
    if let Some(ref heur) = sec.heuristic {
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
        collect_section_summary(sub, heuristics, signatures, attack_ids, tags);
    }
}
