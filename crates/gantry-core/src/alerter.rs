use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use chrono::{Duration, Utc};
use gantry_markings::ClassificationEngine;
use gantry_models::{
    lookup_attack, Alert, AlertAlMetadata, AlertFile, AlertPriority, AnalysisResult, DetailedItem,
    ExtendedScanStatus, LiveEvent, ResultSection, Submission, SubmissionFile, Verdict,
};
use gantry_store::Storage;
use tracing::debug;

use crate::config::EngineConfig;
use crate::error::CoreResult;
use crate::workflow::WorkflowEngine;

/// AV virus-name patterns that Assemblyline reclassifies into `file.behavior`.
const AV_TO_BEHAVIOR_PATTERNS: &[&str] = &[
    "Corrupted executable file",
    "Encrypted container deleted",
    "Password-protected",
    "Malformed container violation",
];

/// Builds and persists rich `Alert` documents from completed `Submission` records,
/// runs enabled `Workflow` rules against them, and emits live alert events.
#[derive(Clone)]
pub struct Alerter {
    storage: Storage,
    config: EngineConfig,
    workflows: WorkflowEngine,
}

impl Alerter {
    pub fn new(storage: Storage, config: EngineConfig) -> Self {
        let workflows = WorkflowEngine::new(storage.clone());
        Self {
            storage,
            config,
            workflows,
        }
    }

    /// Compute the initial `AlertPriority` from a numeric submission score.
    /// - `>= 1000`: `CRITICAL`
    /// - `>= 500`: `HIGH`
    /// - `>= 100`: `MEDIUM`
    /// - `< 100`: `LOW`
    pub fn priority_for_score(score: i32) -> AlertPriority {
        if score >= 1000 {
            AlertPriority::Critical
        } else if score >= 500 {
            AlertPriority::High
        } else if score >= 100 {
            AlertPriority::Medium
        } else {
            AlertPriority::Low
        }
    }

    /// Create (or merge-update if `submission.params.psid` references an existing alert)
    /// an `Alert` from a completed `Submission`, evaluate all enabled workflows against it,
    /// and publish `LiveEvent::AlertCreated` (or `LiveEvent::AlertUpdated`).
    pub fn create_alert_from_submission(&self, submission: &Submission) -> CoreResult<Alert> {
        let now = Utc::now();
        let results_map = self.storage.db.get_results_batch(&submission.results)?;

        let root_file = self.select_primary_root_file(submission, &results_map);
        let root_sha = root_file
            .map(|f| f.sha256.to_ascii_lowercase())
            .unwrap_or_default();
        let root_name = root_file
            .map(|f| f.name.clone())
            .unwrap_or_else(|| "unknown".to_string());
        let root_file_info = if !root_sha.is_empty() {
            self.storage.db.get_file(&root_sha)?
        } else {
            None
        };

        let alert_file = AlertFile {
            name: root_name,
            sha256: root_sha.clone(),
            sha1: root_file_info
                .as_ref()
                .map(|f| f.sha1.clone())
                .unwrap_or_default(),
            md5: root_file_info
                .as_ref()
                .map(|f| f.md5.clone())
                .unwrap_or_default(),
            size: root_file_info
                .as_ref()
                .map(|f| f.size)
                .or_else(|| root_file.map(|f| f.size))
                .unwrap_or(0),
            file_type: root_file_info
                .as_ref()
                .map(|f| f.file_type.clone())
                .unwrap_or_else(|| "unknown".to_string()),
        };

        // Aggregate intelligence across all results in this submission.
        let mut ips = BTreeSet::new();
        let mut domains = BTreeSet::new();
        let mut uris = BTreeSet::new();
        let mut yara = BTreeSet::new();
        let mut av = BTreeSet::new();
        let mut behavior = BTreeSet::new();
        let mut attrib = BTreeSet::new();
        let mut attack_patterns = BTreeSet::new();
        let mut attack_categories = BTreeSet::new();
        let mut heuristics = BTreeSet::new();
        let mut detailed: BTreeMap<String, BTreeMap<(String, String), DetailedItem>> =
            BTreeMap::new();

        let markings = &self.storage.markings;
        let mut classification = if submission.classification.trim().is_empty() {
            markings.unrestricted().to_string()
        } else {
            submission.classification.clone()
        };
        if let Some(ref info) = root_file_info {
            classification = max_c12n_fail_closed(markings, &classification, &info.classification);
        }

        for res in results_map.values() {
            classification = max_c12n_fail_closed(markings, &classification, &res.classification);
            if markings.enforce()
                && !markings
                    .document_dominates(&submission.classification, &res.classification)
                    .unwrap_or(false)
            {
                // Still inspect section classifications fail-closed so alert elevation is never
                // bypassed, but never copy higher-classified intel into a lower-classified alert.
                for sec in &res.sections {
                    elevate_section_classification_recursive(markings, sec, &mut classification);
                }
                continue;
            }
            for sec in &res.sections {
                collect_section_intel(
                    markings,
                    &submission.classification,
                    sec,
                    &mut classification,
                    &mut ips,
                    &mut domains,
                    &mut uris,
                    &mut yara,
                    &mut av,
                    &mut behavior,
                    &mut attrib,
                    &mut attack_patterns,
                    &mut attack_categories,
                    &mut heuristics,
                    &mut detailed,
                );
            }
        }

        let detailed_map: BTreeMap<String, Vec<DetailedItem>> = detailed
            .into_iter()
            .map(|(cat, items)| (cat, items.into_values().collect()))
            .collect();

        let al = AlertAlMetadata {
            attrib: attrib.into_iter().collect(),
            av: av.into_iter().collect(),
            behavior: behavior.into_iter().collect(),
            domain: domains.into_iter().collect(),
            ip: ips.into_iter().collect(),
            uri: uris.into_iter().collect(),
            yara: yara.into_iter().collect(),
            request_end_time: submission.times.completed.unwrap_or(now),
            score: submission.max_score,
            detailed: detailed_map,
        };

        let candidate_alert_id = submission
            .params
            .psid
            .clone()
            .unwrap_or_else(|| submission.sid.clone());
        // Prevent alert hijacking: only merge into an existing alert via `psid` if BOTH
        // `submission.classification` dominates `prev.classification` (document-to-document
        // lattice dominance) AND the active submitter's clearance can access `prev.classification`.
        let submitter_c12n = self.resolve_submitter_classification(submission);
        let (alert_id, existing_alert) = match self.storage.db.get_alert(&candidate_alert_id)? {
            Some(prev) if candidate_alert_id != submission.sid => {
                let can_merge = !markings.enforce()
                    || (markings
                        .document_dominates(&submission.classification, &prev.classification)
                        .unwrap_or(false)
                        && markings
                            .is_accessible(&submitter_c12n, &prev.classification)
                            .unwrap_or(false));
                if can_merge {
                    (candidate_alert_id, Some(prev))
                } else {
                    (submission.sid.clone(), None)
                }
            }
            other => (candidate_alert_id, other),
        };
        let is_update = existing_alert.is_some();

        let expiry_ts = if self.config.alert_ttl_days > 0 {
            let clamped_days = i64::from(self.config.alert_ttl_days.min(3650));
            Duration::try_days(clamped_days).and_then(|d| now.checked_add_signed(d))
        } else {
            None
        };

        let alert = if let Some(mut prev) = existing_alert {
            // Extended scan update: preserve original `ts`, union AL metadata sets, update score/verdict.
            prev.sid = submission.sid.clone();
            prev.reporting_ts = now;
            prev.expiry_ts = expiry_ts.or(prev.expiry_ts);
            prev.classification =
                max_c12n_fail_closed(markings, &prev.classification, &classification);
            prev.score = prev.score.max(submission.max_score);
            prev.verdict = Verdict::from_score(prev.score);
            prev.al.score = prev.score;
            prev.al.request_end_time = al.request_end_time;
            union_vec(&mut prev.al.attrib, al.attrib);
            union_vec(&mut prev.al.av, al.av);
            union_vec(&mut prev.al.behavior, al.behavior);
            union_vec(&mut prev.al.domain, al.domain);
            union_vec(&mut prev.al.ip, al.ip);
            union_vec(&mut prev.al.uri, al.uri);
            union_vec(&mut prev.al.yara, al.yara);
            for (cat, items) in al.detailed {
                let entry = prev.al.detailed.entry(cat).or_default();
                for item in items {
                    if !entry
                        .iter()
                        .any(|e| e.item_type == item.item_type && e.value == item.value)
                    {
                        entry.push(item);
                    }
                }
            }
            union_vec(
                &mut prev.attack_patterns,
                attack_patterns.into_iter().collect(),
            );
            union_vec(
                &mut prev.attack_categories,
                attack_categories.into_iter().collect(),
            );
            union_vec(&mut prev.heuristics, heuristics.into_iter().collect());
            prev.extended_scan = if submission.error_count > 0 {
                ExtendedScanStatus::Incomplete
            } else {
                ExtendedScanStatus::Completed
            };
            prev.workflows_completed = false;
            prev
        } else {
            let initial_priority = Self::priority_for_score(submission.max_score);
            Alert {
                alert_id: alert_id.clone(),
                sid: submission.sid.clone(),
                ts: submission.times.submitted,
                reporting_ts: now,
                expiry_ts,
                classification,
                file: alert_file,
                score: submission.max_score,
                verdict: Verdict::from_score(submission.max_score),
                priority: Some(initial_priority),
                status: None,
                owner: None,
                labels: Vec::new(),
                al,
                attack_patterns: attack_patterns.into_iter().collect(),
                attack_categories: attack_categories.into_iter().collect(),
                heuristics: heuristics.into_iter().collect(),
                verdict_malicious: submission.verdict_votes.malicious.clone(),
                verdict_non_malicious: submission.verdict_votes.non_malicious.clone(),
                extended_scan: ExtendedScanStatus::Skipped,
                workflows_completed: false,
                events: Vec::new(),
                metadata: submission.metadata.clone(),
            }
        };

        self.storage.db.put_alert(&alert)?;

        // Run all enabled workflows against the alert immediately.
        let final_alert = self
            .workflows
            .evaluate_alert(&alert.alert_id)?
            .unwrap_or(alert);

        if is_update {
            self.storage
                .events
                .publish_live(LiveEvent::AlertUpdated(Box::new(final_alert.clone())));
        } else {
            self.storage
                .events
                .publish_live(LiveEvent::AlertCreated(Box::new(final_alert.clone())));
        }

        debug!(
            alert_id = %final_alert.alert_id,
            sid = %final_alert.sid,
            score = final_alert.score,
            priority = ?final_alert.priority,
            status = ?final_alert.status,
            "alert created/updated and workflows evaluated"
        );

        Ok(final_alert)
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
        self.storage.markings.unrestricted().to_string()
    }

    /// Select the root file in `submission.files` responsible for the highest score so
    /// multi-file alerts accurately attribute `alert.file` to the malicious root file.
    fn select_primary_root_file<'a>(
        &self,
        submission: &'a Submission,
        results_map: &BTreeMap<String, AnalysisResult>,
    ) -> Option<&'a SubmissionFile> {
        if submission.files.len() <= 1 {
            return submission.files.first();
        }

        // Build per-SHA scores from `submission.per_file_scores` (falling back to results_map).
        let mut scores_by_sha: HashMap<String, i32> = HashMap::new();
        if !submission.per_file_scores.is_empty() {
            for (sha, score) in &submission.per_file_scores {
                scores_by_sha.insert(sha.to_ascii_lowercase(), *score);
            }
        } else {
            for res in results_map.values() {
                let sha = res.sha256.to_ascii_lowercase();
                let entry = scores_by_sha.entry(sha).or_insert(0);
                *entry = entry.saturating_add(res.score);
            }
        }

        // First check direct root file scores.
        let mut best_root: Option<&SubmissionFile> = None;
        let mut best_score = i32::MIN;
        for f in &submission.files {
            let sha = f.sha256.to_ascii_lowercase();
            let score = scores_by_sha.get(&sha).copied().unwrap_or(0);
            if score > best_score {
                best_score = score;
                best_root = Some(f);
            }
        }

        // If a child file holds a higher score than any root file (e.g. malicious payload
        // inside the second uploaded archive), trace parent edges back to its root file.
        let top_file = scores_by_sha
            .iter()
            .max_by_key(|(_, &s)| s)
            .map(|(sha, &s)| (sha.clone(), s));
        if let Some((top_sha, top_score)) = top_file {
            if top_score > best_score {
                if let Ok(edges) = self.storage.db.get_submission_tree_edges(&submission.sid) {
                    let mut parent_map: HashMap<String, String> = HashMap::new();
                    for edge in edges {
                        if let Some(p) = edge.parent_sha256 {
                            parent_map
                                .insert(edge.sha256.to_ascii_lowercase(), p.to_ascii_lowercase());
                        }
                    }
                    let mut cur = top_sha;
                    let mut visited = HashSet::new();
                    while visited.insert(cur.clone()) {
                        if let Some(root) = submission
                            .files
                            .iter()
                            .find(|f| f.sha256.eq_ignore_ascii_case(&cur))
                        {
                            return Some(root);
                        }
                        if let Some(parent) = parent_map.get(&cur) {
                            cur = parent.clone();
                        } else {
                            break;
                        }
                    }
                }
            }
        }

        best_root.or_else(|| submission.files.first())
    }
}

fn max_c12n_fail_closed(markings: &ClassificationEngine, a: &str, b: &str) -> String {
    let a_eff = if a.trim().is_empty() {
        markings.unrestricted()
    } else {
        a
    };
    let b_eff = if b.trim().is_empty() {
        markings.unrestricted()
    } else {
        b
    };
    markings
        .max_classification(a_eff, b_eff)
        .unwrap_or_else(|_| markings.restricted().to_string())
}

fn elevate_section_classification_recursive(
    markings: &ClassificationEngine,
    sec: &ResultSection,
    classification: &mut String,
) {
    if !sec.classification.trim().is_empty() {
        *classification = max_c12n_fail_closed(markings, classification, &sec.classification);
    }
    for sub in &sec.subsections {
        elevate_section_classification_recursive(markings, sub, classification);
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_section_intel(
    markings: &ClassificationEngine,
    submission_c12n: &str,
    sec: &ResultSection,
    alert_classification: &mut String,
    ips: &mut BTreeSet<String>,
    domains: &mut BTreeSet<String>,
    uris: &mut BTreeSet<String>,
    yara: &mut BTreeSet<String>,
    av: &mut BTreeSet<String>,
    behavior: &mut BTreeSet<String>,
    attrib: &mut BTreeSet<String>,
    attack_patterns: &mut BTreeSet<String>,
    attack_categories: &mut BTreeSet<String>,
    heuristics: &mut BTreeSet<String>,
    detailed: &mut BTreeMap<String, BTreeMap<(String, String), DetailedItem>>,
) {
    if !sec.classification.trim().is_empty() {
        *alert_classification =
            max_c12n_fail_closed(markings, alert_classification, &sec.classification);
        if markings.enforce()
            && !markings
                .document_dominates(submission_c12n, &sec.classification)
                .unwrap_or(false)
        {
            for sub in &sec.subsections {
                elevate_section_classification_recursive(markings, sub, alert_classification);
            }
            return;
        }
    }

    let sec_score = sec.heuristic.as_ref().map(|h| h.score).unwrap_or(0);
    let sec_verdict = Verdict::from_score(sec_score);

    if let Some(ref heur) = sec.heuristic {
        if !heur.name.is_empty() {
            heuristics.insert(heur.name.clone());
        }
        if !heur.heur_id.is_empty() {
            heuristics.insert(heur.heur_id.clone());
        }
        for aid in &heur.attack_ids {
            if let Some(tech) = lookup_attack(aid) {
                attack_patterns.insert(tech.name.to_string());
                for tactic in tech.tactics {
                    attack_categories.insert((*tactic).to_string());
                }
            } else {
                attack_patterns.insert(aid.clone());
            }
        }
    }

    for (tag_type, values) in &sec.tags {
        let tt = tag_type.as_str();
        for val in values {
            match tt {
                "network.static.ip" | "network.dynamic.ip" => {
                    ips.insert(val.clone());
                    insert_detailed(detailed, "ip", tt, val, sec_verdict, None);
                }
                "network.static.domain" | "network.dynamic.domain" => {
                    domains.insert(val.clone());
                    insert_detailed(detailed, "domain", tt, val, sec_verdict, None);
                }
                "network.static.uri" | "network.dynamic.uri" => {
                    uris.insert(val.clone());
                    insert_detailed(detailed, "uri", tt, val, sec_verdict, None);
                }
                "file.rule.yara" => {
                    yara.insert(val.clone());
                    insert_detailed(detailed, "yara", tt, val, sec_verdict, None);
                }
                "av.virus_name" => {
                    if AV_TO_BEHAVIOR_PATTERNS.iter().any(|p| val.contains(p)) {
                        behavior.insert(val.clone());
                        insert_detailed(
                            detailed,
                            "behavior",
                            "file.behavior",
                            val,
                            sec_verdict,
                            None,
                        );
                    } else {
                        av.insert(val.clone());
                        insert_detailed(detailed, "av", tt, val, sec_verdict, None);
                    }
                }
                "file.behavior" => {
                    behavior.insert(val.clone());
                    insert_detailed(detailed, "behavior", tt, val, sec_verdict, None);
                }
                "attribution.exploit" => {
                    attrib.insert(val.clone());
                    insert_detailed(detailed, "attrib", tt, val, sec_verdict, Some("EXP"));
                }
                "file.config" | "technique.config" => {
                    attrib.insert(val.clone());
                    insert_detailed(detailed, "attrib", tt, val, sec_verdict, Some("CFG"));
                }
                "technique.obfuscation" => {
                    attrib.insert(val.clone());
                    insert_detailed(detailed, "attrib", tt, val, sec_verdict, Some("OB"));
                }
                "attribution.family" | "attribution.implant" => {
                    attrib.insert(val.clone());
                    insert_detailed(detailed, "attrib", tt, val, sec_verdict, Some("IMP"));
                }
                "attribution.actor" => {
                    attrib.insert(val.clone());
                    insert_detailed(detailed, "attrib", tt, val, sec_verdict, Some("TA"));
                }
                "attribution.campaign" => {
                    attrib.insert(val.clone());
                    insert_detailed(detailed, "attrib", tt, val, sec_verdict, Some("CMP"));
                }
                _ => {}
            }
        }
    }

    for sub in &sec.subsections {
        collect_section_intel(
            markings,
            submission_c12n,
            sub,
            alert_classification,
            ips,
            domains,
            uris,
            yara,
            av,
            behavior,
            attrib,
            attack_patterns,
            attack_categories,
            heuristics,
            detailed,
        );
    }
}

fn insert_detailed(
    detailed: &mut BTreeMap<String, BTreeMap<(String, String), DetailedItem>>,
    bucket: &str,
    item_type: &str,
    value: &str,
    verdict: Verdict,
    subtype: Option<&str>,
) {
    let key = (item_type.to_string(), value.to_string());
    let map = detailed.entry(bucket.to_string()).or_default();
    map.entry(key)
        .and_modify(|existing| {
            if verdict > existing.verdict {
                existing.verdict = verdict;
            }
        })
        .or_insert_with(|| DetailedItem {
            item_type: item_type.to_string(),
            value: value.to_string(),
            verdict,
            subtype: subtype.map(str::to_string),
        });
}

fn union_vec(target: &mut Vec<String>, incoming: Vec<String>) {
    let mut set: BTreeSet<String> = target.drain(..).collect();
    set.extend(incoming);
    target.extend(set);
}
