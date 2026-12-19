use std::sync::Arc;

use chrono::Utc;
use gantry_markings::ClassificationEngine;
use gantry_models::{Alert, AlertEvent, AlertPriority, AlertStatus, LiveEvent, Workflow};
use gantry_store::Storage;
use tracing::{debug, warn};

use crate::error::{CoreError, CoreResult};

/// Maximum number of alerts scanned/updated in a single retroactive workflow execution
/// (`X-6d800fe0f5`).
const MAX_RETROACTIVE_ALERTS: usize = 5_000;

fn all_bounds_accessible(
    markings: &ClassificationEngine,
    bounds: &[String],
    target_classification: &str,
) -> bool {
    if !markings.enforce() {
        return true;
    }
    if bounds.is_empty() || target_classification.trim().is_empty() {
        return false;
    }
    bounds.iter().all(|b| {
        markings
            .is_accessible(b, target_classification)
            .unwrap_or(false)
    })
}

fn fold_search_clearance(markings: &ClassificationEngine, bounds: &[String]) -> CoreResult<String> {
    let Some((first, rest)) = bounds.split_first() else {
        return Err(CoreError::Workflow(
            "cannot compute workflow clearance without any valid marking bounds".to_string(),
        ));
    };
    let mut acc = markings
        .normalize_classification(first, true)
        .map_err(|e| CoreError::Workflow(format!("invalid workflow clearance '{first}': {e}")))?;
    for next in rest {
        acc = markings.min_classification(&acc, next).map_err(|e| {
            CoreError::Workflow(format!(
                "failed to intersect workflow clearances '{acc}' and '{next}': {e}"
            ))
        })?;
    }
    Ok(acc)
}

/// Automated alert triage workflow evaluator supporting both event-driven
/// evaluation on new alerts and retroactive execution across existing alerts.
#[derive(Clone)]
pub struct WorkflowEngine {
    storage: Storage,
}

impl WorkflowEngine {
    pub fn new(storage: Storage) -> Self {
        Self { storage }
    }

    /// Resolve the clearance bounds that an enabled workflow must satisfy during automatic
    /// single-alert evaluation (`F-84a09a8636`, `X-09fd19be3f`).
    ///
    /// Returns `None` (causing the workflow to be skipped, fail-closed) if:
    /// - `wf.classification` is empty or unparseable;
    /// - `wf.creator` cannot be found, fails lookup, is inactive (`!u.is_active`), or has an
    ///   empty/unparseable classification;
    /// - `wf.edited_by` (when non-empty and different from `wf.creator`) cannot be found, is
    ///   inactive, or has an empty/unparseable classification.
    fn resolve_auto_eval_clearance_bounds(&self, wf: &Workflow) -> Option<Vec<String>> {
        let enforce = self.storage.markings.enforce();

        // Creator must always exist and be active (even when markings enforcement is relaxed,
        // deactivated or deleted users' workflows must not continue executing automatically).
        let creator_name = wf.creator.trim();
        if creator_name.is_empty() {
            return None;
        }
        let creator = match self.storage.db.get_user(creator_name) {
            Ok(Some(u)) if u.is_active => u,
            _ => return None,
        };

        let mut bounds = Vec::with_capacity(3);
        if enforce {
            let wf_cls = wf.classification.trim();
            if wf_cls.is_empty() || self.storage.markings.parts(wf_cls).is_err() {
                return None;
            }
            bounds.push(wf_cls.to_string());

            let creator_cls = creator.classification.trim();
            if creator_cls.is_empty() || self.storage.markings.parts(creator_cls).is_err() {
                return None;
            }
            bounds.push(creator_cls.to_string());
        }

        let editor_name = wf.edited_by.trim();
        if !editor_name.is_empty() && editor_name != creator_name {
            let editor = match self.storage.db.get_user(editor_name) {
                Ok(Some(u)) if u.is_active => u,
                _ => return None,
            };
            if enforce {
                let editor_cls = editor.classification.trim();
                if editor_cls.is_empty() || self.storage.markings.parts(editor_cls).is_err() {
                    return None;
                }
                bounds.push(editor_cls.to_string());
            }
        }

        Some(bounds)
    }

    /// Evaluate all enabled workflows in strict Assemblyline precedence order against
    /// a single persisted alert (`alert_id`).
    ///
    /// Precedence order:
    /// 1. Workflows setting `status = MALICIOUS`
    /// 2. Workflows setting `status = NON-MALICIOUS`
    /// 3. Workflows setting `status = ASSESS`
    /// 4. Workflows setting `status = TRIAGED`
    /// 5. Workflows without a `status` (label/priority-only)
    pub fn evaluate_alert(&self, alert_id: &str) -> CoreResult<Option<Alert>> {
        let Some(mut alert) = self.storage.db.get_alert(alert_id)? else {
            return Ok(None);
        };

        let mut workflows = self.storage.db.list_enabled_workflows()?;
        workflows.sort_by(|a, b| {
            workflow_precedence(a)
                .cmp(&workflow_precedence(b))
                .then_with(|| a.name.cmp(&b.name))
                .then_with(|| a.workflow_id.cmp(&b.workflow_id))
        });

        let now = Utc::now();

        for wf in workflows {
            // F-84a09a8636 & X-09fd19be3f: Require active creator/editor and enforce the
            // intersection of workflow, creator, and editor clearances (failing closed).
            let Some(clearance_bounds) = self.resolve_auto_eval_clearance_bounds(&wf) else {
                continue;
            };
            if !all_bounds_accessible(
                &self.storage.markings,
                &clearance_bounds,
                &alert.classification,
            ) {
                continue;
            }
            match self.alert_matches_query(alert_id, &wf.query) {
                Ok(true) => {
                    let mut did_change = false;
                    let updated_opt = self.storage.db.update_alert_atomic(alert_id, |fresh| {
                        if !all_bounds_accessible(
                            &self.storage.markings,
                            &clearance_bounds,
                            &fresh.classification,
                        ) {
                            return Ok(false);
                        }
                        if apply_workflow_to_alert(fresh, &wf, now) {
                            did_change = true;
                            Ok(true)
                        } else {
                            Ok(false)
                        }
                    })?;
                    let Some(fresh_alert) = updated_opt else {
                        // Alert was concurrently deleted; stop evaluating without resurrecting it.
                        return Ok(None);
                    };
                    alert = fresh_alert;
                    if did_change {
                        // X-ad048b9e81: Atomically increment hit counters without overwriting
                        // workflow policy columns or resurrecting deleted/disabled workflows.
                        let _ =
                            self.storage
                                .db
                                .record_workflow_hits(&wf.workflow_id, 1, now, true)?;
                    }
                }
                Ok(false) => {}
                Err(err) => {
                    warn!(
                        workflow_id = %wf.workflow_id,
                        query = %wf.query,
                        error = %err,
                        "workflow query failed during single-alert evaluation"
                    );
                }
            }
        }

        let final_alert = self.storage.db.update_alert_atomic(alert_id, |fresh| {
            if !fresh.workflows_completed {
                fresh.workflows_completed = true;
                Ok(true)
            } else {
                Ok(false)
            }
        })?;

        Ok(final_alert)
    }

    /// Retroactively run a single workflow (by `workflow_id`) against all matching
    /// alerts accessible to the workflow's classification.
    ///
    /// Returns `(matched, updated)` counts.
    pub fn run_workflow_retroactive(&self, workflow_id: &str) -> CoreResult<(u64, u64)> {
        self.run_workflow_retroactive_as(workflow_id, None)
    }

    /// Retroactively run a single workflow scoped to the effective clearance intersection of
    /// `wf.classification`, `wf.creator`, `wf.edited_by`, and `caller_classification`
    /// (`F-84a09a8636`, `X-d13367ed77`, `X-ad048b9e81`, `X-6d800fe0f5`).
    pub fn run_workflow_retroactive_as(
        &self,
        workflow_id: &str,
        caller_classification: Option<&str>,
    ) -> CoreResult<(u64, u64)> {
        let Some(wf) = self.storage.db.get_workflow(workflow_id)? else {
            return Err(CoreError::NotFound(format!(
                "workflow '{workflow_id}' not found"
            )));
        };

        let enforce = self.storage.markings.enforce();
        let mut clearance_bounds: Vec<String> = Vec::with_capacity(4);
        let search_c12n: Option<String> = if enforce {
            let wf_cls = wf.classification.trim();
            if wf_cls.is_empty() || self.storage.markings.parts(wf_cls).is_err() {
                return Err(CoreError::Workflow(format!(
                    "workflow '{}' has missing or invalid classification '{}'",
                    wf.workflow_id, wf.classification
                )));
            }
            clearance_bounds.push(wf_cls.to_string());

            if let Some(caller_raw) = caller_classification {
                let caller_cls = caller_raw.trim();
                if caller_cls.is_empty() || self.storage.markings.parts(caller_cls).is_err() {
                    return Err(CoreError::Workflow(format!(
                        "caller has missing or invalid classification '{caller_raw}'"
                    )));
                }
                clearance_bounds.push(caller_cls.to_string());
            }

            let creator_name = wf.creator.trim();
            match self.storage.db.get_user(creator_name) {
                Ok(Some(u))
                    if u.is_active
                        && !u.classification.trim().is_empty()
                        && self.storage.markings.parts(u.classification.trim()).is_ok() =>
                {
                    clearance_bounds.push(u.classification.trim().to_string());
                }
                _ => {
                    if caller_classification.is_none() {
                        return Err(CoreError::Workflow(format!(
                            "workflow '{}' creator '{}' is missing, inactive, or lacks valid classification",
                            wf.workflow_id, wf.creator
                        )));
                    }
                    // Fail closed to unrestricted when a creator was deleted/deactivated.
                    clearance_bounds.push(self.storage.markings.unrestricted().to_string());
                }
            }

            let editor_name = wf.edited_by.trim();
            if !editor_name.is_empty() && editor_name != creator_name {
                match self.storage.db.get_user(editor_name) {
                    Ok(Some(u))
                        if u.is_active
                            && !u.classification.trim().is_empty()
                            && self.storage.markings.parts(u.classification.trim()).is_ok() =>
                    {
                        clearance_bounds.push(u.classification.trim().to_string());
                    }
                    _ => {
                        clearance_bounds.push(self.storage.markings.unrestricted().to_string());
                    }
                }
            }

            Some(fold_search_clearance(
                &self.storage.markings,
                &clearance_bounds,
            )?)
        } else {
            None
        };

        let now = Utc::now();
        let mut matched: u64 = 0;
        let mut updated: u64 = 0;

        const PAGE_SIZE: u64 = 500;
        let mut offset: u64 = 0;

        // X-6d800fe0f5: Collect ONLY matching `alert_id` strings (capped at MAX_RETROACTIVE_ALERTS)
        // during pagination so we neither materialize unbounded `Vec<Alert>` in RAM nor overwrite
        // concurrent alert updates/deletions from stale snapshots.
        let mut matching_alert_ids: Vec<String> = Vec::new();
        loop {
            let remaining = MAX_RETROACTIVE_ALERTS.saturating_sub(matching_alert_ids.len());
            if remaining == 0 {
                break;
            }
            let rows = PAGE_SIZE.min(remaining as u64);
            let page = self
                .storage
                .db
                .search_alerts(
                    &wf.query,
                    offset,
                    rows,
                    Some("reporting_ts asc"),
                    search_c12n.as_deref(),
                    Some(&self.storage.markings),
                )
                .map_err(|e| CoreError::Workflow(format!("invalid workflow query: {e}")))?;

            let count = page.items.len() as u64;
            for alert in page.items {
                if all_bounds_accessible(
                    &self.storage.markings,
                    &clearance_bounds,
                    &alert.classification,
                ) {
                    matching_alert_ids.push(alert.alert_id);
                    if matching_alert_ids.len() >= MAX_RETROACTIVE_ALERTS {
                        break;
                    }
                }
            }
            offset = offset.saturating_add(count);
            if count < rows
                || offset >= page.total
                || matching_alert_ids.len() >= MAX_RETROACTIVE_ALERTS
            {
                break;
            }
        }

        for alert_id in matching_alert_ids {
            let mut was_accessible = false;
            let mut did_change = false;
            let updated_alert = self.storage.db.update_alert_atomic(&alert_id, |alert| {
                // Re-check clearance on the fresh DB row so concurrently reclassified alerts
                // are never mutated or leaked onto a lower-classified workflow.
                if !all_bounds_accessible(
                    &self.storage.markings,
                    &clearance_bounds,
                    &alert.classification,
                ) {
                    return Ok(false);
                }
                was_accessible = true;
                if apply_workflow_to_alert(alert, &wf, now) {
                    alert.workflows_completed = true;
                    did_change = true;
                    Ok(true)
                } else {
                    Ok(false)
                }
            })?;
            if was_accessible {
                matched = matched.saturating_add(1);
            }
            if did_change {
                if let Some(fresh_alert) = updated_alert {
                    self.storage
                        .events
                        .publish_live(LiveEvent::AlertUpdated(Box::new(fresh_alert)));
                }
                updated = updated.saturating_add(1);
            }
        }

        if updated > 0 {
            // X-ad048b9e81: Atomically increment hit counters without resurrecting deleted
            // workflows or reverting concurrent policy/enabled/classification edits.
            let _ = self
                .storage
                .db
                .record_workflow_hits(&wf.workflow_id, updated, now, false)?;
        }

        debug!(
            workflow_id = %wf.workflow_id,
            matched,
            updated,
            "completed retroactive workflow execution"
        );
        Ok((matched, updated))
    }

    fn alert_matches_query(&self, alert_id: &str, query: &str) -> CoreResult<bool> {
        let trimmed = query.trim();
        let escaped_id = escape_lucene_quoted(alert_id);
        let combined = if trimmed.is_empty() || trimmed == "*" || trimmed == "*:*" {
            format!("alert_id:\"{escaped_id}\"")
        } else {
            format!("alert_id:\"{escaped_id}\" AND ({trimmed})")
        };

        let res = self
            .storage
            .db
            .search_alerts(&combined, 0, 1, None, None, None)
            .map_err(|e| CoreError::Workflow(e.to_string()))?;
        Ok(res.total > 0)
    }

    pub fn db(&self) -> &Arc<gantry_store::Datastore> {
        &self.storage.db
    }
}

/// Strict Assemblyline workflow status precedence rank (lower runs first).
fn workflow_precedence(wf: &Workflow) -> u8 {
    match wf.status {
        Some(AlertStatus::Malicious) => 0,
        Some(AlertStatus::NonMalicious) => 1,
        Some(AlertStatus::Assess) => 2,
        Some(AlertStatus::Triaged) => 3,
        None => 4,
    }
}

fn is_decided_status(status: AlertStatus) -> bool {
    matches!(
        status,
        AlertStatus::Malicious | AlertStatus::NonMalicious | AlertStatus::Assess
    )
}

fn has_explicit_priority_decision(alert: &Alert) -> bool {
    alert.events.iter().any(|ev| ev.priority.is_some())
}

fn escape_lucene_quoted(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Non-destructively apply `wf` to `alert`, respecting status and priority precedence.
/// Returns `true` if any field on `alert` was actually mutated.
pub(crate) fn apply_workflow_to_alert(
    alert: &mut Alert,
    wf: &Workflow,
    now: chrono::DateTime<Utc>,
) -> bool {
    let mut added_labels: Vec<String> = Vec::new();
    for lbl in &wf.labels {
        let trimmed = lbl.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !alert.labels.iter().any(|existing| existing == trimmed) {
            alert.labels.push(trimmed.to_string());
            added_labels.push(trimmed.to_string());
        }
    }

    let mut applied_priority: Option<AlertPriority> = None;
    if let Some(target_prio) = wf.priority {
        // Allow workflow to set/override initial system-computed priority unless an analyst
        // or a higher-precedence workflow has already recorded an explicit priority decision.
        if !has_explicit_priority_decision(alert) && alert.priority != Some(target_prio) {
            alert.priority = Some(target_prio);
            applied_priority = Some(target_prio);
        }
    }

    let mut applied_status: Option<AlertStatus> = None;
    if let Some(target_status) = wf.status {
        // Never overwrite an already-decided status (MALICIOUS, NON-MALICIOUS, ASSESS).
        let already_decided = alert.status.is_some_and(is_decided_status);
        if !already_decided && alert.status != Some(target_status) {
            alert.status = Some(target_status);
            applied_status = Some(target_status);
        }
    }

    let changed =
        !added_labels.is_empty() || applied_priority.is_some() || applied_status.is_some();

    if changed {
        alert.events.push(AlertEvent {
            entity_type: "workflow".to_string(),
            entity_id: wf.workflow_id.clone(),
            entity_name: wf.name.clone(),
            ts: now,
            labels: added_labels,
            labels_removed: Vec::new(),
            status: applied_status,
            priority: applied_priority,
        });
    }

    changed
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use gantry_models::{
        AlertAlMetadata, AlertFile, ExtendedScanStatus, User, UserSettings, Verdict,
    };
    use tempfile::tempdir;

    use super::*;

    fn make_user(username: &str, classification: &str, is_active: bool) -> User {
        User {
            username: username.to_string(),
            name: username.to_string(),
            email: Some(format!("{username}@example.test")),
            classification: classification.to_string(),
            roles: vec!["user".to_string()],
            is_admin: username == "admin",
            is_active,
            password_hash: String::new(),
            api_keys: BTreeMap::new(),
            settings: UserSettings::default(),
            groups: vec!["USERS".to_string()],
            created: Utc::now(),
            last_login: None,
        }
    }

    fn make_alert(id: &str, classification: &str) -> Alert {
        let now = Utc::now();
        Alert {
            alert_id: id.to_string(),
            sid: id.to_string(),
            ts: now,
            reporting_ts: now,
            expiry_ts: None,
            classification: classification.to_string(),
            file: AlertFile {
                name: "sample.bin".to_string(),
                sha256: "a".repeat(64),
                sha1: String::new(),
                md5: String::new(),
                size: 16,
                file_type: "unknown".to_string(),
            },
            score: 800,
            verdict: Verdict::Malicious,
            priority: Some(AlertPriority::High),
            status: None,
            owner: None,
            labels: Vec::new(),
            al: AlertAlMetadata::default(),
            attack_patterns: Vec::new(),
            attack_categories: Vec::new(),
            heuristics: Vec::new(),
            verdict_malicious: Vec::new(),
            verdict_non_malicious: Vec::new(),
            extended_scan: ExtendedScanStatus::Skipped,
            workflows_completed: false,
            events: Vec::new(),
            metadata: BTreeMap::new(),
        }
    }

    fn make_wf(id: &str, cls: &str, creator: &str, edited_by: &str) -> Workflow {
        let now = Utc::now();
        Workflow {
            workflow_id: id.to_string(),
            name: format!("WF {id}"),
            query: "*".to_string(),
            classification: cls.to_string(),
            creator: creator.to_string(),
            creation_date: now,
            last_edit: now,
            edited_by: edited_by.to_string(),
            labels: vec![format!("TAG_{id}")],
            priority: None,
            status: Some(AlertStatus::NonMalicious),
            enabled: true,
            hit_count: 0,
            first_seen: None,
            last_seen: None,
            origin: None,
        }
    }

    #[test]
    fn workflow_enforces_clearance_intersection_active_creator_and_retroactive_bounds() {
        let dir = tempdir().unwrap();
        let storage =
            Storage::in_memory(dir.path().join("fs"), ClassificationEngine::default()).unwrap();
        let engine = WorkflowEngine::new(storage.clone());

        storage
            .db
            .put_user(&make_user("admin", "TLP:RED", true))
            .unwrap();
        storage
            .db
            .put_user(&make_user("low_analyst", "TLP:CLEAR", true))
            .unwrap();
        storage
            .db
            .put_user(&make_user("inactive_admin", "TLP:RED", false))
            .unwrap();

        // F-84a09a8636: TLP:CLEAR workflow created by admin and edited by low_analyst MUST NOT
        // match TLP:RED alert during evaluate_alert or retroactive run by TLP:RED caller!
        storage
            .db
            .put_workflow(&make_wf("wf-clear", "TLP:CLEAR", "admin", "low_analyst"))
            .unwrap();
        // X-09fd19be3f: inactive or deleted creator workflows MUST be skipped in evaluate_alert!
        storage
            .db
            .put_workflow(&make_wf(
                "wf-inactive",
                "TLP:RED",
                "inactive_admin",
                "inactive_admin",
            ))
            .unwrap();
        storage
            .db
            .put_workflow(&make_wf("wf-deleted", "TLP:RED", "ghost", "ghost"))
            .unwrap();

        storage
            .db
            .put_alert(&make_alert("alert-red", "TLP:RED"))
            .unwrap();
        storage
            .db
            .put_alert(&make_alert("alert-clear", "TLP:CLEAR"))
            .unwrap();

        let red_after = engine.evaluate_alert("alert-red").unwrap().unwrap();
        assert!(
            red_after.labels.is_empty() && red_after.status.is_none(),
            "TLP:RED alert must not be mutated by TLP:CLEAR, inactive, or deleted-creator workflows"
        );

        // Retroactive run of TLP:CLEAR workflow by TLP:RED caller MUST NOT touch TLP:RED alert
        let (matched, updated) = engine
            .run_workflow_retroactive_as("wf-clear", Some("TLP:RED"))
            .unwrap();
        assert_eq!(matched, 1);
        assert_eq!(updated, 1);
        let red_check = storage.db.get_alert("alert-red").unwrap().unwrap();
        assert!(red_check.labels.is_empty());
        let clear_check = storage.db.get_alert("alert-clear").unwrap().unwrap();
        assert!(clear_check.labels.contains(&"TAG_wf-clear".to_string()));

        // X-d13367ed77: retroactive run with None caller and deleted creator fails closed
        assert!(engine.run_workflow_retroactive("wf-deleted").is_err());
    }
}
