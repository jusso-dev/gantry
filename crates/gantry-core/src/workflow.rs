use std::sync::Arc;

use chrono::Utc;
use gantry_models::{Alert, AlertEvent, AlertPriority, AlertStatus, LiveEvent, Workflow};
use gantry_store::Storage;
use tracing::{debug, warn};

use crate::error::{CoreError, CoreResult};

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
        let mut any_alert_changed = false;

        for mut wf in workflows {
            // Only evaluate workflows whose creator (or workflow marking if creator is absent)
            // has classification clearance for the target alert.
            let wf_clearance = self
                .storage
                .db
                .get_user(&wf.creator)
                .ok()
                .flatten()
                .map(|u| u.classification)
                .filter(|c| !c.trim().is_empty())
                .unwrap_or_else(|| wf.classification.clone());
            if !wf_clearance.is_empty()
                && !self
                    .storage
                    .markings
                    .is_accessible(&wf_clearance, &alert.classification)
                    .unwrap_or(false)
            {
                continue;
            }
            match self.alert_matches_query(alert_id, &wf.query) {
                Ok(true) => {
                    let changed = apply_workflow_to_alert(&mut alert, &wf, now);
                    if changed {
                        any_alert_changed = true;
                        // Persist immediately so subsequent workflow queries see newly added
                        // labels, priority, or status!
                        self.storage.db.put_alert(&alert)?;

                        wf.hit_count = wf.hit_count.saturating_add(1);
                        if wf.first_seen.is_none() {
                            wf.first_seen = Some(now);
                        }
                        wf.last_seen = Some(now);
                        self.storage.db.put_workflow(&wf)?;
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

        if !alert.workflows_completed || any_alert_changed {
            alert.workflows_completed = true;
            self.storage.db.put_alert(&alert)?;
        }

        Ok(Some(alert))
    }

    /// Retroactively run a single workflow (by `workflow_id`) against all matching
    /// alerts accessible to the workflow's classification.
    ///
    /// Returns `(matched, updated)` counts.
    pub fn run_workflow_retroactive(&self, workflow_id: &str) -> CoreResult<(u64, u64)> {
        self.run_workflow_retroactive_as(workflow_id, None)
    }

    /// Retroactively run a single workflow scoped to the effective clearance of both the
    /// workflow and `caller_classification` (when provided).
    pub fn run_workflow_retroactive_as(
        &self,
        workflow_id: &str,
        caller_classification: Option<&str>,
    ) -> CoreResult<(u64, u64)> {
        let Some(mut wf) = self.storage.db.get_workflow(workflow_id)? else {
            return Err(CoreError::NotFound(format!(
                "workflow '{workflow_id}' not found"
            )));
        };

        let effective_c12n: Option<String> = caller_classification
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .or_else(|| {
                self.storage
                    .db
                    .get_user(&wf.creator)
                    .ok()
                    .flatten()
                    .map(|u| u.classification)
                    .filter(|c| !c.trim().is_empty())
            });

        let now = Utc::now();
        let mut matched: u64 = 0;
        let mut updated: u64 = 0;

        const PAGE_SIZE: u64 = 500;
        let mut offset: u64 = 0;

        // Collect all matching alert IDs first so mutating alerts mid-scan doesn't shift pagination.
        let mut matching_alerts: Vec<Alert> = Vec::new();
        loop {
            let page = self
                .storage
                .db
                .search_alerts(
                    &wf.query,
                    offset,
                    PAGE_SIZE,
                    Some("reporting_ts asc"),
                    effective_c12n.as_deref(),
                    Some(&self.storage.markings),
                )
                .map_err(|e| CoreError::Workflow(format!("invalid workflow query: {e}")))?;

            let count = page.items.len() as u64;
            matching_alerts.extend(page.items);
            offset = offset.saturating_add(count);
            if count < PAGE_SIZE || offset >= page.total {
                break;
            }
        }

        for mut alert in matching_alerts {
            matched = matched.saturating_add(1);
            if apply_workflow_to_alert(&mut alert, &wf, now) {
                alert.workflows_completed = true;
                self.storage.db.put_alert(&alert)?;
                self.storage
                    .events
                    .publish_live(LiveEvent::AlertUpdated(Box::new(alert)));
                updated = updated.saturating_add(1);
            }
        }

        if updated > 0 {
            wf.hit_count = wf.hit_count.saturating_add(updated);
            if wf.first_seen.is_none() {
                wf.first_seen = Some(now);
            }
            wf.last_seen = Some(now);
            self.storage.db.put_workflow(&wf)?;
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
