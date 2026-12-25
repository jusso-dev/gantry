//! The malware scan every file must pass before Gantry releases it across a boundary.
//!
//! Transfers, external shares, connectors, the SMTP gateway, diode ingest, and ICAP all call
//! [`GantryEngine::scan_for_release`]. It never returns an error for the caller to mishandle: a
//! scan that did not finish comes back as a [`ReleaseScan`] with a `hold_reason`.

use std::collections::{BTreeMap, BTreeSet};

use gantry_models::{
    AnalysisError, AnalysisResult, ContainedFile, ErrorType, GatekeeperAction, GatekeeperDecision,
    Submission,
};
use gantry_services::ScanEngineAvailability;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tracing::warn;

use crate::dispatcher::build_effective_service_params;
use crate::error::{CoreError, CoreResult};
use crate::ingester::GantryEngine;
use crate::ingress::{IngressOptions, PersistMode, StrelkaScanEvent};

/// Services that enrich a report or duplicate a later Gatekeeper stage. Losing one of these does
/// not mean malware went unchecked, so their failures do not hold a file.
const NON_GATING_SERVICES: &[&str] = &[
    "MetaDefender",
    "VirusTotal",
    "CapeSandbox",
    "MicrosoftDefenderCloud",
    "CdrSanitizer",
    "ProactiveDlp",
    "VulnSbom",
];

/// Heuristics raised only by an exact match against known malware.
const KNOWN_MALWARE_HEURISTICS: &[&str] = &["SB-1", "CLAMAV-1", "MDE-1"];

/// Heuristics an engine raises to say it could not scan. Fail-closed modes report an outage this
/// way instead of returning an error.
const SCAN_FAILED_HEURISTICS: &[&str] = &["CLAMAV-2", "ICAPAV-3", "MDCORE-3", "MDE-2"];

const ANTIVIRUS_CATEGORY: &str = "Antivirus";
const MAX_REPORTED_REASONS: usize = 8;

/// What happened to one malware engine during a scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineRunStatus {
    /// Scanned the file and returned a verdict.
    Completed,
    /// Not needed: the file's hash is on the administrator's safelist, or the file is empty.
    Skipped,
    /// No daemon or command is configured.
    NotConfigured,
    /// Turned off by an administrator.
    Disabled,
    /// Configured, but policy forbids sending it this file.
    Withheld,
    /// Returned an error or timed out.
    Failed,
    /// Ran, but did not check everything, for example because the file is over a limit.
    Incomplete,
    /// Expected to run but produced neither a result nor an error.
    NotRun,
}

/// Evidence of whether one malware engine scanned the file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineRun {
    pub name: String,
    pub version: String,
    pub status: EngineRunStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// What a scan covered, and why it does not cover everything if it does not.
#[derive(Debug, Default)]
pub(crate) struct ScanCoverage {
    pub engines: Vec<EngineRun>,
    pub incomplete_reasons: Vec<String>,
    /// Something was missing for a reason that has nothing to do with the file.
    pub outage: bool,
}

/// Which services take part in a release scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanScope {
    /// Every enabled service, including external reputation lookups.
    Full,
    /// Only the malware engines the operator runs: the built-in ones and any configured antivirus
    /// daemon or appliance. Cloud lookups are left out, and stages the caller runs separately
    /// (CDR, DLP, SBOM) are not repeated.
    LocalOnly,
}

/// A file awaiting release and the context to scan it in.
#[derive(Debug, Clone)]
pub struct ReleaseScanRequest {
    pub bytes: Vec<u8>,
    pub filename: String,
    pub source: String,
    pub classification: String,
    pub actor: String,
    /// Clearance used to filter what the scan reports. `None` for system actors such as gateways.
    pub clearance: Option<String>,
    pub scope: ScanScope,
    pub timeout_secs: u64,
}

/// Outcome of a release scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReleaseScan {
    pub complete: bool,
    pub score: i32,
    /// A known-malware hash or antivirus signature matched, rather than a behavioural heuristic.
    pub known_malware: bool,
    pub engines: Vec<EngineRun>,
    /// `Some` when the file must not be released on the strength of this scan.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hold_reason: Option<String>,
    /// The scan failed for reasons unrelated to the file, so trying again later may succeed.
    #[serde(skip)]
    pub retryable: bool,
    /// The hashes of the file and of all that was unpacked from it.
    #[serde(skip)]
    pub contents: Vec<ContainedFile>,
}

impl ReleaseScan {
    /// A scan that was never attempted. Always holds the file.
    pub fn not_run(reason: impl Into<String>) -> Self {
        Self {
            complete: false,
            score: 0,
            known_malware: false,
            engines: Vec::new(),
            hold_reason: Some(reason.into()),
            retryable: false,
            contents: Vec::new(),
        }
    }

    /// Judge a finished ingress scan.
    pub fn from_event(event: &StrelkaScanEvent) -> Self {
        let scan = &event.scan;
        let hold_reason = if !scan.complete {
            Some(format!(
                "Malware scan incomplete ({}); held fail-closed for manual review",
                scan.incomplete_reasons.join("; ")
            ))
        } else if scan.withheld_detection {
            Some("Held by malware scanning policy; an authorised reviewer must inspect it".into())
        } else {
            None
        };
        Self {
            complete: scan.complete,
            score: scan.score,
            known_malware: scan
                .heuristics
                .iter()
                .any(|h| KNOWN_MALWARE_HEURISTICS.contains(&h.as_str())),
            engines: scan.engines.clone(),
            retryable: !scan.complete && scan.outage,
            hold_reason,
            contents: event.contents.clone(),
        }
    }

    /// Names of the engines that returned a verdict, for audit entries and response headers.
    pub fn completed_engines(&self) -> Vec<&str> {
        self.engines
            .iter()
            .filter(|e| e.status == EngineRunStatus::Completed)
            .map(|e| e.name.as_str())
            .collect()
    }

    /// Compact evidence for audit log entries.
    pub fn audit_summary(&self) -> Value {
        json!({
            "complete": self.complete,
            "score": self.score,
            "engines": self.completed_engines(),
        })
    }

    /// Record which engines ran on the decision's `malware_scan` stage.
    pub fn annotate(&self, decision: &mut GatekeeperDecision) {
        for stage in &mut decision.stages {
            if stage.stage != "malware_scan" {
                continue;
            }
            match self.hold_reason {
                Some(ref reason) if stage.status == "pass" => {
                    stage.status = "incomplete".to_string();
                    stage.detail = reason.clone();
                }
                _ => {
                    stage.detail = format!(
                        "{}; engines: {}",
                        stage.detail,
                        self.completed_engines().join(", ")
                    );
                }
            }
        }
    }

    /// Annotate `decision` and, when the scan holds the file, withdraw its approval.
    pub fn enforce(&self, decision: &mut GatekeeperDecision) {
        self.annotate(decision);
        if let Some(ref reason) = self.hold_reason {
            decision.allowed = false;
            decision.blocked_reasons.push(reason.clone());
            if decision.final_action != GatekeeperAction::Block {
                decision.final_action = GatekeeperAction::Quarantine;
            }
        }
    }

    /// The decision as JSON, with this scan attached as evidence under `malware_evidence`.
    pub fn attach_to(&self, decision: &GatekeeperDecision) -> Value {
        let mut summary = serde_json::to_value(decision).unwrap_or_else(|_| json!({}));
        summary["malware_evidence"] = json!(self);
        summary
    }
}

impl GantryEngine {
    /// Scan a file that is about to cross a boundary.
    pub async fn scan_for_release(&self, req: ReleaseScanRequest) -> ReleaseScan {
        let source = req.source.clone();
        match self.scan_without_a_trace(req).await {
            Ok(event) => {
                let scan = ReleaseScan::from_event(&event);
                if let Some(ref reason) = scan.hold_reason {
                    warn!(%source, sha256 = %event.file.sha256, reason, "release scan held file");
                }
                scan
            }
            Err(err) => {
                warn!(%source, error = %err, "release scan failed");
                let mut scan = ReleaseScan::not_run(format!(
                    "Malware scan failed ({err}); held fail-closed for manual review"
                ));
                scan.retryable = matches!(
                    err,
                    CoreError::Timeout
                        | CoreError::Busy(_)
                        | CoreError::Service(_)
                        | CoreError::Store(_)
                );
                scan
            }
        }
    }

    /// Scan a file, and keep nothing of it.
    pub async fn scan_without_a_trace(
        &self,
        req: ReleaseScanRequest,
    ) -> CoreResult<StrelkaScanEvent> {
        let clearance = req
            .clearance
            .unwrap_or_else(|| self.markings().restricted().to_string());
        let opts = IngressOptions {
            filename: req.filename,
            source: Some(req.source),
            classification: Some(req.classification),
            persist: PersistMode::Never,
            timeout_secs: req.timeout_secs,
            metadata: BTreeMap::new(),
            excluded_services: match req.scope {
                ScanScope::Full => Vec::new(),
                ScanScope::LocalOnly => NON_GATING_SERVICES.iter().map(|s| s.to_string()).collect(),
            },
            wait_for_slot: true,
        };
        self.scan_ingress_for_user(req.bytes, opts, &req.actor, Some(&clearance))
            .await
    }

    /// Work out which malware engines scanned the submission's root file, and why the scan does
    /// not cover everything if it does not.
    pub(crate) fn assess_scan_coverage(
        &self,
        submission: &Submission,
        results: &BTreeMap<String, AnalysisResult>,
        errors: &[AnalysisError],
    ) -> CoreResult<ScanCoverage> {
        let Some(root) = submission.files.first() else {
            return Ok(ScanCoverage {
                incomplete_reasons: vec!["no file was scanned".to_string()],
                ..Default::default()
            });
        };
        let empty_file = root.size == 0;
        let on_root = |r: &&AnalysisResult| r.sha256.eq_ignore_ascii_case(&root.sha256);
        let safelisted = results.values().filter(on_root).any(|r| r.drop_file);

        let mut engines = Vec::new();
        let mut reasons = BTreeSet::new();
        let mut antivirus_completed = false;

        for spec in self.registry().list_specs()? {
            let availability = if spec.is_external {
                if spec.category != ANTIVIRUS_CATEGORY {
                    continue;
                }
                None
            } else {
                let settings = build_effective_service_params(&spec, &submission.params);
                let engine = self
                    .registry()
                    .get_native(&spec.name)
                    .and_then(|svc| svc.scan_engine(&submission.params.classification, &settings));
                match engine {
                    Some(availability) => Some(availability),
                    None => continue,
                }
            };
            let result = results
                .values()
                .filter(on_root)
                .find(|r| r.service_name == spec.name);
            let (skipped, faults): (Vec<_>, Vec<_>) = errors
                .iter()
                .filter(|e| e.service_name == spec.name)
                .partition(|e| e.error_type == ErrorType::MaxFilesReached);
            let failed = !faults.is_empty()
                || results
                    .values()
                    .filter(|r| r.service_name == spec.name)
                    .flat_map(|r| &r.sections)
                    .filter_map(|s| s.heuristic.as_ref())
                    .any(|h| SCAN_FAILED_HEURISTICS.contains(&h.heur_id.as_str()));

            let (status, detail) = match availability {
                _ if !spec.enabled => (EngineRunStatus::Disabled, None),
                Some(ScanEngineAvailability::NotConfigured) => {
                    (EngineRunStatus::NotConfigured, None)
                }
                Some(ScanEngineAvailability::Withheld(why)) => {
                    reasons.insert(format!("{}: {why}", spec.name));
                    (EngineRunStatus::Withheld, Some(why))
                }
                _ if failed => {
                    reasons.insert(format!("{} did not complete", spec.name));
                    (
                        EngineRunStatus::Failed,
                        Some("returned an error or timed out".to_string()),
                    )
                }
                _ if !skipped.is_empty() => {
                    let why = skipped[0].message.clone();
                    reasons.insert(format!("{} did not check everything: {why}", spec.name));
                    (EngineRunStatus::Incomplete, Some(why))
                }
                _ if result.is_some() => (EngineRunStatus::Completed, None),
                _ if safelisted || empty_file => (EngineRunStatus::Skipped, None),
                // Inline scans run in memory and do not dispatch to external workers.
                None => {
                    reasons.insert(format!(
                        "{} is an external worker, which cannot scan files on their way out",
                        spec.name
                    ));
                    (
                        EngineRunStatus::NotRun,
                        Some("external workers do not take part in inline scans".to_string()),
                    )
                }
                Some(ScanEngineAvailability::Ready) => {
                    reasons.insert(format!("{} did not run", spec.name));
                    (EngineRunStatus::NotRun, None)
                }
            };
            antivirus_completed |=
                status == EngineRunStatus::Completed && spec.category == ANTIVIRUS_CATEGORY;
            engines.push(EngineRun {
                name: spec.name,
                version: result.map_or(spec.version, |r| r.service_version.clone()),
                status,
                detail,
            });
        }

        if !antivirus_completed && !safelisted && !empty_file && reasons.is_empty() {
            reasons.insert("no malware engine is enabled".to_string());
        }
        let mut outage = engines.iter().any(|e| e.status == EngineRunStatus::Failed);
        for err in errors {
            let is_engine = engines.iter().any(|e| e.name == err.service_name);
            if is_engine || NON_GATING_SERVICES.contains(&err.service_name.as_str()) {
                continue;
            }
            outage |= err.error_type == ErrorType::ServiceDown;
            reasons.insert(match err.error_type {
                ErrorType::MaxDepthReached => "archive nesting exceeds the depth limit".to_string(),
                // The extractor says what it could not unpack or pass on; nothing scanned that.
                ErrorType::MaxFilesReached | ErrorType::ServiceDown => err.message.clone(),
                _ => format!("{} could not finish inspecting the file", err.service_name),
            });
        }
        Ok(ScanCoverage {
            engines,
            incomplete_reasons: reasons.into_iter().take(MAX_REPORTED_REASONS).collect(),
            outage,
        })
    }
}
