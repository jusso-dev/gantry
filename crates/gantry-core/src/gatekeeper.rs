use std::future::Future;

use chrono::Utc;
use gantry_identify::{identify_bytes_with_name, IdentifyResult};
use gantry_models::{
    CdrAnalysisReport, CdrOutcome, CdrPolicy, CdrReportItem, CveSeverityGate, DlpGateMode,
    EncryptedArchiveAction, GatekeeperAction, GatekeeperDecision, GatekeeperProfile,
    GatekeeperStageOutcome, ProcessingResultCode, TrueTypeCheckResult,
};
use gantry_services::cdr::{apply_image_watermark, apply_pdf_watermark, protect_bytes};
use gantry_services::dlp::{redact_bytes_dlp, scan_bytes_dlp, DlpAction, DlpPolicy, DlpReport};
use gantry_services::sbom_vuln::{assess_bytes_sbom_vuln, OfflineVulnDb, SbomVulnReport};
use gantry_services::threat_feeds::check_true_file_type;

/// Mirrors `gantry_services::sbom_vuln::MAX_ARCHIVE_ENTRIES`.
const SBOM_MAX_ARCHIVE_ENTRIES: usize = 256;
/// Mirrors `gantry_services::sbom_vuln::MAX_MANIFEST_ENTRY_BYTES` (2 MiB).
const SBOM_MAX_MANIFEST_ENTRY_BYTES: usize = 2 * 1024 * 1024;
/// Mirrors `gantry_services::sbom_vuln::MAX_TOTAL_EXTRACTED_BYTES` (16 MiB).
const SBOM_MAX_TOTAL_EXTRACTED_BYTES: usize = 16 * 1024 * 1024;

/// Complete output of evaluating an artifact through a unified Gatekeeper Workflow Profile.
#[derive(Debug, Clone)]
pub struct GatekeeperEvalOutput {
    pub decision: GatekeeperDecision,
    pub output_bytes: Option<Vec<u8>>,
    /// The cleaned file, if the profile holds it for its threat score alone. It does not go out, but a
    /// reviewer can release it, instead of the file that was sent.
    pub held_bytes: Option<Vec<u8>>,
    pub dlp_report: Option<DlpReport>,
    pub cdr_report: Option<CdrAnalysisReport>,
    pub sbom_report: Option<SbomVulnReport>,
}

impl GatekeeperEvalOutput {
    /// The cleaned file, whether it goes out now or waits for a reviewer.
    pub fn cleaned_bytes(&self) -> Option<&[u8]> {
        self.output_bytes.as_deref().or(self.held_bytes.as_deref())
    }
}

/// Evaluate a file buffer through all 5 MetaDefender-Core-equivalent pure-Rust stages:
///
/// 1. True File Type Verification (`check_true_file_type`)
/// 2. Threat Score & Encrypted Archive Gate
/// 3. Proactive DLP (`Detect` / `Redact` / `Block`)
/// 4. Deep CDR Sanitization + Optional Provenance Watermark
/// 5. File-Based Vulnerability Assessment & CycloneDX SBOM Gate
pub fn evaluate_gatekeeper(
    bytes: &[u8],
    filename: &str,
    threat_score: i32,
    classification: &str,
    profile: &GatekeeperProfile,
    cdr_policy: &CdrPolicy,
    dlp_policy: &DlpPolicy,
) -> GatekeeperEvalOutput {
    let mut state = evaluate_stages_1_to_3(bytes, filename, threat_score, profile, dlp_policy);

    let cdr_result = if profile.cdr_enabled {
        let input_ref = state.working_bytes.as_deref().unwrap_or(bytes);
        Some(Ok(protect_bytes(
            input_ref,
            &state.ident.file_type,
            filename,
            cdr_policy,
        )))
    } else {
        None
    };

    finalize_stages_4_and_5(
        &mut state,
        bytes,
        filename,
        threat_score,
        classification,
        profile,
        cdr_result,
    )
}

/// Async variant of [`evaluate_gatekeeper`] that delegates Stage 4 Deep CDR to an injected
/// asynchronous runner (such as `cdr_sandbox::protect_bytes_with_isolation`) so untrusted
/// document/image parsers execute inside an isolated `--cdr-worker` child process whenever
/// `--cdr-sandbox` is enabled (`F-07a8ad98fa`).
#[allow(clippy::too_many_arguments)]
pub async fn evaluate_gatekeeper_with_cdr<F, Fut>(
    bytes: &[u8],
    filename: &str,
    threat_score: i32,
    classification: &str,
    profile: &GatekeeperProfile,
    cdr_policy: &CdrPolicy,
    dlp_policy: &DlpPolicy,
    cdr_runner: F,
) -> GatekeeperEvalOutput
where
    F: FnOnce(Vec<u8>, String, String, CdrPolicy) -> Fut,
    Fut: Future<Output = anyhow::Result<(CdrAnalysisReport, Option<Vec<u8>>)>>,
{
    // Reading a scanned document can take many seconds, which must not hold up other requests.
    let mut state = {
        let (bytes, filename) = (bytes.to_vec(), filename.to_string());
        let (profile, dlp_policy) = (profile.clone(), dlp_policy.clone());
        tokio::task::spawn_blocking(move || {
            evaluate_stages_1_to_3(&bytes, &filename, threat_score, &profile, &dlp_policy)
        })
        .await
        .unwrap_or_else(|failed| std::panic::resume_unwind(failed.into_panic()))
    };

    let cdr_result = if profile.cdr_enabled {
        let input_owned = state.working_bytes.as_deref().unwrap_or(bytes).to_vec();
        Some(
            cdr_runner(
                input_owned,
                state.ident.file_type.clone(),
                filename.to_string(),
                cdr_policy.clone(),
            )
            .await,
        )
    } else {
        None
    };

    finalize_stages_4_and_5(
        &mut state,
        bytes,
        filename,
        threat_score,
        classification,
        profile,
        cdr_result,
    )
}

struct GatekeeperEvalState {
    ident: IdentifyResult,
    true_type: TrueTypeCheckResult,
    stages: Vec<GatekeeperStageOutcome>,
    blocked_reasons: Vec<String>,
    final_action: GatekeeperAction,
    working_bytes: Option<Vec<u8>>,
    sanitized: bool,
    redacted: bool,
    dlp_report: Option<DlpReport>,
    dlp_matches: usize,
}

fn fail_closed_action(profile: &GatekeeperProfile) -> GatekeeperAction {
    match profile.on_threat_action {
        GatekeeperAction::Quarantine => GatekeeperAction::Quarantine,
        _ => GatekeeperAction::Block,
    }
}

fn evaluate_stages_1_to_3(
    bytes: &[u8],
    filename: &str,
    threat_score: i32,
    profile: &GatekeeperProfile,
    dlp_policy: &DlpPolicy,
) -> GatekeeperEvalState {
    let ident = identify_bytes_with_name(bytes, Some(filename));
    let true_type = check_true_file_type(filename, &ident.file_type);

    let mut stages = Vec::new();
    let mut blocked_reasons = Vec::new();
    let mut final_action = GatekeeperAction::Allow;
    let mut working_bytes: Option<Vec<u8>> = Some(bytes.to_vec());
    let mut redacted = false;

    // ------------------------------------------------------------------------
    // Stage 1: True File Type Verification
    // ------------------------------------------------------------------------
    if profile.verify_true_type {
        if true_type.mismatch {
            let reason = true_type.reason.clone().unwrap_or_else(|| {
                format!("Extension does not match detected type {}", ident.file_type)
            });
            if profile.block_on_type_mismatch {
                blocked_reasons.push(format!("True-type mismatch: {reason}"));
                final_action = escalate_action(final_action, GatekeeperAction::Block);
                working_bytes = None;
                stages.push(GatekeeperStageOutcome {
                    stage: "true_type".to_string(),
                    status: "blocked".to_string(),
                    detail: reason,
                });
            } else {
                stages.push(GatekeeperStageOutcome {
                    stage: "true_type".to_string(),
                    status: "warn".to_string(),
                    detail: reason,
                });
            }
        } else {
            stages.push(GatekeeperStageOutcome {
                stage: "true_type".to_string(),
                status: "pass".to_string(),
                detail: format!("Verified true file type '{}'", ident.file_type),
            });
        }
    } else {
        stages.push(GatekeeperStageOutcome {
            stage: "true_type".to_string(),
            status: "skipped".to_string(),
            detail: "Disabled by profile".to_string(),
        });
    }

    // ------------------------------------------------------------------------
    // Stage 2: Threat Score Gate
    // ------------------------------------------------------------------------
    if threat_score >= profile.max_threat_score {
        let reason = format!(
            "Threat score {threat_score} meets/exceeds profile threshold {}",
            profile.max_threat_score
        );
        blocked_reasons.push(reason.clone());
        final_action = escalate_action(final_action, profile.on_threat_action);
        if matches!(
            profile.on_threat_action,
            GatekeeperAction::Block | GatekeeperAction::Quarantine
        ) {
            working_bytes = None;
        }
        stages.push(GatekeeperStageOutcome {
            stage: "malware_scan".to_string(),
            status: match profile.on_threat_action {
                GatekeeperAction::Quarantine => "quarantined",
                GatekeeperAction::Block => "blocked",
                _ => "warn",
            }
            .to_string(),
            detail: reason,
        });
    } else {
        stages.push(GatekeeperStageOutcome {
            stage: "malware_scan".to_string(),
            status: "pass".to_string(),
            detail: format!(
                "Threat score {threat_score} below threshold {}",
                profile.max_threat_score
            ),
        });
    }

    // ------------------------------------------------------------------------
    // Stage 3: Proactive DLP (Detect / Redact / Block)
    // ------------------------------------------------------------------------
    let mut dlp_report: Option<DlpReport> = None;
    let mut dlp_matches = 0usize;

    if profile.dlp_mode == DlpGateMode::Off {
        stages.push(GatekeeperStageOutcome {
            stage: "proactive_dlp".to_string(),
            status: "skipped".to_string(),
            detail: "Disabled by profile".to_string(),
        });
    } else if !dlp_policy.enabled {
        stages.push(GatekeeperStageOutcome {
            stage: "proactive_dlp".to_string(),
            status: "skipped".to_string(),
            detail: format!("DLP policy '{}' is turned off", dlp_policy.name),
        });
    } else {
        let mut effective_dlp = dlp_policy.clone();
        // The mode of the profile comes before what the policy says, for what Gantry knows by itself
        // and for custom rules alike. What the policy allows is not looked for in any mode.
        let mode = profile.dlp_mode;
        let enforced = |action: DlpAction| match (mode, action) {
            (_, DlpAction::Allow) => DlpAction::Allow,
            (DlpGateMode::Redact, _) => DlpAction::Redact,
            (DlpGateMode::Block, _) => DlpAction::Block,
            (DlpGateMode::Detect, DlpAction::Block) => DlpAction::Detect,
            (DlpGateMode::Off | DlpGateMode::Detect | DlpGateMode::Policy, action) => action,
        };
        let built_in = [
            &mut effective_dlp.secrets_action,
            &mut effective_dlp.financial_action,
            &mut effective_dlp.gov_id_action,
            &mut effective_dlp.pii_action,
        ];
        let custom = effective_dlp.custom_rules.iter_mut();
        for action in built_in.into_iter().chain(custom.map(|r| &mut r.action)) {
            *action = enforced(*action);
        }

        let input_ref = working_bytes.as_deref().unwrap_or(bytes);
        let (rep, maybe_redacted) = if profile.dlp_mode == DlpGateMode::Detect {
            let r = scan_bytes_dlp(input_ref, &ident.file_type, filename, &effective_dlp);
            (r, working_bytes.clone())
        } else {
            redact_bytes_dlp(input_ref, &ident.file_type, filename, &effective_dlp)
        };

        dlp_matches = rep.total_matches;
        let has_unredacted_redact_findings = rep
            .findings
            .iter()
            .any(|f| f.action_taken == DlpAction::Redact);
        if rep.blocked || (profile.dlp_mode == DlpGateMode::Block && rep.total_matches > 0) {
            let reason = format!(
                "Proactive DLP blocked {} sensitive match(es) under policy '{}'",
                rep.total_matches, effective_dlp.name
            );
            blocked_reasons.push(reason.clone());
            final_action = escalate_action(final_action, GatekeeperAction::Block);
            working_bytes = None;
            stages.push(GatekeeperStageOutcome {
                stage: "proactive_dlp".to_string(),
                status: "blocked".to_string(),
                detail: reason,
            });
        } else if rep.redacted && maybe_redacted.is_some() {
            redacted = true;
            if working_bytes.is_some() {
                working_bytes = maybe_redacted;
            }
            final_action = escalate_action(final_action, GatekeeperAction::Sanitize);
            stages.push(GatekeeperStageOutcome {
                stage: "proactive_dlp".to_string(),
                status: "redacted".to_string(),
                detail: format!(
                    "Redacted {} sensitive match(es) under policy '{}'",
                    rep.total_matches, effective_dlp.name
                ),
            });
        } else if rep.total_matches > 0
            && (profile.dlp_mode == DlpGateMode::Redact || has_unredacted_redact_findings)
        {
            // F-bee7457758: Fail closed when DLP Redact mode finds sensitive matches in a format
            // that cannot be redacted inline (e.g. PDF/binary) or when redaction returned None.
            let fail_action = fail_closed_action(profile);
            let reason = format!(
                "Proactive DLP Redact mode could not redact {} sensitive match(es) in format '{}' under policy '{}' (fail-closed)",
                rep.total_matches, ident.file_type, effective_dlp.name
            );
            blocked_reasons.push(reason.clone());
            final_action = escalate_action(final_action, fail_action);
            working_bytes = None;
            stages.push(GatekeeperStageOutcome {
                stage: "proactive_dlp".to_string(),
                status: match fail_action {
                    GatekeeperAction::Quarantine => "quarantined",
                    _ => "blocked",
                }
                .to_string(),
                detail: reason,
            });
        } else if rep.total_matches > 0 {
            stages.push(GatekeeperStageOutcome {
                stage: "proactive_dlp".to_string(),
                status: "warn".to_string(),
                detail: format!(
                    "Detected {} sensitive match(es) (detect-only)",
                    rep.total_matches
                ),
            });
        } else {
            stages.push(GatekeeperStageOutcome {
                stage: "proactive_dlp".to_string(),
                status: "pass".to_string(),
                detail: "No DLP violations detected".to_string(),
            });
        }
        dlp_report = Some(rep);
    }

    GatekeeperEvalState {
        ident,
        true_type,
        stages,
        blocked_reasons,
        final_action,
        working_bytes,
        sanitized: false,
        redacted,
        dlp_report,
        dlp_matches,
    }
}

fn finalize_stages_4_and_5(
    state: &mut GatekeeperEvalState,
    bytes: &[u8],
    filename: &str,
    threat_score: i32,
    classification: &str,
    profile: &GatekeeperProfile,
    cdr_result: Option<anyhow::Result<(CdrAnalysisReport, Option<Vec<u8>>)>>,
) -> GatekeeperEvalOutput {
    // ------------------------------------------------------------------------
    // Stage 4: Deep CDR + Optional Provenance Watermark
    // ------------------------------------------------------------------------
    let mut cdr_report: Option<CdrAnalysisReport> = None;
    let mut held_bytes: Option<Vec<u8>> = None;
    match cdr_result {
        Some(Ok((mut rep, mut maybe_clean))) => {
            // Enforce encrypted archive / password-protected document policy
            let is_encrypted = rep.result_code == ProcessingResultCode::EncryptedArchive.code()
                || rep.result_code == ProcessingResultCode::PasswordProtectedDocument.code();
            if is_encrypted {
                match profile.encrypted_archive_action {
                    EncryptedArchiveAction::Allow => {}
                    EncryptedArchiveAction::Quarantine => {
                        let reason = "Encrypted archive or password-protected document quarantined"
                            .to_string();
                        state.blocked_reasons.push(reason);
                        state.final_action =
                            escalate_action(state.final_action, GatekeeperAction::Quarantine);
                        state.working_bytes = None;
                        maybe_clean = None;
                    }
                    EncryptedArchiveAction::Block => {
                        let reason =
                            "Encrypted archive or password-protected document blocked".to_string();
                        state.blocked_reasons.push(reason);
                        state.final_action =
                            escalate_action(state.final_action, GatekeeperAction::Block);
                        state.working_bytes = None;
                        maybe_clean = None;
                    }
                }
            }

            match rep.outcome {
                CdrOutcome::Disallowed => {
                    let reason = format!(
                        "Deep CDR disallowed file ({} issue(s), result code {})",
                        rep.issue_items.len(),
                        rep.result_code
                    );
                    state.blocked_reasons.push(reason.clone());
                    state.final_action =
                        escalate_action(state.final_action, GatekeeperAction::Block);
                    state.working_bytes = None;
                    state.stages.push(GatekeeperStageOutcome {
                        stage: "deep_cdr".to_string(),
                        status: "blocked".to_string(),
                        detail: reason,
                    });
                }
                CdrOutcome::Unsupported => {
                    // X-f4358efdd1: Fail closed when Deep CDR is enabled but the format is
                    // unsupported. Clear working_bytes so raw unsanitized bytes are never released.
                    let fail_action = fail_closed_action(profile);
                    let reason = format!(
                        "Deep CDR does not support format '{}' ({}, result code {}) — fail-closed",
                        state.ident.file_type, rep.mime, rep.result_code
                    );
                    state.blocked_reasons.push(reason.clone());
                    state.final_action = escalate_action(state.final_action, fail_action);
                    state.working_bytes = None;
                    state.stages.push(GatekeeperStageOutcome {
                        stage: "deep_cdr".to_string(),
                        status: "unsupported".to_string(),
                        detail: reason,
                    });
                }
                CdrOutcome::Sanitised => {
                    if let Some(mut clean_bytes) = maybe_clean {
                        apply_optional_watermark(
                            &mut clean_bytes,
                            &mut rep,
                            profile,
                            classification,
                        );
                        match state.working_bytes.is_some() {
                            true => state.working_bytes = Some(clean_bytes),
                            false => held_bytes = Some(clean_bytes),
                        }
                        state.sanitized = true;
                        state.final_action =
                            escalate_action(state.final_action, GatekeeperAction::Sanitize);
                        state.stages.push(GatekeeperStageOutcome {
                            stage: "deep_cdr".to_string(),
                            status: "sanitized".to_string(),
                            detail: format!(
                                "Engine '{}' sanitised {} item(s)",
                                rep.engine,
                                rep.sanitisation_items.len()
                            ),
                        });
                    } else {
                        let fail_action = fail_closed_action(profile);
                        let reason = format!(
                            "Deep CDR engine '{}' reported Sanitised without clean output bytes (fail-closed)",
                            rep.engine
                        );
                        state.blocked_reasons.push(reason.clone());
                        state.final_action = escalate_action(state.final_action, fail_action);
                        state.working_bytes = None;
                        state.stages.push(GatekeeperStageOutcome {
                            stage: "deep_cdr".to_string(),
                            status: match fail_action {
                                GatekeeperAction::Quarantine => "quarantined",
                                _ => "blocked",
                            }
                            .to_string(),
                            detail: reason,
                        });
                    }
                }
                CdrOutcome::Clean => {
                    if let Some(mut clean_bytes) = maybe_clean {
                        apply_optional_watermark(
                            &mut clean_bytes,
                            &mut rep,
                            profile,
                            classification,
                        );
                        match state.working_bytes.is_some() {
                            true => state.working_bytes = Some(clean_bytes),
                            false => held_bytes = Some(clean_bytes),
                        }
                    }
                    state.stages.push(GatekeeperStageOutcome {
                        stage: "deep_cdr".to_string(),
                        status: "pass".to_string(),
                        detail: format!("Engine '{}' reported {:?}", rep.engine, rep.outcome),
                    });
                }
            }
            cdr_report = Some(rep);
        }
        Some(Err(err)) => {
            // Fail closed if the sandboxed CDR runner crashes, times out, or fails.
            let fail_action = fail_closed_action(profile);
            let reason = format!("Deep CDR execution failed (fail-closed): {err}");
            state.blocked_reasons.push(reason.clone());
            state.final_action = escalate_action(state.final_action, fail_action);
            state.working_bytes = None;
            state.stages.push(GatekeeperStageOutcome {
                stage: "deep_cdr".to_string(),
                status: "error".to_string(),
                detail: reason,
            });
        }
        None => {
            state.stages.push(GatekeeperStageOutcome {
                stage: "deep_cdr".to_string(),
                status: "skipped".to_string(),
                detail: "Disabled by profile".to_string(),
            });
        }
    }

    // ------------------------------------------------------------------------
    // Stage 5: File-Based Vulnerability Assessment & CycloneDX SBOM Gate
    // ------------------------------------------------------------------------
    let extra_db = OfflineVulnDb::load_from_env_bundle();
    let sbom_rep = assess_bytes_sbom_vuln(
        bytes,
        &state.ident.file_type,
        filename,
        &state.ident.sha256,
        extra_db.as_ref(),
    );
    let cve_count = sbom_rep.vulnerabilities.len();

    if profile.cve_gate != CveSeverityGate::None {
        let blocking_cves: Vec<&str> = sbom_rep
            .vulnerabilities
            .iter()
            .filter(|v| profile.cve_gate.blocks_severity(v.severity.as_str()))
            .map(|v| v.advisory_id.as_str())
            .collect();
        let archive_integrity_err =
            inspect_sbom_archive_integrity(bytes, &state.ident.file_type, filename);
        if !blocking_cves.is_empty() {
            let fail_action = fail_closed_action(profile);
            let reason = format!(
                "SBOM vulnerability gate ({}) blocked {} CVE(s): {}",
                profile.cve_gate.as_str(),
                blocking_cves.len(),
                blocking_cves.join(", ")
            );
            state.blocked_reasons.push(reason.clone());
            state.final_action = escalate_action(state.final_action, fail_action);
            state.working_bytes = None;
            state.stages.push(GatekeeperStageOutcome {
                stage: "vuln_sbom".to_string(),
                status: match fail_action {
                    GatekeeperAction::Quarantine => "quarantined",
                    _ => "blocked",
                }
                .to_string(),
                detail: reason,
            });
        } else if let Some(archive_err) = archive_integrity_err {
            // X-5793d51592: Fail closed when archive inspection is incomplete, truncated,
            // encrypted, exceeds SBOM limits, or encounters a parse error while CVE blocking is active.
            let fail_action = fail_closed_action(profile);
            let reason = format!(
                "SBOM vulnerability gate ({}) could not inspect archive completely (fail-closed): {archive_err}",
                profile.cve_gate.as_str()
            );
            state.blocked_reasons.push(reason.clone());
            state.final_action = escalate_action(state.final_action, fail_action);
            state.working_bytes = None;
            state.stages.push(GatekeeperStageOutcome {
                stage: "vuln_sbom".to_string(),
                status: match fail_action {
                    GatekeeperAction::Quarantine => "quarantined",
                    _ => "blocked",
                }
                .to_string(),
                detail: reason,
            });
        } else {
            state.stages.push(GatekeeperStageOutcome {
                stage: "vuln_sbom".to_string(),
                status: "pass".to_string(),
                detail: format!(
                    "Catalogued {} SBOM component(s), {} CVE(s) below '{}' gate",
                    sbom_rep.components.len(),
                    cve_count,
                    profile.cve_gate.as_str()
                ),
            });
        }
    } else {
        state.stages.push(GatekeeperStageOutcome {
            stage: "vuln_sbom".to_string(),
            status: "pass".to_string(),
            detail: format!(
                "Catalogued {} SBOM component(s), {} CVE(s) (gate off)",
                sbom_rep.components.len(),
                cve_count
            ),
        });
    }

    let allowed = matches!(
        state.final_action,
        GatekeeperAction::Allow | GatekeeperAction::Sanitize
    );

    let is_held_for_score_alone = state.final_action == GatekeeperAction::Quarantine
        && threat_score >= profile.max_threat_score
        && state.blocked_reasons.len() == 1;

    let decision = GatekeeperDecision {
        profile_name: profile.name.clone(),
        final_action: state.final_action,
        allowed,
        sanitized: state.sanitized,
        redacted: state.redacted,
        blocked_reasons: std::mem::take(&mut state.blocked_reasons),
        true_type: state.true_type.clone(),
        threat_score,
        dlp_matches: state.dlp_matches,
        cve_count,
        stages: std::mem::take(&mut state.stages),
    };

    GatekeeperEvalOutput {
        decision,
        output_bytes: if allowed {
            state.working_bytes.take()
        } else {
            None
        },
        held_bytes: held_bytes.filter(|_| is_held_for_score_alone),
        dlp_report: state.dlp_report.take(),
        cdr_report,
        sbom_report: Some(sbom_rep),
    }
}

fn apply_optional_watermark(
    clean_bytes: &mut Vec<u8>,
    rep: &mut CdrAnalysisReport,
    profile: &GatekeeperProfile,
    classification: &str,
) {
    if !profile.cdr_watermark {
        return;
    }
    let label = format!(
        "GANTRY CDR [{}] {} {}",
        profile.name,
        classification,
        Utc::now().format("%Y-%m-%d")
    );
    let watermarked = if rep.mime == "application/pdf" {
        apply_pdf_watermark(clean_bytes, &label).ok()
    } else if rep.mime.starts_with("image/") && rep.mime != "image/svg+xml" {
        apply_image_watermark(clean_bytes, &rep.mime, &label).ok()
    } else {
        None
    };
    if let Some(wm_bytes) = watermarked {
        *clean_bytes = wm_bytes;
        rep.sanitized_size = clean_bytes.len();
        rep.remedy_items.push(CdrReportItem {
            item_id: 6013,
            code: "CDR-WATERMARK".to_string(),
            category: "cdr.watermark".to_string(),
            location: rep.sanitized_filename.clone(),
            description: format!("Applied sanitization watermark ({label})"),
            risk_level: "low".to_string(),
            action_taken: "remedied".to_string(),
            instance_count: 1,
        });
    }
}

fn is_sbom_manifest_entry_name(name: &str) -> bool {
    let base = name
        .replace('\\', "/")
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        base.as_str(),
        "cargo.toml"
            | "cargo.lock"
            | "package.json"
            | "package-lock.json"
            | "yarn.lock"
            | "pnpm-lock.yaml"
            | "requirements.txt"
            | "pipfile.lock"
            | "poetry.lock"
            | "go.mod"
            | "go.sum"
            | "pom.xml"
            | "composer.json"
            | "composer.lock"
            | "metadata"
            | "pkg-info"
            | "manifest.mf"
            | "gemfile.lock"
    ) || base.ends_with(".pom")
        || base.ends_with(".csproj")
}

fn is_zip_like_archive(bytes: &[u8], file_type: &str, filename: &str) -> bool {
    if bytes.len() >= 4
        && (&bytes[..4] == b"PK\x03\x04"
            || &bytes[..4] == b"PK\x05\x06"
            || &bytes[..4] == b"PK\x07\x08")
    {
        return true;
    }
    let ft = file_type.to_ascii_lowercase();
    if ft.starts_with("archive/zip")
        || ft.starts_with("archive/jar")
        || ft.starts_with("java/jar")
        || ft.starts_with("android/apk")
    {
        return true;
    }
    let lower = filename.to_ascii_lowercase();
    lower.ends_with(".zip")
        || lower.ends_with(".jar")
        || lower.ends_with(".war")
        || lower.ends_with(".ear")
        || lower.ends_with(".whl")
        || lower.ends_with(".apk")
}

fn is_gzip_like_archive(bytes: &[u8], file_type: &str, filename: &str) -> bool {
    if bytes.len() >= 2 && bytes[0] == 0x1F && bytes[1] == 0x8B {
        return true;
    }
    let ft = file_type.to_ascii_lowercase();
    let lower = filename.to_ascii_lowercase();
    ft.contains("gzip") || lower.ends_with(".tar.gz") || lower.ends_with(".tgz")
}

fn is_tar_like_archive(bytes: &[u8], file_type: &str, filename: &str) -> bool {
    (bytes.len() >= 265 && &bytes[257..262] == b"ustar")
        || file_type.to_ascii_lowercase().contains("tar")
        || filename.to_ascii_lowercase().ends_with(".tar")
}

/// Inspect archive headers/limits matching `gantry_services::sbom_vuln` extraction bounds so
/// malformed, encrypted, truncated, or over-limit archives fail closed when CVE blocking is active
/// (`X-5793d51592`).
fn inspect_sbom_archive_integrity(bytes: &[u8], file_type: &str, filename: &str) -> Option<String> {
    if is_zip_like_archive(bytes, file_type, filename) {
        return inspect_zip_integrity(bytes);
    }
    if is_gzip_like_archive(bytes, file_type, filename) {
        return inspect_gzip_integrity(bytes);
    }
    if is_tar_like_archive(bytes, file_type, filename) {
        return inspect_tar_integrity(bytes);
    }
    let ft = file_type.to_ascii_lowercase();
    let lower = filename.to_ascii_lowercase();
    if ft.starts_with("archive/")
        || lower.ends_with(".rar")
        || lower.ends_with(".7z")
        || lower.ends_with(".xz")
        || lower.ends_with(".bz2")
        || lower.ends_with(".zst")
    {
        return Some(format!(
            "archive format '{file_type}' is not supported by SBOM vulnerability inspection"
        ));
    }
    None
}

fn inspect_zip_integrity(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 22 {
        return Some("ZIP archive is truncated (shorter than EOCD header)".to_string());
    }
    let search_start = bytes.len().saturating_sub(22 + 65_535);
    let mut eocd_pos = None;
    let mut pos = bytes.len() - 22;
    loop {
        if &bytes[pos..pos + 4] == b"PK\x05\x06" {
            let comment_len = u16::from_le_bytes([bytes[pos + 20], bytes[pos + 21]]) as usize;
            if pos + 22 + comment_len == bytes.len() {
                eocd_pos = Some(pos);
                break;
            }
        }
        if pos == search_start {
            break;
        }
        pos -= 1;
    }
    let Some(eocd) = eocd_pos else {
        return Some("ZIP archive is malformed or truncated (missing EOCD record)".to_string());
    };

    let total_entries = u16::from_le_bytes([bytes[eocd + 10], bytes[eocd + 11]]) as usize;
    let cd_size = u32::from_le_bytes([
        bytes[eocd + 12],
        bytes[eocd + 13],
        bytes[eocd + 14],
        bytes[eocd + 15],
    ]) as usize;
    let cd_offset = u32::from_le_bytes([
        bytes[eocd + 16],
        bytes[eocd + 17],
        bytes[eocd + 18],
        bytes[eocd + 19],
    ]) as usize;

    if total_entries == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF {
        return Some("ZIP64 archive exceeds SBOM inspection limits".to_string());
    }
    if total_entries > SBOM_MAX_ARCHIVE_ENTRIES {
        return Some(format!(
            "ZIP archive contains {total_entries} entries, exceeding SBOM limit of {SBOM_MAX_ARCHIVE_ENTRIES}"
        ));
    }
    let Some(cd_end) = cd_offset.checked_add(cd_size) else {
        return Some("ZIP central directory bounds overflow".to_string());
    };
    if cd_end > eocd {
        return Some("ZIP central directory is truncated or corrupt".to_string());
    }

    let mut cursor = cd_offset;
    let mut total_manifest_bytes: usize = 0;
    for _ in 0..total_entries {
        if cursor + 46 > cd_end || &bytes[cursor..cursor + 4] != b"PK\x01\x02" {
            return Some(
                "ZIP central directory entry header is malformed or truncated".to_string(),
            );
        }
        let flags = u16::from_le_bytes([bytes[cursor + 8], bytes[cursor + 9]]);
        if (flags & 0x0001) != 0 || (flags & 0x0040) != 0 {
            return Some(
                "ZIP archive contains encrypted entry that cannot be inspected for CVEs"
                    .to_string(),
            );
        }
        let uncomp_size = u32::from_le_bytes([
            bytes[cursor + 24],
            bytes[cursor + 25],
            bytes[cursor + 26],
            bytes[cursor + 27],
        ]) as usize;
        let name_len = u16::from_le_bytes([bytes[cursor + 28], bytes[cursor + 29]]) as usize;
        let extra_len = u16::from_le_bytes([bytes[cursor + 30], bytes[cursor + 31]]) as usize;
        let comment_len = u16::from_le_bytes([bytes[cursor + 32], bytes[cursor + 33]]) as usize;
        let local_offset = u32::from_le_bytes([
            bytes[cursor + 42],
            bytes[cursor + 43],
            bytes[cursor + 44],
            bytes[cursor + 45],
        ]) as usize;

        let name_start = cursor + 46;
        let Some(name_end) = name_start.checked_add(name_len) else {
            return Some("ZIP entry name length overflow".to_string());
        };
        let Some(next_cursor) = name_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
        else {
            return Some("ZIP central directory entry length overflow".to_string());
        };
        if next_cursor > cd_end {
            return Some("ZIP central directory entry is truncated".to_string());
        }
        if local_offset + 30 > eocd || &bytes[local_offset..local_offset + 4] != b"PK\x03\x04" {
            return Some("ZIP local file header is missing or corrupted".to_string());
        }

        let Ok(entry_name) = std::str::from_utf8(&bytes[name_start..name_end]) else {
            return Some("ZIP entry contains invalid UTF-8 filename".to_string());
        };
        if is_sbom_manifest_entry_name(entry_name) {
            if uncomp_size == 0xFFFF_FFFF || uncomp_size > SBOM_MAX_MANIFEST_ENTRY_BYTES {
                return Some(format!(
                    "ZIP manifest entry '{entry_name}' exceeds SBOM 2 MiB inspection cap"
                ));
            }
            total_manifest_bytes = total_manifest_bytes.saturating_add(uncomp_size);
            if total_manifest_bytes > SBOM_MAX_TOTAL_EXTRACTED_BYTES {
                return Some(
                    "ZIP archive manifest data exceeds SBOM 16 MiB extraction limit".to_string(),
                );
            }
        }
        cursor = next_cursor;
    }

    None
}

fn inspect_gzip_integrity(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 18 || bytes[0] != 0x1F || bytes[1] != 0x8B || bytes[2] != 0x08 {
        return Some("GZIP archive is malformed or truncated".to_string());
    }
    if (bytes[3] & 0xE0) != 0 {
        return Some("GZIP header has invalid reserved flag bits".to_string());
    }
    let isize_val = u32::from_le_bytes([
        bytes[bytes.len() - 4],
        bytes[bytes.len() - 3],
        bytes[bytes.len() - 2],
        bytes[bytes.len() - 1],
    ]) as usize;
    if isize_val > SBOM_MAX_TOTAL_EXTRACTED_BYTES || bytes.len() > SBOM_MAX_TOTAL_EXTRACTED_BYTES {
        return Some(format!(
            "GZIP stream exceeds SBOM 16 MiB decompression limit (declared ISIZE={isize_val})"
        ));
    }
    None
}

fn inspect_tar_integrity(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 512 {
        return Some("TAR archive is truncated (shorter than 512-byte header)".to_string());
    }
    let mut offset = 0usize;
    let mut entries = 0usize;
    let mut total_manifest_bytes = 0usize;

    while offset + 512 <= bytes.len() {
        let hdr = &bytes[offset..offset + 512];
        if hdr.iter().all(|&b| b == 0) {
            return None;
        }
        // Verify standard unsigned TAR header checksum
        let chksum_str = match std::str::from_utf8(&hdr[148..156]) {
            Ok(v) => v.trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace()),
            Err(_) => return Some("TAR header has non-UTF-8 checksum".to_string()),
        };
        let expected_chksum = match u32::from_str_radix(chksum_str, 8) {
            Ok(v) => v,
            Err(_) => return Some("TAR header has invalid octal checksum".to_string()),
        };
        let mut computed: u32 = 0;
        for (i, &b) in hdr.iter().enumerate() {
            computed += if (148..156).contains(&i) {
                b' ' as u32
            } else {
                b as u32
            };
        }
        if computed != expected_chksum {
            return Some("TAR header checksum mismatch (corrupted archive)".to_string());
        }

        entries += 1;
        if entries > SBOM_MAX_ARCHIVE_ENTRIES {
            return Some(format!(
                "TAR archive exceeds SBOM entry limit of {SBOM_MAX_ARCHIVE_ENTRIES}"
            ));
        }

        let size_field = &hdr[124..136];
        let entry_size: u64 = if (size_field[0] & 0x80) != 0 {
            // GNU base-256 size encoding
            let mut acc = 0u64;
            for &b in &size_field[4..12] {
                acc = (acc << 8) | (b as u64);
            }
            acc
        } else {
            let s = match std::str::from_utf8(size_field) {
                Ok(v) => v.trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace()),
                Err(_) => return Some("TAR entry has non-UTF-8 size field".to_string()),
            };
            if s.is_empty() {
                0
            } else {
                match u64::from_str_radix(s, 8) {
                    Ok(v) => v,
                    Err(_) => return Some("TAR entry has invalid octal size field".to_string()),
                }
            }
        };

        let name_raw = hdr[0..100].split(|&b| b == 0).next().unwrap_or(&[]);
        let entry_name = String::from_utf8_lossy(name_raw);
        let data_start = offset + 512;
        let Ok(size_usize) = usize::try_from(entry_size) else {
            return Some("TAR entry size overflows addressable range".to_string());
        };
        let Some(data_end) = data_start.checked_add(size_usize) else {
            return Some("TAR entry bounds overflow".to_string());
        };
        if data_end > bytes.len() {
            return Some("TAR archive is truncated mid-entry".to_string());
        }

        if is_sbom_manifest_entry_name(&entry_name) {
            if size_usize > SBOM_MAX_MANIFEST_ENTRY_BYTES {
                return Some(format!(
                    "TAR manifest entry '{entry_name}' exceeds SBOM 2 MiB inspection cap"
                ));
            }
            total_manifest_bytes = total_manifest_bytes.saturating_add(size_usize);
            if total_manifest_bytes > SBOM_MAX_TOTAL_EXTRACTED_BYTES {
                return Some(
                    "TAR archive manifest data exceeds SBOM 16 MiB extraction limit".to_string(),
                );
            }
        }

        let padded = (size_usize + 511) & !511;
        offset = match data_start.checked_add(padded) {
            Some(next) => next,
            None => return Some("TAR archive offset overflow".to_string()),
        };
    }

    if offset < bytes.len() {
        return Some("TAR archive has trailing truncated block".to_string());
    }
    None
}

fn escalate_action(current: GatekeeperAction, next: GatekeeperAction) -> GatekeeperAction {
    fn rank(a: GatekeeperAction) -> u8 {
        match a {
            GatekeeperAction::Allow => 0,
            GatekeeperAction::Sanitize => 1,
            GatekeeperAction::Quarantine => 2,
            GatekeeperAction::Block => 3,
        }
    }
    if rank(next) > rank(current) {
        next
    } else {
        current
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gantry_services::dlp::{DlpCategory, DlpCustomRule, DlpSeverity};

    #[test]
    fn dlp_redact_mode_fails_closed_on_unredactable_binary() {
        let mut profile = GatekeeperProfile::preset_zero_trust();
        profile.cdr_enabled = false;
        profile.cve_gate = CveSeverityGate::None;
        profile.verify_true_type = false;

        // Binary payload with embedded AWS key (not inline-redactable)
        let mut payload = vec![0x00u8, 0x01, 0x02, 0x7f, 0x80, 0x81];
        payload.extend_from_slice(b"AKIAIOSFODNN7EXAMPLE");
        payload.extend_from_slice(&[0x00, 0xff, 0xfe]);

        let out = evaluate_gatekeeper(
            &payload,
            "blob.bin",
            0,
            "TLP:CLEAR",
            &profile,
            &CdrPolicy::preset_default(),
            &DlpPolicy::preset_redact(),
        );
        assert!(
            !out.decision.allowed,
            "DLP Redact must fail closed on unredactable binary"
        );
        assert!(out.output_bytes.is_none());
        assert!(matches!(
            out.decision.final_action,
            GatekeeperAction::Block | GatekeeperAction::Quarantine
        ));
    }

    #[test]
    fn a_file_held_for_its_score_alone_has_a_cleaned_copy() {
        let page = b"<html><body><p>Plan</p><script>alert(1)</script></body></html>";
        let evaluate = |action, file: &[u8]| {
            let mut profile = GatekeeperProfile::preset_default();
            profile.on_threat_action = action;
            profile.dlp_mode = DlpGateMode::Block;
            evaluate_gatekeeper(
                file,
                "plan.html",
                profile.max_threat_score,
                "TLP:CLEAR",
                &profile,
                &CdrPolicy::preset_default(),
                &DlpPolicy::preset_default(),
            )
        };
        let held = evaluate(GatekeeperAction::Quarantine, page);
        assert!(!held.decision.allowed && held.output_bytes.is_none());
        let copy = String::from_utf8(held.held_bytes.clone().unwrap()).unwrap();
        assert!(copy.contains("Plan") && !copy.contains("alert"), "{copy}");
        assert_eq!(held.cleaned_bytes(), Some(copy.as_bytes()));

        // Not if the profile blocks it, nor if something else holds it as well.
        let blocked = evaluate(GatekeeperAction::Block, page);
        assert!(blocked.cleaned_bytes().is_none());
        let card = b"<p>4111 1111 1111 1111</p><script>alert(1)</script>";
        let twice = evaluate(GatekeeperAction::Quarantine, card);
        assert_eq!(twice.decision.blocked_reasons.len(), 2);
        assert!(twice.cleaned_bytes().is_none());
    }

    #[test]
    fn deep_cdr_unsupported_format_fails_closed_and_clears_output() {
        let mut profile = GatekeeperProfile::preset_zero_trust();
        profile.dlp_mode = DlpGateMode::Off;
        profile.cve_gate = CveSeverityGate::None;
        profile.verify_true_type = false;

        let payload = b"\x00\x01\x02\x03unsupported-binary-payload".to_vec();
        let out = evaluate_gatekeeper(
            &payload,
            "payload.bin",
            0,
            "TLP:CLEAR",
            &profile,
            &CdrPolicy::preset_default(),
            &DlpPolicy::preset_default(),
        );
        assert!(
            !out.decision.allowed,
            "CdrOutcome::Unsupported must fail closed when cdr_enabled=true"
        );
        assert!(out.output_bytes.is_none());
        let cdr_stage = out
            .decision
            .stages
            .iter()
            .find(|s| s.stage == "deep_cdr")
            .expect("deep_cdr stage");
        assert_eq!(cdr_stage.status, "unsupported");
    }

    #[test]
    fn vuln_sbom_fails_closed_on_malformed_and_oversized_archives() {
        let mut profile = GatekeeperProfile::preset_zero_trust();
        profile.dlp_mode = DlpGateMode::Off;
        profile.cdr_enabled = false;
        profile.verify_true_type = false;
        profile.cve_gate = CveSeverityGate::High;

        // Truncated/corrupted ZIP header
        let malformed_zip = b"PK\x03\x04not-a-valid-zip-archive";
        let out = evaluate_gatekeeper(
            malformed_zip,
            "broken.zip",
            0,
            "TLP:CLEAR",
            &profile,
            &CdrPolicy::preset_default(),
            &DlpPolicy::preset_default(),
        );
        assert!(!out.decision.allowed);
        assert!(out.output_bytes.is_none());
        let sbom_stage = out
            .decision
            .stages
            .iter()
            .find(|s| s.stage == "vuln_sbom")
            .expect("vuln_sbom stage");
        assert_ne!(sbom_stage.status, "pass");
    }

    #[tokio::test]
    async fn evaluate_gatekeeper_with_cdr_fails_closed_on_runner_error() {
        let mut profile = GatekeeperProfile::preset_zero_trust();
        profile.dlp_mode = DlpGateMode::Off;
        profile.cve_gate = CveSeverityGate::None;
        profile.verify_true_type = false;

        let out = evaluate_gatekeeper_with_cdr(
            b"col1,col2\n1,2\n",
            "report.csv",
            0,
            "TLP:CLEAR",
            &profile,
            &CdrPolicy::preset_default(),
            &DlpPolicy::preset_default(),
            |_bytes, _ft, _name, _pol| async { Err(anyhow::anyhow!("sandbox worker OOM killed")) },
        )
        .await;
        assert!(!out.decision.allowed);
        assert!(out.output_bytes.is_none());
        let cdr_stage = out
            .decision
            .stages
            .iter()
            .find(|s| s.stage == "deep_cdr")
            .expect("deep_cdr stage");
        assert_eq!(cdr_stage.status, "error");
    }

    /// Only that mode does what the policy says. The others report, redact, or block everything.
    #[test]
    fn a_dlp_policy_counts_as_it_was_written_if_the_profile_says_so() {
        let cdr = CdrPolicy::preset_default();
        let mut dlp = DlpPolicy::preset_default();
        dlp.pii_action = DlpAction::Redact;
        dlp.custom_rules = vec![DlpCustomRule {
            id: "D".to_string(),
            name: "Docket".to_string(),
            pattern: "CAB-[0-9]+".to_string(),
            category: DlpCategory::Custom,
            severity: DlpSeverity::High,
            action: DlpAction::Block,
        }];
        let check = |text: &str, mode: DlpGateMode| {
            let mut profile = GatekeeperProfile::preset_default();
            profile.dlp_mode = mode;
            profile.cdr_enabled = false;
            let eval = evaluate_gatekeeper(
                text.as_bytes(),
                "a.txt",
                0,
                "TLP:CLEAR",
                &profile,
                &cdr,
                &dlp,
            );
            let text = eval.output_bytes.map(|b| String::from_utf8(b).unwrap());
            (eval.decision.allowed, text)
        };
        assert!(!check("See CAB-1", DlpGateMode::Policy).0);
        assert!(check("See CAB-1", DlpGateMode::Detect).0);
        let (is_allowed, text) = check("Ask jo@agency.test", DlpGateMode::Policy);
        assert!(is_allowed);
        assert!(text.unwrap().contains("[REDACTED]"));
        // The policy only reports this, and the profile has no say in it.
        let key = "AKIAIOSFODNN7EXAMPLE";
        let (is_allowed, text) = check(key, DlpGateMode::Policy);
        assert!(is_allowed && text.is_none_or(|t| t.contains(key)));
        assert!(!check(key, DlpGateMode::Block).0);
    }
}
