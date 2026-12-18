use chrono::Utc;
use gantry_identify::identify_bytes_with_name;
use gantry_models::{
    CdrAnalysisReport, CdrOutcome, CdrPolicy, CdrReportItem, CveSeverityGate, DlpGateMode,
    EncryptedArchiveAction, GatekeeperAction, GatekeeperDecision, GatekeeperProfile,
    GatekeeperStageOutcome, ProcessingResultCode,
};
use gantry_services::cdr::{apply_image_watermark, apply_pdf_watermark, protect_bytes};
use gantry_services::dlp::{redact_bytes_dlp, scan_bytes_dlp, DlpAction, DlpPolicy, DlpReport};
use gantry_services::sbom_vuln::{assess_bytes_sbom_vuln, OfflineVulnDb, SbomVulnReport};
use gantry_services::threat_feeds::check_true_file_type;

/// Complete output of evaluating an artifact through a unified Gatekeeper Workflow Profile.
#[derive(Debug, Clone)]
pub struct GatekeeperEvalOutput {
    pub decision: GatekeeperDecision,
    pub output_bytes: Option<Vec<u8>>,
    pub dlp_report: Option<DlpReport>,
    pub cdr_report: Option<CdrAnalysisReport>,
    pub sbom_report: Option<SbomVulnReport>,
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
    let ident = identify_bytes_with_name(bytes, Some(filename));
    let true_type = check_true_file_type(filename, &ident.file_type);

    let mut stages = Vec::new();
    let mut blocked_reasons = Vec::new();
    let mut final_action = GatekeeperAction::Allow;
    let mut working_bytes: Option<Vec<u8>> = Some(bytes.to_vec());
    let mut sanitized = false;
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

    if profile.dlp_mode != DlpGateMode::Off {
        let mut effective_dlp = dlp_policy.clone();
        match profile.dlp_mode {
            DlpGateMode::Off => {}
            DlpGateMode::Detect => {
                if effective_dlp.secrets_action == DlpAction::Block {
                    effective_dlp.secrets_action = DlpAction::Detect;
                }
                if effective_dlp.financial_action == DlpAction::Block {
                    effective_dlp.financial_action = DlpAction::Detect;
                }
                if effective_dlp.gov_id_action == DlpAction::Block {
                    effective_dlp.gov_id_action = DlpAction::Detect;
                }
            }
            DlpGateMode::Redact => {
                if effective_dlp.secrets_action != DlpAction::Allow {
                    effective_dlp.secrets_action = DlpAction::Redact;
                }
                if effective_dlp.financial_action != DlpAction::Allow {
                    effective_dlp.financial_action = DlpAction::Redact;
                }
                if effective_dlp.gov_id_action != DlpAction::Allow {
                    effective_dlp.gov_id_action = DlpAction::Redact;
                }
            }
            DlpGateMode::Block => {
                if effective_dlp.secrets_action != DlpAction::Allow {
                    effective_dlp.secrets_action = DlpAction::Block;
                }
                if effective_dlp.financial_action != DlpAction::Allow {
                    effective_dlp.financial_action = DlpAction::Block;
                }
                if effective_dlp.gov_id_action != DlpAction::Allow {
                    effective_dlp.gov_id_action = DlpAction::Block;
                }
            }
        }

        let input_ref = working_bytes.as_deref().unwrap_or(bytes);
        let (rep, maybe_redacted) = if profile.dlp_mode == DlpGateMode::Detect {
            let r = scan_bytes_dlp(input_ref, &ident.file_type, filename, &effective_dlp);
            (r, working_bytes.clone())
        } else {
            redact_bytes_dlp(input_ref, &ident.file_type, filename, &effective_dlp)
        };

        dlp_matches = rep.total_matches;
        if rep.blocked {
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
        } else if rep.redacted {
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
    } else {
        stages.push(GatekeeperStageOutcome {
            stage: "proactive_dlp".to_string(),
            status: "skipped".to_string(),
            detail: "Disabled by profile".to_string(),
        });
    }

    // ------------------------------------------------------------------------
    // Stage 4: Deep CDR + Optional Provenance Watermark
    // ------------------------------------------------------------------------
    let mut cdr_report: Option<CdrAnalysisReport> = None;
    if profile.cdr_enabled {
        let input_ref = working_bytes.as_deref().unwrap_or(bytes);
        let (mut rep, mut maybe_clean) =
            protect_bytes(input_ref, &ident.file_type, filename, cdr_policy);

        // Enforce encrypted archive / password-protected document policy
        let is_encrypted = rep.result_code == ProcessingResultCode::EncryptedArchive.code()
            || rep.result_code == ProcessingResultCode::PasswordProtectedDocument.code();
        if is_encrypted {
            match profile.encrypted_archive_action {
                EncryptedArchiveAction::Allow => {}
                EncryptedArchiveAction::Quarantine => {
                    let reason =
                        "Encrypted archive or password-protected document quarantined".to_string();
                    blocked_reasons.push(reason.clone());
                    final_action = escalate_action(final_action, GatekeeperAction::Quarantine);
                    working_bytes = None;
                    maybe_clean = None;
                }
                EncryptedArchiveAction::Block => {
                    let reason =
                        "Encrypted archive or password-protected document blocked".to_string();
                    blocked_reasons.push(reason.clone());
                    final_action = escalate_action(final_action, GatekeeperAction::Block);
                    working_bytes = None;
                    maybe_clean = None;
                }
            }
        }

        if rep.outcome == CdrOutcome::Disallowed {
            let reason = format!(
                "Deep CDR disallowed file ({} issue(s), result code {})",
                rep.issue_items.len(),
                rep.result_code
            );
            blocked_reasons.push(reason.clone());
            final_action = escalate_action(final_action, GatekeeperAction::Block);
            working_bytes = None;
            stages.push(GatekeeperStageOutcome {
                stage: "deep_cdr".to_string(),
                status: "blocked".to_string(),
                detail: reason,
            });
        } else {
            if let Some(mut clean_bytes) = maybe_clean {
                // Apply optional provenance watermark on PDF or raster images
                if profile.cdr_watermark {
                    let label = format!(
                        "GANTRY CDR [{}] {} {}",
                        profile.name,
                        classification,
                        Utc::now().format("%Y-%m-%d")
                    );
                    let watermarked = if rep.mime == "application/pdf" {
                        apply_pdf_watermark(&clean_bytes, &label).ok()
                    } else if rep.mime.starts_with("image/") && rep.mime != "image/svg+xml" {
                        apply_image_watermark(&clean_bytes, &rep.mime, &label).ok()
                    } else {
                        None
                    };
                    if let Some(wm_bytes) = watermarked {
                        clean_bytes = wm_bytes;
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
                if working_bytes.is_some() {
                    working_bytes = Some(clean_bytes);
                }
            }

            if rep.outcome == CdrOutcome::Sanitised {
                sanitized = true;
                final_action = escalate_action(final_action, GatekeeperAction::Sanitize);
                stages.push(GatekeeperStageOutcome {
                    stage: "deep_cdr".to_string(),
                    status: "sanitized".to_string(),
                    detail: format!(
                        "Engine '{}' sanitised {} item(s)",
                        rep.engine,
                        rep.sanitisation_items.len()
                    ),
                });
            } else {
                stages.push(GatekeeperStageOutcome {
                    stage: "deep_cdr".to_string(),
                    status: "pass".to_string(),
                    detail: format!("Engine '{}' reported {:?}", rep.engine, rep.outcome),
                });
            }
        }
        cdr_report = Some(rep);
    } else {
        stages.push(GatekeeperStageOutcome {
            stage: "deep_cdr".to_string(),
            status: "skipped".to_string(),
            detail: "Disabled by profile".to_string(),
        });
    }

    // ------------------------------------------------------------------------
    // Stage 5: File-Based Vulnerability Assessment & CycloneDX SBOM Gate
    // ------------------------------------------------------------------------
    let extra_db = OfflineVulnDb::load_from_env_bundle();
    let sbom_rep = assess_bytes_sbom_vuln(
        bytes,
        &ident.file_type,
        filename,
        &ident.sha256,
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
        if !blocking_cves.is_empty() {
            let reason = format!(
                "SBOM vulnerability gate ({}) blocked {} CVE(s): {}",
                profile.cve_gate.as_str(),
                blocking_cves.len(),
                blocking_cves.join(", ")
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
                stage: "vuln_sbom".to_string(),
                status: "blocked".to_string(),
                detail: reason,
            });
        } else {
            stages.push(GatekeeperStageOutcome {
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
        stages.push(GatekeeperStageOutcome {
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
        final_action,
        GatekeeperAction::Allow | GatekeeperAction::Sanitize
    );

    let decision = GatekeeperDecision {
        profile_name: profile.name.clone(),
        final_action,
        allowed,
        sanitized,
        redacted,
        blocked_reasons,
        true_type,
        threat_score,
        dlp_matches,
        cve_count,
        stages,
    };

    GatekeeperEvalOutput {
        decision,
        output_bytes: if allowed { working_bytes } else { None },
        dlp_report,
        cdr_report,
        sbom_report: Some(sbom_rep),
    }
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
