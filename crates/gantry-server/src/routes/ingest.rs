use std::collections::BTreeMap;

use axum::extract::{Request, State};
use base64::Engine as _;
use gantry_core::gatekeeper::evaluate_gatekeeper_with_cdr;
use gantry_core::{IngressOptions, PersistMode, ReleaseScan, StrelkaScanEvent};
use gantry_models::{CdrAnalysisReport, CdrOutcome, GatekeeperDecision};
use gantry_services::cdr::{CdrReport, DisarmedElement};
use serde::{Deserialize, Serialize};

use crate::auth::AuthUser;
use crate::error::{ApiError, ApiResult};
use crate::policies;
use crate::request::{OtherBody, Upload};
use crate::response::{ok, ApiJson};
use crate::state::AppState;

const DEFAULT_INGEST_TIMEOUT_SECS: u64 = 30;
pub(crate) const MAX_INGEST_TIMEOUT_SECS: u64 = 300;
const MAX_INGEST_METADATA_ENTRIES: usize = 256;
const MAX_INGEST_METADATA_VALUE_BYTES: usize = 4 * 1024;

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum ScalarMetadataValue {
    String(String),
    Int(i64),
    Uint(u64),
    Float(f64),
    Bool(bool),
}

impl ScalarMetadataValue {
    fn into_string(self) -> String {
        match self {
            Self::String(s) => s,
            Self::Int(n) => n.to_string(),
            Self::Uint(n) => n.to_string(),
            Self::Float(n) => n.to_string(),
            Self::Bool(b) => b.to_string(),
        }
    }
}

fn checked_metadata(
    given: BTreeMap<String, ScalarMetadataValue>,
) -> ApiResult<BTreeMap<String, String>> {
    if given.len() > MAX_INGEST_METADATA_ENTRIES {
        return Err(ApiError::BadRequest(format!(
            "`metadata` has more than {MAX_INGEST_METADATA_ENTRIES} entries."
        )));
    }
    let metadata: BTreeMap<_, _> = given
        .into_iter()
        .map(|(key, value)| (key, value.into_string()))
        .collect();
    if metadata
        .iter()
        .any(|(key, value)| key.len() > 256 || value.len() > MAX_INGEST_METADATA_VALUE_BYTES)
    {
        return Err(ApiError::BadRequest(format!(
            "`metadata` has a name over 256 bytes, or a value over {MAX_INGEST_METADATA_VALUE_BYTES}."
        )));
    }
    Ok(metadata)
}

fn cdr_report_from_analysis(
    analysis: CdrAnalysisReport,
    sanitized_opt: Option<Vec<u8>>,
) -> CdrReport {
    let mut disarmed_items = Vec::with_capacity(
        analysis.sanitisation_items.len()
            + analysis.remedy_items.len()
            + analysis.issue_items.len(),
    );
    for item in analysis
        .sanitisation_items
        .iter()
        .chain(analysis.remedy_items.iter())
        .chain(analysis.issue_items.iter())
    {
        disarmed_items.push(DisarmedElement {
            code: item.code.clone(),
            location: item.location.clone(),
            description: item.description.clone(),
            severity: item.risk_level.clone(),
        });
    }

    let is_disallowed = analysis.outcome == CdrOutcome::Disallowed;
    let is_supported = analysis.outcome != CdrOutcome::Unsupported;
    let sanitized_bytes = if is_disallowed || !is_supported {
        Vec::new()
    } else {
        sanitized_opt.unwrap_or_default()
    };
    let sanitized_size = sanitized_bytes.len();

    CdrReport {
        supported: is_supported,
        modified: analysis.outcome == CdrOutcome::Sanitised,
        disallowed: is_disallowed,
        engine: analysis.engine,
        sanitized_filename: analysis.sanitized_filename,
        mime: analysis.mime,
        original_size: analysis.original_size,
        sanitized_size,
        disarmed_items,
        sanitized_bytes,
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct IngestSettings {
    source: Option<String>,
    persist: Option<String>,
    cdr: Option<bool>,
    #[serde(alias = "timeout")]
    timeout_secs: Option<u64>,
    classification: Option<String>,
    profile: Option<String>,
    metadata: BTreeMap<String, ScalarMetadataValue>,
}

#[derive(Debug, Serialize)]
pub struct IngestResponse {
    #[serde(flatten)]
    pub event: StrelkaScanEvent,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cdr: Option<CdrReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sanitized_base64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gatekeeper: Option<GatekeeperDecision>,
}

fn parse_persist_mode(raw: &str) -> ApiResult<PersistMode> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "always" => Ok(PersistMode::Always),
        "malicious_only" | "malicious" => Ok(PersistMode::MaliciousOnly),
        "never" => Ok(PersistMode::Never),
        other => Err(ApiError::BadRequest(format!(
            "Invalid persist mode '{other}'; expected 'malicious_only', 'always', or 'never'"
        ))),
    }
}

/// `POST /api/v4/ingest`: scan a file and answer with the result.
///
/// The file can be the part `bin` or `file` of a form, `content` or `content_base64` in JSON, or the
/// whole body. The settings can be in the form, the JSON, or the address.
pub async fn ingest(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    req: Request,
) -> ApiResult<ApiJson<IngestResponse>> {
    let (settings, file) = Upload::<IngestSettings>::read(req, &state, OtherBody::JsonOrFile)
        .await?
        .one_file()?;
    let bytes = file.bytes;

    let persist = match settings.persist.as_deref() {
        Some(raw) => parse_persist_mode(raw)?,
        None => PersistMode::MaliciousOnly,
    };

    let normalized_classification =
        state.declared_classification(&user, settings.classification.as_deref())?;

    let final_filename = file.name.unwrap_or_else(|| "ingest.bin".to_string());
    let final_timeout = settings
        .timeout_secs
        .unwrap_or(DEFAULT_INGEST_TIMEOUT_SECS)
        .clamp(1, MAX_INGEST_TIMEOUT_SECS);
    let run_cdr = settings.cdr.unwrap_or(false);
    let post_bytes = if run_cdr || settings.profile.is_some() {
        Some(bytes.clone())
    } else {
        None
    };

    let opts = IngressOptions {
        filename: final_filename,
        source: settings.source,
        classification: Some(normalized_classification.clone()),
        persist,
        timeout_secs: final_timeout,
        metadata: checked_metadata(settings.metadata)?,
        ..Default::default()
    };

    // Before the scan, so that a misspelt name does not cost one.
    let profile = match settings.profile {
        Some(name) => {
            let profile = policies::gatekeeper_profile(state.db(), &name)?;
            let cdr_policy = policies::cdr_policy(state.db(), &profile.cdr_policy_name)?;
            let dlp_policy = policies::dlp_policy(state.db(), &profile.dlp_policy_name)?;
            Some((profile, cdr_policy, dlp_policy))
        }
        None => None,
    };

    let event = state
        .engine
        .scan_ingress_for_user(bytes, opts, &user.username, Some(&user.classification))
        .await?;

    // Callers forward the sanitized copy, so it is withheld unless the scan finished.
    let scan = ReleaseScan::from_event(&event);
    let (cdr, sanitized_base64, gatekeeper) =
        if let Some((profile, cdr_policy, dlp_policy)) = profile {
            // When a Gatekeeper profile is specified, it strictly governs CDR/DLP/sanitized output
            // so standalone `cdr=true` can never override or leak blocked/unredacted bytes (F-929ba0c5f9).
            let gk_bytes = post_bytes.unwrap_or_default();
            let fname = event.file.name.clone();
            let score = event.scan.score;
            let cls = normalized_classification;
            let sandbox = state.cdr_sandbox;
            let mut eval = evaluate_gatekeeper_with_cdr(
                &gk_bytes,
                &fname,
                score,
                &cls,
                &profile,
                &cdr_policy,
                &dlp_policy,
                move |b, ft, fnm, pol| async move {
                    crate::cdr_sandbox::protect_bytes_with_isolation(b, ft, fnm, pol, sandbox).await
                },
            )
            .await;
            scan.enforce(&mut eval.decision);

            let sanitized_b64 = if eval.decision.allowed {
                eval.output_bytes
                    .as_ref()
                    .map(|b| base64::engine::general_purpose::STANDARD.encode(b))
            } else {
                None
            };
            let cdr_rep = if run_cdr {
                eval.cdr_report
                    .map(|analysis| cdr_report_from_analysis(analysis, None))
            } else {
                None
            };
            (cdr_rep, sanitized_b64, Some(eval.decision))
        } else if run_cdr {
            if let Some(raw_bytes) = post_bytes {
                let default_policy = policies::cdr_policy(state.db(), "default")?;
                let ftype = event.file.file_type.clone();
                let fname = event.file.name.clone();
                let (analysis, sanitized_opt) = crate::cdr_sandbox::protect_bytes_with_isolation(
                    raw_bytes,
                    ftype,
                    fname,
                    default_policy,
                    state.cdr_sandbox,
                )
                .await
                .map_err(|e| ApiError::Internal(format!("CDR sanitization task failed: {e}")))?;
                let report = cdr_report_from_analysis(analysis, sanitized_opt);
                // Fail closed on Disallowed or Unsupported: never return raw unsanitized bytes (X-a7271c4ff6).
                let encoded = if !report.supported
                    || report.disallowed
                    || report.sanitized_bytes.is_empty()
                    || scan.hold_reason.is_some()
                {
                    None
                } else {
                    Some(base64::engine::general_purpose::STANDARD.encode(&report.sanitized_bytes))
                };
                (Some(report), encoded, None)
            } else {
                (None, None, None)
            }
        } else {
            (None, None, None)
        };

    ok(IngestResponse {
        event,
        cdr,
        sanitized_base64,
        gatekeeper,
    })
}
