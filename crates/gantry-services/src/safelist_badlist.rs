use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use gantry_markings::ClassificationEngine;
use gantry_models::{ServiceParamType, ServiceSpec, ServiceStage};

use crate::sdk::{
    heuristic_def, param_def, section_heuristic, service_spec, GantryService, ListMatch,
    ResultBuilder, ScanEngineAvailability, SectionBuilder, ServiceOutput, ServiceRequest,
};

const SERVICE_NAME: &str = "SafelistBadlist";
const SERVICE_VERSION: &str = "0.1.0";

/// Filter-stage service checking file hashes (SHA-256, SHA-1, MD5) and filename tags
/// against Gantry's badlist and safelist repositories.
#[derive(Debug, Default, Clone)]
pub struct SafelistBadlistService {
    markings: Option<Arc<ClassificationEngine>>,
}

impl SafelistBadlistService {
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct a `SafelistBadlistService` with an explicit [`ClassificationEngine`] for
    /// clearance filtering and effective section classification elevation.
    pub fn with_markings(markings: Arc<ClassificationEngine>) -> Self {
        Self {
            markings: Some(markings),
        }
    }
}

fn default_classification_engines() -> (&'static ClassificationEngine, &'static ClassificationEngine)
{
    static TLP_ENGINE: OnceLock<ClassificationEngine> = OnceLock::new();
    static PSPF_ENGINE: OnceLock<ClassificationEngine> = OnceLock::new();
    let tlp = TLP_ENGINE.get_or_init(ClassificationEngine::default);
    let pspf = PSPF_ENGINE.get_or_init(|| {
        ClassificationEngine::new(gantry_markings::au_pspf_ism_config())
            .expect("built-in AU PSPF/ISM config must be valid")
    });
    let is_pspf = std::env::var("GANTRY_CLASSIFICATION_PRESET")
        .ok()
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "au_pspf_ism" | "au-pspf-ism" | "pspf" | "ism" | "au"
            )
        })
        .unwrap_or(false);
    if is_pspf {
        (pspf, tlp)
    } else {
        (tlp, pspf)
    }
}

fn filter_match_for_submission(
    m: ListMatch,
    submission_c12n: &str,
    custom_engine: Option<&ClassificationEngine>,
) -> Option<ListMatch> {
    if submission_c12n.trim().is_empty() {
        return None;
    }
    if let Some(engine) = custom_engine {
        return m.filtered_for_clearance(submission_c12n, engine);
    }
    let (primary, fallback) = default_classification_engines();
    if primary.is_valid(submission_c12n) {
        m.filtered_for_clearance(submission_c12n, primary)
    } else if fallback.is_valid(submission_c12n) {
        m.filtered_for_clearance(submission_c12n, fallback)
    } else {
        None
    }
}

#[async_trait]
impl GantryService for SafelistBadlistService {
    fn spec(&self) -> ServiceSpec {
        service_spec(
            SERVICE_NAME,
            SERVICE_VERSION,
            "Checks file hashes against the known badlist (+1000) and safelist (-1000, drops file unless deep_scan is enabled).",
            "Filtering",
            ServiceStage::Filter,
            ".*",
            Some("empty|metadata/.*"),
            15,
            true,
            vec![param_def(
                "drop_safelisted",
                ServiceParamType::Bool,
                serde_json::json!(true),
            )],
            vec![
                heuristic_def(
                    SERVICE_NAME,
                    "SB-1",
                    "Known Badlisted File",
                    "File SHA-256, SHA-1, or MD5 hash matched an enabled badlist entry.",
                    "*",
                    1000,
                    Some(1000),
                    &[],
                ),
                heuristic_def(
                    SERVICE_NAME,
                    "SB-2",
                    "Known Safelisted File",
                    "File SHA-256, SHA-1, or MD5 hash matched an enabled safelist entry.",
                    "*",
                    -1000,
                    None,
                    &[],
                ),
            ],
        )
    }

    fn scan_engine(
        &self,
        _classification: &str,
        _settings: &BTreeMap<String, serde_json::Value>,
    ) -> Option<ScanEngineAvailability> {
        Some(ScanEngineAvailability::Ready)
    }

    async fn execute(&self, req: &ServiceRequest) -> anyhow::Result<ServiceOutput> {
        let mut out = ResultBuilder::new();
        let sha256 = if !req.file_info.sha256.is_empty() {
            req.file_info.sha256.as_str()
        } else {
            req.sha256.as_str()
        };
        let sha1 = req.file_info.sha1.as_str();
        let md5 = req.file_info.md5.as_str();
        let submission_c12n = req.classification();
        let engine_ref = self.markings.as_deref();

        // Evaluate BOTH hash and filename badlist matches BEFORE safelist lookup so badlist
        // always takes precedence over safelist and suppresses SB-2 (-1000) / drop_file.
        // Filter every match and per-source provenance entry against the submission's clearance.
        let bad_hash_match = req
            .lists
            .check_badlist_hash(sha256, sha1, md5)
            .await?
            .and_then(|m| filter_match_for_submission(m, submission_c12n, engine_ref));

        let bad_tag_match = if !req.file_name.is_empty() {
            req.lists
                .check_badlist_tag("file.name.extracted", &req.file_name)
                .await?
                .and_then(|m| filter_match_for_submission(m, submission_c12n, engine_ref))
        } else {
            None
        };

        let is_badlisted = bad_hash_match.is_some() || bad_tag_match.is_some();

        if let Some(m) = bad_hash_match {
            let sources = m.source_names();
            let reasons = m.reasons();
            let kv = serde_json::json!({
                "match_type": "badlist_hash",
                "entry_id": m.id,
                "matched_value": m.matched_value,
                "classification": m.classification,
                "sources": sources,
                "reasons": reasons,
                "action": "flagged",
            });
            let mut sigs = BTreeMap::new();
            sigs.insert(format!("badlist.{}", m.id), 1);

            let mut sec = SectionBuilder::new("Known Badlisted File Detected")
                .key_value(&kv)
                .classification(m.classification.clone())
                .heuristic(section_heuristic(
                    "SB-1",
                    "Known Badlisted File",
                    1000,
                    &[],
                    sigs,
                    "File hash matched an enabled badlist entry.",
                ))
                .tag("file.behavior", "known_malicious")
                .tag("file.rule.badlist", m.id.clone());

            for src in sources {
                sec = sec.tag("attribution.campaign", src);
            }
            out.add_section(sec);
        }

        if let Some(m) = bad_tag_match {
            let sources = m.source_names();
            let reasons = m.reasons();
            let kv = serde_json::json!({
                "match_type": "badlist_tag",
                "tag_type": "file.name.extracted",
                "matched_value": req.file_name,
                "entry_id": m.id,
                "classification": m.classification,
                "sources": sources,
                "reasons": reasons,
            });
            let mut sigs = BTreeMap::new();
            sigs.insert(format!("badlist.tag.{}", m.id), 1);
            out.add_section(
                SectionBuilder::new("Filename Matched Badlist Tag")
                    .key_value(&kv)
                    .classification(m.classification.clone())
                    .heuristic(section_heuristic(
                        "SB-1",
                        "Known Badlisted File",
                        1000,
                        &[],
                        sigs,
                        "Filename matched a badlisted tag entry.",
                    ))
                    .tag("file.name.anomaly", req.file_name.clone()),
            );
        }

        // Only evaluate safelist when NO badlist match (hash or filename tag) is present,
        // preventing a safelist entry from cancelling a badlist +1000 verdict or dropping a bad file.
        if !is_badlisted {
            if let Some(m) = req
                .lists
                .check_safelist_hash(sha256, sha1, md5)
                .await?
                .and_then(|m| filter_match_for_submission(m, submission_c12n, engine_ref))
            {
                let allow_drop = req.param_bool("drop_safelisted", true);
                let should_drop = !req.deep_scan && allow_drop;
                let sources = m.source_names();
                let reasons = m.reasons();
                let kv = serde_json::json!({
                    "match_type": "safelist_hash",
                    "entry_id": m.id,
                    "matched_value": m.matched_value,
                    "classification": m.classification,
                    "sources": sources,
                    "reasons": reasons,
                    "action": if should_drop { "dropped" } else if req.deep_scan { "kept (deep_scan)" } else { "kept" },
                });
                let mut sigs = BTreeMap::new();
                sigs.insert(format!("safelist.{}", m.id), 1);

                let sec = SectionBuilder::new("Known Safelisted File")
                    .key_value(&kv)
                    .classification(m.classification.clone())
                    .heuristic(section_heuristic(
                        "SB-2",
                        "Known Safelisted File",
                        -1000,
                        &[],
                        sigs,
                        "File hash matched an enabled safelist entry.",
                    ))
                    .tag("file.behavior", "known_safe")
                    .tag("file.rule.safelist", m.id.clone());

                out.add_section(sec);
                if should_drop {
                    out.set_drop_file(true);
                }
            }
        }

        Ok(out.build())
    }
}
