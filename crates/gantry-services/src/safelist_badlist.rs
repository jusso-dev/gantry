use std::collections::BTreeMap;

use async_trait::async_trait;
use gantry_models::{ServiceParamType, ServiceSpec, ServiceStage};

use crate::sdk::{
    heuristic_def, param_def, section_heuristic, service_spec, GantryService, ResultBuilder,
    SectionBuilder, ServiceOutput, ServiceRequest,
};

const SERVICE_NAME: &str = "SafelistBadlist";
const SERVICE_VERSION: &str = "0.1.0";

/// Filter-stage service checking file hashes (SHA-256, SHA-1, MD5) and filename tags
/// against Gantry's badlist and safelist repositories.
#[derive(Debug, Default, Clone)]
pub struct SafelistBadlistService;

impl SafelistBadlistService {
    pub fn new() -> Self {
        Self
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

    async fn execute(&self, req: &ServiceRequest) -> anyhow::Result<ServiceOutput> {
        let mut out = ResultBuilder::new();
        let sha256 = if !req.file_info.sha256.is_empty() {
            req.file_info.sha256.as_str()
        } else {
            req.sha256.as_str()
        };
        let sha1 = req.file_info.sha1.as_str();
        let md5 = req.file_info.md5.as_str();

        let bad_match = req.lists.check_badlist_hash(sha256, sha1, md5).await;
        let is_badlisted = bad_match.is_some();

        if let Some(m) = bad_match {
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

        if let Some(m) = req.lists.check_safelist_hash(sha256, sha1, md5).await {
            let allow_drop = req.param_bool("drop_safelisted", true);
            let should_drop = !is_badlisted && !req.deep_scan && allow_drop;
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

        // Also check filename tag against badlist if non-empty
        if !req.file_name.is_empty() {
            if let Some(m) = req
                .lists
                .check_badlist_tag("file.name.extracted", &req.file_name)
                .await
            {
                let kv = serde_json::json!({
                    "match_type": "badlist_tag",
                    "tag_type": "file.name.extracted",
                    "matched_value": req.file_name,
                    "entry_id": m.id,
                    "sources": m.source_names(),
                    "reasons": m.reasons(),
                });
                let mut sigs = BTreeMap::new();
                sigs.insert(format!("badlist.tag.{}", m.id), 1);
                out.add_section(
                    SectionBuilder::new("Filename Matched Badlist Tag")
                        .key_value(&kv)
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
        }

        Ok(out.build())
    }
}
