pub mod alert;
pub mod attack;
pub mod common;
pub mod detection;
pub mod events;
pub mod file;
pub mod lists;
pub mod ontology;
pub mod result;
pub mod service;
pub mod submission;
pub mod user;

pub use alert::{
    Alert, AlertAlMetadata, AlertEvent, AlertFile, AlertPriority, AlertStatus, DetailedItem,
    ExtendedScanStatus, Workflow,
};
pub use attack::{all_attack_techniques, lookup_attack, AttackTechnique, ATTACK_TECHNIQUES};
pub use common::{
    error_cache_key, generate_sid, hash_params, list_entry_id, result_cache_key, ApiEnvelope,
    SearchResult, Stats, Verdict, API_SERVER_VERSION, DEFAULT_CLASSIFICATION,
};
pub use detection::{Heuristic, Signature, SignatureStatus};
pub use events::{LiveEvent, SubmissionEvent};
pub use file::{FileInfo, UriInfo};
pub use lists::{
    BadlistEntry, ListEntryType, ListFileInfo, ListHashes, ListSource, SafelistEntry,
    SignatureEntry, TagEntry,
};
pub use ontology::{
    OntologyFile, OntologyHeuristic, OntologyNetwork, OntologyProcess, OntologyRecord,
    OntologyResults, OntologyService, OntologySubmission,
};
pub use result::{
    AnalysisError, AnalysisResult, BodyFormat, ErrorType, ExtractedFile, ResultSection,
    SectionHeuristic,
};
pub use service::{
    ServiceConfig, ServiceParam, ServiceParamType, ServiceSpec, ServiceStage, ServiceStats,
};
pub use submission::{
    FileTreeNode, ServiceSelection, Submission, SubmissionFile, SubmissionFull, SubmissionParams,
    SubmissionState, SubmissionSummary, SubmissionTimes, SubmissionVerdictVotes, SummaryAttack,
    SummaryHeuristic, SummaryTag,
};
pub use user::{ApiKeyRecord, User, UserSettings};

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use chrono::Utc;

    use super::*;

    #[test]
    fn verdict_thresholds_match_contract() {
        assert_eq!(Verdict::from_score(-1000), Verdict::Safe);
        assert_eq!(Verdict::from_score(-1), Verdict::Safe);
        assert_eq!(Verdict::from_score(0), Verdict::Info);
        assert_eq!(Verdict::from_score(99), Verdict::Info);
        assert_eq!(Verdict::from_score(100), Verdict::Suspicious);
        assert_eq!(Verdict::from_score(499), Verdict::Suspicious);
        assert_eq!(Verdict::from_score(500), Verdict::Malicious);
        assert_eq!(Verdict::from_score(999), Verdict::Malicious);
        assert_eq!(Verdict::from_score(1000), Verdict::HighlyMalicious);
        assert_eq!(Verdict::from_score(5000), Verdict::HighlyMalicious);

        assert_eq!(
            serde_json::to_string(&Verdict::HighlyMalicious).unwrap(),
            "\"highly_malicious\""
        );
    }

    #[test]
    fn user_password_hash_is_never_serialized() {
        let mut api_keys = BTreeMap::new();
        api_keys.insert(
            "cli".to_string(),
            ApiKeyRecord {
                name: "cli".to_string(),
                acl: vec!["R".to_string(), "W".to_string()],
                key_hash: "super_secret_hash".to_string(),
                created: Utc::now(),
                last_used: None,
                expiry_ts: None,
            },
        );
        let user = User {
            username: "admin".to_string(),
            name: "Admin".to_string(),
            email: Some("admin@example.com".to_string()),
            classification: "TLP:RED".to_string(),
            roles: vec!["administration".to_string()],
            is_admin: true,
            is_active: true,
            password_hash: "$argon2id$very_secret_password_hash".to_string(),
            api_keys,
            settings: UserSettings::default(),
            groups: vec!["ADMINS".to_string()],
            created: Utc::now(),
            last_login: None,
        };
        let json = serde_json::to_string(&user).unwrap();
        assert!(!json.contains("very_secret_password_hash"));
        assert!(!json.contains("password_hash"));
        assert!(!json.contains("super_secret_hash"));
        assert!(!json.contains("key_hash"));
    }

    #[test]
    fn deterministic_keys_and_list_ids() {
        let k1 = result_cache_key("ABCDEF0123456789", "Yara.Scanner", "1.2.3", "deadbeef");
        assert_eq!(k1, "abcdef0123456789.Yara_Scanner.v1_2_3.cdeadbeef");

        let ek = error_cache_key("abc", "Extract", "0.1.0", "0", ErrorType::Exception.code());
        assert_eq!(ek, "abc.Extract.v0_1_0.c0.e1");

        // File ID prefers sha256 > sha1 > md5
        let hashes = ListHashes {
            md5: Some("md5val".to_string()),
            sha1: Some("sha1val".to_string()),
            sha256: Some("SHA256VAL".to_string()),
            ..Default::default()
        };
        assert_eq!(
            list_entry_id("file", Some(&hashes), None, None),
            "sha256val"
        );

        // Tag ID is sha256("{type}: {value}")
        let tag = TagEntry {
            tag_type: "network.static.domain".to_string(),
            value: "evil.example".to_string(),
        };
        let id1 = list_entry_id("tag", None, Some(&tag), None);
        let id2 = list_entry_id("tag", None, Some(&tag), None);
        assert_eq!(id1, id2);
        assert_eq!(id1.len(), 64);

        // Signature ID is sha256("signature: {name}")
        let sig_id = list_entry_id("signature", None, None, Some("win_ransom"));
        assert_eq!(sig_id.len(), 64);
    }

    #[test]
    fn body_format_and_events_serialization() {
        assert_eq!(
            serde_json::to_string(&BodyFormat::OrderedKeyValue).unwrap(),
            "\"ORDERED_KEY_VALUE\""
        );
        assert_eq!(serde_json::to_string(&BodyFormat::Hex).unwrap(), "\"HEX\"");
        assert_eq!(
            serde_json::to_string(&AlertStatus::NonMalicious).unwrap(),
            "\"NON-MALICIOUS\""
        );

        let evt = SubmissionEvent::Result {
            sid: "sid1".to_string(),
            sha256: "abc".to_string(),
            service: "PeInfo".to_string(),
            score: 500,
            key: "k1".to_string(),
        };
        let v: serde_json::Value = serde_json::to_value(&evt).unwrap();
        assert_eq!(v["type"], "result");
        assert_eq!(v["score"], 500);

        let env = ApiEnvelope::ok(serde_json::json!({"ok": true}));
        assert_eq!(env.api_status_code, 200);
        assert_eq!(env.api_error_message, "");
    }

    #[test]
    fn attack_lookup_works_with_subtechniques_and_fallback() {
        let ps = lookup_attack("t1059.001").unwrap();
        assert_eq!(ps.id, "T1059.001");
        assert_eq!(ps.name, "PowerShell");
        assert!(ps.tactics.contains(&"execution"));

        // Unknown sub-technique falls back to parent technique
        let fallback = lookup_attack("T1059.999").unwrap();
        assert_eq!(fallback.id, "T1059");

        assert!(lookup_attack("T9999").is_none());
        assert!(all_attack_techniques().len() >= 80);
    }

    #[test]
    fn result_section_scoring_and_flattening() {
        let mut root = ResultSection::new("Root");
        root.heuristic = Some(SectionHeuristic {
            heur_id: "TEST.1".to_string(),
            name: "Root Heur".to_string(),
            score: 200,
            signatures: BTreeMap::new(),
            attack_ids: vec!["T1027".to_string()],
            description: None,
        });
        let mut child = ResultSection::new("Child");
        child.heuristic = Some(SectionHeuristic {
            heur_id: "TEST.2".to_string(),
            name: "Child Heur".to_string(),
            score: 350,
            signatures: BTreeMap::new(),
            attack_ids: vec![],
            description: None,
        });
        root.subsections.push(child);

        assert_eq!(root.total_score(), 550);
        let mut flat = Vec::new();
        root.flatten_into(0, &mut flat);
        assert_eq!(flat.len(), 2);
        assert_eq!(flat[0].depth, 0);
        assert_eq!(flat[1].depth, 1);
    }
}
