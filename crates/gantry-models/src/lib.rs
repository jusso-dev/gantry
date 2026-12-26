#[cfg(verus_only)]
mod verus_specs;

pub mod alert;
pub mod attack;
pub mod cdr;
pub mod common;
pub mod detection;
pub mod drives;
pub mod events;
pub mod file;
pub mod gatekeeper;
pub mod hunt;
pub mod lists;
pub mod look_back;
pub mod ontology;
pub mod result;
pub mod service;
pub mod storage;
pub mod submission;
pub mod transfer;
pub mod user;

pub use alert::{
    Alert, AlertAlMetadata, AlertEvent, AlertFile, AlertPriority, AlertStatus, DetailedItem,
    ExtendedScanStatus, Workflow,
};
pub use attack::{all_attack_techniques, lookup_attack, AttackTechnique, ATTACK_TECHNIQUES};
pub use cdr::{
    cdr_catalogue, compute_complexity_level, lookup_cdr_id, ArchiveManifest, ArchiveManifestEntry,
    ArchiveMemberReport, ArchivePolicyRules, CdrAnalysisReport, CdrCatalogueEntry, CdrOutcome,
    CdrPolicy, CdrReportItem, HtmlSvgPolicyRules, ImagePolicyRules, MediaPolicyRules,
    ModelPolicyRules, OoxmlPolicyRules, PdfPolicyRules, PolicyAction, ProcessingResultCode,
    SysPolicyLimits, TextPolicyRules,
};
pub use common::{
    error_cache_key, generate_sid, hash_params, list_entry_id, result_cache_key, ApiEnvelope,
    SearchResult, Stats, Verdict, API_SERVER_VERSION, DEFAULT_CLASSIFICATION,
};
pub use detection::{Heuristic, Signature, SignatureStatus};
pub use drives::{DriveCounts, DriveFile, DriveFileState, DriveImport};
pub use events::{LiveEvent, SubmissionEvent};
pub use file::{FileInfo, UriInfo};
pub use gatekeeper::{
    CveSeverityGate, DlpGateMode, EncryptedArchiveAction, GatekeeperAction, GatekeeperDecision,
    GatekeeperProfile, GatekeeperStageOutcome, IocReputationResult, MetaDefenderQuotaBucket,
    MetaDefenderStatusSnapshot, ThreatFeedKind, ThreatFeedSyncSummary, TrueTypeCheckResult,
};
pub use hunt::{Hunt, HuntMatch, HuntRule, HuntString};
pub use lists::{
    BadlistEntry, ListEntryType, ListFileInfo, ListHashes, ListSource, SafelistEntry,
    SignatureEntry, TagEntry,
};
pub use look_back::{
    ContainedFile, LookBackFinding, LookBackReason, LookBackReview, Passage, Received, Receiver,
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
    is_secret_name, ServiceConfig, ServiceParam, ServiceParamType, ServiceSpec, ServiceStage,
    ServiceStats,
};
pub use storage::{StorageObject, StorageRun, StorageScan, StoreAction};
pub use submission::{
    FileTreeNode, ServiceSelection, Submission, SubmissionFile, SubmissionFull, SubmissionParams,
    SubmissionState, SubmissionSummary, SubmissionTimes, SubmissionVerdictVotes, SummaryAttack,
    SummaryHeuristic, SummaryTag, MOST_EXTRACTED,
};
pub use transfer::{
    check_separation_of_duties, hmac_sha256_hex, is_zip_slip_path_bytes, user_can_approve,
    user_can_audit, user_has_role, ApprovalDecision, ConnectorKind, DirectionalEvalResult,
    DirectionalPolicy, DirectoryConfig, ExternalShare, MfaStatusResponse, MftEndpointConfig,
    QuarantineReason, QuarantineStatus, ShareMode, ShareUploadedFile, SsoProviderConfig,
    TransferConnector, TransferDirection, TransferQuarantineItem, MAX_REQUIRED_APPROVALS,
    ROLE_ADMIN, ROLE_APPROVER, ROLE_AUDITOR, ROLE_SUBMITTER, ROLE_USER,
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
            signature_id: None,
        });
        let mut child = ResultSection::new("Child");
        child.heuristic = Some(SectionHeuristic {
            heur_id: "TEST.2".to_string(),
            name: "Child Heur".to_string(),
            score: 350,
            signatures: BTreeMap::new(),
            attack_ids: vec![],
            description: None,
            signature_id: None,
        });
        root.subsections.push(child);

        assert_eq!(root.total_score(), 550);
        let mut flat = Vec::new();
        root.flatten_into(0, &mut flat);
        assert_eq!(flat.len(), 2);
        assert_eq!(flat[0].depth, 0);
        assert_eq!(flat[1].depth, 1);
    }

    #[test]
    fn cdr_policy_presets_and_xml_report_generation() {
        assert_eq!(
            serde_json::to_string(&PolicyAction::Sanitise).unwrap(),
            "\"sanitise\""
        );
        assert_eq!(
            serde_json::to_string(&PolicyAction::Allow).unwrap(),
            "\"allow\""
        );
        assert_eq!(
            serde_json::to_string(&PolicyAction::Disallow).unwrap(),
            "\"disallow\""
        );
        assert_eq!(
            serde_json::to_string(&CdrOutcome::Sanitised).unwrap(),
            "\"sanitised\""
        );

        let builtins = CdrPolicy::builtins();
        assert_eq!(builtins.len(), 3);
        let def = CdrPolicy::preset_default();
        assert_eq!(def.name, "default");
        assert!(def.is_builtin);
        assert_eq!(def.ooxml.macros, PolicyAction::Sanitise);
        assert_eq!(def.pdf.javascript, PolicyAction::Sanitise);
        assert!(def.archive.recursive_cdr);
        assert_eq!(def.archive.max_depth, 3);
        assert_eq!(def.archive.max_files, 64);

        let strict = CdrPolicy::preset_strict();
        assert_eq!(strict.ooxml.macros, PolicyAction::Disallow);
        assert_eq!(strict.ooxml.activex, PolicyAction::Disallow);
        assert_eq!(strict.ooxml.dde_connections, PolicyAction::Disallow);
        assert_eq!(strict.pdf.javascript, PolicyAction::Disallow);
        assert_eq!(strict.html_svg.scripts, PolicyAction::Disallow);
        assert_eq!(strict.image.trailing_data, PolicyAction::Disallow);

        let perm = CdrPolicy::preset_permissive();
        assert_eq!(perm.pdf.metadata, PolicyAction::Allow);
        assert_eq!(perm.pdf.external_links, PolicyAction::Allow);
        assert_eq!(perm.ooxml.metadata, PolicyAction::Allow);
        assert_eq!(perm.ooxml.external_links, PolicyAction::Allow);
        assert_eq!(perm.ooxml.macros, PolicyAction::Sanitise);
        assert_eq!(perm.pdf.javascript, PolicyAction::Sanitise);
        assert_eq!(perm.html_svg.scripts, PolicyAction::Sanitise);

        let report = CdrAnalysisReport {
            outcome: CdrOutcome::Sanitised,
            policy_name: "default".to_string(),
            engine: "archive-cdr".to_string(),
            file_type: "archive/zip".to_string(),
            original_filename: "bundle<&>.zip".to_string(),
            sanitized_filename: "bundle___.zip".to_string(),
            mime: "application/zip".to_string(),
            original_size: 4096,
            sanitized_size: 2048,
            original_sha256: "a".repeat(64),
            sanitized_sha256: "b".repeat(64),
            elapsed_ms: 12,
            complexity_level: compute_complexity_level(42),
            file_type_detection_method: "signature match".to_string(),
            applied_policy_source: "default".to_string(),
            result_code: ProcessingResultCode::Sanitised.code(),
            result_label: ProcessingResultCode::Sanitised.label().to_string(),
            content_items: vec![],
            sanitisation_items: vec![CdrReportItem {
                item_id: 2001,
                code: "OOXML-VBA".to_string(),
                category: "ooxml.macros".to_string(),
                location: "docs/a.docm::word/vbaProject.bin".to_string(),
                description: "Removed <vba> & macros".to_string(),
                risk_level: "high".to_string(),
                action_taken: "sanitised".to_string(),
                instance_count: 1,
            }],
            allowed_items: vec![CdrReportItem {
                item_id: 2014,
                code: "OOXML-IMAGE".to_string(),
                category: "ooxml.embedded_images".to_string(),
                location: "docs/a.docm::word/media/logo.png".to_string(),
                description: "Allowed embedded PNG image".to_string(),
                risk_level: "medium".to_string(),
                action_taken: "allowed".to_string(),
                instance_count: 1,
            }],
            remedy_items: vec![],
            issue_items: vec![],
            archive_members: vec![ArchiveMemberReport {
                path: "docs/a.docm".to_string(),
                file_type: "document/office/word".to_string(),
                engine: "ooxml-cdr".to_string(),
                outcome: CdrOutcome::Sanitised,
                sanitised_count: 1,
                issue_count: 0,
                original_size: 10,
                sanitized_size: 9,
            }],
            archive_manifest: Some(ArchiveManifest {
                rebuilt: vec![ArchiveManifestEntry {
                    filename: "docs/a.docx".to_string(),
                    original_filename: "docs/a.docm".to_string(),
                    outcome: CdrOutcome::Sanitised,
                    reason: None,
                }],
                failed: vec![],
            }),
        };

        let xml = report.to_xml();
        assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
        assert!(xml.contains("<AnalysisReport "));
        assert!(xml.contains("<DocumentSummary>"));
        assert!(xml.contains("<ComplexityLevel>1.62</ComplexityLevel>"));
        assert!(xml.contains("<FileTypeDetectionMethod>signature match</FileTypeDetectionMethod>"));
        assert!(xml.contains("<AppliedPolicySource>default</AppliedPolicySource>"));
        assert!(xml.contains("<ProcessingResultCode>48</ProcessingResultCode>"));
        assert!(xml.contains("<OriginalFilename>bundle&lt;&amp;&gt;.zip</OriginalFilename>"));
        assert!(xml.contains("<ContentItems count=\"0\">"));
        assert!(xml.contains("<SanitisationItems count=\"1\">"));
        assert!(xml.contains("<ItemId>2001</ItemId>"));
        assert!(xml.contains("<InstanceCount>1</InstanceCount>"));
        assert!(xml.contains("<AllowedItems count=\"1\">"));
        assert!(xml.contains("<ItemId>2014</ItemId>"));
        assert!(xml.contains("Removed &lt;vba&gt; &amp; macros"));
        assert!(xml.contains("<RemedyItems count=\"0\">"));
        assert!(xml.contains("<IssueItems count=\"0\">"));
        assert!(xml.contains("<ArchiveMembers count=\"1\">"));
        assert!(xml.contains("path=\"docs/a.docm\""));
        assert!(xml.contains("<ArchiveManifest>"));
        assert!(xml.contains("filename=\"docs/a.docx\""));
        assert!(xml.contains("</AnalysisReport>"));

        // Verify catalogue lookup & backwards-compatible legacy policy JSON deserialization
        assert!(!cdr_catalogue().is_empty());
        assert_eq!(lookup_cdr_id(1001).unwrap().code, "PDF-JS");
        assert_eq!(lookup_cdr_id(2001).unwrap().code, "OOXML-VBA");
        assert_eq!(lookup_cdr_id(3001).unwrap().code, "HTML-SCRIPT");
        assert_eq!(lookup_cdr_id(4001).unwrap().code, "IMG-METADATA");
        assert_eq!(lookup_cdr_id(5001).unwrap().code, "ARCH-ZIPSLIP-NORM");
        assert_eq!(lookup_cdr_id(9001).unwrap().code, "SYS-TOOLARGE");
        assert!(lookup_cdr_id(99999).is_none());

        assert_eq!(ProcessingResultCode::BlockedByCdr.code(), 30);
        assert_eq!(ProcessingResultCode::PasswordProtectedDocument.code(), 15);
        assert_eq!(ProcessingResultCode::StructuralLimitExceeded.code(), 74);

        let legacy_json = r#"{
            "name": "legacy-policy",
            "pdf": { "javascript": "disallow" },
            "ooxml": { "macros": "disallow" },
            "archive": { "recursive_cdr": true, "max_depth": 4, "max_files": 100 }
        }"#;
        let parsed: CdrPolicy = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(parsed.schema_version, 1);
        assert_eq!(parsed.pdf.javascript, PolicyAction::Disallow);
        assert_eq!(parsed.pdf.embedded_images, PolicyAction::Allow);
        assert_eq!(parsed.pdf.digital_signatures, PolicyAction::Sanitise);
        assert_eq!(parsed.ooxml.macros, PolicyAction::Disallow);
        assert_eq!(parsed.ooxml.embedded_images, PolicyAction::Allow);
        assert_eq!(parsed.ooxml.review_comments, PolicyAction::Sanitise);
        assert_eq!(parsed.archive.unsafe_entry_paths, PolicyAction::Sanitise);
        assert!(parsed.archive.write_manifest);
        assert!(parsed.archive.write_placeholders);
        assert_eq!(parsed.sys.max_object_count, 100_000);
    }
}
