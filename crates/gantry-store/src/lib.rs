#[cfg(verus_only)]
mod verus_specs;

pub mod crypto;
pub mod datastore;
mod drives;
pub mod error;
pub mod events;
pub mod filestore;
mod hunts;
mod look_back;
mod looks;
pub mod query;
mod query_dates;
mod rekey;
mod storage_scans;

use std::path::Path;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use gantry_markings::ClassificationEngine;

pub use crypto::{
    blob_key_id, is_encrypted_blob, is_encrypted_string, is_fips_mode, master_key_custody_source,
    AtRestCipher,
};
pub use datastore::{
    all_schemas, compute_audit_entry_hash, hash_api_key, hash_password, redact_analysis_result,
    redact_list_sources, schema_for_index, search_fields_metadata, verify_password,
    AlertStatistics, AuditChainVerification, AuditLogEntry, Datastore, DeletedSubmission,
    DiodeChannelState, DiodeSequenceCheck, ExpiryReport, HashSearchResult, IdempotencyRecord,
    LabelCount, OidcStateFull, OidcStateRecord, QuarantinePosition, Session, SiemDlqEntry,
    SiemSinkRow, SsoAccount, SubmissionFileEdge, SystemCounts, TipConnectorRow, UserMfaRecord,
    ALERTS_SCHEMA, AUDIT_GENESIS_HASH, BADLIST_SCHEMA, ERRORS_SCHEMA, FILES_SCHEMA,
    HEURISTICS_SCHEMA, RESULTS_SCHEMA, SAFELIST_SCHEMA, SIGNATURES_SCHEMA, SUBMISSIONS_SCHEMA,
    WORKFLOWS_SCHEMA,
};
pub use error::{StoreError, StoreResult};
pub use events::EventHub;
pub use filestore::{BlobStore, LocalFileStore};
pub use hunts::StoredFile;
pub use look_back::LookBackMatch;
pub use query::{
    compile_ast, compile_query, compile_sort, parse_query, CompareOp, CompiledQuery, FieldDef,
    FieldType, QueryAst, SqlValue, TableSchema,
};
pub use storage_scans::{StorageObjectCount, StorageObjectFilter, PUT_AWAY};

pub use rekey::{change_master_key, sync_directory, write_private, DataDirLock, Rekeyed};

/// Unified storage facade bundling the SQLite datastore, content-addressed filestore,
/// real-time event hub, and classification engine.
#[derive(Clone)]
pub struct Storage {
    pub db: Arc<Datastore>,
    pub filestore: Arc<LocalFileStore>,
    pub events: Arc<EventHub>,
    pub markings: Arc<ClassificationEngine>,
}

impl Storage {
    /// Open (or initialize) persistent storage rooted at `data_dir`:
    /// - SQLite database at `{data_dir}/gantry.db`
    /// - Sharded filestore at `{data_dir}/filestore`
    pub fn open(data_dir: impl AsRef<Path>, markings: ClassificationEngine) -> StoreResult<Self> {
        let root = data_dir.as_ref();
        let cipher = AtRestCipher::from_env_or_file(root, false)?;
        Self::open_with_cipher(root, markings, cipher)
    }

    /// Open (or initialize) persistent storage rooted at `data_dir` with explicit AES-256-GCM
    /// application-level encryption at rest for sensitive DB columns and sharded filestore blobs.
    pub fn open_with_cipher(
        data_dir: impl AsRef<Path>,
        markings: ClassificationEngine,
        cipher: Option<AtRestCipher>,
    ) -> StoreResult<Self> {
        let root = data_dir.as_ref();
        std::fs::create_dir_all(root)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700));
        }
        let db = Arc::new(Datastore::open_with_cipher(
            root.join("gantry.db"),
            cipher.clone(),
        )?);
        let filestore = Arc::new(LocalFileStore::new_with_cipher(
            root.join("filestore"),
            cipher,
        )?);
        let events = Arc::new(EventHub::new());
        Ok(Self {
            db,
            filestore,
            events,
            markings: Arc::new(markings),
        })
    }

    /// Create an in-memory SQLite datastore paired with a local filestore at `filestore_dir`.
    pub fn in_memory(
        filestore_dir: impl AsRef<Path>,
        markings: ClassificationEngine,
    ) -> StoreResult<Self> {
        let db = Arc::new(Datastore::in_memory()?);
        let filestore = Arc::new(LocalFileStore::new(filestore_dir.as_ref())?);
        let events = Arc::new(EventHub::new());
        Ok(Self {
            db,
            filestore,
            events,
            markings: Arc::new(markings),
        })
    }

    /// Construct a `Storage` facade from existing shared components.
    pub fn new(
        db: Arc<Datastore>,
        filestore: Arc<LocalFileStore>,
        events: Arc<EventHub>,
        markings: Arc<ClassificationEngine>,
    ) -> Self {
        Self {
            db,
            filestore,
            events,
            markings,
        }
    }

    /// Delete a submission with everything that only it uses: alerts, results, and files, also those
    /// that were unpacked from others. With `keep_evidence`, all files stay if it raised an alert.
    ///
    /// The content of a file that was stored in the last quarter of an hour goes when housekeeping
    /// runs after that. It cannot be read in the meantime, because its record is gone.
    pub async fn delete_submission(
        &self,
        sid: &str,
        root_files: &[String],
        keep_evidence: bool,
    ) -> StoreResult<DeletedSubmission> {
        let deleted = self.db.delete_submission(sid, root_files, keep_evidence)?;
        for sha256 in &deleted.deleted_files {
            if !self.filestore.delete_unless_recent(sha256).await? {
                self.filestore.defer_delete(sha256.clone());
            }
        }
        self.db.empty_write_ahead_log();
        Ok(deleted)
    }

    /// Delete expired database records and remove any expired file blobs from the filestore.
    pub async fn purge_expired(&self, now: DateTime<Utc>) -> StoreResult<ExpiryReport> {
        let mut report = self.db.delete_expired(now)?;
        let mut candidates = self.filestore.take_deferred_deletes();
        candidates.extend(report.expired_file_sha256s.drain(..));
        for sha256 in candidates {
            // Something may have started using the blob since the query ran.
            if self.db.is_blob_referenced(&sha256)? {
                continue;
            }
            if self.filestore.delete_unless_recent(&sha256).await? {
                report.expired_file_sha256s.push(sha256);
            } else {
                self.filestore.defer_delete(sha256);
            }
        }
        self.db.forget_hunts(now)?;
        self.db.forget_looks()?;
        self.db.empty_write_ahead_log();
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use chrono::{Duration, Utc};
    use gantry_markings::ClassificationDefinition;
    use gantry_models::{
        Alert, AlertAlMetadata, AlertFile, AlertPriority, AlertStatus, AnalysisError,
        AnalysisResult, ApiKeyRecord, BadlistEntry, BodyFormat, CdrPolicy, ErrorType, FileInfo,
        Heuristic, ListEntryType, ListHashes, ListSource, LiveEvent, OntologyFile, OntologyRecord,
        OntologyService, OntologySubmission, PolicyAction, ResultSection, SafelistEntry,
        ServiceSpec, ServiceStage, Signature, SignatureEntry, SignatureStatus, Submission,
        SubmissionEvent, SubmissionFile, SubmissionParams, SubmissionState, SubmissionTimes,
        TagEntry, Verdict, Workflow,
    };
    use serde_json::json;
    use tempfile::tempdir;

    use super::*;

    fn sha256_of(data: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(data))
    }

    fn sample_sha256(fill: char) -> String {
        std::iter::repeat_n(fill, 64).collect()
    }

    fn sample_submission(
        sid: &str,
        state: SubmissionState,
        score: i32,
        classification: &str,
        description: &str,
        sha256: &str,
    ) -> Submission {
        let now = Utc::now();
        Submission {
            sid: sid.to_string(),
            classification: classification.to_string(),
            state,
            files: vec![SubmissionFile {
                name: "sample.exe".to_string(),
                sha256: sha256.to_string(),
                size: 1024,
            }],
            file_count: 1,
            max_score: score,
            per_file_scores: BTreeMap::new(),
            verdict: Verdict::from_score(score),
            verdict_votes: Default::default(),
            error_count: 0,
            errors: vec![],
            results: vec![],
            metadata: BTreeMap::from([("source".to_string(), "gateway".to_string())]),
            params: SubmissionParams {
                classification: classification.to_string(),
                description: description.to_string(),
                submitter: "analyst".to_string(),
                ..Default::default()
            },
            times: SubmissionTimes {
                submitted: now,
                completed: if state == SubmissionState::Completed {
                    Some(now)
                } else {
                    None
                },
            },
            expiry_ts: Some(now + Duration::days(30)),
            archived: false,
        }
    }

    fn sample_file(sha256: &str, file_type: &str, classification: &str) -> FileInfo {
        let now = Utc::now();
        FileInfo {
            sha256: sha256.to_string(),
            sha1: std::iter::repeat_n('b', 40).collect(),
            md5: std::iter::repeat_n('c', 32).collect(),
            ssdeep: "3:abc:def".to_string(),
            tlsh: None,
            size: 4096,
            file_type: file_type.to_string(),
            mime: Some("application/octet-stream".to_string()),
            magic: "PE32 executable".to_string(),
            entropy: 6.42,
            ascii: "MZ...".to_string(),
            hex: "4d5a".to_string(),
            seen_first: now,
            seen_last: now,
            seen_count: 1,
            classification: classification.to_string(),
            expiry_ts: Some(now + Duration::days(30)),
            is_section_image: false,
            is_supplementary: false,
            labels: vec![],
            uri_info: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn sample_alert(
        alert_id: &str,
        sid: &str,
        sha256: &str,
        score: i32,
        status: Option<AlertStatus>,
        priority: Option<AlertPriority>,
        labels: Vec<&str>,
        yara: Vec<&str>,
        classification: &str,
    ) -> Alert {
        let now = Utc::now();
        Alert {
            alert_id: alert_id.to_string(),
            sid: sid.to_string(),
            ts: now,
            reporting_ts: now,
            expiry_ts: Some(now + Duration::days(30)),
            classification: classification.to_string(),
            file: AlertFile {
                name: "payload.exe".to_string(),
                sha256: sha256.to_string(),
                sha1: std::iter::repeat_n('b', 40).collect(),
                md5: std::iter::repeat_n('c', 32).collect(),
                size: 4096,
                file_type: "executable/windows/pe64".to_string(),
            },
            score,
            verdict: Verdict::from_score(score),
            priority,
            status,
            owner: Some("analyst".to_string()),
            labels: labels.into_iter().map(String::from).collect(),
            al: AlertAlMetadata {
                yara: yara.into_iter().map(String::from).collect(),
                request_end_time: now,
                score,
                ..Default::default()
            },
            attack_patterns: vec!["PowerShell".to_string()],
            attack_categories: vec!["execution".to_string()],
            heuristics: vec!["YARA-1".to_string()],
            verdict_malicious: vec![],
            verdict_non_malicious: vec![],
            extended_scan: Default::default(),
            workflows_completed: false,
            events: vec![],
            metadata: BTreeMap::from([("env".to_string(), "prod".to_string())]),
        }
    }

    #[tokio::test]
    async fn filestore_sharding_dedup_range_and_cleanup() {
        let dir = tempdir().unwrap();
        let store = LocalFileStore::new(dir.path()).unwrap();

        let sha = "aafbd8f2ef77417b407d9cb8e0715d733f7040e4591b1dfa89fc78cbdf03500a";
        let payload = b"0123456789ABCDEFHelloGantryWorld!";

        // Verify exact 4-level sharded path: {root}/a/a/f/b/{sha}
        let expected_path = dir.path().join("a").join("a").join("f").join("b").join(sha);
        assert_eq!(store.shard_path(sha).unwrap(), expected_path);

        assert!(!store.exists(sha).await.unwrap());
        assert_eq!(store.get(sha).await.unwrap(), None);
        assert_eq!(store.size(sha).await.unwrap(), None);

        // Put & verify
        store.put(sha, payload).await.unwrap();
        assert!(expected_path.is_file());
        assert!(store.exists(sha).await.unwrap());
        assert_eq!(store.size(sha).await.unwrap(), Some(payload.len() as u64));
        assert_eq!(store.get(sha).await.unwrap().as_deref(), Some(&payload[..]));
        assert_eq!(store.total_bytes().await.unwrap(), payload.len() as u64);

        // Deduplication: second put with different content does NOT overwrite existing blob
        store.put(sha, b"should-not-overwrite").await.unwrap();
        assert_eq!(store.get(sha).await.unwrap().as_deref(), Some(&payload[..]));

        // Byte range reading for hex viewer
        let (slice, total) = store.get_range(sha, 10, 6).await.unwrap().unwrap();
        assert_eq!(slice, b"ABCDEF");
        assert_eq!(total, payload.len() as u64);

        // Range past EOF returns empty slice with accurate total_size
        let (empty_slice, total2) = store.get_range(sha, 9999, 16).await.unwrap().unwrap();
        assert!(empty_slice.is_empty());
        assert_eq!(total2, payload.len() as u64);

        // Path traversal is rejected
        assert!(store.shard_path("../etc/passwd").is_err());
        assert!(store.shard_path("a/b/c").is_err());
        assert!(store.shard_path("").is_err());

        // Delete removes blob and cleans up empty shard dirs up to (but not including) root
        assert!(store.delete(sha).await.unwrap());
        assert!(!store.exists(sha).await.unwrap());
        assert!(!dir.path().join("a").exists());
        assert!(dir.path().exists());
        assert_eq!(store.total_bytes().await.unwrap(), 0);
        assert!(!store.delete(sha).await.unwrap());
    }

    #[test]
    fn datastore_crud_all_collections_and_tree_edges() {
        let db = Datastore::in_memory().unwrap();
        let sha_root = sample_sha256('a');
        let sha_child = sample_sha256('d');

        // Submission
        let sub = sample_submission(
            "sid-001",
            SubmissionState::Completed,
            750,
            "TLP:CLEAR",
            "Suspicious PowerShell payload",
            &sha_root,
        );
        db.put_submission(&sub).unwrap();
        assert_eq!(db.get_submission("sid-001").unwrap(), Some(sub.clone()));

        // File + save_or_freshen
        let file = sample_file(&sha_root, "executable/windows/pe64", "TLP:AMBER");
        db.put_file(&file).unwrap();
        assert_eq!(db.get_file(&sha_root).unwrap(), Some(file.clone()));

        let mut def = ClassificationDefinition::default_tlp();
        def.enforce = true;
        let markings = ClassificationEngine::new(def).unwrap();
        let file2 = sample_file(&sha_root, "executable/windows/pe64", "TLP:CLEAR");
        let freshened = db.save_or_freshen_file(&file2, Some(&markings)).unwrap();
        assert_eq!(freshened.seen_count, 2);
        // High-water mark: lower-classification submission must never downgrade files.classification
        assert_eq!(freshened.classification, "TLP:AMBER");

        let file3 = sample_file(&sha_root, "executable/windows/pe64", "TLP:RED");
        let upgraded = db.save_or_freshen_file(&file3, Some(&markings)).unwrap();
        assert_eq!(upgraded.seen_count, 3);
        assert_eq!(upgraded.classification, "TLP:RED");

        // Submission tree edges
        db.upsert_submission_file_edge(&SubmissionFileEdge {
            sid: "sid-001".to_string(),
            sha256: sha_root.clone(),
            parent_sha256: None,
            name: "archive.zip".to_string(),
            depth: 0,
            is_supplementary: false,
            result_keys: vec![],
        })
        .unwrap();
        db.upsert_submission_file_edge(&SubmissionFileEdge {
            sid: "sid-001".to_string(),
            sha256: sha_child.clone(),
            parent_sha256: Some(sha_root.clone()),
            name: "dropper.exe".to_string(),
            depth: 1,
            is_supplementary: false,
            result_keys: vec![],
        })
        .unwrap();
        db.append_result_key_to_edge("sid-001", &sha_child, "res-key-1")
            .unwrap();
        let edges = db.get_submission_tree_edges("sid-001").unwrap();
        assert_eq!(edges.len(), 2);
        assert_eq!(edges[1].parent_sha256.as_deref(), Some(sha_root.as_str()));
        assert_eq!(edges[1].result_keys, vec!["res-key-1"]);
        assert_eq!(db.get_file_parents(&sha_child).unwrap().len(), 1);
        assert_eq!(db.get_file_children(&sha_root).unwrap().len(), 1);

        // Result & Error
        let res = AnalysisResult {
            key: "res-key-1".to_string(),
            sha256: sha_child.clone(),
            service_name: "YaraScanner".to_string(),
            service_version: "1.0.0".to_string(),
            service_tool_version: Some("1.0".to_string()),
            classification: "TLP:CLEAR".to_string(),
            created: Utc::now(),
            expiry_ts: None,
            score: 500,
            sections: vec![ResultSection {
                title_text: "Matched YARA Rule".to_string(),
                body: Some("powershell -enc".to_string()),
                body_format: BodyFormat::Text,
                body_config: None,
                classification: "TLP:CLEAR".to_string(),
                depth: 0,
                heuristic: None,
                tags: BTreeMap::new(),
                safelisted_tags: BTreeMap::new(),
                auto_collapse: false,
                promote_to: None,
                subsections: vec![],
            }],
            extracted: vec![],
            supplementary: vec![],
            drop_file: false,
            temp_submission_data: BTreeMap::new(),
            partial: false,
            service_context: None,
        };
        db.put_result(&res).unwrap();
        assert_eq!(db.get_result("res-key-1").unwrap(), Some(res));
        assert_eq!(db.get_results_for_sha256(&sha_child).unwrap().len(), 1);

        let err = AnalysisError {
            key: "err-key-1".to_string(),
            sha256: sha_child.clone(),
            service_name: "Extract".to_string(),
            service_version: "1.0.0".to_string(),
            created: Utc::now(),
            error_type: ErrorType::MaxDepthReached,
            message: "Max depth reached".to_string(),
            recoverable: false,
            classification: "TLP:CLEAR".to_string(),
        };
        db.put_error(&err).unwrap();
        assert_eq!(db.get_error("err-key-1").unwrap(), Some(err));
        assert_eq!(db.get_errors_for_sha256(&sha_child).unwrap().len(), 1);

        // Service, Heuristic, Signature, Workflow, Ontology
        let svc = ServiceSpec {
            name: "YaraScanner".to_string(),
            version: "1.0.0".to_string(),
            description: "YARA".to_string(),
            category: "Antivirus".to_string(),
            stage: ServiceStage::Core,
            enabled: true,
            is_external: false,
            accepts: ".*".to_string(),
            rejects: None,
            timeout: 60,
            disable_cache: false,
            default_result_classification: "TLP:CLEAR".to_string(),
            submission_params: vec![],
            config: BTreeMap::new(),
            heuristics: vec![],
            stats: Default::default(),
            customized: Vec::new(),
        };
        db.put_service(&svc).unwrap();
        assert_eq!(db.list_services().unwrap().len(), 1);

        let heur = Heuristic {
            heur_id: "YARA-1".to_string(),
            name: "YARA Match".to_string(),
            description: "Matched YARA signature".to_string(),
            filetype: "*".to_string(),
            score: 500,
            max_score: None,
            signature_score_map: BTreeMap::new(),
            attack_id: vec!["T1059.001".to_string()],
            classification: "TLP:CLEAR".to_string(),
            service_name: "YaraScanner".to_string(),
            stats: Default::default(),
        };
        db.put_heuristic(&heur).unwrap();
        assert_eq!(db.get_heuristic("YARA-1").unwrap(), Some(heur));

        let sig_deployed = Signature {
            id: "yara_local_eicar".to_string(),
            signature_id: "eicar".to_string(),
            name: "EICAR_Test_File".to_string(),
            source: "local".to_string(),
            sig_type: "yara".to_string(),
            data: "rule EICAR { condition: true }".to_string(),
            status: SignatureStatus::Deployed,
            classification: "TLP:CLEAR".to_string(),
            author: Some("gantry".to_string()),
            description: None,
            last_modified: Utc::now(),
            order: 1,
            stats: Default::default(),
        };
        let sig_disabled = Signature {
            id: "yara_local_noisy".to_string(),
            status: SignatureStatus::Disabled,
            name: "Disabled_Rule".to_string(),
            ..sig_deployed.clone()
        };
        db.put_signature(&sig_deployed).unwrap();
        db.put_signature(&sig_disabled).unwrap();
        let deployed = db.get_deployed_signatures(Some("yara")).unwrap();
        assert_eq!(deployed.len(), 1);
        assert_eq!(deployed[0].name, "EICAR_Test_File");

        let wf = Workflow {
            workflow_id: "wf-1".to_string(),
            name: "Auto-triage Ransomware".to_string(),
            query: "score:>=500 AND labels:ransomware".to_string(),
            classification: "TLP:CLEAR".to_string(),
            creator: "admin".to_string(),
            creation_date: Utc::now(),
            last_edit: Utc::now(),
            edited_by: "admin".to_string(),
            labels: vec!["ESCALATED".to_string()],
            priority: Some(AlertPriority::Critical),
            status: Some(AlertStatus::Malicious),
            enabled: true,
            hit_count: 0,
            first_seen: None,
            last_seen: None,
            origin: None,
        };
        db.put_workflow(&wf).unwrap();
        assert_eq!(db.list_enabled_workflows().unwrap().len(), 1);

        let ont = OntologyRecord {
            odm_type: "Assemblyline Result Ontology".to_string(),
            odm_version: "1.14".to_string(),
            classification: "TLP:CLEAR".to_string(),
            file: OntologyFile {
                sha256: sha_root.clone(),
                sha1: String::new(),
                md5: String::new(),
                size: 4096,
                file_type: "executable/windows/pe64".to_string(),
                names: vec!["sample.exe".to_string()],
            },
            submission: OntologySubmission {
                sid: "sid-001".to_string(),
                date: Some(Utc::now()),
                source_system: Some("gantry".to_string()),
                metadata: BTreeMap::new(),
            },
            service: OntologyService {
                name: "YaraScanner".to_string(),
                version: "1.0.0".to_string(),
                tool_version: None,
            },
            results: Default::default(),
            heuristics: vec![],
            tags: BTreeMap::new(),
            processes: vec![],
            network: vec![],
        };
        db.put_ontology("ont-1", &ont).unwrap();
        assert_eq!(
            db.get_ontologies_for_submission("sid-001").unwrap().len(),
            1
        );

        let counts = db.system_counts().unwrap();
        assert_eq!(counts.submissions, 1);
        assert_eq!(counts.files, 1);
        assert_eq!(counts.results, 1);
        assert_eq!(counts.errors, 1);
        assert_eq!(counts.services, 1);
        assert_eq!(counts.heuristics, 1);
        assert_eq!(counts.signatures, 2);
        assert_eq!(counts.workflows, 1);
        assert_eq!(counts.ontologies, 1);
    }

    #[test]
    fn lucene_query_parser_filtering_and_sql_injection_safety() {
        let db = Datastore::in_memory().unwrap();
        let sha1 = sample_sha256('1');
        let sha2 = sample_sha256('2');
        let sha3 = sample_sha256('3');

        // Seed files
        db.put_file(&sample_file(&sha1, "executable/windows/pe64", "TLP:CLEAR"))
            .unwrap();
        db.put_file(&sample_file(&sha2, "document/pdf", "TLP:CLEAR"))
            .unwrap();

        // Seed submissions
        db.put_submission(&sample_submission(
            "s1",
            SubmissionState::Completed,
            800,
            "TLP:CLEAR",
            "Powershell dropper",
            &sha1,
        ))
        .unwrap();
        db.put_submission(&sample_submission(
            "s2",
            SubmissionState::Error,
            0,
            "TLP:CLEAR",
            "Broken upload",
            &sha2,
        ))
        .unwrap();
        db.put_submission(&sample_submission(
            "s3",
            SubmissionState::Completed,
            150,
            "TLP:CLEAR",
            "Benign pdf",
            &sha3,
        ))
        .unwrap();

        // Seed alerts
        db.put_alert(&sample_alert(
            "a1",
            "s1",
            &sha1,
            900,
            Some(AlertStatus::Assess),
            Some(AlertPriority::High),
            vec!["ransomware", "lockbit"],
            vec!["Win_Ransom_LockBit"],
            "TLP:CLEAR",
        ))
        .unwrap();
        db.put_alert(&sample_alert(
            "a2",
            "s2",
            &sha2,
            600,
            Some(AlertStatus::Malicious),
            Some(AlertPriority::Critical),
            vec!["phishing"],
            vec!["Phish_Macro"],
            "TLP:CLEAR",
        ))
        .unwrap();
        db.put_alert(&sample_alert(
            "a3",
            "s3",
            &sha3,
            50,
            None,
            Some(AlertPriority::Low),
            vec!["info"],
            vec![],
            "TLP:CLEAR",
        ))
        .unwrap();

        // Wildcard + numeric comparison
        let pe_files = db
            .search_files("type:executable/* AND size:>=1024", 0, 20, None, None, None)
            .unwrap();
        assert_eq!(pe_files.total, 1);
        assert_eq!(pe_files.items[0].sha256, sha1);

        // NOT state:error
        let non_err = db
            .search_submissions("NOT state:error", 0, 20, Some("max_score desc"), None, None)
            .unwrap();
        assert_eq!(non_err.total, 2);
        assert_eq!(non_err.items[0].sid, "s1");

        // Bare quoted text term
        let ps = db
            .search_submissions("\"powershell\"", 0, 20, None, None, None)
            .unwrap();
        assert_eq!(ps.total, 1);
        assert_eq!(ps.items[0].sid, "s1");

        // Range query
        let range = db
            .search_submissions("score:[100 TO 500]", 0, 20, None, None, None)
            .unwrap();
        assert_eq!(range.total, 1);
        assert_eq!(range.items[0].sid, "s3");

        // OR + TokenList + Keyword on alerts
        let alerts = db
            .search_alerts(
                "labels:ransomware OR status:MALICIOUS",
                0,
                20,
                Some("score desc"),
                None,
                None,
            )
            .unwrap();
        assert_eq!(alerts.total, 2);
        assert_eq!(alerts.items[0].alert_id, "a1");
        assert_eq!(alerts.items[1].alert_id, "a2");

        // NOT on nullable status column includes NULL status (a3) and non-matching (a1)
        let not_mal = db
            .search_alerts("NOT status:MALICIOUS", 0, 20, None, None, None)
            .unwrap();
        assert_eq!(not_mal.total, 2);

        // JSON nested path query (`al.yara:LockBit`)
        let yara_hits = db
            .search_alerts("al.yara:LockBit", 0, 20, None, None, None)
            .unwrap();
        assert_eq!(yara_hits.total, 1);
        assert_eq!(yara_hits.items[0].alert_id, "a1");

        // Alert statistics
        let stats = db.alert_statistics(None, None).unwrap();
        assert_eq!(stats.total, 3);
        assert_eq!(stats.by_status.get("MALICIOUS"), Some(&1));
        assert_eq!(stats.by_status.get("UNASSIGNED"), Some(&1));
        assert!(!stats.top_labels.is_empty());
        assert!(!stats.top_signatures.is_empty());

        // SQL injection attempts must be safely parameterized and never drop/leak data
        let inj = db
            .search_submissions(
                "owner:\"' OR '1'='1; DROP TABLE submissions; --\"",
                0,
                20,
                Some("sid; DROP TABLE submissions; --"),
                None,
                None,
            )
            .unwrap();
        assert_eq!(inj.total, 0);
        // Table still intact!
        assert_eq!(db.system_counts().unwrap().submissions, 3);
    }

    #[test]
    fn classification_enforcement_in_search_and_hash_search() {
        let db = Datastore::in_memory().unwrap();
        let mut def = ClassificationDefinition::default_tlp();
        def.enforce = true;
        let markings = ClassificationEngine::new(def).unwrap();

        let sha_clear = sample_sha256('4');
        let sha_amber = sample_sha256('5');

        db.put_submission(&sample_submission(
            "s-clear",
            SubmissionState::Completed,
            200,
            "TLP:CLEAR",
            "Public sample",
            &sha_clear,
        ))
        .unwrap();
        db.put_submission(&sample_submission(
            "s-amber",
            SubmissionState::Completed,
            900,
            "TLP:AMBER+STRICT",
            "Restricted sample",
            &sha_amber,
        ))
        .unwrap();

        // Low-clearance user (`TLP:CLEAR`) sees only 1 submission
        let clear_res = db
            .search_index(
                "submission",
                "*",
                0,
                10,
                None,
                Some("TLP:CLEAR"),
                Some(&markings),
            )
            .unwrap();
        assert_eq!(clear_res.total, 1);
        assert_eq!(clear_res.items.len(), 1);
        assert_eq!(clear_res.items[0]["sid"], "s-clear");

        // High-clearance user (`TLP:AMBER+STRICT`) sees both submissions
        let amber_res = db
            .search_index(
                "submission",
                "*",
                0,
                10,
                None,
                Some("TLP:AMBER+STRICT"),
                Some(&markings),
            )
            .unwrap();
        assert_eq!(amber_res.total, 2);
        assert_eq!(amber_res.items.len(), 2);

        // Unified `all` search respects classification too
        let all_clear = db
            .search_index("all", "*", 0, 20, None, Some("TLP:CLEAR"), Some(&markings))
            .unwrap();
        assert_eq!(all_clear.total, 1);
        assert_eq!(all_clear.facets["index"].get("submission"), Some(&1));
    }

    #[test]
    fn badlist_safelist_and_hash_search_lookups() {
        let db = Datastore::in_memory().unwrap();
        let now = Utc::now();
        let sha = sample_sha256('e');
        let sha1: String = std::iter::repeat_n('b', 40).collect();
        let md5: String = std::iter::repeat_n('c', 32).collect();

        db.put_file(&sample_file(&sha, "executable/windows/pe32", "TLP:CLEAR"))
            .unwrap();
        db.put_submission(&sample_submission(
            "s-bad",
            SubmissionState::Completed,
            1000,
            "TLP:CLEAR",
            "Known malware",
            &sha,
        ))
        .unwrap();

        let bad_file = BadlistEntry {
            id: sha.clone(),
            entry_type: ListEntryType::File,
            hashes: ListHashes {
                sha256: Some(sha.clone()),
                sha1: Some(sha1.clone()),
                md5: Some(md5.clone()),
                ..Default::default()
            },
            tag: None,
            signature: None,
            file: None,
            classification: "TLP:CLEAR".to_string(),
            enabled: true,
            added: now,
            updated: now,
            expiry_ts: Some(now + Duration::days(10)),
            sources: vec![ListSource {
                name: "admin".to_string(),
                source_type: "user".to_string(),
                reason: vec!["Known ransomware".to_string()],
                classification: "TLP:CLEAR".to_string(),
            }],
        };
        db.put_badlist(&bad_file).unwrap();

        let bad_tag = BadlistEntry {
            id: "tag-bad-1".to_string(),
            entry_type: ListEntryType::Tag,
            hashes: Default::default(),
            tag: Some(TagEntry {
                tag_type: "network.static.domain".to_string(),
                value: "c2.evil.example".to_string(),
            }),
            signature: None,
            file: None,
            classification: "TLP:CLEAR".to_string(),
            enabled: true,
            added: now,
            updated: now,
            expiry_ts: None,
            sources: vec![],
        };
        db.put_badlist(&bad_tag).unwrap();

        let safe_sig = SafelistEntry {
            id: "safe-sig-1".to_string(),
            entry_type: ListEntryType::Signature,
            hashes: Default::default(),
            tag: None,
            signature: Some(SignatureEntry {
                name: "Noisy_Rule".to_string(),
            }),
            file: None,
            classification: "TLP:CLEAR".to_string(),
            enabled: true,
            added: now,
            updated: now,
            expiry_ts: None,
            sources: vec![],
        };
        db.put_safelist(&safe_sig).unwrap();

        // Lookup by md5 matches badlist
        assert!(db
            .find_badlist_by_hash(None, None, Some(&md5))
            .unwrap()
            .is_some());
        // Lookup by tag matches badlist
        assert!(db
            .find_badlist_by_tag("network.static.domain", "c2.evil.example")
            .unwrap()
            .is_some());
        // Lookup by signature matches safelist
        assert!(db
            .find_safelist_by_signature("Noisy_Rule")
            .unwrap()
            .is_some());

        // Disabling badlist entry hides it from active lookups
        assert!(db.set_badlist_enabled(&sha, false).unwrap());
        assert!(db
            .find_badlist_by_hash(Some(&sha), None, None)
            .unwrap()
            .is_none());

        // Cross-collection hash search by MD5 finds file, badlist, AND submission!
        let hs = db.hash_search(&md5, None, None).unwrap();
        assert_eq!(hs.sha256.as_deref(), Some(sha.as_str()));
        assert_eq!(hs.files.len(), 1);
        assert_eq!(hs.badlist.len(), 1);
        assert_eq!(hs.submissions.len(), 1);
    }

    #[tokio::test]
    async fn expiry_cleanup_purges_db_and_filestore() {
        let dir = tempdir().unwrap();
        let markings = ClassificationEngine::new(ClassificationDefinition::default_tlp()).unwrap();
        let storage = Storage::in_memory(dir.path(), markings).unwrap();

        let now = Utc::now();
        let past = now - Duration::hours(2);
        let future = now + Duration::hours(24);

        let sha_exp = sample_sha256('f');
        let sha_keep = sample_sha256('0');

        storage
            .filestore
            .put(&sha_exp, b"expired-bytes")
            .await
            .unwrap();
        storage
            .filestore
            .put(&sha_keep, b"live-bytes")
            .await
            .unwrap();

        let mut f_exp = sample_file(&sha_exp, "text/plain", "TLP:CLEAR");
        f_exp.expiry_ts = Some(past);
        storage.db.put_file(&f_exp).unwrap();

        let mut f_keep = sample_file(&sha_keep, "text/plain", "TLP:CLEAR");
        f_keep.expiry_ts = Some(future);
        storage.db.put_file(&f_keep).unwrap();

        let mut s_exp = sample_submission(
            "s-exp",
            SubmissionState::Completed,
            0,
            "TLP:CLEAR",
            "old",
            &sha_exp,
        );
        s_exp.expiry_ts = Some(past);
        storage.db.put_submission(&s_exp).unwrap();

        storage
            .db
            .put_session(&Session {
                token: "tok-expired".to_string(),
                username: "admin".to_string(),
                created_at: past - Duration::hours(1),
                expires_at: past,
                second_factor: false,
                password_change_due: false,
            })
            .unwrap();

        storage.filestore.forget_recent_puts();
        let report = storage.purge_expired(now).await.unwrap();
        assert_eq!(report.submissions, 1);
        assert_eq!(report.files, 1);
        assert_eq!(report.sessions, 1);
        assert_eq!(report.expired_file_sha256s, vec![sha_exp.clone()]);

        assert!(!storage.filestore.exists(&sha_exp).await.unwrap());
        assert!(storage.filestore.exists(&sha_keep).await.unwrap());
        assert!(storage.db.get_file(&sha_exp).unwrap().is_none());
        assert!(storage.db.get_file(&sha_keep).unwrap().is_some());
    }

    #[test]
    fn argon2_admin_seeding_sessions_and_api_keys() {
        let db = Datastore::in_memory().unwrap();

        // First call creates admin; second call is idempotent no-op
        assert!(db
            .seed_default_admin("gantry-secret-pass", "TLP:AMBER+STRICT")
            .unwrap());
        assert!(!db
            .seed_default_admin("different-pass", "TLP:CLEAR")
            .unwrap());

        let mut admin = db.get_user("admin").unwrap().expect("admin should exist");
        assert!(admin.is_admin);
        assert!(admin.is_active);
        assert!(admin.password_hash.starts_with("$argon2"));
        assert!(verify_password("gantry-secret-pass", &admin.password_hash));
        assert!(!verify_password("wrong-pass", &admin.password_hash));

        // JSON serialization of loaded user still MUST NOT expose password_hash!
        let public_json = serde_json::to_string(&admin).unwrap();
        assert!(!public_json.contains("password_hash"));
        assert!(!public_json.contains("$argon2"));

        // Add API key, persist, and authenticate by raw key
        let raw_key = "gnt_live_supersecretapikey123";
        admin.api_keys.insert(
            "cli".to_string(),
            ApiKeyRecord {
                name: "cli".to_string(),
                acl: vec!["R".to_string(), "W".to_string()],
                key_hash: hash_api_key(raw_key),
                created: Utc::now(),
                last_used: None,
                expiry_ts: None,
            },
        );
        db.put_user(&admin).unwrap();

        let (matched_user, matched_key) = db
            .find_user_by_api_key(raw_key)
            .unwrap()
            .expect("API key should authenticate");
        assert_eq!(matched_user.username, "admin");
        assert_eq!(matched_key.name, "cli");
        assert!(db.find_user_by_api_key("wrong_key").unwrap().is_none());

        // Sessions
        let sess = db.create_session("admin", 3600).unwrap();
        assert_eq!(sess.token.len(), 64);
        assert_eq!(db.get_session(&sess.token).unwrap(), Some(sess.clone()));
        assert!(db.delete_session(&sess.token).unwrap());
        assert!(db.get_session(&sess.token).unwrap().is_none());
    }

    #[tokio::test]
    async fn event_hub_global_and_per_submission_broadcast() {
        let hub = EventHub::new();

        let mut live_rx = hub.subscribe_live();
        let mut sub_rx = hub.subscribe_submission("sid-live");
        assert_eq!(hub.active_submission_channels(), 1);

        hub.publish_live(LiveEvent::Heartbeat(serde_json::json!({"ok": true})));
        hub.publish_submission(
            "sid-live",
            SubmissionEvent::Start {
                sid: "sid-live".to_string(),
            },
        );

        let got_live = live_rx.recv().await.unwrap();
        assert!(matches!(got_live, LiveEvent::Heartbeat(_)));

        let got_sub = sub_rx.recv().await.unwrap();
        assert_eq!(
            got_sub,
            SubmissionEvent::Start {
                sid: "sid-live".to_string()
            }
        );

        drop(sub_rx);
        assert_eq!(hub.cleanup_idle_submissions(), 1);
        assert_eq!(hub.active_submission_channels(), 0);
    }

    #[tokio::test]
    async fn persistent_wal_storage_and_advanced_lucene_queries() {
        let dir = tempdir().unwrap();
        let markings = ClassificationEngine::new(ClassificationDefinition::default_tlp()).unwrap();
        let storage = Storage::open(dir.path(), markings).unwrap();

        let sha = sample_sha256('9');
        storage
            .filestore
            .put(&sha, b"MZ\x90\x00test")
            .await
            .unwrap();

        storage
            .db
            .put_submission(&sample_submission(
                "s-safe",
                SubmissionState::Completed,
                -1000,
                "TLP:CLEAR",
                "Safe file http://benign.example/file",
                &sha,
            ))
            .unwrap();
        storage
            .db
            .put_submission(&sample_submission(
                "s-mal",
                SubmissionState::Completed,
                750,
                "TLP:AMBER",
                "Malicious payload",
                &sha,
            ))
            .unwrap();

        // Negative range query
        let safe_subs = storage
            .db
            .search_submissions("score:[-1000 TO -1]", 0, 10, None, None, None)
            .unwrap();
        assert_eq!(safe_subs.total, 1);
        assert_eq!(safe_subs.items[0].sid, "s-safe");

        // Grouped field expression
        let grouped = storage
            .db
            .search_submissions(
                "verdict:(safe OR malicious)",
                0,
                10,
                Some("max_score asc"),
                None,
                None,
            )
            .unwrap();
        assert_eq!(grouped.total, 2);
        assert_eq!(grouped.items[0].sid, "s-safe");
        assert_eq!(grouped.items[1].sid, "s-mal");

        // Bare URL literal + _exists_ + bare TLP literal
        let url_hit = storage
            .db
            .search_submissions("http://benign.example/file", 0, 10, None, None, None)
            .unwrap();
        assert_eq!(url_hit.total, 1);

        let tlp_hit = storage
            .db
            .search_submissions("TLP:AMBER", 0, 10, None, None, None)
            .unwrap();
        assert_eq!(tlp_hit.total, 1);
        assert_eq!(tlp_hit.items[0].sid, "s-mal");

        let exists_hit = storage
            .db
            .search_submissions("_exists_:completed", 0, 10, None, None, None)
            .unwrap();
        assert_eq!(exists_hit.total, 2);

        // Search fields metadata covers all 10 searchable indexes
        let fields_meta = search_fields_metadata();
        assert_eq!(fields_meta.len(), 10);
        assert!(fields_meta.contains_key("submission"));
        assert!(fields_meta.contains_key("alert"));
    }

    #[test]
    fn cdr_policies_crud_seeding_and_default_delete_protection() {
        let db = Datastore::in_memory().unwrap();

        // Migrations automatically seed all 3 built-in policies
        let policies = db.list_cdr_policies().unwrap();
        assert_eq!(policies.len(), 3);
        let names: Vec<&str> = policies.iter().map(|p| p.name.as_str()).collect();
        assert!(names.contains(&"default"));
        assert!(names.contains(&"strict"));
        assert!(names.contains(&"permissive"));

        // Second seed call is idempotent (0 newly inserted)
        assert_eq!(db.seed_default_cdr_policies().unwrap(), 0);

        let strict = db.get_cdr_policy("strict").unwrap().unwrap();
        assert!(strict.is_builtin);
        assert_eq!(strict.ooxml.macros, PolicyAction::Disallow);
        assert_eq!(strict.pdf.javascript, PolicyAction::Disallow);

        // Create and update a custom policy
        let mut custom = CdrPolicy::preset_default();
        custom.name = "finance-gateway".to_string();
        custom.description = "Custom gateway policy".to_string();
        custom.is_builtin = false;
        custom.ooxml.macros = PolicyAction::Disallow;
        custom.pdf.metadata = PolicyAction::Allow;
        db.put_cdr_policy(&custom).unwrap();

        let fetched = db.get_cdr_policy("finance-gateway").unwrap().unwrap();
        assert_eq!(fetched.name, "finance-gateway");
        assert!(!fetched.is_builtin);
        assert_eq!(fetched.ooxml.macros, PolicyAction::Disallow);
        assert_eq!(fetched.pdf.metadata, PolicyAction::Allow);
        assert_eq!(db.list_cdr_policies().unwrap().len(), 4);

        // Update existing custom policy
        let mut updated = fetched;
        updated.pdf.external_links = PolicyAction::Disallow;
        db.put_cdr_policy(&updated).unwrap();
        assert_eq!(
            db.get_cdr_policy("finance-gateway")
                .unwrap()
                .unwrap()
                .pdf
                .external_links,
            PolicyAction::Disallow
        );

        // Refuses deleting "default" (case-insensitive)
        assert!(matches!(
            db.delete_cdr_policy("default"),
            Err(StoreError::InvalidKey(_))
        ));
        assert!(matches!(
            db.delete_cdr_policy("DEFAULT"),
            Err(StoreError::InvalidKey(_))
        ));
        assert!(db.get_cdr_policy("default").unwrap().is_some());

        // Custom policy can be deleted; deleting nonexistent returns false
        assert!(db.delete_cdr_policy("finance-gateway").unwrap());
        assert!(!db.delete_cdr_policy("finance-gateway").unwrap());
        assert!(db.get_cdr_policy("finance-gateway").unwrap().is_none());

        // Deleting a non-default builtin and re-seeding restores only the missing preset
        assert!(db.delete_cdr_policy("permissive").unwrap());
        assert_eq!(db.seed_default_cdr_policies().unwrap(), 1);
        assert!(db.get_cdr_policy("permissive").unwrap().is_some());
    }

    #[test]
    fn create_user_and_add_api_key_reject_duplicates() {
        let db = Datastore::in_memory().unwrap();
        let mut user = gantry_models::User {
            username: "dup".to_string(),
            name: "Original".to_string(),
            email: None,
            classification: "TLP:CLEAR".to_string(),
            roles: vec!["submission_view".to_string()],
            is_admin: false,
            is_active: true,
            password_hash: hash_password("StrongPassword123!").unwrap(),
            api_keys: BTreeMap::new(),
            settings: gantry_models::UserSettings::default(),
            groups: vec![],
            created: Utc::now(),
            last_login: None,
        };
        db.create_user(&user).unwrap();

        // A second create with the same username must not overwrite the account.
        user.name = "Overwritten".to_string();
        let err = db.create_user(&user).unwrap_err();
        assert!(matches!(err, StoreError::Conflict(_)), "{err}");
        assert_eq!(db.get_user("dup").unwrap().unwrap().name, "Original");

        let key = |hash: &str| ApiKeyRecord {
            name: "ci".to_string(),
            acl: vec!["R".to_string()],
            key_hash: hash_api_key(hash),
            created: Utc::now(),
            last_used: None,
            expiry_ts: None,
        };
        assert!(db
            .add_user_api_key("dup", "ci", key("first-raw-key"))
            .unwrap());
        // Re-using a key name must fail instead of silently replacing the existing key.
        let err = db
            .add_user_api_key("dup", "ci", key("second-raw-key"))
            .unwrap_err();
        assert!(matches!(err, StoreError::Conflict(_)), "{err}");
        assert!(db.find_user_by_api_key("first-raw-key").unwrap().is_some());
        assert!(db.find_user_by_api_key("second-raw-key").unwrap().is_none());
    }

    #[test]
    fn a_first_sign_in_never_takes_over_an_account() {
        let db = Datastore::in_memory().unwrap();
        db.seed_default_admin("password", "TLP:RED").unwrap();
        let named = |username: &str| gantry_models::User {
            username: username.to_string(),
            is_admin: false,
            ..db.get_user("admin").unwrap().unwrap()
        };
        let first = |name: &str, subject: &str| {
            db.create_sso_user(&named(name), "agency", "https://idp", subject)
                .unwrap()
        };
        assert_eq!(first("jo", "1"), SsoAccount::Created);
        assert_eq!(
            first("jo2", "1"),
            SsoAccount::AlreadyLinked("jo".to_string())
        );
        assert_eq!(first("JO", "2"), SsoAccount::NameTaken);
        assert_eq!(first("Admin", "3"), SsoAccount::NameTaken);
        assert!(db.delete_user("jo").unwrap());
        assert_eq!(
            first("Jo", "4"),
            SsoAccount::NameTaken,
            "deleted names stay retired"
        );
        assert!(db.get_user("admin").unwrap().unwrap().is_admin);
        assert!(db
            .get_oidc_identity("agency", "https://idp", "2")
            .unwrap()
            .is_none());
    }

    #[test]
    fn an_upgrade_keeps_who_signed_in_with_a_code() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gantry.db");
        let db = Datastore::open(&path).unwrap();
        let mfa = |username: &str| UserMfaRecord {
            username: username.to_string(),
            secret_b32: "GEZDGNBVGY3TQOJQ".to_string(),
            enabled: true,
            enrolled_at: None,
            last_used_step: None,
            recovery_hashes: Vec::new(),
        };
        db.put_user_mfa(&mfa("with-code")).unwrap();
        db.put_user_mfa(&mfa("single-sign-on")).unwrap();
        let people = ["with-code", "single-sign-on", "password-only"];
        let tokens = people.map(|name| db.create_session(name, 3600).unwrap().token);
        drop(db);
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "ALTER TABLE sessions DROP COLUMN second_factor;
             INSERT INTO oidc_identities (provider_id, issuer, subject, username, created_at)
             VALUES ('p', 'i', 's', 'single-sign-on', '2026-01-01T00:00:00Z');",
        )
        .unwrap();
        drop(conn);

        let db = Datastore::open(&path).unwrap();
        let used = |token: &String| db.get_session(token).unwrap().unwrap().second_factor;
        assert_eq!(tokens.each_ref().map(used), [true, false, false]);
        // Turning it off means that the next review needs it to be set up again.
        db.delete_user_mfa("with-code").unwrap();
        assert!(!used(&tokens[0]));
    }

    #[test]
    fn a_transfer_is_reported_when_submitted_and_when_decided() {
        let db = Datastore::in_memory().unwrap();
        let at = |text: &str| -> DateTime<Utc> { text.parse().unwrap() };
        let add = |id: &str, submitted: &str, decided: Option<&str>| {
            let decided = decided.map(|when| {
                serde_json::json!({ "reviewer": "sam", "action": "approve", "decided_at": when })
            });
            let updated = decided
                .as_ref()
                .map_or(submitted, |d| d["decided_at"].as_str().unwrap());
            let item = serde_json::json!({
                "id": id, "filename": "a.txt", "sha256": "a", "size": 1, "submitter": "jo",
                "file_type": "text", "source_domain": "a", "target_domain": "b",
                "classification": "TLP:CLEAR", "target_classification": "TLP:CLEAR",
                "direction": "lateral", "policy_name": "p", "profile_name": "p",
                "created_at": submitted, "updated_at": updated,
                "approvals": Vec::from_iter(&decided),
            });
            db.put_quarantine_item(&serde_json::from_value(item).unwrap())
                .unwrap();
        };
        add("december", "2026-12-31T23:59:59.999999Z", None);
        add("both", "2026-12-30T00:00:00Z", Some("2027-01-02T00:00:00Z"));
        add(
            "january",
            "2027-01-01T00:00:00Z",
            Some("2027-01-31T23:59:59.5Z"),
        );
        add("late", "2026-12-01T00:00:00Z", Some("2027-02-01T00:00:00Z"));
        let report = |from: &str, to: &str| {
            let items = db.quarantine_items_in_period(Some(at(from)), Some(at(to)));
            let ids: Vec<_> = items.unwrap().into_iter().map(|item| item.id).collect();
            ids.join(" ")
        };
        let december = report("2026-12-01T00:00:00Z", "2026-12-31T23:59:59.999999999Z");
        assert_eq!(december, "late both december");
        let january = report("2027-01-01T00:00:00Z", "2027-01-31T23:59:59.999999999Z");
        assert_eq!(january, "both january");
        assert_eq!(db.quarantine_items_in_period(None, None).unwrap().len(), 4);
    }

    #[test]
    fn working_shares_come_first_and_hidden_ones_are_not_counted() {
        let db = Datastore::in_memory().unwrap();
        let add = |id: &str, days_ago: i64, extra: serde_json::Value| {
            let mut share = serde_json::json!({
                "id": id, "entity_name": "Partner", "created_by": "jo", "classification": "TLP:CLEAR",
                "expires_at": Utc::now() + Duration::days(1),
                "created_at": Utc::now() - Duration::days(days_ago),
            });
            let extra = extra.as_object().unwrap().clone();
            share.as_object_mut().unwrap().extend(extra);
            let mut share: gantry_models::ExternalShare = serde_json::from_value(share).unwrap();
            share.token_hash = id.to_string();
            db.put_external_share(&share).unwrap();
        };
        add("works", 9, serde_json::json!({}));
        add("revoked", 1, serde_json::json!({ "revoked": true }));
        add(
            "expired",
            2,
            serde_json::json!({ "expires_at": Utc::now() - Duration::days(1) }),
        );
        add(
            "hidden",
            0,
            serde_json::json!({ "classification": "TLP:RED" }),
        );
        let page = |offset, limit| {
            let may_see = |marking: &str| marking != "TLP:RED";
            let (shares, total) = db
                .list_external_shares_page(None, false, may_see, offset, limit)
                .unwrap();
            let ids: Vec<_> = shares.into_iter().map(|share| share.id).collect();
            (ids.join(" "), total)
        };
        assert_eq!(page(0, 2), ("works revoked".to_string(), 3));
        assert_eq!(page(2, 2), ("expired".to_string(), 3));
        let nobody = db.list_external_shares_page(None, true, |_| false, 0, 9);
        assert_eq!(nobody.unwrap(), (Vec::new(), 0));
    }

    #[test]
    fn a_session_ends_when_nobody_uses_it() {
        let db = Datastore::in_memory().unwrap();
        let session = |minutes_ago: i64| {
            let session = Session {
                token: format!("token-{minutes_ago}"),
                username: "alice".to_string(),
                created_at: Utc::now() - Duration::minutes(minutes_ago),
                expires_at: Utc::now() + Duration::hours(8),
                second_factor: false,
                password_change_due: false,
            };
            db.put_session(&session).unwrap();
            session.token
        };
        let limit = 15 * 60;

        // A page that refreshes itself can use the session, but does not keep it alive.
        let open = session(14);
        assert!(db
            .get_active_session(&open, limit, false)
            .unwrap()
            .is_some());
        assert!(db
            .get_active_session(&open, 13 * 60, false)
            .unwrap()
            .is_none());
        assert!(db.get_session(&open).unwrap().is_none(), "it is deleted");

        // A person does.
        let used = session(14);
        assert!(db.get_active_session(&used, limit, true).unwrap().is_some());
        assert!(db.get_active_session(&used, 60, false).unwrap().is_some());

        // Coming back too late does not revive it.
        let left = session(16);
        assert!(db.get_active_session(&left, limit, true).unwrap().is_none());
        assert!(db.get_active_session(&left, limit, true).unwrap().is_none());

        // No limit.
        let unlimited = session(600);
        assert!(db
            .get_active_session(&unlimited, 0, false)
            .unwrap()
            .is_some());
    }

    #[test]
    fn hashed_sessions_indexed_api_keys_debounced_last_used_audit_log_and_siem_sinks() {
        let db = Datastore::in_memory().unwrap();

        // 1. Sessions are stored as SHA-256 hashes (never plaintext) and retrieved by raw token
        let session = db.create_session("alice", 3600).unwrap();
        let fetched = db.get_session(&session.token).unwrap().unwrap();
        assert_eq!(fetched.username, "alice");
        assert_eq!(fetched.token, session.token);
        // Searching with the SHA-256 hash itself must NOT match a valid raw token (no Pass-the-Hash)
        let hashed = hash_api_key(&session.token);
        assert_ne!(hashed, session.token);
        assert!(db.get_session(&hashed).unwrap().is_none());
        assert!(!db.delete_session(&hashed).unwrap());
        assert!(db.delete_session(&session.token).unwrap());
        assert!(db.get_session(&session.token).unwrap().is_none());

        // 2. Indexed api_keys table + debounced touch_api_key_last_used
        let raw_key = "devkey:super-secret-random-token-123456";
        let key_hash = hash_api_key(raw_key);
        let mut api_keys = BTreeMap::new();
        api_keys.insert(
            "devkey".to_string(),
            gantry_models::ApiKeyRecord {
                name: "devkey".to_string(),
                acl: vec!["R".to_string(), "W".to_string()],
                key_hash: key_hash.clone(),
                created: Utc::now(),
                last_used: None,
                expiry_ts: None,
            },
        );
        let user = gantry_models::User {
            username: "alice".to_string(),
            name: "Alice".to_string(),
            email: Some("alice@example.com".to_string()),
            classification: "TLP:AMBER".to_string(),
            roles: vec!["submission_view".to_string()],
            is_admin: false,
            is_active: true,
            password_hash: hash_password("StrongPassword123!").unwrap(),
            api_keys,
            settings: gantry_models::UserSettings::default(),
            groups: vec![],
            created: Utc::now(),
            last_login: None,
        };
        db.put_user(&user).unwrap();

        let (found_user, found_rec) = db.find_user_by_api_key(raw_key).unwrap().unwrap();
        assert_eq!(found_user.username, "alice");
        assert_eq!(found_rec.name, "devkey");

        let t0 = Utc::now();
        // First touch writes
        assert!(db.touch_api_key_last_used(&key_hash, t0).unwrap());
        // Touch within 5 minutes is debounced (no write)
        assert!(!db
            .touch_api_key_last_used(&key_hash, t0 + chrono::Duration::seconds(60))
            .unwrap());
        // Touch after 5 minutes writes again
        let t2 = t0 + chrono::Duration::minutes(6);
        assert!(db.touch_api_key_last_used(&key_hash, t2).unwrap());
        // get_user overlays the updated last_used timestamp
        let reloaded = db.get_user("alice").unwrap().unwrap();
        assert!(reloaded.api_keys["devkey"].last_used.is_some());

        // 3. Immutable audit_log append & filtered pagination
        let e1 = db
            .append_audit_log(
                "admin",
                "auth.login",
                "admin",
                "success",
                serde_json::json!({"ip": "127.0.0.1"}),
            )
            .unwrap();
        let e2 = db
            .append_audit_log(
                "admin",
                "cdr.policy.save",
                "strict",
                "success",
                serde_json::json!({}),
            )
            .unwrap();
        assert!(e2.id > e1.id);
        let (all_logs, total) = db.list_audit_logs(50, 0, None).unwrap();
        assert_eq!(total, 2);
        assert_eq!(all_logs[0].action, "cdr.policy.save");
        let (auth_logs, auth_total) = db.list_audit_logs(50, 0, Some("auth.*")).unwrap();
        assert_eq!(auth_total, 1);
        assert_eq!(auth_logs[0].action, "auth.login");

        // 4. Persisted siem_sinks CRUD
        let sink_row = SiemSinkRow {
            id: "siem-1".to_string(),
            name: "Primary Sentinel".to_string(),
            kind: "cef_syslog".to_string(),
            enabled: true,
            config_json: r#"{"id":"siem-1"}"#.to_string(),
            updated_at: Utc::now(),
        };
        db.put_siem_sink(&sink_row).unwrap();
        assert_eq!(db.list_siem_sinks().unwrap().len(), 1);
        assert!(db.delete_siem_sink("siem-1").unwrap());
        assert!(db.list_siem_sinks().unwrap().is_empty());

        // 5. SQL-native access_lvl classification filtering under default TLP
        let markings = ClassificationEngine::default();
        let s_clear = sample_submission(
            "sid-clear",
            SubmissionState::Completed,
            10,
            "TLP:CLEAR",
            "public report",
            &sample_sha256('a'),
        );
        let s_red = sample_submission(
            "sid-red",
            SubmissionState::Completed,
            800,
            "TLP:RED",
            "classified incident",
            &sample_sha256('b'),
        );
        db.put_submission(&s_clear).unwrap();
        db.put_submission(&s_red).unwrap();

        let clear_res = db
            .search_submissions("*", 0, 50, None, Some("TLP:CLEAR"), Some(&markings))
            .unwrap();
        assert_eq!(clear_res.total, 1);
        assert_eq!(clear_res.items[0].sid, "sid-clear");

        let red_res = db
            .search_submissions("*", 0, 50, None, Some("TLP:RED"), Some(&markings))
            .unwrap();
        assert_eq!(red_res.total, 2);
    }

    #[tokio::test]
    async fn housekeeping_leaves_a_blob_that_was_just_stored() {
        let dir = tempdir().unwrap();
        let storage = Storage::open(dir.path(), ClassificationEngine::default()).unwrap();
        let sha = sample_sha256('a');
        // A blob is stored before the row that references it exists.
        storage.filestore.put(&sha, b"in flight").await.unwrap();
        storage.filestore.defer_delete(sha.clone());
        storage.purge_expired(Utc::now()).await.unwrap();
        assert!(storage.filestore.exists(&sha).await.unwrap());
        // It is still collected later if nothing came to use it.
        storage.filestore.forget_recent_puts();
        storage.purge_expired(Utc::now()).await.unwrap();
        assert!(!storage.filestore.exists(&sha).await.unwrap());
    }

    #[test]
    fn a_deferred_diode_bundle_is_accepted_after_a_newer_one() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path(), ClassificationEngine::default()).unwrap();
        let db = &storage.db;
        db.defer_diode_receive_sequence("low", 1).unwrap();
        db.defer_diode_receive_sequence("low", 1).unwrap();
        assert!(
            db.record_diode_receive_sequence("low", 2, None)
                .unwrap()
                .accepted
        );
        let first = db.record_diode_receive_sequence("low", 1, None).unwrap();
        assert!(first.accepted);
        assert!(first.outstanding_missing_sequences.is_empty());
        // A long outage does not make it forget any.
        for seq in 1..=4_100 {
            db.defer_diode_receive_sequence("outage", seq).unwrap();
        }
        let newest = db
            .record_diode_receive_sequence("outage", 4_101, None)
            .unwrap();
        assert!(newest.accepted);
        let last = db
            .record_diode_receive_sequence("outage", 4_100, None)
            .unwrap();
        assert!(last.accepted);

        // Deferring a used number must not open it again.
        db.defer_diode_receive_sequence("low", 1).unwrap();
        assert!(
            db.record_diode_receive_sequence("low", 1, None)
                .unwrap()
                .duplicate
        );

        // A channel that starts at a higher number does not call the earlier ones missing.
        let late = db.record_diode_receive_sequence("other", 7, None).unwrap();
        assert!(late.outstanding_missing_sequences.is_empty());
    }

    #[test]
    fn sending_and_receiving_on_a_channel_of_one_name_count_apart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gantry.db");
        let db = Datastore::open(&path).unwrap();
        assert_eq!(db.next_diode_send_sequence("north").unwrap(), 1);
        assert_eq!(db.next_diode_send_sequence("north").unwrap(), 2);
        let receive = |db: &Datastore, channel: &str, seq| {
            db.record_diode_receive_sequence(channel, seq, None)
                .unwrap()
        };
        assert!(receive(&db, "north", 1).accepted);
        assert_eq!(db.next_diode_send_sequence("north").unwrap(), 3);
        assert!(receive(&db, "north", 2).accepted);

        // One count from an older version goes on in the directions that it was used for.
        db.append_audit_log(
            "admin",
            "diode.package",
            "both",
            "success",
            serde_json::json!({}),
        )
        .unwrap();
        drop(db);
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "DROP TABLE diode_channels;
             CREATE TABLE diode_channels (
                channel_id TEXT PRIMARY KEY, direction TEXT NOT NULL,
                last_sequence INTEGER NOT NULL DEFAULT 0, duplicate_count INTEGER NOT NULL DEFAULT 0,
                missing_json TEXT NOT NULL DEFAULT '[]', seen_json TEXT NOT NULL DEFAULT '[]',
                updated_at TEXT NOT NULL);
             INSERT INTO diode_channels VALUES
                ('out', 'send', 5, 0, '[]', '[]', '2026-01-01T00:00:00Z'),
                ('in', 'receive', 6, 1, '[4]', '[5,6]', '2026-01-01T00:00:00Z'),
                ('both', 'receive', 7, 0, '[]', '[7]', '2026-01-01T00:00:00Z');",
        )
        .unwrap();
        drop(conn);
        let db = Datastore::open(&path).unwrap();
        let channels = db.list_diode_channels().unwrap();
        let shown: Vec<_> = channels
            .iter()
            .map(|c| (c.channel_id.as_str(), c.direction.as_str(), c.last_sequence))
            .collect();
        let expected = [
            ("both", "receive", 7),
            ("both", "send", 7),
            ("in", "receive", 6),
            ("out", "send", 5),
        ];
        assert_eq!(shown, expected);
        assert_eq!(db.next_diode_send_sequence("both").unwrap(), 8);
        assert!(receive(&db, "in", 4).accepted);
        assert!(receive(&db, "in", 6).duplicate);
    }

    #[tokio::test]
    async fn a_file_that_changed_on_disk_is_not_handed_out() {
        let dir = tempdir().unwrap();
        let store = LocalFileStore::new(dir.path()).unwrap();
        let data = b"Approved for release".to_vec();
        let sha = sha256_of(&data);
        store.put(&sha, &data).await.unwrap();
        let path = store.shard_path(&sha).unwrap();

        std::fs::write(&path, b"Approved for releasE").unwrap();
        assert!(matches!(store.get(&sha).await, Err(StoreError::Damaged(_))));

        // One that was cut short is replaced when the same file arrives again.
        std::fs::write(&path, b"Appr").unwrap();
        assert!(store.get(&sha).await.is_err());
        store.put(&sha, &data).await.unwrap();
        assert_eq!(store.get(&sha).await.unwrap(), Some(data));

        // Large files are checked on another thread.
        let large = vec![7u8; 3 * 1024 * 1024];
        let sha = sha256_of(&large);
        store.put(&sha, &large).await.unwrap();
        assert_eq!(store.get(&sha).await.unwrap(), Some(large.clone()));
        std::fs::write(store.shard_path(&sha).unwrap(), &large[1..]).unwrap();
        assert!(store.get(&sha).await.is_err());
    }

    #[tokio::test]
    async fn a_file_that_looks_encrypted_can_be_read_after_encryption_is_turned_on() {
        let dir = tempdir().unwrap();
        let data = [b"GNTE1".as_slice(), &[1; 64]].concat();
        let sha = sha256_of(&data);
        let plain = LocalFileStore::new(dir.path()).unwrap();
        plain.put(&sha, &data).await.unwrap();
        let encrypting =
            LocalFileStore::new_with_cipher(dir.path(), Some(AtRestCipher::generate())).unwrap();
        assert_eq!(encrypting.get(&sha).await.unwrap(), Some(data));
    }

    #[test]
    fn data_is_only_opened_with_the_key_it_was_encrypted_with() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("gantry.db");
        let open = |cipher: Option<&AtRestCipher>| {
            Datastore::open_with_cipher(&path, cipher.cloned()).unwrap()
        };
        let (first, second) = (AtRestCipher::generate(), AtRestCipher::generate());

        // Encryption can be turned on later.
        open(None).verify_or_store_master_key(false).unwrap();
        open(Some(&first))
            .verify_or_store_master_key(false)
            .unwrap();
        open(Some(&first))
            .verify_or_store_master_key(false)
            .unwrap();

        for wrong in [None, Some(&second)] {
            let refused = open(wrong).verify_or_store_master_key(false).unwrap_err();
            assert!(refused.to_string().contains(first.key_id()), "{refused}");
        }
        // A missing key file is not replaced.
        assert!(AtRestCipher::from_env_or_file(dir.path(), true).is_err());
        assert!(!dir.path().join("gantry.master.key").exists());

        open(Some(&second))
            .verify_or_store_master_key(true)
            .unwrap();
        open(Some(&second))
            .verify_or_store_master_key(false)
            .unwrap();
        open(None).verify_or_store_master_key(true).unwrap();
        open(None).verify_or_store_master_key(false).unwrap();
        let created = AtRestCipher::from_env_or_file(dir.path(), true).unwrap();
        assert!(created.is_some());
    }

    #[test]
    fn the_key_of_data_from_before_it_was_recorded_is_found_in_the_data() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("gantry.db");
        let cipher = AtRestCipher::generate();
        let sink = SiemSinkRow {
            id: "siem".to_string(),
            name: "SIEM".to_string(),
            kind: "webhook".to_string(),
            enabled: true,
            config_json: "{}".to_string(),
            updated_at: Utc::now(),
        };
        Datastore::open_with_cipher(&path, Some(cipher.clone()))
            .unwrap()
            .put_siem_sink(&sink)
            .unwrap();
        let refused = Datastore::open_with_cipher(&path, None)
            .unwrap()
            .verify_or_store_master_key(false)
            .unwrap_err();
        assert!(refused.to_string().contains(cipher.key_id()), "{refused}");
    }

    #[test]
    fn audit_entries_that_could_not_be_written_are_counted_and_reported_afterwards() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("gantry.db");
        let db = Datastore::open(&path).unwrap();
        let write = || db.append_audit_log("jo", "transfer.download", "tx-1", "success", json!({}));
        let disk = rusqlite::Connection::open(&path).unwrap();
        write().unwrap();
        db.ensure_audit_log_works().unwrap();
        assert_eq!(db.list_audit_logs(10, 0, None).unwrap().0.len(), 1);

        disk.execute_batch(
            "CREATE TRIGGER full BEFORE INSERT ON audit_log
             BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END;",
        )
        .unwrap();
        assert!(write().is_err() && write().is_err());
        assert!(db.ensure_audit_log_works().is_err());
        assert_eq!(db.audit_write_failures(), 2);

        disk.execute_batch("DROP TRIGGER full").unwrap();
        db.ensure_audit_log_works().unwrap();
        db.ensure_audit_log_works().unwrap();
        let (entries, _) = db.list_audit_logs(10, 0, None).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].action, "audit.restored");
        assert_eq!(entries[0].detail["entries_missing"], 2);
    }

    #[test]
    fn a_search_understands_dates_and_text_with_colons() {
        let db = Datastore::in_memory().unwrap();
        for (sid, day, description, classification) in [
            (
                "s23",
                "2026-12-23T23:59:59.5Z",
                "Invoice to pay",
                "OFFICIAL",
            ),
            (
                "s24",
                "2026-12-24T18:00:00Z",
                "From 2001:db8::1",
                "OFFICIAL: Sensitive",
            ),
            ("s25", "2026-12-25T00:00:00Z", r"In C:\Users\jo", "SECRET"),
        ] {
            let sha = sample_sha256('1');
            let state = SubmissionState::Completed;
            let mut sub = sample_submission(sid, state, 0, classification, description, &sha);
            sub.times.submitted = day.parse().unwrap();
            db.put_submission(&sub).unwrap();
        }
        let find = |query: &str| {
            let sort = Some("created asc");
            let found = db.search_submissions(query, 0, 10, sort, None, None);
            found.map(|r| r.items.into_iter().map(|s| s.sid).collect::<Vec<_>>())
        };
        for (query, expected) in [
            // The last day of a range is part of it.
            ("created:[2026-12-23 TO 2026-12-24]", &["s23", "s24"][..]),
            ("created:{2026-12-23 TO 2026-12-25}", &["s24"]),
            ("created:>2026-12-24", &["s25"]),
            ("created:>=2026-12-24", &["s24", "s25"]),
            ("created:<2026-12-24", &["s23"]),
            ("created:<=2026-12-24", &["s23", "s24"]),
            ("created:2026-12-24", &["s24"]),
            ("created:2026-12", &["s23", "s24", "s25"]),
            ("created:2026-12-2*", &["s23", "s24", "s25"]),
            ("created:\"2026-12-24 18:00\"", &["s24"]),
            ("created:2026-12-24T18:00:00Z", &["s24"]),
            (
                "created:[2026-12-25T00:00+11:00 TO 2026-12-25T10:59+11:00]",
                &["s24"],
            ),
            ("NOT created:2026-12-24", &["s23", "s25"]),
            ("created:<now-1000y", &[]),
            ("invoice to pay", &["s23"]),
            ("description:to", &["s23"]),
            ("OFFICIAL: Sensitive", &["s24"]),
            ("classification:official:sensitive", &["s24"]),
            (
                "classification:(OFFICIAL OR OFFICIAL: Sensitive)",
                &["s23", "s24"],
            ),
            ("2001:db8::1", &["s24"]),
            (r"C:\Users", &["s25"]),
        ] {
            assert_eq!(find(query).unwrap(), expected, "{query}");
        }
        let unknown = find("created:>yesterday").unwrap_err().to_string();
        assert!(unknown.contains("2026-12-24T09:30"), "{unknown}");
    }

    #[test]
    fn a_search_of_everything_reports_a_query_that_no_index_understands() {
        let db = Datastore::in_memory().unwrap();
        let find = |query: &str| db.search_index("all", query, 0, 10, None, None, None);
        assert!(find("owner:(jo").is_err());
        assert!(find("\"open").is_err());
        // Only some indexes have a number called `score`.
        assert_eq!(find("score:high").unwrap().total, 0);
    }
}
