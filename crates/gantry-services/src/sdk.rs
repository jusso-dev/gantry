use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use gantry_markings::ClassificationEngine;
use gantry_models::{
    BodyFormat, FileInfo, Heuristic, ListEntryType, ListSource, ResultSection, SectionHeuristic,
    ServiceParam, ServiceParamType, ServiceSpec, ServiceStage, ServiceStats, Signature, Stats,
    DEFAULT_CLASSIFICATION,
};
use serde::{Deserialize, Serialize};

/// Metadata returned when a hash or tag matches a badlist or safelist entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListMatch {
    pub id: String,
    pub entry_type: ListEntryType,
    pub matched_value: String,
    pub classification: String,
    #[serde(default)]
    pub sources: Vec<ListSource>,
}

impl ListMatch {
    /// Collect all source names from this match.
    pub fn source_names(&self) -> Vec<String> {
        self.sources.iter().map(|s| s.name.clone()).collect()
    }

    /// Collect all deduplicated reason strings across all sources.
    pub fn reasons(&self) -> Vec<String> {
        let mut out = Vec::new();
        for src in &self.sources {
            for r in &src.reason {
                if !out.contains(r) {
                    out.push(r.clone());
                }
            }
        }
        out
    }

    /// Check whether this match's top-level classification is accessible at `user_c12n`.
    /// Fails closed (`false`) if either classification string is empty or invalid.
    pub fn is_accessible(&self, user_c12n: &str, engine: &ClassificationEngine) -> bool {
        if user_c12n.trim().is_empty() || self.classification.trim().is_empty() {
            return false;
        }
        engine
            .is_accessible(user_c12n, &self.classification)
            .unwrap_or(false)
    }

    /// Return only the `ListSource` provenance entries accessible at `user_c12n`.
    /// Sources with empty classification inherit `self.classification`; invalid markings fail closed.
    pub fn filtered_sources(
        &self,
        user_c12n: &str,
        engine: &ClassificationEngine,
    ) -> Vec<ListSource> {
        if user_c12n.trim().is_empty() {
            return Vec::new();
        }
        self.sources
            .iter()
            .filter(|src| {
                let src_c12n = if src.classification.trim().is_empty() {
                    self.classification.as_str()
                } else {
                    src.classification.as_str()
                };
                !src_c12n.trim().is_empty()
                    && engine.is_accessible(user_c12n, src_c12n).unwrap_or(false)
            })
            .cloned()
            .collect()
    }

    /// Compute the dominant classification across `self.classification` and every included
    /// `ListSource.classification`. Fails closed to `engine.restricted()` on error.
    pub fn effective_classification(&self, engine: &ClassificationEngine) -> String {
        let mut current = match engine.normalize_classification(&self.classification, false) {
            Ok(norm) => norm,
            Err(_) => return engine.restricted().to_string(),
        };
        for src in &self.sources {
            if src.classification.trim().is_empty() {
                continue;
            }
            match engine.max_classification(&current, &src.classification) {
                Ok(maxed) => current = maxed,
                Err(_) => return engine.restricted().to_string(),
            }
        }
        current
    }

    /// Filter this match and its provenance sources against `user_c12n` clearance.
    /// Returns `None` if the entry itself is inaccessible or if all of its sources exceed clearance.
    /// On success, the returned match's `classification` is elevated to the max across the entry
    /// and all retained sources.
    pub fn filtered_for_clearance(
        &self,
        user_c12n: &str,
        engine: &ClassificationEngine,
    ) -> Option<Self> {
        if !self.is_accessible(user_c12n, engine) {
            return None;
        }
        let accessible_sources = self.filtered_sources(user_c12n, engine);
        if !self.sources.is_empty() && accessible_sources.is_empty() {
            return None;
        }
        let mut filtered = self.clone();
        filtered.sources = accessible_sources;
        filtered.classification = filtered.effective_classification(engine);
        if !engine
            .is_accessible(user_c12n, &filtered.classification)
            .unwrap_or(false)
        {
            return None;
        }
        Some(filtered)
    }
}

/// A match, no match, or the reason the list could not be read.
pub type ListLookupResult = anyhow::Result<Option<ListMatch>>;

/// Decoupled lookup interface for badlist and safelist entries.
/// Implemented by `gantry-core` against `gantry-store` without coupling `gantry-services` to storage.
#[async_trait]
pub trait ListLookup: Send + Sync {
    async fn check_badlist_hash(&self, sha256: &str, sha1: &str, md5: &str) -> ListLookupResult;
    async fn check_safelist_hash(&self, sha256: &str, sha1: &str, md5: &str) -> ListLookupResult;
    async fn check_badlist_tag(&self, tag_type: &str, value: &str) -> ListLookupResult;
    async fn check_safelist_tag(&self, tag_type: &str, value: &str) -> ListLookupResult;
}

/// No-op `ListLookup` implementation that never matches anything.
#[derive(Debug, Default, Clone)]
pub struct NoopListLookup;

#[async_trait]
impl ListLookup for NoopListLookup {
    async fn check_badlist_hash(&self, _sha256: &str, _sha1: &str, _md5: &str) -> ListLookupResult {
        Ok(None)
    }

    async fn check_safelist_hash(
        &self,
        _sha256: &str,
        _sha1: &str,
        _md5: &str,
    ) -> ListLookupResult {
        Ok(None)
    }

    async fn check_badlist_tag(&self, _tag_type: &str, _value: &str) -> ListLookupResult {
        Ok(None)
    }

    async fn check_safelist_tag(&self, _tag_type: &str, _value: &str) -> ListLookupResult {
        Ok(None)
    }
}

/// In-memory `ListLookup` useful for tests and standalone execution.
#[derive(Debug, Default, Clone)]
pub struct InMemoryListLookup {
    pub badlist_hashes: BTreeMap<String, ListMatch>,
    pub safelist_hashes: BTreeMap<String, ListMatch>,
    pub badlist_tags: BTreeMap<(String, String), ListMatch>,
    pub safelist_tags: BTreeMap<(String, String), ListMatch>,
}

impl InMemoryListLookup {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_badlist_hash(&mut self, hash: impl Into<String>, entry: ListMatch) {
        self.badlist_hashes
            .insert(hash.into().to_ascii_lowercase(), entry);
    }

    pub fn add_safelist_hash(&mut self, hash: impl Into<String>, entry: ListMatch) {
        self.safelist_hashes
            .insert(hash.into().to_ascii_lowercase(), entry);
    }

    pub fn add_badlist_tag(
        &mut self,
        tag_type: impl Into<String>,
        value: impl Into<String>,
        entry: ListMatch,
    ) {
        self.badlist_tags
            .insert((tag_type.into(), value.into()), entry);
    }

    pub fn add_safelist_tag(
        &mut self,
        tag_type: impl Into<String>,
        value: impl Into<String>,
        entry: ListMatch,
    ) {
        self.safelist_tags
            .insert((tag_type.into(), value.into()), entry);
    }
}

#[async_trait]
impl ListLookup for InMemoryListLookup {
    async fn check_badlist_hash(&self, sha256: &str, sha1: &str, md5: &str) -> ListLookupResult {
        for h in [sha256, sha1, md5] {
            let norm = h.trim().to_ascii_lowercase();
            if !norm.is_empty() {
                if let Some(m) = self.badlist_hashes.get(&norm) {
                    return Ok(Some(m.clone()));
                }
            }
        }
        Ok(None)
    }

    async fn check_safelist_hash(&self, sha256: &str, sha1: &str, md5: &str) -> ListLookupResult {
        for h in [sha256, sha1, md5] {
            let norm = h.trim().to_ascii_lowercase();
            if !norm.is_empty() {
                if let Some(m) = self.safelist_hashes.get(&norm) {
                    return Ok(Some(m.clone()));
                }
            }
        }
        Ok(None)
    }

    async fn check_badlist_tag(&self, tag_type: &str, value: &str) -> ListLookupResult {
        Ok(self
            .badlist_tags
            .get(&(tag_type.to_string(), value.to_string()))
            .cloned())
    }

    async fn check_safelist_tag(&self, tag_type: &str, value: &str) -> ListLookupResult {
        Ok(self
            .safelist_tags
            .get(&(tag_type.to_string(), value.to_string()))
            .cloned())
    }
}

/// Decoupled provider of currently deployed detection signatures (e.g., YARA rules).
pub trait SignatureProvider: Send + Sync {
    fn deployed_signatures(&self) -> Vec<Signature>;
}

/// Static in-memory signature provider.
#[derive(Debug, Default, Clone)]
pub struct StaticSignatureProvider {
    signatures: Vec<Signature>,
}

impl StaticSignatureProvider {
    pub fn new(signatures: Vec<Signature>) -> Self {
        Self { signatures }
    }
}

impl SignatureProvider for StaticSignatureProvider {
    fn deployed_signatures(&self) -> Vec<Signature> {
        self.signatures.clone()
    }
}

/// Provider returning Gantry's built-in default YARA signatures.
#[derive(Debug, Default, Clone)]
pub struct DefaultSignatureProvider;

impl SignatureProvider for DefaultSignatureProvider {
    fn deployed_signatures(&self) -> Vec<Signature> {
        crate::yara_scanner::default_signatures()
    }
}

/// Context passed to a `GantryService` when analyzing a single file.
pub struct ServiceRequest {
    pub sid: String,
    pub sha256: String,
    pub file_name: String,
    pub file_bytes: Arc<Vec<u8>>,
    pub file_info: FileInfo,
    pub depth: u32,
    pub max_depth: u32,
    pub deep_scan: bool,
    pub service_params: BTreeMap<String, serde_json::Value>,
    pub temp_data: BTreeMap<String, serde_json::Value>,
    pub lists: Arc<dyn ListLookup>,
    pub signatures: Arc<dyn SignatureProvider>,
}

impl ServiceRequest {
    /// Read a string service parameter by key.
    pub fn param_str(&self, key: &str) -> Option<&str> {
        self.service_params.get(key).and_then(|v| v.as_str())
    }

    /// Read a boolean service parameter with a default fallback.
    pub fn param_bool(&self, key: &str, default: bool) -> bool {
        self.service_params
            .get(key)
            .and_then(|v| v.as_bool())
            .unwrap_or(default)
    }

    /// Read an unsigned integer service parameter with a default fallback.
    pub fn param_usize(&self, key: &str, default: usize) -> usize {
        self.service_params
            .get(key)
            .and_then(|v| v.as_u64())
            .map(|n| n as usize)
            .unwrap_or(default)
    }

    /// Whether extracting child files is still within the submission's `max_depth`.
    pub fn can_extract_more(&self) -> bool {
        self.depth < self.max_depth
    }

    /// Effective classification clearance of the submission/file being analyzed.
    pub fn classification(&self) -> &str {
        let c = self.file_info.classification.trim();
        if c.is_empty() {
            DEFAULT_CLASSIFICATION
        } else {
            c
        }
    }
}

/// Child file extracted or attached as a supplementary artifact during analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedArtifact {
    pub name: String,
    pub data: Vec<u8>,
    pub description: String,
    pub is_supplementary: bool,
    pub classification: Option<String>,
}

/// Structured output returned by a `GantryService`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ServiceOutput {
    pub sections: Vec<ResultSection>,
    pub extracted: Vec<ExtractedArtifact>,
    pub drop_file: bool,
    pub temp_data_updates: BTreeMap<String, serde_json::Value>,
}

impl ServiceOutput {
    /// Sum heuristic scores across all top-level sections and their subsections.
    pub fn total_score(&self) -> i32 {
        self.sections
            .iter()
            .map(ResultSection::total_score)
            .fold(0i32, i32::saturating_add)
    }
}

/// Ergonomic builder for constructing `ResultSection` trees.
#[derive(Debug, Clone)]
pub struct SectionBuilder {
    section: ResultSection,
}

impl SectionBuilder {
    pub fn new(title_text: impl Into<String>) -> Self {
        Self {
            section: ResultSection::new(title_text),
        }
    }

    /// Set a plain `TEXT` body.
    pub fn text(mut self, body: impl Into<String>) -> Self {
        let s = body.into();
        self.section.body_format = BodyFormat::Text;
        self.section.body = if s.is_empty() { None } else { Some(s) };
        self
    }

    /// Set a preformatted `MEMORY_DUMP` body.
    pub fn memory_dump(mut self, body: impl Into<String>) -> Self {
        let s = body.into();
        self.section.body_format = BodyFormat::MemoryDump;
        self.section.body = if s.is_empty() { None } else { Some(s) };
        self
    }

    /// Set a `KEY_VALUE` body serialized from any serializable map/object.
    pub fn key_value<T: Serialize>(mut self, value: &T) -> Self {
        self.section.body_format = BodyFormat::KeyValue;
        self.section.body = serde_json::to_string(value).ok();
        self
    }

    /// Set an `ORDERED_KEY_VALUE` body from ordered `(key, value)` pairs.
    pub fn ordered_key_value(mut self, pairs: Vec<(String, serde_json::Value)>) -> Self {
        self.section.body_format = BodyFormat::OrderedKeyValue;
        self.section.body = serde_json::to_string(&pairs).ok();
        self
    }

    /// Set a `TABLE` body serialized from a slice of row structs/maps.
    pub fn table<T: Serialize>(mut self, rows: &[T]) -> Self {
        self.section.body_format = BodyFormat::Table;
        self.section.body = serde_json::to_string(rows).ok();
        self
    }

    /// Set a `PROCESS_TREE` body serialized from a slice of process tree node structs.
    pub fn process_tree<T: Serialize>(mut self, nodes: &[T]) -> Self {
        self.section.body_format = BodyFormat::ProcessTree;
        self.section.body = serde_json::to_string(nodes).ok();
        self
    }

    /// Set an arbitrary `JSON` body.
    pub fn json<T: Serialize>(mut self, value: &T) -> Self {
        self.section.body_format = BodyFormat::Json;
        self.section.body = serde_json::to_string(value).ok();
        self
    }

    /// Set a `GRAPH_DATA` colormap body (e.g., block-entropy histogram).
    pub fn graph_data(mut self, domain: [f64; 2], values: Vec<f64>) -> Self {
        let payload = serde_json::json!({
            "type": "colormap",
            "data": {
                "domain": domain,
                "values": values,
            }
        });
        self.section.body_format = BodyFormat::GraphData;
        self.section.body = serde_json::to_string(&payload).ok();
        self
    }

    /// Set a `URL` body from `(url, optional_label)` pairs.
    pub fn urls(mut self, items: &[(String, Option<String>)]) -> Self {
        let arr: Vec<serde_json::Value> = items
            .iter()
            .map(|(url, name)| match name {
                Some(n) => serde_json::json!({"url": url, "name": n}),
                None => serde_json::json!({"url": url}),
            })
            .collect();
        self.section.body_format = BodyFormat::Url;
        self.section.body = serde_json::to_string(&arr).ok();
        self
    }

    /// Attach a `SectionHeuristic` to this section.
    pub fn heuristic(mut self, heuristic: SectionHeuristic) -> Self {
        self.section.heuristic = Some(heuristic);
        self
    }

    /// Add a single deduplicated tag under `tag_type`.
    pub fn tag(mut self, tag_type: impl Into<String>, value: impl Into<String>) -> Self {
        self.section.add_tag(tag_type, value);
        self
    }

    /// Add multiple deduplicated tags under `tag_type`.
    pub fn tags<I, S>(mut self, tag_type: impl Into<String>, values: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let key = tag_type.into();
        for v in values {
            self.section.add_tag(key.clone(), v);
        }
        self
    }

    /// Override section classification string.
    pub fn classification(mut self, classification: impl Into<String>) -> Self {
        self.section.classification = classification.into();
        self
    }

    /// Set whether the UI should render this section collapsed by default.
    pub fn auto_collapse(mut self, collapse: bool) -> Self {
        self.section.auto_collapse = collapse;
        self
    }

    /// Add a nested subsection.
    pub fn subsection(mut self, sub: impl Into<ResultSection>) -> Self {
        self.section.subsections.push(sub.into());
        self
    }

    /// Finalize and return the constructed `ResultSection`.
    pub fn build(self) -> ResultSection {
        self.section
    }
}

impl From<SectionBuilder> for ResultSection {
    fn from(builder: SectionBuilder) -> Self {
        builder.build()
    }
}

/// Ergonomic builder for constructing `ServiceOutput`.
#[derive(Debug, Default)]
pub struct ResultBuilder {
    output: ServiceOutput,
}

impl ResultBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Append a top-level section.
    pub fn section(mut self, section: impl Into<ResultSection>) -> Self {
        self.output.sections.push(section.into());
        self
    }

    /// Imperatively append a top-level section.
    pub fn add_section(&mut self, section: impl Into<ResultSection>) -> &mut Self {
        self.output.sections.push(section.into());
        self
    }

    /// Attach an extracted child artifact for recursive analysis.
    pub fn extracted(mut self, artifact: ExtractedArtifact) -> Self {
        self.output.extracted.push(artifact);
        self
    }

    /// Imperatively attach an extracted child artifact.
    pub fn add_extracted(
        &mut self,
        name: impl Into<String>,
        data: Vec<u8>,
        description: impl Into<String>,
    ) -> &mut Self {
        if !data.is_empty() {
            self.output.extracted.push(ExtractedArtifact {
                name: name.into(),
                data,
                description: description.into(),
                is_supplementary: false,
                classification: None,
            });
        }
        self
    }

    /// Imperatively attach a supplementary (non-recursively scanned) artifact.
    pub fn add_supplementary(
        &mut self,
        name: impl Into<String>,
        data: Vec<u8>,
        description: impl Into<String>,
    ) -> &mut Self {
        if !data.is_empty() {
            self.output.extracted.push(ExtractedArtifact {
                name: name.into(),
                data,
                description: description.into(),
                is_supplementary: true,
                classification: None,
            });
        }
        self
    }

    /// Mark whether the dispatcher should drop the file and skip subsequent stages.
    pub fn drop_file(mut self, drop: bool) -> Self {
        self.output.drop_file = drop;
        self
    }

    /// Imperatively set `drop_file`.
    pub fn set_drop_file(&mut self, drop: bool) -> &mut Self {
        self.output.drop_file = drop;
        self
    }

    /// Insert a key-value update into submission `temp_data`.
    pub fn temp_data(mut self, key: impl Into<String>, value: serde_json::Value) -> Self {
        self.output.temp_data_updates.insert(key.into(), value);
        self
    }

    /// Imperatively insert a `temp_data` update.
    pub fn add_temp_data(&mut self, key: impl Into<String>, value: serde_json::Value) -> &mut Self {
        self.output.temp_data_updates.insert(key.into(), value);
        self
    }

    /// Finalize into `ServiceOutput`.
    pub fn build(self) -> ServiceOutput {
        self.output
    }
}

/// Whether a malware-detection engine can scan a file at a given classification right now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanEngineAvailability {
    /// No daemon or command is configured, so nobody expects this engine to run.
    NotConfigured,
    /// Configured and permitted. A release decision must have this engine's verdict.
    Ready,
    /// Configured, but policy forbids sending it a file at this classification.
    Withheld(String),
}

/// Core trait implemented by every native Rust Gantry analysis service.
#[async_trait]
pub trait GantryService: Send + Sync {
    /// Static service manifest describing stage, category, file matching, timeout, and heuristics.
    fn spec(&self) -> ServiceSpec;

    /// Analyze a file and return structured sections, heuristics, tags, and extracted artifacts.
    async fn execute(&self, req: &ServiceRequest) -> anyhow::Result<ServiceOutput>;

    /// `Some` when this service is a malware engine whose verdict gates file release.
    ///
    /// An engine that reports `Ready` must return `Err` from `execute` when it could not finish
    /// a scan, or set [`crate::SCAN_INCOMPLETE_KEY`] when it scanned only part of the file. An
    /// empty `Ok` output means "scanned and clean". `settings` are the service's own parameters.
    fn scan_engine(
        &self,
        _classification: &str,
        _settings: &BTreeMap<String, serde_json::Value>,
    ) -> Option<ScanEngineAvailability> {
        None
    }
}

/// Helper to construct a manifest `Heuristic` definition cleanly.
#[allow(clippy::too_many_arguments)]
pub(crate) fn heuristic_def(
    service_name: &str,
    heur_id: &str,
    name: &str,
    description: &str,
    filetype: &str,
    score: i32,
    max_score: Option<i32>,
    attack_ids: &[&str],
) -> Heuristic {
    Heuristic {
        heur_id: heur_id.to_string(),
        name: name.to_string(),
        description: description.to_string(),
        filetype: filetype.to_string(),
        score,
        max_score,
        signature_score_map: BTreeMap::new(),
        attack_id: attack_ids.iter().map(|s| (*s).to_string()).collect(),
        classification: DEFAULT_CLASSIFICATION.to_string(),
        service_name: service_name.to_string(),
        stats: Stats::default(),
    }
}

/// Helper to construct a `SectionHeuristic` instance.
pub(crate) fn section_heuristic(
    heur_id: &str,
    name: &str,
    score: i32,
    attack_ids: &[&str],
    signatures: BTreeMap<String, u32>,
    description: impl Into<String>,
) -> SectionHeuristic {
    SectionHeuristic {
        heur_id: heur_id.to_string(),
        name: name.to_string(),
        score,
        signatures,
        attack_ids: attack_ids.iter().map(|s| (*s).to_string()).collect(),
        description: Some(description.into()),
        signature_id: None,
    }
}

/// Helper to construct a `ServiceSpec` with standard defaults.
#[allow(clippy::too_many_arguments)]
pub(crate) fn service_spec(
    name: &str,
    version: &str,
    description: &str,
    category: &str,
    stage: ServiceStage,
    accepts: &str,
    rejects: Option<&str>,
    timeout: u64,
    disable_cache: bool,
    submission_params: Vec<ServiceParam>,
    heuristics: Vec<Heuristic>,
) -> ServiceSpec {
    ServiceSpec {
        name: name.to_string(),
        version: version.to_string(),
        description: description.to_string(),
        category: category.to_string(),
        stage,
        enabled: true,
        is_external: false,
        accepts: accepts.to_string(),
        rejects: rejects.map(str::to_string),
        timeout,
        disable_cache,
        default_result_classification: DEFAULT_CLASSIFICATION.to_string(),
        submission_params,
        config: BTreeMap::new(),
        heuristics,
        stats: ServiceStats::default(),
        customized: Vec::new(),
    }
}

/// Helper to declare a submission parameter on a `ServiceSpec`.
pub(crate) fn param_def(
    name: &str,
    param_type: ServiceParamType,
    default: serde_json::Value,
) -> ServiceParam {
    ServiceParam {
        name: name.to_string(),
        param_type,
        value: default.clone(),
        default,
        list: Vec::new(),
        hide: false,
    }
}
