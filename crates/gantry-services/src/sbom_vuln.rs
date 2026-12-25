use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::io::{Cursor, Read};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, SystemTime};

use anyhow::{anyhow, Context};
use async_trait::async_trait;
use chrono::Utc;
use flate2::read::GzDecoder;
use gantry_identify::open_zip_validated;
use gantry_models::{ServiceSpec, ServiceStage};
use goblin::pe::PE;
use quick_xml::events::{BytesRef, Event};
use quick_xml::{Reader, XmlVersion};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::external_intel::is_tlp_red;
use crate::lockfiles::Lockfile;
use crate::sdk::{
    heuristic_def, section_heuristic, service_spec, GantryService, ResultBuilder, SectionBuilder,
    ServiceOutput, ServiceRequest,
};
use crate::versions;

const SERVICE_NAME: &str = "VulnSbom";
const SERVICE_VERSION: &str = "0.1.0";

/// Maximum number of archive central-directory / TAR headers scanned by filename (no decompression).
const MAX_ARCHIVE_METADATA_ENTRIES: usize = 16_384;
/// Maximum number of manifest entries decompressed and parsed per container.
const MAX_MANIFEST_ENTRIES_EXTRACTED: usize = 256;
/// Maximum uncompressed bytes read from any single manifest entry (2 MiB).
const MAX_MANIFEST_ENTRY_BYTES: usize = 2 * 1024 * 1024;
/// Maximum aggregate uncompressed bytes extracted from a container (16 MiB).
const MAX_TOTAL_EXTRACTED_BYTES: usize = 16 * 1024 * 1024;
/// Maximum total software components extracted per file/archive.
const MAX_COMPONENTS: usize = 4096;
/// Maximum byte length for individual SBOM component fields (`name`, `version`, `supplier`, `source_path`).
const MAX_COMPONENT_FIELD_BYTES: usize = 256;
/// Maximum advisories accepted from an offline OSV bundle.
const MAX_ADVISORIES_PER_BUNDLE: usize = 100_000;
/// Maximum vulnerability findings returned per scan.
const MAX_VULN_FINDINGS: usize = 2048;
/// Maximum table rows and tags emitted in VulnSbom ResultSections.
const MAX_SECTION_ITEMS: usize = 500;
/// Maximum serialized byte size of the supplementary `sbom.cdx.json` artifact (2 MiB).
const MAX_CYCLONEDX_BYTES: usize = 2 * 1024 * 1024;
/// Maximum bytes scanned inside a PE binary when searching for `VS_VERSION_INFO` strings (4 MiB).
const MAX_PE_SCAN_BYTES: usize = 4 * 1024 * 1024;
/// Maximum `.rsrc` sections scanned per PE file.
const MAX_PE_RSRC_SECTIONS: usize = 4;
/// Maximum size for a local OSV JSON bundle file loaded via `GANTRY_OSV_BUNDLE_PATH` (32 MiB).
const MAX_OSV_BUNDLE_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum HTTP response body size from OSV.dev (10 MiB).
const MAX_OSV_HTTP_RESPONSE_BYTES: usize = 10 * 1024 * 1024;
/// Maximum components queried per OSV.dev online batch call.
const MAX_OSV_ONLINE_BATCH: usize = 100;

const OSV_URL: &str = "https://api.osv.dev";
/// How many advisories are asked about for one file, and how many at the same time.
const MAX_OSV_DETAILS: usize = 200;
const MAX_OSV_REQUESTS: usize = 10;

// ============================================================================
// 1. Public Data Models
// ============================================================================

/// A software component extracted from a manifest, archive, or binary metadata block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbomComponent {
    pub name: String,
    pub version: String,
    pub ecosystem: String,
    pub purl: String,
    pub source_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supplier: Option<String>,
}

/// Vulnerability severity ordered so `Critical > High > Medium > Low > Unknown`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CveSeverity {
    Unknown,
    Low,
    Medium,
    High,
    Critical,
}

impl CveSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Unknown => "unknown",
        }
    }

    pub fn from_cvss(score: f32) -> Self {
        if score >= 9.0 {
            Self::Critical
        } else if score >= 7.0 {
            Self::High
        } else if score >= 4.0 {
            Self::Medium
        } else if score > 0.0 {
            Self::Low
        } else {
            Self::Unknown
        }
    }

    pub fn from_label(label: &str) -> Self {
        match label.trim().to_ascii_lowercase().as_str() {
            "critical" => Self::Critical,
            "high" => Self::High,
            "medium" | "moderate" => Self::Medium,
            "low" => Self::Low,
            _ => Self::Unknown,
        }
    }
}

impl fmt::Display for CveSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Offline vulnerability advisory record supporting range bounds and exact version lists.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VulnAdvisory {
    pub id: String,
    pub ecosystem: String,
    pub package: String,
    #[serde(default)]
    pub affected_lt: Option<String>,
    /// Last affected version, inclusive, for advisories that name no fix.
    #[serde(default)]
    pub affected_lte: Option<String>,
    #[serde(default)]
    pub affected_gte: Option<String>,
    #[serde(default)]
    pub exact_versions: Vec<String>,
    pub severity: CveSeverity,
    #[serde(default)]
    pub cvss: Option<f32>,
    pub summary: String,
    #[serde(default)]
    pub fixed_version: Option<String>,
    #[serde(default)]
    pub references: Vec<String>,
}

/// Matched vulnerability finding linking an extracted component to a known advisory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VulnFinding {
    pub advisory_id: String,
    pub package: String,
    pub ecosystem: String,
    pub installed_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_version: Option<String>,
    pub severity: CveSeverity,
    pub summary: String,
    pub source_path: String,
    pub purl: String,
}

/// Combined SBOM + file-based vulnerability assessment report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SbomVulnReport {
    pub components: Vec<SbomComponent>,
    pub vulnerabilities: Vec<VulnFinding>,
    pub highest_severity: Option<CveSeverity>,
    pub cyclonedx_json: Value,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

// ============================================================================
// 2. Package URL (PURL) Builder & Pure-Rust Component Extractors
// ============================================================================

fn encode_purl_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            'A'..='Z' | 'a'..='z' | '0'..='9' | '-' | '.' | '_' | '~' | '/' => out.push(ch),
            '@' => out.push_str("%40"),
            ' ' => out.push_str("%20"),
            other => {
                let mut buf = [0u8; 4];
                for byte in other.encode_utf8(&mut buf).as_bytes() {
                    out.push_str(&format!("%{byte:02X}"));
                }
            }
        }
    }
    out
}

/// Construct a valid Package URL (PURL) for an ecosystem, package name, and version.
pub fn build_purl(ecosystem: &str, name: &str, version: &str) -> String {
    let eco_lower = ecosystem.trim().to_ascii_lowercase();
    let purl_type = match eco_lower.as_str() {
        "cargo" => "cargo",
        "npm" => "npm",
        "pypi" => "pypi",
        "golang" => "golang",
        "maven" => "maven",
        "composer" => "composer",
        "nuget" => "nuget",
        "rubygems" => "gem",
        "pe-binary" | "generic" => "generic",
        _ => "generic",
    };

    let clean_name = name.trim();
    let encoded_name = if purl_type == "npm" {
        if let Some(rest) = clean_name.strip_prefix('@') {
            format!("%40{}", encode_purl_segment(rest))
        } else {
            encode_purl_segment(clean_name)
        }
    } else if purl_type == "maven" {
        encode_purl_segment(&clean_name.replace(':', "/"))
    } else {
        encode_purl_segment(clean_name)
    };

    let clean_version = version.trim();
    if clean_version.is_empty() || clean_version.eq_ignore_ascii_case("unknown") {
        format!("pkg:{purl_type}/{encoded_name}")
    } else {
        format!(
            "pkg:{purl_type}/{encoded_name}@{}",
            encode_purl_segment(clean_version)
        )
    }
}

fn truncate_field(s: &str, max_bytes: usize) -> String {
    let trimmed = s.trim();
    if trimmed.len() <= max_bytes {
        return trimmed.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].to_string()
}

fn make_component(
    ecosystem: &str,
    name: impl Into<String>,
    version: impl Into<String>,
    source_path: impl Into<String>,
    supplier: Option<String>,
) -> SbomComponent {
    let name_raw = name.into();
    let version_raw = version.into();
    let source_raw = source_path.into();
    let name = truncate_field(&name_raw, MAX_COMPONENT_FIELD_BYTES);
    let version = truncate_field(&version_raw, MAX_COMPONENT_FIELD_BYTES);
    let source_path = truncate_field(&source_raw, MAX_COMPONENT_FIELD_BYTES);
    let purl = build_purl(ecosystem, &name, &version);
    SbomComponent {
        name,
        version,
        ecosystem: ecosystem.to_string(),
        purl,
        source_path,
        supplier: supplier
            .map(|s| truncate_field(&s, MAX_COMPONENT_FIELD_BYTES))
            .filter(|s| !s.is_empty()),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ManifestKind {
    CargoLock,
    PackageLockJson,
    PackageJson,
    RequirementsTxt,
    GoMod,
    PomXml,
    PomProperties,
    ManifestMf,
    ComposerLock,
    Other(Lockfile),
}

fn normalize_path_basename(path: &str) -> String {
    let norm = path.replace('\\', "/");
    norm.rsplit('/')
        .next()
        .unwrap_or(&norm)
        .to_ascii_lowercase()
}

fn classify_manifest_path(path: &str) -> Option<ManifestKind> {
    let norm = path.replace('\\', "/");
    let lower = norm.to_ascii_lowercase();
    let base = normalize_path_basename(&norm);

    match base.as_str() {
        "cargo.lock" => Some(ManifestKind::CargoLock),
        "package-lock.json" | "npm-shrinkwrap.json" => Some(ManifestKind::PackageLockJson),
        "package.json" => Some(ManifestKind::PackageJson),
        "requirements.txt" => Some(ManifestKind::RequirementsTxt),
        "go.mod" => Some(ManifestKind::GoMod),
        "pom.xml" => Some(ManifestKind::PomXml),
        "pom.properties" => Some(ManifestKind::PomProperties),
        "manifest.mf" => Some(ManifestKind::ManifestMf),
        "composer.lock" => Some(ManifestKind::ComposerLock),
        _ => {
            if let Some(file) = Lockfile::from_path(&lower) {
                Some(ManifestKind::Other(file))
            } else if (base.starts_with("requirements-") || base.ends_with("-requirements.txt"))
                && base.ends_with(".txt")
            {
                Some(ManifestKind::RequirementsTxt)
            } else if lower.ends_with("/meta-inf/manifest.mf") || lower == "meta-inf/manifest.mf" {
                Some(ManifestKind::ManifestMf)
            } else {
                None
            }
        }
    }
}

fn parse_manifest(
    kind: ManifestKind,
    bytes: &[u8],
    source_path: &str,
    limit: usize,
    truncated: &mut bool,
) -> Vec<SbomComponent> {
    if bytes.len() > MAX_MANIFEST_ENTRY_BYTES {
        *truncated = true;
    }
    let capped = &bytes[..bytes.len().min(MAX_MANIFEST_ENTRY_BYTES)];
    let text = String::from_utf8_lossy(capped);
    let mut parsed = match kind {
        ManifestKind::CargoLock => parse_cargo_lock(&text, source_path, limit.saturating_add(1)),
        ManifestKind::PackageLockJson => {
            parse_package_lock_json(&text, source_path, limit.saturating_add(1))
        }
        ManifestKind::PackageJson => {
            parse_package_json(&text, source_path, limit.saturating_add(1))
        }
        ManifestKind::RequirementsTxt => {
            parse_requirements_txt(&text, source_path, limit.saturating_add(1))
        }
        ManifestKind::GoMod => parse_go_mod(&text, source_path, limit.saturating_add(1)),
        ManifestKind::PomXml => parse_pom_xml(&text, source_path, limit.saturating_add(1)),
        ManifestKind::PomProperties => parse_pom_properties(&text, source_path),
        ManifestKind::ManifestMf => parse_manifest_mf(&text, source_path),
        ManifestKind::ComposerLock => {
            parse_composer_lock(&text, source_path, limit.saturating_add(1))
        }
        ManifestKind::Other(file) => file
            .packages(&text, limit.saturating_add(1))
            .into_iter()
            .map(|(ecosystem, name, version)| {
                make_component(ecosystem, name, version, source_path, None)
            })
            .collect(),
    };
    if parsed.len() > limit {
        *truncated = true;
        parsed.truncate(limit);
    }
    parsed
}

fn strip_toml_quotes(val: &str) -> Option<String> {
    let trimmed = val.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        Some(trimmed[1..trimmed.len() - 1].to_string())
    } else {
        None
    }
}

fn parse_cargo_lock(text: &str, source_path: &str, limit: usize) -> Vec<SbomComponent> {
    let mut out = Vec::new();
    let mut in_package = false;
    let mut cur_name: Option<String> = None;
    let mut cur_version: Option<String> = None;

    let flush =
        |name: &mut Option<String>, version: &mut Option<String>, out: &mut Vec<SbomComponent>| {
            if out.len() >= limit {
                *name = None;
                *version = None;
                return;
            }
            if let (Some(n), Some(v)) = (name.take(), version.take()) {
                if !n.is_empty() && !v.is_empty() {
                    out.push(make_component("cargo", n, v, source_path, None));
                }
            }
        };

    for raw_line in text.lines() {
        if out.len() >= limit {
            break;
        }
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "[[package]]" {
            flush(&mut cur_name, &mut cur_version, &mut out);
            in_package = true;
            continue;
        }
        if line.starts_with('[') {
            flush(&mut cur_name, &mut cur_version, &mut out);
            in_package = false;
            continue;
        }
        if !in_package {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            // Strip inline comments outside quotes if simple
            let val_clean = v.trim();
            if key == "name" {
                cur_name = strip_toml_quotes(val_clean);
            } else if key == "version" {
                cur_version = strip_toml_quotes(val_clean);
            }
        }
    }
    flush(&mut cur_name, &mut cur_version, &mut out);
    out
}

fn collect_npm_v1_deps(
    deps: &serde_json::Map<String, Value>,
    source_path: &str,
    depth: usize,
    limit: usize,
    out: &mut Vec<SbomComponent>,
) {
    if depth > 16 || out.len() >= limit {
        return;
    }
    for (name, entry) in deps {
        if out.len() >= limit {
            break;
        }
        if let Some(obj) = entry.as_object() {
            if let Some(ver) = obj.get("version").and_then(Value::as_str) {
                let ver_clean = ver.trim();
                if !name.trim().is_empty() && !ver_clean.is_empty() {
                    out.push(make_component("npm", name, ver_clean, source_path, None));
                }
            }
            if out.len() < limit {
                if let Some(nested) = obj.get("dependencies").and_then(Value::as_object) {
                    collect_npm_v1_deps(nested, source_path, depth + 1, limit, out);
                }
            }
        }
    }
}

fn parse_package_lock_json(text: &str, source_path: &str, limit: usize) -> Vec<SbomComponent> {
    let Ok(val) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    let Some(root) = val.as_object() else {
        return Vec::new();
    };
    let mut out = Vec::new();

    // lockfileVersion 2 / 3: "packages" map keyed by "node_modules/<pkg>"
    if let Some(packages) = root.get("packages").and_then(Value::as_object) {
        for (pkg_path, entry) in packages {
            if out.len() >= limit {
                break;
            }
            if pkg_path.is_empty() {
                continue;
            }
            let Some(obj) = entry.as_object() else {
                continue;
            };
            let Some(ver) = obj.get("version").and_then(Value::as_str) else {
                continue;
            };
            let derived_name = obj
                .get("name")
                .and_then(Value::as_str)
                .map(str::to_string)
                .or_else(|| {
                    pkg_path
                        .rsplit("node_modules/")
                        .next()
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                });
            if let Some(name) = derived_name {
                if !ver.trim().is_empty() {
                    out.push(make_component("npm", name, ver, source_path, None));
                }
            }
        }
    }

    // lockfileVersion 1 (or fallback alongside v2): "dependencies" tree
    if out.len() < limit {
        if let Some(deps) = root.get("dependencies").and_then(Value::as_object) {
            collect_npm_v1_deps(deps, source_path, 0, limit, &mut out);
        }
    }

    out
}

fn clean_npm_spec_version(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains(' ')
        || trimmed.contains("||")
        || trimmed.contains('*')
        || trimmed.contains('x')
        || trimmed.contains('X')
        || trimmed.contains("://")
        || trimmed.starts_with("workspace:")
        || trimmed.starts_with("file:")
        || trimmed.starts_with("git+")
        || trimmed.starts_with("github:")
        || trimmed.starts_with('>')
        || trimmed.starts_with('<')
    {
        return None;
    }
    let stripped = trimmed
        .trim_start_matches('^')
        .trim_start_matches('~')
        .trim_start_matches('=')
        .trim_start_matches('v')
        .trim_start_matches('V')
        .trim();
    if stripped.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        Some(stripped.to_string())
    } else {
        None
    }
}

fn parse_package_json(text: &str, source_path: &str, limit: usize) -> Vec<SbomComponent> {
    let Ok(val) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    let Some(root) = val.as_object() else {
        return Vec::new();
    };
    let mut out = Vec::new();

    for section in ["dependencies", "devDependencies", "optionalDependencies"] {
        if out.len() >= limit {
            break;
        }
        if let Some(map) = root.get(section).and_then(Value::as_object) {
            for (name, ver_val) in map {
                if out.len() >= limit {
                    break;
                }
                if let Some(raw_ver) = ver_val.as_str() {
                    if let Some(ver) = clean_npm_spec_version(raw_ver) {
                        out.push(make_component("npm", name, ver, source_path, None));
                    }
                }
            }
        }
    }
    out
}

fn parse_requirements_txt(text: &str, source_path: &str, limit: usize) -> Vec<SbomComponent> {
    let mut out = Vec::new();
    for raw_line in text.lines() {
        if out.len() >= limit {
            break;
        }
        let without_comment = raw_line.split('#').next().unwrap_or("").trim();
        if without_comment.is_empty() || without_comment.starts_with('-') {
            continue;
        }
        // Strip PEP 508 environment markers (e.g., `; python_version >= "3.8"`)
        let spec = without_comment.split(';').next().unwrap_or("").trim();
        let (pkg_raw, ver_raw) = if let Some(pair) = spec.split_once("===") {
            pair
        } else if let Some(pair) = spec.split_once("==") {
            pair
        } else {
            continue;
        };

        // Strip extras like `requests[security]`
        let pkg = pkg_raw
            .split('[')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        // Strip trailing commas/constraints if someone wrote `pkg==1.2.3,<2.0`
        let ver = ver_raw
            .split(',')
            .next()
            .unwrap_or("")
            .trim()
            .trim_end_matches('\\')
            .trim();

        if !pkg.is_empty() && !ver.is_empty() && !ver.contains('*') {
            out.push(make_component("pypi", pkg, ver, source_path, None));
        }
    }
    out
}

fn parse_go_mod(text: &str, source_path: &str, limit: usize) -> Vec<SbomComponent> {
    let mut out = Vec::new();
    let mut in_require_block = false;

    for raw_line in text.lines() {
        if out.len() >= limit {
            break;
        }
        let line = raw_line.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if in_require_block {
            if line == ")" {
                in_require_block = false;
                continue;
            }
            let mut parts = line.split_whitespace();
            if let (Some(module), Some(ver_raw)) = (parts.next(), parts.next()) {
                let ver = ver_raw
                    .strip_prefix('v')
                    .or_else(|| ver_raw.strip_prefix('V'))
                    .unwrap_or(ver_raw);
                if !module.is_empty() && !ver.is_empty() {
                    out.push(make_component("golang", module, ver, source_path, None));
                }
            }
            continue;
        }

        if line == "require (" || line.starts_with("require(") {
            in_require_block = true;
            continue;
        }
        if let Some(rest) = line.strip_prefix("require ") {
            let rest = rest.trim();
            if rest == "(" {
                in_require_block = true;
                continue;
            }
            let mut parts = rest.split_whitespace();
            if let (Some(module), Some(ver_raw)) = (parts.next(), parts.next()) {
                let ver = ver_raw
                    .strip_prefix('v')
                    .or_else(|| ver_raw.strip_prefix('V'))
                    .unwrap_or(ver_raw);
                if !module.is_empty() && !ver.is_empty() {
                    out.push(make_component("golang", module, ver, source_path, None));
                }
            }
        }
    }
    out
}

fn xml_local_name_lower(qname: &str) -> String {
    let local = match qname.rfind(':') {
        Some(idx) => &qname[idx + 1..],
        None => qname,
    };
    local.to_ascii_lowercase()
}

fn resolve_pom_placeholder(raw: &str, props: &HashMap<String, String>) -> String {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed.strip_prefix("${").and_then(|s| s.strip_suffix('}')) {
        let key = inner.trim().to_ascii_lowercase();
        if let Some(resolved) = props.get(&key) {
            return resolved.clone();
        }
    }
    trimmed.to_string()
}

fn resolve_xml_general_ref(r: &BytesRef<'_>) -> Option<String> {
    if let Ok(Some(ch)) = r.resolve_char_ref() {
        return Some(ch.to_string());
    }
    let name = r.xml_content(XmlVersion::default());
    match name.as_ref() {
        "amp" => Some("&".to_string()),
        "lt" => Some("<".to_string()),
        "gt" => Some(">".to_string()),
        "quot" => Some("\"".to_string()),
        "apos" => Some("'".to_string()),
        _ => None,
    }
}

fn append_bounded_xml_text(buf: &mut String, chunk: &str) {
    const MAX_ELEM_TEXT: usize = MAX_COMPONENT_FIELD_BYTES * 2;
    if buf.len() >= MAX_ELEM_TEXT {
        return;
    }
    let remaining = MAX_ELEM_TEXT - buf.len();
    if chunk.len() <= remaining {
        buf.push_str(chunk);
    } else {
        let mut end = remaining;
        while end > 0 && !chunk.is_char_boundary(end) {
            end -= 1;
        }
        buf.push_str(&chunk[..end]);
    }
}

fn parse_pom_xml(text: &str, source_path: &str, limit: usize) -> Vec<SbomComponent> {
    let mut reader = Reader::from_str(text);

    let mut stack: Vec<String> = Vec::new();
    let mut properties: HashMap<String, String> = HashMap::new();
    let mut raw_deps: Vec<(String, String, String)> = Vec::new();

    let mut in_dependency = false;
    let mut dep_group = String::new();
    let mut dep_artifact = String::new();
    let mut dep_version = String::new();

    let mut project_group = String::new();
    let mut project_artifact = String::new();
    let mut project_version = String::new();

    let mut current_text = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(ref e)) => {
                let local = xml_local_name_lower(e.name().as_ref());
                current_text.clear();
                if local == "dependency" {
                    in_dependency = true;
                    dep_group.clear();
                    dep_artifact.clear();
                    dep_version.clear();
                }
                stack.push(local);
            }
            Ok(Event::Text(ref e)) => {
                let raw = e.xml_content(XmlVersion::default());
                let decoded = quick_xml::escape::unescape(&raw)
                    .map(|c| c.to_string())
                    .unwrap_or_else(|_| raw.to_string());
                append_bounded_xml_text(&mut current_text, &decoded);
            }
            Ok(Event::CData(ref c)) => {
                let raw = c.xml_content(XmlVersion::default());
                append_bounded_xml_text(&mut current_text, &raw);
            }
            Ok(Event::GeneralRef(ref r)) => {
                if let Some(resolved) = resolve_xml_general_ref(r) {
                    append_bounded_xml_text(&mut current_text, &resolved);
                }
            }
            Ok(Event::End(ref e)) => {
                let local = xml_local_name_lower(e.name().as_ref());
                let cur = stack.last().map(String::as_str).unwrap_or("");
                let parent = if stack.len() >= 2 {
                    stack[stack.len() - 2].as_str()
                } else {
                    ""
                };
                let val = current_text.trim();
                if !val.is_empty() {
                    if in_dependency && parent == "dependency" {
                        match cur {
                            "groupid" => dep_group = val.to_string(),
                            "artifactid" => dep_artifact = val.to_string(),
                            "version" => dep_version = val.to_string(),
                            _ => {}
                        }
                    } else if parent == "properties" && !cur.is_empty() && properties.len() < 1024 {
                        properties.insert(cur.to_string(), val.to_string());
                    } else if parent == "project" {
                        match cur {
                            "groupid" => project_group = val.to_string(),
                            "artifactid" => project_artifact = val.to_string(),
                            "version" => project_version = val.to_string(),
                            _ => {}
                        }
                    }
                }
                current_text.clear();

                if local == "dependency" && in_dependency {
                    if !dep_artifact.is_empty() && !dep_version.is_empty() && raw_deps.len() < limit
                    {
                        raw_deps.push((
                            dep_group.clone(),
                            dep_artifact.clone(),
                            dep_version.clone(),
                        ));
                    }
                    in_dependency = false;
                }
                stack.pop();
            }
            Ok(Event::Eof) => break,
            Err(_) => break,
            _ => {}
        }
    }

    if !project_version.is_empty() {
        properties
            .entry("project.version".to_string())
            .or_insert_with(|| project_version.clone());
    }
    if !project_group.is_empty() {
        properties
            .entry("project.groupId".to_string())
            .or_insert_with(|| project_group.clone());
        properties
            .entry("project.groupid".to_string())
            .or_insert_with(|| project_group.clone());
    }

    let mut out = Vec::new();
    for (g, a, v) in raw_deps {
        if out.len() >= limit {
            break;
        }
        let group = resolve_pom_placeholder(&g, &properties);
        let artifact = resolve_pom_placeholder(&a, &properties);
        let version = resolve_pom_placeholder(&v, &properties);
        if artifact.is_empty() || version.is_empty() || version.contains("${") {
            continue;
        }
        let pkg_name = if group.is_empty() || group.contains("${") {
            artifact
        } else {
            format!("{group}/{artifact}")
        };
        out.push(make_component(
            "maven",
            pkg_name,
            version,
            source_path,
            None,
        ));
    }

    // If a JAR embeds its own pom.xml with no <dependencies>, record the project coordinates
    if out.is_empty()
        && out.len() < limit
        && !project_artifact.is_empty()
        && !project_version.is_empty()
    {
        let version = resolve_pom_placeholder(&project_version, &properties);
        if !version.contains("${") {
            let pkg_name = if project_group.is_empty() {
                project_artifact
            } else {
                format!("{project_group}/{project_artifact}")
            };
            out.push(make_component(
                "maven",
                pkg_name,
                version,
                source_path,
                None,
            ));
        }
    }

    out
}

fn parse_pom_properties(text: &str, source_path: &str) -> Vec<SbomComponent> {
    let mut group_id = String::new();
    let mut artifact_id = String::new();
    let mut version = String::new();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "groupId" => group_id = v.trim().to_string(),
                "artifactId" => artifact_id = v.trim().to_string(),
                "version" => version = v.trim().to_string(),
                _ => {}
            }
        }
    }

    if !artifact_id.is_empty() && !version.is_empty() {
        let name = if group_id.is_empty() {
            artifact_id
        } else {
            format!("{group_id}/{artifact_id}")
        };
        vec![make_component("maven", name, version, source_path, None)]
    } else {
        Vec::new()
    }
}

fn parse_manifest_mf(text: &str, source_path: &str) -> Vec<SbomComponent> {
    // Unfold JAR manifest continuation lines (lines starting with a single space)
    let mut unfolded: Vec<String> = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if let Some(cont) = line.strip_prefix(' ') {
            if let Some(last) = unfolded.last_mut() {
                last.push_str(cont);
            }
        } else if !line.trim().is_empty() {
            unfolded.push(line.to_string());
        }
    }

    let mut headers: HashMap<String, String> = HashMap::new();
    for line in unfolded {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if !key.is_empty() && !val.is_empty() {
                headers.entry(key).or_insert(val);
            }
        }
    }

    let bundle_sym = headers
        .get("bundle-symbolicname")
        .map(|s| s.split(';').next().unwrap_or(s).trim().to_string())
        .filter(|s| !s.is_empty());

    let name = bundle_sym
        .or_else(|| headers.get("implementation-title").cloned())
        .or_else(|| headers.get("bundle-name").cloned())
        .or_else(|| headers.get("automatic-module-name").cloned())
        .or_else(|| headers.get("specification-title").cloned());

    let version = headers
        .get("implementation-version")
        .cloned()
        .or_else(|| headers.get("bundle-version").cloned())
        .or_else(|| headers.get("specification-version").cloned());

    let supplier = headers
        .get("implementation-vendor")
        .cloned()
        .or_else(|| headers.get("bundle-vendor").cloned());

    match (name, version) {
        (Some(n), Some(v)) if !n.is_empty() && !v.is_empty() => {
            vec![make_component("maven", n, v, source_path, supplier)]
        }
        _ => Vec::new(),
    }
}

fn parse_composer_lock(text: &str, source_path: &str, limit: usize) -> Vec<SbomComponent> {
    let Ok(val) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    let Some(root) = val.as_object() else {
        return Vec::new();
    };
    let mut out = Vec::new();

    for key in ["packages", "packages-dev"] {
        if out.len() >= limit {
            break;
        }
        if let Some(arr) = root.get(key).and_then(Value::as_array) {
            for item in arr {
                if out.len() >= limit {
                    break;
                }
                let Some(obj) = item.as_object() else {
                    continue;
                };
                let Some(name) = obj.get("name").and_then(Value::as_str) else {
                    continue;
                };
                let Some(ver_raw) = obj.get("version").and_then(Value::as_str) else {
                    continue;
                };
                let ver = ver_raw
                    .trim()
                    .strip_prefix('v')
                    .or_else(|| ver_raw.trim().strip_prefix('V'))
                    .unwrap_or(ver_raw.trim());
                if !name.trim().is_empty() && !ver.is_empty() {
                    out.push(make_component("composer", name, ver, source_path, None));
                }
            }
        }
    }
    out
}

// --- Bounded Archive Readers (ZIP / JAR / WAR / WHL / APK / TAR / TAR.GZ) ---

fn read_bounded<R: Read>(reader: &mut R, limit: usize) -> std::io::Result<(Vec<u8>, bool)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = reader.read(&mut chunk)?;
        if n == 0 {
            return Ok((buf, false));
        }
        if buf.len().saturating_add(n) > limit {
            return Ok((buf, true));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn is_zip_like(bytes: &[u8], file_type: &str, filename: &str) -> bool {
    if bytes.len() >= 4
        && (&bytes[..4] == b"PK\x03\x04"
            || &bytes[..4] == b"PK\x05\x06"
            || &bytes[..4] == b"PK\x07\x08")
    {
        return true;
    }
    let ft = file_type.to_ascii_lowercase();
    if ft.starts_with("archive/zip")
        || ft.starts_with("archive/jar")
        || ft.starts_with("java/jar")
        || ft.starts_with("android/apk")
    {
        return true;
    }
    let lower = filename.to_ascii_lowercase();
    lower.ends_with(".zip")
        || lower.ends_with(".jar")
        || lower.ends_with(".war")
        || lower.ends_with(".ear")
        || lower.ends_with(".whl")
        || lower.ends_with(".apk")
}

fn is_gzip_like(bytes: &[u8], file_type: &str, filename: &str) -> bool {
    if bytes.len() >= 2 && bytes[0] == 0x1F && bytes[1] == 0x8B {
        return true;
    }
    let ft = file_type.to_ascii_lowercase();
    let lower = filename.to_ascii_lowercase();
    ft.contains("gzip") || lower.ends_with(".tar.gz") || lower.ends_with(".tgz")
}

fn is_tar_buffer(bytes: &[u8]) -> bool {
    bytes.len() >= 265 && &bytes[257..262] == b"ustar"
}

fn format_embedded_source_path(container: &str, member: &str) -> String {
    let clean_member = member.replace('\\', "/");
    let clean_member = clean_member
        .trim_start_matches("./")
        .trim_start_matches('/');
    if container.is_empty() {
        clean_member.to_string()
    } else {
        format!("{container}!/{clean_member}")
    }
}

#[derive(Default)]
struct ExtractionState {
    components: Vec<SbomComponent>,
    truncated: bool,
    warnings: Vec<String>,
}

impl ExtractionState {
    fn warn(&mut self, msg: impl Into<String>) {
        if self.warnings.len() < 32 {
            self.warnings.push(msg.into());
        }
    }

    fn mark_truncated(&mut self, msg: impl Into<String>) {
        self.truncated = true;
        self.warn(msg);
    }

    fn remaining_component_capacity(&self) -> usize {
        MAX_COMPONENTS.saturating_sub(self.components.len())
    }
}

fn extract_from_zip(bytes: &[u8], container_name: &str, state: &mut ExtractionState) {
    let mut archive = match open_zip_validated(bytes) {
        Ok(a) => a,
        Err(reason) => {
            state.mark_truncated(format!(
                "ZIP archive failed structural validation ({reason}); SBOM inspection incomplete"
            ));
            return;
        }
    };

    let total_entries = archive.len();
    if total_entries > MAX_ARCHIVE_METADATA_ENTRIES {
        state.mark_truncated(format!(
            "ZIP contains {total_entries} entries exceeding metadata scan cap ({MAX_ARCHIVE_METADATA_ENTRIES})"
        ));
    }
    let count = total_entries.min(MAX_ARCHIVE_METADATA_ENTRIES);
    let mut total_extracted: usize = 0;
    let mut manifests_extracted: usize = 0;
    let mut invalid_utf8_names: usize = 0;

    for i in 0..count {
        if state.remaining_component_capacity() == 0 {
            state.mark_truncated(format!(
                "SBOM component limit ({MAX_COMPONENTS}) reached while scanning ZIP archive"
            ));
            break;
        }

        let (entry_name, invalid_name, is_dir, encrypted, declared_size, unix_mode) = {
            let Ok(raw) = archive.by_index_raw(i) else {
                state.mark_truncated(format!("ZIP entry #{i} header could not be read"));
                continue;
            };
            let (name, invalid) = match raw.name() {
                Ok(n) => (n.into_owned(), false),
                Err(_) => (String::from_utf8_lossy(raw.name_raw()).into_owned(), true),
            };
            (
                name,
                invalid,
                raw.is_dir(),
                raw.encrypted(),
                raw.size() as usize,
                raw.unix_mode(),
            )
        };

        if invalid_name {
            invalid_utf8_names += 1;
        }

        // Skip directories and symlinks
        if is_dir || (unix_mode.unwrap_or(0) & 0o170000) == 0o120000 {
            continue;
        }

        let Some(kind) = classify_manifest_path(&entry_name) else {
            continue;
        };

        if encrypted {
            state.mark_truncated(format!(
                "Encrypted manifest '{entry_name}' in ZIP could not be inspected"
            ));
            continue;
        }

        if declared_size > MAX_MANIFEST_ENTRY_BYTES {
            state.mark_truncated(format!(
                "Manifest '{entry_name}' declared size ({declared_size} bytes) exceeds {} MiB limit",
                MAX_MANIFEST_ENTRY_BYTES / (1024 * 1024)
            ));
            continue;
        }

        if manifests_extracted >= MAX_MANIFEST_ENTRIES_EXTRACTED {
            state.mark_truncated(format!(
                "ZIP archive exceeded manifest extraction cap ({MAX_MANIFEST_ENTRIES_EXTRACTED})"
            ));
            break;
        }

        let remaining = MAX_TOTAL_EXTRACTED_BYTES.saturating_sub(total_extracted);
        if remaining == 0 {
            state.mark_truncated(format!(
                "ZIP archive exceeded aggregate extraction budget ({} MiB)",
                MAX_TOTAL_EXTRACTED_BYTES / (1024 * 1024)
            ));
            break;
        }
        let read_cap = remaining.min(MAX_MANIFEST_ENTRY_BYTES);

        let Ok(mut file) = archive.by_index(i) else {
            state.mark_truncated(format!("Failed to open ZIP manifest entry '{entry_name}'"));
            continue;
        };
        let Ok((data, truncated)) = read_bounded(&mut file, read_cap) else {
            state.mark_truncated(format!(
                "Failed to decompress ZIP manifest entry '{entry_name}'"
            ));
            continue;
        };
        // Account for ALL decompressed bytes BEFORE checking truncation to prevent budget bypass.
        total_extracted = total_extracted.saturating_add(data.len());
        manifests_extracted += 1;
        if truncated {
            state.mark_truncated(format!(
                "Manifest '{entry_name}' in ZIP exceeded decompression budget and was truncated"
            ));
            if total_extracted >= MAX_TOTAL_EXTRACTED_BYTES {
                break;
            }
            continue;
        }

        let src = format_embedded_source_path(container_name, &entry_name);
        let cap = state.remaining_component_capacity();
        let mut manifest_truncated = false;
        let parsed = parse_manifest(kind, &data, &src, cap, &mut manifest_truncated);
        state.components.extend(parsed);
        if manifest_truncated {
            state.mark_truncated(format!(
                "Component cap ({MAX_COMPONENTS}) reached while parsing '{entry_name}'"
            ));
            break;
        }
    }

    if invalid_utf8_names > 0 {
        state.warn(format!(
            "ZIP contained {invalid_utf8_names} entry name(s) with non-UTF-8 bytes (decoded lossily)"
        ));
    }
}

fn extract_from_tar(bytes: &[u8], container_name: &str, state: &mut ExtractionState) {
    let mut archive = tar::Archive::new(Cursor::new(bytes));
    let Ok(entries) = archive.entries() else {
        state.mark_truncated("TAR archive could not be parsed; SBOM inspection incomplete");
        return;
    };

    let mut total_extracted: usize = 0;
    let mut manifests_extracted: usize = 0;

    for (inspected, entry_res) in entries.enumerate() {
        if inspected >= MAX_ARCHIVE_METADATA_ENTRIES {
            state.mark_truncated(format!(
                "TAR archive exceeded metadata scan cap ({MAX_ARCHIVE_METADATA_ENTRIES} entries)"
            ));
            break;
        }
        if state.remaining_component_capacity() == 0 {
            state.mark_truncated(format!(
                "SBOM component limit ({MAX_COMPONENTS}) reached while scanning TAR archive"
            ));
            break;
        }

        let Ok(mut entry) = entry_res else {
            state.mark_truncated("TAR archive stream ended with parse error");
            break;
        };
        let entry_type = entry.header().entry_type();
        if entry_type.is_symlink() || entry_type.is_hard_link() || !entry_type.is_file() {
            continue;
        }
        let entry_name = entry
            .path()
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let Some(kind) = classify_manifest_path(&entry_name) else {
            continue;
        };
        let declared_size = entry.header().size().unwrap_or(0) as usize;
        if declared_size > MAX_MANIFEST_ENTRY_BYTES {
            state.mark_truncated(format!(
                "TAR manifest '{entry_name}' size ({declared_size} bytes) exceeds {} MiB limit",
                MAX_MANIFEST_ENTRY_BYTES / (1024 * 1024)
            ));
            continue;
        }
        if manifests_extracted >= MAX_MANIFEST_ENTRIES_EXTRACTED {
            state.mark_truncated(format!(
                "TAR archive exceeded manifest extraction cap ({MAX_MANIFEST_ENTRIES_EXTRACTED})"
            ));
            break;
        }

        let remaining = MAX_TOTAL_EXTRACTED_BYTES.saturating_sub(total_extracted);
        if remaining == 0 {
            state.mark_truncated(format!(
                "TAR archive exceeded aggregate extraction budget ({} MiB)",
                MAX_TOTAL_EXTRACTED_BYTES / (1024 * 1024)
            ));
            break;
        }
        let read_cap = remaining.min(MAX_MANIFEST_ENTRY_BYTES);
        let Ok((data, truncated)) = read_bounded(&mut entry, read_cap) else {
            state.mark_truncated(format!("Failed reading TAR manifest entry '{entry_name}'"));
            continue;
        };
        // Account for ALL read bytes BEFORE checking truncation.
        total_extracted = total_extracted.saturating_add(data.len());
        manifests_extracted += 1;
        if truncated {
            state.mark_truncated(format!(
                "Manifest '{entry_name}' in TAR exceeded read budget and was truncated"
            ));
            if total_extracted >= MAX_TOTAL_EXTRACTED_BYTES {
                break;
            }
            continue;
        }

        let src = format_embedded_source_path(container_name, &entry_name);
        let cap = state.remaining_component_capacity();
        let mut manifest_truncated = false;
        let parsed = parse_manifest(kind, &data, &src, cap, &mut manifest_truncated);
        state.components.extend(parsed);
        if manifest_truncated {
            state.mark_truncated(format!(
                "Component cap ({MAX_COMPONENTS}) reached while parsing '{entry_name}'"
            ));
            break;
        }
    }
}

// --- PE Binary `VS_VERSION_INFO` Extractor (Bounded, Panic-Free) ---

const PE_VERSION_KEYS: &[&str] = &[
    "ProductName",
    "FileVersion",
    "ProductVersion",
    "CompanyName",
    "OriginalFilename",
    "InternalName",
];

fn encode_utf16le_nul(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity((s.len() + 1) * 2);
    for unit in s.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn find_subslice(haystack: &[u8], needle: &[u8], start: usize) -> Option<usize> {
    if needle.is_empty() || start >= haystack.len() || haystack.len() - start < needle.len() {
        return None;
    }
    haystack[start..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|pos| start + pos)
}

fn read_utf16le_string(data: &[u8], offset: usize, max_units: usize) -> Option<String> {
    if offset >= data.len() {
        return None;
    }
    let mut units = Vec::new();
    let mut pos = offset;
    while units.len() < max_units && pos + 1 < data.len() {
        let u = u16::from_le_bytes([data[pos], data[pos + 1]]);
        if u == 0 {
            break;
        }
        units.push(u);
        pos += 2;
    }
    if units.is_empty() {
        return None;
    }
    let s = String::from_utf16(&units).ok()?;
    let trimmed = s.trim().to_string();
    if trimmed.is_empty() {
        return None;
    }
    // Reject control-character garbage
    if trimmed.chars().any(|c| c.is_control()) {
        return None;
    }
    Some(trimmed)
}

fn extract_pe_kv_from_slice(slice: &[u8]) -> HashMap<&'static str, String> {
    let mut found = HashMap::new();
    let capped = &slice[..slice.len().min(MAX_PE_SCAN_BYTES)];

    for &key in PE_VERSION_KEYS {
        let needle = encode_utf16le_nul(key);
        let mut search_pos = 0usize;
        while let Some(idx) = find_subslice(capped, &needle, search_pos) {
            search_pos = idx + needle.len();
            let after_key = idx + needle.len();

            // Check if a standard Win32 `String` structure header precedes `szKey`:
            // struct String { WORD wLength; WORD wValueLength; WORD wType; WCHAR szKey[]; ... }
            let mut value_offset = after_key;
            let mut max_units = 128usize;

            if idx >= 6 {
                let w_len = u16::from_le_bytes([capped[idx - 6], capped[idx - 5]]) as usize;
                let w_val_len = u16::from_le_bytes([capped[idx - 4], capped[idx - 3]]) as usize;
                let w_type = u16::from_le_bytes([capped[idx - 2], capped[idx - 1]]);
                if w_type == 1 && w_len >= 6 + needle.len() && w_len <= 1024 {
                    if w_val_len == 0 {
                        // Explicitly empty value in Win32 VS_VERSION_INFO
                        continue;
                    }
                    max_units = w_val_len.min(128);
                    // Align relative to struct start (idx - 6) on a 4-byte boundary
                    let struct_start = idx - 6;
                    let rel = after_key - struct_start;
                    let pad = (4 - (rel % 4)) % 4;
                    value_offset = after_key.saturating_add(pad);
                } else {
                    // Fallback for simplified/non-aligned buffers: skip up to 2 UTF-16LE NUL units
                    let mut skipped = 0usize;
                    while skipped < 4
                        && value_offset + 1 < capped.len()
                        && capped[value_offset] == 0
                        && capped[value_offset + 1] == 0
                    {
                        value_offset += 2;
                        skipped += 2;
                    }
                }
            } else {
                let mut skipped = 0usize;
                while skipped < 4
                    && value_offset + 1 < capped.len()
                    && capped[value_offset] == 0
                    && capped[value_offset + 1] == 0
                {
                    value_offset += 2;
                    skipped += 2;
                }
            }

            if let Some(val) = read_utf16le_string(capped, value_offset, max_units) {
                // Guard against accidentally reading an adjacent VS_VERSION_INFO key name as value
                if PE_VERSION_KEYS.iter().any(|k| k.eq_ignore_ascii_case(&val)) {
                    continue;
                }
                found.insert(key, val);
                break;
            }
        }
    }

    found
}

fn normalize_pe_version(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.contains(',') {
        trimmed
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(".")
    } else {
        trimmed.to_string()
    }
}

fn extract_from_pe(bytes: &[u8], filename: &str) -> Vec<SbomComponent> {
    if !bytes.starts_with(b"MZ") {
        return Vec::new();
    }

    let mut kv = HashMap::new();

    // Try `.rsrc` sections via goblin first (safe on malformed PE), bounded by both section count
    // and aggregate scanned bytes so duplicate/overlapping `.rsrc` headers cannot cause CPU DoS.
    if let Ok(pe) = PE::parse(bytes) {
        let mut rsrc_scanned = 0usize;
        let mut remaining_budget = MAX_PE_SCAN_BYTES;
        let mut seen_spans: HashSet<(usize, usize)> = HashSet::new();

        for sec in &pe.sections {
            if rsrc_scanned >= MAX_PE_RSRC_SECTIONS || remaining_budget == 0 {
                break;
            }
            let sec_name = String::from_utf8_lossy(&sec.name);
            let clean_name = sec_name.trim_end_matches('\0');
            if clean_name.eq_ignore_ascii_case(".rsrc") {
                let off = sec.pointer_to_raw_data as usize;
                let sz = sec.size_of_raw_data as usize;
                if off < bytes.len() && sz > 0 {
                    let end = off
                        .saturating_add(sz.min(remaining_budget))
                        .min(bytes.len());
                    if end <= off || !seen_spans.insert((off, end)) {
                        continue;
                    }
                    rsrc_scanned += 1;
                    remaining_budget = remaining_budget.saturating_sub(end - off);
                    kv = extract_pe_kv_from_slice(&bytes[off..end]);
                    if !kv.is_empty() {
                        break;
                    }
                }
            }
        }
    }

    // Fallback: bounded scan of raw PE bytes (handles synthetic/stripped/malformed PEs)
    if kv.is_empty() {
        kv = extract_pe_kv_from_slice(bytes);
    }

    if kv.is_empty() {
        return Vec::new();
    }

    let name = kv
        .get("ProductName")
        .or_else(|| kv.get("InternalName"))
        .or_else(|| kv.get("OriginalFilename"))
        .cloned()
        .or_else(|| {
            let base = normalize_path_basename(filename);
            if base.is_empty() {
                None
            } else {
                Some(base)
            }
        });

    let version = kv
        .get("ProductVersion")
        .or_else(|| kv.get("FileVersion"))
        .map(|v| normalize_pe_version(v))
        .unwrap_or_else(|| "unknown".to_string());

    let supplier = kv.get("CompanyName").cloned();

    match name {
        Some(n) if !n.is_empty() => {
            let src = if filename.is_empty() {
                "VS_VERSION_INFO".to_string()
            } else {
                format!("{filename}#VS_VERSION_INFO")
            };
            vec![make_component("pe-binary", n, version, src, supplier)]
        }
        _ => Vec::new(),
    }
}

fn extract_components_with_status(
    bytes: &[u8],
    file_type: &str,
    filename: &str,
) -> ExtractionState {
    let mut state = ExtractionState::default();

    // 1. Direct standalone manifest by filename
    if let Some(kind) = classify_manifest_path(filename) {
        let src = if filename.is_empty() {
            "manifest".to_string()
        } else {
            filename.to_string()
        };
        let mut manifest_truncated = false;
        let parsed = parse_manifest(kind, bytes, &src, MAX_COMPONENTS, &mut manifest_truncated);
        state.components.extend(parsed);
        if manifest_truncated {
            state.mark_truncated(format!(
                "Manifest '{src}' exceeded size ({} MiB) or component ({MAX_COMPONENTS}) limit",
                MAX_MANIFEST_ENTRY_BYTES / (1024 * 1024)
            ));
        }
    } else if is_zip_like(bytes, file_type, filename) {
        // 2a. ZIP / JAR / WAR / WHL / APK container
        extract_from_zip(bytes, filename, &mut state);
    } else if is_gzip_like(bytes, file_type, filename) {
        // 2b. GZIP / TAR.GZ container
        let mut decoder = GzDecoder::new(Cursor::new(bytes));
        match read_bounded(&mut decoder, MAX_TOTAL_EXTRACTED_BYTES) {
            Ok((decompressed, truncated)) => {
                if truncated {
                    state.mark_truncated(format!(
                        "GZIP stream exceeded {} MiB extraction limit",
                        MAX_TOTAL_EXTRACTED_BYTES / (1024 * 1024)
                    ));
                } else if is_tar_buffer(&decompressed) {
                    extract_from_tar(&decompressed, filename, &mut state);
                }
            }
            Err(_) => {
                state.mark_truncated("GZIP stream could not be decompressed");
            }
        }
    } else if is_tar_buffer(bytes)
        || file_type.to_ascii_lowercase().contains("tar")
        || filename.to_ascii_lowercase().ends_with(".tar")
    {
        // 2c. Uncompressed TAR container
        extract_from_tar(bytes, filename, &mut state);
    } else if bytes.starts_with(b"MZ")
        || file_type
            .to_ascii_lowercase()
            .starts_with("executable/windows")
    {
        // 3. PE binary `VS_VERSION_INFO`
        state.components.extend(extract_from_pe(bytes, filename));
    } else {
        // Content sniff fallback for XML POMs submitted under generic filenames
        let ft = file_type.to_ascii_lowercase();
        if (ft.contains("xml") || filename.to_ascii_lowercase().ends_with(".xml"))
            && bytes.len() <= MAX_MANIFEST_ENTRY_BYTES
        {
            let text = String::from_utf8_lossy(bytes);
            if text.contains("<dependencies>") && text.contains("<artifactId>") {
                let src = if filename.is_empty() {
                    "pom.xml".to_string()
                } else {
                    filename.to_string()
                };
                let mut parsed = parse_pom_xml(&text, &src, MAX_COMPONENTS.saturating_add(1));
                if parsed.len() > MAX_COMPONENTS {
                    parsed.truncate(MAX_COMPONENTS);
                    state.mark_truncated(format!(
                        "POM '{src}' exceeded component limit ({MAX_COMPONENTS})"
                    ));
                }
                state.components.extend(parsed);
            }
        }
    }

    // Deduplicate by (ecosystem, name, version) preserving discovery order, bounded by MAX_COMPONENTS
    let mut seen: BTreeSet<(String, String, String)> = BTreeSet::new();
    let raw_components = std::mem::take(&mut state.components);
    let mut deduped = Vec::with_capacity(raw_components.len().min(MAX_COMPONENTS));
    for comp in raw_components {
        if deduped.len() >= MAX_COMPONENTS {
            state.mark_truncated(format!("SBOM component cap ({MAX_COMPONENTS}) exceeded"));
            break;
        }
        let key = (
            comp.ecosystem.to_ascii_lowercase(),
            comp.name.to_ascii_lowercase(),
            comp.version.to_ascii_lowercase(),
        );
        if seen.insert(key) {
            deduped.push(comp);
        }
    }
    state.components = deduped;
    state
}

/// Extract deduplicated software components from direct manifests, archives (ZIP/JAR/WAR/WHL/APK/TAR/TAR.GZ),
/// and PE `VS_VERSION_INFO` metadata blocks.
pub fn extract_components(bytes: &[u8], file_type: &str, filename: &str) -> Vec<SbomComponent> {
    extract_components_with_status(bytes, file_type, filename).components
}

// ============================================================================
// 3. CycloneDX 1.5 SBOM Builder
// ============================================================================

/// Build a valid CycloneDX 1.5 JSON SBOM document for the analyzed file and extracted components.
pub fn build_cyclonedx_sbom(filename: &str, sha256: &str, components: &[SbomComponent]) -> Value {
    let timestamp = Utc::now().to_rfc3339();
    let cdx_components: Vec<Value> = components
        .iter()
        .map(|comp| {
            let mut obj = serde_json::Map::new();
            obj.insert("type".to_string(), json!("library"));
            obj.insert("name".to_string(), json!(comp.name));
            obj.insert("version".to_string(), json!(comp.version));
            obj.insert("purl".to_string(), json!(comp.purl));
            if let Some(ref supplier) = comp.supplier {
                obj.insert("supplier".to_string(), json!({ "name": supplier }));
            }
            obj.insert(
                "properties".to_string(),
                json!([
                    { "name": "gantry:source_path", "value": comp.source_path },
                    { "name": "gantry:ecosystem", "value": comp.ecosystem }
                ]),
            );
            Value::Object(obj)
        })
        .collect();

    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": [
                {
                    "vendor": "Gantry",
                    "name": "gantry-vuln-sbom",
                    "version": SERVICE_VERSION
                }
            ],
            "component": {
                "type": "file",
                "name": filename,
                "hashes": [
                    {
                        "alg": "SHA-256",
                        "content": sha256
                    }
                ]
            }
        },
        "components": cdx_components
    })
}

// ============================================================================
// 4. SemVer Comparator, Offline Vulnerability DB, OSV Bundle Loader & Online OSV
// ============================================================================

#[derive(Debug, PartialEq, Eq)]
struct CoreSegment {
    num: u64,
    suffix: String,
    is_numeric: bool,
}

impl CoreSegment {
    fn parse(raw: &str) -> Self {
        let s = raw.trim();
        let digit_end = s
            .char_indices()
            .take_while(|(_, c)| c.is_ascii_digit())
            .last()
            .map(|(i, c)| i + c.len_utf8())
            .unwrap_or(0);
        if digit_end > 0 {
            let num = s[..digit_end].parse::<u64>().unwrap_or(0);
            let suffix = s[digit_end..].to_ascii_lowercase();
            Self {
                num,
                suffix,
                is_numeric: true,
            }
        } else {
            Self {
                num: 0,
                suffix: s.to_ascii_lowercase(),
                is_numeric: false,
            }
        }
    }
}

/// Order of a suffix attached to a number, relative to the plain number. `2.0rc1` comes before `2.0`,
/// and `1.0.1g` after `1.0.1`. A lone letter is a patch level, as OpenSSL uses it, while Python's
/// `1.0a1` always carries a number.
fn suffix_rank(suffix: &str) -> i8 {
    if suffix.is_empty() {
        return 0;
    }
    let word: String = suffix
        .chars()
        .take_while(char::is_ascii_alphabetic)
        .collect();
    let has_number = suffix.len() > word.len();
    match word.as_str() {
        "rc" | "alpha" | "beta" | "dev" | "pre" | "preview" | "snapshot" | "cr" => -1,
        "a" | "b" | "c" if has_number => -1,
        _ => 1,
    }
}

/// Order of a dotted segment that does not start with a digit, relative to nothing being there.
fn word_segment_rank(word: &str) -> i8 {
    if word.starts_with("post") {
        1
    } else if matches!(word, "final" | "release" | "ga") {
        0
    } else {
        -1
    }
}

fn compare_core_segments(a: &CoreSegment, b: &CoreSegment) -> Ordering {
    match (a.is_numeric, b.is_numeric) {
        (true, true) => a
            .num
            .cmp(&b.num)
            .then_with(|| suffix_rank(&a.suffix).cmp(&suffix_rank(&b.suffix)))
            .then_with(|| compare_prerelease(&a.suffix, &b.suffix)),
        // A missing segment reads as 0, so compare a word such as `post1` or `RELEASE` with it.
        (true, false) if a.num == 0 && a.suffix.is_empty() => 0.cmp(&word_segment_rank(&b.suffix)),
        (false, true) if b.num == 0 && b.suffix.is_empty() => word_segment_rank(&a.suffix).cmp(&0),
        (true, false) => Ordering::Greater,
        (false, true) => Ordering::Less,
        (false, false) => a.suffix.cmp(&b.suffix),
    }
}

#[derive(Debug, PartialEq, Eq)]
enum PreToken {
    Num(u64),
    Alpha(String),
}

fn tokenize_prerelease_ident(ident: &str) -> Vec<PreToken> {
    let mut tokens = Vec::new();
    let bytes = ident.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            let num = ident[start..i].parse::<u64>().unwrap_or(0);
            tokens.push(PreToken::Num(num));
        } else {
            let start = i;
            while i < bytes.len() && !bytes[i].is_ascii_digit() {
                i += 1;
            }
            tokens.push(PreToken::Alpha(ident[start..i].to_ascii_lowercase()));
        }
    }
    tokens
}

fn compare_prerelease(a: &str, b: &str) -> Ordering {
    let a_parts: Vec<&str> = a.split('.').collect();
    let b_parts: Vec<&str> = b.split('.').collect();
    let max_len = a_parts.len().max(b_parts.len());

    for idx in 0..max_len {
        match (a_parts.get(idx), b_parts.get(idx)) {
            (Some(pa), Some(pb)) => {
                let ta = tokenize_prerelease_ident(pa);
                let tb = tokenize_prerelease_ident(pb);
                let tlen = ta.len().max(tb.len());
                for j in 0..tlen {
                    let ord = match (ta.get(j), tb.get(j)) {
                        (Some(PreToken::Num(na)), Some(PreToken::Num(nb))) => na.cmp(nb),
                        (Some(PreToken::Alpha(sa)), Some(PreToken::Alpha(sb))) => sa.cmp(sb),
                        (Some(PreToken::Num(_)), Some(PreToken::Alpha(_))) => Ordering::Less,
                        (Some(PreToken::Alpha(_)), Some(PreToken::Num(_))) => Ordering::Greater,
                        (None, Some(_)) => Ordering::Less,
                        (Some(_), None) => Ordering::Greater,
                        (None, None) => Ordering::Equal,
                    };
                    if ord != Ordering::Equal {
                        return ord;
                    }
                }
            }
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (None, None) => {}
        }
    }
    Ordering::Equal
}

fn split_version(raw: &str) -> (Vec<CoreSegment>, Option<&str>) {
    let mut s = raw.trim();
    if let Some(rest) = s.strip_prefix('v').or_else(|| s.strip_prefix('V')) {
        if rest.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            s = rest;
        }
    }
    // Ignore SemVer build metadata (+...)
    let without_build = s.split('+').next().unwrap_or(s);
    let (core_str, pre_opt) = match without_build.split_once('-') {
        Some((core, pre)) if !pre.is_empty() => (core, Some(pre)),
        Some((core, _)) => (core, None),
        None => (without_build, None),
    };

    let segments = core_str
        .split('.')
        .filter(|seg| !seg.is_empty())
        .map(CoreSegment::parse)
        .collect();
    (segments, pre_opt)
}

/// Compare two version strings handling leading `v`, varying dot-segment counts,
/// letter patch suffixes (`1.0.1f` vs `1.0.1g`), and SemVer pre-release tags (`-alpha`, `-rc1`).
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let (a_segs, a_pre) = split_version(a);
    let (b_segs, b_pre) = split_version(b);

    let zero_seg = CoreSegment {
        num: 0,
        suffix: String::new(),
        is_numeric: true,
    };
    let max_len = a_segs.len().max(b_segs.len());
    for i in 0..max_len {
        let sa = a_segs.get(i).unwrap_or(&zero_seg);
        let sb = b_segs.get(i).unwrap_or(&zero_seg);
        let ord = compare_core_segments(sa, sb);
        if ord != Ordering::Equal {
            return ord;
        }
    }

    match (a_pre, b_pre) {
        (None, None) => Ordering::Equal,
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (Some(pa), Some(pb)) => compare_prerelease(pa, pb),
    }
}

#[derive(Debug, Clone, Default)]
struct VulnIndex {
    by_eco_pkg: HashMap<(String, String), Vec<usize>>,
    maven_by_artifact: HashMap<String, Vec<usize>>,
}

impl VulnIndex {
    fn from_advisories(advisories: &[VulnAdvisory]) -> Self {
        let mut idx = Self::default();
        for (i, advisory) in advisories.iter().enumerate() {
            idx.insert(i, advisory);
        }
        idx
    }

    fn insert(&mut self, i: usize, advisory: &VulnAdvisory) {
        let eco = advisory.ecosystem.to_ascii_lowercase();
        let pkg = normalize_package_name(&eco, &advisory.package);
        if eco == "maven" {
            if let Some(artifact) = pkg.rsplit('/').next() {
                self.maven_by_artifact
                    .entry(artifact.to_string())
                    .or_default()
                    .push(i);
            }
        }
        self.by_eco_pkg.entry((eco, pkg)).or_default().push(i);
    }
}

struct CachedEnvBundle {
    path: String,
    modified: Option<SystemTime>,
    len: u64,
    db: Result<OfflineVulnDb, String>,
}

/// Offline vulnerability advisory database with built-in high-impact CVEs and OSV JSON bundle support.
#[derive(Debug, Clone, Default)]
pub struct OfflineVulnDb {
    advisories: Arc<Vec<VulnAdvisory>>,
    index: Arc<VulnIndex>,
}

#[allow(clippy::too_many_arguments)]
fn adv(
    id: &str,
    ecosystem: &str,
    package: &str,
    affected_gte: Option<&str>,
    affected_lt: Option<&str>,
    exact_versions: &[&str],
    severity: CveSeverity,
    cvss: f32,
    fixed_version: Option<&str>,
    summary: &str,
    reference: &str,
) -> VulnAdvisory {
    VulnAdvisory {
        id: id.to_string(),
        ecosystem: ecosystem.to_string(),
        package: package.to_string(),
        affected_lt: affected_lt.map(str::to_string),
        affected_lte: None,
        affected_gte: affected_gte.map(str::to_string),
        exact_versions: exact_versions.iter().map(|s| (*s).to_string()).collect(),
        severity,
        cvss: Some(cvss),
        summary: summary.to_string(),
        fixed_version: fixed_version.map(str::to_string),
        references: vec![reference.to_string()],
    }
}

fn normalize_osv_ecosystem(eco: &str) -> String {
    let eco = eco.trim().to_ascii_lowercase();
    // `Maven:https://repo.example.com` names a repository.
    match eco.split(':').next().unwrap_or_default() {
        "crates.io" | "cargo" => "cargo".to_string(),
        "npm" => "npm".to_string(),
        "pypi" => "pypi".to_string(),
        "go" | "golang" => "golang".to_string(),
        "maven" => "maven".to_string(),
        "packagist" | "composer" => "composer".to_string(),
        "pe-binary" => "pe-binary".to_string(),
        "" => "generic".to_string(),
        _ => eco,
    }
}

fn normalize_package_name(ecosystem: &str, name: &str) -> String {
    let lower = name.trim().to_ascii_lowercase();
    match ecosystem {
        "maven" => lower.replace(':', "/"),
        // PEP 503: runs of these characters are all the same.
        "pypi" => lower
            .split(['-', '_', '.'])
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join("-"),
        _ => lower,
    }
}

/// The severity in an OSV record, or in one of its `affected` entries.
fn parse_osv_severity(obj: &serde_json::Map<String, Value>) -> (CveSeverity, Option<f32>) {
    let label = |key: &str| {
        let label = obj.get(key)?.get("severity")?.as_str()?;
        Some(CveSeverity::from_label(label)).filter(|s| *s != CveSeverity::Unknown)
    };
    if let Some(severity) = label("database_specific").or_else(|| label("ecosystem_specific")) {
        return (severity, None);
    }
    let entries = obj.get("severity").and_then(Value::as_array);
    for entry in entries.into_iter().flatten() {
        let Some(score) = entry.get("score") else {
            continue;
        };
        let number = match score {
            Value::Number(number) => number.as_f64().map(|n| n as f32),
            Value::String(text) => text.trim().parse().ok().or_else(|| cvss_score(text)),
            _ => None,
        };
        if let Some(number) = number {
            return (CveSeverity::from_cvss(number), Some(number));
        }
        let severity = CveSeverity::from_label(score.as_str().unwrap_or_default());
        if severity != CveSeverity::Unknown {
            return (severity, None);
        }
    }
    (CveSeverity::Unknown, None)
}

/// The base score of a CVSS 2 or 3 vector, such as `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`.
/// Version 4 needs a table that is not here.
fn cvss_score(vector: &str) -> Option<f32> {
    let vector = vector.trim();
    let metrics: HashMap<&str, &str> = vector
        .split('/')
        .filter_map(|metric| metric.split_once(':'))
        .collect();
    let value = |metric: &str, weights: &[(&str, f64)]| {
        let value = metrics.get(metric)?;
        let weight = weights.iter().find(|(name, _)| name == value)?;
        Some(weight.1)
    };
    let score = if metrics.get("CVSS").is_some_and(|v| v.starts_with("3.")) {
        let is_changed = value("S", &[("U", 0.0), ("C", 1.0)])? > 0.0;
        let privileges = if is_changed {
            [("N", 0.85), ("L", 0.68), ("H", 0.5)]
        } else {
            [("N", 0.85), ("L", 0.62), ("H", 0.27)]
        };
        let exploitability = 8.22
            * value("AV", &[("N", 0.85), ("A", 0.62), ("L", 0.55), ("P", 0.2)])?
            * value("AC", &[("L", 0.77), ("H", 0.44)])?
            * value("PR", &privileges)?
            * value("UI", &[("N", 0.85), ("R", 0.62)])?;
        let harm = |metric| value(metric, &[("H", 0.56), ("L", 0.22), ("N", 0.0)]);
        let base = 1.0 - (1.0 - harm("C")?) * (1.0 - harm("I")?) * (1.0 - harm("A")?);
        let impact = if is_changed {
            7.52 * (base - 0.029) - 3.25 * (base - 0.02).powi(15)
        } else {
            6.42 * base
        };
        if impact <= 0.0 {
            return Some(0.0);
        }
        let scope = if is_changed { 1.08 } else { 1.0 };
        // Rounded up to one decimal place, in the way that version 3.1 defines.
        let score = (scope * (impact + exploitability)).min(10.0);
        let hundred_thousandths = (score * 100_000.0).round() as i64;
        (hundred_thousandths as f64 / 10_000.0).ceil() / 10.0
    } else if metrics.contains_key("Au") {
        let harm = |metric| value(metric, &[("N", 0.0), ("P", 0.275), ("C", 0.66)]);
        let impact = 10.41 * (1.0 - (1.0 - harm("C")?) * (1.0 - harm("I")?) * (1.0 - harm("A")?));
        let exploitability = 20.0
            * value("AV", &[("L", 0.395), ("A", 0.646), ("N", 1.0)])?
            * value("AC", &[("H", 0.35), ("M", 0.61), ("L", 0.71)])?
            * value("Au", &[("M", 0.45), ("S", 0.56), ("N", 0.704)])?;
        let factor = if impact == 0.0 { 0.0 } else { 1.176 };
        (((0.6 * impact + 0.4 * exploitability - 1.5) * factor) * 10.0).round() / 10.0
    } else {
        return None;
    };
    Some(score as f32)
}

fn parse_osv_object(val: &Value) -> Vec<VulnAdvisory> {
    let Some(obj) = val.as_object() else {
        return Vec::new();
    };
    // Only attempt direct `VulnAdvisory` deserialization if the object carries Gantry's
    // top-level `ecosystem` + `package` fields (avoiding deep-cloning every standard OSV object).
    if obj.contains_key("ecosystem") && obj.contains_key("package") {
        if let Ok(direct) = serde_json::from_value::<VulnAdvisory>(val.clone()) {
            return vec![direct];
        }
    }
    let Some(id) = obj.get("id").and_then(Value::as_str) else {
        return Vec::new();
    };
    let summary = obj
        .get("summary")
        .and_then(Value::as_str)
        .or_else(|| obj.get("details").and_then(Value::as_str))
        .unwrap_or("OSV vulnerability advisory")
        .lines()
        .next()
        .unwrap_or("OSV vulnerability advisory")
        .trim()
        .to_string();

    let (severity, cvss) = parse_osv_severity(obj);

    let references: Vec<String> = obj
        .get("references")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|r| r.get("url").and_then(Value::as_str).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    let Some(affected) = obj.get("affected").and_then(Value::as_array) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for aff in affected {
        let Some(pkg) = aff.get("package").and_then(Value::as_object) else {
            continue;
        };
        // The severity can also be given for each package.
        let (severity, cvss) = match aff.as_object().map(parse_osv_severity) {
            Some(own) if severity == CveSeverity::Unknown => own,
            _ => (severity, cvss),
        };
        let raw_eco = pkg.get("ecosystem").and_then(Value::as_str).unwrap_or("");
        let ecosystem = normalize_osv_ecosystem(raw_eco);
        let Some(raw_pkg_name) = pkg.get("name").and_then(Value::as_str) else {
            continue;
        };
        let package = if ecosystem == "maven" {
            raw_pkg_name.replace(':', "/")
        } else {
            raw_pkg_name.to_string()
        };

        let exact_versions: Vec<String> = aff
            .get("versions")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();

        if let Some(ranges) = aff.get("ranges").and_then(Value::as_array) {
            for range in ranges {
                // GIT ranges hold commit hashes, which would parse as nonsense versions.
                if range.get("type").and_then(Value::as_str) == Some("GIT") {
                    continue;
                }
                let Some(events) = range.get("events").and_then(Value::as_array) else {
                    continue;
                };
                let mut push = |from: &str, lt: Option<&str>, lte: Option<&str>| {
                    out.push(VulnAdvisory {
                        id: id.to_string(),
                        ecosystem: ecosystem.clone(),
                        package: package.clone(),
                        affected_lt: lt.map(str::to_string),
                        affected_lte: lte.map(str::to_string),
                        affected_gte: Some(from.to_string()),
                        exact_versions: Vec::new(),
                        severity,
                        cvss,
                        summary: summary.clone(),
                        fixed_version: lt.map(str::to_string),
                        references: references.clone(),
                    });
                };
                let mut introduced: Option<&str> = None;
                for ev in events {
                    let get = |k: &str| ev.get(k).and_then(Value::as_str);
                    if let Some(intro) = get("introduced") {
                        introduced = Some(intro);
                    } else if let Some(fixed) = get("fixed") {
                        push(introduced.take().unwrap_or("0"), Some(fixed), None);
                    } else if let Some(last) = get("last_affected") {
                        push(introduced.take().unwrap_or("0"), None, Some(last));
                    }
                }
                // Introduced and never fixed: every later version is affected.
                if let Some(from) = introduced {
                    push(from, None, None);
                }
            }
        }

        if !exact_versions.is_empty() {
            out.push(VulnAdvisory {
                id: id.to_string(),
                ecosystem,
                package,
                affected_lt: None,
                affected_lte: None,
                affected_gte: None,
                exact_versions,
                severity,
                cvss,
                summary: summary.clone(),
                fixed_version: None,
                references: references.clone(),
            });
        }
    }

    out
}

impl OfflineVulnDb {
    pub fn new(mut advisories: Vec<VulnAdvisory>) -> Self {
        if advisories.len() > MAX_ADVISORIES_PER_BUNDLE {
            advisories.truncate(MAX_ADVISORIES_PER_BUNDLE);
        }
        let index = VulnIndex::from_advisories(&advisories);
        Self {
            advisories: Arc::new(advisories),
            index: Arc::new(index),
        }
    }

    pub fn advisories(&self) -> &[VulnAdvisory] {
        self.advisories.as_slice()
    }

    pub fn extend(&mut self, more: Vec<VulnAdvisory>) {
        let advs = Arc::make_mut(&mut self.advisories);
        let idx = Arc::make_mut(&mut self.index);
        for item in more {
            if advs.len() >= MAX_ADVISORIES_PER_BUNDLE {
                break;
            }
            let pos = advs.len();
            idx.insert(pos, &item);
            advs.push(item);
        }
    }

    /// Pre-seeded offline advisory database covering 20+ well-known real-world CVEs across ecosystems.
    /// Cached once in a `OnceLock` so callers clone only cheap `Arc` handles.
    pub fn builtin() -> Self {
        static BUILTIN: OnceLock<OfflineVulnDb> = OnceLock::new();
        BUILTIN
            .get_or_init(|| {
                Self::new(vec![
                // Maven / Java
                adv(
                    "CVE-2021-44228",
                    "maven",
                    "org.apache.logging.log4j/log4j-core",
                    Some("2.0.0"),
                    Some("2.15.0"),
                    &[],
                    CveSeverity::Critical,
                    10.0,
                    Some("2.15.0"),
                    "Apache Log4j2 JNDI lookup remote code execution (Log4Shell)",
                    "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
                ),
                adv(
                    "CVE-2021-45046",
                    "maven",
                    "org.apache.logging.log4j/log4j-core",
                    Some("2.0.0"),
                    Some("2.16.0"),
                    &[],
                    CveSeverity::Critical,
                    9.0,
                    Some("2.16.0"),
                    "Apache Log4j2 incomplete fix for Log4Shell enabling RCE via Thread Context Map",
                    "https://nvd.nist.gov/vuln/detail/CVE-2021-45046",
                ),
                adv(
                    "CVE-2022-22965",
                    "maven",
                    "org.springframework/spring-beans",
                    Some("5.3.0"),
                    Some("5.3.18"),
                    &[],
                    CveSeverity::Critical,
                    9.8,
                    Some("5.3.18"),
                    "Spring Framework RCE via Data Binding on JDK 9+ (Spring4Shell)",
                    "https://nvd.nist.gov/vuln/detail/CVE-2022-22965",
                ),
                adv(
                    "CVE-2022-42889",
                    "maven",
                    "org.apache.commons/commons-text",
                    Some("1.5"),
                    Some("1.10.0"),
                    &[],
                    CveSeverity::Critical,
                    9.8,
                    Some("1.10.0"),
                    "Apache Commons Text StringSubstitutor remote code execution (Text4Shell)",
                    "https://nvd.nist.gov/vuln/detail/CVE-2022-42889",
                ),
                // npm / JavaScript
                adv(
                    "CVE-2021-23337",
                    "npm",
                    "lodash",
                    None,
                    Some("4.17.21"),
                    &[],
                    CveSeverity::High,
                    7.2,
                    Some("4.17.21"),
                    "Lodash command injection via template function",
                    "https://nvd.nist.gov/vuln/detail/CVE-2021-23337",
                ),
                adv(
                    "CVE-2022-24999",
                    "npm",
                    "qs",
                    None,
                    Some("6.10.3"),
                    &[],
                    CveSeverity::High,
                    7.5,
                    Some("6.10.3"),
                    "qs prototype pollution via __proto__ keys causing DoS in Express",
                    "https://nvd.nist.gov/vuln/detail/CVE-2022-24999",
                ),
                adv(
                    "CVE-2024-29041",
                    "npm",
                    "express",
                    None,
                    Some("4.19.2"),
                    &[],
                    CveSeverity::Medium,
                    6.1,
                    Some("4.19.2"),
                    "Express.js open redirect vulnerability in res.redirect/res.location",
                    "https://nvd.nist.gov/vuln/detail/CVE-2024-29041",
                ),
                // PyPI / Python
                adv(
                    "CVE-2020-14343",
                    "pypi",
                    "pyyaml",
                    None,
                    Some("5.4"),
                    &[],
                    CveSeverity::Critical,
                    9.8,
                    Some("5.4"),
                    "PyYAML arbitrary code execution via FullLoader/yaml.load",
                    "https://nvd.nist.gov/vuln/detail/CVE-2020-14343",
                ),
                adv(
                    "CVE-2023-32681",
                    "pypi",
                    "requests",
                    None,
                    Some("2.31.0"),
                    &[],
                    CveSeverity::Medium,
                    6.1,
                    Some("2.31.0"),
                    "Python Requests unintended leak of Proxy-Authorization header on redirect",
                    "https://nvd.nist.gov/vuln/detail/CVE-2023-32681",
                ),
                adv(
                    "CVE-2023-45803",
                    "pypi",
                    "urllib3",
                    None,
                    Some("2.0.7"),
                    &[],
                    CveSeverity::Medium,
                    4.2,
                    Some("2.0.7"),
                    "urllib3 request body not stripped after HTTP 303 redirect",
                    "https://nvd.nist.gov/vuln/detail/CVE-2023-45803",
                ),
                adv(
                    "CVE-2024-26130",
                    "pypi",
                    "cryptography",
                    None,
                    Some("42.0.4"),
                    &[],
                    CveSeverity::High,
                    7.5,
                    Some("42.0.4"),
                    "Python cryptography NULL pointer dereference in PKCS12 serialization",
                    "https://nvd.nist.gov/vuln/detail/CVE-2024-26130",
                ),
                // Golang
                adv(
                    "CVE-2023-44487",
                    "golang",
                    "golang.org/x/net",
                    None,
                    Some("0.17.0"),
                    &[],
                    CveSeverity::High,
                    7.5,
                    Some("0.17.0"),
                    "HTTP/2 Rapid Reset attack enabling denial of service in golang.org/x/net/http2",
                    "https://nvd.nist.gov/vuln/detail/CVE-2023-44487",
                ),
                // Cargo / Rust
                adv(
                    "CVE-2022-24713",
                    "cargo",
                    "regex",
                    None,
                    Some("1.5.5"),
                    &[],
                    CveSeverity::High,
                    7.5,
                    Some("1.5.5"),
                    "Rust regex crate denial of service via crafted regular expression",
                    "https://nvd.nist.gov/vuln/detail/CVE-2022-24713",
                ),
                adv(
                    "CVE-2023-26964",
                    "cargo",
                    "h2",
                    None,
                    Some("0.3.17"),
                    &[],
                    CveSeverity::High,
                    7.5,
                    Some("0.3.17"),
                    "Rust h2 crate HTTP/2 stream reset memory exhaustion DoS",
                    "https://nvd.nist.gov/vuln/detail/CVE-2023-26964",
                ),
                adv(
                    "CVE-2024-32650",
                    "cargo",
                    "rustls",
                    Some("0.22.0"),
                    Some("0.22.4"),
                    &[],
                    CveSeverity::High,
                    7.5,
                    Some("0.22.4"),
                    "rustls infinite loop on malformed TLS ClientHello message",
                    "https://nvd.nist.gov/vuln/detail/CVE-2024-32650",
                ),
                // Generic / Native Libraries & Binaries
                adv(
                    "CVE-2024-3094",
                    "generic",
                    "xz",
                    None,
                    None,
                    &["5.6.0", "5.6.1"],
                    CveSeverity::Critical,
                    10.0,
                    Some("5.6.2"),
                    "XZ Utils supply-chain backdoor targeting OpenSSH authentication",
                    "https://nvd.nist.gov/vuln/detail/CVE-2024-3094",
                ),
                adv(
                    "CVE-2023-4863",
                    "generic",
                    "libwebp",
                    None,
                    Some("1.3.2"),
                    &[],
                    CveSeverity::Critical,
                    8.8,
                    Some("1.3.2"),
                    "libwebp heap buffer overflow in Huffman table decoding",
                    "https://nvd.nist.gov/vuln/detail/CVE-2023-4863",
                ),
                adv(
                    "CVE-2014-0160",
                    "generic",
                    "openssl",
                    Some("1.0.1"),
                    Some("1.0.1g"),
                    &[],
                    CveSeverity::Critical,
                    7.5,
                    Some("1.0.1g"),
                    "OpenSSL TLS Heartbeat extension memory disclosure (Heartbleed)",
                    "https://nvd.nist.gov/vuln/detail/CVE-2014-0160",
                ),
                adv(
                    "CVE-2023-38545",
                    "generic",
                    "curl",
                    Some("7.69.0"),
                    Some("8.4.0"),
                    &[],
                    CveSeverity::Critical,
                    9.8,
                    Some("8.4.0"),
                    "curl SOCKS5 heap-based buffer overflow on long hostname",
                    "https://nvd.nist.gov/vuln/detail/CVE-2023-38545",
                ),
                adv(
                    "CVE-2023-4911",
                    "generic",
                    "glibc",
                    Some("2.34"),
                    Some("2.38"),
                    &[],
                    CveSeverity::High,
                    7.8,
                    Some("2.38"),
                    "GNU C Library ld.so GLIBC_TUNABLES buffer overflow (Looney Tunables)",
                    "https://nvd.nist.gov/vuln/detail/CVE-2023-4911",
                ),
                // Composer / PHP
                adv(
                    "CVE-2022-24823",
                    "composer",
                    "composer/composer",
                    None,
                    Some("2.3.5"),
                    &[],
                    CveSeverity::Medium,
                    5.5,
                    Some("2.3.5"),
                    "Composer command injection via crafted git/hg branch names",
                    "https://nvd.nist.gov/vuln/detail/CVE-2022-24823",
                ),
                ])
            })
            .clone()
    }

    /// Parse an offline JSON vulnerability bundle containing either:
    /// - A JSON array of `VulnAdvisory` objects
    /// - A single or array of standard OSV JSON advisory objects
    /// - An object with an `"advisories"` or `"vulns"` array
    pub fn load_osv_json_str(raw: &str) -> anyhow::Result<Vec<VulnAdvisory>> {
        let parsed: Value = serde_json::from_str(raw)
            .with_context(|| "failed to parse offline OSV/advisory JSON bundle")?;

        let mut out = Vec::new();
        match parsed {
            Value::Array(items) => {
                for item in &items {
                    if out.len() >= MAX_ADVISORIES_PER_BUNDLE {
                        break;
                    }
                    for adv in parse_osv_object(item) {
                        if out.len() >= MAX_ADVISORIES_PER_BUNDLE {
                            break;
                        }
                        out.push(adv);
                    }
                }
            }
            Value::Object(ref map) => {
                if let Some(arr) = map
                    .get("advisories")
                    .or_else(|| map.get("vulns"))
                    .and_then(Value::as_array)
                {
                    for item in arr {
                        if out.len() >= MAX_ADVISORIES_PER_BUNDLE {
                            break;
                        }
                        for adv in parse_osv_object(item) {
                            if out.len() >= MAX_ADVISORIES_PER_BUNDLE {
                                break;
                            }
                            out.push(adv);
                        }
                    }
                } else {
                    out.extend(parse_osv_object(&parsed));
                }
            }
            _ => {
                return Err(anyhow!(
                    "expected JSON object or array for offline vulnerability bundle"
                ));
            }
        }
        Ok(out)
    }

    /// Load an optional air-gapped OSV JSON bundle from `GANTRY_OSV_BUNDLE_PATH`.
    /// Cached across calls by `(path, mtime, size)` so repeated file assessments do not re-read
    /// or re-parse a multi-megabyte JSON bundle from disk.
    pub fn load_from_env_bundle() -> Option<Self> {
        Self::try_load_from_env_bundle().unwrap_or_else(|problem| {
            tracing::warn!(%problem, "no advisories are used from GANTRY_OSV_BUNDLE_PATH");
            None
        })
    }

    /// Like `load_from_env_bundle`, and says what is wrong if the file cannot be used.
    fn try_load_from_env_bundle() -> Result<Option<Self>, String> {
        static CACHE: OnceLock<RwLock<Option<CachedEnvBundle>>> = OnceLock::new();

        let path = std::env::var("GANTRY_OSV_BUNDLE_PATH").unwrap_or_default();
        let path = path.trim();
        if path.is_empty() {
            return Ok(None);
        }
        let unreadable = |e: std::io::Error| format!("it cannot be read: {e}");
        let meta = std::fs::metadata(path).map_err(unreadable)?;
        let (len, modified) = (meta.len(), meta.modified().ok());

        let lock = CACHE.get_or_init(|| RwLock::new(None));
        {
            let guard = lock.read().unwrap_or_else(|e| e.into_inner());
            if let Some(cached) = guard.as_ref() {
                if cached.path == path && cached.len == len && cached.modified == modified {
                    return cached.db.clone().map(Some);
                }
            }
        }

        let load = || {
            if len > MAX_OSV_BUNDLE_BYTES {
                return Err(format!(
                    "it has {len} bytes, and at most {MAX_OSV_BUNDLE_BYTES} are possible"
                ));
            }
            let content = std::fs::read_to_string(path).map_err(unreadable)?;
            Self::load_osv_json_str(&content)
                .map(Self::new)
                .map_err(|e| format!("it is not valid: {e}"))
        };
        let db = load();
        let mut guard = lock.write().unwrap_or_else(|e| e.into_inner());
        *guard = Some(CachedEnvBundle {
            path: path.to_string(),
            modified,
            len,
            db: db.clone(),
        });
        db.map(Some)
    }

    fn eval_advisory(
        advisory: &VulnAdvisory,
        comp: &SbomComponent,
        ver: &str,
        seen: &mut BTreeSet<(String, String, String, String)>,
        findings: &mut Vec<VulnFinding>,
    ) {
        if findings.len() >= MAX_VULN_FINDINGS {
            return;
        }
        let compare = |other: &str| versions::compare(&advisory.ecosystem, ver, other);
        let version_matches = if !advisory.exact_versions.is_empty() {
            advisory
                .exact_versions
                .iter()
                .any(|ev| ev.eq_ignore_ascii_case(ver) || compare(ev) == Ordering::Equal)
        } else if advisory.affected_lt.is_some() || advisory.affected_gte.is_some() {
            let gte_ok = advisory
                .affected_gte
                .as_deref()
                // "0" stands for every version, even one that comes before 0.
                .map(|lo| lo == "0" || compare(lo) != Ordering::Less)
                .unwrap_or(true);
            let lt_ok = advisory
                .affected_lt
                .as_deref()
                .map(|hi| compare(hi) == Ordering::Less)
                .unwrap_or(true);
            let lte_ok = advisory
                .affected_lte
                .as_deref()
                .is_none_or(|hi| compare(hi) != Ordering::Greater);
            gte_ok && lt_ok && lte_ok
        } else {
            false
        };

        if version_matches {
            let key = (
                advisory.id.clone(),
                comp.name.clone(),
                ver.to_string(),
                comp.source_path.clone(),
            );
            if seen.insert(key) {
                findings.push(VulnFinding {
                    advisory_id: advisory.id.clone(),
                    package: comp.name.clone(),
                    ecosystem: comp.ecosystem.clone(),
                    installed_version: ver.to_string(),
                    fixed_version: advisory.fixed_version.clone(),
                    severity: advisory.severity,
                    summary: advisory.summary.clone(),
                    source_path: comp.source_path.clone(),
                    purl: comp.purl.clone(),
                });
            }
        }
    }

    /// Match a list of extracted SBOM components against indexed advisories in this database.
    pub fn match_components(&self, components: &[SbomComponent]) -> Vec<VulnFinding> {
        let mut findings = Vec::new();
        let mut seen: BTreeSet<(String, String, String, String)> = BTreeSet::new();

        for comp in components {
            if findings.len() >= MAX_VULN_FINDINGS {
                break;
            }
            let ver = comp.version.trim();
            if ver.is_empty() || ver.eq_ignore_ascii_case("unknown") {
                continue;
            }
            let comp_eco = comp.ecosystem.to_ascii_lowercase();
            let comp_pkg = normalize_package_name(&comp_eco, &comp.name);

            if let Some(indices) = self
                .index
                .by_eco_pkg
                .get(&(comp_eco.clone(), comp_pkg.clone()))
            {
                for &idx in indices {
                    if let Some(advisory) = self.advisories.get(idx) {
                        Self::eval_advisory(advisory, comp, ver, &mut seen, &mut findings);
                    }
                }
            }

            // PE binaries also match `generic` native library advisories (e.g. openssl, curl, libwebp)
            if comp_eco == "pe-binary" {
                if let Some(indices) = self
                    .index
                    .by_eco_pkg
                    .get(&("generic".to_string(), comp_pkg.clone()))
                {
                    for &idx in indices {
                        if let Some(advisory) = self.advisories.get(idx) {
                            Self::eval_advisory(advisory, comp, ver, &mut seen, &mut findings);
                        }
                    }
                }
            }

            // Allow MANIFEST.MF artifactId-only matches (e.g. "log4j-core") for Maven components
            if comp_eco == "maven" && !comp_pkg.contains('/') {
                if let Some(indices) = self.index.maven_by_artifact.get(&comp_pkg) {
                    for &idx in indices {
                        if let Some(advisory) = self.advisories.get(idx) {
                            Self::eval_advisory(advisory, comp, ver, &mut seen, &mut findings);
                        }
                    }
                }
            }
        }

        sort_findings(&mut findings);
        findings
    }
}

fn sort_findings(findings: &mut [VulnFinding]) {
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.advisory_id.cmp(&b.advisory_id))
            .then_with(|| a.package.cmp(&b.package))
            .then_with(|| a.installed_version.cmp(&b.installed_version))
    });
}

fn merge_findings(primary: &mut Vec<VulnFinding>, additional: Vec<VulnFinding>) {
    let mut seen: BTreeSet<(String, String, String, String)> = primary
        .iter()
        .map(|f| {
            (
                f.advisory_id.clone(),
                f.package.clone(),
                f.installed_version.clone(),
                f.source_path.clone(),
            )
        })
        .collect();
    for f in additional {
        let key = (
            f.advisory_id.clone(),
            f.package.clone(),
            f.installed_version.clone(),
            f.source_path.clone(),
        );
        if seen.insert(key) {
            primary.push(f);
        }
    }
    sort_findings(primary);
}

/// Pure-Rust offline SBOM extraction, vulnerability matching, and CycloneDX 1.5 report generation.
pub fn assess_bytes_sbom_vuln(
    bytes: &[u8],
    file_type: &str,
    filename: &str,
    sha256: &str,
    extra_db: Option<&OfflineVulnDb>,
) -> SbomVulnReport {
    let extracted = extract_components_with_status(bytes, file_type, filename);
    let components = extracted.components;
    let builtin_db = OfflineVulnDb::builtin();
    let mut vulnerabilities = builtin_db.match_components(&components);

    if let Some(extra) = extra_db {
        let extra_hits = extra.match_components(&components);
        merge_findings(&mut vulnerabilities, extra_hits);
    }

    let highest_severity = vulnerabilities.iter().map(|v| v.severity).max();
    let cyclonedx_json = build_cyclonedx_sbom(filename, sha256, &components);

    SbomVulnReport {
        components,
        vulnerabilities,
        highest_severity,
        cyclonedx_json,
        truncated: extracted.truncated,
        warnings: extracted.warnings,
    }
}

/// Look the components of a report up in the advisories that this server is set up to use: the file
/// at `GANTRY_OSV_BUNDLE_PATH`, and OSV.dev if `GANTRY_OSV_ONLINE` allows it and the marking does.
/// The sandboxed worker that found the components can reach neither.
pub async fn add_configured_advisories(report: &mut SbomVulnReport, classification: &str) {
    match tokio::task::spawn_blocking(OfflineVulnDb::try_load_from_env_bundle).await {
        Ok(Ok(None)) => {}
        Ok(Ok(Some(db))) => {
            let found = db.match_components(&report.components);
            VulnSbomService::merge_online_findings(report, found);
        }
        Ok(Err(problem)) => report.warnings.push(format!(
            "The advisories at GANTRY_OSV_BUNDLE_PATH were not used: {problem}"
        )),
        Err(error) => report.warnings.push(error.to_string()),
    }

    let is_allowed =
        std::env::var("GANTRY_OSV_ONLINE").is_ok_and(|v| v.trim().eq_ignore_ascii_case("true"));
    if is_allowed {
        add_online_advisories(OSV_URL, report, classification).await;
    }
}

async fn add_online_advisories(url: &str, report: &mut SbomVulnReport, classification: &str) {
    if is_tlp_red(classification) {
        tracing::info!(
            classification,
            "Skipping online OSV.dev lookup due to TLP:RED / TLP:AMBER+STRICT guardrail"
        );
        return;
    }
    match query_osv(url, &report.components).await {
        Ok(found) => VulnSbomService::merge_online_findings(report, found),
        Err(error) => {
            tracing::warn!(%error, "OSV.dev could not be asked");
            report
                .warnings
                .push(format!("OSV.dev could not be asked: {error}"));
        }
    }
}

/// Ask OSV.dev which advisories there are for these components, and then what they say.
async fn query_osv(
    base_url: &str,
    components: &[SbomComponent],
) -> anyhow::Result<Vec<VulnFinding>> {
    let asked: Vec<&SbomComponent> = components
        .iter()
        .filter(|c| {
            let is_known = !c.version.trim().is_empty() && c.version != "unknown";
            is_known && c.ecosystem != "pe-binary" && c.ecosystem != "generic"
        })
        .take(MAX_OSV_ONLINE_BATCH)
        .collect();
    if asked.is_empty() {
        return Ok(Vec::new());
    }
    let client = crate::net_guard::http_client()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;

    let queries: Vec<Value> = asked
        .iter()
        .map(|c| json!({ "package": { "purl": c.purl } }))
        .collect();
    let request = client
        .post(format!("{base_url}/v1/querybatch"))
        .json(&json!({ "queries": queries }));
    let answer = read_json(request).await?;
    let results = answer
        .get("results")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("the answer has no results"))?;

    let mut found: Vec<(&SbomComponent, String)> = Vec::new();
    for (component, result) in asked.iter().zip(results) {
        let advisories = result.get("vulns").and_then(Value::as_array);
        for advisory in advisories.into_iter().flatten() {
            let id = advisory.get("id").and_then(Value::as_str).unwrap_or("");
            let is_id = |c: char| c.is_ascii_alphanumeric() || "-_.:".contains(c);
            if !id.is_empty() && id.chars().all(is_id) && !id.starts_with('.') {
                found.push((component, id.to_string()));
            }
        }
    }

    // That answer only has the names of the advisories.
    let mut details: HashMap<String, Value> = HashMap::new();
    let ids: BTreeSet<&String> = found
        .iter()
        .map(|(_, id)| id)
        .take(MAX_OSV_DETAILS)
        .collect();
    let ids: Vec<&String> = ids.into_iter().collect();
    for some in ids.chunks(MAX_OSV_REQUESTS) {
        let answers = some.iter().map(|id| {
            let request = client.get(format!("{base_url}/v1/vulns/{id}"));
            async move { (id.to_string(), read_json(request).await) }
        });
        for (id, answer) in futures::future::join_all(answers).await {
            match answer {
                Ok(advisory) => {
                    details.insert(id, advisory);
                }
                Err(error) => tracing::warn!(%id, %error, "OSV.dev did not describe an advisory"),
            }
        }
    }

    let findings = found.into_iter().map(|(component, id)| {
        let advisory = details.get(&id);
        let severity = advisory
            .and_then(Value::as_object)
            .map_or(CveSeverity::Unknown, |obj| parse_osv_severity(obj).0);
        // The entry for this package says which version has the fix, and perhaps how severe it is.
        let entries = advisory.map(parse_osv_object).unwrap_or_default();
        let only_this =
            OfflineVulnDb::new(entries).match_components(std::slice::from_ref(component));
        let own = only_this.into_iter().next();
        let summary = advisory
            .and_then(|a| a.get("summary"))
            .and_then(Value::as_str)
            .map(str::to_string);
        VulnFinding {
            summary: summary
                .unwrap_or_else(|| format!("OSV advisory {id} affecting {}", component.name)),
            severity: own.as_ref().map_or(severity, |f| f.severity.max(severity)),
            fixed_version: own.and_then(|f| f.fixed_version),
            advisory_id: id,
            package: component.name.clone(),
            ecosystem: component.ecosystem.clone(),
            installed_version: component.version.clone(),
            source_path: component.source_path.clone(),
            purl: component.purl.clone(),
        }
    });
    let mut findings: Vec<_> = findings.collect();
    sort_findings(&mut findings);
    Ok(findings)
}

async fn read_json(request: reqwest::RequestBuilder) -> anyhow::Result<Value> {
    let mut response = request.send().await?.error_for_status()?;
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > MAX_OSV_HTTP_RESPONSE_BYTES {
            return Err(anyhow!("the answer is too long"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(serde_json::from_slice(&body)?)
}

// ============================================================================
// 5. VulnSbomService (GantryService Implementation)
// ============================================================================

#[derive(Debug, Serialize)]
struct VulnTableRow {
    advisory_id: String,
    severity: String,
    ecosystem: String,
    package: String,
    installed_version: String,
    fixed_version: String,
    source_path: String,
    summary: String,
}

#[derive(Debug, Serialize)]
struct ComponentTableRow {
    ecosystem: String,
    name: String,
    version: String,
    purl: String,
    supplier: String,
    source_path: String,
}

/// Core analysis service performing pure-Rust SBOM extraction, CycloneDX 1.5 generation,
/// and offline (plus opt-in TLP-guarded online OSV.dev) file-based vulnerability assessment.
#[derive(Debug, Default, Clone)]
pub struct VulnSbomService;

impl VulnSbomService {
    pub fn new() -> Self {
        Self
    }
}

impl VulnSbomService {
    /// Execute offline SBOM extraction & vulnerability matching synchronously on the calling
    /// thread using an already-loaded optional `OfflineVulnDb` (zero filesystem/network access;
    /// safe to execute inside the `seccomp-bpf`-locked `--parser-worker`).
    pub fn execute_offline_sync(
        &self,
        req: &ServiceRequest,
        extra_db: Option<&OfflineVulnDb>,
    ) -> anyhow::Result<ServiceOutput> {
        let report = assess_bytes_sbom_vuln(
            &req.file_bytes,
            &req.file_info.file_type,
            &req.file_name,
            &req.sha256,
            extra_db,
        );
        Ok(build_sbom_service_output(&report))
    }

    /// Build a `ServiceOutput` from a completed `SbomVulnReport` (shared between in-process
    /// execution and sandboxed worker execution with optional parent-side OSV enrichment).
    pub fn build_output_from_report(report: &SbomVulnReport) -> ServiceOutput {
        build_sbom_service_output(report)
    }

    /// Merge more vulnerability findings into an offline `SbomVulnReport` (respecting
    /// `MAX_VULN_FINDINGS` and updating `highest_severity`).
    pub fn merge_online_findings(report: &mut SbomVulnReport, online_hits: Vec<VulnFinding>) {
        if online_hits.is_empty() {
            return;
        }
        merge_findings(&mut report.vulnerabilities, online_hits);
        if report.vulnerabilities.len() > MAX_VULN_FINDINGS {
            report.vulnerabilities.truncate(MAX_VULN_FINDINGS);
            report.truncated = true;
        }
        report.highest_severity = report.vulnerabilities.iter().map(|v| v.severity).max();
    }
}

fn build_sbom_service_output(report: &SbomVulnReport) -> ServiceOutput {
    let mut out = ResultBuilder::new();

    // 1. Vulnerabilities section (if any matched)
    if !report.vulnerabilities.is_empty() {
        let rows: Vec<VulnTableRow> = report
            .vulnerabilities
            .iter()
            .take(MAX_SECTION_ITEMS)
            .map(|v| VulnTableRow {
                advisory_id: v.advisory_id.clone(),
                severity: v.severity.as_str().to_ascii_uppercase(),
                ecosystem: v.ecosystem.clone(),
                package: v.package.clone(),
                installed_version: v.installed_version.clone(),
                fixed_version: v
                    .fixed_version
                    .clone()
                    .unwrap_or_else(|| "unspecified".to_string()),
                source_path: v.source_path.clone(),
                summary: v.summary.clone(),
            })
            .collect();

        let mut sig_counts: BTreeMap<String, u32> = BTreeMap::new();
        let mut cve_tags: Vec<String> = Vec::new();
        let mut seen_cve_tags: HashSet<String> = HashSet::new();
        let mut has_crit_high = false;
        let mut has_med_low = false;

        for v in &report.vulnerabilities {
            if sig_counts.len() < MAX_SECTION_ITEMS || sig_counts.contains_key(&v.advisory_id) {
                *sig_counts.entry(v.advisory_id.clone()).or_insert(0) += 1;
            }
            if cve_tags.len() < MAX_SECTION_ITEMS && seen_cve_tags.insert(v.advisory_id.clone()) {
                cve_tags.push(v.advisory_id.clone());
            }
            match v.severity {
                CveSeverity::Critical | CveSeverity::High => has_crit_high = true,
                // It is known to be vulnerable, and nothing says that this is harmless.
                CveSeverity::Medium | CveSeverity::Low | CveSeverity::Unknown => has_med_low = true,
            }
        }

        let mut vuln_sec = SectionBuilder::new(format!(
            "Known Vulnerabilities Detected ({})",
            report.vulnerabilities.len()
        ))
        .table(&rows)
        .tags("vuln.cve", cve_tags);

        if has_crit_high {
            vuln_sec = vuln_sec.heuristic(section_heuristic(
                "VULN-1",
                "File-Based Vulnerability: Critical/High CVE Detected",
                700,
                &["T1190"],
                sig_counts,
                format!(
                    "{} vulnerability match(es); highest severity: {}",
                    report.vulnerabilities.len(),
                    report
                        .highest_severity
                        .map(|s| s.as_str())
                        .unwrap_or("unknown")
                ),
            ));
        } else if has_med_low {
            vuln_sec = vuln_sec.heuristic(section_heuristic(
                "VULN-2",
                "File-Based Vulnerability: Medium/Low CVE Detected",
                250,
                &["T1190"],
                sig_counts,
                format!(
                    "{} vulnerability match(es) of medium, low, or unknown severity",
                    report.vulnerabilities.len()
                ),
            ));
        }

        out.add_section(vuln_sec);
    }

    // 2. SBOM components section + bounded supplementary CycloneDX 1.5 artifact
    if !report.components.is_empty() {
        let comp_rows: Vec<ComponentTableRow> = report
            .components
            .iter()
            .take(MAX_SECTION_ITEMS)
            .map(|c| ComponentTableRow {
                ecosystem: c.ecosystem.clone(),
                name: c.name.clone(),
                version: c.version.clone(),
                purl: c.purl.clone(),
                supplier: c.supplier.clone().unwrap_or_default(),
                source_path: c.source_path.clone(),
            })
            .collect();

        let comp_tags: Vec<String> = report
            .components
            .iter()
            .take(MAX_SECTION_ITEMS)
            .map(|c| c.purl.clone())
            .collect();

        let sbom_sec = SectionBuilder::new(format!(
            "Software Bill of Materials ({} components)",
            report.components.len()
        ))
        .table(&comp_rows)
        .tags("sbom.component", comp_tags)
        .heuristic(section_heuristic(
            "VULN-3",
            "Software Bill of Materials (SBOM) Extracted",
            0,
            &[],
            BTreeMap::new(),
            format!(
                "Extracted {} software component(s) into CycloneDX 1.5 SBOM",
                report.components.len()
            ),
        ));

        out.add_section(sbom_sec);

        let cdx_bytes = serde_json::to_vec_pretty(&report.cyclonedx_json)
            .ok()
            .filter(|b| b.len() <= MAX_CYCLONEDX_BYTES)
            .or_else(|| {
                serde_json::to_vec(&report.cyclonedx_json)
                    .ok()
                    .filter(|b| b.len() <= MAX_CYCLONEDX_BYTES)
            });
        if let Some(bytes) = cdx_bytes {
            out.add_supplementary(
                "sbom.cdx.json",
                bytes,
                format!(
                    "CycloneDX 1.5 SBOM ({} component(s))",
                    report.components.len()
                ),
            );
        }
    }

    // 3. Surface truncation / malformed-archive warnings explicitly
    if report.truncated || !report.warnings.is_empty() {
        let body = if report.warnings.is_empty() {
            "SBOM inspection was truncated due to safety limits.".to_string()
        } else {
            report.warnings.join("\n")
        };
        out.add_section(
            SectionBuilder::new("SBOM Inspection Truncated / Warnings")
                .text(body)
                .tag("file.behavior", "sbom_inspection_incomplete"),
        );
    }

    out.build()
}

#[async_trait]
impl GantryService for VulnSbomService {
    fn spec(&self) -> ServiceSpec {
        service_spec(
            SERVICE_NAME,
            SERVICE_VERSION,
            "Pure-Rust file-based vulnerability assessment and CycloneDX 1.5 SBOM generator",
            "Vulnerability Assessment",
            ServiceStage::Core,
            ".*",
            Some("empty|image/.*|audio/.*|video/.*"),
            20,
            false,
            Vec::new(),
            vec![
                heuristic_def(
                    SERVICE_NAME,
                    "VULN-1",
                    "File-Based Vulnerability: Critical/High CVE Detected",
                    "Extracted software component matches a Critical or High severity CVE/advisory",
                    ".*",
                    700,
                    Some(700),
                    &["T1190"],
                ),
                heuristic_def(
                    SERVICE_NAME,
                    "VULN-2",
                    "File-Based Vulnerability: Medium/Low CVE Detected",
                    "Extracted software component matches a CVE/advisory of Medium, Low, or unknown severity",
                    ".*",
                    250,
                    Some(250),
                    &["T1190"],
                ),
                heuristic_def(
                    SERVICE_NAME,
                    "VULN-3",
                    "Software Bill of Materials (SBOM) Extracted",
                    "Software components extracted and exported as a CycloneDX 1.5 SBOM artifact",
                    ".*",
                    0,
                    Some(0),
                    &[],
                ),
            ],
        )
    }

    async fn execute(&self, req: &ServiceRequest) -> anyhow::Result<ServiceOutput> {
        let file_bytes = Arc::clone(&req.file_bytes);
        let file_type = req.file_info.file_type.clone();
        let file_name = req.file_name.clone();
        let sha256 = req.sha256.clone();

        let mut report = tokio::task::spawn_blocking(move || {
            assess_bytes_sbom_vuln(&file_bytes, &file_type, &file_name, &sha256, None)
        })
        .await
        .map_err(|e| anyhow!("VulnSbom worker task failed: {e}"))?;
        add_configured_advisories(&mut report, &req.file_info.classification).await;

        Ok(build_sbom_service_output(&report))
    }
}

// ============================================================================
// 6. Comprehensive Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::Arc;

    use flate2::write::GzEncoder;
    use flate2::Compression;
    use gantry_identify::identify_bytes_with_name;
    use gantry_models::{BodyFormat, FileInfo, DEFAULT_CLASSIFICATION};
    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    use crate::sdk::{NoopListLookup, StaticSignatureProvider};

    use super::*;

    fn make_service_request(filename: &str, bytes: Vec<u8>) -> ServiceRequest {
        let ident = identify_bytes_with_name(&bytes, Some(filename));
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
            sid: "test-sbom-001".to_string(),
            sha256: ident.sha256,
            file_name: filename.to_string(),
            file_bytes: Arc::new(bytes),
            file_info,
            depth: 0,
            max_depth: 3,
            deep_scan: false,
            service_params: BTreeMap::new(),
            temp_data: BTreeMap::new(),
            lists: Arc::new(NoopListLookup),
            signatures: Arc::new(StaticSignatureProvider::new(Vec::new())),
        }
    }

    fn build_test_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default();
            for (name, data) in entries {
                zw.start_file(*name, opts).unwrap();
                zw.write_all(data).unwrap();
            }
            zw.finish().unwrap();
        }
        cursor.into_inner()
    }

    fn encode_win32_version_string(key: &str, value: &str) -> Vec<u8> {
        let key_bytes = encode_utf16le_nul(key);
        let val_bytes = encode_utf16le_nul(value);
        let val_units = (val_bytes.len() / 2) as u16;
        let header_plus_key = 6 + key_bytes.len();
        let pad = (4 - (header_plus_key % 4)) % 4;
        let total_len = (header_plus_key + pad + val_bytes.len()) as u16;

        let mut out = Vec::with_capacity(total_len as usize);
        out.extend_from_slice(&total_len.to_le_bytes()); // wLength
        out.extend_from_slice(&val_units.to_le_bytes()); // wValueLength
        out.extend_from_slice(&1u16.to_le_bytes()); // wType = 1 (text)
        out.extend_from_slice(&key_bytes);
        out.resize(out.len() + pad, 0);
        out.extend_from_slice(&val_bytes);
        out
    }

    #[test]
    fn test_severity_ordering() {
        assert!(CveSeverity::Critical > CveSeverity::High);
        assert!(CveSeverity::High > CveSeverity::Medium);
        assert!(CveSeverity::Medium > CveSeverity::Low);
        assert!(CveSeverity::Low > CveSeverity::Unknown);
    }

    #[test]
    fn test_compare_versions_semver_and_suffixes() {
        assert_eq!(compare_versions("2.14.1", "2.15.0"), Ordering::Less);
        assert_eq!(compare_versions("2.15.0", "2.15.0"), Ordering::Equal);
        assert_eq!(compare_versions("v0.16.0", "0.17.0"), Ordering::Less);
        assert_eq!(compare_versions("v0.17.0", "0.17.0"), Ordering::Equal);
        assert_eq!(compare_versions("1.5", "1.5.0"), Ordering::Equal);
        assert_eq!(compare_versions("1.5", "1.10.0"), Ordering::Less);
        assert_eq!(compare_versions("5.3.1", "5.4"), Ordering::Less);
        // OpenSSL letter suffixes
        assert_eq!(compare_versions("1.0.1", "1.0.1f"), Ordering::Less);
        assert_eq!(compare_versions("1.0.1f", "1.0.1g"), Ordering::Less);
        assert_eq!(compare_versions("1.0.1g", "1.0.1f"), Ordering::Greater);
        // Pre-release ordering
        assert_eq!(
            compare_versions("1.0.0-alpha", "1.0.0-beta"),
            Ordering::Less
        );
        assert_eq!(compare_versions("1.0.0-rc1", "1.0.0"), Ordering::Less);
        assert_eq!(compare_versions("1.0.0-rc2", "1.0.0-rc10"), Ordering::Less);
        assert_eq!(compare_versions("1.0.0", "1.0.0-rc1"), Ordering::Greater);
    }

    #[test]
    fn test_cargo_lock_extraction_and_vuln_matching() {
        let cargo_lock = r#"
# This file is automatically @generated by Cargo.
version = 3

[[package]]
name = "serde"
version = "1.0.200"

[[package]]
name = "regex"
version = "1.5.4"

[[package]]
name = "rustls"
version = "0.22.2"
"#;
        let report = assess_bytes_sbom_vuln(
            cargo_lock.as_bytes(),
            "text/plain",
            "Cargo.lock",
            "aaaa",
            None,
        );
        assert_eq!(report.components.len(), 3);
        assert!(report
            .components
            .iter()
            .any(|c| c.purl == "pkg:cargo/serde@1.0.200"));
        assert!(report
            .vulnerabilities
            .iter()
            .any(|v| v.advisory_id == "CVE-2022-24713" && v.package == "regex"));
        assert!(report
            .vulnerabilities
            .iter()
            .any(|v| v.advisory_id == "CVE-2024-32650" && v.package == "rustls"));
        assert_eq!(report.highest_severity, Some(CveSeverity::High));
    }

    #[test]
    fn test_package_lock_json_v1_and_v2_extraction() {
        let lock_v2 = r#"{
            "name": "demo-app",
            "lockfileVersion": 3,
            "packages": {
                "": { "name": "demo-app", "version": "1.0.0" },
                "node_modules/lodash": { "version": "4.17.20" },
                "node_modules/@scope/pkg": { "version": "1.2.3" },
                "node_modules/express": { "version": "4.18.2" }
            }
        }"#;
        let report = assess_bytes_sbom_vuln(
            lock_v2.as_bytes(),
            "text/json",
            "package-lock.json",
            "bbbb",
            None,
        );
        assert_eq!(report.components.len(), 3);
        assert!(report
            .components
            .iter()
            .any(|c| c.purl == "pkg:npm/lodash@4.17.20"));
        assert!(report
            .components
            .iter()
            .any(|c| c.purl == "pkg:npm/%40scope/pkg@1.2.3"));
        assert!(report
            .vulnerabilities
            .iter()
            .any(|v| v.advisory_id == "CVE-2021-23337" && v.severity == CveSeverity::High));
        assert!(report
            .vulnerabilities
            .iter()
            .any(|v| v.advisory_id == "CVE-2024-29041" && v.severity == CveSeverity::Medium));

        let lock_v1 = r#"{
            "name": "legacy-app",
            "lockfileVersion": 1,
            "dependencies": {
                "qs": {
                    "version": "6.10.2",
                    "dependencies": {
                        "lodash": { "version": "4.17.19" }
                    }
                }
            }
        }"#;
        let report_v1 = assess_bytes_sbom_vuln(
            lock_v1.as_bytes(),
            "text/json",
            "package-lock.json",
            "cccc",
            None,
        );
        assert_eq!(report_v1.components.len(), 2);
        assert!(report_v1
            .vulnerabilities
            .iter()
            .any(|v| v.advisory_id == "CVE-2022-24999"));
        assert!(report_v1
            .vulnerabilities
            .iter()
            .any(|v| v.advisory_id == "CVE-2021-23337"));
    }

    #[test]
    fn test_requirements_txt_and_go_mod_and_composer_lock() {
        let reqs = r#"
# Python deps
PyYAML==5.3.1 ; python_version >= "3.6"
requests[security]==2.30.0
urllib3==2.0.7
"#;
        let py_report = assess_bytes_sbom_vuln(
            reqs.as_bytes(),
            "text/plain",
            "requirements.txt",
            "dddd",
            None,
        );
        assert_eq!(py_report.components.len(), 3);
        assert!(py_report
            .components
            .iter()
            .any(|c| c.purl == "pkg:pypi/pyyaml@5.3.1"));
        assert!(py_report
            .vulnerabilities
            .iter()
            .any(|v| v.advisory_id == "CVE-2020-14343" && v.severity == CveSeverity::Critical));
        assert!(py_report
            .vulnerabilities
            .iter()
            .any(|v| v.advisory_id == "CVE-2023-32681"));
        // urllib3 2.0.7 is fixed (< 2.0.7)
        assert!(!py_report
            .vulnerabilities
            .iter()
            .any(|v| v.advisory_id == "CVE-2023-45803"));

        let go_mod = r#"
module example.com/demo

go 1.21

require (
    golang.org/x/net v0.16.0 // indirect
    github.com/stretchr/testify v1.9.0
)
"#;
        let go_report =
            assess_bytes_sbom_vuln(go_mod.as_bytes(), "text/plain", "go.mod", "eeee", None);
        assert_eq!(go_report.components.len(), 2);
        assert!(go_report
            .components
            .iter()
            .any(|c| c.purl == "pkg:golang/golang.org/x/net@0.16.0"));
        assert!(go_report
            .vulnerabilities
            .iter()
            .any(|v| v.advisory_id == "CVE-2023-44487"));

        let composer = r#"{
            "packages": [
                { "name": "composer/composer", "version": "v2.3.4" }
            ]
        }"#;
        let php_report = assess_bytes_sbom_vuln(
            composer.as_bytes(),
            "text/json",
            "composer.lock",
            "ffff",
            None,
        );
        assert_eq!(php_report.components.len(), 1);
        assert!(php_report
            .vulnerabilities
            .iter()
            .any(|v| v.advisory_id == "CVE-2022-24823"));
    }

    #[test]
    fn test_pom_xml_log4shell_detection_with_property_resolution() {
        let pom = r#"<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <properties>
    <log4j.version>2.14.1</log4j.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>${log4j.version}</version>
    </dependency>
    <dependency>
      <groupId>org.apache.commons</groupId>
      <artifactId>commons-text</artifactId>
      <version>1.9</version>
    </dependency>
  </dependencies>
</project>
"#;
        let report = assess_bytes_sbom_vuln(pom.as_bytes(), "code/xml", "pom.xml", "1111", None);
        assert_eq!(report.components.len(), 2);
        assert!(report
            .components
            .iter()
            .any(|c| c.purl == "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"));
        assert!(report
            .vulnerabilities
            .iter()
            .any(|v| v.advisory_id == "CVE-2021-44228" && v.severity == CveSeverity::Critical));
        assert!(report
            .vulnerabilities
            .iter()
            .any(|v| v.advisory_id == "CVE-2021-45046" && v.severity == CveSeverity::Critical));
        assert!(report
            .vulnerabilities
            .iter()
            .any(|v| v.advisory_id == "CVE-2022-42889" && v.severity == CveSeverity::Critical));
        assert_eq!(report.highest_severity, Some(CveSeverity::Critical));
    }

    #[test]
    fn test_zip_jar_and_targz_embedded_manifest_extraction() {
        let pom = br#"<project><dependencies><dependency>
            <groupId>org.apache.logging.log4j</groupId>
            <artifactId>log4j-core</artifactId>
            <version>2.14.1</version>
        </dependency></dependencies></project>"#;
        let manifest = b"Manifest-Version: 1.0\r\nImplementation-Title: demo-service\r\nImplementation-Version: 3.2.1\r\nImplementation-Vendor: Acme Corp\r\n";

        let jar_bytes = build_test_zip(&[
            ("META-INF/MANIFEST.MF", manifest),
            ("META-INF/maven/com.example/demo/pom.xml", pom),
        ]);

        let report = assess_bytes_sbom_vuln(&jar_bytes, "archive/zip", "app.jar", "2222", None);
        assert!(report.components.iter().any(|c| c.name == "demo-service"
            && c.version == "3.2.1"
            && c.supplier.as_deref() == Some("Acme Corp")));
        assert!(report
            .components
            .iter()
            .any(|c| c.name == "org.apache.logging.log4j/log4j-core"
                && c.source_path.contains("pom.xml")));
        assert!(report
            .vulnerabilities
            .iter()
            .any(|v| v.advisory_id == "CVE-2021-44228"));

        // Also verify TAR.GZ embedded package.json extraction
        let pkg_json = br#"{"dependencies": {"lodash": "^4.17.15"}}"#;
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            let mut header = tar::Header::new_gnu();
            header.set_size(pkg_json.len() as u64);
            header.set_cksum();
            builder
                .append_data(&mut header, "project/package.json", &pkg_json[..])
                .unwrap();
            builder.finish().unwrap();
        }
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&tar_buf).unwrap();
        let targz_bytes = gz.finish().unwrap();

        let tgz_report =
            assess_bytes_sbom_vuln(&targz_bytes, "archive/gzip", "release.tar.gz", "3333", None);
        assert!(tgz_report
            .components
            .iter()
            .any(|c| c.name == "lodash" && c.version == "4.17.15"));
        assert!(tgz_report
            .vulnerabilities
            .iter()
            .any(|v| v.advisory_id == "CVE-2021-23337"));
    }

    #[test]
    fn test_pe_vs_version_info_extraction_and_malformed_safety() {
        // Synthetic PE buffer carrying Win32 VS_VERSION_INFO UTF-16LE entries
        let mut pe = vec![0u8; 0x200];
        pe[0..2].copy_from_slice(b"MZ");
        pe.extend_from_slice(&encode_win32_version_string("ProductName", "openssl"));
        pe.extend_from_slice(&encode_win32_version_string("ProductVersion", "1.0.1f"));
        pe.extend_from_slice(&encode_win32_version_string(
            "CompanyName",
            "OpenSSL Project",
        ));

        let report =
            assess_bytes_sbom_vuln(&pe, "executable/windows/pe32", "openssl.exe", "4444", None);
        assert_eq!(report.components.len(), 1);
        let comp = &report.components[0];
        assert_eq!(comp.ecosystem, "pe-binary");
        assert_eq!(comp.name, "openssl");
        assert_eq!(comp.version, "1.0.1f");
        assert_eq!(comp.supplier.as_deref(), Some("OpenSSL Project"));
        assert_eq!(comp.purl, "pkg:generic/openssl@1.0.1f");
        // Matches Heartbleed generic advisory!
        assert!(report
            .vulnerabilities
            .iter()
            .any(|v| v.advisory_id == "CVE-2014-0160" && v.severity == CveSeverity::Critical));

        // Truncated/malformed PE must never panic
        let malformed = b"MZ\x90\x00\xFF\xFF\xFF";
        let comps = extract_components(malformed, "executable/windows/pe32", "broken.exe");
        assert!(comps.is_empty());
    }

    #[test]
    fn test_cyclonedx_15_schema_fields() {
        let components = vec![make_component(
            "cargo",
            "serde",
            "1.0.200",
            "Cargo.lock",
            None,
        )];
        let cdx = build_cyclonedx_sbom("Cargo.lock", "deadbeef", &components);
        assert_eq!(cdx["bomFormat"], "CycloneDX");
        assert_eq!(cdx["specVersion"], "1.5");
        assert_eq!(cdx["version"], 1);
        assert!(cdx["metadata"]["timestamp"].as_str().is_some());
        assert!(cdx["metadata"]["tools"].as_array().is_some());
        assert_eq!(cdx["metadata"]["component"]["name"], "Cargo.lock");
        assert_eq!(cdx["metadata"]["component"]["hashes"][0]["alg"], "SHA-256");
        assert_eq!(
            cdx["metadata"]["component"]["hashes"][0]["content"],
            "deadbeef"
        );
        assert_eq!(cdx["components"][0]["type"], "library");
        assert_eq!(cdx["components"][0]["name"], "serde");
        assert_eq!(cdx["components"][0]["version"], "1.0.200");
        assert_eq!(cdx["components"][0]["purl"], "pkg:cargo/serde@1.0.200");
        assert_eq!(
            cdx["components"][0]["properties"][0]["name"],
            "gantry:source_path"
        );
        assert_eq!(cdx["components"][0]["properties"][0]["value"], "Cargo.lock");
    }

    #[test]
    fn test_offline_osv_bundle_parsing() {
        // 1. Standard OSV JSON advisory format
        let osv_json = r#"[
            {
                "id": "GHSA-test-0001",
                "summary": "Custom air-gapped OSV advisory for demo-crate",
                "database_specific": { "severity": "CRITICAL" },
                "affected": [
                    {
                        "package": { "ecosystem": "crates.io", "name": "demo-crate" },
                        "ranges": [
                            {
                                "type": "SEMVER",
                                "events": [
                                    { "introduced": "0.1.0" },
                                    { "fixed": "0.2.5" }
                                ]
                            }
                        ]
                    }
                ],
                "references": [{ "type": "ADVISORY", "url": "https://osv.dev/GHSA-test-0001" }]
            }
        ]"#;
        let loaded = OfflineVulnDb::load_osv_json_str(osv_json).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].ecosystem, "cargo");
        assert_eq!(loaded[0].package, "demo-crate");
        assert_eq!(loaded[0].severity, CveSeverity::Critical);
        assert_eq!(loaded[0].affected_gte.as_deref(), Some("0.1.0"));
        assert_eq!(loaded[0].affected_lt.as_deref(), Some("0.2.5"));

        let extra_db = OfflineVulnDb::new(loaded);
        let cargo_lock = "[[package]]\nname = \"demo-crate\"\nversion = \"0.2.1\"\n";
        let report = assess_bytes_sbom_vuln(
            cargo_lock.as_bytes(),
            "text/plain",
            "Cargo.lock",
            "5555",
            Some(&extra_db),
        );
        assert!(report
            .vulnerabilities
            .iter()
            .any(|v| v.advisory_id == "GHSA-test-0001"));

        // 2. Direct VulnAdvisory array format
        let direct_json = r#"[
            {
                "id": "CVE-2099-0001",
                "ecosystem": "generic",
                "package": "xz",
                "exact_versions": ["9.9.9"],
                "severity": "high",
                "summary": "Test advisory"
            }
        ]"#;
        let direct = OfflineVulnDb::load_osv_json_str(direct_json).unwrap();
        assert_eq!(direct.len(), 1);
        assert_eq!(direct[0].id, "CVE-2099-0001");
        assert_eq!(direct[0].severity, CveSeverity::High);
    }

    #[tokio::test]
    async fn test_vuln_sbom_service_execute_log4shell_and_medium() {
        let svc = VulnSbomService::new();
        let spec = svc.spec();
        assert_eq!(spec.name, "VulnSbom");
        assert_eq!(spec.version, "0.1.0");
        assert_eq!(spec.category, "Vulnerability Assessment");
        assert_eq!(spec.stage, ServiceStage::Core);
        assert_eq!(spec.heuristics.len(), 3);

        // Critical CVE case (Log4Shell via pom.xml) -> VULN-1 + VULN-3 + sbom.cdx.json
        let pom = br#"<project><dependencies><dependency>
            <groupId>org.apache.logging.log4j</groupId>
            <artifactId>log4j-core</artifactId>
            <version>2.14.1</version>
        </dependency></dependencies></project>"#;
        let req = make_service_request("pom.xml", pom.to_vec());
        let out = svc.execute(&req).await.unwrap();

        assert_eq!(out.total_score(), 700);
        assert_eq!(out.sections.len(), 2);
        assert_eq!(out.sections[0].body_format, BodyFormat::Table);
        assert_eq!(
            out.sections[0]
                .heuristic
                .as_ref()
                .map(|h| h.heur_id.as_str()),
            Some("VULN-1")
        );
        assert!(out.sections[0]
            .tags
            .get("vuln.cve")
            .is_some_and(|v| v.contains(&"CVE-2021-44228".to_string())));
        assert_eq!(
            out.sections[1]
                .heuristic
                .as_ref()
                .map(|h| h.heur_id.as_str()),
            Some("VULN-3")
        );
        assert!(out.sections[1].tags.get("sbom.component").is_some_and(
            |v| v.contains(&"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1".to_string())
        ));

        // Verify supplementary CycloneDX 1.5 SBOM artifact
        let cdx_artifact = out
            .extracted
            .iter()
            .find(|a| a.name == "sbom.cdx.json" && a.is_supplementary)
            .expect("sbom.cdx.json supplementary artifact must be attached");
        let parsed_cdx: Value = serde_json::from_slice(&cdx_artifact.data).unwrap();
        assert_eq!(parsed_cdx["bomFormat"], "CycloneDX");
        assert_eq!(parsed_cdx["specVersion"], "1.5");

        // Medium-only CVE case (requests==2.30.0) -> VULN-2 (score 250)
        let req_med = make_service_request("requirements.txt", b"requests==2.30.0\n".to_vec());
        let out_med = svc.execute(&req_med).await.unwrap();
        assert_eq!(out_med.total_score(), 250);
        assert_eq!(
            out_med.sections[0]
                .heuristic
                .as_ref()
                .map(|h| h.heur_id.as_str()),
            Some("VULN-2")
        );
    }

    /// Answers like OSV.dev, and says what it was asked.
    fn mock_osv(
        answers: Vec<(&'static str, Value)>,
    ) -> (String, std::sync::mpsc::Receiver<String>) {
        use std::io::Write;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (asked, requests) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut request = Vec::new();
                let mut buffer = [0; 4096];
                loop {
                    let read = stream.read(&mut buffer).unwrap();
                    request.extend_from_slice(&buffer[..read]);
                    let text = String::from_utf8_lossy(&request);
                    let is_whole = text.split_once("\r\n\r\n").is_some_and(|(head, body)| {
                        let head = head.to_lowercase();
                        let length = head.split("content-length: ").nth(1);
                        let length = length.and_then(|l| l.lines().next()?.parse().ok());
                        body.len() >= length.unwrap_or(0)
                    });
                    if is_whole || read == 0 {
                        break;
                    }
                }
                let request = String::from_utf8_lossy(&request).into_owned();
                let path = request.split(' ').nth(1).unwrap_or("").to_string();
                let answer = answers.iter().find(|(wanted, _)| *wanted == path);
                let (status, body) = match answer {
                    Some((_, body)) => ("200 OK", body.to_string()),
                    None => ("404 Not Found", "{}".to_string()),
                };
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all((head + &body).as_bytes());
                let _ = asked.send(request);
            }
        });
        (url, requests)
    }

    #[tokio::test]
    async fn online_advisories_come_with_their_severity_and_fix() {
        let (url, requests) = mock_osv(vec![
            (
                "/v1/querybatch",
                json!({ "results": [
                    { "vulns": [{ "id": "PYSEC-1" }, { "id": "PYSEC-2" }, { "id": "../../x" }] },
                    {},
                ] }),
            ),
            (
                "/v1/vulns/PYSEC-1",
                json!({
                    "id": "PYSEC-1", "summary": "Runs code",
                    "severity": [{
                        "type": "CVSS_V3",
                        "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    }],
                    "affected": [{
                        "package": { "ecosystem": "PyPI", "name": "Zope.Interface" },
                        "ranges": [{
                            "type": "ECOSYSTEM",
                            "events": [{ "introduced": "0" }, { "fixed": "5.1" }],
                        }],
                    }],
                }),
            ),
        ]);
        let mut report = SbomVulnReport {
            components: vec![
                make_component("pypi", "zope-interface", "5.0rc1", "requirements.txt", None),
                make_component("npm", "left-pad", "1.0.0", "package-lock.json", None),
                make_component("pe-binary", "secret.dll", "1.0", "secret.dll", None),
            ],
            vulnerabilities: Vec::new(),
            highest_severity: None,
            cyclonedx_json: Value::Null,
            truncated: false,
            warnings: Vec::new(),
        };

        // Nobody learns about a restricted file.
        add_online_advisories(&url, &mut report, "TLP:RED").await;
        assert!(requests.try_recv().is_err());
        assert!(report.vulnerabilities.is_empty() && report.warnings.is_empty());

        add_online_advisories(&url, &mut report, "TLP:CLEAR").await;
        let first = requests.recv().unwrap();
        assert!(first.contains("pkg:pypi/zope-interface@5.0rc1"), "{first}");
        assert!(!first.contains("secret.dll"), "{first}");
        let [known, unknown] = &report.vulnerabilities[..] else {
            panic!("{:?}", report.vulnerabilities)
        };
        assert_eq!(known.advisory_id, "PYSEC-1");
        assert_eq!(known.severity, CveSeverity::Critical);
        assert_eq!(known.fixed_version.as_deref(), Some("5.1"));
        assert_eq!(known.summary, "Runs code");
        // One that could not be read is still reported, and counts.
        assert_eq!(unknown.advisory_id, "PYSEC-2");
        assert_eq!(unknown.severity, CveSeverity::Unknown);
        report.vulnerabilities.remove(0);
        assert_eq!(build_sbom_service_output(&report).total_score(), 250);

        add_online_advisories("http://127.0.0.1:1", &mut report, "TLP:CLEAR").await;
        assert!(report.warnings[0].contains("could not be asked"));
    }

    #[test]
    fn cvss_vectors_have_the_scores_of_the_standard() {
        for (vector, score) in [
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
            ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
            ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O", 7.8),
            ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
            ("AV:N/AC:L/Au:N/C:P/I:P/A:P", 7.5),
            ("AV:N/AC:M/Au:N/C:N/I:P/A:N", 4.3),
            ("AV:N/AC:L/Au:N/C:C/I:C/A:C", 10.0),
        ] {
            assert_eq!(cvss_score(vector), Some(score), "{vector}");
        }
        for vector in [
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            "CVSS:3.1/AV:N",
            "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "high",
            "",
        ] {
            assert_eq!(cvss_score(vector), None, "{vector}");
        }
    }

    #[test]
    fn advisories_are_matched_by_the_rules_of_their_ecosystem() {
        // What an advisory says, and a component: the ecosystem, its name, and its version.
        for (advisory, component) in [
            (
                ["Packagist", "magento/core", "2.4.6", "2.4.6-p4"],
                ["composer", "magento/core", "2.4.6-p3"],
            ),
            (
                ["Maven", "org.eclipse.jetty:jetty-http", "9.4.0", "9.4.51"],
                ["maven", "org.eclipse.jetty/jetty-http", "9.4.0.v20161208"],
            ),
            (
                ["Maven:https://repo.example.com", "a:b", "1.0", "1.1"],
                ["maven", "a/b", "1.0.Final"],
            ),
            (
                ["PyPI", "zope.interface", "0", "5.1"],
                ["pypi", "Zope_Interface", "5.1rc1"],
            ),
            (["npm", "p", "0", "1.0.0"], ["npm", "p", "0.0.0-beta"]),
        ] {
            let [ecosystem, name, introduced, fixed] = advisory;
            let events = json!([{ "introduced": introduced }, { "fixed": fixed }]);
            let advisory = json!({ "id": "X-1", "affected": [{
                "package": { "ecosystem": ecosystem, "name": name },
                "ranges": [{ "type": "ECOSYSTEM", "events": events }],
            }] });
            let db = OfflineVulnDb::new(parse_osv_object(&advisory));
            let [ecosystem, name, installed] = component;
            let is_affected = |version: &str| {
                let component = make_component(ecosystem, name, version, "x", None);
                !db.match_components(&[component]).is_empty()
            };
            assert!(is_affected(installed), "{ecosystem} {installed}");
            assert!(!is_affected(fixed), "{ecosystem} {fixed}");
        }
    }

    #[test]
    fn osv_ranges_cover_git_unfixed_and_last_affected() {
        let affected = |range: &str, ver: &str| {
            let json = format!(
                r#"{{"id":"X-1","affected":[{{"package":{{"ecosystem":"npm","name":"p"}},"ranges":[{range}]}}]}}"#
            );
            let db = OfflineVulnDb::new(OfflineVulnDb::load_osv_json_str(&json).unwrap());
            let comp = SbomComponent {
                name: "p".to_string(),
                version: ver.to_string(),
                ecosystem: "npm".to_string(),
                purl: String::new(),
                source_path: String::new(),
                supplier: None,
            };
            !db.match_components(&[comp]).is_empty()
        };
        let git = r#"{"type":"GIT","events":[{"introduced":"0"},{"fixed":"6879efc2c1596d11a6a6ad296f80063b558d5e0f"}]}"#;
        assert!(!affected(git, "1.0.0"));
        let unfixed = r#"{"type":"SEMVER","events":[{"introduced":"1.2.0"}]}"#;
        assert!(affected(unfixed, "9.0.0") && !affected(unfixed, "1.1.0"));
        let last = r#"{"type":"SEMVER","events":[{"introduced":"0"},{"last_affected":"1.4.0"}]}"#;
        assert!(affected(last, "1.4.0") && !affected(last, "1.4.1"));
    }

    #[test]
    fn versions_order_prereleases_patches_and_release_words() {
        use Ordering::{Equal, Greater, Less};
        for (a, b, want) in [
            ("2.0rc1", "2.0", Less),
            ("1.0a1", "1.0", Less),
            ("1.0.1g", "1.0.1f", Greater),
            ("1.0.1a", "1.0.1", Greater),
            ("1.0.post1", "1.0", Greater),
            ("5.3.0.RELEASE", "5.3.0", Equal),
            ("1.0.dev1", "1.0", Less),
            ("2.0rc10", "2.0rc9", Greater),
        ] {
            assert_eq!(compare_versions(a, b), want, "{a} vs {b}");
            assert_eq!(compare_versions(b, a), want.reverse(), "{b} vs {a}");
        }
    }
}
