use axum::body::{Body, Bytes};
use axum::extract::{FromRequest, Multipart, Path, Query, Request, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_SECURITY_POLICY, CONTENT_TYPE, PRAGMA,
    X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::Engine as _;
use chrono::Utc;
use gantry_models::{
    cdr_catalogue, ApiEnvelope, ArchivePolicyRules, CdrAnalysisReport, CdrCatalogueEntry,
    CdrOutcome, CdrPolicy, HtmlSvgPolicyRules, ImagePolicyRules, OoxmlPolicyRules, PdfPolicyRules,
    PolicyAction, SysPolicyLimits,
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::audit_detail::with_changes;
use crate::auth::{AdminUser, AuthUser, CallerAuth};
use crate::error::{ApiError, ApiResult};
use crate::response::{ok, ApiJson};
use crate::state::AppState;

const BUILTIN_POLICY_NAMES: [&str; 3] = ["default", "strict", "permissive"];
const MAX_DYNAMIC_POLICY_BYTES: usize = 64 * 1024;

fn is_builtin_policy_name(name: &str) -> bool {
    BUILTIN_POLICY_NAMES
        .iter()
        .any(|b| b.eq_ignore_ascii_case(name))
}

fn builtin_preset(name: &str) -> Option<CdrPolicy> {
    match name.trim().to_ascii_lowercase().as_str() {
        "default" => Some(CdrPolicy::preset_default()),
        "strict" => Some(CdrPolicy::preset_strict()),
        "permissive" => Some(CdrPolicy::preset_permissive()),
        _ => None,
    }
}

fn parse_policy_action_str(raw: &str) -> ApiResult<PolicyAction> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "sanitise" | "sanitize" | "remove" => Ok(PolicyAction::Sanitise),
        "allow" | "pass_through" | "passthrough" => Ok(PolicyAction::Allow),
        "disallow" | "disallow_archive" | "block" => Ok(PolicyAction::Disallow),
        other => Err(ApiError::BadRequest(format!(
            "Invalid CDR policy action '{other}'; expected 'sanitise', 'allow', or 'disallow'"
        ))),
    }
}

fn sanitize_download_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "cleaned.bin".to_string()
    } else {
        cleaned
    }
}

fn sanitize_header_val(raw: &str) -> String {
    raw.chars()
        .filter(|&c| c != '\r' && c != '\n' && !c.is_control())
        .collect()
}

/// Serialize a `CdrPolicy` preserving 100% of canonical `gantry_models::CdrPolicy` fields
/// while also including non-conflicting frontend compatibility aliases (`builtin`, `images`,
/// `ooxml.dde`, `archive.recursive`, `archive.executables`).
pub(crate) fn policy_to_json(policy: &CdrPolicy) -> Value {
    let mut val = serde_json::to_value(policy).unwrap_or_else(|_| json!({}));
    if let Some(obj) = val.as_object_mut() {
        obj.insert("builtin".to_string(), json!(policy.is_builtin));
        obj.insert("images".to_string(), json!(policy.image));

        if let Some(ooxml) = obj.get_mut("ooxml").and_then(Value::as_object_mut) {
            ooxml.insert("dde".to_string(), json!(policy.ooxml.dde_connections));
        }
        if let Some(archive) = obj.get_mut("archive").and_then(Value::as_object_mut) {
            archive.insert("recursive".to_string(), json!(policy.archive.recursive_cdr));
            archive.insert(
                "executables".to_string(),
                json!(policy.archive.strip_executables),
            );
        }
    }
    val
}

/// Serialize a `CdrAnalysisReport` preserving 100% of canonical `gantry_models::CdrAnalysisReport`
/// fields while also providing frontend compatibility aliases (`filename`, `processing_time_ms`,
/// `modified`, `supported`, item `severity`/`action`, archive member `sanitisation_count`).
pub(crate) fn report_to_json(report: &CdrAnalysisReport) -> Value {
    let mut val = serde_json::to_value(report).unwrap_or_else(|_| json!({}));
    if let Some(obj) = val.as_object_mut() {
        obj.insert("filename".to_string(), json!(report.original_filename));
        obj.insert("processing_time_ms".to_string(), json!(report.elapsed_ms));
        obj.insert(
            "modified".to_string(),
            json!(report.outcome == CdrOutcome::Sanitised),
        );
        obj.insert(
            "supported".to_string(),
            json!(report.outcome != CdrOutcome::Unsupported),
        );

        for list_key in [
            "content_items",
            "sanitisation_items",
            "allowed_items",
            "remedy_items",
            "issue_items",
        ] {
            if let Some(arr) = obj.get_mut(list_key).and_then(Value::as_array_mut) {
                for item in arr.iter_mut() {
                    if let Some(item_obj) = item.as_object_mut() {
                        if let Some(risk) = item_obj.get("risk_level").cloned() {
                            item_obj.insert("severity".to_string(), risk);
                        }
                        if let Some(act) = item_obj.get("action_taken").cloned() {
                            item_obj.insert("action".to_string(), act);
                        }
                    }
                }
            }
        }

        if let Some(members) = obj.get_mut("archive_members").and_then(Value::as_array_mut) {
            for member in members.iter_mut() {
                if let Some(m_obj) = member.as_object_mut() {
                    if let Some(cnt) = m_obj.get("sanitised_count").cloned() {
                        m_obj.insert("sanitisation_count".to_string(), cnt);
                    }
                    m_obj.entry("original_size".to_string()).or_insert(json!(0));
                    m_obj
                        .entry("sanitized_size".to_string())
                        .or_insert(json!(0));
                }
            }
        }
    }
    val
}

#[derive(Debug, Deserialize, Default)]
struct SysPolicyInput {
    #[serde(default)]
    max_input_bytes: Option<usize>,
    #[serde(default)]
    max_stream_bytes: Option<u64>,
    #[serde(default)]
    max_object_count: Option<usize>,
    #[serde(default)]
    max_expansion_ratio: Option<f64>,
    #[serde(default)]
    timeout_secs: Option<u64>,
    #[serde(default)]
    icap_malware_scan: Option<bool>,
}

#[derive(Debug, Deserialize, Default)]
struct PdfPolicyInput {
    #[serde(default)]
    javascript: Option<PolicyAction>,
    #[serde(default)]
    actions: Option<PolicyAction>,
    #[serde(default)]
    acroform: Option<PolicyAction>,
    #[serde(default)]
    embedded_files: Option<PolicyAction>,
    #[serde(default)]
    external_links: Option<PolicyAction>,
    #[serde(default)]
    internal_hyperlinks: Option<PolicyAction>,
    #[serde(default)]
    embedded_images: Option<PolicyAction>,
    #[serde(default)]
    metadata: Option<PolicyAction>,
    #[serde(default)]
    digital_signatures: Option<PolicyAction>,
    #[serde(default)]
    value_outside_reasonable_limits: Option<PolicyAction>,
}

#[derive(Debug, Deserialize, Default)]
struct OoxmlPolicyInput {
    #[serde(default)]
    macros: Option<PolicyAction>,
    #[serde(default)]
    activex: Option<PolicyAction>,
    #[serde(default)]
    embedded_files: Option<PolicyAction>,
    #[serde(default)]
    external_links: Option<PolicyAction>,
    #[serde(default)]
    internal_hyperlinks: Option<PolicyAction>,
    #[serde(default)]
    dde_connections: Option<PolicyAction>,
    #[serde(default)]
    dde: Option<PolicyAction>,
    #[serde(default)]
    metadata: Option<PolicyAction>,
    #[serde(default)]
    embedded_images: Option<PolicyAction>,
    #[serde(default)]
    review_comments: Option<PolicyAction>,
    #[serde(default)]
    tracked_changes: Option<PolicyAction>,
    #[serde(default)]
    hidden_data: Option<PolicyAction>,
    #[serde(default)]
    digital_signatures: Option<PolicyAction>,
    #[serde(default)]
    field_codes: Option<PolicyAction>,
    #[serde(default)]
    embedded_fonts: Option<PolicyAction>,
}

#[derive(Debug, Deserialize, Default)]
struct HtmlSvgPolicyInput {
    #[serde(default)]
    scripts: Option<PolicyAction>,
    #[serde(default)]
    embedded_objects: Option<PolicyAction>,
    #[serde(default)]
    event_handlers: Option<PolicyAction>,
    #[serde(default)]
    external_uris: Option<PolicyAction>,
    #[serde(default)]
    xml_entities: Option<PolicyAction>,
}

#[derive(Debug, Deserialize, Default)]
struct ImagePolicyInput {
    #[serde(default)]
    metadata: Option<PolicyAction>,
    #[serde(default)]
    trailing_data: Option<PolicyAction>,
}

#[derive(Debug, Deserialize, Default)]
struct ArchivePolicyInput {
    #[serde(default)]
    recursive_cdr: Option<bool>,
    #[serde(default)]
    recursive: Option<bool>,
    #[serde(default)]
    max_depth: Option<u32>,
    #[serde(default)]
    max_files: Option<usize>,
    #[serde(default)]
    on_disallowed_member: Option<String>,
    #[serde(default)]
    strip_executables: Option<PolicyAction>,
    #[serde(default)]
    executables: Option<PolicyAction>,
    #[serde(default)]
    unsafe_entry_paths: Option<PolicyAction>,
    #[serde(default)]
    max_uncompressed_bytes: Option<u64>,
    #[serde(default)]
    max_nested_archives: Option<usize>,
    #[serde(default)]
    write_manifest: Option<bool>,
    #[serde(default)]
    write_placeholders: Option<bool>,
}

/// Flexible input payload for `PUT /api/v4/cdr/policy/{name}` and per-request dynamic policy
/// overrides accepting both canonical `gantry_models::CdrPolicy` (schema v1) and React UI
/// (`frontend/src/api/types.ts`) field names.
#[derive(Debug, Deserialize, Default)]
pub struct CdrPolicyInput {
    #[serde(default)]
    pub schema_version: Option<u32>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    sys: Option<SysPolicyInput>,
    #[serde(default)]
    pdf: Option<PdfPolicyInput>,
    #[serde(default)]
    ooxml: Option<OoxmlPolicyInput>,
    #[serde(default)]
    html_svg: Option<HtmlSvgPolicyInput>,
    #[serde(default)]
    image: Option<ImagePolicyInput>,
    #[serde(default)]
    images: Option<ImagePolicyInput>,
    #[serde(default)]
    archive: Option<ArchivePolicyInput>,
}

fn merge_policy_input(
    base: CdrPolicy,
    input: CdrPolicyInput,
    target_name: String,
    is_builtin: bool,
) -> ApiResult<CdrPolicy> {
    let sys = match input.sys {
        Some(s) => {
            let max_expansion_ratio = s
                .max_expansion_ratio
                .unwrap_or(base.sys.max_expansion_ratio);
            if !max_expansion_ratio.is_finite() || max_expansion_ratio < 1.0 {
                return Err(ApiError::BadRequest(
                    "sys.max_expansion_ratio must be a finite number >= 1.0".to_string(),
                ));
            }
            SysPolicyLimits {
                max_input_bytes: s
                    .max_input_bytes
                    .unwrap_or(base.sys.max_input_bytes)
                    .clamp(1024, 2 * 1024 * 1024 * 1024),
                max_stream_bytes: s
                    .max_stream_bytes
                    .unwrap_or(base.sys.max_stream_bytes)
                    .clamp(1024, 2 * 1024 * 1024 * 1024),
                max_object_count: s
                    .max_object_count
                    .unwrap_or(base.sys.max_object_count)
                    .clamp(10, 5_000_000),
                max_expansion_ratio: max_expansion_ratio.clamp(1.0, 10_000.0),
                timeout_secs: s
                    .timeout_secs
                    .unwrap_or(base.sys.timeout_secs)
                    .clamp(1, 600),
                icap_malware_scan: s.icap_malware_scan.unwrap_or(base.sys.icap_malware_scan),
            }
        }
        None => base.sys,
    };

    let pdf = match input.pdf {
        Some(p) => PdfPolicyRules {
            javascript: p.javascript.unwrap_or(base.pdf.javascript),
            actions: p.actions.unwrap_or(base.pdf.actions),
            acroform: p.acroform.unwrap_or(base.pdf.acroform),
            embedded_files: p.embedded_files.unwrap_or(base.pdf.embedded_files),
            external_links: p.external_links.unwrap_or(base.pdf.external_links),
            internal_hyperlinks: p
                .internal_hyperlinks
                .unwrap_or(base.pdf.internal_hyperlinks),
            embedded_images: p.embedded_images.unwrap_or(base.pdf.embedded_images),
            metadata: p.metadata.unwrap_or(base.pdf.metadata),
            digital_signatures: p.digital_signatures.unwrap_or(base.pdf.digital_signatures),
            value_outside_reasonable_limits: p
                .value_outside_reasonable_limits
                .unwrap_or(base.pdf.value_outside_reasonable_limits),
        },
        None => base.pdf,
    };

    let ooxml = match input.ooxml {
        Some(o) => OoxmlPolicyRules {
            macros: o.macros.unwrap_or(base.ooxml.macros),
            activex: o.activex.unwrap_or(base.ooxml.activex),
            embedded_files: o.embedded_files.unwrap_or(base.ooxml.embedded_files),
            external_links: o.external_links.unwrap_or(base.ooxml.external_links),
            internal_hyperlinks: o
                .internal_hyperlinks
                .unwrap_or(base.ooxml.internal_hyperlinks),
            dde_connections: o
                .dde_connections
                .or(o.dde)
                .unwrap_or(base.ooxml.dde_connections),
            metadata: o.metadata.unwrap_or(base.ooxml.metadata),
            embedded_images: o.embedded_images.unwrap_or(base.ooxml.embedded_images),
            review_comments: o.review_comments.unwrap_or(base.ooxml.review_comments),
            tracked_changes: o.tracked_changes.unwrap_or(base.ooxml.tracked_changes),
            hidden_data: o.hidden_data.unwrap_or(base.ooxml.hidden_data),
            digital_signatures: o
                .digital_signatures
                .unwrap_or(base.ooxml.digital_signatures),
            field_codes: o.field_codes.unwrap_or(base.ooxml.field_codes),
            embedded_fonts: o.embedded_fonts.unwrap_or(base.ooxml.embedded_fonts),
        },
        None => base.ooxml,
    };

    let html_svg = match input.html_svg {
        Some(h) => HtmlSvgPolicyRules {
            scripts: h.scripts.unwrap_or(base.html_svg.scripts),
            embedded_objects: h.embedded_objects.unwrap_or(base.html_svg.embedded_objects),
            event_handlers: h.event_handlers.unwrap_or(base.html_svg.event_handlers),
            external_uris: h.external_uris.unwrap_or(base.html_svg.external_uris),
            xml_entities: h.xml_entities.unwrap_or(base.html_svg.xml_entities),
        },
        None => base.html_svg,
    };

    let image = match input.image.or(input.images) {
        Some(i) => ImagePolicyRules {
            metadata: i.metadata.unwrap_or(base.image.metadata),
            trailing_data: i.trailing_data.unwrap_or(base.image.trailing_data),
        },
        None => base.image,
    };

    let archive = match input.archive {
        Some(a) => {
            let on_disallowed_member = match a.on_disallowed_member {
                Some(raw) => parse_policy_action_str(&raw)?,
                None => base.archive.on_disallowed_member,
            };
            ArchivePolicyRules {
                recursive_cdr: a
                    .recursive_cdr
                    .or(a.recursive)
                    .unwrap_or(base.archive.recursive_cdr),
                max_depth: a.max_depth.unwrap_or(base.archive.max_depth).clamp(1, 16),
                max_files: a.max_files.unwrap_or(base.archive.max_files).clamp(1, 5000),
                on_disallowed_member,
                strip_executables: a
                    .strip_executables
                    .or(a.executables)
                    .unwrap_or(base.archive.strip_executables),
                unsafe_entry_paths: a
                    .unsafe_entry_paths
                    .unwrap_or(base.archive.unsafe_entry_paths),
                max_uncompressed_bytes: a
                    .max_uncompressed_bytes
                    .unwrap_or(base.archive.max_uncompressed_bytes)
                    .clamp(1024, 4 * 1024 * 1024 * 1024),
                max_nested_archives: a
                    .max_nested_archives
                    .unwrap_or(base.archive.max_nested_archives)
                    .clamp(1, 1000),
                write_manifest: a.write_manifest.unwrap_or(base.archive.write_manifest),
                write_placeholders: a
                    .write_placeholders
                    .unwrap_or(base.archive.write_placeholders),
            }
        }
        None => base.archive,
    };

    Ok(CdrPolicy {
        schema_version: input.schema_version.unwrap_or(base.schema_version).max(1),
        name: target_name,
        description: input.description.unwrap_or(base.description),
        is_builtin,
        sys,
        pdf,
        ooxml,
        html_svg,
        image,
        archive,
        updated_at: Utc::now(),
        decryption_passwords: Vec::new(),
    })
}

/// `GET /api/v4/cdr/catalogue` — Permanent numeric CDR Item ID catalogue (`1001..9006`).
pub async fn get_catalogue(
    AuthUser(_user): AuthUser,
) -> ApiResult<ApiJson<Vec<CdrCatalogueEntry>>> {
    ok(cdr_catalogue().to_vec())
}

/// `GET /api/v4/cdr/policy`
pub async fn list_policies(
    State(state): State<AppState>,
    AuthUser(_user): AuthUser,
) -> ApiResult<ApiJson<Vec<Value>>> {
    let policies = state.db().list_cdr_policies()?;
    let payload = policies.iter().map(policy_to_json).collect();
    ok(payload)
}

/// `GET /api/v4/cdr/policy/{name}`
pub async fn get_policy(
    State(state): State<AppState>,
    AuthUser(_user): AuthUser,
    Path(name): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let normalized = name.trim().to_ascii_lowercase();
    let policy = state
        .db()
        .get_cdr_policy(&normalized)?
        .ok_or_else(|| ApiError::NotFound(format!("CDR policy '{normalized}' not found")))?;
    ok(policy_to_json(&policy))
}

/// `PUT /api/v4/cdr/policy/{name}` (Admin only)
pub async fn put_policy(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(name): Path<String>,
    Json(input): Json<CdrPolicyInput>,
) -> ApiResult<ApiJson<Value>> {
    let normalized_name = name.trim().to_ascii_lowercase();
    if normalized_name.is_empty()
        || !normalized_name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(ApiError::BadRequest(
            "CDR policy name must be non-empty and contain only alphanumeric, '-', '_', or '.' characters".to_string(),
        ));
    }

    let existing = state.db().get_cdr_policy(&normalized_name)?;
    let base = existing
        .clone()
        .or_else(|| builtin_preset(&normalized_name))
        .unwrap_or_else(CdrPolicy::preset_default);

    let policy = merge_policy_input(
        base,
        input,
        normalized_name.clone(),
        is_builtin_policy_name(&normalized_name),
    )?;

    state.db().put_cdr_policy(&policy)?;
    let _ = state.db().append_audit_log(
        &admin.username,
        "cdr.policy.save",
        &policy.name,
        "success",
        with_changes(
            json!({ "is_builtin": policy.is_builtin }),
            existing.as_ref(),
            &policy,
        ),
    );
    ok(policy_to_json(&policy))
}

/// `DELETE /api/v4/cdr/policy/{name}` (Admin only)
pub async fn delete_policy(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(name): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let normalized = name.trim().to_ascii_lowercase();
    if is_builtin_policy_name(&normalized) {
        return Err(ApiError::BadRequest(format!(
            "Cannot delete built-in CDR policy '{normalized}'"
        )));
    }

    // Prevent deleting a custom CDR policy that is still referenced by a Gatekeeper profile (X-b721ebec49).
    let referencing_profiles: Vec<String> = state
        .db()
        .list_gatekeeper_profiles()?
        .into_iter()
        .filter(|p| p.cdr_policy_name.trim().eq_ignore_ascii_case(&normalized))
        .map(|p| p.name)
        .collect();
    if !referencing_profiles.is_empty() {
        return Err(ApiError::Conflict(format!(
            "Cannot delete CDR policy '{normalized}': still referenced by Gatekeeper profile(s): {}",
            referencing_profiles.join(", ")
        )));
    }

    let deleted = state.db().delete_cdr_policy(&normalized)?;
    if !deleted {
        return Err(ApiError::NotFound(format!(
            "CDR policy '{normalized}' not found"
        )));
    }
    let _ = state.db().append_audit_log(
        &admin.username,
        "cdr.policy.delete",
        &normalized,
        "success",
        json!({}),
    );
    ok(json!({ "success": true }))
}

/// `POST /api/v4/cdr/policy/{name}/reset` (Admin only)
pub async fn reset_policy(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(name): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let normalized = name.trim().to_ascii_lowercase();
    let preset = builtin_preset(&normalized).ok_or_else(|| {
        ApiError::BadRequest(format!(
            "Only built-in CDR policies ('default', 'strict', 'permissive') can be reset; got '{normalized}'"
        ))
    })?;

    let before = state.db().get_cdr_policy(&normalized)?;
    state.db().put_cdr_policy(&preset)?;
    let _ = state.db().append_audit_log(
        &admin.username,
        "cdr.policy.reset",
        &preset.name,
        "success",
        with_changes(json!({}), before.as_ref(), &preset),
    );
    ok(policy_to_json(&preset))
}

#[derive(Debug, Deserialize, Default)]
pub struct ProtectQuery {
    #[serde(default)]
    pub policy: Option<String>,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
}

fn non_empty(opt: Option<String>) -> Option<String> {
    opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn inject_cdr_headers(headers: &mut axum::http::HeaderMap, report: &CdrAnalysisReport) {
    if let Ok(v) = HeaderValue::from_str(report.outcome.as_str()) {
        headers.insert(HeaderName::from_static("x-gantry-cdr-outcome"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&sanitize_header_val(&report.engine)) {
        headers.insert(HeaderName::from_static("x-gantry-cdr-engine"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&sanitize_header_val(&report.policy_name)) {
        headers.insert(HeaderName::from_static("x-gantry-cdr-policy"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&report.sanitisation_items.len().to_string()) {
        headers.insert(HeaderName::from_static("x-gantry-cdr-sanitised-count"), v);
    }
    let applied = format!(
        "{} ({})",
        sanitize_header_val(&report.policy_name),
        sanitize_header_val(&report.applied_policy_source)
    );
    if let Ok(v) = HeaderValue::from_str(&applied) {
        headers.insert(HeaderName::from_static("x-applied-policy"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&report.result_code.to_string()) {
        headers.insert(HeaderName::from_static("x-gantry-result-code"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&sanitize_header_val(&report.result_label)) {
        headers.insert(HeaderName::from_static("x-gantry-result-label"), v);
    }
}

fn parse_dynamic_policy_json(raw: &str) -> ApiResult<CdrPolicyInput> {
    let trimmed = raw.trim();
    if trimmed.len() > MAX_DYNAMIC_POLICY_BYTES {
        return Err(ApiError::PayloadTooLarge(format!(
            "Dynamic CDR policy JSON exceeds maximum size ({MAX_DYNAMIC_POLICY_BYTES} bytes)"
        )));
    }
    if trimmed.starts_with('{') {
        return serde_json::from_str::<CdrPolicyInput>(trimmed)
            .map_err(|e| ApiError::BadRequest(format!("Invalid dynamic CDR policy JSON: {e}")));
    }
    // Also tolerate base64-encoded JSON in `X-Gantry-Policy-Json` headers.
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .map_err(|e| {
            ApiError::BadRequest(format!(
                "Invalid dynamic CDR policy payload (expected JSON or base64 JSON): {e}"
            ))
        })?;
    if decoded.len() > MAX_DYNAMIC_POLICY_BYTES {
        return Err(ApiError::PayloadTooLarge(format!(
            "Decoded dynamic CDR policy JSON exceeds maximum size ({MAX_DYNAMIC_POLICY_BYTES} bytes)"
        )));
    }
    serde_json::from_slice::<CdrPolicyInput>(&decoded)
        .map_err(|e| ApiError::BadRequest(format!("Invalid decoded dynamic CDR policy JSON: {e}")))
}

fn attach_binary_cdr_security_headers(headers: &mut axum::http::HeaderMap) {
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; sandbox"),
    );
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, must-revalidate"),
    );
    headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
}

/// `POST /api/v4/cdr/protect` — Synchronous policy-driven Content Disarm & Reconstruction.
///
/// Accepts `multipart/form-data` (`bin` or `file` part, plus optional `policy`, `policy_json`,
/// `format`, `name`) OR raw body bytes with query parameters:
/// `?policy=default&format=json|xml|binary&name=...` and optional `X-Gantry-Policy-Json` header.
///
/// Policy precedence:
/// 1. Per-request dynamic override (`policy_json` multipart field or `X-Gantry-Policy-Json` header)
/// 2. Named policy (`?policy=` or multipart `policy` field)
/// 3. Default policy (`default` in datastore)
/// 4. Engine built-in fallback (`CdrPolicy::preset_default()`)
pub async fn protect(
    State(state): State<AppState>,
    caller: CallerAuth,
    Query(query): Query<ProtectQuery>,
    req: Request,
) -> ApiResult<Response> {
    let content_type = req
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    let header_filename = req
        .headers()
        .get("x-filename")
        .or_else(|| req.headers().get("x-file-name"))
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let mut dynamic_policy_raw = req
        .headers()
        .get("x-gantry-policy-json")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let mut file_password = super::file_password_header(req.headers())?;

    let mut policy_name = non_empty(query.policy);
    let mut format = non_empty(query.format);
    let mut filename = non_empty(query.name).or(header_filename);

    let bytes: Vec<u8> = if content_type.starts_with("multipart/form-data") {
        let mut multipart = Multipart::from_request(req, &state)
            .await
            .map_err(|e| ApiError::BadRequest(format!("Invalid multipart CDR payload: {e}")))?;

        let mut uploaded: Option<(Option<String>, Vec<u8>)> = None;

        while let Some(field) = multipart
            .next_field()
            .await
            .map_err(|e| ApiError::BadRequest(format!("Failed reading multipart field: {e}")))?
        {
            let field_name = field.name().unwrap_or("").to_string();
            let part_filename = field.file_name().map(str::to_string);

            if field_name == "bin" || field_name == "file" || part_filename.is_some() {
                if uploaded.is_none() {
                    let data = field.bytes().await.map_err(|e| {
                        ApiError::BadRequest(format!("Failed reading multipart file bytes: {e}"))
                    })?;
                    uploaded = Some((part_filename, data.to_vec()));
                }
            } else {
                let text = field.text().await.unwrap_or_default();
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    continue;
                }
                match field_name.as_str() {
                    "policy" if policy_name.is_none() => policy_name = Some(trimmed.to_string()),
                    "policy_json" if dynamic_policy_raw.is_none() => {
                        dynamic_policy_raw = Some(trimmed.to_string());
                    }
                    "format" if format.is_none() => format = Some(trimmed.to_string()),
                    "name" if filename.is_none() => filename = Some(trimmed.to_string()),
                    "password" | "file_password" if file_password.is_none() => {
                        file_password = super::file_password(trimmed)?;
                    }
                    _ => {}
                }
            }
        }

        let Some((part_name, data)) = uploaded else {
            return Err(ApiError::BadRequest(
                "Multipart CDR protect request requires a `bin` or `file` part".to_string(),
            ));
        };
        if filename.is_none() {
            filename = non_empty(part_name);
        }
        data
    } else {
        let raw = Bytes::from_request(req, &state)
            .await
            .map_err(|e| ApiError::BadRequest(format!("Failed reading CDR request body: {e}")))?;
        raw.to_vec()
    };

    if bytes.is_empty() {
        return Err(ApiError::BadRequest(
            "CDR protect payload cannot be empty".to_string(),
        ));
    }

    let normalized_policy_name = policy_name.map(|s| s.to_ascii_lowercase());

    let (mut policy, applied_source): (CdrPolicy, &'static str) =
        if let Some(raw_dyn) = dynamic_policy_raw {
            let dyn_input = parse_dynamic_policy_json(&raw_dyn)?;
            let base = if let Some(ref base_name) = normalized_policy_name {
                state.db().get_cdr_policy(base_name)?.ok_or_else(|| {
                    ApiError::NotFound(format!("CDR policy '{base_name}' not found"))
                })?
            } else {
                state
                    .db()
                    .get_cdr_policy("default")?
                    .unwrap_or_else(CdrPolicy::preset_default)
            };
            let target_name = dyn_input
                .name
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "dynamic".to_string());
            let base_sys = base.sys.clone();
            let base_archive = base.archive.clone();
            let mut merged = merge_policy_input(base, dyn_input, target_name, false)?;
            // Prevent non-effective-admin per-request dynamic policies from loosening resource
            // limits above base ceilings (X-461bf9dc8e, X-be5ff4dbee).
            if !caller.is_effective_admin() {
                merged.sys.max_input_bytes =
                    merged.sys.max_input_bytes.min(base_sys.max_input_bytes);
                merged.sys.max_stream_bytes =
                    merged.sys.max_stream_bytes.min(base_sys.max_stream_bytes);
                merged.sys.max_object_count =
                    merged.sys.max_object_count.min(base_sys.max_object_count);
                merged.sys.max_expansion_ratio = merged
                    .sys
                    .max_expansion_ratio
                    .min(base_sys.max_expansion_ratio);
                merged.sys.timeout_secs = merged.sys.timeout_secs.min(base_sys.timeout_secs);
                merged.archive.max_depth = merged.archive.max_depth.min(base_archive.max_depth);
                merged.archive.max_files = merged.archive.max_files.min(base_archive.max_files);
                merged.archive.max_uncompressed_bytes = merged
                    .archive
                    .max_uncompressed_bytes
                    .min(base_archive.max_uncompressed_bytes);
                merged.archive.max_nested_archives = merged
                    .archive
                    .max_nested_archives
                    .min(base_archive.max_nested_archives);
            }
            (merged, "dynamic")
        } else if let Some(requested_name) = normalized_policy_name {
            let found = state.db().get_cdr_policy(&requested_name)?.ok_or_else(|| {
                ApiError::NotFound(format!("CDR policy '{requested_name}' not found"))
            })?;
            let src = if requested_name == "default" {
                "default"
            } else {
                "named"
            };
            (found, src)
        } else if let Some(default_pol) = state.db().get_cdr_policy("default")? {
            (default_pol, "default")
        } else {
            (CdrPolicy::preset_default(), "fallback")
        };

    let resolved_format = format
        .unwrap_or_else(|| "json".to_string())
        .to_ascii_lowercase();
    if !matches!(resolved_format.as_str(), "json" | "xml" | "binary") {
        return Err(ApiError::BadRequest(format!(
            "Unsupported format '{resolved_format}'; expected 'json', 'xml', or 'binary'"
        )));
    }

    if let Some(pw) = file_password {
        policy.decryption_passwords.push(pw);
    }

    let final_filename = filename.unwrap_or_else(|| "upload.bin".to_string());
    let ident = gantry_identify::identify_bytes_with_name(&bytes, Some(&final_filename));

    let (mut report, sanitized_opt) = crate::cdr_sandbox::protect_bytes_with_isolation(
        bytes,
        ident.file_type,
        final_filename.clone(),
        policy.clone(),
        state.cdr_sandbox,
    )
    .await
    .map_err(|e| ApiError::Internal(format!("CDR protect worker task failed: {e}")))?;
    report.applied_policy_source = applied_source.to_string();

    // Stream CDR rebuild telemetry to all configured SIEM sinks (Sentinel, Splunk HEC, Elastic, CEF Syslog, Webhooks).
    // Use the unrestricted baseline classification for standalone `/api/v4/cdr/protect` calls rather
    // than the caller's maximum clearance (e.g. `TLP:RED` for admins), so admin CDR events are not
    // silently filtered out by `is_restricted_for_siem_export`.
    let cdr_sink_ev = gantry_core::SinkEvent::from_cdr_report(
        &report,
        &caller.user.username,
        "api_cdr",
        state.markings().unrestricted(),
    );
    state.engine.sinks().enqueue_event(&cdr_sink_ev);

    match resolved_format.as_str() {
        "binary" => {
            // Fail closed on Disallowed, Unsupported, or missing sanitized bytes (never fall back
            // to raw unsanitized input bytes — X-a7271c4ff6).
            let out_bytes = if matches!(
                report.outcome,
                CdrOutcome::Disallowed | CdrOutcome::Unsupported
            ) {
                None
            } else {
                sanitized_opt
            };
            let Some(out_bytes) = out_bytes else {
                let xml_report = report.to_xml();
                let payload = json!({
                    "report": report_to_json(&report),
                    "sanitized_base64": Value::Null,
                    "xml_report": xml_report,
                });
                let message = if report.outcome == CdrOutcome::Unsupported {
                    format!(
                        "File '{}' has an unsupported format for CDR policy '{}' and cannot be returned as binary",
                        report.original_filename, report.policy_name
                    )
                } else {
                    format!(
                        "File '{}' was disallowed by CDR policy '{}'",
                        report.original_filename, report.policy_name
                    )
                };
                let envelope = ApiEnvelope::with_status(
                    StatusCode::UNPROCESSABLE_ENTITY.as_u16(),
                    payload,
                    message,
                );
                let mut resp = (StatusCode::UNPROCESSABLE_ENTITY, Json(envelope)).into_response();
                inject_cdr_headers(resp.headers_mut(), &report);
                attach_binary_cdr_security_headers(resp.headers_mut());
                return Ok(resp);
            };

            let safe_name = sanitize_download_name(&report.sanitized_filename);
            let mut resp = Response::new(Body::from(out_bytes));
            *resp.status_mut() = StatusCode::OK;

            // Always serve binary CDR output as application/octet-stream with sandbox CSP and
            // no-store cache headers to prevent active-MIME execution or cache replay (X-df9c941e36).
            resp.headers_mut().insert(
                CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            if let Ok(cd) = HeaderValue::from_str(&format!("attachment; filename=\"{safe_name}\""))
            {
                resp.headers_mut().insert(CONTENT_DISPOSITION, cd);
            }
            inject_cdr_headers(resp.headers_mut(), &report);
            attach_binary_cdr_security_headers(resp.headers_mut());
            Ok(resp)
        }
        "xml" => {
            let xml = report.to_xml();
            let mut resp = Response::new(Body::from(xml));
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut().insert(
                CONTENT_TYPE,
                HeaderValue::from_static("application/xml; charset=utf-8"),
            );
            inject_cdr_headers(resp.headers_mut(), &report);
            Ok(resp)
        }
        _ => {
            let xml_report = report.to_xml();
            let sanitized_base64 = if matches!(
                report.outcome,
                CdrOutcome::Disallowed | CdrOutcome::Unsupported
            ) {
                None
            } else {
                sanitized_opt
                    .as_deref()
                    .map(|b| base64::engine::general_purpose::STANDARD.encode(b))
            };
            let payload = json!({
                "report": report_to_json(&report),
                "sanitized_base64": sanitized_base64,
                "xml_report": xml_report,
            });
            let mut resp = ApiJson::ok(payload).into_response();
            inject_cdr_headers(resp.headers_mut(), &report);
            Ok(resp)
        }
    }
}
