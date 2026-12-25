use std::collections::BTreeMap;

use axum::extract::{Path, State};
use gantry_models::{is_secret_name, ServiceParam, ServiceSpec, ServiceStage};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::audit_detail::with_changes;
use crate::auth::{AdminUser, AuthUser, CallerAuth};
use crate::error::{ApiError, ApiResult};
use crate::request::Json;
use crate::response::{ok, ApiJson};
use crate::state::AppState;

const REDACTED_VALUE: &str = "[REDACTED]";

/// Redact `ServiceSpec.config` values and hidden/sensitive `submission_params` for non-admin
/// callers (`F-0ac26612e1`, `F-ecab9c10fb`).
pub(crate) fn redact_service_spec_for_caller(spec: &mut ServiceSpec, is_admin: bool) {
    if is_admin {
        return;
    }
    for val in spec.config.values_mut() {
        *val = Value::String(REDACTED_VALUE.to_string());
    }
    spec.submission_params.retain(|p| !p.hide);
    for p in &mut spec.submission_params {
        if is_secret_name(&p.name) {
            p.value = Value::String(REDACTED_VALUE.to_string());
            p.default = Value::String(REDACTED_VALUE.to_string());
            p.list.clear();
        }
    }
}

fn is_url_or_host_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("url")
        || lower.contains("uri")
        || lower.contains("endpoint")
        || lower.contains("webhook")
        || lower.contains("proxy")
        || lower == "host"
        || lower.ends_with("_host")
        || lower.ends_with(".host")
}

fn validate_config_value_ssrf(key: &str, val: &Value) -> ApiResult<()> {
    match val {
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() || trimmed == REDACTED_VALUE {
                return Ok(());
            }
            let lower = trimmed.to_ascii_lowercase();
            if lower.starts_with("http://") || lower.starts_with("https://") {
                gantry_core::validate_sink_url(trimmed)?;
            } else if is_url_or_host_key(key) {
                if lower.contains("://") {
                    return Err(ApiError::BadRequest(format!(
                        "Service config '{key}' must use http:// or https:// scheme"
                    )));
                }
                if trimmed
                    .bytes()
                    .any(|b| b < 0x20 || b == 0x7f || b.is_ascii_whitespace())
                    || trimmed.contains('\\')
                    || trimmed.contains('@')
                {
                    return Err(ApiError::BadRequest(format!(
                        "Service config '{key}' contains forbidden host characters"
                    )));
                }
                let synthetic = if trimmed.contains(':') && !trimmed.starts_with('[') {
                    // Could be `host:port` or raw IPv6
                    if trimmed.matches(':').count() == 1 {
                        format!("http://{trimmed}")
                    } else {
                        format!("http://[{trimmed}]")
                    }
                } else {
                    format!("http://{trimmed}")
                };
                gantry_core::validate_sink_url(&synthetic)?;
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                validate_config_value_ssrf(key, item)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for (k, v) in map {
                validate_config_value_ssrf(k, v)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn validate_setting(service: &str, key: &str, value: &Value) -> ApiResult<()> {
    if service != "IcapMultiAv" || key != "endpoints" {
        return validate_config_value_ssrf(key, value);
    }
    // These are ICAP servers, for example `one=icap://10.0.0.10:1344/scan`.
    match value {
        Value::Null => Ok(()),
        Value::String(list) if list.trim().is_empty() => Ok(()),
        Value::String(list) => gantry_services::parse_icap_av_endpoints(list)
            .map(drop)
            .map_err(|err| ApiError::BadRequest(format!("'endpoints' cannot be used: {err}"))),
        _ => Err(ApiError::BadRequest(
            "'endpoints' has to be text, with a comma between the addresses".to_string(),
        )),
    }
}

/// `GET /api/v4/service/all`
pub async fn list_services(
    State(state): State<AppState>,
    caller: CallerAuth,
) -> ApiResult<ApiJson<Vec<ServiceSpec>>> {
    let is_admin = caller.is_effective_admin();
    let mut services = state.engine.registry().list_specs()?;
    if !is_admin {
        for svc in &mut services {
            redact_service_spec_for_caller(svc, false);
        }
    }
    ok(services)
}

/// `GET /api/v4/service/constants`
pub async fn service_constants(AuthUser(_user): AuthUser) -> ApiResult<ApiJson<Value>> {
    let stages: Vec<&str> = ServiceStage::ALL.iter().map(ServiceStage::as_str).collect();
    ok(json!({
        "stages": stages,
        "categories": [
            "Antivirus",
            "Dynamic Analysis",
            "External",
            "Extraction",
            "Filtering",
            "Internet Connected",
            "Networking",
            "Static Analysis",
        ],
        "accepted_formats": [
            ".*",
            "archive/.*",
            "code/.*",
            "document/.*",
            "executable/.*",
            "image/.*",
            "network/.*",
            "text/.*",
        ],
    }))
}

/// `GET /api/v4/service/{name}`
pub async fn get_service(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(name): Path<String>,
) -> ApiResult<ApiJson<ServiceSpec>> {
    let mut svc = state
        .engine
        .registry()
        .get_spec(&name)?
        .ok_or_else(|| ApiError::NotFound(format!("Service '{name}' not found")))?;
    redact_service_spec_for_caller(&mut svc, caller.is_effective_admin());
    ok(svc)
}

#[derive(Debug, Deserialize, Default)]
pub struct ServicePatch {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub timeout: Option<u64>,
    #[serde(default)]
    pub accepts: Option<String>,
    #[serde(default)]
    pub rejects: Option<String>,
    #[serde(default)]
    pub disable_cache: Option<bool>,
    #[serde(default)]
    pub default_result_classification: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub stage: Option<ServiceStage>,
    #[serde(default)]
    pub config: Option<BTreeMap<String, Value>>,
    #[serde(default)]
    pub submission_params: Option<Vec<ServiceParam>>,
}

/// The dispatcher treats a pattern it cannot compile as "no match", which would silently turn a
/// scanner off (`accepts`) or drop an exclusion (`rejects`).
fn ensure_valid_regex(field: &str, pattern: &str) -> ApiResult<()> {
    regex::Regex::new(pattern)
        .map(|_| ())
        .map_err(|e| ApiError::BadRequest(format!("Invalid '{field}' regex: {e}")))
}

/// `PUT /api/v4/service/{name}`
pub async fn update_service(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(name): Path<String>,
    Json(patch): Json<ServicePatch>,
) -> ApiResult<ApiJson<Value>> {
    let mut spec = state
        .engine
        .registry()
        .get_spec(&name)?
        .ok_or_else(|| ApiError::NotFound(format!("Service '{name}' not found")))?;
    let before = spec.clone();

    if let Some(enabled) = patch.enabled {
        spec.enabled = enabled;
    }
    if let Some(timeout) = patch.timeout {
        if timeout == 0 {
            return Err(ApiError::BadRequest(
                "Service timeout must be greater than 0".to_string(),
            ));
        }
        spec.timeout = timeout;
    }
    if let Some(accepts) = patch.accepts {
        let trimmed = accepts.trim();
        if trimmed.is_empty() {
            return Err(ApiError::BadRequest(
                "Service 'accepts' regex cannot be empty".to_string(),
            ));
        }
        ensure_valid_regex("accepts", trimmed)?;
        spec.accepts = trimmed.to_string();
    }
    if let Some(rejects) = patch.rejects {
        let trimmed = rejects.trim();
        ensure_valid_regex("rejects", trimmed)?;
        spec.rejects = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        };
    }
    if let Some(disable_cache) = patch.disable_cache {
        spec.disable_cache = disable_cache;
    }
    if let Some(c12n) = patch.default_result_classification {
        let norm = state.markings().normalize_classification(&c12n, true)?;
        spec.default_result_classification = norm;
    }
    if let Some(desc) = patch.description {
        spec.description = desc;
    }
    if let Some(cat) = patch.category {
        spec.category = cat;
    }
    if let Some(stage) = patch.stage {
        spec.stage = stage;
    }
    if let Some(config) = patch.config {
        for (k, v) in &config {
            validate_setting(&spec.name, k, v)?;
        }
        spec.config = config;
    }
    if let Some(params) = patch.submission_params {
        for p in &params {
            validate_setting(&spec.name, &p.name, &p.value)?;
            validate_setting(&spec.name, &p.name, &p.default)?;
        }
        spec.submission_params = params;
    }

    let detail = with_changes(json!({ "enabled": spec.enabled }), Some(&before), &spec);
    state.engine.registry().update_service_spec(spec)?;
    let _ =
        state
            .db()
            .append_audit_log(&admin.username, "service.update", &name, "success", detail);
    ok(json!({ "success": true }))
}
