use std::collections::BTreeMap;

use axum::extract::{FromRequest, Multipart, Request, State};
use axum::http::header::CONTENT_TYPE;
use axum::Json;
use gantry_models::{ServiceSelection, Submission, SubmissionParams};
use serde::Deserialize;
use serde_json::Value;

use crate::auth::CallerAuth;
use crate::error::{ApiError, ApiResult};
use crate::response::{ok, ApiJson};
use crate::state::AppState;

const MAX_SUBMIT_PARAMS_BYTES: usize = 64 * 1024;
const MAX_MULTIPART_FILES: usize = 64;
const MAX_INITIAL_DATA_BYTES: usize = 16 * 1024;
const MAX_INITIAL_DATA_ARRAY_LEN: usize = 32;
const MAX_INITIAL_DATA_KEYS: usize = 64;
const MAX_INITIAL_DATA_DEPTH: usize = 4;
const MAX_INITIAL_DATA_NODES: usize = 256;
const MAX_INITIAL_DATA_STR_BYTES: usize = 1024;
const MAX_SERVICE_SPEC_SERVICES: usize = 16;
const MAX_SERVICE_SPEC_KEYS: usize = 32;
const MAX_SERVICE_SPEC_STR_BYTES: usize = 1024;
const MAX_SERVICE_SELECTION_ITEMS: usize = 128;
const MAX_DESCRIPTION_BYTES: usize = 4096;

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum ScalarSpecValue {
    String(String),
    Int(i64),
    Uint(u64),
    Float(f64),
    Bool(bool),
}

impl ScalarSpecValue {
    fn into_json_value(self) -> ApiResult<Value> {
        match self {
            Self::String(s) => {
                if s.len() > MAX_SERVICE_SPEC_STR_BYTES {
                    return Err(ApiError::BadRequest(format!(
                        "service_spec string value exceeds maximum length ({MAX_SERVICE_SPEC_STR_BYTES} bytes)"
                    )));
                }
                Ok(Value::String(s))
            }
            Self::Int(n) => Ok(Value::from(n)),
            Self::Uint(n) => Ok(Value::from(n)),
            Self::Float(f) => {
                if !f.is_finite() {
                    return Err(ApiError::BadRequest(
                        "service_spec float value must be finite".to_string(),
                    ));
                }
                Ok(Value::from(f))
            }
            Self::Bool(b) => Ok(Value::Bool(b)),
        }
    }
}

/// Strongly typed allowlist patch for caller-supplied submission parameters.
/// Unknown or forbidden fields are ignored without allocating an untrusted JSON DOM.
#[derive(Debug, Default, Deserialize)]
struct SubmissionParamsPatch {
    #[serde(default)]
    classification: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    deep_scan: Option<bool>,
    #[serde(default)]
    ignore_cache: Option<bool>,
    #[serde(default)]
    ignore_filtering: Option<bool>,
    #[serde(default, alias = "ignore_dynamic_recursion_prevention")]
    ignore_recursion_prevention: Option<bool>,
    #[serde(default)]
    ignore_size: Option<bool>,
    #[serde(default)]
    generate_alert: Option<bool>,
    #[serde(default)]
    malicious: Option<bool>,
    #[serde(default)]
    max_extracted: Option<u32>,
    #[serde(default)]
    max_supplementary: Option<u32>,
    #[serde(default)]
    max_depth: Option<u32>,
    #[serde(default)]
    priority: Option<u16>,
    #[serde(default)]
    ttl: Option<u32>,
    #[serde(rename = "type", alias = "submission_type", default)]
    submission_type: Option<String>,
    #[serde(default)]
    groups: Option<Vec<String>>,
    #[serde(default)]
    services: Option<ServiceSelection>,
    #[serde(default)]
    service_spec: Option<BTreeMap<String, BTreeMap<String, ScalarSpecValue>>>,
    #[serde(default)]
    filetype_override: Option<String>,
    #[serde(default)]
    initial_data: Option<String>,
}

#[derive(Debug, Deserialize)]
struct JsonSubmitRequest {
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    params: Option<SubmissionParamsPatch>,
}

async fn read_bounded_multipart_text(
    mut field: axum::extract::multipart::Field<'_>,
    max_bytes: usize,
    label: &str,
) -> ApiResult<String> {
    let mut buf = Vec::new();
    while let Some(chunk) = field
        .chunk()
        .await
        .map_err(|e| ApiError::BadRequest(format!("Invalid {label} field: {e}")))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(ApiError::PayloadTooLarge(format!(
                "Multipart '{label}' field exceeds maximum allowed size ({max_bytes} bytes)"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    String::from_utf8(buf)
        .map_err(|e| ApiError::BadRequest(format!("Invalid UTF-8 in '{label}' field: {e}")))
}

fn validate_initial_data_node(val: &Value, depth: usize, nodes: &mut usize) -> ApiResult<()> {
    if depth > MAX_INITIAL_DATA_DEPTH {
        return Err(ApiError::BadRequest(format!(
            "params.initial_data exceeds maximum nesting depth ({MAX_INITIAL_DATA_DEPTH})"
        )));
    }
    *nodes += 1;
    if *nodes > MAX_INITIAL_DATA_NODES {
        return Err(ApiError::BadRequest(format!(
            "params.initial_data exceeds maximum node count ({MAX_INITIAL_DATA_NODES})"
        )));
    }
    match val {
        Value::String(s) => {
            if s.len() > MAX_INITIAL_DATA_STR_BYTES {
                return Err(ApiError::BadRequest(format!(
                    "params.initial_data string exceeds maximum length ({MAX_INITIAL_DATA_STR_BYTES} bytes)"
                )));
            }
        }
        Value::Array(arr) => {
            if arr.len() > MAX_INITIAL_DATA_ARRAY_LEN {
                return Err(ApiError::BadRequest(format!(
                    "params.initial_data array exceeds maximum length ({MAX_INITIAL_DATA_ARRAY_LEN} items)"
                )));
            }
            for item in arr {
                validate_initial_data_node(item, depth + 1, nodes)?;
            }
        }
        Value::Object(map) => {
            if map.len() > MAX_INITIAL_DATA_KEYS {
                return Err(ApiError::BadRequest(format!(
                    "params.initial_data object exceeds maximum key count ({MAX_INITIAL_DATA_KEYS})"
                )));
            }
            for (k, v) in map {
                if k.len() > 128 {
                    return Err(ApiError::BadRequest(
                        "params.initial_data key exceeds maximum length (128 bytes)".to_string(),
                    ));
                }
                validate_initial_data_node(v, depth + 1, nodes)?;
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
    Ok(())
}

fn validate_initial_data(raw: String) -> ApiResult<String> {
    if raw.len() > MAX_INITIAL_DATA_BYTES {
        return Err(ApiError::PayloadTooLarge(format!(
            "params.initial_data exceeds maximum size ({MAX_INITIAL_DATA_BYTES} bytes)"
        )));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let parsed: Value = serde_json::from_str(trimmed).map_err(|e| {
        ApiError::BadRequest(format!("params.initial_data must be valid JSON: {e}"))
    })?;
    if !parsed.is_object() {
        return Err(ApiError::BadRequest(
            "params.initial_data must be a JSON object".to_string(),
        ));
    }
    let mut nodes = 0usize;
    validate_initial_data_node(&parsed, 0, &mut nodes)?;
    Ok(trimmed.to_string())
}

fn validate_service_selection(mut sel: ServiceSelection) -> ApiResult<ServiceSelection> {
    for list in [
        &mut sel.selected,
        &mut sel.excluded,
        &mut sel.resubmit,
        &mut sel.rescan,
    ] {
        if list.len() > MAX_SERVICE_SELECTION_ITEMS {
            return Err(ApiError::BadRequest(format!(
                "params.services list exceeds maximum length ({MAX_SERVICE_SELECTION_ITEMS})"
            )));
        }
        if list.iter().any(|s| s.len() > 128) {
            return Err(ApiError::BadRequest(
                "params.services entry exceeds maximum length (128 bytes)".to_string(),
            ));
        }
    }
    Ok(sel)
}

/// Merge a strongly typed `SubmissionParamsPatch` onto defaults seeded from the user's profile.
fn merge_submission_params(
    state: &AppState,
    caller: &CallerAuth,
    patch: Option<SubmissionParamsPatch>,
) -> ApiResult<SubmissionParams> {
    let user = &caller.user;
    let is_effective_admin = caller.is_effective_admin();

    let mut base = SubmissionParams {
        classification: if user.settings.classification.trim().is_empty() {
            state.markings().unrestricted().to_string()
        } else {
            user.settings.classification.clone()
        },
        deep_scan: user.settings.deep_scan,
        ignore_cache: user.settings.ignore_cache,
        ignore_filtering: user.settings.ignore_filtering,
        ignore_recursion_prevention: user.settings.ignore_recursion_prevention,
        priority: user.settings.priority,
        ttl: user.settings.ttl,
        submitter: user.username.clone(),
        groups: user.groups.clone(),
        ..SubmissionParams::default()
    };

    if let Some(p) = patch {
        if let Some(c) = p.classification {
            base.classification = c;
        }
        if let Some(d) = p.description {
            if d.len() > MAX_DESCRIPTION_BYTES {
                return Err(ApiError::BadRequest(format!(
                    "params.description exceeds maximum length ({MAX_DESCRIPTION_BYTES} bytes)"
                )));
            }
            base.description = d;
        }
        if let Some(v) = p.deep_scan {
            base.deep_scan = v;
        }
        if let Some(v) = p.ignore_cache {
            base.ignore_cache = v;
        }
        if let Some(v) = p.ignore_filtering {
            base.ignore_filtering = v;
        }
        if let Some(v) = p.ignore_recursion_prevention {
            base.ignore_recursion_prevention = v;
        }
        if let Some(v) = p.generate_alert {
            base.generate_alert = v;
        }
        if let Some(v) = p.malicious {
            base.malicious = v;
        }
        if let Some(v) = p.max_extracted {
            base.max_extracted = v;
        }
        if let Some(v) = p.max_supplementary {
            base.max_supplementary = v;
        }
        if let Some(v) = p.max_depth {
            base.max_depth = v;
        }
        if let Some(v) = p.priority {
            base.priority = v;
        }
        if let Some(v) = p.ttl {
            base.ttl = v;
        }
        if let Some(sel) = p.services {
            base.services = validate_service_selection(sel)?;
        }
        if let Some(ft) = p.filetype_override {
            let trimmed = ft.trim();
            if trimmed.len() > 128 {
                return Err(ApiError::BadRequest(
                    "params.filetype_override exceeds maximum length (128 bytes)".to_string(),
                ));
            }
            base.filetype_override = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            };
        }
        if let Some(raw_init) = p.initial_data {
            let validated = validate_initial_data(raw_init)?;
            base.initial_data = if validated.is_empty() {
                None
            } else {
                Some(validated)
            };
        }

        // Privileged submission fields are restricted to effective administrators (F-0f31e94f1d,
        // F-5121f026af, X-461bf9dc8e).
        if is_effective_admin {
            if let Some(v) = p.ignore_size {
                base.ignore_size = v;
            }
            if let Some(st) = p.submission_type {
                let trimmed = st.trim();
                if !trimmed.is_empty() && trimmed.len() <= 64 {
                    base.submission_type = trimmed.to_string();
                }
            }
            if let Some(groups) = p.groups {
                if groups.len() > 64 || groups.iter().any(|g| g.len() > 128) {
                    return Err(ApiError::BadRequest(
                        "params.groups exceeds maximum count or entry length".to_string(),
                    ));
                }
                base.groups = groups;
            }
            if let Some(spec_map) = p.service_spec {
                if spec_map.len() > MAX_SERVICE_SPEC_SERVICES {
                    return Err(ApiError::BadRequest(format!(
                        "params.service_spec exceeds maximum service count ({MAX_SERVICE_SPEC_SERVICES})"
                    )));
                }
                let mut converted: BTreeMap<String, BTreeMap<String, Value>> = BTreeMap::new();
                for (svc, kvs) in spec_map {
                    if svc.len() > 128 || kvs.len() > MAX_SERVICE_SPEC_KEYS {
                        return Err(ApiError::BadRequest(
                            "params.service_spec service name or key count exceeds limit"
                                .to_string(),
                        ));
                    }
                    let mut inner = BTreeMap::new();
                    for (k, v) in kvs {
                        if k.len() > 128 {
                            return Err(ApiError::BadRequest(
                                "params.service_spec key exceeds maximum length (128 bytes)"
                                    .to_string(),
                            ));
                        }
                        inner.insert(k, v.into_json_value()?);
                    }
                    converted.insert(svc, inner);
                }
                base.service_spec = converted;
            }
        }
    }

    // Always force submitter to the authenticated user, strip untrusted `psid` (alert
    // parent linking is reserved for server-side resubmit), clamp resource bounds and TTL,
    // and enforce non-admin restrictions.
    base.submitter = user.username.clone();
    base.psid = None;
    base.max_depth = base.max_depth.clamp(1, 10);
    base.max_extracted = base.max_extracted.clamp(1, 500);
    base.max_supplementary = base.max_supplementary.clamp(1, 500);
    base.ttl = base.ttl.clamp(1, 365);
    if !is_effective_admin {
        base.ignore_size = false;
        base.service_spec.clear();
        base.groups = user.groups.clone();
        base.submission_type = "USER".to_string();
    }
    base.classification =
        state.normalize_and_check_classification(user, Some(&base.classification))?;

    Ok(base)
}

/// `POST /api/v4/submit`
///
/// Accepts BOTH:
/// - `multipart/form-data`: one or more `bin` / `file` parts + optional `json` / `params` part
/// - `application/json`: `{ sha256 | url | content, name?, params? }`
pub async fn submit(
    State(state): State<AppState>,
    caller: CallerAuth,
    req: Request,
) -> ApiResult<ApiJson<Submission>> {
    let content_type = req
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    let mut file_password = req
        .headers()
        .get("x-file-password")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 256)
        .map(str::to_string);

    if content_type.starts_with("multipart/form-data") {
        let mut multipart = Multipart::from_request(req, &state)
            .await
            .map_err(|e| ApiError::BadRequest(format!("Invalid multipart payload: {e}")))?;

        let mut files: Vec<(String, Vec<u8>)> = Vec::new();
        let mut params_patch: Option<SubmissionParamsPatch> = None;

        while let Some(field) = multipart
            .next_field()
            .await
            .map_err(|e| ApiError::BadRequest(format!("Failed reading multipart field: {e}")))?
        {
            let field_name = field.name().unwrap_or("").to_string();
            let file_name = field.file_name().map(str::to_string);

            if field_name == "json" || field_name == "params" {
                let text = read_bounded_multipart_text(field, MAX_SUBMIT_PARAMS_BYTES, &field_name)
                    .await?;
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    params_patch = Some(serde_json::from_str::<SubmissionParamsPatch>(trimmed)?);
                }
            } else if field_name == "password" || field_name == "file_password" {
                if file_password.is_none() {
                    let text = read_bounded_multipart_text(field, 512, &field_name).await?;
                    let trimmed = text.trim();
                    if !trimmed.is_empty() && trimmed.len() <= 256 {
                        file_password = Some(trimmed.to_string());
                    }
                }
            } else if field_name == "bin" || field_name == "file" || file_name.is_some() {
                if files.len() >= MAX_MULTIPART_FILES {
                    return Err(ApiError::BadRequest(format!(
                        "Multipart submission exceeds maximum root file count ({MAX_MULTIPART_FILES})"
                    )));
                }
                let fname = file_name
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| format!("upload-{}.bin", files.len() + 1));
                let data = field
                    .bytes()
                    .await
                    .map_err(|e| ApiError::BadRequest(format!("Failed reading file bytes: {e}")))?;
                files.push((fname, data.to_vec()));
            }
        }

        if files.is_empty() {
            return Err(ApiError::BadRequest(
                "Multipart submission must include at least one file (`bin` or `file` part)"
                    .to_string(),
            ));
        }

        let mut params = merge_submission_params(&state, &caller, params_patch)?;
        if let Some(pw) = file_password {
            params.file_passwords.push(pw);
        }
        let sub = state
            .engine
            .submit_files(files, params, &caller.user.username)
            .await?;
        return ok(sub);
    }

    // JSON payload path
    let Json(payload) = Json::<JsonSubmitRequest>::from_request(req, &state)
        .await
        .map_err(|e| ApiError::BadRequest(format!("Invalid JSON submission request: {e}")))?;

    let mut params = merge_submission_params(&state, &caller, payload.params)?;
    if let Some(pw) = file_password {
        params.file_passwords.push(pw);
    }

    if let Some(sha) = payload
        .sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(name) = payload
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if params.description.trim().is_empty() {
                params.description = format!("Inspection of {name} ({sha})");
            }
        }
        let sub = state
            .engine
            .submit_hash(sha, params, &caller.user.username)
            .await?;
        return ok(sub);
    }

    if let Some(content) = payload.content {
        let filename = payload
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("snippet.txt")
            .to_string();
        let sub = state
            .engine
            .submit_bytes(
                content.into_bytes(),
                filename,
                params,
                &caller.user.username,
            )
            .await?;
        return ok(sub);
    }

    if let Some(url) = payload
        .url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let filename = payload
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("url-target.url")
            .to_string();
        if params.description.trim().is_empty() {
            params.description = format!("Inspection of URL: {url}");
        }
        // Package URL into a safe `.url` / text indicator artifact for static analysis
        // without issuing outbound SSRF fetches from the server process.
        let clean_url: String = url
            .chars()
            .filter(|&c| c != '\r' && c != '\n' && !c.is_control())
            .collect();
        let artifact = format!("[InternetShortcut]\nURL={clean_url}\n");
        let sub = state
            .engine
            .submit_bytes(
                artifact.into_bytes(),
                filename,
                params,
                &caller.user.username,
            )
            .await?;
        return ok(sub);
    }

    Err(ApiError::BadRequest(
        "JSON submission must specify one of `sha256`, `url`, or `content`".to_string(),
    ))
}
