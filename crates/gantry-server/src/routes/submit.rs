use std::collections::BTreeMap;

use axum::extract::{Request, State};
use gantry_models::{ServiceSelection, Submission, SubmissionParams};
use serde::Deserialize;
use serde_json::Value;

use crate::auth::CallerAuth;
use crate::error::{ApiError, ApiResult};
use crate::request::{OtherBody, Upload};
use crate::response::{ok, ApiJson};
use crate::state::AppState;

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

/// What somebody who submits something can choose, and which file is meant if none is sent.
#[derive(Debug, Default, Deserialize)]
struct SubmitSettings {
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default, alias = "file_password")]
    password: Option<String>,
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

/// What was chosen, on top of the settings of the user.
fn merge_submission_params(
    state: &AppState,
    caller: &CallerAuth,
    p: SubmitSettings,
) -> ApiResult<SubmissionParams> {
    let user = &caller.user;
    let is_effective_admin = caller.is_effective_admin();

    let mut base = SubmissionParams {
        classification: state.default_classification(user),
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
                        "params.service_spec service name or key count exceeds limit".to_string(),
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

    // Always force submitter to the authenticated user, strip untrusted `psid` (alert
    // parent linking is reserved for server-side resubmit), clamp resource bounds and TTL,
    // and enforce non-admin restrictions.
    base.submitter = user.username.clone();
    base.psid = None;
    base.max_depth = base.max_depth.clamp(1, 10);
    base.max_extracted = base.max_extracted.clamp(1, gantry_models::MOST_EXTRACTED);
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

/// `POST /api/v4/submit`: files, text, a file that Gantry has already (`sha256`), or a `url`, as a
/// form or as JSON.
pub async fn submit(
    State(state): State<AppState>,
    caller: CallerAuth,
    req: Request,
) -> ApiResult<ApiJson<Submission>> {
    let header_password = super::file_password_header(req.headers())?;
    let Upload {
        mut settings,
        name,
        mut files,
    } = Upload::<SubmitSettings>::read(req, &state, OtherBody::Json).await?;
    let password = match header_password {
        Some(password) => Some(password),
        None => super::file_password(settings.password.take().as_deref().unwrap_or_default())?,
    };
    let (sha256, url) = (settings.sha256.take(), settings.url.take());
    let mut params = merge_submission_params(&state, &caller, settings)?;
    params.file_passwords.extend(password);
    let username = &caller.user.username;

    let submission = match (sha256, url, files.len()) {
        (None, None, 1..) => {
            if let Some(name) = name {
                let [file] = files.as_mut_slice() else {
                    return Err(ApiError::BadRequest(
                        "`name` is for one file, and there are several in this request."
                            .to_string(),
                    ));
                };
                file.name = Some(name);
            }
            let files = files
                .into_iter()
                .enumerate()
                .map(|(i, file)| {
                    let name = file.name.unwrap_or_else(|| format!("upload-{}.bin", i + 1));
                    (name, file.bytes)
                })
                .collect();
            state.engine.submit_files(files, params, username).await?
        }
        (Some(sha256), None, 0) => {
            if let (Some(name), true) = (name, params.description.trim().is_empty()) {
                params.description = format!("Inspection of {name} ({sha256})");
            }
            state.engine.submit_hash(&sha256, params, username).await?
        }
        (None, Some(url), 0) => {
            if params.description.trim().is_empty() {
                params.description = format!("Inspection of URL: {url}");
            }
            // The address is examined as a shortcut file. Gantry does not open it, because it could
            // lead to a server in its own network.
            let url: String = url.chars().filter(|c| !c.is_control()).collect();
            let shortcut = format!("[InternetShortcut]\nURL={url}\n");
            let name = name.unwrap_or_else(|| "url-target.url".to_string());
            state
                .engine
                .submit_bytes(shortcut.into_bytes(), name, params, username)
                .await?
        }
        (None, None, 0) => return Err(ApiError::BadRequest(
            "There is nothing to submit. Send files as the parts `bin` or `file` of a form, or \
                 `content`, `sha256`, or `url`."
                .to_string(),
        )),
        _ => {
            return Err(ApiError::BadRequest(
                "Send either files, a `sha256`, or a `url`.".to_string(),
            ))
        }
    };
    ok(submission)
}
