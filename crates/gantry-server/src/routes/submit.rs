use axum::extract::{FromRequest, Multipart, Request, State};
use axum::http::header::CONTENT_TYPE;
use axum::Json;
use gantry_models::{Submission, SubmissionParams};
use serde::Deserialize;
use serde_json::Value;

use crate::auth::AuthUser;
use crate::error::{ApiError, ApiResult};
use crate::response::{ok, ApiJson};
use crate::state::AppState;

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
    params: Option<Value>,
}

/// Merge a partial JSON `SubmissionParams` object onto defaults seeded from the user's profile.
fn merge_submission_params(
    state: &AppState,
    user: &gantry_models::User,
    patch: Option<Value>,
) -> ApiResult<SubmissionParams> {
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

    if let Some(Value::Object(map)) = patch {
        let mut base_val = serde_json::to_value(&base)?;
        if let Value::Object(ref mut target) = base_val {
            for (k, v) in map {
                if !v.is_null() {
                    target.insert(k, v);
                }
            }
        }
        base = serde_json::from_value(base_val)?;
    }

    // Always force submitter to the authenticated user, strip untrusted `psid` (alert
    // parent linking is reserved for server-side resubmit), clamp resource bounds, and
    // verify classification clearance.
    base.submitter = user.username.clone();
    base.psid = None;
    base.max_depth = base.max_depth.clamp(1, 10);
    base.max_extracted = base.max_extracted.clamp(1, 500);
    base.max_supplementary = base.max_supplementary.clamp(1, 500);
    if !user.is_admin {
        base.ignore_size = false;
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
    AuthUser(user): AuthUser,
    req: Request,
) -> ApiResult<ApiJson<Submission>> {
    let content_type = req
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    if content_type.starts_with("multipart/form-data") {
        let mut multipart = Multipart::from_request(req, &state)
            .await
            .map_err(|e| ApiError::BadRequest(format!("Invalid multipart payload: {e}")))?;

        let mut files: Vec<(String, Vec<u8>)> = Vec::new();
        let mut params_patch: Option<Value> = None;

        while let Some(field) = multipart
            .next_field()
            .await
            .map_err(|e| ApiError::BadRequest(format!("Failed reading multipart field: {e}")))?
        {
            let field_name = field.name().unwrap_or("").to_string();
            let file_name = field.file_name().map(str::to_string);

            if field_name == "json" || field_name == "params" {
                let text = field
                    .text()
                    .await
                    .map_err(|e| ApiError::BadRequest(format!("Invalid params field: {e}")))?;
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    params_patch = Some(serde_json::from_str(trimmed)?);
                }
            } else if field_name == "bin" || field_name == "file" || file_name.is_some() {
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

        let params = merge_submission_params(&state, &user, params_patch)?;
        let sub = state
            .engine
            .submit_files(files, params, &user.username)
            .await?;
        return ok(sub);
    }

    // JSON payload path
    let Json(payload) = Json::<JsonSubmitRequest>::from_request(req, &state)
        .await
        .map_err(|e| ApiError::BadRequest(format!("Invalid JSON submission request: {e}")))?;

    let mut params = merge_submission_params(&state, &user, payload.params)?;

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
            .submit_hash(sha, params, &user.username)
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
            .submit_bytes(content.into_bytes(), filename, params, &user.username)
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
            .submit_bytes(artifact.into_bytes(), filename, params, &user.username)
            .await?;
        return ok(sub);
    }

    Err(ApiError::BadRequest(
        "JSON submission must specify one of `sha256`, `url`, or `content`".to_string(),
    ))
}
