use axum::extract::{Path, Query, State};
use axum::Json;
use chrono::Utc;
use gantry_models::{SearchResult, Signature, SignatureStatus, Stats};
use gantry_services::parse_yara_rules;
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::error::{ApiError, ApiResult};
use crate::response::{ok, ApiJson};
use crate::state::AppState;

#[derive(Debug, Deserialize, Default)]
pub struct ListSignaturesQuery {
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub offset: Option<u64>,
    #[serde(default)]
    pub rows: Option<u64>,
    #[serde(default)]
    pub sort: Option<String>,
}

/// `GET /api/v4/signature`
pub async fn list_signatures(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Query(params): Query<ListSignaturesQuery>,
) -> ApiResult<ApiJson<SearchResult<Signature>>> {
    let q = params
        .query
        .as_deref()
        .or(params.q.as_deref())
        .unwrap_or("*");
    let offset = params.offset.unwrap_or(0);
    let rows = params.rows.unwrap_or(50).min(500);

    let res = state.db().search_signatures(
        q,
        offset,
        rows,
        params.sort.as_deref(),
        Some(&user.classification),
        Some(state.markings()),
    )?;
    ok(res)
}

/// `GET /api/v4/signature/{id}`
pub async fn get_signature(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Signature>> {
    let sig = state
        .db()
        .get_signature(&id)?
        .ok_or_else(|| ApiError::NotFound(format!("Signature '{id}' not found")))?;
    state.ensure_accessible(&user, &sig.classification)?;
    ok(sig)
}

/// Flexible signature create/update payload tolerating both `type` and `sig_type`
/// simultaneously (as sent by the React console).
#[derive(Debug, Deserialize)]
pub struct SignatureInput {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub signature_id: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub sig_type: Option<String>,
    #[serde(rename = "type", default)]
    pub r#type: Option<String>,
    #[serde(default)]
    pub data: Option<String>,
    #[serde(default)]
    pub status: Option<SignatureStatus>,
    #[serde(default)]
    pub classification: Option<String>,
    #[serde(default)]
    pub author: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub order: Option<i32>,
}

fn validate_signature_body(sig_type: &str, data: &str) -> ApiResult<()> {
    if sig_type.eq_ignore_ascii_case("yara") {
        let rules = parse_yara_rules(data)
            .map_err(|e| ApiError::BadRequest(format!("Invalid YARA signature syntax: {e}")))?;
        if rules.is_empty() {
            return Err(ApiError::BadRequest(
                "YARA signature must define at least one `rule` block".to_string(),
            ));
        }
    }
    Ok(())
}

/// `POST /api/v4/signature`
pub async fn create_signature(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Json(input): Json<SignatureInput>,
) -> ApiResult<ApiJson<Value>> {
    let name = input
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::BadRequest("Signature 'name' is required".to_string()))?
        .to_string();

    let data = input
        .data
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| ApiError::BadRequest("Signature 'data' is required".to_string()))?
        .to_string();

    let sig_type = input
        .sig_type
        .as_deref()
        .or(input.r#type.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("yara")
        .to_ascii_lowercase();

    validate_signature_body(&sig_type, &data)?;

    let source = input
        .source
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("local")
        .to_string();

    let classification =
        state.normalize_and_check_classification(&user, input.classification.as_deref())?;

    let id = input
        .id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            let slug: String = name
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '_' {
                        c.to_ascii_lowercase()
                    } else {
                        '_'
                    }
                })
                .collect();
            format!(
                "{}_{}_{}_{}",
                sig_type,
                source.to_ascii_lowercase(),
                slug,
                &Uuid::new_v4().simple().to_string()[..8]
            )
        });

    let signature_id = input
        .signature_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| name.clone());

    let existing = state.db().get_signature(&id)?;
    if let Some(ref ex) = existing {
        state.ensure_accessible(&user, &ex.classification)?;
    }
    let existing_stats = existing.map(|s| s.stats).unwrap_or_else(Stats::default);

    let sig = Signature {
        id: id.clone(),
        signature_id,
        name,
        source,
        sig_type,
        data,
        status: input.status.unwrap_or(SignatureStatus::Deployed),
        classification,
        author: input.author.or(Some(user.username)),
        description: input.description,
        last_modified: Utc::now(),
        order: input.order.unwrap_or(1),
        stats: existing_stats,
    };

    state.db().put_signature(&sig)?;
    ok(json!({ "id": id }))
}

/// `PUT /api/v4/signature/{id}`
pub async fn update_signature(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
    Json(input): Json<SignatureInput>,
) -> ApiResult<ApiJson<Value>> {
    let mut sig = state
        .db()
        .get_signature(&id)?
        .ok_or_else(|| ApiError::NotFound(format!("Signature '{id}' not found")))?;
    state.ensure_accessible(&user, &sig.classification)?;

    if let Some(name) = input
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        sig.name = name.to_string();
    }
    if let Some(source) = input
        .source
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        sig.source = source.to_string();
    }
    if let Some(st) = input
        .sig_type
        .as_deref()
        .or(input.r#type.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        sig.sig_type = st.to_ascii_lowercase();
    }
    if let Some(data) = input.data {
        validate_signature_body(&sig.sig_type, &data)?;
        sig.data = data;
    }
    if let Some(status) = input.status {
        sig.status = status;
    }
    if input.classification.is_some() {
        sig.classification =
            state.normalize_and_check_classification(&user, input.classification.as_deref())?;
    }
    if input.author.is_some() {
        sig.author = input.author;
    }
    if input.description.is_some() {
        sig.description = input.description;
    }
    if let Some(order) = input.order {
        sig.order = order;
    }
    sig.last_modified = Utc::now();

    state.db().put_signature(&sig)?;
    ok(json!({ "success": true }))
}

/// `PUT /api/v4/signature/change_status/{id}/{status}`
pub async fn change_signature_status(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path((id, status_raw)): Path<(String, String)>,
) -> ApiResult<ApiJson<Value>> {
    let mut sig = state
        .db()
        .get_signature(&id)?
        .ok_or_else(|| ApiError::NotFound(format!("Signature '{id}' not found")))?;
    state.ensure_accessible(&user, &sig.classification)?;

    let new_status = match status_raw.trim().to_ascii_uppercase().as_str() {
        "DEPLOYED" => SignatureStatus::Deployed,
        "NOISY" => SignatureStatus::Noisy,
        "DISABLED" => SignatureStatus::Disabled,
        other => {
            return Err(ApiError::BadRequest(format!(
                "Invalid signature status '{other}'; expected DEPLOYED, NOISY, or DISABLED"
            )));
        }
    };

    sig.status = new_status;
    sig.last_modified = Utc::now();
    state.db().put_signature(&sig)?;
    ok(json!({ "success": true }))
}

/// `DELETE /api/v4/signature/{id}`
pub async fn delete_signature(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let sig = state
        .db()
        .get_signature(&id)?
        .ok_or_else(|| ApiError::NotFound(format!("Signature '{id}' not found")))?;
    state.ensure_accessible(&user, &sig.classification)?;

    state.db().delete_signature(&id)?;
    ok(json!({ "success": true }))
}
