use std::collections::BTreeMap;

use axum::extract::{Path, State};
use axum::Json;
use gantry_models::{ServiceParam, ServiceSpec, ServiceStage};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::{AdminUser, AuthUser};
use crate::error::{ApiError, ApiResult};
use crate::response::{ok, ApiJson};
use crate::state::AppState;

/// `GET /api/v4/service/all`
pub async fn list_services(
    State(state): State<AppState>,
    AuthUser(_user): AuthUser,
) -> ApiResult<ApiJson<Vec<ServiceSpec>>> {
    let services = state.engine.registry().list_specs()?;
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
    AuthUser(_user): AuthUser,
    Path(name): Path<String>,
) -> ApiResult<ApiJson<ServiceSpec>> {
    let svc = state
        .engine
        .registry()
        .get_spec(&name)?
        .ok_or_else(|| ApiError::NotFound(format!("Service '{name}' not found")))?;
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

/// `PUT /api/v4/service/{name}`
pub async fn update_service(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
    Path(name): Path<String>,
    Json(patch): Json<ServicePatch>,
) -> ApiResult<ApiJson<Value>> {
    let mut spec = state
        .engine
        .registry()
        .get_spec(&name)?
        .ok_or_else(|| ApiError::NotFound(format!("Service '{name}' not found")))?;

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
        spec.accepts = trimmed.to_string();
    }
    if let Some(rejects) = patch.rejects {
        let trimmed = rejects.trim();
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
        spec.config = config;
    }
    if let Some(params) = patch.submission_params {
        spec.submission_params = params;
    }

    state.engine.registry().update_service_spec(spec)?;
    ok(json!({ "success": true }))
}
