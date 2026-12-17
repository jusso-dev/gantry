use axum::extract::{Path, State};
use axum::http::header::{COOKIE, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::Utc;
use gantry_models::ApiKeyRecord;
use gantry_store::{hash_api_key, verify_password};
use rand::RngCore;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::{extract_session_cookie, AuthUser, SESSION_COOKIE_NAME};
use crate::error::{ApiError, ApiResult};
use crate::response::{ok, ApiJson};
use crate::routes::system::{build_classification_payload, build_system_config};
use crate::state::AppState;

/// `GET /api/v4/user/whoami`
pub async fn whoami(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
) -> ApiResult<ApiJson<Value>> {
    let classification_definition = build_classification_payload(&state);
    let system_config = build_system_config(&state);

    ok(json!({
        "username": user.username,
        "name": user.name,
        "email": user.email,
        "classification": user.classification,
        "roles": user.roles,
        "is_admin": user.is_admin,
        "is_active": user.is_active,
        "settings": user.settings,
        "classification_definition": classification_definition,
        "system_config": system_config,
        "no_auth": state.no_auth,
    }))
}

#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    #[serde(alias = "username")]
    pub user: String,
    pub password: String,
}

/// `POST /api/v4/auth/login`
pub async fn login(
    State(state): State<AppState>,
    Json(req): Json<LoginRequest>,
) -> ApiResult<Response> {
    let username = req.user.trim();
    if username.is_empty() || req.password.is_empty() {
        return Err(ApiError::BadRequest(
            "Username and password are required".to_string(),
        ));
    }

    let mut user = state
        .db()
        .get_user(username)?
        .ok_or_else(|| ApiError::Unauthorized("Invalid username or password".to_string()))?;

    if !user.is_active {
        return Err(ApiError::Unauthorized(
            "User account is disabled".to_string(),
        ));
    }

    if !verify_password(&req.password, &user.password_hash) {
        return Err(ApiError::Unauthorized(
            "Invalid username or password".to_string(),
        ));
    }

    let session = state
        .db()
        .create_session(&user.username, state.session_duration_secs)?;
    user.last_login = Some(Utc::now());
    let _ = state.db().put_user(&user);

    let privileges: Vec<&str> = if user.is_admin {
        vec!["R", "W", "E", "C"]
    } else {
        vec!["R", "W"]
    };

    let body = ApiJson::ok(json!({
        "username": user.username,
        "privileges": privileges,
        "session_duration": state.session_duration_secs,
    }));

    let mut resp = body.into_response();
    let cookie = format!(
        "{SESSION_COOKIE_NAME}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}",
        session.token, state.session_duration_secs
    );
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(SET_COOKIE, val);
    }
    Ok(resp)
}

/// `GET /api/v4/auth/logout` and `POST /api/v4/auth/logout`
pub async fn logout(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Response> {
    for val in headers.get_all(COOKIE) {
        if let Ok(raw) = val.to_str() {
            if let Some(token) = extract_session_cookie(raw) {
                let _ = state.db().delete_session(&token);
            }
        }
    }

    let mut resp = ApiJson::ok(json!({ "success": true })).into_response();
    let clear_cookie = format!("{SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0");
    if let Ok(val) = HeaderValue::from_str(&clear_cookie) {
        resp.headers_mut().append(SET_COOKIE, val);
    }
    Ok(resp)
}

#[derive(Debug, Deserialize)]
pub struct CreateApiKeyRequest {
    pub name: String,
    #[serde(default)]
    pub acl: Vec<String>,
}

/// `POST /api/v4/auth/apikey`
pub async fn create_apikey(
    State(state): State<AppState>,
    AuthUser(mut user): AuthUser,
    Json(req): Json<CreateApiKeyRequest>,
) -> ApiResult<ApiJson<Value>> {
    let name = req.name.trim();
    if name.is_empty() {
        return Err(ApiError::BadRequest(
            "API key name cannot be empty".to_string(),
        ));
    }

    let acl = if req.acl.is_empty() {
        vec!["R".to_string(), "W".to_string()]
    } else {
        req.acl
    };

    let mut random_bytes = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut random_bytes);
    let raw_key = format!("gnt_{}", hex::encode(random_bytes));

    let record = ApiKeyRecord {
        name: name.to_string(),
        acl: acl.clone(),
        key_hash: hash_api_key(&raw_key),
        created: Utc::now(),
        last_used: None,
        expiry_ts: None,
    };

    user.api_keys.insert(name.to_string(), record);
    state.db().put_user(&user)?;

    ok(json!({
        "apikey": raw_key,
        "name": name,
        "acl": acl,
    }))
}

/// `DELETE /api/v4/auth/apikey/{name}`
pub async fn delete_apikey(
    State(state): State<AppState>,
    AuthUser(mut user): AuthUser,
    Path(name): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let removed = user.api_keys.remove(&name).is_some();
    if !removed {
        return Err(ApiError::NotFound(format!("API key '{name}' not found")));
    }
    state.db().put_user(&user)?;
    ok(json!({ "success": true }))
}
