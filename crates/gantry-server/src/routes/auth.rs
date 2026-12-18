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

/// Static dummy Argon2id hash used to equalize login timing when a username does not exist.
const DUMMY_ARGON2_HASH: &str =
    "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHlzYWx0eXNhbHR5cw$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn request_is_https(headers: &HeaderMap, state: &AppState) -> bool {
    if state.cookie_secure {
        return true;
    }
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|p| {
            p.split(',')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("https")
        })
}

/// `POST /api/v4/auth/login`
pub async fn login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> ApiResult<Response> {
    let username = req.user.trim();
    if username.is_empty() || req.password.is_empty() {
        return Err(ApiError::BadRequest(
            "Username and password are required".to_string(),
        ));
    }

    let rate_key = username.to_ascii_lowercase();
    if state.is_login_rate_limited(&rate_key) {
        let _ = state.db().append_audit_log(
            username,
            "auth.login",
            username,
            "rate_limited",
            json!({}),
        );
        return Err(ApiError::Unauthorized(
            "Too many failed login attempts; please wait before retrying".to_string(),
        ));
    }

    let user_opt = state.db().get_user(username)?;
    let stored_hash = user_opt
        .as_ref()
        .map(|u| u.password_hash.clone())
        .unwrap_or_else(|| DUMMY_ARGON2_HASH.to_string());
    let candidate_pw = req.password.clone();

    let pw_ok = tokio::task::spawn_blocking(move || verify_password(&candidate_pw, &stored_hash))
        .await
        .unwrap_or(false);

    let Some(mut user) = user_opt else {
        state.record_login_failure(&rate_key);
        let _ = state.db().append_audit_log(
            username,
            "auth.login",
            username,
            "failure",
            json!({ "reason": "unknown_user" }),
        );
        return Err(ApiError::Unauthorized(
            "Invalid username or password".to_string(),
        ));
    };

    if !pw_ok || !user.is_active {
        state.record_login_failure(&rate_key);
        let _ = state.db().append_audit_log(
            &user.username,
            "auth.login",
            &user.username,
            "failure",
            json!({ "reason": if !user.is_active { "inactive_account" } else { "invalid_password" } }),
        );
        return Err(ApiError::Unauthorized(
            "Invalid username or password".to_string(),
        ));
    }

    state.clear_login_failures(&rate_key);

    let session = state
        .db()
        .create_session(&user.username, state.session_duration_secs)?;
    user.last_login = Some(Utc::now());
    let _ = state.db().put_user(&user);
    let _ = state.db().append_audit_log(
        &user.username,
        "auth.login",
        &user.username,
        "success",
        json!({ "is_admin": user.is_admin }),
    );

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
    let secure_attr = if request_is_https(&headers, &state) {
        "; Secure"
    } else {
        ""
    };
    let cookie = format!(
        "{SESSION_COOKIE_NAME}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{secure_attr}",
        session.token, state.session_duration_secs
    );
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(SET_COOKIE, val);
    }
    Ok(resp)
}

/// `POST /api/v4/auth/logout`
pub async fn logout(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Response> {
    let mut actor: Option<String> = None;
    for val in headers.get_all(COOKIE) {
        if let Ok(raw) = val.to_str() {
            if let Some(token) = extract_session_cookie(raw) {
                if actor.is_none() {
                    if let Ok(Some(sess)) = state.db().get_session(&token) {
                        actor = Some(sess.username);
                    }
                }
                let _ = state.db().delete_session(&token);
            }
        }
    }
    if let Some(uname) = actor {
        let _ = state
            .db()
            .append_audit_log(&uname, "auth.logout", &uname, "success", json!({}));
    }

    let mut resp = ApiJson::ok(json!({ "success": true })).into_response();
    let secure_attr = if request_is_https(&headers, &state) {
        "; Secure"
    } else {
        ""
    };
    let clear_cookie =
        format!("{SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{secure_attr}");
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
    let _ = state.db().append_audit_log(
        &user.username,
        "auth.apikey.create",
        name,
        "success",
        json!({ "acl": acl }),
    );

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
    let _ = state.db().append_audit_log(
        &user.username,
        "auth.apikey.delete",
        &name,
        "success",
        json!({}),
    );
    ok(json!({ "success": true }))
}
