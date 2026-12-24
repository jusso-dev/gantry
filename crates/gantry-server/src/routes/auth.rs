use std::net::{IpAddr, SocketAddr};

use axum::extract::{ConnectInfo, FromRequestParts, Path, State};
use axum::http::header::{CACHE_CONTROL, COOKIE, PRAGMA, SET_COOKIE};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::Utc;
use gantry_models::ApiKeyRecord;
use gantry_store::{hash_api_key, verify_password};
use rand::Rng;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::{extract_session_cookie, AuthUser, CallerAuth, SESSION_COOKIE_NAME};
use crate::error::{ApiError, ApiResult};
use crate::response::{ok, ApiJson};
use crate::routes::system::{build_classification_payload, build_system_config};
use crate::state::AppState;

const MAX_USERNAME_BYTES: usize = 256;
const MAX_PASSWORD_BYTES: usize = 1024;
const MAX_API_KEY_NAME_BYTES: usize = 128;

/// Optional peer IP extracted from `ConnectInfo<SocketAddr>` when available (falls back cleanly
/// to `None` in `tower::ServiceExt::oneshot` unit tests).
pub struct MaybePeerIp(pub Option<IpAddr>);

impl<S: Send + Sync> FromRequestParts<S> for MaybePeerIp {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ci| ci.0.ip())
            // The native TLS listener records the peer under its own type. Without this every
            // HTTPS client shares one login rate-limit bucket.
            .or_else(|| {
                parts
                    .extensions
                    .get::<ConnectInfo<crate::TlsPeerAddr>>()
                    .map(|ci| ci.0 .0.ip())
            });
        Ok(MaybePeerIp(ip))
    }
}

fn attach_no_store_headers(resp: &mut Response) {
    let headers = resp.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
}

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
        "session_idle_secs": state.session_idle_secs,
    }))
}

#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    #[serde(alias = "username")]
    pub user: String,
    pub password: String,
    #[serde(default)]
    pub totp_code: Option<String>,
    #[serde(default)]
    pub recovery_code: Option<String>,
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
    MaybePeerIp(peer_ip): MaybePeerIp,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> ApiResult<Response> {
    let username = req.user.trim();
    if username.is_empty() || req.password.is_empty() {
        return Err(ApiError::BadRequest(
            "Username and password are required".to_string(),
        ));
    }
    if username.len() > MAX_USERNAME_BYTES {
        return Err(ApiError::BadRequest(format!(
            "Username exceeds maximum allowed length of {MAX_USERNAME_BYTES} bytes"
        )));
    }
    if req.password.len() > MAX_PASSWORD_BYTES {
        return Err(ApiError::BadRequest(format!(
            "Password exceeds maximum allowed length of {MAX_PASSWORD_BYTES} bytes"
        )));
    }
    if req.totp_code.as_deref().is_some_and(|c| c.len() > 32)
        || req.recovery_code.as_deref().is_some_and(|c| c.len() > 64)
    {
        return Err(ApiError::BadRequest(
            "MFA verification code exceeds maximum allowed length".to_string(),
        ));
    }

    let peer_tag = peer_ip
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "local".to_string());
    let norm_user = username.to_ascii_lowercase();
    // Separate namespaces (`login_ip:`, `login:`, `mfa_login:`) and per-(IP, username) keys
    // prevent third-party lockout of legitimate account owners and bucket namespace collisions.
    let ip_rate_key = format!("login_ip:{peer_tag}");
    let pair_rate_key = format!("login:{peer_tag}:{norm_user}");

    if !state.try_consume_login_attempt(&ip_rate_key, 60)
        || !state.try_consume_login_attempt(&pair_rate_key, 15)
    {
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

    let pw_ok = {
        let _argon_permit = state.argon2_semaphore.try_acquire().map_err(|_| {
            ApiError::TooManyRequests(
                "Authentication service is busy; please retry shortly".to_string(),
            )
        })?;
        tokio::task::spawn_blocking(move || verify_password(&candidate_pw, &stored_hash))
            .await
            .unwrap_or(false)
    };

    let Some(user) = user_opt else {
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

    // Enforce TOTP MFA / single-use recovery code when enabled on the account.
    if let Some(mfa) = state.db().get_user_mfa(&user.username)? {
        if mfa.enabled {
            let supplied_totp = req
                .totp_code
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let supplied_recovery = req
                .recovery_code
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());

            if supplied_totp.is_none() && supplied_recovery.is_none() {
                state.clear_login_failures(&pair_rate_key);
                let _ = state.db().append_audit_log(
                    &user.username,
                    "auth.login",
                    &user.username,
                    "mfa_challenge",
                    json!({}),
                );
                let envelope = gantry_models::ApiEnvelope::with_status(
                    StatusCode::UNAUTHORIZED.as_u16(),
                    json!({ "mfa_required": true }),
                    "Multi-factor authentication required: enter a 6-digit TOTP code or recovery code",
                );
                let mut resp = (StatusCode::UNAUTHORIZED, Json(envelope)).into_response();
                attach_no_store_headers(&mut resp);
                return Ok(resp);
            }

            let mfa_rate_key = format!("mfa_login:{peer_tag}:{norm_user}");
            if !state.try_consume_login_attempt(&mfa_rate_key, 5) {
                let _ = state.db().append_audit_log(
                    &user.username,
                    "auth.login",
                    &user.username,
                    "mfa_rate_limited",
                    json!({}),
                );
                return Err(ApiError::Unauthorized(
                    "Too many failed MFA attempts; please wait before retrying".to_string(),
                ));
            }
            let now_unix = Utc::now().timestamp().max(0) as u64;
            let mut mfa_ok = false;
            if let Some(code) = supplied_totp {
                if let Some(step) =
                    crate::enterprise_auth::verify_totp(&mfa.secret_b32, code, now_unix, 1)
                {
                    // Atomic conditional UPDATE prevents concurrent TOTP replay
                    if state.db().try_advance_mfa_step(&user.username, step)? {
                        mfa_ok = true;
                    }
                }
            } else if let Some(rc) = supplied_recovery {
                let rc_hash = crate::enterprise_auth::hash_recovery_code(rc);
                if state
                    .db()
                    .try_consume_mfa_recovery_hash(&user.username, &rc_hash)?
                {
                    mfa_ok = true;
                }
            }
            if !mfa_ok {
                let _ = state.db().append_audit_log(
                    &user.username,
                    "auth.login",
                    &user.username,
                    "mfa_invalid",
                    json!({}),
                );
                return Err(ApiError::Unauthorized(
                    "Invalid MFA verification or recovery code".to_string(),
                ));
            }
            state.clear_login_failures(&mfa_rate_key);
        }
    }

    // Re-fetch and verify the user is still active and credentials did not rotate concurrently
    // during Argon2id/MFA verification so an in-flight login cannot mint a session post-revocation.
    let Some(fresh_user) = state.db().get_user(&user.username)? else {
        return Err(ApiError::Unauthorized(
            "Invalid username or password".to_string(),
        ));
    };
    if !fresh_user.is_active || fresh_user.password_hash != user.password_hash {
        let _ = state.db().append_audit_log(
            &fresh_user.username,
            "auth.login",
            &fresh_user.username,
            "failure",
            json!({ "reason": "account_changed_during_login" }),
        );
        return Err(ApiError::Unauthorized(
            "Invalid username or password".to_string(),
        ));
    }

    state.clear_login_failures(&pair_rate_key);

    let session = state
        .db()
        .create_session(&fresh_user.username, state.session_duration_secs)?;
    // Atomically update ONLY `last_login` (never full-row `put_user` with a stale snapshot).
    let _ = state
        .db()
        .update_user_last_login(&fresh_user.username, Utc::now());
    let _ = state.db().append_audit_log(
        &fresh_user.username,
        "auth.login",
        &fresh_user.username,
        "success",
        json!({ "is_admin": fresh_user.is_admin }),
    );

    let privileges: Vec<&str> = if fresh_user.is_admin {
        vec!["R", "W", "E", "C"]
    } else {
        vec!["R", "W"]
    };

    let body = ApiJson::ok(json!({
        "username": fresh_user.username,
        "privileges": privileges,
        "session_duration": state.session_duration_secs,
    }));

    let mut resp = body.into_response();
    attach_no_store_headers(&mut resp);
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
    attach_no_store_headers(&mut resp);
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

fn normalize_requested_acls(raw_acls: Vec<String>) -> ApiResult<Vec<String>> {
    if raw_acls.is_empty() {
        return Ok(vec!["R".to_string(), "W".to_string()]);
    }
    let mut normalized = Vec::with_capacity(raw_acls.len());
    for entry in raw_acls {
        let upper = entry.trim().to_ascii_uppercase();
        if !matches!(upper.as_str(), "R" | "W" | "E" | "C") {
            return Err(ApiError::BadRequest(format!(
                "Invalid API key ACL '{entry}'; expected one of: R, W, E, C"
            )));
        }
        if !normalized.contains(&upper) {
            normalized.push(upper);
        }
    }
    Ok(normalized)
}

/// `POST /api/v4/auth/apikey`
pub async fn create_apikey(
    State(state): State<AppState>,
    caller: CallerAuth,
    Json(req): Json<CreateApiKeyRequest>,
) -> ApiResult<Response> {
    let name = req.name.trim();
    if name.is_empty() {
        return Err(ApiError::BadRequest(
            "API key name cannot be empty".to_string(),
        ));
    }
    if name.len() > MAX_API_KEY_NAME_BYTES || name.chars().any(|c| c.is_control()) {
        return Err(ApiError::BadRequest(format!(
            "API key name must be at most {MAX_API_KEY_NAME_BYTES} bytes without control characters"
        )));
    }

    let acl = normalize_requested_acls(req.acl)?;

    // Prevent ACL escalation:
    // 1. Extended/admin ACLs (`E` / `C`) require an effective administrator.
    let requests_extended = acl.iter().any(|a| a == "E" || a == "C");
    if requests_extended && !caller.is_effective_admin() {
        return Err(ApiError::Forbidden(
            "Administrator privileges with extended ('E') ACL are required to mint E/C API keys"
                .to_string(),
        ));
    }
    // 2. An API-key caller may ONLY mint keys whose ACLs are a subset of its own ACLs.
    if caller.is_api_key() {
        for req_acl in &acl {
            if !caller.allows_acl(req_acl) {
                return Err(ApiError::Forbidden(format!(
                    "API key lacks required '{req_acl}' ACL to mint a key with that permission"
                )));
            }
        }
    }

    // Creating a key replaces one with the same name, so it needs the same authority as revoking it.
    if caller.is_api_key() {
        if let Some(existing) = caller.user.api_keys.get(name) {
            if existing.acl.iter().any(|a| !caller.allows_acl(a)) {
                return Err(ApiError::Conflict(format!(
                    "An API key named '{name}' with broader permissions already exists"
                )));
            }
        }
    }

    let mut random_bytes = [0u8; 24];
    rand::rng().fill_bytes(&mut random_bytes);
    let raw_key = format!("gnt_{}", hex::encode(random_bytes));

    let record = ApiKeyRecord {
        name: name.to_string(),
        acl: acl.clone(),
        key_hash: hash_api_key(&raw_key),
        created: Utc::now(),
        last_used: None,
        expiry_ts: None,
    };

    // Atomic transactional insertion conditioned on the user still existing and being active
    // (never overwrites with a stale full-User snapshot via `put_user`).
    let added = state
        .db()
        .add_user_api_key(&caller.user.username, name, record)?;
    if !added {
        return Err(ApiError::Unauthorized(
            "Account is no longer active".to_string(),
        ));
    }

    let _ = state.db().append_audit_log(
        &caller.user.username,
        "auth.apikey.create",
        name,
        "success",
        json!({ "acl": acl }),
    );

    let mut resp = ApiJson::ok(json!({
        "apikey": raw_key,
        "name": name,
        "acl": acl,
    }))
    .into_response();
    attach_no_store_headers(&mut resp);
    Ok(resp)
}

/// `DELETE /api/v4/auth/apikey/{name}`
pub async fn delete_apikey(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(name): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    // Enforce ACL dominance when revoking keys via an API key: a low-privilege W or R/W key
    // cannot revoke higher-privilege E/C or R keys on the same account.
    if caller.is_api_key() && !caller.allows_acl("E") {
        let fresh_user = state
            .db()
            .get_user(&caller.user.username)?
            .ok_or_else(|| ApiError::Unauthorized("Account is no longer active".to_string()))?;
        if !fresh_user.is_active {
            return Err(ApiError::Unauthorized(
                "Account is no longer active".to_string(),
            ));
        }
        if let Some(target_key) = fresh_user.api_keys.get(&name) {
            let dominates = target_key
                .acl
                .iter()
                .all(|target_acl| caller.allows_acl(target_acl));
            if !dominates {
                return Err(ApiError::Forbidden(
                    "Insufficient API key ACL to revoke a higher-privilege API key".to_string(),
                ));
            }
        }
    }

    let removed = state
        .db()
        .remove_user_api_key(&caller.user.username, &name)?;
    if !removed {
        return Err(ApiError::NotFound(format!("API key '{name}' not found")));
    }
    let _ = state.db().append_audit_log(
        &caller.user.username,
        "auth.apikey.delete",
        &name,
        "success",
        json!({}),
    );
    ok(json!({ "success": true }))
}
