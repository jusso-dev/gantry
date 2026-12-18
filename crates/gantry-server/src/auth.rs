use std::collections::BTreeMap;

use axum::extract::FromRequestParts;
use axum::http::header::{AUTHORIZATION, COOKIE};
use axum::http::request::Parts;
use axum::http::Method;
use chrono::Utc;
use gantry_models::{ApiKeyRecord, User, UserSettings};

use crate::error::ApiError;
use crate::state::AppState;

/// Name of the HTTP-only session cookie set by `POST /api/v4/auth/login/`.
pub const SESSION_COOKIE_NAME: &str = "gantry_session";

/// Authenticated user extracted from `--no-auth`, `X-User`/`X-Apikey`,
/// `Authorization: Bearer <apikey>`, or the `gantry_session` cookie.
#[derive(Debug, Clone)]
pub struct AuthUser(pub User);

/// Authenticated administrator user (`user.is_admin == true`, plus `E` ACL when using an API key).
#[derive(Debug, Clone)]
pub struct AdminUser(pub User);

/// Authenticated external service worker authorized via `GANTRY_SERVICE_API_KEY`
/// (`X-Service-Key` or `Authorization: Bearer <service-key>`) or an administrator (`AdminUser`).
#[derive(Debug, Clone)]
pub struct WorkerAuth;

/// Request extension recording the effective ACLs of an API-key-authenticated principal.
#[derive(Debug, Clone)]
struct ApiKeyAcls(Vec<String>);

fn acl_allows(acls: &[String], required: &str) -> bool {
    if acls.is_empty() {
        return false;
    }
    acls.iter().any(|a| {
        a.eq_ignore_ascii_case(required)
            || a.eq_ignore_ascii_case("E")
            || a.eq_ignore_ascii_case("C")
    })
}

fn check_api_key_acl_for_method(rec: &ApiKeyRecord, method: &Method) -> Result<(), ApiError> {
    let needed = match *method {
        Method::GET | Method::HEAD | Method::OPTIONS => "R",
        _ => "W",
    };
    if acl_allows(&rec.acl, needed) {
        Ok(())
    } else {
        Err(ApiError::Forbidden(format!(
            "API key '{}' lacks required '{}' ACL for {} requests",
            rec.name, needed, method
        )))
    }
}

fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Parse the `gantry_session` cookie value from a `Cookie` header string.
pub fn extract_session_cookie(cookie_header: &str) -> Option<String> {
    for part in cookie_header.split(';') {
        let trimmed = part.trim();
        if let Some(val) = trimmed.strip_prefix(&format!("{SESSION_COOKIE_NAME}=")) {
            let token = val.trim().trim_matches('"');
            if !token.is_empty() {
                return Some(token.to_string());
            }
        }
    }
    None
}

fn fallback_admin_user(classification: &str) -> User {
    User {
        username: "admin".to_string(),
        name: "Administrator".to_string(),
        email: Some("admin@gantry.local".to_string()),
        classification: classification.to_string(),
        roles: vec!["administration".to_string()],
        is_admin: true,
        is_active: true,
        password_hash: String::new(),
        api_keys: BTreeMap::new(),
        settings: UserSettings {
            classification: classification.to_string(),
            ..UserSettings::default()
        },
        groups: vec!["ADMINS".to_string()],
        created: Utc::now(),
        last_login: None,
    }
}

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        // 0. Local single-user lab mode (`--no-auth` / `GANTRY_NO_AUTH=true`)
        if state.no_auth {
            let user = state
                .db()
                .get_user("admin")
                .map_err(ApiError::from)?
                .unwrap_or_else(|| fallback_admin_user(state.markings().restricted()));
            return Ok(AuthUser(user));
        }

        // 1. Assemblyline API key headers: `X-User` + `X-Apikey`
        let x_user = parts
            .headers
            .get("x-user")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let x_apikey = parts
            .headers
            .get("x-apikey")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if let (Some(username), Some(apikey)) = (x_user, x_apikey) {
            if let Some((mut user, rec)) = state
                .db()
                .find_user_by_username_and_api_key(username, apikey)
                .map_err(ApiError::from)?
            {
                check_api_key_acl_for_method(&rec, &parts.method)?;
                parts.extensions.insert(ApiKeyAcls(rec.acl.clone()));
                if let Some(stored) = user.api_keys.get_mut(&rec.name) {
                    stored.last_used = Some(Utc::now());
                    let _ = state.db().put_user(&user);
                }
                return Ok(AuthUser(user));
            }
            return Err(ApiError::Unauthorized(
                "Invalid X-User / X-Apikey credentials".to_string(),
            ));
        }

        // 2. `Authorization: Bearer <apikey>`
        if let Some(auth_val) = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
        {
            let trimmed = auth_val.trim();
            if let Some(token) = trimmed
                .strip_prefix("Bearer ")
                .or_else(|| trimmed.strip_prefix("bearer "))
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if let Some((mut user, rec)) = state
                    .db()
                    .find_user_by_api_key(token)
                    .map_err(ApiError::from)?
                {
                    check_api_key_acl_for_method(&rec, &parts.method)?;
                    parts.extensions.insert(ApiKeyAcls(rec.acl.clone()));
                    if let Some(stored) = user.api_keys.get_mut(&rec.name) {
                        stored.last_used = Some(Utc::now());
                        let _ = state.db().put_user(&user);
                    }
                    return Ok(AuthUser(user));
                }
                return Err(ApiError::Unauthorized("Invalid Bearer API key".to_string()));
            }
        }

        // 3. Session cookie `gantry_session=<token>`
        for cookie_val in parts.headers.get_all(COOKIE) {
            if let Ok(raw) = cookie_val.to_str() {
                if let Some(token) = extract_session_cookie(raw) {
                    if let Some(session) = state.db().get_session(&token).map_err(ApiError::from)? {
                        if let Some(user) = state
                            .db()
                            .get_user(&session.username)
                            .map_err(ApiError::from)?
                        {
                            if user.is_active {
                                return Ok(AuthUser(user));
                            }
                            return Err(ApiError::Unauthorized(
                                "User account is disabled".to_string(),
                            ));
                        }
                    }
                }
            }
        }

        Err(ApiError::Unauthorized(
            "Authentication required".to_string(),
        ))
    }
}

impl FromRequestParts<AppState> for AdminUser {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let AuthUser(user) = AuthUser::from_request_parts(parts, state).await?;
        if !user.is_admin {
            return Err(ApiError::Forbidden(
                "Administrator privileges required".to_string(),
            ));
        }
        // When authenticated via an API key, also require extended (`E`) ACL for admin endpoints.
        if let Some(ApiKeyAcls(acls)) = parts.extensions.get::<ApiKeyAcls>() {
            if !acls
                .iter()
                .any(|a| a.eq_ignore_ascii_case("E") || a.eq_ignore_ascii_case("C"))
            {
                return Err(ApiError::Forbidden(
                    "API key lacks required 'E' (extended/admin) ACL".to_string(),
                ));
            }
        }
        Ok(AdminUser(user))
    }
}

impl FromRequestParts<AppState> for WorkerAuth {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        if state.no_auth {
            return Ok(WorkerAuth);
        }

        // 1. Dedicated external worker secret (`GANTRY_SERVICE_API_KEY`) via `X-Service-Key`
        //    or `Authorization: Bearer <service-key>`.
        if let Some(ref expected) = state.service_api_key {
            let header_key = parts
                .headers
                .get("x-service-key")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if let Some(candidate) = header_key {
                if constant_time_str_eq(candidate, expected) {
                    return Ok(WorkerAuth);
                }
                return Err(ApiError::Unauthorized(
                    "Invalid X-Service-Key credential".to_string(),
                ));
            }
            if let Some(auth_val) = parts
                .headers
                .get(AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
            {
                let trimmed = auth_val.trim();
                if let Some(token) = trimmed
                    .strip_prefix("Bearer ")
                    .or_else(|| trimmed.strip_prefix("bearer "))
                    .map(str::trim)
                {
                    if constant_time_str_eq(token, expected) {
                        return Ok(WorkerAuth);
                    }
                }
            }
        }

        // 2. Fallback: require an authenticated Administrator (`AdminUser`).
        let _ = AdminUser::from_request_parts(parts, state).await?;
        Ok(WorkerAuth)
    }
}
