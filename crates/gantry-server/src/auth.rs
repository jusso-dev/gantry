use std::collections::BTreeMap;

use axum::extract::FromRequestParts;
use axum::http::header::{AUTHORIZATION, COOKIE, UPGRADE};
use axum::http::request::Parts;
use axum::http::{HeaderMap, Method};
use chrono::Utc;
use gantry_models::{ApiKeyRecord, User, UserSettings};

use crate::error::ApiError;
use crate::icap_names::percent_decode;
use crate::state::{AppState, SecondFactorFor};

/// Name of the HTTP-only session cookie set by `POST /api/v4/auth/login/`.
pub const SESSION_COOKIE_NAME: &str = "gantry_session";
/// Sent by the console on requests that a page makes by itself, such as a timed refresh.
pub const BACKGROUND_HEADER: &str = "x-gantry-background";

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
pub struct ApiKeyAcls(pub Vec<String>);

impl ApiKeyAcls {
    pub fn allows(&self, required: &str) -> bool {
        acl_allows(&self.0, required)
    }

    pub fn has_extended(&self) -> bool {
        self.0
            .iter()
            .any(|a| a.eq_ignore_ascii_case("E") || a.eq_ignore_ascii_case("C"))
    }
}

/// Internal request extension marking that `AuthUser` authenticated via `gantry_session` cookie.
#[derive(Debug, Clone, Copy)]
struct SessionCookieAuth {
    second_factor: bool,
    password_change_due: bool,
}

/// Authenticated caller with principal metadata (API-key ACLs and session-cookie origin).
#[derive(Debug, Clone)]
pub struct CallerAuth {
    pub user: User,
    pub api_key_acls: Option<Vec<String>>,
    pub is_session_cookie: bool,
    /// Whether a second factor was used to start this browser session.
    pub session_second_factor: bool,
    /// Whether the caller has to choose a new password before doing anything else.
    pub password_change_due: bool,
}

impl CallerAuth {
    pub fn is_effective_admin(&self) -> bool {
        self.user.is_admin
            && self
                .api_key_acls
                .as_ref()
                .is_none_or(|acls| acl_allows(acls, "E"))
    }

    pub fn allows_acl(&self, required: &str) -> bool {
        self.api_key_acls
            .as_ref()
            .is_none_or(|acls| acl_allows(acls, required))
    }

    pub fn is_api_key(&self) -> bool {
        self.api_key_acls.is_some()
    }
}

pub(crate) fn acl_allows(acls: &[String], required: &str) -> bool {
    if acls.is_empty() {
        return false;
    }
    acls.iter().any(|a| {
        a.eq_ignore_ascii_case(required)
            || a.eq_ignore_ascii_case("E")
            || a.eq_ignore_ascii_case("C")
    })
}

fn extract_bearer_token(header_val: &str) -> Option<&str> {
    let trimmed = header_val.trim();
    let (scheme, rest) = trimmed.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        let token = rest.trim();
        if !token.is_empty() {
            return Some(token);
        }
    }
    None
}

fn check_api_key_acl_for_request(rec: &ApiKeyRecord, parts: &Parts) -> Result<(), ApiError> {
    // MCP sends everything with POST. Each of its tools checks for the permission that it needs.
    let is_mcp = parts.uri.path().trim_end_matches('/') == "/api/v4/mcp";
    let needed = match parts.method {
        Method::GET | Method::HEAD | Method::OPTIONS => "R",
        _ if is_mcp && acl_allows(&rec.acl, "R") => "R",
        _ => "W",
    };
    if acl_allows(&rec.acl, needed) {
        Ok(())
    } else {
        Err(ApiError::Forbidden(format!(
            "API key '{}' lacks required '{}' ACL for {} requests",
            rec.name, needed, parts.method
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

/// Whether a person is likely behind this request, rather than an open page refreshing itself or
/// reconnecting its live updates.
fn made_by_a_person(headers: &HeaderMap) -> bool {
    !headers.contains_key(BACKGROUND_HEADER) && !headers.contains_key(UPGRADE)
}

/// Whether this request only finds out who is signed in, or changes their own account.
fn is_part_of_password_change(parts: &Parts, username: &str) -> bool {
    let path = parts.uri.path().trim_end_matches('/');
    let account = path.strip_prefix("/api/v4/user/").unwrap_or_default();
    match parts.method {
        Method::GET => account == "whoami",
        Method::POST => percent_decode(account).trim() == username,
        _ => false,
    }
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

        // 1. Explicit authentication headers MUST NOT fall back to `gantry_session` cookie.
        let has_x_user = parts.headers.contains_key("x-user");
        let has_x_apikey = parts.headers.contains_key("x-apikey");
        if has_x_user || has_x_apikey {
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
                if let Some((user, rec)) = state
                    .db()
                    .find_user_by_username_and_api_key(username, apikey)
                    .map_err(ApiError::from)?
                {
                    check_api_key_acl_for_request(&rec, parts)?;
                    parts.extensions.insert(ApiKeyAcls(rec.acl.clone()));
                    let _ = state
                        .db()
                        .touch_api_key_last_used(&rec.key_hash, Utc::now());
                    return Ok(AuthUser(user));
                }
            }
            return Err(ApiError::Unauthorized(
                "Invalid X-User / X-Apikey credentials".to_string(),
            ));
        }

        // 2. `Authorization` header (must be a valid `Bearer <apikey>`; never falls back to cookie)
        if let Some(auth_hdr) = parts.headers.get(AUTHORIZATION) {
            if let Some(token) = auth_hdr.to_str().ok().and_then(extract_bearer_token) {
                if let Some((user, rec)) = state
                    .db()
                    .find_user_by_api_key(token)
                    .map_err(ApiError::from)?
                {
                    check_api_key_acl_for_request(&rec, parts)?;
                    parts.extensions.insert(ApiKeyAcls(rec.acl.clone()));
                    let _ = state
                        .db()
                        .touch_api_key_last_used(&rec.key_hash, Utc::now());
                    return Ok(AuthUser(user));
                }
            }
            return Err(ApiError::Unauthorized(
                "Invalid Authorization credential".to_string(),
            ));
        }

        // 3. Reject `X-Service-Key` on user endpoints without falling back to session cookies.
        if parts.headers.contains_key("x-service-key") {
            return Err(ApiError::Unauthorized(
                "X-Service-Key cannot be used for user authentication".to_string(),
            ));
        }

        // 4. Session cookie `gantry_session=<token>`
        for cookie_val in parts.headers.get_all(COOKIE) {
            if let Ok(raw) = cookie_val.to_str() {
                if let Some(token) = extract_session_cookie(raw) {
                    let session = state
                        .db()
                        .get_active_session(
                            &token,
                            state.session_idle_secs,
                            made_by_a_person(&parts.headers),
                        )
                        .map_err(ApiError::from)?;
                    if let Some(session) = session {
                        if let Some(user) = state
                            .db()
                            .get_user(&session.username)
                            .map_err(ApiError::from)?
                        {
                            if user.is_active {
                                if session.password_change_due
                                    && !is_part_of_password_change(parts, &user.username)
                                {
                                    return Err(ApiError::Forbidden(format!(
                                        "Choose a new password first, with POST /api/v4/user/{}",
                                        user.username
                                    )));
                                }
                                parts.extensions.insert(SessionCookieAuth {
                                    second_factor: session.second_factor,
                                    password_change_due: session.password_change_due,
                                });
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

impl FromRequestParts<AppState> for CallerAuth {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let AuthUser(user) = AuthUser::from_request_parts(parts, state).await?;
        let api_key_acls = parts
            .extensions
            .get::<ApiKeyAcls>()
            .map(|acls| acls.0.clone());
        let session = parts.extensions.get::<SessionCookieAuth>();
        Ok(CallerAuth {
            user,
            api_key_acls,
            is_session_cookie: session.is_some(),
            session_second_factor: session.is_some_and(|s| s.second_factor),
            password_change_due: session.is_some_and(|s| s.password_change_due),
        })
    }
}

impl FromRequestParts<AppState> for AdminUser {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let caller = CallerAuth::from_request_parts(parts, state).await?;
        if !caller.user.is_admin {
            return Err(ApiError::Forbidden(
                "Administrator privileges required".to_string(),
            ));
        }
        // When authenticated via an API key, also require extended (`E`) ACL for admin endpoints.
        if let Some(acls) = parts.extensions.get::<ApiKeyAcls>() {
            if !acls.has_extended() {
                return Err(ApiError::Forbidden(
                    "API key lacks required 'E' (extended/admin) ACL".to_string(),
                ));
            }
        }
        if !parts.method.is_safe() {
            let path = parts.uri.path();
            state.ensure_second_factor(&caller, SecondFactorFor::Administration, path)?;
        }
        Ok(AdminUser(caller.user))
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
        if let Some(hdr) = parts.headers.get("x-service-key") {
            let candidate = hdr.to_str().ok().map(str::trim).filter(|s| !s.is_empty());
            if let (Some(expected), Some(cand)) = (state.service_api_key.as_deref(), candidate) {
                if constant_time_str_eq(cand, expected) {
                    return Ok(WorkerAuth);
                }
            }
            return Err(ApiError::Unauthorized(
                "Invalid X-Service-Key credential".to_string(),
            ));
        }

        // 2. `Authorization: Bearer <service-key or admin-E-api-key>`
        if let Some(auth_hdr) = parts.headers.get(AUTHORIZATION) {
            if let Some(token) = auth_hdr.to_str().ok().and_then(extract_bearer_token) {
                if let Some(ref expected) = state.service_api_key {
                    if constant_time_str_eq(token, expected) {
                        return Ok(WorkerAuth);
                    }
                }
            }
            // Fall through to AdminUser (will validate Bearer API key + admin + E ACL; never cookie)
            let _ = AdminUser::from_request_parts(parts, state).await?;
            return Ok(WorkerAuth);
        }

        // 3. `X-User` + `X-Apikey` admin E-ACL credentials
        if parts.headers.contains_key("x-user") || parts.headers.contains_key("x-apikey") {
            let _ = AdminUser::from_request_parts(parts, state).await?;
            return Ok(WorkerAuth);
        }

        // 4. NEVER accept `gantry_session` cookie authentication on worker endpoints (stops CSRF).
        Err(ApiError::Unauthorized(
            "Worker endpoints require explicit X-Service-Key, Authorization: Bearer, or X-User/X-Apikey credentials".to_string(),
        ))
    }
}
