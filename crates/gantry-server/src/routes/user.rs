use std::collections::BTreeMap;

use axum::extract::{Path, State};
use axum::Json;
use chrono::Utc;
use gantry_models::{User, UserSettings};
use gantry_store::{hash_password, verify_password};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::{AdminUser, AuthUser};
use crate::error::{ApiError, ApiResult};
use crate::response::{ok, ApiJson};
use crate::state::AppState;

/// `GET /api/v4/user/list`
pub async fn list_users(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
) -> ApiResult<ApiJson<Value>> {
    let users = state.db().list_users()?;
    let total = users.len();
    ok(json!({
        "items": users,
        "total": total,
    }))
}

/// `GET /api/v4/user/{username}`
pub async fn get_user(
    State(state): State<AppState>,
    AuthUser(caller): AuthUser,
    Path(username): Path<String>,
) -> ApiResult<ApiJson<User>> {
    if !caller.is_admin && caller.username != username {
        return Err(ApiError::Forbidden(
            "Cannot inspect another user's profile".to_string(),
        ));
    }
    let user = state
        .db()
        .get_user(&username)?
        .ok_or_else(|| ApiError::NotFound(format!("User '{username}' not found")))?;
    ok(user)
}

#[derive(Debug, Deserialize)]
pub struct SaveUserRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub current_password: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub classification: Option<String>,
    #[serde(default)]
    pub roles: Option<Vec<String>>,
    #[serde(default)]
    pub is_admin: Option<bool>,
    #[serde(default)]
    pub is_active: Option<bool>,
    #[serde(default)]
    pub groups: Option<Vec<String>>,
    #[serde(default)]
    pub settings: Option<UserSettings>,
}

/// `POST /api/v4/user/{username}`
pub async fn save_user(
    State(state): State<AppState>,
    AuthUser(caller): AuthUser,
    Path(username): Path<String>,
    Json(req): Json<SaveUserRequest>,
) -> ApiResult<ApiJson<Value>> {
    let uname = username.trim();
    if uname.is_empty() {
        return Err(ApiError::BadRequest("Username cannot be empty".to_string()));
    }

    let existing = state.db().get_user(uname)?;
    if existing.is_none() && !caller.is_admin {
        return Err(ApiError::Forbidden(
            "Only administrators may create users".to_string(),
        ));
    }
    if !caller.is_admin && caller.username != uname {
        return Err(ApiError::Forbidden(
            "Cannot modify another user's account".to_string(),
        ));
    }

    let is_create = existing.is_none();
    let mut revoke_sessions = false;
    let mut password_changed = false;
    let user = if let Some(mut u) = existing {
        if let Some(name) = req.name {
            u.name = name;
        }
        if let Some(email) = req.email {
            u.email = if email.trim().is_empty() {
                None
            } else {
                Some(email)
            };
        }
        if let Some(pw) = req.password.as_deref().filter(|p| !p.is_empty()) {
            // Self-service password changes by non-admins (or whenever `current_password` is
            // supplied) must prove knowledge of the existing password before rotation.
            let require_current = !caller.is_admin || req.current_password.is_some();
            if require_current && !state.no_auth {
                let supplied_current = req
                    .current_password
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        ApiError::BadRequest(
                            "current_password is required when changing your password".to_string(),
                        )
                    })?
                    .to_string();
                let stored_hash = u.password_hash.clone();
                let verified = tokio::task::spawn_blocking(move || {
                    verify_password(&supplied_current, &stored_hash)
                })
                .await
                .unwrap_or(false);
                if !verified {
                    let _ = state.db().append_audit_log(
                        &caller.username,
                        "user.password_change",
                        uname,
                        "failure",
                        json!({ "reason": "invalid_current_password" }),
                    );
                    return Err(ApiError::Unauthorized(
                        "Current password is incorrect".to_string(),
                    ));
                }
            }
            let pw_owned = pw.to_string();
            u.password_hash = tokio::task::spawn_blocking(move || hash_password(&pw_owned))
                .await
                .map_err(|e| ApiError::Internal(format!("password hashing failed: {e}")))??;
            revoke_sessions = true;
            password_changed = true;
        }
        if caller.is_admin {
            if let Some(c12n) = req.classification {
                u.classification = state.markings().normalize_classification(&c12n, true)?;
            }
            if let Some(roles) = req.roles {
                u.roles = roles;
            }
            if let Some(is_admin) = req.is_admin {
                u.is_admin = is_admin;
            }
            if let Some(is_active) = req.is_active {
                if !is_active {
                    revoke_sessions = true;
                }
                u.is_active = is_active;
            }
            if let Some(groups) = req.groups {
                u.groups = groups;
            }
        }
        if let Some(settings) = req.settings {
            u.settings = settings;
        }
        u
    } else {
        let password = req
            .password
            .as_deref()
            .filter(|p| !p.is_empty())
            .ok_or_else(|| {
                ApiError::BadRequest("Password is required when creating a new user".to_string())
            })?
            .to_string();
        let password_hash = tokio::task::spawn_blocking(move || hash_password(&password))
            .await
            .map_err(|e| ApiError::Internal(format!("password hashing failed: {e}")))??;
        let classification = state.markings().normalize_classification(
            req.classification
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| state.markings().unrestricted()),
            true,
        )?;
        let is_admin = req.is_admin.unwrap_or(false);
        let roles = req.roles.unwrap_or_else(|| {
            if is_admin {
                vec!["administration".to_string()]
            } else {
                vec![
                    "submission_create".to_string(),
                    "submission_view".to_string(),
                ]
            }
        });
        let settings = req.settings.unwrap_or_else(|| UserSettings {
            classification: classification.clone(),
            ..UserSettings::default()
        });
        User {
            username: uname.to_string(),
            name: req.name.unwrap_or_else(|| uname.to_string()),
            email: req.email.filter(|s| !s.trim().is_empty()),
            classification,
            roles,
            is_admin,
            is_active: req.is_active.unwrap_or(true),
            password_hash,
            api_keys: BTreeMap::new(),
            settings,
            groups: req.groups.unwrap_or_else(|| vec!["USERS".to_string()]),
            created: Utc::now(),
            last_login: None,
        }
    };

    state.db().put_user(&user)?;
    if revoke_sessions {
        let _ = state.db().delete_user_sessions(&user.username);
    }
    let audit_action = if is_create {
        "user.create"
    } else if password_changed {
        "user.password_change"
    } else {
        "user.update"
    };
    let _ = state.db().append_audit_log(
        &caller.username,
        audit_action,
        &user.username,
        "success",
        json!({
            "is_admin": user.is_admin,
            "is_active": user.is_active,
            "classification": user.classification,
            "sessions_revoked": revoke_sessions,
        }),
    );
    ok(json!({ "success": true }))
}

/// `DELETE /api/v4/user/{username}`
pub async fn delete_user(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(username): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    if admin.username == username {
        return Err(ApiError::BadRequest(
            "You cannot delete your own account".to_string(),
        ));
    }
    let deleted = state.db().delete_user(&username)?;
    if !deleted {
        return Err(ApiError::NotFound(format!("User '{username}' not found")));
    }
    let _ = state.db().append_audit_log(
        &admin.username,
        "user.delete",
        &username,
        "success",
        json!({}),
    );
    ok(json!({ "success": true }))
}

/// `GET /api/v4/user/settings/{username}`
pub async fn get_user_settings(
    State(state): State<AppState>,
    AuthUser(caller): AuthUser,
    Path(username): Path<String>,
) -> ApiResult<ApiJson<UserSettings>> {
    if !caller.is_admin && caller.username != username {
        return Err(ApiError::Forbidden(
            "Cannot view another user's settings".to_string(),
        ));
    }
    let user = state
        .db()
        .get_user(&username)?
        .ok_or_else(|| ApiError::NotFound(format!("User '{username}' not found")))?;
    ok(user.settings)
}

/// `POST /api/v4/user/settings/{username}`
pub async fn save_user_settings(
    State(state): State<AppState>,
    AuthUser(caller): AuthUser,
    Path(username): Path<String>,
    Json(settings): Json<UserSettings>,
) -> ApiResult<ApiJson<Value>> {
    if !caller.is_admin && caller.username != username {
        return Err(ApiError::Forbidden(
            "Cannot modify another user's settings".to_string(),
        ));
    }
    let mut user = state
        .db()
        .get_user(&username)?
        .ok_or_else(|| ApiError::NotFound(format!("User '{username}' not found")))?;
    user.settings = settings;
    state.db().put_user(&user)?;
    ok(json!({ "success": true }))
}
