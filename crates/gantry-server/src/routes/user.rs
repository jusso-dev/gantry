use std::collections::BTreeMap;

use axum::extract::{Path, State};
use axum::http::{header::COOKIE, HeaderMap};
use chrono::Utc;
use gantry_markings::ClassificationEngine;
use gantry_models::{User, UserSettings};
use gantry_store::{hash_password, verify_password, StoreError};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::audit_detail::with_changes;
use crate::auth::{extract_session_cookie, AdminUser, CallerAuth};
use crate::error::{ApiError, ApiResult};
use crate::request::Json;
use crate::response::{ok, ApiJson};
use crate::state::{AppState, SecondFactorFor};

const MAX_USERNAME_BYTES: usize = 256;
const MAX_PASSWORD_BYTES: usize = 1024;
/// Without `GANTRY_ISM_PASSWORD_POLICY`, which asks for more.
const MIN_PASSWORD_CHARS: usize = 8;

static ADMIN_CHANGE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn clamp_user_settings(mut settings: UserSettings) -> UserSettings {
    settings.ttl = settings.ttl.clamp(1, 365);
    settings
}

/// Whether somebody can now do or see less than before.
pub(crate) fn access_was_reduced(
    before: &User,
    after: &User,
    markings: &ClassificationEngine,
) -> bool {
    let deactivated = before.is_active && !after.is_active;
    let admin_removed = before.is_admin && !after.is_admin;
    let roles_removed = before.roles.iter().any(|r| !after.roles.contains(r));
    let clearance_lowered = before.classification != after.classification
        && !markings
            .is_accessible(&after.classification, &before.classification)
            .unwrap_or(false);
    deactivated || admin_removed || roles_removed || clearance_lowered
}

/// End everything that would go on working with the access somebody had before: API keys, other
/// sessions, share links, and workflows. API keys are also cleared where the account is changed.
pub(crate) fn revoke_what_they_set_up(
    state: &AppState,
    username: &str,
    keep_session: Option<&str>,
) {
    let _ = state.db().revoke_all_user_api_keys(username);
    let _ = state
        .db()
        .delete_user_sessions_except(username, keep_session);
    let _ = state.db().revoke_shares_for_creator(username);
    disable_workflows_for_user(state, username);
}

fn disable_workflows_for_user(state: &AppState, username: &str) {
    if let Ok(workflows) = state.db().list_enabled_workflows() {
        for mut wf in workflows {
            if wf.creator.eq_ignore_ascii_case(username) {
                wf.enabled = false;
                wf.last_edit = Utc::now();
                let _ = state.db().put_workflow(&wf);
            }
        }
    }
}

/// `GET /api/v4/user/list`
pub async fn list_users(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
) -> ApiResult<ApiJson<Value>> {
    let db = state.db();
    let mut items = Vec::new();
    for user in db.list_users()? {
        let mut item = serde_json::to_value(&user)?;
        let mfa = db.get_user_mfa(&user.username)?;
        item["mfa_enabled"] = json!(mfa.is_some_and(|m| m.enabled));
        item["single_sign_on"] = json!(db.has_oidc_identity(&user.username)?);
        items.push(item);
    }
    ok(json!({
        "total": items.len(),
        "items": items,
    }))
}

/// `GET /api/v4/user/{username}`
pub async fn get_user(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(username): Path<String>,
) -> ApiResult<ApiJson<User>> {
    if !caller.is_effective_admin() && caller.user.username != username {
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
    /// When `true`, the request only creates a new account and fails with 409 Conflict if the
    /// username already exists (the console's "Create user" form sets this).
    #[serde(default)]
    pub create_only: bool,
    /// Whether the user must choose a new password at the next sign-in. For administrators, about
    /// other people.
    #[serde(default)]
    pub must_change_password: Option<bool>,
}

fn ensure_password_is_acceptable(state: &AppState, password: &str) -> Result<(), ApiError> {
    if state.ism_password_policy {
        return crate::enterprise_auth::validate_ism_passphrase(password)
            .map_err(ApiError::BadRequest);
    }
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(ApiError::BadRequest(format!(
            "The password must have at least {MIN_PASSWORD_CHARS} characters"
        )));
    }
    Ok(())
}

/// `POST /api/v4/user/{username}`
pub async fn save_user(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(username): Path<String>,
    headers: HeaderMap,
    Json(req): Json<SaveUserRequest>,
) -> ApiResult<ApiJson<Value>> {
    let uname = username.trim();
    if uname.is_empty() {
        return Err(ApiError::BadRequest("Username cannot be empty".to_string()));
    }
    if uname.len() > MAX_USERNAME_BYTES {
        return Err(ApiError::BadRequest(format!(
            "Username exceeds maximum allowed length of {MAX_USERNAME_BYTES} bytes"
        )));
    }
    if req
        .password
        .as_deref()
        .is_some_and(|p| p.len() > MAX_PASSWORD_BYTES)
        || req
            .current_password
            .as_deref()
            .is_some_and(|p| p.len() > MAX_PASSWORD_BYTES)
    {
        return Err(ApiError::BadRequest(format!(
            "Password exceeds maximum allowed length of {MAX_PASSWORD_BYTES} bytes"
        )));
    }

    let is_admin = caller.is_effective_admin();
    // Authorize BEFORE looking up `uname` in the database so non-admins cannot use
    // differing 403 messages to enumerate existing usernames.
    if !is_admin && caller.user.username != uname {
        return Err(ApiError::Forbidden(
            "Cannot modify another user's account".to_string(),
        ));
    }

    let is_administration = caller.user.username != uname
        || req.classification.is_some()
        || req.roles.is_some()
        || req.groups.is_some()
        || req.is_admin.is_some()
        || req.is_active.is_some();
    if is_admin && is_administration {
        state.ensure_second_factor(&caller, SecondFactorFor::Administration, uname)?;
    }

    let existing = state.db().get_user(uname)?;
    if existing.is_none() && !is_admin {
        return Err(ApiError::Unauthorized(
            "Account is no longer active".to_string(),
        ));
    }
    if existing.is_some() && req.create_only {
        return Err(ApiError::Conflict(format!("User '{uname}' already exists")));
    }

    if let Some(existing_snapshot) = existing {
        // --- Existing user update (atomic transaction after Argon2id work) ---
        let mut new_password_hash: Option<String> = None;
        let mut expected_prev_password_hash: Option<String> = None;

        if let Some(pw) = req.password.as_deref().filter(|p| !p.is_empty()) {
            ensure_password_is_acceptable(&state, pw)?;
            // Self-service password changes by non-admins (or whenever `current_password` is
            // supplied) must prove knowledge of the existing password before rotation.
            let require_current = !is_admin || req.current_password.is_some();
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
                let pw_rate_key = format!("pwchange:{}", uname.to_ascii_lowercase());
                if !state.try_consume_login_attempt(&pw_rate_key, 15) {
                    return Err(ApiError::TooManyRequests(
                        "Too many password verification attempts; please wait before retrying"
                            .to_string(),
                    ));
                }
                let stored_hash = existing_snapshot.password_hash.clone();
                let verified = {
                    let _argon_permit = state.argon2_semaphore.try_acquire().map_err(|_| {
                        ApiError::TooManyRequests(
                            "Authentication service is busy; please retry shortly".to_string(),
                        )
                    })?;
                    tokio::task::spawn_blocking(move || {
                        verify_password(&supplied_current, &stored_hash)
                    })
                    .await
                    .unwrap_or(false)
                };
                if !verified {
                    let _ = state.db().append_audit_log(
                        &caller.user.username,
                        "user.password_change",
                        uname,
                        "failure",
                        json!({ "reason": "invalid_current_password" }),
                    );
                    return Err(ApiError::Unauthorized(
                        "Current password is incorrect".to_string(),
                    ));
                }
                state.clear_login_failures(&pw_rate_key);
            }

            if caller.password_change_due && caller.user.username == uname {
                let (given, new) = (existing_snapshot.password_hash.clone(), pw.to_string());
                let is_same = tokio::task::spawn_blocking(move || verify_password(&new, &given));
                if is_same.await.unwrap_or(false) {
                    return Err(ApiError::BadRequest(
                        "Choose a password that is different from the one you were given"
                            .to_string(),
                    ));
                }
            }

            let pw_owned = pw.to_string();
            let hashed = {
                let _argon_permit = state.argon2_semaphore.try_acquire().map_err(|_| {
                    ApiError::TooManyRequests(
                        "Authentication service is busy; please retry shortly".to_string(),
                    )
                })?;
                tokio::task::spawn_blocking(move || hash_password(&pw_owned))
                    .await
                    .map_err(|e| ApiError::Internal(format!("password hashing failed: {e}")))??
            };
            new_password_hash = Some(hashed);
            expected_prev_password_hash = Some(existing_snapshot.password_hash.clone());
        }

        // Normalize user clearance with `skip_auto_select = true` so auto-select markings are not
        // implicitly granted to a user's clearance ceiling.
        let normalized_classification = if is_admin {
            if let Some(ref c12n) = req.classification {
                Some(
                    state
                        .markings()
                        .normalize_classification_with_options(c12n, true, true)?,
                )
            } else {
                None
            }
        } else {
            None
        };

        let clamped_settings = req.settings.map(clamp_user_settings);
        let req_name = req.name;
        let req_email = req.email;
        let req_roles = if is_admin { req.roles } else { None };
        let req_is_admin = if is_admin { req.is_admin } else { None };
        let req_is_active = if is_admin { req.is_active } else { None };
        let req_groups = if is_admin { req.groups } else { None };
        let req_must_change = req.must_change_password;
        let markings = state.markings().clone();

        let mut password_changed = false;
        let mut revoked_credentials = false;
        let mut revoked_shares_and_workflows = false;
        let mut race_abort_reason: Option<&'static str> = None;

        // Serialise changes that can remove an administrator, so two of them cannot each see the
        // other as the one that remains.
        let _admin_guard = ADMIN_CHANGE_LOCK.lock().await;
        if req_is_admin == Some(false) || req_is_active == Some(false) {
            let users = state.db().list_users()?;
            let is_active_admin = |u: &User| u.is_admin && u.is_active;
            let target_is_admin = users
                .iter()
                .any(|u| u.username == uname && is_active_admin(u));
            let another_remains = users
                .iter()
                .any(|u| u.username != uname && is_active_admin(u));
            if target_is_admin && !another_remains {
                return Err(ApiError::Conflict(
                    "This is the only active administrator; promote another user first".to_string(),
                ));
            }
        }

        let updated_opt = state
            .db()
            .update_existing_user_atomic(uname, |u| {
                // Non-admin self-updates must never succeed if the account was concurrently
                // deactivated or its password was concurrently reset by an admin.
                if !is_admin {
                    if !u.is_active {
                        race_abort_reason = Some("inactive");
                        return Err(StoreError::InvalidKey("account_inactive".to_string()));
                    }
                    if let Some(ref prev_hash) = expected_prev_password_hash {
                        if u.password_hash != *prev_hash {
                            race_abort_reason = Some("password_conflict");
                            return Err(StoreError::InvalidKey(
                                "concurrent_password_change".to_string(),
                            ));
                        }
                    }
                }

                let before = u.clone();

                if let Some(name) = req_name {
                    u.name = name;
                }
                if let Some(email) = req_email {
                    u.email = if email.trim().is_empty() {
                        None
                    } else {
                        Some(email)
                    };
                }
                if let Some(hashed_pw) = new_password_hash {
                    u.password_hash = hashed_pw;
                    password_changed = true;
                }
                if let Some(c12n) = normalized_classification {
                    u.classification = c12n;
                }
                if let Some(roles) = req_roles {
                    u.roles = roles;
                }
                if let Some(admin_flag) = req_is_admin {
                    u.is_admin = admin_flag;
                }
                if let Some(active_flag) = req_is_active {
                    u.is_active = active_flag;
                }
                if let Some(groups) = req_groups {
                    u.groups = groups;
                }
                if let Some(settings) = clamped_settings {
                    u.settings = settings;
                }

                if password_changed || access_was_reduced(&before, u, &markings) {
                    // Clear API keys inside the same IMMEDIATE transaction so pre-existing keys
                    // cannot survive deactivation, password reset, demotion, or clearance downgrade.
                    u.api_keys.clear();
                    revoked_credentials = true;
                    revoked_shares_and_workflows = true;
                }

                Ok(())
            })
            .map_err(|err| match race_abort_reason {
                Some("inactive") => ApiError::Unauthorized("User account is disabled".to_string()),
                Some("password_conflict") => ApiError::Conflict(
                    "Account credentials changed concurrently; please re-authenticate and retry"
                        .to_string(),
                ),
                _ => ApiError::from(err),
            })?;

        let Some(updated_user) = updated_opt else {
            return Err(ApiError::NotFound(format!("User '{uname}' not found")));
        };

        let is_own = caller.user.username == updated_user.username;
        if is_own && password_changed {
            state
                .db()
                .set_password_change_due(&updated_user.username, false)?;
        } else if let (true, false, Some(must_change)) = (is_admin, is_own, req_must_change) {
            state
                .db()
                .set_password_change_due(&updated_user.username, must_change)?;
        }

        if password_changed && updated_user.username == "admin" {
            let file = state.data_dir().join(crate::BOOTSTRAP_PASSWORD_FILE);
            match std::fs::remove_file(&file) {
                Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
                    tracing::warn!("could not delete {}: {err}", file.display());
                }
                _ => {}
            }
        }

        // A user changing their own password from the console keeps the browser session that
        // made the change; every other session and all API keys are still revoked.
        let keep_session = if caller.is_session_cookie
            && caller.user.username == updated_user.username
            && updated_user.is_active
        {
            headers
                .get(COOKIE)
                .and_then(|v| v.to_str().ok())
                .and_then(extract_session_cookie)
        } else {
            None
        };
        if revoked_credentials {
            revoke_what_they_set_up(&state, &updated_user.username, keep_session.as_deref());
        }

        let audit_action = if password_changed {
            "user.password_change"
        } else {
            "user.update"
        };
        let _ = state.db().append_audit_log(
            &caller.user.username,
            audit_action,
            &updated_user.username,
            "success",
            with_changes(json!({
                "is_admin": updated_user.is_admin,
                "is_active": updated_user.is_active,
                "classification": updated_user.classification,
                "sessions_revoked": revoked_credentials,
                "current_session_kept": revoked_credentials && keep_session.is_some(),
                "api_keys_revoked": revoked_credentials,
                "shares_and_workflows_revoked": revoked_shares_and_workflows,
                "must_change_password": state.db().is_password_change_due(&updated_user.username)?,
            }), Some(&existing_snapshot), &updated_user),
        );
        return ok(json!({ "success": true }));
    }

    // --- New user creation (admin only) ---
    if state.db().is_username_deleted(uname)? {
        return Err(ApiError::Conflict(format!(
            "Username '{uname}' was previously deleted and cannot be reused"
        )));
    }

    let password = req
        .password
        .as_deref()
        .filter(|p| !p.is_empty())
        .ok_or_else(|| {
            ApiError::BadRequest("Password is required when creating a new user".to_string())
        })?
        .to_string();
    ensure_password_is_acceptable(&state, &password)?;
    let password_hash = {
        let _argon_permit = state.argon2_semaphore.try_acquire().map_err(|_| {
            ApiError::TooManyRequests(
                "Authentication service is busy; please retry shortly".to_string(),
            )
        })?;
        tokio::task::spawn_blocking(move || hash_password(&password))
            .await
            .map_err(|e| ApiError::Internal(format!("password hashing failed: {e}")))??
    };
    let classification = state.markings().normalize_classification_with_options(
        req.classification
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| state.markings().unrestricted()),
        true,
        true,
    )?;
    let new_is_admin = req.is_admin.unwrap_or(false);
    let roles = req.roles.unwrap_or_else(|| {
        if new_is_admin {
            vec!["administration".to_string()]
        } else {
            vec![
                "submission_create".to_string(),
                "submission_view".to_string(),
            ]
        }
    });
    let settings = clamp_user_settings(req.settings.unwrap_or_else(|| UserSettings {
        classification: classification.clone(),
        ..UserSettings::default()
    }));
    let user = User {
        username: uname.to_string(),
        name: req.name.unwrap_or_else(|| uname.to_string()),
        email: req.email.filter(|s| !s.trim().is_empty()),
        classification,
        roles,
        is_admin: new_is_admin,
        is_active: req.is_active.unwrap_or(true),
        password_hash,
        api_keys: BTreeMap::new(),
        settings,
        groups: req.groups.unwrap_or_else(|| vec!["USERS".to_string()]),
        created: Utc::now(),
        last_login: None,
    };

    // Insert-only so a concurrent create of the same username cannot overwrite the account.
    state.db().create_user(&user)?;
    let must_change = req.must_change_password.unwrap_or(false);
    state
        .db()
        .set_password_change_due(&user.username, must_change)?;
    let _ = state.db().append_audit_log(
        &caller.user.username,
        "user.create",
        &user.username,
        "success",
        json!({
            "is_admin": user.is_admin,
            "is_active": user.is_active,
            "classification": user.classification,
            "sessions_revoked": false,
            "must_change_password": must_change,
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
    let _admin_guard = ADMIN_CHANGE_LOCK.lock().await;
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

/// `DELETE /api/v4/user/{username}/mfa` (AdminUser: recover a locked-out user's MFA enrollment)
pub async fn reset_user_mfa(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(username): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let exists = state.db().get_user(&username)?.is_some();
    if !exists {
        return Err(ApiError::NotFound(format!("User '{username}' not found")));
    }
    let removed = state.db().delete_user_mfa(&username)?;
    let _ = state.db().delete_user_sessions(&username);
    let _ = state.db().revoke_all_user_api_keys(&username);
    let _ = state.db().append_audit_log(
        &admin.username,
        "user.mfa.reset",
        &username,
        "success",
        json!({ "mfa_removed": removed }),
    );
    ok(json!({ "success": true, "mfa_removed": removed }))
}

/// `GET /api/v4/user/settings/{username}`
pub async fn get_user_settings(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(username): Path<String>,
) -> ApiResult<ApiJson<UserSettings>> {
    if !caller.is_effective_admin() && caller.user.username != username {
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
    caller: CallerAuth,
    Path(username): Path<String>,
    Json(settings): Json<UserSettings>,
) -> ApiResult<ApiJson<Value>> {
    if !caller.is_effective_admin() && caller.user.username != username {
        return Err(ApiError::Forbidden(
            "Cannot modify another user's settings".to_string(),
        ));
    }
    let clamped = clamp_user_settings(settings);
    let updated = state
        .db()
        .update_user_settings_atomic(&username, &clamped)?;
    if !updated {
        return Err(ApiError::NotFound(format!(
            "User '{username}' not found or inactive"
        )));
    }
    let _ = state.db().append_audit_log(
        &caller.user.username,
        "user.settings.update",
        &username,
        "success",
        json!({ "default_classification": clamped.classification }),
    );
    ok(json!({ "success": true }))
}
