use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::http::header::{AUTHORIZATION, COOKIE, HOST, ORIGIN};
use axum::http::HeaderMap;
use axum::response::Response;
use chrono::Utc;
use gantry_models::{LiveEvent, SubmissionEvent, SubmissionState, User};
use serde_json::{json, Value};
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::OwnedSemaphorePermit;

use crate::auth::{acl_allows, extract_session_cookie, CallerAuth};
use crate::error::{ApiError, ApiResult};
use crate::is_allowed_origin;
use crate::state::AppState;

/// Maximum concurrent WebSocket connections allowed per authenticated user (`F-9ace861878`).
const MAX_WS_CONNECTIONS_PER_USER: usize = 16;
/// Periodic credential & clearance revalidation cadence on idle WebSockets (`F-3407eac01a`).
const WS_REVALIDATE_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Clone)]
enum WsCredential {
    NoAuth { fallback_user: Box<User> },
    SessionCookie(String),
    ApiKeyPair { username: String, raw_key: String },
    BearerApiKey(String),
}

struct UserWsGuard {
    username: String,
    _global_permit: OwnedSemaphorePermit,
}

impl Drop for UserWsGuard {
    fn drop(&mut self) {
        let map = user_ws_counts();
        let mut counts = map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = counts.get_mut(&self.username) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                counts.remove(&self.username);
            }
        }
    }
}

fn user_ws_counts() -> &'static Mutex<HashMap<String, usize>> {
    static COUNTS: OnceLock<Mutex<HashMap<String, usize>>> = OnceLock::new();
    COUNTS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn acquire_ws_guard(state: &AppState, username: &str) -> ApiResult<UserWsGuard> {
    let global_permit = state
        .ws_semaphore
        .clone()
        .try_acquire_owned()
        .map_err(|_| {
            ApiError::TooManyRequests(
                "Maximum concurrent WebSocket connections reached".to_string(),
            )
        })?;

    let key = username.to_ascii_lowercase();
    let mut counts = user_ws_counts().lock().unwrap_or_else(|e| e.into_inner());
    let entry = counts.entry(key.clone()).or_insert(0);
    if *entry >= MAX_WS_CONNECTIONS_PER_USER {
        return Err(ApiError::TooManyRequests(format!(
            "Too many concurrent WebSocket connections for user (maximum {MAX_WS_CONNECTIONS_PER_USER})"
        )));
    }
    *entry += 1;

    Ok(UserWsGuard {
        username: key,
        _global_permit: global_permit,
    })
}

fn extract_ws_credential(
    headers: &HeaderMap,
    state: &AppState,
    user: &User,
) -> ApiResult<WsCredential> {
    if state.no_auth {
        return Ok(WsCredential::NoAuth {
            fallback_user: Box::new(user.clone()),
        });
    }

    let x_user = headers
        .get("x-user")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let x_apikey = headers
        .get("x-apikey")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let (Some(u), Some(k)) = (x_user, x_apikey) {
        return Ok(WsCredential::ApiKeyPair {
            username: u.to_string(),
            raw_key: k.to_string(),
        });
    }

    if let Some(auth_val) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        let trimmed = auth_val.trim();
        if let Some((scheme, rest)) = trimmed.split_once(' ') {
            if scheme.eq_ignore_ascii_case("bearer") {
                let token = rest.trim();
                if !token.is_empty() {
                    return Ok(WsCredential::BearerApiKey(token.to_string()));
                }
            }
        }
    }

    for cookie_val in headers.get_all(COOKIE) {
        if let Ok(raw) = cookie_val.to_str() {
            if let Some(token) = extract_session_cookie(raw) {
                return Ok(WsCredential::SessionCookie(token));
            }
        }
    }

    Err(ApiError::Unauthorized(
        "Unable to bind WebSocket credential for session revalidation".to_string(),
    ))
}

/// Revalidate the WebSocket's underlying session/API key and reload the live `User`
/// (`is_active`, live `classification`, and effective admin flag) (`F-3407eac01a`).
fn revalidate_ws_user(state: &AppState, cred: &WsCredential) -> Option<(User, bool)> {
    match cred {
        WsCredential::NoAuth { fallback_user } => {
            let live = state
                .db()
                .get_user("admin")
                .ok()
                .flatten()
                .unwrap_or_else(|| (**fallback_user).clone());
            Some((live, true))
        }
        WsCredential::SessionCookie(token) => {
            let session = state
                .db()
                .get_active_session(token, state.session_idle_secs, false)
                .ok()
                .flatten()?;
            let user = state.db().get_user(&session.username).ok().flatten()?;
            if !user.is_active || session.password_change_due {
                return None;
            }
            let is_admin = user.is_admin;
            Some((user, is_admin))
        }
        WsCredential::ApiKeyPair { username, raw_key } => {
            let (user, rec) = state
                .db()
                .find_user_by_username_and_api_key(username, raw_key)
                .ok()
                .flatten()?;
            if !user.is_active || !acl_allows(&rec.acl, "R") {
                return None;
            }
            let is_admin = user.is_admin && acl_allows(&rec.acl, "E");
            Some((user, is_admin))
        }
        WsCredential::BearerApiKey(token) => {
            let (user, rec) = state.db().find_user_by_api_key(token).ok().flatten()?;
            if !user.is_active || !acl_allows(&rec.acl, "R") {
                return None;
            }
            let is_admin = user.is_admin && acl_allows(&rec.acl, "E");
            Some((user, is_admin))
        }
    }
}

fn validate_ws_origin(headers: &HeaderMap, state: &AppState) -> ApiResult<()> {
    if let Some(origin) = headers.get(ORIGIN).and_then(|v| v.to_str().ok()) {
        let host = headers.get(HOST).and_then(|v| v.to_str().ok());
        if !is_allowed_origin(origin, host, &state.cors_origins) {
            return Err(ApiError::Forbidden(
                "Cross-origin WebSocket connection rejected".to_string(),
            ));
        }
    }
    Ok(())
}

/// Check per-frame clearance on `SubmissionEvent` before forwarding (`X-5cfff5c2da`).
fn submission_event_visible_to_user(state: &AppState, user: &User, evt: &SubmissionEvent) -> bool {
    let check_service_default = |service_name: &str| -> bool {
        if !state.markings().enforce() {
            return true;
        }
        match state.engine.registry().get_spec(service_name) {
            Ok(Some(spec)) => state
                .ensure_accessible(user, &spec.default_result_classification)
                .is_ok(),
            _ => true,
        }
    };

    match evt {
        SubmissionEvent::Start { sid } => match state.db().get_submission(sid) {
            Ok(Some(sub)) => state.ensure_accessible(user, &sub.classification).is_ok(),
            Ok(None) => true,
            Err(_) => false,
        },
        SubmissionEvent::Result {
            sha256,
            service,
            key,
            ..
        } => {
            if let Ok(Some(res)) = state.db().get_result(key) {
                if state.ensure_accessible(user, &res.classification).is_err() {
                    return false;
                }
            } else if !check_service_default(service) {
                return false;
            }
            if let Ok(Some(fi)) = state.db().get_file(sha256) {
                if state.ensure_accessible(user, &fi.classification).is_err() {
                    return false;
                }
            }
            true
        }
        SubmissionEvent::Error {
            sha256,
            service,
            key,
            ..
        } => {
            if let Ok(Some(err)) = state.db().get_error(key) {
                if state.ensure_accessible(user, &err.classification).is_err() {
                    return false;
                }
            } else if !check_service_default(service) {
                return false;
            }
            if let Ok(Some(fi)) = state.db().get_file(sha256) {
                if state.ensure_accessible(user, &fi.classification).is_err() {
                    return false;
                }
            }
            true
        }
        SubmissionEvent::FileExtracted {
            parent_sha256,
            sha256,
            service,
            ..
        } => {
            if !check_service_default(service) {
                return false;
            }
            if let Ok(Some(fi)) = state.db().get_file(sha256) {
                if state.ensure_accessible(user, &fi.classification).is_err() {
                    return false;
                }
            }
            if let Ok(Some(parent)) = state.db().get_file(parent_sha256) {
                if state
                    .ensure_accessible(user, &parent.classification)
                    .is_err()
                {
                    return false;
                }
            }
            true
        }
        SubmissionEvent::Completed { submission, .. } => state
            .ensure_accessible(user, &submission.classification)
            .is_ok(),
    }
}

/// `GET /api/v4/ws/submission/{sid}`
///
/// Streams real-time `SubmissionEvent` JSON frames for a single submission.
/// If the submission has already finished before the client connects, emits the
/// final `Completed` frame immediately.
pub async fn ws_submission(
    State(state): State<AppState>,
    caller: CallerAuth,
    headers: HeaderMap,
    Path(sid): Path<String>,
    ws: WebSocketUpgrade,
) -> ApiResult<Response> {
    validate_ws_origin(&headers, &state)?;
    let user = caller.user;
    let cred = extract_ws_credential(&headers, &state, &user)?;

    let sub = state
        .db()
        .get_submission(&sid)?
        .ok_or_else(|| ApiError::NotFound(format!("Submission '{sid}' not found")))?;
    state.ensure_accessible_or_not_found(
        &user,
        &sub.classification,
        &format!("Submission '{sid}'"),
    )?;

    let guard = acquire_ws_guard(&state, &user.username)?;

    // Subscribe BEFORE checking current completion state so we never miss the
    // completion event in a race window.
    let rx = state.events().subscribe_submission(&sid);
    let current = state.db().get_submission(&sid)?.unwrap_or(sub);

    Ok(ws.on_upgrade(move |socket| {
        handle_submission_socket(socket, state, cred, guard, sid, current, rx)
    }))
}

async fn handle_submission_socket(
    mut socket: WebSocket,
    state: AppState,
    cred: WsCredential,
    _guard: UserWsGuard,
    sid: String,
    initial: gantry_models::Submission,
    mut rx: tokio::sync::broadcast::Receiver<SubmissionEvent>,
) {
    let Some((live_user, _)) = revalidate_ws_user(&state, &cred) else {
        let _ = socket.send(Message::Close(None)).await;
        return;
    };

    if initial.state != SubmissionState::Submitted {
        if state
            .ensure_accessible(&live_user, &initial.classification)
            .is_ok()
        {
            let evt = SubmissionEvent::Completed {
                sid,
                submission: Box::new(initial),
            };
            if let Ok(text) = serde_json::to_string(&evt) {
                let _ = socket.send(Message::Text(text.into())).await;
            }
        }
        let _ = socket.send(Message::Close(None)).await;
        return;
    }

    // Send an initial start snapshot so the UI knows the stream is attached.
    let start_evt = SubmissionEvent::Start { sid: sid.clone() };
    if let Ok(text) = serde_json::to_string(&start_evt) {
        if socket.send(Message::Text(text.into())).await.is_err() {
            return;
        }
    }

    let mut revalidate_tick = tokio::time::interval(WS_REVALIDATE_INTERVAL);
    revalidate_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Consume the immediate first tick.
    revalidate_tick.tick().await;

    loop {
        tokio::select! {
            _ = revalidate_tick.tick() => {
                let Some((live_user, _)) = revalidate_ws_user(&state, &cred) else {
                    let _ = socket.send(Message::Close(None)).await;
                    break;
                };
                if let Ok(Some(sub)) = state.db().get_submission(&sid) {
                    if state.ensure_accessible(&live_user, &sub.classification).is_err() {
                        let _ = socket.send(Message::Close(None)).await;
                        break;
                    }
                }
            }
            evt_res = rx.recv() => {
                match evt_res {
                    Ok(evt) => {
                        let Some((live_user, _)) = revalidate_ws_user(&state, &cred) else {
                            let _ = socket.send(Message::Close(None)).await;
                            break;
                        };
                        if let SubmissionEvent::Completed { ref submission, .. } = evt {
                            if state
                                .ensure_accessible(&live_user, &submission.classification)
                                .is_err()
                            {
                                let _ = socket.send(Message::Close(None)).await;
                                break;
                            }
                        } else if !submission_event_visible_to_user(&state, &live_user, &evt) {
                            continue;
                        }
                        let is_completed = matches!(evt, SubmissionEvent::Completed { .. });
                        if let Ok(text) = serde_json::to_string(&evt) {
                            if socket.send(Message::Text(text.into())).await.is_err() {
                                break;
                            }
                        }
                        if is_completed {
                            let _ = socket.send(Message::Close(None)).await;
                            break;
                        }
                    }
                    Err(RecvError::Lagged(_)) => continue,
                    Err(RecvError::Closed) => break,
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Ping(payload))) => {
                        if socket.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    Some(Ok(_)) => {}
                }
            }
        }
    }
}

/// `GET /api/v4/ws/events`
///
/// Global live event stream for dashboard, submissions, alerts, and heartbeats.
pub async fn ws_events(
    State(state): State<AppState>,
    caller: CallerAuth,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> ApiResult<Response> {
    validate_ws_origin(&headers, &state)?;
    let cred = extract_ws_credential(&headers, &state, &caller.user)?;
    let guard = acquire_ws_guard(&state, &caller.user.username)?;
    let rx = state.events().subscribe_live();
    Ok(ws.on_upgrade(move |socket| handle_events_socket(socket, state, cred, guard, rx)))
}

async fn handle_events_socket(
    mut socket: WebSocket,
    state: AppState,
    cred: WsCredential,
    _guard: UserWsGuard,
    mut rx: tokio::sync::broadcast::Receiver<LiveEvent>,
) {
    let Some((live_user, is_admin)) = revalidate_ws_user(&state, &cred) else {
        let _ = socket.send(Message::Close(None)).await;
        return;
    };

    // Emit an immediate initial heartbeat frame scoped to caller privileges & clearance (`F-58bee7bebd`).
    let initial_hb = if is_admin {
        LiveEvent::Heartbeat(json!({
            "timestamp": Utc::now().to_rfc3339(),
            "uptime_secs": state.engine.uptime_secs(),
            "queue_depth": state.engine.queue_depth(),
            "counts": state.db().system_counts().ok(),
        }))
    } else {
        let scoped_counts = state
            .db()
            .system_counts_for_clearance(&live_user.classification, state.markings())
            .ok()
            .map(|mut c| {
                c.users = 0;
                c.sessions = 0;
                c
            });
        LiveEvent::Heartbeat(json!({
            "timestamp": Utc::now().to_rfc3339(),
            "uptime_secs": state.engine.uptime_secs(),
            "counts": scoped_counts,
        }))
    };
    if let Ok(text) = serde_json::to_string(&initial_hb) {
        if socket.send(Message::Text(text.into())).await.is_err() {
            return;
        }
    }

    let mut revalidate_tick = tokio::time::interval(WS_REVALIDATE_INTERVAL);
    revalidate_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    revalidate_tick.tick().await;

    loop {
        tokio::select! {
            _ = revalidate_tick.tick() => {
                if revalidate_ws_user(&state, &cred).is_none() {
                    let _ = socket.send(Message::Close(None)).await;
                    break;
                }
            }
            evt_res = rx.recv() => {
                match evt_res {
                    Ok(evt) => {
                        let Some((live_user, live_is_admin)) = revalidate_ws_user(&state, &cred) else {
                            let _ = socket.send(Message::Close(None)).await;
                            break;
                        };
                        let Some(filtered_evt) = filter_live_event_for_user(&state, &live_user, live_is_admin, evt) else {
                            continue;
                        };
                        if let Ok(text) = serde_json::to_string(&filtered_evt) {
                            if socket.send(Message::Text(text.into())).await.is_err() {
                                break;
                            }
                        }
                    }
                    Err(RecvError::Lagged(_)) => continue,
                    Err(RecvError::Closed) => break,
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Ping(payload))) => {
                        if socket.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    Some(Ok(_)) => {}
                }
            }
        }
    }
}

/// Filter every `LiveEvent` by the reloaded user's live clearance and strip admin-only
/// telemetry from heartbeat frames for non-admin callers (`F-3407eac01a`, `F-58bee7bebd`, `X-5cfff5c2da`).
fn filter_live_event_for_user(
    state: &AppState,
    user: &User,
    is_admin: bool,
    evt: LiveEvent,
) -> Option<LiveEvent> {
    match evt {
        LiveEvent::SubmissionCreated(sub) => {
            if state.ensure_accessible(user, &sub.classification).is_ok() {
                Some(LiveEvent::SubmissionCreated(sub))
            } else {
                None
            }
        }
        LiveEvent::SubmissionCompleted(sub) => {
            if state.ensure_accessible(user, &sub.classification).is_ok() {
                Some(LiveEvent::SubmissionCompleted(sub))
            } else {
                None
            }
        }
        LiveEvent::AlertCreated(alert) => {
            if state.ensure_accessible(user, &alert.classification).is_ok() {
                Some(LiveEvent::AlertCreated(alert))
            } else {
                None
            }
        }
        LiveEvent::AlertUpdated(alert) => {
            if state.ensure_accessible(user, &alert.classification).is_ok() {
                Some(LiveEvent::AlertUpdated(alert))
            } else {
                None
            }
        }
        LiveEvent::Heartbeat(payload) => {
            if is_admin {
                Some(LiveEvent::Heartbeat(payload))
            } else {
                // Strip global admin-only telemetry fields (`queue_depth`, `counts`, etc.) for non-admins.
                let sanitized = match payload {
                    Value::Object(map) => {
                        let mut out = serde_json::Map::new();
                        if let Some(ts) = map.get("timestamp") {
                            out.insert("timestamp".to_string(), ts.clone());
                        }
                        if let Some(up) = map.get("uptime_secs") {
                            out.insert("uptime_secs".to_string(), up.clone());
                        }
                        Value::Object(out)
                    }
                    other => other,
                };
                Some(LiveEvent::Heartbeat(sanitized))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use gantry_core::{EngineConfig, GantryEngine};
    use gantry_store::Storage;
    use serde_json::json;

    use super::*;

    #[test]
    fn an_open_connection_ends_when_its_session_may_do_nothing_else() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path(), Default::default()).unwrap();
        let state = AppState::new(
            GantryEngine::new(storage, EngineConfig::default()),
            false,
            None,
            500,
        );
        let user: User = serde_json::from_value(json!({
            "username": "jo", "name": "Jo", "classification": "TLP:CLEAR", "roles": ["user"],
            "is_admin": false, "is_active": true, "password_hash": "x",
            "created": chrono::Utc::now(), "settings": {},
        }))
        .unwrap();
        state.db().put_user(&user).unwrap();
        let session = state.db().create_session("jo", 3600).unwrap();
        let credential = WsCredential::SessionCookie(session.token.clone());
        assert!(revalidate_ws_user(&state, &credential).is_some());

        state.db().set_password_change_due("jo", true).unwrap();
        assert!(revalidate_ws_user(&state, &credential).is_none());
        state.db().set_password_change_due("jo", false).unwrap();
        assert!(revalidate_ws_user(&state, &credential).is_some());

        state.db().delete_session(&session.token).unwrap();
        assert!(revalidate_ws_user(&state, &credential).is_none());
    }
}
