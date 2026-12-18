use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::http::header::{HOST, ORIGIN};
use axum::http::HeaderMap;
use axum::response::Response;
use chrono::Utc;
use gantry_models::{LiveEvent, SubmissionEvent, SubmissionState, User};
use tokio::sync::broadcast::error::RecvError;

use crate::auth::AuthUser;
use crate::error::{ApiError, ApiResult};
use crate::is_allowed_origin;
use crate::state::AppState;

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

/// `GET /api/v4/ws/submission/{sid}`
///
/// Streams real-time `SubmissionEvent` JSON frames for a single submission.
/// If the submission has already finished before the client connects, emits the
/// final `Completed` frame immediately.
pub async fn ws_submission(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    headers: HeaderMap,
    Path(sid): Path<String>,
    ws: WebSocketUpgrade,
) -> ApiResult<Response> {
    validate_ws_origin(&headers, &state)?;
    let sub = state
        .db()
        .get_submission(&sid)?
        .ok_or_else(|| ApiError::NotFound(format!("Submission '{sid}' not found")))?;
    state.ensure_accessible(&user, &sub.classification)?;

    // Subscribe BEFORE checking current completion state so we never miss the
    // completion event in a race window.
    let rx = state.events().subscribe_submission(&sid);
    let current = state.db().get_submission(&sid)?.unwrap_or(sub);

    Ok(
        ws.on_upgrade(move |socket| {
            handle_submission_socket(socket, state, user, sid, current, rx)
        }),
    )
}

async fn handle_submission_socket(
    mut socket: WebSocket,
    state: AppState,
    user: User,
    sid: String,
    initial: gantry_models::Submission,
    mut rx: tokio::sync::broadcast::Receiver<SubmissionEvent>,
) {
    if initial.state != SubmissionState::Submitted {
        if state
            .ensure_accessible(&user, &initial.classification)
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

    loop {
        tokio::select! {
            evt_res = rx.recv() => {
                match evt_res {
                    Ok(evt) => {
                        if let SubmissionEvent::Completed { ref submission, .. } = evt {
                            if state
                                .ensure_accessible(&user, &submission.classification)
                                .is_err()
                            {
                                let _ = socket.send(Message::Close(None)).await;
                                break;
                            }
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
    AuthUser(user): AuthUser,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> ApiResult<Response> {
    validate_ws_origin(&headers, &state)?;
    let rx = state.events().subscribe_live();
    Ok(ws.on_upgrade(move |socket| handle_events_socket(socket, state, user, rx)))
}

async fn handle_events_socket(
    mut socket: WebSocket,
    state: AppState,
    user: User,
    mut rx: tokio::sync::broadcast::Receiver<LiveEvent>,
) {
    // Emit an immediate initial heartbeat frame so the console shows live connectivity right away.
    let initial_hb = LiveEvent::Heartbeat(serde_json::json!({
        "timestamp": Utc::now().to_rfc3339(),
        "uptime_secs": state.engine.uptime_secs(),
        "queue_depth": state.engine.queue_depth(),
        "counts": state.db().system_counts().ok(),
    }));
    if let Ok(text) = serde_json::to_string(&initial_hb) {
        if socket.send(Message::Text(text.into())).await.is_err() {
            return;
        }
    }

    loop {
        tokio::select! {
            evt_res = rx.recv() => {
                match evt_res {
                    Ok(evt) => {
                        if !event_visible_to_user(&state, &user, &evt) {
                            continue;
                        }
                        if let Ok(text) = serde_json::to_string(&evt) {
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

fn event_visible_to_user(state: &AppState, user: &User, evt: &LiveEvent) -> bool {
    match evt {
        LiveEvent::SubmissionCreated(sub) | LiveEvent::SubmissionCompleted(sub) => {
            state.ensure_accessible(user, &sub.classification).is_ok()
        }
        LiveEvent::AlertCreated(alert) | LiveEvent::AlertUpdated(alert) => {
            state.ensure_accessible(user, &alert.classification).is_ok()
        }
        LiveEvent::Heartbeat(_) => true,
    }
}
