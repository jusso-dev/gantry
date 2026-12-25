use axum::body::{to_bytes, Body};
use axum::http::{header, Request};
use axum::Router;
use gantry_core::{EngineConfig, GantryEngine};
use gantry_models::User;
use gantry_server::{build_router, AppState};
use gantry_store::Storage;
use serde_json::{json, Value};
use tower::ServiceExt;

/// Gantry with an empty data directory. Requests go straight to the router.
pub struct Server {
    pub app: Router,
    #[allow(dead_code)]
    pub state: AppState,
    pub engine: GantryEngine,
    _dir: tempfile::TempDir,
}

impl Server {
    pub fn new() -> Self {
        Self::with_policy(false)
    }

    /// With or without `GANTRY_REQUIRE_MFA`.
    pub fn with_policy(require_mfa: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path(), Default::default()).unwrap();
        let engine = GantryEngine::new(storage, EngineConfig::default());
        engine.bootstrap().unwrap();
        let state =
            AppState::new(engine.clone(), false, None, 500).with_runtime_flags(false, false);
        let state = state.with_defence_auth_policy(require_mfa, false);
        Self {
            app: build_router(state.clone()),
            state,
            engine,
            _dir: dir,
        }
    }

    /// Add somebody, and return their session cookie.
    pub fn person(&self, name: &str, is_admin: bool) -> String {
        let clearance = if is_admin { "TLP:RED" } else { "TLP:CLEAR" };
        let user: User = serde_json::from_value(json!({
            "username": name, "name": name, "classification": clearance, "roles": ["user"],
            "is_admin": is_admin, "is_active": true, "password_hash": "CANARY-password-hash",
            "email": format!("{name}@example.test"), "created": chrono::Utc::now(),
            "settings": { "classification": clearance },
        }))
        .unwrap();
        self.engine.db().put_user(&user).unwrap();
        let session = self.engine.db().create_session(name, 3600).unwrap();
        format!("gantry_session={}", session.token)
    }

    pub async fn call(&self, who: &str, method: &str, path: &str, body: &Value) -> (u16, String) {
        let request = Request::builder()
            .method(method.to_uppercase().as_str())
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::COOKIE, who)
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status().as_u16();
        let body = to_bytes(response.into_body(), 32 << 20).await.unwrap();
        (status, String::from_utf8_lossy(&body).into_owned())
    }
}
