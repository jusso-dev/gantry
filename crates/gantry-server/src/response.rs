use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use gantry_models::ApiEnvelope;
use serde::Serialize;

/// Wrapper that serializes any `T: Serialize` inside the standard Assemblyline v4
/// JSON envelope (`{ api_response, api_error_message, api_server_version, api_status_code }`).
#[derive(Debug, Clone)]
pub struct ApiJson<T> {
    pub status: StatusCode,
    pub data: T,
}

impl<T: Serialize> ApiJson<T> {
    pub fn ok(data: T) -> Self {
        Self {
            status: StatusCode::OK,
            data,
        }
    }

    pub fn with_status(status: StatusCode, data: T) -> Self {
        Self { status, data }
    }
}

impl<T: Serialize> IntoResponse for ApiJson<T> {
    fn into_response(self) -> Response {
        let envelope = ApiEnvelope::with_status(self.status.as_u16(), self.data, "");
        (self.status, Json(envelope)).into_response()
    }
}

/// Convenience helper returning `Ok(ApiJson::ok(data))`.
pub fn ok<T: Serialize>(data: T) -> Result<ApiJson<T>, crate::error::ApiError> {
    Ok(ApiJson::ok(data))
}
