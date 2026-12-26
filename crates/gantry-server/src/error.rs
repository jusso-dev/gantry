use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use gantry_core::CoreError;
use gantry_markings::MarkingsError;
use gantry_models::ApiEnvelope;
use gantry_store::StoreError;
use thiserror::Error;

/// Unified HTTP/API error type rendered inside the standard Assemblyline v4 `ApiEnvelope`.
#[derive(Debug, Error)]
pub enum ApiError {
    #[error("{0}")]
    BadRequest(String),

    #[error("{0}")]
    Unauthorized(String),

    #[error("{0}")]
    Forbidden(String),

    #[error("{0}")]
    NotFound(String),

    #[error("{0}")]
    Conflict(String),

    #[error("{0}")]
    PayloadTooLarge(String),

    #[error("{0}")]
    UnsupportedMediaType(String),

    #[error("{0}")]
    TooManyRequests(String),

    /// A dependency is down, or the queue is full. The request was not processed and can be sent
    /// again unchanged.
    #[error("{0}")]
    ServiceUnavailable(String),

    /// The work took longer than the caller wanted to wait.
    #[error("{0}")]
    Timeout(String),

    #[error("{0}")]
    Internal(String),
}

impl ApiError {
    pub fn status_code(&self) -> StatusCode {
        match self {
            ApiError::BadRequest(_) => StatusCode::BAD_REQUEST,
            ApiError::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            ApiError::Forbidden(_) => StatusCode::FORBIDDEN,
            ApiError::NotFound(_) => StatusCode::NOT_FOUND,
            ApiError::Conflict(_) => StatusCode::CONFLICT,
            ApiError::PayloadTooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
            ApiError::UnsupportedMediaType(_) => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ApiError::TooManyRequests(_) => StatusCode::TOO_MANY_REQUESTS,
            ApiError::ServiceUnavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            ApiError::Timeout(_) => StatusCode::GATEWAY_TIMEOUT,
            ApiError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

/// Why the body of a request could not be read.
pub(crate) trait BodyError: std::fmt::Display {
    fn status(&self) -> StatusCode;
}

impl BodyError for axum::extract::multipart::MultipartError {
    fn status(&self) -> StatusCode {
        self.status()
    }
}

impl BodyError for axum::extract::rejection::BytesRejection {
    fn status(&self) -> StatusCode {
        self.status()
    }
}

impl ApiError {
    /// `what` could not be read, because it is too large or because the request is malformed.
    pub(crate) fn unreadable(what: &str, err: impl BodyError) -> Self {
        if err.status() == StatusCode::PAYLOAD_TOO_LARGE {
            let most = gantry_services::cdr::largest_file() >> 20;
            let hint = match what {
                "the JSON body" => String::new(),
                _ => format!(". This server takes files of up to {most} MiB"),
            };
            ApiError::PayloadTooLarge(format!("Failed reading {what}: it is too large{hint}"))
        } else {
            ApiError::BadRequest(format!("Failed reading {what}: {err}"))
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = self.status_code();
        let message = self.to_string();
        let client_message = if status == StatusCode::INTERNAL_SERVER_ERROR {
            tracing::error!(status = status.as_u16(), error = %message, "API internal error");
            "Internal server error".to_string()
        } else {
            message
        };
        let envelope = ApiEnvelope::error(status.as_u16(), client_message);
        let mut response = (status, Json(envelope)).into_response();
        if status == StatusCode::SERVICE_UNAVAILABLE {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
        }
        response
    }
}

impl From<StoreError> for ApiError {
    fn from(err: StoreError) -> Self {
        match err {
            StoreError::NotFound(m) => ApiError::NotFound(m),
            StoreError::Conflict(m) => ApiError::Conflict(m),
            StoreError::InvalidQuery(m)
            | StoreError::InvalidIndex(m)
            | StoreError::InvalidKey(m) => ApiError::BadRequest(m),
            other => ApiError::Internal(other.to_string()),
        }
    }
}

impl From<CoreError> for ApiError {
    fn from(err: CoreError) -> Self {
        match err {
            CoreError::ClassificationDenied(m) => ApiError::Forbidden(m),
            CoreError::NotFound(m) => ApiError::NotFound(m),
            CoreError::InvalidInput(m) | CoreError::Workflow(m) => ApiError::BadRequest(m),
            CoreError::FileTooLarge { size, max_size } => ApiError::PayloadTooLarge(format!(
                "File size {size} bytes exceeds maximum allowed {max_size} bytes"
            )),
            CoreError::Markings(e) => ApiError::BadRequest(e.to_string()),
            CoreError::Store(e) => e.into(),
            CoreError::Busy(m) => ApiError::ServiceUnavailable(m),
            CoreError::Timeout => ApiError::Timeout(
                "The scan did not finish in time. Try again, or allow it more time.".to_string(),
            ),
            other => ApiError::Internal(other.to_string()),
        }
    }
}

impl From<MarkingsError> for ApiError {
    fn from(err: MarkingsError) -> Self {
        ApiError::BadRequest(err.to_string())
    }
}

impl From<serde_json::Error> for ApiError {
    fn from(err: serde_json::Error) -> Self {
        ApiError::BadRequest(format!("Invalid JSON payload: {err}"))
    }
}

pub type ApiResult<T> = Result<T, ApiError>;
