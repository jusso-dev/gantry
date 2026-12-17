pub mod auth;
pub mod config;
pub mod error;
pub mod icap;
pub mod response;
pub mod routes;
pub mod state;
pub mod static_files;

use axum::extract::DefaultBodyLimit;
use axum::Router;
use tower_http::compression::CompressionLayer;
use tower_http::cors::CorsLayer;
use tower_http::normalize_path::NormalizePath;
use tower_http::trace::TraceLayer;

pub use config::ServerConfig;
pub use icap::{serve_icap, IcapMetrics, IcapStatus};
pub use state::{AppState, IcapRuntimeConfig};

/// Maximum accepted HTTP request body / multipart upload size (100 MiB).
pub const MAX_BODY_SIZE_BYTES: usize = 100 * 1024 * 1024;

/// Build the complete Axum router with all API routes, WebSockets, embedded React SPA
/// fallback, trailing-slash normalization, CORS, tracing, gzip compression, and 100 MiB limit.
pub fn build_router(state: AppState) -> Router {
    let inner = routes::api_router()
        .fallback(static_files::serve_spa)
        .with_state(state)
        .layer(DefaultBodyLimit::max(MAX_BODY_SIZE_BYTES))
        .layer(CompressionLayer::new())
        .layer(CorsLayer::very_permissive())
        .layer(TraceLayer::new_for_http());

    // Wrap with `NormalizePath::trim_trailing_slash` outside routing so BOTH
    // `/api/v4/submit/` and `/api/v4/submit` match identically in production and tests.
    Router::new().fallback_service(NormalizePath::trim_trailing_slash(inner))
}
