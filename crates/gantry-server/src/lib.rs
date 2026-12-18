pub mod auth;
pub mod cdr_sandbox;
pub mod config;
pub mod enterprise_auth;
pub mod error;
pub mod icap;
pub mod response;
pub mod routes;
pub mod state;
pub mod static_files;

use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::header::{
    AUTHORIZATION, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, HOST, ORIGIN, REFERRER_POLICY,
    X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{HeaderName, HeaderValue, Method};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::Router;
use tower_http::compression::CompressionLayer;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::normalize_path::NormalizePath;
use tower_http::trace::TraceLayer;

pub use config::ServerConfig;
pub use icap::{serve_icap, serve_icap_with_sandbox, IcapMetrics, IcapStatus};
pub use state::{AppState, IcapRuntimeConfig};

/// Maximum accepted HTTP request body / multipart upload size (100 MiB).
pub const MAX_BODY_SIZE_BYTES: usize = 100 * 1024 * 1024;

/// Check whether an `Origin` header value matches the request's `Host` or the
/// server's explicit `cors_origins` allowlist.
pub(crate) fn is_allowed_origin(
    origin: &str,
    host: Option<&str>,
    allowed_origins: &[String],
) -> bool {
    let trimmed = origin.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return false;
    }
    if allowed_origins
        .iter()
        .any(|o| o.trim().trim_end_matches('/').eq_ignore_ascii_case(trimmed))
    {
        return true;
    }
    if let Some(h) = host.map(str::trim).filter(|s| !s.is_empty()) {
        if trimmed.eq_ignore_ascii_case(&format!("http://{h}"))
            || trimmed.eq_ignore_ascii_case(&format!("https://{h}"))
        {
            return true;
        }
    }
    false
}

/// Security middleware enforcing:
/// 1. CSRF `Origin` validation for cookie-authenticated state-changing requests (`POST`/`PUT`/`PATCH`/`DELETE`).
/// 2. Standard HTTP security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`,
///    `Permissions-Policy`, and `Content-Security-Policy` when not already set by a download route).
async fn security_headers_and_csrf(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let is_mutating = !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);

    // 0. Per-principal / per-peer API rate limiting (Council H3: never key on unauthenticated X-User!)
    let path = req.uri().path();
    let rate_decision = if state.api_rate_limiter.max_rpm() > 0
        && path.starts_with("/api/")
        && !path.starts_with("/api/v4/ws/")
    {
        use sha2::{Digest, Sha256};
        let cred_key = req
            .headers()
            .get_all(COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find_map(auth::extract_session_cookie)
            .map(|tok| {
                format!(
                    "sess:{}",
                    hex::encode(&Sha256::digest(tok.as_bytes())[..12])
                )
            })
            .or_else(|| {
                req.headers()
                    .get(AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .map(|v| format!("auth:{}", hex::encode(&Sha256::digest(v.as_bytes())[..12])))
            })
            .or_else(|| {
                req.headers()
                    .get("x-apikey")
                    .and_then(|v| v.to_str().ok())
                    .map(|v| format!("key:{}", hex::encode(&Sha256::digest(v.as_bytes())[..12])))
            })
            .or_else(|| {
                req.extensions()
                    .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
                    .map(|ci| format!("ip:{}", ci.0.ip()))
            })
            .unwrap_or_else(|| "peer:unauthenticated".to_string());
        let dec = state.api_rate_limiter.check(&cred_key);
        if !dec.allowed {
            let mut resp = error::ApiError::TooManyRequests(format!(
                "API rate limit exceeded ({} req/min); retry after {}s",
                dec.limit, dec.reset_secs
            ))
            .into_response();
            let h = resp.headers_mut();
            if let Ok(v) = HeaderValue::from_str(&dec.limit.to_string()) {
                h.insert(HeaderName::from_static("x-ratelimit-limit"), v);
            }
            h.insert(
                HeaderName::from_static("x-ratelimit-remaining"),
                HeaderValue::from_static("0"),
            );
            if let Ok(v) = HeaderValue::from_str(&dec.reset_secs.to_string()) {
                h.insert(HeaderName::from_static("x-ratelimit-reset"), v.clone());
                h.insert(HeaderName::from_static("retry-after"), v);
            }
            return resp;
        }
        Some(dec)
    } else {
        None
    };

    if is_mutating {
        let has_session_cookie = req
            .headers()
            .get_all(COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|c| auth::extract_session_cookie(c).is_some());
        let has_explicit_token = req.headers().contains_key(AUTHORIZATION)
            || req.headers().contains_key("x-apikey")
            || req.headers().contains_key("x-service-key");

        if has_session_cookie && !has_explicit_token {
            if let Some(origin) = req.headers().get(ORIGIN).and_then(|v| v.to_str().ok()) {
                let host = req.headers().get(HOST).and_then(|v| v.to_str().ok());
                if !is_allowed_origin(origin, host, &state.cors_origins) {
                    return error::ApiError::Forbidden(
                        "Cross-origin state-changing request rejected by CSRF protection"
                            .to_string(),
                    )
                    .into_response();
                }
            }
        }
    }

    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    if let Some(dec) = rate_decision {
        if let Ok(v) = HeaderValue::from_str(&dec.limit.to_string()) {
            headers.insert(HeaderName::from_static("x-ratelimit-limit"), v);
        }
        if let Ok(v) = HeaderValue::from_str(&dec.remaining.to_string()) {
            headers.insert(HeaderName::from_static("x-ratelimit-remaining"), v);
        }
        if let Ok(v) = HeaderValue::from_str(&dec.reset_secs.to_string()) {
            headers.insert(HeaderName::from_static("x-ratelimit-reset"), v);
        }
    }
    headers
        .entry(X_CONTENT_TYPE_OPTIONS)
        .or_insert_with(|| HeaderValue::from_static("nosniff"));
    headers
        .entry(X_FRAME_OPTIONS)
        .or_insert_with(|| HeaderValue::from_static("DENY"));
    headers
        .entry(REFERRER_POLICY)
        .or_insert_with(|| HeaderValue::from_static("no-referrer"));
    headers
        .entry(HeaderName::from_static("permissions-policy"))
        .or_insert_with(|| {
            HeaderValue::from_static("camera=(), microphone=(), geolocation=(), payment=()")
        });
    headers.entry(CONTENT_SECURITY_POLICY).or_insert_with(|| {
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; font-src 'self' data:; img-src 'self' data: blob:; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
        )
    });
    resp
}

/// Build an explicit CORS layer from `GANTRY_CORS_ORIGINS` (defaulting to same-origin only).
fn build_cors_layer(allowed_origins: &[String]) -> CorsLayer {
    let parsed: Vec<HeaderValue> = allowed_origins
        .iter()
        .filter_map(|o| HeaderValue::from_str(o.trim().trim_end_matches('/')).ok())
        .collect();

    if parsed.is_empty() {
        CorsLayer::new()
    } else {
        CorsLayer::new()
            .allow_origin(AllowOrigin::list(parsed))
            .allow_methods([
                Method::GET,
                Method::POST,
                Method::PUT,
                Method::DELETE,
                Method::PATCH,
                Method::OPTIONS,
            ])
            .allow_headers([
                CONTENT_TYPE,
                AUTHORIZATION,
                HeaderName::from_static("x-user"),
                HeaderName::from_static("x-apikey"),
                HeaderName::from_static("x-service-key"),
                HeaderName::from_static("x-xsrf-token"),
                HeaderName::from_static("x-filename"),
                HeaderName::from_static("x-file-name"),
                HeaderName::from_static("x-gantry-policy-json"),
                HeaderName::from_static("idempotency-key"),
                HeaderName::from_static("x-share-passphrase"),
            ])
            .allow_credentials(true)
    }
}

/// Build the complete Axum router with all API routes, WebSockets, embedded React SPA
/// fallback, trailing-slash normalization, explicit CORS, CSRF/security headers, tracing,
/// gzip compression, and 100 MiB limit.
pub fn build_router(state: AppState) -> Router {
    let cors = build_cors_layer(&state.cors_origins);
    let inner = routes::api_router()
        .fallback(static_files::serve_spa)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_headers_and_csrf,
        ))
        .with_state(state)
        .layer(DefaultBodyLimit::max(MAX_BODY_SIZE_BYTES))
        .layer(CompressionLayer::new())
        .layer(cors)
        .layer(TraceLayer::new_for_http());

    // Wrap with `NormalizePath::trim_trailing_slash` outside routing so BOTH
    // `/api/v4/submit/` and `/api/v4/submit` match identically in production and tests.
    Router::new().fallback_service(NormalizePath::trim_trailing_slash(inner))
}
