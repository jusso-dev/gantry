#![recursion_limit = "256"]

mod audit_detail;
pub mod auth;
pub mod backup;
pub mod cdr_sandbox;
pub mod check_drive;
pub mod check_model;
mod client_ip;
pub mod config;
pub(crate) mod connector_pull;
pub mod connector_scheduler;
pub mod enterprise_auth;
pub mod error;
pub mod health;
pub mod hunt;
pub mod icap;
mod icap_names;
mod icap_text;
pub mod look_back;
pub mod master_key;
mod policies;
mod request;
pub mod response;
pub mod routes;
pub mod safe_text;
mod scanners;
pub mod seccomp;
pub mod smtp_gateway;
pub mod state;
pub mod static_files;
pub mod storage_scan;
pub mod tip_sync;
pub mod tls;
pub mod turns;

use std::time::Duration;

use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::header::{
    AUTHORIZATION, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, HOST, ORIGIN, REFERRER_POLICY,
    X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use gantry_models::ApiEnvelope;
use tower_http::compression::CompressionLayer;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::normalize_path::NormalizePath;
use tower_http::trace::TraceLayer;

pub use client_ip::{ClientIp, TrustedProxies};
pub use config::ServerConfig;
pub use connector_scheduler::spawn_connector_scheduler;
pub use health::{run_healthcheck, HealthSocket};
pub use icap::{
    load_icap_tls_acceptor, serve_icap, serve_icap_with_options, IcapMetrics, IcapOptions,
    IcapStatus, IcapTlsConfig, IcapUploadPolicy,
};
pub use smtp_gateway::{
    serve_smtp_gateway, SmtpGatewayConfig, SmtpGatewayMetrics, SmtpGatewayStatus, SmtpTls,
};
pub use state::{AppState, IcapRuntimeConfig};
pub use tls::{load_http_tls_acceptor, load_smtp_tls_acceptor, RustlsTcpListener, TlsPeerAddr};

/// Has the password that Gantry made for the first administrator, until they choose another.
pub const BOOTSTRAP_PASSWORD_FILE: &str = "bootstrap-admin-password.txt";

/// The largest request with a file: the file, and a little for what is around it.
pub fn upload_limit() -> usize {
    gantry_services::cdr::largest_file() + (1 << 20)
}

/// How long a malware scan before a release may take. Larger files take longer.
pub fn seconds_to_scan(bytes: usize) -> u64 {
    60 + bytes as u64 / (4 << 20)
}

/// How long a request may take. A file is scanned and cleaned before the answer.
pub fn seconds_per_request() -> u64 {
    let largest = gantry_services::cdr::largest_file();
    let seconds_to_clean = 30 + (largest as u64 >> 20);
    60 + seconds_to_scan(largest) + seconds_to_clean
}
/// Default global HTTP request body limit (1 MiB) for non-upload API endpoints.
pub const DEFAULT_API_BODY_LIMIT_BYTES: usize = 1024 * 1024;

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
/// 1. API rate limiting for each client address (see [`client_ip`]).
/// 2. CSRF `Origin` validation for cookie-authenticated or `--no-auth` state-changing requests.
/// 3. Request execution/body timeouts to mitigate slowloris body-drip attacks.
/// 4. Standard HTTP security headers (`X-Content-Type-Options`, `X-Frame-Options`,
///    `Referrer-Policy`, `Permissions-Policy`, and `Content-Security-Policy`).
async fn security_headers_and_csrf(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Response {
    let client = state
        .trusted_proxies
        .client_of(req.extensions(), req.headers());
    if let Some(client) = client {
        req.extensions_mut().insert(client);
    }
    let is_mutating = !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);

    // 0. API rate limiting: derive strictly from the client's address (NEVER trust unverified
    //    Authorization / X-Apikey / Cookie / X-User header values before authentication!).
    let path = req.uri().path().to_string();
    let should_rate_limit = state.api_rate_limiter.max_rpm() > 0
        && ((path.starts_with("/api/") && !path.starts_with("/api/v4/ws/"))
            || path == "/metrics"
            || path == "/readyz");
    let rate_decision = if should_rate_limit {
        let peer_key = client.map_or_else(
            || "peer:unauthenticated".to_string(),
            |client| format!("ip:{}", client.rate_key()),
        );
        let dec = state.api_rate_limiter.check(&peer_key);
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
        // Strict explicit-token check matching actual AuthUser / WorkerAuth schemes so dummy
        // headers (e.g. `Authorization: Basic ...` or standalone `X-Apikey`) can never bypass CSRF.
        let has_bearer_auth = req
            .headers()
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|raw| {
                raw.trim().split_once(' ').is_some_and(|(scheme, tok)| {
                    scheme.eq_ignore_ascii_case("bearer") && !tok.trim().is_empty()
                })
            });
        let has_user_apikey_pair = req
            .headers()
            .get("x-user")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| !s.trim().is_empty())
            && req
                .headers()
                .get("x-apikey")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|s| !s.trim().is_empty());
        let has_service_key_on_worker = path.starts_with("/api/v1/service/")
            && req
                .headers()
                .get("x-service-key")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|s| !s.trim().is_empty());
        let has_explicit_token =
            has_bearer_auth || has_user_apikey_pair || has_service_key_on_worker;

        if (has_session_cookie || state.no_auth) && !has_explicit_token {
            if let Some(origin_hdr) = req.headers().get(ORIGIN) {
                let origin = match origin_hdr.to_str() {
                    Ok(s) => s,
                    Err(_) => {
                        return error::ApiError::Forbidden(
                            "Malformed Origin header rejected by CSRF protection".to_string(),
                        )
                        .into_response();
                    }
                };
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

    // Request / body timeout to mitigate slowloris body-drip attacks (skip WebSockets).
    let timeout_opt = if path.starts_with("/api/v4/ws/") {
        None
    } else if path.starts_with("/api/v4/auth/") || path.starts_with("/api/v4/user/") {
        Some(Duration::from_secs(15))
    } else if path.starts_with("/api/v4/ingest") {
        // The caller says how long the scan may take. The rest is for the upload and the rebuild.
        Some(Duration::from_secs(
            120 + routes::ingest::MAX_INGEST_TIMEOUT_SECS,
        ))
    } else if path.starts_with("/api/") {
        Some(Duration::from_secs(seconds_per_request()))
    } else {
        None
    };

    let mut resp = match timeout_opt {
        Some(budget) => match tokio::time::timeout(budget, next.run(req)).await {
            Ok(r) => r,
            Err(_) => {
                let env = ApiEnvelope::error(
                    StatusCode::REQUEST_TIMEOUT.as_u16(),
                    "Request timed out".to_string(),
                );
                (StatusCode::REQUEST_TIMEOUT, Json(env)).into_response()
            }
        },
        None => next.run(req).await,
    };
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
    if state.cookie_secure {
        headers
            .entry(axum::http::header::STRICT_TRANSPORT_SECURITY)
            .or_insert_with(|| HeaderValue::from_static("max-age=31536000; includeSubDomains"));
    }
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
            "default-src 'self'; script-src 'self'; object-src 'none'; style-src 'self' 'unsafe-inline'; font-src 'self' data:; img-src 'self' data: blob:; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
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
                HeaderName::from_static(auth::BACKGROUND_HEADER),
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
/// gzip compression, and a 1 MiB default body limit (with 100 MiB scoped to upload routes).
pub fn build_router(state: AppState) -> Router {
    let cors = build_cors_layer(&state.cors_origins);
    let inner = routes::api_router()
        .fallback(static_files::serve_spa)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_headers_and_csrf,
        ))
        .with_state(state)
        .layer(DefaultBodyLimit::max(DEFAULT_API_BODY_LIMIT_BYTES))
        .layer(CompressionLayer::new())
        .layer(cors)
        .layer(TraceLayer::new_for_http());

    // Wrap with `NormalizePath::trim_trailing_slash` outside routing so BOTH
    // `/api/v4/submit/` and `/api/v4/submit` match identically in production and tests.
    Router::new().fallback_service(NormalizePath::trim_trailing_slash(inner))
}
