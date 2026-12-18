use std::path::{Component, Path, PathBuf};

use axum::body::Body;
use axum::extract::State;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use rust_embed::RustEmbed;

use crate::error::ApiError;
use crate::state::AppState;

/// Embedded compiled React SPA (`frontend/dist`).
#[derive(RustEmbed)]
#[folder = "../../frontend/dist"]
struct FrontendAssets;

/// Serve static SPA assets (from `--static-dir` if configured, otherwise embedded
/// `rust-embed` assets), falling back to `index.html` for React Router deep links.
///
/// Any unknown `/api/...` route returns a structured JSON `404` `ApiEnvelope`
/// rather than `index.html`.
pub async fn serve_spa(State(state): State<AppState>, uri: Uri) -> Response {
    let raw_path = uri.path();

    if raw_path == "/api" || raw_path.starts_with("/api/") {
        return ApiError::NotFound(format!("API endpoint not found: {raw_path}")).into_response();
    }

    let trimmed = raw_path.trim_start_matches('/');
    let rel_path = if trimmed.is_empty() {
        "index.html"
    } else {
        trimmed
    };

    if let Some(ref static_dir) = state.static_dir {
        return serve_from_disk(static_dir, rel_path).await;
    }

    serve_embedded(rel_path)
}

fn serve_embedded(rel_path: &str) -> Response {
    if let Some(asset) = FrontendAssets::get(rel_path) {
        return build_asset_response(rel_path, asset.data.into_owned());
    }

    // If the request targets an explicit hashed asset under `assets/` that doesn't exist,
    // return 404 rather than serving HTML with a JS/CSS URL.
    if rel_path.starts_with("assets/") {
        return (StatusCode::NOT_FOUND, "Static asset not found").into_response();
    }

    // SPA deep-link fallback -> `index.html`
    if let Some(index) = FrontendAssets::get("index.html") {
        return build_asset_response("index.html", index.data.into_owned());
    }

    (
        StatusCode::NOT_FOUND,
        "Gantry frontend bundle not found (index.html missing)",
    )
        .into_response()
}

async fn serve_from_disk(root: &Path, rel_path: &str) -> Response {
    if let (Ok(canon_root), Some(candidate)) = (
        tokio::fs::canonicalize(root).await,
        safe_join(root, rel_path),
    ) {
        if let Ok(canon_cand) = tokio::fs::canonicalize(&candidate).await {
            if canon_cand.starts_with(&canon_root)
                && tokio::fs::metadata(&canon_cand)
                    .await
                    .is_ok_and(|m| m.is_file())
            {
                if let Ok(bytes) = tokio::fs::read(&canon_cand).await {
                    return build_asset_response(rel_path, bytes);
                }
            }
        }
    }

    if rel_path.starts_with("assets/") {
        return (StatusCode::NOT_FOUND, "Static asset not found").into_response();
    }

    let index_path = root.join("index.html");
    match tokio::fs::read(&index_path).await {
        Ok(bytes) => build_asset_response("index.html", bytes),
        Err(_) => (
            StatusCode::NOT_FOUND,
            "Gantry frontend index.html not found in --static-dir",
        )
            .into_response(),
    }
}

fn safe_join(root: &Path, rel: &str) -> Option<PathBuf> {
    let mut out = root.to_path_buf();
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(seg) => out.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(out)
}

fn build_asset_response(path: &str, bytes: Vec<u8>) -> Response {
    let mime = mime_guess::from_path(path).first_or_octet_stream();
    let content_type = if path == "index.html" || mime.essence_str() == "text/html" {
        "text/html; charset=utf-8".to_string()
    } else {
        mime.as_ref().to_string()
    };

    let cache_control = if path == "index.html" {
        "no-cache, no-store, must-revalidate"
    } else if path.starts_with("assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "public, max-age=3600"
    };

    let mut resp = Response::new(Body::from(bytes));
    *resp.status_mut() = StatusCode::OK;
    if let Ok(ct) = HeaderValue::from_str(&content_type) {
        resp.headers_mut().insert(CONTENT_TYPE, ct);
    }
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static(cache_control));
    resp
}
