use axum::http::header::CONTENT_DISPOSITION;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use gantry_models::ApiEnvelope;
use gantry_services::{percent_encoded, safe_name, with_plain_letters};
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

/// Have the browser save a response under this name. Programs that do not know the newer form with
/// letters of every language (RFC 6266) get one in plain English letters.
pub fn save_as(headers: &mut HeaderMap, name: &str, fallback: &str) {
    let name = safe_name(name, fallback);
    let plain: String = with_plain_letters(&name)
        .unwrap_or_else(|| name.clone())
        .chars()
        .map(|c| match c {
            '"' | '\\' | '%' => '_',
            ' '..='~' => c,
            _ => '_',
        })
        .collect();
    let mut value = format!("attachment; filename=\"{plain}\"");
    if plain != name {
        value.push_str("; filename*=UTF-8''");
        value.push_str(&percent_encoded(&name));
    }
    if let Ok(value) = HeaderValue::from_str(&value) {
        headers.insert(CONTENT_DISPOSITION, value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_download_keeps_its_name() {
        let header = |name: &str| {
            let mut headers = HeaderMap::new();
            save_as(&mut headers, name, "file.bin");
            headers[CONTENT_DISPOSITION].to_str().unwrap().to_string()
        };
        for (name, expected) in [
            (
                "Annual report (final).docx",
                "attachment; filename=\"Annual report (final).docx\"",
            ),
            (
                "Résumé.docx",
                "attachment; filename=\"Resume.docx\"; filename*=UTF-8''R%C3%A9sum%C3%A9.docx",
            ),
            (
                "漢字 1.txt",
                "attachment; filename=\"__ 1.txt\"; filename*=UTF-8''%E6%BC%A2%E5%AD%97%201.txt",
            ),
            (
                "50% \"off\".txt",
                "attachment; filename=\"50_ off.txt\"; filename*=UTF-8''50%25%20off.txt",
            ),
            ("../../etc/passwd", "attachment; filename=\"passwd\""),
            (
                "a\r\nSet-Cookie: b",
                "attachment; filename=\"aSet-Cookie_ b\"",
            ),
            ("\u{202E}txt.exe", "attachment; filename=\"txt.exe\""),
            ("...", "attachment; filename=\"file.bin\""),
        ] {
            assert_eq!(header(name), expected, "{name}");
        }
    }
}
