//! The text of a file for an assistant.

use axum::extract::{Request, State};
use serde::Deserialize;
use serde_json::json;

use crate::auth::AuthUser;
use crate::error::ApiResult;
use crate::request::{check_size, OtherBody, Upload};
use crate::response::{ok, ApiJson};
use crate::safe_text::{stored_file, text_of, Source, TextOfFile, Wanted};
use crate::state::AppState;

#[derive(Debug, Deserialize)]
struct TextSettings {
    /// A file that Gantry has, instead of one that is sent.
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    policy: Option<String>,
    #[serde(default)]
    highest: Option<String>,
    #[serde(default)]
    offset: usize,
    #[serde(default)]
    limit: Option<usize>,
}

/// `POST /api/v4/text` — What a person sees of a file, without sensitive data, for an assistant.
pub async fn read_text(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    req: Request,
) -> ApiResult<ApiJson<TextOfFile>> {
    let mut sent = Upload::<TextSettings>::read(req, &state, OtherBody::JsonOrFile).await?;
    let source = match sent.settings.sha256.take() {
        Some(sha256) if sent.files.is_empty() => {
            stored_file(&state, &user.classification, &sha256, sent.name.take()).await?
        }
        Some(_) => {
            let why = "Send either a file or the `sha256` of one that Gantry has, not both.";
            return Err(crate::error::ApiError::BadRequest(why.to_string()));
        }
        None => {
            let (settings, file) = sent.one_file()?;
            check_size(&state, &file.bytes)?;
            sent = Upload {
                settings,
                name: None,
                files: Vec::new(),
            };
            Source {
                name: file.name.unwrap_or_else(|| "upload.txt".to_string()),
                bytes: file.bytes,
                marking: None,
            }
        }
    };
    let settings = sent.settings;
    let wanted = Wanted {
        policy: settings.policy,
        highest: settings.highest,
        offset: settings.offset,
        limit: settings.limit,
    };
    let text = text_of(&state, source, wanted).await?;
    let blacked_out: usize = text.redacted.iter().map(|r| r.count).sum();
    let detail =
        json!({ "marking": text.marking, "orders": text.orders.len(), "redacted": blacked_out });
    let _ =
        state
            .db()
            .append_audit_log(&user.username, "text.read", &text.sha256, "success", detail);
    ok(text)
}
