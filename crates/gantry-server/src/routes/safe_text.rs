//! The text of a file for an assistant.

use axum::extract::{Request, State};
use serde::Deserialize;

use crate::auth::CallerAuth;
use crate::error::{ApiError, ApiResult};
use crate::request::{check_size, OtherBody, Upload};
use crate::response::{ok, ApiJson};
use crate::safe_text::{note_reading, stored_file, text_of, Source, TextOfFile, Wanted};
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
    caller: CallerAuth,
    req: Request,
) -> ApiResult<ApiJson<TextOfFile>> {
    let mut sent = Upload::<TextSettings>::read(req, &state, OtherBody::JsonOrFile).await?;
    let source = match sent.settings.sha256.take() {
        Some(sha256) if sent.files.is_empty() => {
            // Sending a file takes `W`. To get one that is here is another matter.
            if !caller.allows_acl("R") {
                let why = "API key lacks required 'R' ACL to read a stored file";
                return Err(ApiError::Forbidden(why.to_string()));
            }
            stored_file(
                &state,
                &caller.user.classification,
                &sha256,
                sent.name.take(),
            )
            .await?
        }
        Some(_) => {
            let why = "Send either a file or the `sha256` of one that Gantry has, not both.";
            return Err(ApiError::BadRequest(why.to_string()));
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
        must_black_out: false,
    };
    let text = text_of(&state, source, wanted).await?;
    note_reading(&state, &caller.user.username, "text.read", &text)?;
    ok(text)
}
