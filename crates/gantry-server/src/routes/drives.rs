//! Import from a drive: the console reads a USB drive, sends each file as a transfer, and writes what
//! was released to another drive. This keeps the record of it, and signs the list of what was copied.

use axum::extract::{Path, State};
use chrono::Utc;
use gantry_core::drive_list::{self, AboutImport, ListedFile, SignedList, LISTS};
use gantry_models::{DriveCounts, DriveFile, DriveFileState, DriveImport, QuarantineStatus};
use gantry_services::safe_name;
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::auth::CallerAuth;
use crate::error::{ApiError, ApiResult};
use crate::policies;
use crate::request::{Json, Query};
use crate::response::{ok, ApiJson};
use crate::routes::transfers::{authorise_release_blob, caller_can_approve, caller_can_audit};
use crate::state::AppState;

/// Files in one request, and in one import.
const MOST_AT_ONCE: usize = 500;
const MOST_FILES: usize = 50_000;
const MOST_IMPORTS: usize = 200;
/// In a request that names all files of an import.
pub const MOST_BYTES: usize = 64 << 20;
const LONGEST_TEXT: usize = 500;
const LONGEST_PATH: usize = 1_000;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewImport {
    pub label: String,
    pub reason: String,
    pub policy: String,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub source_domain: Option<String>,
    #[serde(default)]
    pub target_domain: Option<String>,
    #[serde(default)]
    pub classification: Option<String>,
    #[serde(default)]
    pub target_classification: Option<String>,
}

/// An import with what became of its files.
#[derive(Debug, Serialize)]
pub struct ImportInShort {
    #[serde(flatten)]
    pub import: DriveImport,
    pub counts: DriveCounts,
}

#[derive(Debug, Serialize)]
pub struct WholeImport {
    #[serde(flatten)]
    pub short: ImportInShort,
    pub files: Vec<DriveFile>,
}

fn text(name: &str, value: &str) -> ApiResult<String> {
    let value = value.trim();
    if value.is_empty() {
        return Err(ApiError::BadRequest(format!("`{name}` must not be empty")));
    }
    if value.chars().count() > LONGEST_TEXT || value.contains(char::is_control) {
        return Err(ApiError::BadRequest(format!(
            "`{name}` must be one line of up to {LONGEST_TEXT} characters"
        )));
    }
    Ok(value.to_string())
}

/// `POST /api/v4/drive`: somebody brings a drive.
pub async fn start_import(
    State(state): State<AppState>,
    caller: CallerAuth,
    Json(new): Json<NewImport>,
) -> ApiResult<ApiJson<ImportInShort>> {
    let policy = policies::directional_policy(state.db(), &new.policy.trim().to_ascii_lowercase())?;
    let profile = new.profile.as_deref().map(str::trim).unwrap_or_default();
    let profile = match profile {
        "" => "default".to_string(),
        name => name.to_ascii_lowercase(),
    };
    let profile = policies::gatekeeper_profile(state.db(), &profile)?;
    let classification =
        state.declared_classification(&caller.user, new.classification.as_deref())?;
    let target = new.target_classification.as_deref().map(str::trim);
    let target_classification = match target.filter(|marking| !marking.is_empty()) {
        Some(marking) => state.normalize_and_check_classification(&caller.user, Some(marking))?,
        None => classification.clone(),
    };
    let domain = |name: &str, given: &Option<String>, usual: &str| match given.as_deref() {
        Some(given) if !given.trim().is_empty() => text(name, given),
        _ => Ok(usual.to_string()),
    };
    let import = DriveImport {
        id: format!("di-{}", &Uuid::new_v4().simple().to_string()[..16]),
        label: text("label", &new.label)?,
        reason: text("reason", &new.reason)?,
        username: caller.user.username.clone(),
        source_domain: domain("source_domain", &new.source_domain, &policy.source_domain)?,
        target_domain: domain("target_domain", &new.target_domain, &policy.target_domain)?,
        policy_name: policy.name,
        profile_name: profile.name,
        classification,
        target_classification,
        started_at: Utc::now(),
        copied_at: None,
    };
    state.db().append_audit_log(
        &import.username,
        "drive.start",
        &import.id,
        "success",
        serde_json::to_value(&import)?,
    )?;
    state.db().add_drive_import(&import)?;
    ok(ImportInShort {
        import,
        counts: DriveCounts::default(),
    })
}

/// The import, if the caller may see it: their own, or any for those who review and audit transfers.
fn import_of(state: &AppState, caller: &CallerAuth, id: &str) -> ApiResult<DriveImport> {
    let missing = || ApiError::NotFound(format!("Import '{}' not found", id.trim()));
    let import = state
        .db()
        .get_drive_import(id.trim())?
        .ok_or_else(missing)?;
    match can_see(state, caller, &import) {
        true => Ok(import),
        false => Err(missing()),
    }
}

fn can_see(state: &AppState, caller: &CallerAuth, import: &DriveImport) -> bool {
    let is_cleared = [&import.classification, &import.target_classification]
        .iter()
        .all(|marking| state.ensure_accessible(&caller.user, marking).is_ok());
    is_cleared && (caller_can_approve(caller) || caller_can_audit(caller) || is_own(caller, import))
}

fn is_own(caller: &CallerAuth, import: &DriveImport) -> bool {
    import.username.eq_ignore_ascii_case(&caller.user.username)
}

/// Only whoever brought the drive adds to the record of it.
fn own_import(state: &AppState, caller: &CallerAuth, id: &str) -> ApiResult<DriveImport> {
    let import = import_of(state, caller, id)?;
    match is_own(caller, &import) {
        true => Ok(import),
        false => Err(ApiError::Forbidden(format!(
            "Only {} can go on with this import",
            import.username
        ))),
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoSettings {}

/// `GET /api/v4/drive`: the newest imports.
pub async fn list_imports(
    State(state): State<AppState>,
    caller: CallerAuth,
    Query(NoSettings {}): Query<NoSettings>,
) -> ApiResult<ApiJson<Vec<ImportInShort>>> {
    let sees_all = caller_can_approve(&caller) || caller_can_audit(&caller);
    let username = (!sees_all).then_some(caller.user.username.as_str());
    let imports = state.db().drive_imports(username, MOST_IMPORTS)?;
    let imports = imports
        .into_iter()
        .filter(|(import, _)| can_see(&state, &caller, import))
        .map(|(import, counts)| ImportInShort { import, counts });
    ok(imports.collect())
}

/// `GET /api/v4/drive/{id}`: an import with all its files.
pub async fn get_import(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<WholeImport>> {
    let import = import_of(&state, &caller, &id)?;
    ok(whole(&state, import)?)
}

fn whole(state: &AppState, import: DriveImport) -> ApiResult<WholeImport> {
    let files = state.db().drive_files(&import.id)?;
    let mut counts = DriveCounts::default();
    for file in &files {
        counts.add(file.state, file.copied_at.is_some(), 1);
    }
    Ok(WholeImport {
        short: ImportInShort { import, counts },
        files,
    })
}

/// `GET /api/v4/drive/public-key`: the key that a computer needs to check a drive.
pub async fn public_key(
    State(state): State<AppState>,
    _caller: CallerAuth,
) -> ApiResult<ApiJson<serde_json::Value>> {
    let key = &state.signing_key;
    ok(json!({ "key_id": key.key_id(), "public_key_pem": key.public_key_pem() }))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeenFiles {
    pub files: Vec<SeenFile>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeenFile {
    /// Where it is on the drive, with `/` between folders.
    pub path: String,
    pub size: u64,
    #[serde(default)]
    pub transfer_id: Option<String>,
    /// Without a transfer: why it was left out, or could not be checked.
    #[serde(default)]
    pub why: String,
    /// Whether it was left out on purpose. If not, somebody still has to check it.
    #[serde(default)]
    pub is_left_out: bool,
}

/// `POST /api/v4/drive/{id}/files`: note files that are on the drive, with the transfers that check
/// them, or why there is none.
pub async fn note_files(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(id): Path<String>,
    Json(seen): Json<SeenFiles>,
) -> ApiResult<ApiJson<Vec<DriveFile>>> {
    let import = own_import(&state, &caller, &id)?;
    if seen.files.len() > MOST_AT_ONCE {
        return Err(ApiError::BadRequest(format!(
            "Send up to {MOST_AT_ONCE} files at a time"
        )));
    }
    let known = state.db().count_drive_files(&import.id)?;
    if known + seen.files.len() > MOST_FILES {
        return Err(ApiError::BadRequest(format!(
            "An import has up to {MOST_FILES} files. Start another one for the rest"
        )));
    }
    let mut noted = Vec::new();
    for file in seen.files {
        noted.push(note_file(&state, &caller, &import, file)?);
    }
    ok(noted)
}

fn note_file(
    state: &AppState,
    caller: &CallerAuth,
    import: &DriveImport,
    file: SeenFile,
) -> ApiResult<DriveFile> {
    let path: String = file.path.chars().take(LONGEST_PATH + 1).collect();
    if path.is_empty() || path.chars().count() > LONGEST_PATH {
        return Err(ApiError::BadRequest(format!(
            "`path` must have 1 to {LONGEST_PATH} characters"
        )));
    }
    let transfer = match file.transfer_id.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(id) => {
            let transfer = state.db().get_quarantine_item(id)?;
            let of_caller = |sender: &str| sender.eq_ignore_ascii_case(&caller.user.username);
            let transfer = transfer.filter(|item| of_caller(&item.submitter));
            let missing = || ApiError::NotFound(format!("Transfer '{id}' not found"));
            let transfer = transfer.ok_or_else(missing)?;
            if transfer.policy_name != import.policy_name {
                return Err(ApiError::BadRequest(format!(
                    "Transfer '{id}' does not follow the policy '{}' of this import",
                    import.policy_name
                )));
            }
            Some(transfer)
        }
    };
    let why: String = file.why.trim().chars().take(LONGEST_TEXT).collect();
    if transfer.is_none() && why.is_empty() {
        return Err(ApiError::BadRequest(format!(
            "'{path}' needs a `transfer_id`, or `why` it has none"
        )));
    }
    let state_of = |status: QuarantineStatus| match status {
        QuarantineStatus::ApprovedReleased => DriveFileState::Released,
        QuarantineStatus::PendingReview => DriveFileState::Held,
        QuarantineStatus::Rejected | QuarantineStatus::Remediated => DriveFileState::Rejected,
        QuarantineStatus::Expired => DriveFileState::Gone,
    };
    let mut noted = DriveFile {
        copy_to: transfer
            .as_ref()
            .map(|transfer| place_for(&path, transfer.released_filename())),
        state: match &transfer {
            Some(transfer) => state_of(transfer.status),
            None if file.is_left_out => DriveFileState::LeftOut,
            None => DriveFileState::NotChecked,
        },
        transfer_id: transfer.map(|transfer| transfer.id),
        path,
        size: file.size,
        why,
        copied_at: None,
        copied_sha256: None,
    };
    noted.copy_to = state.db().put_drive_file(&import.id, &noted)?;
    Ok(noted)
}

/// Where the cleaned copy of the file at `path` goes, with names that every computer accepts.
fn place_for(path: &str, name: &str) -> String {
    let folders = path.rsplit_once('/').map_or("", |(folders, _)| folders);
    let folders = folders.split(['/', '\\']);
    let folders = folders.filter(|part| !part.is_empty() && !part.chars().all(|c| c == '.'));
    let mut parts: Vec<String> = folders.map(|part| safe_name(part, "folder")).collect();
    parts.push(safe_name(name, "file"));
    // This folder is for the signed lists.
    if parts[0].eq_ignore_ascii_case(LISTS) {
        parts[0].push_str(" (2)");
    }
    parts.join("/")
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CopiedFiles {
    pub files: Vec<CopiedFile>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CopiedFile {
    /// Where it was on the drive that somebody brought.
    pub path: String,
    /// Of the copy, as it was read back from the other drive.
    pub sha256: String,
}

/// `POST /api/v4/drive/{id}/list`: say which copies are on the other drive now, and get the signed list
/// for it. A copy has to be the file that was released.
pub async fn sign_list(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(id): Path<String>,
    Json(copied): Json<CopiedFiles>,
) -> ApiResult<ApiJson<SignedList>> {
    let import = own_import(&state, &caller, &id)?;
    if copied.files.is_empty() {
        return Err(ApiError::BadRequest("There is nothing to list".to_string()));
    }
    let known = state.db().drive_files(&import.id)?;
    let known: std::collections::HashMap<&str, &DriveFile> = known
        .iter()
        .map(|file| (file.path.as_str(), file))
        .collect();
    let (mut listed, mut copies) = (Vec::new(), Vec::new());
    for copy in &copied.files {
        let path = &copy.path;
        let missing = || ApiError::NotFound(format!("'{path}' is not a file of this import"));
        let file = known.get(path.as_str()).ok_or_else(missing)?;
        let (Some(id), Some(place)) = (&file.transfer_id, &file.copy_to) else {
            return Err(ApiError::Forbidden(format!("'{path}' was not released")));
        };
        let item = state.db().get_quarantine_item(id)?.ok_or_else(missing)?;
        if item.status != QuarantineStatus::ApprovedReleased {
            return Err(ApiError::Forbidden(format!("'{path}' was not released")));
        }
        let released = authorise_release_blob(&state, &item)?;
        if !released.eq_ignore_ascii_case(copy.sha256.trim()) {
            return Err(ApiError::Conflict(format!(
                "The copy of '{path}' is not the file that was released. Copy it again, and use \
                 another drive if that happens twice"
            )));
        }
        listed.push(ListedFile {
            path: place.clone(),
            sha256: released.clone(),
            transfer: id.clone(),
        });
        copies.push((path.clone(), released));
    }
    listed.sort_by(|a, b| a.path.cmp(&b.path));
    let about = AboutImport {
        import: import.id.clone(),
        label: import.label.clone(),
        classification: import.target_classification.clone(),
        made_at: Utc::now(),
        key_id: state.signing_key.key_id().to_string(),
        files: listed,
    };
    let list = drive_list::sign(&state.signing_key, &about)
        .map_err(|why| ApiError::Internal(format!("The list could not be signed: {why}")))?;
    state.audit_before_handing_over(
        &caller.user.username,
        "drive.list",
        &import.id,
        json!({ "files": about.files.len(), "key_id": about.key_id, "label": about.label }),
    )?;
    state.db().note_drive_copies(&import.id, &copies)?;
    ok(list)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_copy_goes_to_the_same_folder_under_a_name_that_works_everywhere() {
        let place = |path: &str, name: &str| place_for(path, name);
        assert_eq!(place("a.docm", "a.docx"), "a.docx");
        assert_eq!(
            place("2026/Q3: plans/a.txt", "a.txt"),
            "2026/Q3_ plans/a.txt"
        );
        assert_eq!(place("../../etc/a.txt", "a.txt"), "etc/a.txt");
        assert_eq!(place("_gantry/a.txt", "a.txt"), "_gantry (2)/a.txt");
        for path in ["CON/a.txt", "x\u{202e}y/a.txt", "a\\b/c.txt"] {
            assert!(drive_list::is_safe_path(&place(path, "a.txt")), "{path:?}");
        }
    }
}
