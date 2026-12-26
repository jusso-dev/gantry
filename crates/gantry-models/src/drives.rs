//! Files that somebody took from a drive, disc, or card.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// One visit with a drive: who brought it, why, where the files go, and what became of each.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveImport {
    pub id: String,
    /// What is written on the drive, or where it is from.
    pub label: String,
    pub reason: String,
    pub username: String,
    pub policy_name: String,
    pub profile_name: String,
    pub source_domain: String,
    pub target_domain: String,
    pub classification: String,
    pub target_classification: String,
    pub started_at: DateTime<Utc>,
    /// When files were last copied to another drive.
    pub copied_at: Option<DateTime<Utc>>,
}

/// A file that was on the drive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveFile {
    /// Where it was on the drive.
    pub path: String,
    pub size: u64,
    /// The transfer that checked it. Without one, `why` says why there is none.
    pub transfer_id: Option<String>,
    pub why: String,
    /// Where its cleaned copy belongs on the other drive.
    pub copy_to: Option<String>,
    pub copied_at: Option<DateTime<Utc>>,
    pub copied_sha256: Option<String>,
    pub state: DriveFileState,
}

/// What became of a file from a drive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriveFileState {
    /// It can be copied to another drive.
    Released,
    /// It waits for a reviewer.
    Held,
    Rejected,
    /// Nobody needs it, such as what the system of a computer puts on every drive.
    LeftOut,
    /// It should have been checked, and was not: it could not be read or sent, or somebody stopped.
    NotChecked,
    /// It was released or held, and has been deleted since.
    Gone,
}

/// How many files an import has in each state.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveCounts {
    pub files: usize,
    pub released: usize,
    pub held: usize,
    pub rejected: usize,
    pub left_out: usize,
    pub not_checked: usize,
    pub gone: usize,
    pub copied: usize,
}

impl DriveCounts {
    pub fn add(&mut self, state: DriveFileState, is_copied: bool, files: usize) {
        self.files += files;
        self.copied += if is_copied { files } else { 0 };
        *match state {
            DriveFileState::Released => &mut self.released,
            DriveFileState::Held => &mut self.held,
            DriveFileState::Rejected => &mut self.rejected,
            DriveFileState::LeftOut => &mut self.left_out,
            DriveFileState::NotChecked => &mut self.not_checked,
            DriveFileState::Gone => &mut self.gone,
        } += files;
    }
}
