//! Scans of files where they are stored, in buckets and containers.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::common::{default_classification, Verdict};
use crate::transfer::{ConnectorKind, MftEndpointConfig};

/// What happens to a file that should not be in a store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreAction {
    /// It stays, and Gantry says what it found.
    #[default]
    Report,
    /// It is moved to the quarantine path of the same store.
    Quarantine,
    Delete,
}

fn yes() -> bool {
    true
}

fn default_rescan_days() -> u32 {
    30
}

fn default_quarantine_path() -> String {
    "gantry-quarantine".to_string()
}

/// A store whose files are scanned where they are.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageScan {
    #[serde(default)]
    pub id: String,
    pub name: String,
    /// `s3` or `azure_blob`.
    pub kind: ConnectorKind,
    /// Where the store is. Empty for Amazon S3 in `region`.
    #[serde(default)]
    pub endpoint: String,
    /// The bucket or container.
    pub bucket: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// Only files whose names start with this.
    #[serde(default)]
    pub path: String,
    /// The access key ID of S3. For Azure, the name of the storage account, or the client ID of a
    /// managed identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_id: Option<String>,
    /// The `GANTRY_MFT_*` variable that holds the secret. Without one, the role or managed identity of
    /// the server is used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_env: Option<String>,
    /// The highest marking that files in this store may have.
    #[serde(default = "default_classification")]
    pub classification: String,
    /// How often to look for new and changed files. 0: only when somebody asks for it. A run that
    /// somebody stopped does not begin again by itself.
    #[serde(default)]
    pub interval_minutes: u32,
    /// Files that did not change are scanned again after this many days, because more malware is known
    /// by then. 0: never.
    #[serde(default = "default_rescan_days")]
    pub rescan_days: u32,
    /// Write the verdict on each file, as a tag.
    #[serde(default = "yes")]
    pub write_tags: bool,
    #[serde(default)]
    pub on_malware: StoreAction,
    #[serde(default)]
    pub on_spill: StoreAction,
    /// What is moved goes here, and nothing in here is scanned.
    #[serde(default = "default_quarantine_path")]
    pub quarantine_path: String,
    /// The current or last run. Set by the server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run: Option<StorageRun>,
    /// Who saved this last. Set by the server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configured_by: Option<String>,
    #[serde(default = "Utc::now")]
    pub updated_at: DateTime<Utc>,
}

impl StorageScan {
    /// How to connect to the store.
    pub fn store(&self) -> MftEndpointConfig {
        let region = self.region.as_deref().map(str::trim);
        let region = region.filter(|r| !r.is_empty());
        let endpoint = match (self.endpoint.trim(), self.kind) {
            ("", ConnectorKind::S3) => {
                let region = region.unwrap_or("ap-southeast-2");
                let end = if region.starts_with("cn-") { ".cn" } else { "" };
                format!("https://s3.{region}.amazonaws.com{end}")
            }
            (endpoint, _) => endpoint.to_string(),
        };
        MftEndpointConfig {
            endpoint,
            username_or_client_id: self.access_id.clone(),
            secret_env: self.secret_env.clone(),
            bucket_or_drive: Some(self.bucket.trim().to_string()),
            region_or_tenant: region.map(str::to_string),
            remote_inbound_path: self.path.trim().to_string(),
            ..Default::default()
        }
    }

    /// Whether another scan looks at the same files.
    pub fn is_same_place(&self, other: &Self) -> bool {
        let place = |scan: &Self| (scan.kind, scan.store().endpoint, scan.bucket.clone());
        place(self) == place(other) && self.path == other.path
    }

    /// Whether a file is in quarantine.
    pub fn is_put_away(&self, key: &str) -> bool {
        let rest = key.strip_prefix(self.quarantine_path.trim_matches('/'));
        rest.is_some_and(|rest| rest.starts_with('/'))
    }
}

/// One pass over all files of a store.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StorageRun {
    pub number: u64,
    pub started_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<DateTime<Utc>>,
    /// Every file is scanned again, whether it changed or not.
    #[serde(default)]
    pub is_full: bool,
    /// Where the listing goes on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume: Option<String>,
    /// Files that were there, those that were scanned, and those that had not changed.
    #[serde(default)]
    pub seen: u64,
    #[serde(default)]
    pub scanned: u64,
    #[serde(default)]
    pub unchanged: u64,
    /// Files with malware or a marking that does not belong here.
    #[serde(default)]
    pub found: u64,
    #[serde(default)]
    pub not_scanned: u64,
    #[serde(default)]
    pub bytes: u64,
    /// Somebody stopped it.
    #[serde(default)]
    pub is_stopped: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// What a scan found out about a file in a store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageObject {
    pub key: String,
    /// Changes with the content. Empty if the file has to be scanned again in any case.
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub sha256: Option<String>,
    /// `None` if the file was not scanned.
    #[serde(default)]
    pub verdict: Option<Verdict>,
    #[serde(default)]
    pub score: i32,
    /// The heuristics that it scored on, and what they are called.
    #[serde(default)]
    pub heuristics: BTreeMap<String, String>,
    /// The highest marking in the file, if it has one.
    #[serde(default)]
    pub marking: Option<String>,
    /// The marking is higher than the store may hold.
    #[serde(default)]
    pub is_spill: bool,
    /// Who may see this entry.
    pub classification: String,
    /// `quarantined` or `deleted`, or `gone` if somebody else removed the file.
    #[serde(default)]
    pub action: Option<String>,
    /// What went wrong, or where the file is now.
    #[serde(default)]
    pub detail: Option<String>,
    /// The submission with everything that was found.
    #[serde(default)]
    pub sid: Option<String>,
    /// Whether the file carries the verdict as a tag.
    #[serde(default)]
    pub is_tagged: bool,
    pub scanned_at: DateTime<Utc>,
}

impl StorageObject {
    pub fn is_malware(&self) -> bool {
        self.verdict >= Some(Verdict::Malicious)
    }

    /// The verdict in one word, as it is written on the file.
    pub fn word(&self) -> &'static str {
        match self.verdict {
            Some(Verdict::Malicious | Verdict::HighlyMalicious) => "malicious",
            _ if self.is_spill => "spill",
            Some(Verdict::Suspicious) => "suspicious",
            Some(Verdict::Safe | Verdict::Info) => "clean",
            None => "not-scanned",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(json: &str) -> StorageScan {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn the_address_of_amazon_s3_follows_from_the_region() {
        let place = |json: &str| scan(json).store().endpoint;
        let s3 = r#"{"name":"n","kind":"s3","bucket":"b"#;
        assert_eq!(
            place(&format!("{s3}\"}}")),
            "https://s3.ap-southeast-2.amazonaws.com"
        );
        assert_eq!(
            place(&format!("{s3}\",\"region\":\"cn-north-1\"}}")),
            "https://s3.cn-north-1.amazonaws.com.cn"
        );
        assert_eq!(
            place(&format!("{s3}\",\"endpoint\":\"http://minio:9000\"}}")),
            "http://minio:9000"
        );
    }

    #[test]
    fn only_the_quarantine_path_is_left_out() {
        let scan = scan(r#"{"name":"n","kind":"s3","bucket":"b","quarantine_path":"/held/"}"#);
        assert!(scan.is_put_away("held/a.exe"));
        assert!(!scan.is_put_away("held-back/a.exe"));
        assert!(!scan.is_put_away("in/held/a.exe"));
    }
}
