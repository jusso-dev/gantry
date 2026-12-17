use std::sync::Arc;

use async_trait::async_trait;
use gantry_models::{BadlistEntry, SafelistEntry, Signature};
use gantry_services::{ListLookup, ListMatch, SignatureProvider};
use gantry_store::Datastore;
use tracing::warn;

/// `gantry_services::ListLookup` implementation backed directly by `gantry_store::Datastore`.
#[derive(Clone)]
pub struct StoreListLookup {
    db: Arc<Datastore>,
}

impl StoreListLookup {
    pub fn new(db: Arc<Datastore>) -> Self {
        Self { db }
    }

    /// Check whether a signature name is present in the enabled safelist.
    pub fn check_safelist_signature(&self, sig_name: &str) -> Option<SafelistEntry> {
        let trimmed = sig_name.trim();
        if trimmed.is_empty() {
            return None;
        }
        match self.db.find_safelist_by_signature(trimmed) {
            Ok(found) => found,
            Err(err) => {
                warn!(error = %err, signature = trimmed, "failed to query safelist signature");
                None
            }
        }
    }
}

fn non_empty(s: &str) -> Option<&str> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

fn matched_hash_value(
    entry_sha256: Option<&str>,
    entry_sha1: Option<&str>,
    entry_md5: Option<&str>,
    req_sha256: &str,
    req_sha1: &str,
    req_md5: &str,
    fallback_id: &str,
) -> String {
    if let (Some(e), Some(r)) = (entry_sha256, non_empty(req_sha256)) {
        if e.eq_ignore_ascii_case(r) {
            return r.to_ascii_lowercase();
        }
    }
    if let (Some(e), Some(r)) = (entry_sha1, non_empty(req_sha1)) {
        if e.eq_ignore_ascii_case(r) {
            return r.to_ascii_lowercase();
        }
    }
    if let (Some(e), Some(r)) = (entry_md5, non_empty(req_md5)) {
        if e.eq_ignore_ascii_case(r) {
            return r.to_ascii_lowercase();
        }
    }
    entry_sha256
        .or(entry_sha1)
        .or(entry_md5)
        .unwrap_or(fallback_id)
        .to_ascii_lowercase()
}

fn badlist_to_match(entry: BadlistEntry, matched_value: String) -> ListMatch {
    ListMatch {
        id: entry.id,
        entry_type: entry.entry_type,
        matched_value,
        classification: entry.classification,
        sources: entry.sources,
    }
}

fn safelist_to_match(entry: SafelistEntry, matched_value: String) -> ListMatch {
    ListMatch {
        id: entry.id,
        entry_type: entry.entry_type,
        matched_value,
        classification: entry.classification,
        sources: entry.sources,
    }
}

#[async_trait]
impl ListLookup for StoreListLookup {
    async fn check_badlist_hash(&self, sha256: &str, sha1: &str, md5: &str) -> Option<ListMatch> {
        match self
            .db
            .find_badlist_by_hash(non_empty(sha256), non_empty(sha1), non_empty(md5))
        {
            Ok(Some(entry)) => {
                let matched = matched_hash_value(
                    entry.hashes.sha256.as_deref(),
                    entry.hashes.sha1.as_deref(),
                    entry.hashes.md5.as_deref(),
                    sha256,
                    sha1,
                    md5,
                    &entry.id,
                );
                Some(badlist_to_match(entry, matched))
            }
            Ok(None) => None,
            Err(err) => {
                warn!(error = %err, "failed to query badlist by hash");
                None
            }
        }
    }

    async fn check_safelist_hash(&self, sha256: &str, sha1: &str, md5: &str) -> Option<ListMatch> {
        match self
            .db
            .find_safelist_by_hash(non_empty(sha256), non_empty(sha1), non_empty(md5))
        {
            Ok(Some(entry)) => {
                let matched = matched_hash_value(
                    entry.hashes.sha256.as_deref(),
                    entry.hashes.sha1.as_deref(),
                    entry.hashes.md5.as_deref(),
                    sha256,
                    sha1,
                    md5,
                    &entry.id,
                );
                Some(safelist_to_match(entry, matched))
            }
            Ok(None) => None,
            Err(err) => {
                warn!(error = %err, "failed to query safelist by hash");
                None
            }
        }
    }

    async fn check_badlist_tag(&self, tag_type: &str, value: &str) -> Option<ListMatch> {
        match self.db.find_badlist_by_tag(tag_type, value) {
            Ok(Some(entry)) => {
                let matched = entry
                    .tag
                    .as_ref()
                    .map(|t| t.value.clone())
                    .unwrap_or_else(|| value.to_string());
                Some(badlist_to_match(entry, matched))
            }
            Ok(None) => None,
            Err(err) => {
                warn!(error = %err, tag_type, value, "failed to query badlist by tag");
                None
            }
        }
    }

    async fn check_safelist_tag(&self, tag_type: &str, value: &str) -> Option<ListMatch> {
        match self.db.find_safelist_by_tag(tag_type, value) {
            Ok(Some(entry)) => {
                let matched = entry
                    .tag
                    .as_ref()
                    .map(|t| t.value.clone())
                    .unwrap_or_else(|| value.to_string());
                Some(safelist_to_match(entry, matched))
            }
            Ok(None) => None,
            Err(err) => {
                warn!(error = %err, tag_type, value, "failed to query safelist by tag");
                None
            }
        }
    }
}

/// `gantry_services::SignatureProvider` implementation backed by `Datastore::get_deployed_signatures`.
#[derive(Clone)]
pub struct StoreSignatureProvider {
    db: Arc<Datastore>,
    sig_type: Option<String>,
}

impl StoreSignatureProvider {
    /// Create a provider serving deployed YARA signatures from `db`.
    pub fn new(db: Arc<Datastore>) -> Self {
        Self {
            db,
            sig_type: Some("yara".to_string()),
        }
    }

    /// Create a provider filtering by an arbitrary signature type (or `None` for all types).
    pub fn with_sig_type(db: Arc<Datastore>, sig_type: Option<String>) -> Self {
        Self { db, sig_type }
    }
}

impl SignatureProvider for StoreSignatureProvider {
    fn deployed_signatures(&self) -> Vec<Signature> {
        match self.db.get_deployed_signatures(self.sig_type.as_deref()) {
            Ok(sigs) => sigs,
            Err(err) => {
                warn!(error = %err, "failed to load deployed signatures from datastore");
                Vec::new()
            }
        }
    }
}
