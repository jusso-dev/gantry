use std::sync::Arc;

use async_trait::async_trait;
use gantry_markings::ClassificationEngine;
use gantry_models::{BadlistEntry, ListSource, SafelistEntry, Signature};
use gantry_services::{ListLookup, ListLookupResult, ListMatch, SignatureProvider};
use gantry_store::{redact_list_sources, Datastore, StoreResult};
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

    /// Create a clearance-scoped view over this list lookup that hides entries and
    /// provenance sources not dominated by `submission_c12n` or not accessible to `submitter_c12n`.
    pub fn scoped(
        self: &Arc<Self>,
        markings: Arc<ClassificationEngine>,
        submission_c12n: impl Into<String>,
        submitter_c12n: impl Into<String>,
    ) -> ScopedListLookup {
        ScopedListLookup {
            inner: Arc::clone(self),
            markings,
            submission_c12n: submission_c12n.into(),
            submitter_c12n: submitter_c12n.into(),
        }
    }
}

fn entry_visible_for_scope(
    markings: &ClassificationEngine,
    submission_c12n: &str,
    submitter_c12n: &str,
    entry_c12n: &str,
) -> bool {
    if !markings.enforce() {
        return true;
    }
    let effective_entry = if entry_c12n.trim().is_empty() {
        markings.unrestricted()
    } else {
        entry_c12n
    };
    markings
        .is_accessible(submitter_c12n, effective_entry)
        .unwrap_or(false)
        && markings
            .document_dominates(submission_c12n, effective_entry)
            .unwrap_or(false)
}

fn filter_sources_for_scope(
    sources: &mut Vec<ListSource>,
    markings: &ClassificationEngine,
    submission_c12n: &str,
    submitter_c12n: &str,
) {
    if !markings.enforce() {
        return;
    }
    redact_list_sources(sources, submitter_c12n, markings);
    sources.retain(|src| {
        let src_c12n = if src.classification.trim().is_empty() {
            markings.unrestricted()
        } else {
            src.classification.as_str()
        };
        markings
            .document_dominates(submission_c12n, src_c12n)
            .unwrap_or(false)
    });
}

/// Clearance-scoped wrapper around `StoreListLookup` ensuring badlist/safelist matches
/// and provenance `ListSource`s above the submission or submitter clearance are never exposed.
#[derive(Clone)]
pub struct ScopedListLookup {
    inner: Arc<StoreListLookup>,
    markings: Arc<ClassificationEngine>,
    submission_c12n: String,
    submitter_c12n: String,
}

impl ScopedListLookup {
    fn filter_match(&self, mut m: ListMatch) -> Option<ListMatch> {
        if !entry_visible_for_scope(
            &self.markings,
            &self.submission_c12n,
            &self.submitter_c12n,
            &m.classification,
        ) {
            return None;
        }
        filter_sources_for_scope(
            &mut m.sources,
            &self.markings,
            &self.submission_c12n,
            &self.submitter_c12n,
        );
        Some(m)
    }

    /// Check whether a signature name is safelisted within this clearance scope.
    pub fn check_safelist_signature(&self, sig_name: &str) -> Option<SafelistEntry> {
        let mut entry = self.inner.check_safelist_signature(sig_name)?;
        if !entry_visible_for_scope(
            &self.markings,
            &self.submission_c12n,
            &self.submitter_c12n,
            &entry.classification,
        ) {
            return None;
        }
        filter_sources_for_scope(
            &mut entry.sources,
            &self.markings,
            &self.submission_c12n,
            &self.submitter_c12n,
        );
        Some(entry)
    }
}

#[async_trait]
impl ListLookup for ScopedListLookup {
    async fn check_badlist_hash(&self, sha256: &str, sha1: &str, md5: &str) -> ListLookupResult {
        let found = self.inner.check_badlist_hash(sha256, sha1, md5).await?;
        Ok(found.and_then(|m| self.filter_match(m)))
    }

    async fn check_safelist_hash(&self, sha256: &str, sha1: &str, md5: &str) -> ListLookupResult {
        let found = self.inner.check_safelist_hash(sha256, sha1, md5).await?;
        Ok(found.and_then(|m| self.filter_match(m)))
    }

    async fn check_badlist_tag(&self, tag_type: &str, value: &str) -> ListLookupResult {
        let found = self.inner.check_badlist_tag(tag_type, value).await?;
        Ok(found.and_then(|m| self.filter_match(m)))
    }

    async fn check_safelist_tag(&self, tag_type: &str, value: &str) -> ListLookupResult {
        let found = self.inner.check_safelist_tag(tag_type, value).await?;
        Ok(found.and_then(|m| self.filter_match(m)))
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
    async fn check_badlist_hash(&self, sha256: &str, sha1: &str, md5: &str) -> ListLookupResult {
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
                Ok(Some(badlist_to_match(entry, matched)))
            }
            Ok(None) => Ok(None),
            Err(err) => {
                warn!(error = %err, "failed to query badlist by hash");
                Err(err.into())
            }
        }
    }

    async fn check_safelist_hash(&self, sha256: &str, sha1: &str, md5: &str) -> ListLookupResult {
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
                Ok(Some(safelist_to_match(entry, matched)))
            }
            Ok(None) => Ok(None),
            Err(err) => {
                warn!(error = %err, "failed to query safelist by hash");
                Err(err.into())
            }
        }
    }

    async fn check_badlist_tag(&self, tag_type: &str, value: &str) -> ListLookupResult {
        match self.db.find_badlist_by_tag(tag_type, value) {
            Ok(Some(entry)) => {
                let matched = entry
                    .tag
                    .as_ref()
                    .map(|t| t.value.clone())
                    .unwrap_or_else(|| value.to_string());
                Ok(Some(badlist_to_match(entry, matched)))
            }
            Ok(None) => Ok(None),
            Err(err) => {
                warn!(error = %err, tag_type, value, "failed to query badlist by tag");
                Err(err.into())
            }
        }
    }

    async fn check_safelist_tag(&self, tag_type: &str, value: &str) -> ListLookupResult {
        match self.db.find_safelist_by_tag(tag_type, value) {
            Ok(Some(entry)) => {
                let matched = entry
                    .tag
                    .as_ref()
                    .map(|t| t.value.clone())
                    .unwrap_or_else(|| value.to_string());
                Ok(Some(safelist_to_match(entry, matched)))
            }
            Ok(None) => Ok(None),
            Err(err) => {
                warn!(error = %err, tag_type, value, "failed to query safelist by tag");
                Err(err.into())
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

    /// Return a single snapshot of deployed signatures filtered to those accessible by
    /// `submitter_c12n` and dominated by `submission_c12n`.
    pub fn deployed_signatures_for_clearance(
        &self,
        markings: &ClassificationEngine,
        submission_c12n: &str,
        submitter_c12n: &str,
    ) -> StoreResult<Vec<Signature>> {
        let sigs = self.db.get_deployed_signatures(self.sig_type.as_deref())?;
        if !markings.enforce() {
            return Ok(sigs);
        }
        Ok(sigs
            .into_iter()
            .filter(|sig| {
                entry_visible_for_scope(
                    markings,
                    submission_c12n,
                    submitter_c12n,
                    &sig.classification,
                )
            })
            .collect())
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
