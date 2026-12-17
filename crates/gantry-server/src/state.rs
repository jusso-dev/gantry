use std::path::PathBuf;
use std::sync::Arc;

use gantry_core::GantryEngine;
use gantry_markings::ClassificationEngine;
use gantry_models::User;
use gantry_store::{Datastore, EventHub, LocalFileStore, Storage};

use crate::error::ApiError;
use crate::icap::{IcapMetrics, IcapStatus};

/// Default session cookie duration in seconds (24 hours).
pub const DEFAULT_SESSION_DURATION_SECS: i64 = 86_400;

/// Runtime configuration metadata for the built-in RFC 3507 ICAP CDR gateway.
#[derive(Debug, Clone)]
pub struct IcapRuntimeConfig {
    pub enabled: bool,
    pub bind: Option<String>,
    pub default_policy: String,
}

impl Default for IcapRuntimeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind: None,
            default_policy: "default".to_string(),
        }
    }
}

/// Shared application state injected into every Axum route handler and extractor.
#[derive(Clone)]
pub struct AppState {
    pub engine: GantryEngine,
    pub no_auth: bool,
    pub static_dir: Option<PathBuf>,
    pub alert_threshold: i32,
    pub session_duration_secs: i64,
    pub icap_metrics: Arc<IcapMetrics>,
    pub icap_config: IcapRuntimeConfig,
}

impl AppState {
    pub fn new(
        engine: GantryEngine,
        no_auth: bool,
        static_dir: Option<PathBuf>,
        alert_threshold: i32,
    ) -> Self {
        Self {
            engine,
            no_auth,
            static_dir,
            alert_threshold,
            session_duration_secs: DEFAULT_SESSION_DURATION_SECS,
            icap_metrics: Arc::new(IcapMetrics::new()),
            icap_config: IcapRuntimeConfig::default(),
        }
    }

    pub fn with_icap(
        mut self,
        icap_config: IcapRuntimeConfig,
        icap_metrics: Arc<IcapMetrics>,
    ) -> Self {
        self.icap_config = icap_config;
        self.icap_metrics = icap_metrics;
        self
    }

    pub fn icap_status(&self) -> IcapStatus {
        self.icap_metrics.snapshot(
            self.icap_config.enabled,
            self.icap_config.bind.clone(),
            self.icap_config.default_policy.clone(),
        )
    }

    pub fn storage(&self) -> &Storage {
        self.engine.storage()
    }

    pub fn db(&self) -> &Arc<Datastore> {
        self.engine.db()
    }

    pub fn filestore(&self) -> &Arc<LocalFileStore> {
        self.engine.filestore()
    }

    pub fn events(&self) -> &Arc<EventHub> {
        self.engine.events()
    }

    pub fn markings(&self) -> &Arc<ClassificationEngine> {
        self.engine.markings()
    }

    /// Enforce classification clearance: returns `403 Forbidden` if `user` cannot
    /// access an item marked with `item_classification`.
    pub fn ensure_accessible(
        &self,
        user: &User,
        item_classification: &str,
    ) -> Result<(), ApiError> {
        if !self.markings().enforce() {
            return Ok(());
        }
        let allowed = self
            .markings()
            .is_accessible(&user.classification, item_classification)
            .unwrap_or(false);
        if allowed {
            Ok(())
        } else {
            Err(ApiError::Forbidden(format!(
                "Insufficient classification clearance (user: {}, required: {})",
                user.classification, item_classification
            )))
        }
    }

    /// Normalize a classification string (falling back to unrestricted when empty),
    /// and verify that `user` is cleared for the resulting classification.
    pub fn normalize_and_check_classification(
        &self,
        user: &User,
        raw: Option<&str>,
    ) -> Result<String, ApiError> {
        let candidate = raw
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.markings().unrestricted());
        let normalized = self
            .markings()
            .normalize_classification(candidate, true)
            .map_err(|e| ApiError::BadRequest(format!("Invalid classification: {e}")))?;
        self.ensure_accessible(user, &normalized)?;
        Ok(normalized)
    }
}
