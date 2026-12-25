use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use gantry_core::{AgencySigningKey, GantryEngine};
use gantry_markings::ClassificationEngine;
use gantry_models::User;
use gantry_store::{Datastore, EventHub, LocalFileStore, Storage};
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;

use crate::auth::CallerAuth;
use crate::client_ip::TrustedProxies;
use crate::enterprise_auth::{ApiRateLimiter, OidcDiscoveryCache};
use crate::error::ApiError;
use crate::icap::{IcapMetrics, IcapStatus, IcapUploadPolicy};
use crate::look_back::DEFAULT_LOOK_BACK_DAYS;
use crate::smtp_gateway::{SmtpGatewayConfig, SmtpGatewayMetrics, SmtpGatewayStatus};
use crate::turns::Turns;

/// Default session cookie duration in seconds (24 hours).
pub const DEFAULT_SESSION_DURATION_SECS: i64 = 86_400;
/// Default minutes without activity before a session ends (ISM-0428 sets 15 as the most).
pub const DEFAULT_SESSION_IDLE_MINUTES: u32 = 15;
/// Maximum number of distinct hashed keys tracked in `login_failures` at once.
pub const MAX_LOGIN_FAILURE_ENTRIES: usize = 10_000;
/// Maximum concurrent Argon2id password verification / hashing jobs.
pub const MAX_CONCURRENT_ARGON2_JOBS: usize = 8;
/// Maximum concurrent WebSocket connections across all clients.
pub const MAX_CONCURRENT_WS_CONNECTIONS: usize = 128;
/// Maximum concurrent archive / CaRT packing jobs.
pub const MAX_CONCURRENT_PACKING_JOBS: usize = 4;

fn hash_rate_key(key: &str) -> String {
    hex::encode(Sha256::digest(key.as_bytes()))
}

/// Make room in a full list of attempts. Refusing new entries instead would let somebody with many
/// addresses stop everybody from signing in.
fn forget_least_important_attempts(map: &mut HashMap<String, (u32, Instant)>, now: Instant) {
    map.retain(|_, (_, since)| now.duration_since(*since) < Duration::from_secs(300));
    let excess =
        (map.len() + MAX_LOGIN_FAILURE_ENTRIES / 10).saturating_sub(MAX_LOGIN_FAILURE_ENTRIES);
    if excess == 0 {
        return;
    }
    // Those with the most attempts are holding somebody back, so they go last.
    let mut entries: Vec<_> = map
        .iter()
        .map(|(key, entry)| (*entry, key.clone()))
        .collect();
    entries.select_nth_unstable(excess - 1);
    for (_, key) in entries.drain(..excess) {
        map.remove(&key);
    }
}

/// Runtime configuration metadata for the built-in RFC 3507 ICAP CDR gateway.
#[derive(Debug, Clone)]
pub struct IcapRuntimeConfig {
    pub enabled: bool,
    pub bind: Option<String>,
    pub default_policy: String,
    pub upload_policy: Option<IcapUploadPolicy>,
}

impl Default for IcapRuntimeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind: None,
            default_policy: "default".to_string(),
            upload_policy: None,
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
    /// Seconds without activity before a browser session ends. 0 sets no limit.
    pub session_idle_secs: i64,
    pub icap_metrics: Arc<IcapMetrics>,
    /// Address, mail server, and counters of the mail gateway, if it runs.
    smtp_gateway: Option<(String, SmtpGatewayConfig, Arc<SmtpGatewayMetrics>)>,
    pub icap_config: IcapRuntimeConfig,
    pub cors_origins: Vec<String>,
    pub trusted_proxies: Arc<TrustedProxies>,
    pub service_api_key: Option<String>,
    pub cookie_secure: bool,
    pub cdr_sandbox: bool,
    pub metrics_public: bool,
    pub require_mfa: bool,
    pub ism_password_policy: bool,
    pub oidc_allow_loopback: bool,
    pub api_rate_limiter: ApiRateLimiter,
    pub callback_signing_secret: Option<String>,
    pub signing_key: Arc<AgencySigningKey>,
    pub oidc_http: reqwest::Client,
    pub oidc_discovery: Arc<OidcDiscoveryCache>,
    pub login_failures: Arc<Mutex<HashMap<String, (u32, Instant)>>>,
    pub argon2_semaphore: Arc<Semaphore>,
    pub ws_semaphore: Arc<Semaphore>,
    pub packing_semaphore: Arc<Semaphore>,
    pub storage_scans: Turns,
    pub hunts: Turns,
    /// How long to remember which files went out.
    pub look_back_days: u32,
}

fn data_dir_of(engine: &GantryEngine) -> PathBuf {
    let files = engine.storage().filestore.root();
    files.parent().unwrap_or(files).to_path_buf()
}

impl AppState {
    pub fn new(
        engine: GantryEngine,
        no_auth: bool,
        static_dir: Option<PathBuf>,
        alert_threshold: i32,
    ) -> Self {
        let key_dir = data_dir_of(&engine);
        let signing_key = Arc::new(
            AgencySigningKey::load_or_create(&key_dir).unwrap_or_else(|err| {
                panic!(
                    "Failed loading or initializing Ed25519 agency signing key (check GANTRY_SIGNING_KEY_PEM / GANTRY_SIGNING_KEY_FILE / {}): {err}",
                    key_dir.display()
                );
            }),
        );
        let oidc_http = gantry_services::net_guard::http_client()
            .dns_resolver(Arc::new(gantry_services::net_guard::GuardedResolver))
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .expect("OIDC reqwest client");
        Self {
            engine,
            no_auth,
            static_dir,
            alert_threshold,
            session_duration_secs: DEFAULT_SESSION_DURATION_SECS,
            session_idle_secs: i64::from(DEFAULT_SESSION_IDLE_MINUTES) * 60,
            icap_metrics: Arc::new(IcapMetrics::new()),
            smtp_gateway: None,
            icap_config: IcapRuntimeConfig::default(),
            cors_origins: Vec::new(),
            trusted_proxies: Arc::default(),
            service_api_key: None,
            cookie_secure: false,
            cdr_sandbox: true,
            metrics_public: false,
            require_mfa: false,
            ism_password_policy: false,
            oidc_allow_loopback: false,
            api_rate_limiter: ApiRateLimiter::new(0),
            callback_signing_secret: None,
            signing_key,
            oidc_http,
            oidc_discovery: Arc::default(),
            login_failures: Arc::new(Mutex::new(HashMap::new())),
            argon2_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_ARGON2_JOBS)),
            ws_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_WS_CONNECTIONS)),
            packing_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_PACKING_JOBS)),
            storage_scans: Turns::default(),
            hunts: Turns::default(),
            look_back_days: DEFAULT_LOOK_BACK_DAYS,
        }
    }

    pub fn with_enterprise_controls(
        mut self,
        api_rate_limit_rpm: u32,
        callback_signing_secret: Option<String>,
    ) -> Self {
        self.api_rate_limiter = ApiRateLimiter::new(api_rate_limit_rpm);
        self.callback_signing_secret = callback_signing_secret.filter(|s| !s.trim().is_empty());
        self
    }

    pub fn with_defence_auth_policy(
        mut self,
        require_mfa: bool,
        ism_password_policy: bool,
    ) -> Self {
        self.require_mfa = self.require_mfa || require_mfa;
        self.ism_password_policy = self.ism_password_policy || ism_password_policy;
        self
    }

    pub fn with_trusted_proxies(mut self, proxies: TrustedProxies) -> Self {
        self.trusted_proxies = Arc::new(proxies);
        self
    }

    pub fn with_look_back_days(mut self, days: u32) -> Self {
        self.look_back_days = days;
        self
    }

    pub fn with_session_idle_minutes(mut self, minutes: u32) -> Self {
        self.session_idle_secs = i64::from(minutes) * 60;
        self
    }

    pub fn with_security(
        mut self,
        cors_origins: Vec<String>,
        service_api_key: Option<String>,
        cookie_secure: bool,
    ) -> Self {
        self.cors_origins = cors_origins;
        self.service_api_key = service_api_key.filter(|s| !s.trim().is_empty());
        self.cookie_secure = cookie_secure;
        self
    }

    pub fn with_runtime_flags(mut self, cdr_sandbox: bool, metrics_public: bool) -> Self {
        self.cdr_sandbox = cdr_sandbox;
        self.metrics_public = metrics_public;
        self
    }

    /// Test-only helper enabling loopback `http://127.0.0.1` OIDC endpoints for mock-IdP tests.
    pub fn with_oidc_allow_loopback(mut self, allow: bool) -> Self {
        self.oidc_allow_loopback = allow;
        self
    }

    /// Atomically consume a login attempt slot BEFORE Argon2/MFA verification so a burst
    /// of concurrent requests cannot bypass the 15-attempt / 5-minute window (Council H2).
    /// Keys are SHA-256 hashed and bounded to `MAX_LOGIN_FAILURE_ENTRIES` to prevent OOM DoS.
    pub fn try_consume_login_attempt(&self, key: &str, max_attempts: u32) -> bool {
        let hashed = hash_rate_key(key);
        let mut map = self
            .login_failures
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if let Some(entry) = map.get_mut(&hashed) {
            if now.duration_since(entry.1) >= Duration::from_secs(300) {
                *entry = (1, now);
                return true;
            }
            if entry.0 >= max_attempts {
                return false;
            }
            entry.0 = entry.0.saturating_add(1);
            return true;
        }
        if map.len() >= MAX_LOGIN_FAILURE_ENTRIES {
            forget_least_important_attempts(&mut map, now);
        }
        map.insert(hashed, (1, now));
        true
    }

    /// Do not count one attempt after all, because it was not a guess. What failed before still counts.
    pub fn give_back_login_attempt(&self, key: &str) {
        let hashed = hash_rate_key(key);
        let mut map = self
            .login_failures
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = map.get_mut(&hashed) {
            entry.0 = entry.0.saturating_sub(1);
        }
    }

    pub fn clear_login_failures(&self, key: &str) {
        let hashed = hash_rate_key(key);
        self.login_failures
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&hashed);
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

    /// The mail gateway runs here, listening on `bind`.
    pub fn with_smtp_gateway(
        mut self,
        bind: String,
        config: SmtpGatewayConfig,
        metrics: Arc<SmtpGatewayMetrics>,
    ) -> Self {
        self.smtp_gateway = Some((bind, config, metrics));
        self
    }

    pub fn smtp_status(&self) -> SmtpGatewayStatus {
        match &self.smtp_gateway {
            Some((bind, config, metrics)) => metrics.snapshot(Some((bind, config))),
            None => SmtpGatewayMetrics::new().snapshot(None),
        }
    }

    pub fn icap_status(&self) -> IcapStatus {
        IcapStatus {
            upload_policy: self.icap_config.upload_policy.clone(),
            ..self.icap_metrics.snapshot(
                self.icap_config.enabled,
                self.icap_config.bind.clone(),
                self.icap_config.default_policy.clone(),
            )
        }
    }

    /// Where the database, the stored files, and the key files are.
    pub fn data_dir(&self) -> PathBuf {
        data_dir_of(&self.engine)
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

    /// Enforce classification clearance: returns `403 Forbidden` without leaking the target
    /// item's classification or compartment markings.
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
            Err(ApiError::Forbidden(
                "Insufficient classification clearance".to_string(),
            ))
        }
    }

    /// Enforce classification clearance on point lookups, returning a uniform `404 Not Found`
    /// so unauthorized callers cannot distinguish inaccessible items from non-existent ones.
    pub fn ensure_accessible_or_not_found(
        &self,
        user: &User,
        item_classification: &str,
        resource: &str,
    ) -> Result<(), ApiError> {
        self.ensure_accessible(user, item_classification)
            .map_err(|_| ApiError::NotFound(format!("{resource} not found")))
    }

    /// Whether `caller` used a second factor, or need not because `GANTRY_REQUIRE_MFA` is off.
    pub fn has_second_factor(&self, caller: &CallerAuth) -> Result<bool, ApiError> {
        if !self.require_mfa || self.no_auth {
            return Ok(true);
        }
        // Single sign-on does not ask for the Gantry code, so having one is not enough in a browser.
        if caller.is_session_cookie {
            return Ok(caller.session_second_factor);
        }
        let mfa = self.db().get_user_mfa(&caller.user.username)?;
        Ok(mfa.is_some_and(|m| m.enabled))
    }

    /// With `GANTRY_REQUIRE_MFA`, refuse `caller` unless they used a second factor.
    pub fn ensure_second_factor(
        &self,
        caller: &CallerAuth,
        purpose: SecondFactorFor,
        target: &str,
    ) -> Result<(), ApiError> {
        if self.has_second_factor(caller)? {
            return Ok(());
        }
        let username = &caller.user.username;
        let (action, what) = match purpose {
            SecondFactorFor::Review => ("transfer.mfa_required_blocked", "Reviewing transfers"),
            SecondFactorFor::Administration => (
                "auth.mfa_required_blocked",
                "Making changes as an administrator",
            ),
            SecondFactorFor::ApiKey => ("auth.mfa_required_blocked", "Creating an API key"),
        };
        let _ = self.db().append_audit_log(
            username,
            action,
            target,
            "denied",
            serde_json::json!({
                "reason": "GANTRY_REQUIRE_MFA is on, and no second factor was used to sign in",
            }),
        );
        let advice = if self.db().has_oidc_identity(username)? {
            "Your identity provider did not say that it asked you for a second factor. Ask an administrator to check the provider's second-factor setting, then sign out and sign in again."
        } else {
            "Turn on two-factor authentication under Transfers → Folders & identity, then sign out and sign in again."
        };
        Err(ApiError::Forbidden(format!(
            "{what} needs multi-factor authentication (GANTRY_REQUIRE_MFA). {advice}"
        )))
    }

    /// Check whether `classification` is restricted from external egress under the active
    /// classification marking engine (e.g. TLP:RED, TLP:AMBER+STRICT, or AU PSPF SECRET/TOP SECRET).
    pub fn is_restricted_classification(&self, classification: &str) -> bool {
        gantry_services::external_intel::is_restricted_for_egress(classification, self.markings())
    }

    /// Record that content is being handed over. Fails if that cannot be recorded, so nothing
    /// leaves without a trace.
    pub fn audit_before_handing_over(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        detail: serde_json::Value,
    ) -> Result<(), ApiError> {
        self.db()
            .append_audit_log(actor, action, target, "success", detail)
            .map(|_| ())
            .map_err(|_| {
                ApiError::ServiceUnavailable(
                    "The file was not handed over, because that could not be recorded in the audit log. Ask an administrator to check the server's disk and log".to_string(),
                )
            })
    }

    /// The marking of what `user` submits without saying which: the default in their settings, but
    /// never more than they are cleared for.
    pub fn default_classification(&self, user: &User) -> String {
        let own = user.settings.classification.trim();
        if own.is_empty() {
            return self.markings().unrestricted().to_string();
        }
        match self.normalize_and_check_classification(user, Some(own)) {
            Ok(own) => own,
            Err(_) => user.classification.clone(),
        }
    }

    /// The marking that `user` gives to something they submit, or else their default one.
    pub fn declared_classification(
        &self,
        user: &User,
        raw: Option<&str>,
    ) -> Result<String, ApiError> {
        match raw.map(str::trim) {
            None | Some("") => Ok(self.default_classification(user)),
            marking => self.normalize_and_check_classification(user, marking),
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

/// What `GANTRY_REQUIRE_MFA` asks a second factor for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecondFactorFor {
    Review,
    Administration,
    /// A key of an administrator or an approver can do what they can do.
    ApiKey,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flood_of_attempts_does_not_lock_everybody_out_or_lift_a_limit() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::in_memory(dir.path(), Default::default()).unwrap();
        let engine = GantryEngine::new(storage, gantry_core::EngineConfig::default());
        let state = AppState::new(engine, false, None, 500);
        while state.try_consume_login_attempt("login:guesser", 5) {}
        for n in 0..MAX_LOGIN_FAILURE_ENTRIES * 2 {
            assert!(state.try_consume_login_attempt(&format!("login_ip:{n}"), 60));
        }
        assert!(state.login_failures.lock().unwrap().len() <= MAX_LOGIN_FAILURE_ENTRIES);
        assert!(state.try_consume_login_attempt("login:someone-else", 5));
        assert!(!state.try_consume_login_attempt("login:guesser", 5));
    }
}
