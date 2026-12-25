//! Looking up profiles and policies by name.
//!
//! A name that does not exist is an error everywhere. Using another policy instead would check
//! files against rules that nobody chose.

use gantry_models::{CdrPolicy, DirectionalPolicy, GatekeeperProfile};
use gantry_services::dlp::DlpPolicy;
use gantry_store::{Datastore, StoreResult};

use crate::error::{ApiError, ApiResult};

pub(crate) const BUILTIN_DIRECTIONAL_POLICY_NAMES: [&str; 3] = [
    "one-way-low-to-high",
    "bidirectional-controlled",
    "external-exchange",
];
pub(crate) const BUILTIN_GATEKEEPER_PROFILE_NAMES: [&str; 4] =
    ["default", "zero-trust", "email-gateway", "kiosk"];
const BUILTIN_CDR_POLICY_NAMES: [&str; 3] = ["default", "strict", "permissive"];
pub(crate) const BUILTIN_DLP_POLICY_NAMES: [&str; 3] = ["default", "strict", "redact"];

pub(crate) fn is_builtin(names: &[&str], name: &str) -> bool {
    names.iter().any(|b| b.eq_ignore_ascii_case(name.trim()))
}

pub(crate) fn gatekeeper_profile(db: &Datastore, name: &str) -> ApiResult<GatekeeperProfile> {
    let name = or_default(name, "default");
    find(name, &BUILTIN_GATEKEEPER_PROFILE_NAMES, |n| {
        db.get_gatekeeper_profile(n)
    })?
    .ok_or_else(|| not_found("Gatekeeper profile", name))
}

pub(crate) fn directional_policy(db: &Datastore, name: &str) -> ApiResult<DirectionalPolicy> {
    let name = or_default(name, "bidirectional-controlled");
    find(name, &BUILTIN_DIRECTIONAL_POLICY_NAMES, |n| {
        db.get_directional_policy(n)
    })?
    .ok_or_else(|| not_found("Directional policy", name))
}

pub(crate) fn cdr_policy(db: &Datastore, name: &str) -> ApiResult<CdrPolicy> {
    let name = or_default(name, "default");
    find(name, &BUILTIN_CDR_POLICY_NAMES, |n| db.get_cdr_policy(n))?
        .ok_or_else(|| not_found("CDR policy", name))
}

pub(crate) fn dlp_policy(db: &Datastore, name: &str) -> ApiResult<DlpPolicy> {
    let name = or_default(name, "default");
    let stored = find(name, &BUILTIN_DLP_POLICY_NAMES, |n| {
        db.get_dlp_policy_json(n)
    })?;
    if let Some(stored) = stored {
        let policy: DlpPolicy = serde_json::from_value(stored)
            .map_err(|e| ApiError::Internal(format!("Corrupt DLP policy '{name}': {e}")))?;
        // Files would get through that the policy says it stops.
        if let Some(why) = policy.unusable_rule(true).filter(|_| policy.enabled) {
            return Err(ApiError::Conflict(format!("DLP policy '{name}': {why}")));
        }
        return Ok(policy);
    }
    // The built-in ones are only stored once somebody has changed them.
    if is_builtin(&BUILTIN_DLP_POLICY_NAMES, name) {
        return Ok(DlpPolicy::from_mode(name));
    }
    Err(not_found("DLP policy", name))
}

fn or_default<'a>(name: &'a str, default: &'a str) -> &'a str {
    match name.trim() {
        "" => default,
        name => name,
    }
}

/// Names are stored in lower case. A custom one stored before that was so is found as written.
fn find<T>(
    name: &str,
    builtin: &[&str],
    get: impl Fn(&str) -> StoreResult<Option<T>>,
) -> StoreResult<Option<T>> {
    let lower = name.to_ascii_lowercase();
    match get(&lower)? {
        None if lower != name && !is_builtin(builtin, name) => get(name),
        found => Ok(found),
    }
}

fn not_found(what: &str, name: &str) -> ApiError {
    ApiError::NotFound(format!("{what} '{}' not found", name.to_ascii_lowercase()))
}
