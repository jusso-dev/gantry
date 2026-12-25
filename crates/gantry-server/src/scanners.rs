//! How the scanners and lookup services are set up, for the pages that show and test them.
//!
//! Settings come from the environment and from the Services page. Which of them counts is decided
//! here as in the scanners themselves, so that nothing is shown as missing that is used.

use gantry_services::settings::{switch, text};
use serde_json::Value;

use crate::state::AppState;

#[derive(Debug, Default)]
pub(crate) struct ScannerSettings {
    pub clamd_addr: Option<String>,
    pub clamd_fail_closed: bool,
    pub core_url: Option<String>,
    pub core_key: Option<String>,
    pub core_fail_closed: bool,
    pub core_min_consensus: u32,
    pub icap_endpoints: Option<String>,
    pub icap_fail_closed: bool,
    pub icap_min_consensus: u32,
    pub cloud_key: Option<String>,
    pub cloud_url: String,
    pub virustotal_key: Option<String>,
    pub virustotal_url: String,
}

impl ScannerSettings {
    pub fn of(state: &AppState) -> Self {
        let page = |service: &str, key: &str| -> Option<Value> {
            let spec = state.engine.registry().get_spec(service).ok()??;
            let declared = spec.submission_params.iter().find(|p| p.name == key);
            let declared = declared.map(|p| match &p.value {
                Value::Null => &p.default,
                value => value,
            });
            spec.config.get(key).or(declared).cloned()
        };
        let page_text = |service: &str, key: &str| -> Option<String> {
            let value = page(service, key)?;
            let value = value.as_str()?.trim().trim_end_matches('/');
            (!value.is_empty()).then(|| value.to_string())
        };
        let page_switch = |service: &str| {
            let value = page(service, "fail_closed");
            value.and_then(|v| v.as_bool()).unwrap_or(false)
        };
        let page_number = |service: &str| {
            let value = page(service, "min_consensus").and_then(|v| v.as_u64());
            value.and_then(|n| u32::try_from(n).ok())
        };
        let number = |name: &str| text(&[name]).and_then(|v| v.parse::<u32>().ok());
        let address = |names: &[&str]| text(names).map(|url| url.trim_end_matches('/').to_string());

        let cloud_key = text(&["GANTRY_METADEFENDER_API_KEY", "GANTRY_METADEFENDER_APIKEY"]);
        let virustotal_key = text(&["GANTRY_VT_API_KEY", "GANTRY_VT_APIKEY"]);
        // The addresses on the page do not count for a key from the environment.
        let service_url = |key: &Option<String>, name: &str, service: &str, usual: &str| {
            address(&[name])
                .or_else(|| page_text(service, "base_url").filter(|_| key.is_none()))
                .unwrap_or_else(|| usual.to_string())
        };
        Self {
            clamd_addr: text(&["GANTRY_CLAMD_ADDR", "CLAMD_ADDR"]),
            clamd_fail_closed: switch("GANTRY_CLAMAV_FAIL_CLOSED") == Some(true)
                || page_switch("ClamAV"),
            core_url: address(&["GANTRY_METADEFENDER_CORE_URL"]),
            core_key: text(&["GANTRY_METADEFENDER_CORE_API_KEY"]),
            core_fail_closed: switch("GANTRY_METADEFENDER_CORE_FAIL_CLOSED")
                .unwrap_or_else(|| page_switch("MetaDefenderCore")),
            core_min_consensus: number("GANTRY_METADEFENDER_CORE_MIN_CONSENSUS")
                .or_else(|| page_number("MetaDefenderCore"))
                .unwrap_or(1)
                .max(1),
            icap_endpoints: page_text("IcapMultiAv", "endpoints")
                .or_else(|| text(&["GANTRY_ICAP_AV_ENDPOINTS"])),
            icap_fail_closed: page_switch("IcapMultiAv")
                || switch("GANTRY_ICAP_AV_FAIL_CLOSED") == Some(true),
            // The page always has a number, so the usual one does not count.
            icap_min_consensus: page_number("IcapMultiAv")
                .filter(|&n| n > 1)
                .or_else(|| number("GANTRY_ICAP_AV_MIN_CONSENSUS"))
                .unwrap_or(1)
                .max(1),
            cloud_url: service_url(
                &cloud_key,
                "GANTRY_METADEFENDER_URL",
                "MetaDefender",
                "https://api.metadefender.com",
            ),
            cloud_key: cloud_key.or_else(|| page_text("MetaDefender", "api_key")),
            virustotal_url: service_url(
                &virustotal_key,
                "GANTRY_VT_URL",
                "VirusTotal",
                "https://www.virustotal.com",
            ),
            virustotal_key: virustotal_key.or_else(|| page_text("VirusTotal", "api_key")),
        }
    }
}
