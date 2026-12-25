//! Settings that are read from the environment while Gantry runs.

use anyhow::bail;

/// Those that turn something on or off.
const SWITCHES: [&str; 9] = [
    "GANTRY_CLAMAV_FAIL_CLOSED",
    "GANTRY_ICAP_AV_FAIL_CLOSED",
    "GANTRY_MDE_INDICATOR_PUSH",
    "GANTRY_MDE_LOCAL_FAIL_CLOSED",
    "GANTRY_METADEFENDER_CORE_FAIL_CLOSED",
    "GANTRY_NOTIFY_SMTP_TLS",
    "GANTRY_OSV_ONLINE",
    "GANTRY_SIEM_ALLOW_RESTRICTED",
    "GANTRY_SIEM_AUDIT_EVENTS",
];

/// The first of the settings `names` that is there and not empty.
pub fn text(names: &[&str]) -> Option<String> {
    names.iter().find_map(|name| {
        let value = std::env::var(name).ok()?.trim().to_string();
        (!value.is_empty()).then_some(value)
    })
}

/// Whether the switch `name` is on or off. `None` if it is not set.
pub fn switch(name: &str) -> Option<bool> {
    debug_assert!(SWITCHES.contains(&name), "check() does not know {name}");
    parse_switch(&text(&[name])?)
}

fn parse_switch(value: &str) -> Option<bool> {
    match value.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

/// Make sure that every switch says yes or no, so that a typing mistake does not leave a protection
/// off that somebody asked for.
pub fn check() -> anyhow::Result<()> {
    for name in SWITCHES {
        if let Some(value) = text(&[name]) {
            if parse_switch(&value).is_none() {
                bail!("{name} is '{value}', but has to be true or false");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_switch_is_on_or_off_and_nothing_else() {
        for on in ["true", "TRUE", "1", "yes", "on"] {
            assert_eq!(parse_switch(on), Some(true), "{on}");
        }
        for off in ["false", "0", "No", "off"] {
            assert_eq!(parse_switch(off), Some(false), "{off}");
        }
        for neither in ["ture", "enabled", "2"] {
            assert_eq!(parse_switch(neither), None, "{neither}");
        }
    }
}
