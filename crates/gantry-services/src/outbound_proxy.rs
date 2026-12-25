//! The web proxy that leads out of the organisation, where servers have no direct way.
//!
//! What is outside goes through it, and what is on the own network does not. A name counts as
//! outside unless it is listed as an exception, because it cannot be looked up: where a proxy is
//! needed, the internal name servers often do not know outside names.

use std::net::IpAddr;
use std::sync::OnceLock;

use anyhow::{ensure, Context};
use reqwest::Url;

use crate::net_guard::is_own_network;

#[derive(Debug)]
enum Exception {
    /// A host, and everything below it.
    Domain(String),
    Network(IpAddr, u8),
}

#[derive(Debug)]
struct OutboundProxy {
    url: Url,
    except: Vec<Exception>,
}

static PROXY: OnceLock<OutboundProxy> = OnceLock::new();

/// Connect to everything outside through the proxy at `url`. `except` has hosts, domains, and
/// networks, with commas in between, that are connected to directly. Call it before the first
/// connection.
pub fn use_outbound_proxy(url: &str, except: &str) -> anyhow::Result<()> {
    let proxy = OutboundProxy::parse(url, except)?;
    ensure!(PROXY.set(proxy).is_ok(), "a proxy was set before");
    Ok(())
}

/// Whether a connection to `host` goes through the proxy. It must not be looked up then.
pub fn leads_through_proxy(host: &str) -> bool {
    PROXY.get().is_some_and(|proxy| proxy.is_for(host))
}

/// Let `builder` use the proxy. Without one, `builder` keeps what the system says.
pub(crate) fn configure(builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    let Some(proxy) = PROXY.get() else {
        return builder;
    };
    let choose = |url: &Url| {
        let is_outside = url.host_str().is_some_and(|host| proxy.is_for(host));
        is_outside.then(|| proxy.url.clone())
    };
    builder.no_proxy().proxy(reqwest::Proxy::custom(choose))
}

/// Without a proxy from `use_outbound_proxy`, do not use one that the system says either.
pub(crate) fn ignore_system_proxy(builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    match PROXY.get() {
        Some(_) => builder,
        None => builder.no_proxy(),
    }
}

impl OutboundProxy {
    fn parse(url: &str, except: &str) -> anyhow::Result<Self> {
        let url = Url::parse(url.trim()).context("it is not an address")?;
        ensure!(
            matches!(url.scheme(), "http" | "https") && url.host_str().is_some(),
            "it has to look like http://proxy.example.org:8080"
        );
        let except = except.split(',').map(str::trim);
        let except = except.filter(|entry| !entry.is_empty());
        let except = except.map(|entry| {
            let (address, bits) = match entry.split_once('/') {
                Some((address, bits)) => (address, Some(bits)),
                None => (entry, None),
            };
            match (address.parse::<IpAddr>(), bits) {
                (Ok(address), bits) => {
                    let most = if address.is_ipv4() { 32 } else { 128 };
                    let bits = bits.map_or(Ok(most), str::parse).ok();
                    let bits = bits.filter(|&bits| bits <= most);
                    let bits = bits.with_context(|| format!("'{entry}' is not a network"))?;
                    Ok(Exception::Network(address, bits))
                }
                (Err(_), None) => {
                    let name = entry.trim_start_matches('*').trim_matches('.');
                    ensure!(
                        !name.is_empty(),
                        "'{entry}' would be an exception for everything"
                    );
                    Ok(Exception::Domain(name.to_ascii_lowercase()))
                }
                (Err(_), Some(_)) => anyhow::bail!("'{entry}' is not a network"),
            }
        });
        let except = except.collect::<anyhow::Result<_>>()?;
        Ok(Self { url, except })
    }

    fn is_for(&self, host: &str) -> bool {
        let host = host.trim_matches(['[', ']']).trim_end_matches('.');
        let host = host.to_ascii_lowercase();
        if let Ok(ip) = host.parse::<IpAddr>() {
            let is_excepted = self.except.iter().any(|exception| match exception {
                Exception::Network(network, bits) => contains(*network, *bits, ip),
                Exception::Domain(_) => false,
            });
            return !is_own_network(ip) && !is_excepted;
        }
        let is_excepted = self.except.iter().any(|exception| match exception {
            Exception::Domain(domain) => {
                let above = host.strip_suffix(domain.as_str());
                above.is_some_and(|above| above.is_empty() || above.ends_with('.'))
            }
            Exception::Network(..) => false,
        });
        host != "localhost" && !host.ends_with(".localhost") && !is_excepted
    }
}

fn contains(network: IpAddr, bits: u8, ip: IpAddr) -> bool {
    let differs = match (network, ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let shift = 32 - u32::from(bits);
            (u32::from(a) ^ u32::from(b)).checked_shr(shift)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let shift = 128 - u32::from(bits);
            let differs = (u128::from(a) ^ u128::from(b)).checked_shr(shift);
            differs.map(|bits| u32::from(bits != 0))
        }
        _ => return false,
    };
    // Shifting everything out means that every address is in the network.
    differs.unwrap_or(0) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_own_network_and_the_exceptions_are_reached_directly() {
        let except = ".agency.gov.au, siem.test,*.corp.test, 203.0.113.0/24, 2001:db8::/32";
        let proxy = OutboundProxy::parse("http://proxy.agency.gov.au:8080", except).unwrap();
        for outside in [
            "www.virustotal.com",
            "notagency.gov.au",
            "agency.gov.au.example.org",
            "8.8.8.8",
            "203.0.114.1",
            "[2001:db9::1]",
        ] {
            assert!(proxy.is_for(outside), "{outside}");
        }
        for direct in [
            "agency.gov.au",
            "SIEM.Agency.gov.au",
            "siem.agency.gov.au.",
            "siem.test",
            "a.siem.test",
            "misp.corp.test",
            "localhost",
            "127.0.0.1",
            "10.1.2.3",
            "[::1]",
            "203.0.113.9",
            "[2001:db8::1]",
        ] {
            assert!(!proxy.is_for(direct), "{direct}");
        }
        let everything = OutboundProxy::parse("http://p", "0.0.0.0/0").unwrap();
        assert!(!everything.is_for("8.8.8.8") && everything.is_for("example.org"));
    }

    #[test]
    fn mistakes_are_found_at_the_start() {
        for (url, except) in [
            ("proxy:8080", ""),
            ("", ""),
            ("socks5://proxy:1080", ""),
            ("http://proxy", "10.0.0.0/33"),
            ("http://proxy", "agency/8"),
            ("http://proxy", "*"),
        ] {
            assert!(OutboundProxy::parse(url, except).is_err(), "{url} {except}");
        }
    }
}
