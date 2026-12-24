//! Works out which address a request came from when there is a load balancer or reverse proxy in
//! front of Gantry.
//!
//! Limits on sign-in attempts and requests are counted per address. Behind a proxy every request
//! comes from the proxy, so without this everyone shares one count, and one person guessing
//! passwords locks out the rest.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use anyhow::{bail, Context, Result};
use axum::extract::ConnectInfo;
use axum::http::{Extensions, HeaderMap};

use crate::TlsPeerAddr;

/// The address that a request came from, as far as Gantry can tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientIp(pub IpAddr);

/// Proxies whose `X-Forwarded-For` header is believed. Anyone can send that header, so it is ignored
/// from every other address.
#[derive(Debug, Clone, Default)]
pub struct TrustedProxies(Vec<(IpAddr, u8)>);

impl TrustedProxies {
    /// Read a comma-separated list of addresses and CIDR ranges.
    pub fn parse(list: &str) -> Result<Self> {
        list.split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(|entry| {
                let (address, length) = entry.split_once('/').unwrap_or((entry, ""));
                let address: IpAddr = address
                    .parse()
                    .with_context(|| format!("'{entry}' is not an IP address or CIDR range"))?;
                let longest = if address.is_ipv4() { 32 } else { 128 };
                let length = if entry.contains('/') {
                    length
                        .parse()
                        .ok()
                        .filter(|length| *length <= longest)
                        .with_context(|| format!("'{entry}' has an invalid prefix length"))?
                } else {
                    longest
                };
                if length == 0 {
                    bail!(
                        "'{entry}' would trust every address, so anyone could pretend to be anyone"
                    );
                }
                Ok((address, length))
            })
            .collect::<Result<_>>()
            .map(Self)
    }

    fn contains(&self, ip: IpAddr) -> bool {
        self.0.iter().any(|(network, length)| match (network, ip) {
            (IpAddr::V4(network), IpAddr::V4(ip)) => {
                (network.to_bits() ^ ip.to_bits()).leading_zeros() >= u32::from(*length)
            }
            (IpAddr::V6(network), IpAddr::V6(ip)) => {
                (network.to_bits() ^ ip.to_bits()).leading_zeros() >= u32::from(*length)
            }
            _ => false,
        })
    }

    /// Follow `X-Forwarded-For` back from `peer` for as long as each step is a trusted proxy.
    fn client(&self, peer: IpAddr, headers: &HeaderMap) -> IpAddr {
        let mut client = peer.to_canonical();
        if !self.contains(client) {
            return client;
        }
        let hops: Vec<&str> = headers
            .get_all("x-forwarded-for")
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(','))
            .collect();
        // Each proxy adds the address it saw to the end, so only the end can be relied on.
        for hop in hops.into_iter().rev() {
            let Some(ip) = parse_hop(hop.trim()) else {
                break;
            };
            client = ip.to_canonical();
            if !self.contains(client) {
                break;
            }
        }
        client
    }

    pub(crate) fn client_of(
        &self,
        extensions: &Extensions,
        headers: &HeaderMap,
    ) -> Option<ClientIp> {
        // The native TLS listener records the peer under a type of its own.
        let peer = extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|peer| peer.0)
            .or_else(|| {
                extensions
                    .get::<ConnectInfo<TlsPeerAddr>>()
                    .map(|peer| peer.0 .0)
            })?;
        Some(ClientIp(self.client(peer.ip(), headers)))
    }
}

/// Some proxies add the port as well.
fn parse_hop(hop: &str) -> Option<IpAddr> {
    hop.parse()
        .ok()
        .or_else(|| hop.parse::<SocketAddr>().ok().map(|addr| addr.ip()))
        .or_else(|| hop.strip_prefix('[')?.strip_suffix(']')?.parse().ok())
}

impl ClientIp {
    /// What to count requests under. One household or office gets a whole /64 of IPv6 addresses, and
    /// could otherwise use a new one for every attempt.
    pub(crate) fn rate_key(self) -> String {
        match self.0 {
            IpAddr::V4(ip) => ip.to_string(),
            IpAddr::V6(ip) => {
                let network = ip.to_bits() & !u128::from(u64::MAX);
                format!("{}/64", Ipv6Addr::from_bits(network))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(trusted: &str, peer: &str, forwarded: &[&str]) -> String {
        let mut headers = HeaderMap::new();
        for value in forwarded {
            headers.append("x-forwarded-for", value.parse().unwrap());
        }
        TrustedProxies::parse(trusted)
            .unwrap()
            .client(peer.parse().unwrap(), &headers)
            .to_string()
    }

    #[test]
    fn the_header_is_only_believed_from_a_trusted_proxy() {
        assert_eq!(client("", "203.0.113.9", &["198.51.100.1"]), "203.0.113.9");
        assert_eq!(
            client("10.0.0.0/8", "203.0.113.9", &["198.51.100.1"]),
            "203.0.113.9"
        );
        assert_eq!(
            client("10.0.0.0/8", "10.1.2.3", &["198.51.100.1"]),
            "198.51.100.1"
        );
        assert_eq!(client("10.0.0.0/8", "10.1.2.3", &[]), "10.1.2.3");
        assert_eq!(
            client("10.0.0.0/8", "::ffff:10.1.2.3", &["198.51.100.1"]),
            "198.51.100.1"
        );
    }

    #[test]
    fn a_client_cannot_choose_its_own_address() {
        // The client sent the first address itself. The proxy added the second.
        for forwarded in [&["1.1.1.1, 198.51.100.1"][..], &["1.1.1.1", "198.51.100.1"]] {
            assert_eq!(client("10.0.0.0/8", "10.1.2.3", forwarded), "198.51.100.1");
        }
        // Nor hide behind something unreadable.
        assert_eq!(
            client("10.0.0.0/8", "10.1.2.3", &["1.1.1.1, unknown"]),
            "10.1.2.3"
        );
        // Two proxies in a row.
        let chain = ["1.1.1.1, 198.51.100.1, 10.9.9.9"];
        assert_eq!(client("10.0.0.0/8", "10.1.2.3", &chain), "198.51.100.1");
    }

    #[test]
    fn ports_and_ipv6_are_understood() {
        assert_eq!(
            client("10.0.0.1", "10.0.0.1", &["198.51.100.1:4711"]),
            "198.51.100.1"
        );
        assert_eq!(
            client("fd00::/8", "fd00::1", &["[2001:db8::7]:443"]),
            "2001:db8::7"
        );
        assert_eq!(
            client("fd00::/8", "fd00::1", &["[2001:db8::7]"]),
            "2001:db8::7"
        );
        let key = |ip: &str| ClientIp(ip.parse().unwrap()).rate_key();
        assert_eq!(key("2001:db8::7"), key("2001:db8::ffff:1"));
        assert_ne!(key("2001:db8::7"), key("2001:db8:0:1::7"));
        assert_ne!(key("198.51.100.1"), key("198.51.100.2"));
    }

    #[test]
    fn mistakes_in_the_setting_are_refused() {
        for wrong in [
            "proxy.local",
            "10.0.0.0/33",
            "10.0.0.0/",
            "0.0.0.0/0",
            "::/0",
        ] {
            assert!(TrustedProxies::parse(wrong).is_err(), "{wrong}");
        }
        assert_eq!(
            TrustedProxies::parse(" 10.0.0.1 , fd00::/8,")
                .unwrap()
                .0
                .len(),
            2
        );
    }
}
