//! Which addresses Gantry may be told to connect to.
//!
//! People type in the addresses of scanners, SIEMs, identity providers, and file servers. None of
//! those is a cloud metadata service, which hands out credentials to anything that asks.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{bail, ensure, Context};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};

use crate::outbound_proxy::{self, leads_through_proxy};

/// Metadata services outside 169.254.0.0/16: Alibaba, AWS, Google, and Oracle.
const METADATA_V4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 200);
const METADATA_V6: [Ipv6Addr; 3] = [
    Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254),
    Ipv6Addr::new(0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254),
    Ipv6Addr::new(0xfd00, 0x00c1, 0, 0, 0, 0, 0xa9fe, 0xa9fe),
];

/// Whether `host` names a cloud metadata service. `host` has no brackets around an IPv6 address.
pub fn is_metadata_host(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if let Ok(ip) = host.parse::<IpAddr>() {
        return is_metadata_ip(ip);
    }
    matches!(
        host.as_str(),
        "metadata"
            | "instance-data"
            | "instance-data.ec2.internal"
            | "metadata.azure.internal"
            | "metadata.google.internal"
            | "metadata.goog"
    ) || host.ends_with(".metadata.google.internal")
        || host.ends_with(".metadata.goog")
}

fn is_metadata_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4 == METADATA_V4
                || v4 == Ipv4Addr::new(169, 254, 169, 254)
                || v4 == Ipv4Addr::new(169, 254, 170, 2)
        }
        IpAddr::V6(v6) => METADATA_V6.contains(&v6),
    }
}

/// Whether `ip` cannot be a server on the operator's own network either: metadata, link-local,
/// multicast, and unspecified addresses, however they are written. Private addresses are fine.
pub fn is_never_a_server(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4 == METADATA_V4 || v4.octets()[0] == 0 || v4.is_link_local() || v4.octets()[0] >= 224
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = embedded_ipv4(v6) {
                return is_never_a_server(IpAddr::V4(v4));
            }
            v6.is_unspecified()
                || METADATA_V6.contains(&v6)
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                || v6.is_multicast()
        }
    }
}

/// The IPv4 address that connecting to `v6` can end up at: IPv4-mapped, IPv4-compatible,
/// IPv4-translated, NAT64, and 6to4 addresses.
fn embedded_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    let from = |high: u16, low: u16| {
        let ([a, b], [c, d]) = (high.to_be_bytes(), low.to_be_bytes());
        Some(Ipv4Addr::new(a, b, c, d))
    };
    match v6.segments() {
        [0, 0, 0, 0, 0, 0, 0, 0 | 1] => None,
        [0, 0, 0, 0, 0, 0 | 0xffff, high, low]
        | [0, 0, 0, 0, 0xffff, 0, high, low]
        | [0x0064, 0xff9b, 0, 0, 0, 0, high, low]
        | [0x0064, 0xff9b, 1, _, _, _, high, low]
        | [0x2002, high, low, _, _, _, _, _] => from(high, low),
        _ => None,
    }
}

/// Whether `ip` is in a range that is reserved for something other than ordinary servers, or is an
/// IPv6 address with an IPv4 one inside it. Loopback and RFC 1918 addresses are not.
pub fn is_special_purpose(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            // "This network", and shared address space (100.64.0.0/10).
            a == 0
                || (a == 100 && (b & 0xc0) == 64)
                || v4.is_link_local()
                // Protocol assignments, TEST-NET-1, and the 6to4 relay.
                || (a == 192 && ((b == 0 && (c == 0 || c == 2)) || (b == 88 && c == 99)))
                // Benchmarking, TEST-NET-2, and TEST-NET-3.
                || (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100)))
                || (a == 203 && b == 0 && c == 113)
                // Multicast, reserved, and broadcast.
                || a >= 224
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            v6.is_unspecified()
                || embedded_ipv4(v6).is_some()
                // Discard-only.
                || s[0..4] == [0x0100, 0, 0, 0]
                // Teredo, documentation, and benchmarking.
                || (s[0] == 0x2001 && (s[1] == 0 || s[1] == 0x0db8 || (s[1] == 2 && s[2] == 0)))
                // Unique local (AWS's metadata service is one), link-local, and site-local.
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] & 0xffc0) == 0xfec0
                || v6.is_multicast()
        }
    }
}

/// Whether `ip` is not a public address.
pub fn is_non_global(ip: IpAddr) -> bool {
    is_special_purpose(ip)
        || match ip {
            IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
            IpAddr::V6(v6) => v6.is_loopback(),
        }
}

/// Whether `ip` is on this machine or on a private network, so that what is sent there does not
/// leave the organisation.
pub fn is_own_network(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_own_network(IpAddr::V4(v4)),
            None => {
                let is_unique_local = (v6.segments()[0] & 0xfe00) == 0xfc00;
                v6.is_loopback() || (is_unique_local && !METADATA_V6.contains(&v6))
            }
        },
    }
}

struct Authorities {
    pem: Vec<u8>,
    certificates: Vec<reqwest::Certificate>,
}

static EXTRA_AUTHORITIES: OnceLock<Authorities> = OnceLock::new();

/// Trust the certificate authorities in `pem` as well as the public ones, wherever Gantry connects
/// to with TLS. Call it before the first connection. Returns how many there are.
pub fn trust_authorities(pem: Vec<u8>) -> anyhow::Result<usize> {
    let certificates = reqwest::Certificate::from_pem_bundle(&pem)?;
    ensure!(!certificates.is_empty(), "there is no certificate in it");
    let mut trial = reqwest::Client::builder();
    for certificate in &certificates {
        trial = trial.add_root_certificate(certificate.clone());
    }
    trial.build().context("a certificate cannot be used")?;
    let count = certificates.len();
    let authorities = Authorities { pem, certificates };
    ensure!(
        EXTRA_AUTHORITIES.set(authorities).is_ok(),
        "authorities were added before"
    );
    Ok(count)
}

/// The authorities that `trust_authorities` added, in PEM format.
pub fn extra_authorities() -> Option<&'static [u8]> {
    EXTRA_AUTHORITIES.get().map(|a| a.pem.as_slice())
}

/// Every HTTPS client starts here, so that all of them trust the same authorities and use the same
/// way out.
pub fn http_client() -> reqwest::ClientBuilder {
    let extra = EXTRA_AUTHORITIES.get().map(|a| a.certificates.as_slice());
    let builder = reqwest::Client::builder();
    extra.unwrap_or_default().iter().cloned().fold(
        outbound_proxy::configure(builder),
        reqwest::ClientBuilder::add_root_certificate,
    )
}

/// Like `http_client`, for clients that connect to addresses that were checked before. A proxy that
/// only the system knows of would lead elsewhere.
pub fn pinned_http_client() -> reqwest::ClientBuilder {
    outbound_proxy::ignore_system_proxy(http_client())
}

/// A client for a server that the operator set up, on their own network or elsewhere, and whether it
/// is on their own. It connects only to the addresses that the name in `base_url` has now.
pub async fn client_for(
    base_url: &str,
    timeout: Duration,
) -> anyhow::Result<(reqwest::Client, bool)> {
    let url = reqwest::Url::parse(base_url)
        .with_context(|| format!("'{base_url}' is not an address of a server"))?;
    ensure!(
        matches!(url.scheme(), "http" | "https"),
        "'{base_url}' does not start with http:// or https://"
    );
    let host = url.host_str().unwrap_or_default();
    let name = host.trim_matches(['[', ']']).trim_end_matches('.');
    if name.is_empty() || is_metadata_host(name) {
        bail!("Gantry does not connect to '{host}' (SSRF policy)");
    }
    let base = http_client()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none());
    if leads_through_proxy(name) {
        return Ok((base.build()?, false));
    }
    let port = url.port_or_known_default().unwrap_or(443);
    let lookup = tokio::net::lookup_host((name, port));
    let found: Vec<SocketAddr> = tokio::time::timeout(Duration::from_secs(5), lookup)
        .await
        .with_context(|| format!("the name '{host}' could not be looked up in time"))?
        .with_context(|| format!("the name '{host}' could not be looked up"))?
        .collect();
    ensure!(!found.is_empty(), "the name '{host}' has no address");
    check_resolved(host, &found).map_err(|why| anyhow::anyhow!("{why} (SSRF policy)"))?;
    let is_own = found.iter().all(|addr| is_own_network(addr.ip()));
    let base = match is_own {
        true => outbound_proxy::ignore_system_proxy(base),
        false => base,
    };
    Ok((base.resolve_to_addrs(host, &found).build()?, is_own))
}

/// Looks names up as usual, and refuses any that lead to an address that is never a server
/// ([`is_never_a_server`]). It runs for each connection, so a name cannot pass a check and then
/// change. Addresses written into a URL are not looked up; check those with [`is_metadata_host`].
#[derive(Debug, Default, Clone, Copy)]
pub struct GuardedResolver;

impl Resolve for GuardedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let found: Vec<SocketAddr> =
                tokio::net::lookup_host((name.as_str(), 0)).await?.collect();
            check_resolved(name.as_str(), &found)?;
            Ok(Box::new(found.into_iter()) as Addrs)
        })
    }
}

fn check_resolved(name: &str, found: &[SocketAddr]) -> Result<(), String> {
    match found.iter().find(|addr| is_never_a_server(addr.ip())) {
        Some(addr) => Err(format!(
            "'{name}' leads to {}, which Gantry does not connect to",
            addr.ip()
        )),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(raw: &str) -> IpAddr {
        raw.parse().unwrap()
    }

    /// Every way to write the usual metadata address.
    const DISGUISED: [&str; 7] = [
        "169.254.169.254",
        "::ffff:169.254.169.254",
        "::169.254.169.254",
        "::ffff:0:a9fe:a9fe",
        "64:ff9b::169.254.169.254",
        "64:ff9b:1::a9fe:a9fe",
        "2002:a9fe:a9fe::1",
    ];

    #[test]
    fn metadata_addresses_are_never_servers() {
        for raw in DISGUISED.into_iter().chain([
            "100.100.100.200",
            "169.254.170.2",
            "fd00:ec2::254",
            "fd20:ce::254",
            "fd00:c1::a9fe:a9fe",
            "fe80::1",
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "255.255.255.255",
            "ff02::1",
        ]) {
            assert!(is_never_a_server(ip(raw)), "{raw}");
            assert!(is_special_purpose(ip(raw)), "{raw}");
            assert!(is_non_global(ip(raw)), "{raw}");
        }
    }

    #[test]
    fn servers_on_the_operators_network_are_allowed() {
        for raw in [
            "127.0.0.1",
            "::1",
            "10.1.2.3",
            "192.168.1.5",
            "100.64.1.2",
            "fd12:3456::1",
            "::ffff:10.0.0.1",
            "8.8.8.8",
            "2606:4700::1111",
        ] {
            assert!(!is_never_a_server(ip(raw)), "{raw}");
        }
        for raw in ["127.0.0.1", "10.1.2.3", "::1"] {
            assert!(!is_special_purpose(ip(raw)), "{raw}");
            assert!(is_non_global(ip(raw)), "{raw}");
        }
        for raw in ["8.8.8.8", "2606:4700::1111"] {
            assert!(!is_non_global(ip(raw)), "{raw}");
        }
    }

    #[test]
    fn metadata_hosts_are_known_by_name_and_address() {
        for host in [
            "metadata",
            "Metadata.Google.Internal.",
            "x.metadata.goog",
            "instance-data.ec2.internal",
            "169.254.169.254",
            "100.100.100.200",
            "fd00:ec2::254",
        ] {
            assert!(is_metadata_host(host), "{host}");
        }
        assert!(!is_metadata_host("metadata.example.org"));
        assert!(!is_metadata_host("10.0.0.1"));
    }

    #[tokio::test]
    async fn a_name_that_leads_to_a_metadata_service_is_refused() {
        let ok: SocketAddr = "10.0.0.1:0".parse().unwrap();
        let bad: SocketAddr = "169.254.169.254:0".parse().unwrap();
        assert!(check_resolved("files.example.org", &[ok]).is_ok());
        let err = check_resolved("files.example.org", &[ok, bad]).unwrap_err();
        assert!(err.contains("169.254.169.254"), "{err}");

        let mut local = GuardedResolver
            .resolve("localhost".parse().unwrap())
            .await
            .unwrap();
        assert!(local.next().unwrap().ip().is_loopback());
    }

    #[test]
    fn private_addresses_are_the_own_network() {
        for raw in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "::1",
            "fd12:3456::1",
            "::ffff:10.0.0.5",
        ] {
            assert!(is_own_network(ip(raw)), "{raw}");
        }
        for raw in [
            "8.8.8.8",
            "172.32.0.1",
            "100.64.0.1",
            "2001:4860:4860::8888",
            "::ffff:8.8.8.8",
            "fd00:ec2::254",
        ] {
            assert!(!is_own_network(ip(raw)), "{raw}");
        }
    }

    #[tokio::test]
    async fn a_client_connects_to_servers_and_to_nothing_else() {
        let ask = |url: &'static str| client_for(url, Duration::from_secs(1));
        assert!(ask("http://127.0.0.1:1").await.unwrap().1);
        assert!(ask("https://10.0.0.5/api").await.unwrap().1);
        assert!(!ask("https://1.1.1.1").await.unwrap().1);
        for refused in [
            "ftp://10.0.0.5",
            "http://169.254.169.254/",
            "http://metadata.google.internal./",
            "http://[fd00:ec2::254]/",
            "http://[::ffff:169.254.169.254]/",
            "10.0.0.5",
        ] {
            assert!(ask(refused).await.is_err(), "{refused}");
        }
    }
}
