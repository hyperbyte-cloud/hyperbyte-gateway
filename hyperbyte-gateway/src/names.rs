//! DNS names from the configuration, looked up.

use std::time::Duration;

pub(crate) async fn resolve(name: &str) -> Result<Vec<std::net::IpAddr>, String> {
    let found = match tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host((name, 0))).await {
        Ok(Ok(found)) => found.map(|a| a.ip().to_canonical()).collect::<std::collections::BTreeSet<_>>(),
        Ok(Err(err)) => return Err(format!("{name}: {err}")),
        Err(_) => return Err(format!("{name}: timed out")),
    };
    let (usable, own): (Vec<_>, Vec<_>) = found.into_iter().partition(may_be_a_backend);
    if !own.is_empty() {
        log::error!("{name}: {own:?} not used: loopback and link-local addresses are the gateway's own");
    }
    Ok(usable)
}

/// Kubernetes refuses these in EndpointSlices. Through a name they would lead to ports inside
/// the gateway's pod, or to the cloud's metadata service.
pub(crate) fn may_be_a_backend(ip: &std::net::IpAddr) -> bool {
    let link_local = match ip {
        std::net::IpAddr::V4(v4) => v4.is_link_local() || v4.is_broadcast(),
        std::net::IpAddr::V6(v6) => v6.segments()[0] & 0xffc0 == 0xfe80,
    };
    // Amazon's metadata service over IPv6 is in a private range.
    let metadata = *ip == std::net::IpAddr::V6(std::net::Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254));
    !(metadata || ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || link_local)
}
