use k8s_openapi::api::core::v1::LoadBalancerIngress;
use k8s_openapi::api::networking::v1::{IngressLoadBalancerIngress, IngressLoadBalancerStatus, IngressStatus};

/// Addresses from a Service's load balancer status, in the order ingress-nginx publishes them.
pub fn publish_addresses(ingresses: &[LoadBalancerIngress]) -> Vec<IngressLoadBalancerIngress> {
    ingresses
        .iter()
        .map(|item| IngressLoadBalancerIngress {
            hostname: item.hostname.clone(),
            ip: item.ip.clone(),
            ports: None,
        })
        .collect()
}

/// The addresses to publish: the Service's, or `--status-address` when it has none
/// (bare metal, kind), like ingress-nginx's `--publish-status-address`.
pub fn with_status_address(addresses: Vec<IngressLoadBalancerIngress>, fallback: Option<&str>) -> Vec<IngressLoadBalancerIngress> {
    match (addresses.is_empty(), fallback) {
        (true, Some(ip)) => vec![IngressLoadBalancerIngress { hostname: None, ip: Some(ip.to_string()), ports: None }],
        _ => addresses,
    }
}

pub fn status_from_addresses(addresses: Vec<IngressLoadBalancerIngress>) -> IngressStatus {
    IngressStatus {
        load_balancer: Some(IngressLoadBalancerStatus {
            ingress: Some(addresses),
        }),
    }
}

pub fn status_changed(current: Option<&IngressStatus>, addresses: &[IngressLoadBalancerIngress]) -> bool {
    let Some(current) = current else {
        return !addresses.is_empty();
    };
    let existing = current
        .load_balancer
        .as_ref()
        .and_then(|lb| lb.ingress.as_ref());
    existing.map(|items| {
        items.len() != addresses.len()
            || items.iter().zip(addresses).any(|(have, want)| {
                have.ip != want.ip || have.hostname != want.hostname
            })
    }).unwrap_or(true)
}

#[cfg(test)]
mod published_tests {
    use super::*;

    fn ip(s: &str) -> IngressLoadBalancerIngress {
        IngressLoadBalancerIngress { hostname: None, ip: Some(s.into()), ports: None }
    }

    #[test]
    fn the_status_address_stands_in_when_the_service_has_none() {
        assert_eq!(with_status_address(vec![], Some("10.0.0.1")), vec![ip("10.0.0.1")]);
        assert_eq!(with_status_address(vec![ip("203.0.113.7")], Some("10.0.0.1")), vec![ip("203.0.113.7")], "the Service's own address wins");
        assert_eq!(with_status_address(vec![], None), vec![]);
    }
}
