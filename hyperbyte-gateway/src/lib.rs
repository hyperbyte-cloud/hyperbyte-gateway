//! Ingress controller and Pingora data plane that succeeds community ingress-nginx.

// A panic is for bugs, and the compiler can rule most of those out: handle the case instead.
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod access;
pub mod audit;
mod client_cert;
pub mod controller;
pub mod health;
pub mod metrics;
mod names;
mod origin;
pub mod plan;
pub mod runtime;
mod template;

use std::net::SocketAddr;
use std::sync::Arc;

use arc_swap::ArcSwap;

use crate::plan::LimitState;
use crate::plan::{BackendHandle, BackendSet, HostRoute, LbPolicy, Limits, PathKind, PathRule, Plan, Protocol};

/// One host, one prefix, round-robin backends. Used by the static CLI and the benchmark.
pub fn static_plan(host: &str, path: &str, upstreams: Vec<SocketAddr>, https_port: u16) -> Plan {
    let id = "static/upstream".to_string();
    let set = BackendSet::new(id.clone(), upstreams, LbPolicy::RoundRobin, Protocol::Http);
    let mut plan = Plan::empty();
    plan.https_port = https_port;
    plan.ssl_redirect = false;
    plan.backends.insert(id.clone(), BackendHandle::new(set));
    let host_name = host.to_ascii_lowercase();
    plan.hosts.push(HostRoute {
        name: host_name.clone(),
        gateway: String::new(),
        tls: false,
        multi_label: false,
        client_auth: None,
        paths: vec![PathRule {
            kind: if path == "/" { PathKind::Prefix("/".into()) } else { PathKind::Prefix(path.to_string()) },
            path_label: path.to_string(),
            backend: id,
            rewrite: None,
            app_root: None,
            force_ssl_redirect: false,
            ssl_redirect: Some(false),
            connect_timeout: None,
            read_timeout: None,
            send_timeout: None,
            body_limit: None,
            next_upstream: Default::default(),
            proxy_buffer_size: None,
            proxy_ssl_verify: false,
            canary: None,
            affinity: None,
            cors: None,
            whitelist: Vec::new(),
            denylist: Vec::new(),
            external: None,
            satisfy_any: false,
            open: false,
            elsewhere: None,
            auth: None,
            denied: false,
            headers: Vec::new(),
            request_headers: crate::plan::HeaderMod::default(),
            redirect: None,
            ingress: "static".into(),
            namespace: "static".into(),
            service: "upstream".into(),
            limits: Arc::new(LimitState::from_limits(Limits::default())),
            metrics: crate::metrics::route("static", "static", "upstream", path),
        }],
    });
    if host_name.is_empty() {
        plan.catch_alls.push(0);
    } else {
        plan.exact_hosts.insert(host_name, vec![0]);
    }
    plan
}

pub fn share(plan: Plan) -> Arc<ArcSwap<Plan>> {
    Arc::new(ArcSwap::from_pointee(plan))
}

/// The address to listen on for every IPv6 and IPv4 client, or every IPv4 client where the
/// host has no IPv6.
pub fn any_address(port: u16) -> std::net::SocketAddr {
    match std::net::TcpListener::bind((std::net::Ipv6Addr::UNSPECIFIED, 0)) {
        Ok(_) => (std::net::Ipv6Addr::UNSPECIFIED, port).into(),
        Err(_) => (std::net::Ipv4Addr::UNSPECIFIED, port).into(),
    }
}

/// A listener on every IPv6 and IPv4 address; on IPv4 alone where the host has no IPv6.
pub(crate) async fn listen_everywhere(port: u16) -> std::io::Result<tokio::net::TcpListener> {
    match tokio::net::TcpListener::bind((std::net::Ipv6Addr::UNSPECIFIED, port)).await {
        Ok(listener) => Ok(listener),
        Err(_) => tokio::net::TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, port)).await,
    }
}
