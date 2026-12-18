//! Ingress controller and Pingora data plane that succeeds community ingress-nginx.

pub mod audit;
pub mod controller;
pub mod health;
pub mod metrics;
pub mod plan;
pub mod runtime;

use std::net::SocketAddr;
use std::sync::Arc;

use arc_swap::ArcSwap;

use crate::plan::{BackendHandle, BackendSet, HostRoute, LbPolicy, Limits, PathKind, PathRule, Plan, Protocol};
use crate::plan::LimitState;

/// One host, one prefix, round-robin backends. Used by the static CLI and the benchmark.
pub fn static_plan(host: &str, path: &str, upstreams: Vec<SocketAddr>, https_port: u16) -> Plan {
    let id = "static/upstream".to_string();
    let set = BackendSet::new(
        id.clone(),
        upstreams,
        LbPolicy::RoundRobin,
        Protocol::Http,
        Limits::default(),
    );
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
        paths: vec![PathRule {
            kind: if path == "/" {
                PathKind::Prefix("/".into())
            } else {
                PathKind::Prefix(path.to_string())
            },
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
            auth: None,
            headers: Vec::new(),
            request_headers: crate::plan::HeaderMod::default(),
            redirect: None,
            ingress: "static".into(),
            namespace: "static".into(),
            service: "upstream".into(),
            limits: Arc::new(LimitState::from_limits(Limits::default())),
            requests_ok: crate::metrics::counter("static", "static", "upstream", 200, path),
        }],
        default_backend: None,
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
