//! Gateway API Core compiled into the same [`Plan`] as Ingress.
//!
//! Core here is GatewayClass, Gateway HTTP and HTTPS listeners, TLS secrets,
//! parentRef attachment, hostname intersection, path Prefix and Exact, exact
//! header matches, weighted Service backendRefs, RequestHeaderModifier,
//! RequestRedirect, and ReferenceGrant. Extended filters are ignored.

use std::collections::HashMap;
use std::net::SocketAddr;

use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::Resource;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::controller::compile::{secret_cert, service_endpoints, service_has_port, ClusterView, WatchConfig};
use crate::plan::{
    BackendHandle, BackendSet, HeaderMod, HostRoute, LbPolicy, Limits, PathKind, PathRule, Plan, Protocol, RedirectPath, RequestRedirect,
};

const GROUP: &str = "gateway.networking.k8s.io";

#[derive(Clone, Debug, Default)]
pub struct GatewayReport {
    pub classes: Vec<StatusUpdate>,
    pub gateways: Vec<StatusUpdate>,
    pub routes: Vec<StatusUpdate>,
}

#[derive(Clone, Debug)]
pub struct StatusUpdate {
    pub namespace: Option<String>,
    pub name: String,
    pub status: Value,
}

/// Shared mode: every Gateway answers on the controller's own address. When there is
/// exactly one Gateway, connections to that address see only its routes.
pub fn bind_gateway_addresses(
    plan: &mut Plan,
    report: &mut GatewayReport,
    addresses: &[k8s_openapi::api::networking::v1::IngressLoadBalancerIngress],
) {
    plan.gateway_ips.clear();
    let only = (report.gateways.len() == 1).then(|| {
        let gw = &report.gateways[0];
        format!("{}/{}", gw.namespace.as_deref().unwrap_or(""), gw.name)
    });
    for item in addresses {
        if let (Some(id), Some(ip)) = (&only, item.ip.as_deref().and_then(|ip| ip.parse().ok())) {
            plan.gateway_ips.insert(ip, id.clone());
        }
    }
    for gateway in &mut report.gateways {
        set_addresses(gateway, addresses);
    }
}

/// Provisioned mode: each Gateway's address comes from its own data-plane Service,
/// keyed by `namespace/name`.
pub fn bind_provisioned_addresses(
    report: &mut GatewayReport,
    addresses: &HashMap<String, Vec<k8s_openapi::api::networking::v1::IngressLoadBalancerIngress>>,
) {
    for gateway in &mut report.gateways {
        let id = format!("{}/{}", gateway.namespace.as_deref().unwrap_or(""), gateway.name);
        set_addresses(gateway, addresses.get(&id).map(Vec::as_slice).unwrap_or(&[]));
    }
}

fn set_addresses(gateway: &mut StatusUpdate, addresses: &[k8s_openapi::api::networking::v1::IngressLoadBalancerIngress]) {
    let encoded: Vec<Value> = addresses
        .iter()
        .filter_map(|item| match (&item.ip, &item.hostname) {
            (Some(ip), _) => Some(json!({"type": "IPAddress", "value": ip})),
            (None, Some(host)) => Some(json!({"type": "Hostname", "value": host})),
            _ => None,
        })
        .collect();
    if encoded.is_empty() {
        mark_unaddressed(gateway);
    } else {
        gateway.status["addresses"] = json!(encoded);
    }
}

fn mark_unaddressed(gateway: &mut StatusUpdate) {
    let Some(conditions) = gateway.status.get_mut("conditions").and_then(|c| c.as_array_mut()) else {
        return;
    };
    for condition in conditions {
        if condition.get("type").and_then(|t| t.as_str()) == Some("Programmed")
            && condition.get("status").and_then(|s| s.as_str()) == Some("True")
        {
            condition["status"] = json!("False");
            condition["reason"] = json!("AddressNotAssigned");
            condition["message"] = json!("gateway address is not published yet");
        }
    }
}

pub fn merge(plan: &mut Plan, cfg: &WatchConfig, view: &ClusterView<'_>) -> GatewayReport {
    let mut report = GatewayReport::default();
    let mut accepted_classes = Vec::new();
    for class in view.gateway_classes {
        if class.spec.controller_name != cfg.controller_name {
            continue;
        }
        let name = class.metadata.name.clone().unwrap_or_default();
        if name.is_empty() {
            continue;
        }
        accepted_classes.push(name.clone());
        let generation = class.metadata.generation.unwrap_or(0);
        report.classes.push(StatusUpdate {
            namespace: None,
            name,
            status: json!({
                "conditions": [condition("Accepted", "True", "Accepted", "gateway class is accepted", generation)]
            }),
        });
    }
    if accepted_classes.is_empty() {
        return report;
    }

    let mut routes: Vec<&HTTPRoute> = view.http_routes.iter().collect();
    routes.sort_by(|left, right| {
        created(&left.metadata).cmp(&created(&right.metadata)).then_with(|| meta_name(&left.metadata).cmp(&meta_name(&right.metadata)))
    });

    let mut route_parents: HashMap<(String, String), Vec<Value>> = HashMap::new();
    for gateway in view.gateways {
        let class_name = gateway.spec.gateway_class_name.as_str();
        if !accepted_classes.iter().any(|name| name == class_name) {
            continue;
        }
        let gw_ns = gateway.metadata.namespace.clone().unwrap_or_default();
        let gw_name = gateway.metadata.name.clone().unwrap_or_default();
        if gw_name.is_empty() {
            continue;
        }
        let generation = gateway.metadata.generation.unwrap_or(0);
        let mut listeners = Vec::new();
        let mut all_programmed = true;
        let mut all_accepted = true;
        let mut any_accepted = false;
        let unavailable = if cfg.provisioned() { crate::controller::provision::listener_ports(gateway).unavailable } else { Vec::new() };
        for listener in &gateway.spec.listeners {
            if unavailable.contains(&listener.name) {
                // A data plane serves one HTTP and one HTTPS port.
                let outcome = ListenerOutcome {
                    accepted: false,
                    programmed: false,
                    resolved: true,
                    resolved_reason: "ResolvedRefs".into(),
                    accepted_reason: "PortUnavailable".into(),
                    attached: 0,
                    supported_kinds: supported_route_kinds(listener).0,
                };
                all_accepted = false;
                all_programmed = false;
                listeners.push(listener_status(listener, &outcome, generation));
                continue;
            }
            let outcome = program_listener(plan, view, cfg, gateway, listener, &routes, &gw_ns, &gw_name, &mut route_parents);
            if outcome.accepted {
                any_accepted = true;
            } else {
                all_accepted = false;
            }
            if !outcome.programmed {
                all_programmed = false;
            }
            listeners.push(listener_status(listener, &outcome, generation));
        }
        let (accepted_status, accepted_reason) = if all_accepted {
            ("True", "Accepted")
        } else if any_accepted {
            ("True", "ListenersNotValid")
        } else {
            ("False", "ListenersNotValid")
        };
        let (programmed_status, programmed_reason) = if all_programmed { ("True", "Programmed") } else { ("False", "Invalid") };
        report.gateways.push(StatusUpdate {
            namespace: Some(gw_ns),
            name: gw_name,
            status: json!({
                "conditions": [
                    condition("Accepted", accepted_status, accepted_reason, "gateway accepted by hyperbyte-gateway", generation),
                    condition("Programmed", programmed_status, programmed_reason, "listeners evaluated", generation),
                ],
                "listeners": listeners,
            }),
        });
    }
    note_unmatched_parents(view, cfg, &routes, &accepted_classes, &mut route_parents);
    for ((namespace, name), parents) in route_parents {
        report.routes.push(StatusUpdate { namespace: Some(namespace), name, status: json!({ "parents": parents }) });
    }
    report
}

fn note_unmatched_parents(
    view: &ClusterView<'_>,
    cfg: &WatchConfig,
    routes: &[&HTTPRoute],
    accepted_classes: &[String],
    route_parents: &mut HashMap<(String, String), Vec<Value>>,
) {
    for route in routes {
        let route_ns = route.metadata.namespace.clone().unwrap_or_default();
        let route_name = route.metadata.name.clone().unwrap_or_default();
        if route_parents.contains_key(&(route_ns.clone(), route_name.clone())) {
            continue;
        }
        let generation = route.metadata.generation.unwrap_or(0);
        for parent in route.spec.parent_refs.as_deref().unwrap_or(&[]) {
            let Some(gateway) = view.gateways.iter().find(|gateway| {
                accepted_classes.iter().any(|name| name == &gateway.spec.gateway_class_name)
                    && parent_targets(
                        parent,
                        route,
                        gateway.metadata.namespace.as_deref().unwrap_or(""),
                        gateway.metadata.name.as_deref().unwrap_or(""),
                    )
            }) else {
                continue;
            };
            let mut parent_ref = json!({
                "group": GROUP,
                "kind": "Gateway",
                "namespace": gateway.metadata.namespace.clone().unwrap_or_default(),
                "name": gateway.metadata.name.clone().unwrap_or_default(),
            });
            if let Some(section) = &parent.section_name {
                parent_ref["sectionName"] = json!(section);
            }
            if let Some(port) = parent.port {
                parent_ref["port"] = json!(port);
            }
            route_parents.entry((route_ns.clone(), route_name.clone())).or_default().push(json!({
                "parentRef": parent_ref,
                "controllerName": cfg.controller_name,
                "conditions": [
                    condition("Accepted", "False", "NoMatchingParent", "no listener matches sectionName or port", generation),
                    condition("ResolvedRefs", "True", "ResolvedRefs", "not attached", generation),
                ],
            }));
            break;
        }
    }
}

struct ListenerOutcome {
    accepted: bool,
    programmed: bool,
    resolved: bool,
    resolved_reason: String,
    accepted_reason: String,
    attached: usize,
    supported_kinds: Vec<Value>,
}

fn program_listener(
    plan: &mut Plan,
    view: &ClusterView<'_>,
    cfg: &WatchConfig,
    gateway: &Gateway,
    listener: &Listener,
    routes: &[&HTTPRoute],
    gw_ns: &str,
    gw_name: &str,
    route_parents: &mut HashMap<(String, String), Vec<Value>>,
) -> ListenerOutcome {
    let protocol = listener.protocol.to_ascii_uppercase();
    if protocol != "HTTP" && protocol != "HTTPS" {
        return ListenerOutcome {
            accepted: false,
            programmed: false,
            resolved: true,
            resolved_reason: "ResolvedRefs".into(),
            accepted_reason: "UnsupportedProtocol".into(),
            attached: 0,
            supported_kinds: Vec::new(),
        };
    }
    let (mut resolved, mut resolved_reason, cert) = resolve_listener_cert(view, gateway, listener, gw_ns);
    let (supported_kinds, kinds_ok) = supported_route_kinds(listener);
    if !kinds_ok {
        resolved = false;
        resolved_reason = "InvalidRouteKinds".into();
    }
    if let Some(found) = &cert {
        if listener.hostname.as_deref().map(str::trim).unwrap_or("").is_empty() {
            if plan.default_cert.is_none() {
                plan.default_cert = Some(std::sync::Arc::clone(found));
            }
        } else {
            let host = listener.hostname.as_deref().unwrap_or("").trim().to_ascii_lowercase();
            plan.certs.entry(host).or_insert_with(|| std::sync::Arc::clone(found));
        }
    }
    let programmed = resolved;
    let mut attached = 0usize;
    for route in routes {
        let route_ns = route.metadata.namespace.clone().unwrap_or_default();
        let route_name = route.metadata.name.clone().unwrap_or_default();
        let generation = route.metadata.generation.unwrap_or(0);
        let Some(mut attachment) = attachment_for(view, listener, route, gw_ns, gw_name) else {
            continue;
        };
        let unsupported = unsupported(route);
        if let (true, Some((message, true))) = (attachment.accepted, &unsupported) {
            attachment.accepted = false;
            attachment.reason = "UnsupportedValue".into();
            attachment.message = message.clone();
        }
        let mut conditions = vec![condition(
            "Accepted",
            if attachment.accepted { "True" } else { "False" },
            &attachment.reason,
            &attachment.message,
            generation,
        )];
        if attachment.accepted {
            let (refs_ok, refs_reason, refs_message) =
                install_route(plan, view, route, &route_ns, &route_name, &format!("{gw_ns}/{gw_name}"), &attachment.hosts, cert.as_ref());
            conditions.push(condition("ResolvedRefs", if refs_ok { "True" } else { "False" }, &refs_reason, &refs_message, generation));
            if let Some((message, _)) = &unsupported {
                conditions.push(condition("PartiallyInvalid", "True", "UnsupportedValue", message, generation));
            }
            attached += 1;
        } else {
            conditions.push(condition("ResolvedRefs", "True", "ResolvedRefs", "not attached", generation));
        }
        route_parents.entry((route_ns, route_name)).or_default().push(json!({
            "parentRef": {
                "group": GROUP,
                "kind": "Gateway",
                "namespace": gw_ns,
                "name": gw_name,
                "sectionName": listener.name,
            },
            "controllerName": cfg.controller_name,
            "conditions": conditions,
        }));
    }
    ListenerOutcome {
        accepted: protocol == "HTTP" || protocol == "HTTPS",
        programmed,
        resolved,
        resolved_reason,
        accepted_reason: "Accepted".into(),
        attached,
        supported_kinds,
    }
}

struct Attachment {
    accepted: bool,
    reason: String,
    message: String,
    hosts: Vec<String>,
}

fn attachment_for(view: &ClusterView<'_>, listener: &Listener, route: &HTTPRoute, gw_ns: &str, gw_name: &str) -> Option<Attachment> {
    let parents = route.spec.parent_refs.as_deref().unwrap_or(&[]);
    let targets_us = parents.iter().any(|parent| parent_targets(parent, route, gw_ns, gw_name));
    if !targets_us {
        return None;
    }
    let section_ok = parents.iter().any(|parent| parent_targets(parent, route, gw_ns, gw_name) && section_matches(parent, listener));
    if !section_ok {
        return None;
    }
    if !kind_allowed(listener) || !namespace_allowed(view, listener, gw_ns, route.metadata.namespace.as_deref().unwrap_or("")) {
        return Some(Attachment {
            accepted: false,
            reason: "NotAllowedByListeners".into(),
            message: "listener does not allow this route".into(),
            hosts: Vec::new(),
        });
    }
    let hosts = intersect_hosts(listener.hostname.as_deref(), route.spec.hostnames.as_deref().unwrap_or(&[]));
    if hosts.is_empty() {
        return Some(Attachment {
            accepted: false,
            reason: "NoMatchingListenerHostname".into(),
            message: "hostnames do not intersect".into(),
            hosts,
        });
    }
    Some(Attachment { accepted: true, reason: "Accepted".into(), message: "route attached".into(), hosts })
}

pub(crate) fn parent_targets(parent: &ParentRef, route: &HTTPRoute, gw_ns: &str, gw_name: &str) -> bool {
    let group = parent.group.as_deref().unwrap_or(GROUP);
    if !group.is_empty() && group != GROUP {
        return false;
    }
    let kind = parent.kind.as_deref().unwrap_or("Gateway");
    if kind != "Gateway" {
        return false;
    }
    if parent.name.as_deref() != Some(gw_name) {
        return false;
    }
    let ns = parent.namespace.as_deref().or(route.metadata.namespace.as_deref()).unwrap_or("");
    ns == gw_ns
}

fn section_matches(parent: &ParentRef, listener: &Listener) -> bool {
    if let Some(section) = parent.section_name.as_deref() {
        if section != listener.name {
            return false;
        }
    }
    if let Some(port) = parent.port {
        if port != listener.port {
            return false;
        }
    }
    true
}

fn kind_allowed(listener: &Listener) -> bool {
    !supported_route_kinds(listener).0.is_empty()
}

fn http_route_kind() -> Value {
    json!({"group": GROUP, "kind": "HTTPRoute"})
}

fn is_http_route_kind(kind: &RouteGroupKind) -> bool {
    kind.kind.as_deref() == Some("HTTPRoute") && kind.group.as_deref().map(|group| group.is_empty() || group == GROUP).unwrap_or(true)
}

/// Kinds this listener will actually attach, and whether every requested kind is one of them.
fn supported_route_kinds(listener: &Listener) -> (Vec<Value>, bool) {
    let protocol = listener.protocol.to_ascii_uppercase();
    if protocol != "HTTP" && protocol != "HTTPS" {
        return (Vec::new(), true);
    }
    let Some(kinds) = listener.allowed_routes.as_ref().and_then(|routes| routes.kinds.as_ref()) else {
        return (vec![http_route_kind()], true);
    };
    if kinds.is_empty() {
        return (vec![http_route_kind()], true);
    }
    let mut supported = Vec::new();
    let mut invalid = false;
    for kind in kinds {
        if is_http_route_kind(kind) {
            if supported.is_empty() {
                supported.push(http_route_kind());
            }
        } else {
            invalid = true;
        }
    }
    (supported, !invalid)
}

fn namespace_allowed(view: &ClusterView<'_>, listener: &Listener, gw_ns: &str, route_ns: &str) -> bool {
    let from =
        listener.allowed_routes.as_ref().and_then(|routes| routes.namespaces.as_ref()).and_then(|ns| ns.from.as_deref()).unwrap_or("Same");
    match from {
        "All" => true,
        "Selector" => {
            let selector =
                listener.allowed_routes.as_ref().and_then(|routes| routes.namespaces.as_ref()).and_then(|ns| ns.selector.as_ref());
            let Some(selector) = selector.filter(|s| s.match_labels.is_some() || s.match_expressions.is_some()) else {
                return false;
            };
            let have = view.namespaces.iter().find(|ns| ns.metadata.name.as_deref() == Some(route_ns));
            let labels = have.and_then(|ns| ns.metadata.labels.as_ref());
            selector.match_labels.iter().flatten().all(|(key, value)| labels.and_then(|labels| labels.get(key)) == Some(value))
                && selector.match_expressions.iter().flatten().all(|requirement| requirement.matches(labels))
        }
        _ => gw_ns == route_ns,
    }
}

fn intersect_hosts(listener: Option<&str>, routes: &[String]) -> Vec<String> {
    let listener = listener.map(|host| host.trim().to_ascii_lowercase()).filter(|host| !host.is_empty());
    let routes: Vec<String> = routes.iter().map(|host| host.trim().to_ascii_lowercase()).filter(|host| !host.is_empty()).collect();
    match (listener, routes.is_empty()) {
        (None, true) => vec![String::new()],
        (None, false) => routes,
        (Some(listener), true) => vec![listener],
        (Some(listener), false) => routes.into_iter().filter_map(|host| hostname_intersect(&listener, &host)).collect(),
    }
}

fn hostname_intersect(left: &str, right: &str) -> Option<String> {
    if left == right {
        return Some(left.to_string());
    }
    match (left.strip_prefix("*."), right.strip_prefix("*.")) {
        (None, None) => None,
        (Some(suffix), None) => host_matches_wildcard(right, suffix).then(|| right.to_string()),
        (None, Some(suffix)) => host_matches_wildcard(left, suffix).then(|| left.to_string()),
        (Some(left_suffix), Some(right_suffix)) => {
            if left_suffix == right_suffix || left_suffix.ends_with(&format!(".{right_suffix}")) {
                Some(left.to_string())
            } else if right_suffix.ends_with(&format!(".{left_suffix}")) {
                Some(right.to_string())
            } else {
                None
            }
        }
    }
}

fn host_matches_wildcard(host: &str, suffix: &str) -> bool {
    let Some(label) = host.strip_suffix(suffix) else {
        return false;
    };
    let Some(label) = label.strip_suffix('.') else {
        return false;
    };
    !label.is_empty()
}

#[derive(Default)]
struct BackendPlan {
    resolved: bool,
    reason: String,
    message: String,
    program: bool,
    groups: Vec<(u32, Vec<SocketAddr>)>,
    /// Weight of the references that did not resolve. Their share of requests gets a 500.
    refused: u32,
    service: String,
}

fn resolve_rule(view: &ClusterView<'_>, route_ns: &str, rule: &HTTPRouteRule) -> BackendPlan {
    let mut groups = Vec::new();
    let mut service = String::new();
    let mut refused = 0u32;
    let mut resolved = true;
    let mut reason = "ResolvedRefs".to_string();
    let mut message = "backend refs resolved".to_string();
    let refs = rule.backend_refs.as_deref().unwrap_or(&[]);
    if refs.is_empty() {
        return BackendPlan { resolved: true, reason, message, program: true, groups, refused, service };
    }
    for backend in refs {
        match resolve_one(view, route_ns, backend) {
            Ok((weight, addrs, name)) => {
                if service.is_empty() {
                    service = name;
                }
                groups.push((weight, addrs));
            }
            Err(failure) => {
                resolved = false;
                reason = failure.0;
                message = failure.1;
                refused = refused.saturating_add(ref_weight(backend));
            }
        }
    }
    BackendPlan { resolved, reason, message, program: true, groups, refused, service }
}

fn ref_weight(backend: &HTTPBackendRef) -> u32 {
    u32::try_from(backend.weight.unwrap_or(1)).unwrap_or(0)
}

fn resolve_one(
    view: &ClusterView<'_>,
    route_ns: &str,
    backend: &HTTPBackendRef,
) -> Result<(u32, Vec<SocketAddr>, String), (String, String)> {
    let kind = backend.kind.as_deref().unwrap_or("Service");
    if kind != "Service" {
        return Err(("InvalidKind".into(), format!("backend kind {kind} is not Service")));
    }
    let group = backend.group.as_deref().unwrap_or("");
    if !group.is_empty() && group != "core" {
        return Err(("InvalidKind".into(), format!("backend group {group} is not core")));
    }
    let name = backend.name.clone().unwrap_or_default();
    if name.is_empty() {
        return Err(("BackendNotFound".into(), "backend name is empty".into()));
    }
    let namespace = backend.namespace.clone().unwrap_or_else(|| route_ns.to_string());
    if !grant_allows(view, route_ns, "HTTPRoute", &namespace, "Service", &name) {
        return Err(("RefNotPermitted".into(), format!("reference grant missing for {namespace}/{name}")));
    }
    if !service_has_port(view, &namespace, &name, backend.port) {
        return Err(("BackendNotFound".into(), format!("service {namespace}/{name} port is missing")));
    }
    let weight = ref_weight(backend);
    let addrs = service_endpoints(view, &namespace, &name, backend.port);
    Ok((weight, addrs, name))
}

pub(crate) fn grant_allows(view: &ClusterView<'_>, from_ns: &str, from_kind: &str, to_ns: &str, to_kind: &str, to_name: &str) -> bool {
    if from_ns == to_ns {
        return true;
    }
    view.grants.iter().any(|grant| {
        grant.metadata.namespace.as_deref() == Some(to_ns)
            && grant
                .spec
                .from
                .iter()
                .any(|from| from.kind == from_kind && from.namespace == from_ns && (from.group.is_empty() || from.group == GROUP))
            && grant.spec.to.iter().any(|to| {
                to.kind == to_kind
                    && (to.group.as_deref().unwrap_or("").is_empty() || to.group.as_deref() == Some("core"))
                    && to.name.as_deref().map(|name| name == to_name).unwrap_or(true)
            })
    })
}

fn install_route(
    plan: &mut Plan,
    view: &ClusterView<'_>,
    route: &HTTPRoute,
    route_ns: &str,
    route_name: &str,
    gateway_id: &str,
    hosts: &[String],
    cert: Option<&std::sync::Arc<crate::plan::CertifiedKey>>,
) -> (bool, String, String) {
    if let Some(cert) = cert {
        for host in hosts {
            if host.is_empty() {
                if plan.default_cert.is_none() {
                    plan.default_cert = Some(std::sync::Arc::clone(cert));
                }
            } else {
                // Not in place of the one the host is known by: an Ingress's, or an older route's.
                plan.certs.entry(host.clone()).or_insert_with(|| std::sync::Arc::clone(cert));
            }
        }
    }
    let rules = route.spec.rules.as_deref().unwrap_or(&[]);
    let mut built = Vec::new();
    let mut resolved = true;
    let mut reason = "ResolvedRefs".to_string();
    let mut message = "backend refs resolved".to_string();
    if rules.is_empty() {
        built.push(make_rule(
            PathKind::Prefix("/".into()),
            "/",
            route_ns,
            route_name,
            &BackendPlan::default(),
            Vec::new(),
            HeaderMod::default(),
            None,
            0,
            0,
            plan,
        ));
    }
    for (index, rule) in rules.iter().enumerate() {
        let mut backends = resolve_rule(view, route_ns, rule);
        if !unsupported_filters(rule).is_empty() {
            // Serving without the filter would be wrong in a way nobody notices.
            backends.groups.clear();
        }
        if !backends.resolved {
            resolved = false;
            reason = std::mem::take(&mut backends.reason);
            message = std::mem::take(&mut backends.message);
        }
        if !backends.program {
            continue;
        }
        let redirect = rule_redirect(rule);
        let headers_mod = rule_headers(rule);
        let matches = rule.matches.as_deref().unwrap_or(&[]);
        if matches.is_empty() {
            built.push(make_rule(
                PathKind::Prefix("/".into()),
                "/",
                route_ns,
                route_name,
                &backends,
                Vec::new(),
                headers_mod,
                redirect,
                index,
                0,
                plan,
            ));
            continue;
        }
        for (match_index, item) in matches.iter().enumerate() {
            if !match_is_core(item) {
                continue;
            }
            let (kind, label) = path_kind(item);
            let headers = item.headers.as_deref().unwrap_or(&[]).iter().map(|header| (header.name.clone(), header.value.clone())).collect();
            built.push(make_rule(
                kind,
                &label,
                route_ns,
                route_name,
                &backends,
                headers,
                headers_mod.clone(),
                redirect.clone(),
                index,
                match_index,
                plan,
            ));
        }
    }
    for host in hosts {
        let multi_label = host.starts_with("*.");
        if let Some(existing) = plan.hosts.iter_mut().find(|item| item.name == *host && item.gateway == gateway_id) {
            existing.multi_label = existing.multi_label || multi_label;
            existing.paths.extend(built.clone());
        } else {
            plan.hosts.push(HostRoute {
                name: host.clone(),
                gateway: gateway_id.to_string(),
                tls: false,
                multi_label,
                paths: built.clone(),
            });
        }
    }
    (resolved, reason, message)
}

fn make_rule(
    kind: PathKind,
    label: &str,
    namespace: &str,
    route_name: &str,
    backends: &BackendPlan,
    headers: Vec<(String, String)>,
    request_headers: HeaderMod,
    redirect: Option<RequestRedirect>,
    rule_index: usize,
    match_index: usize,
    plan: &mut Plan,
) -> PathRule {
    let backend = if backends.groups.is_empty() || backends.groups.iter().all(|(_, addrs)| addrs.is_empty()) {
        String::new()
    } else {
        let id = format!("gw/{namespace}/{route_name}/{rule_index}/{match_index}");
        if !plan.backends.contains_key(&id) {
            let set = BackendSet::from_groups(id.clone(), backends.groups.clone(), backends.refused, LbPolicy::RoundRobin, Protocol::Http);
            plan.backends.insert(id.clone(), BackendHandle::new(set));
        }
        id
    };
    let service = if backends.service.is_empty() { route_name } else { &backends.service };
    PathRule {
        kind,
        path_label: label.to_string(),
        backend,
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
        denied: false,
        headers,
        request_headers,
        redirect,
        ingress: route_name.to_string(),
        namespace: namespace.to_string(),
        service: service.to_string(),
        limits: std::sync::Arc::new(crate::plan::LimitState::from_limits(Limits::default())),
        metrics: crate::metrics::route(route_name, namespace, service, label),
    }
}

fn path_kind(item: &HTTPRouteMatch) -> (PathKind, String) {
    let value = item.path.as_ref().and_then(|path| path.value.clone()).unwrap_or_else(|| "/".into());
    let kind = item.path.as_ref().and_then(|path| path.type_.clone()).unwrap_or_else(|| "PathPrefix".into());
    if kind == "Exact" {
        (PathKind::Exact(value.clone()), value)
    } else {
        (PathKind::Prefix(value.clone()), value)
    }
}

/// Filters this controller does not implement, by name.
fn unsupported_filters(rule: &HTTPRouteRule) -> Vec<String> {
    let of_rule =
        rule.filters.iter().flatten().map(|f| f.type_.as_str()).filter(|t| !["RequestRedirect", "RequestHeaderModifier"].contains(t));
    let of_backends = rule.backend_refs.iter().flatten().filter(|b| b.filters.as_ref().is_some_and(|f| !f.is_empty()));
    of_rule.map(|t| format!("filter {t}")).chain(of_backends.map(|_| "filters on a backendRef".to_string())).collect()
}

/// What of a route is not served as written: a message, and whether nothing is left of it.
fn unsupported(route: &HTTPRoute) -> Option<(String, bool)> {
    let rules = route.spec.rules.as_deref().unwrap_or(&[]);
    let mut notes = Vec::new();
    let mut lost = 0;
    for (index, rule) in rules.iter().enumerate() {
        let filters = unsupported_filters(rule);
        let matches = rule.matches.as_deref().unwrap_or(&[]);
        let dropped = matches.iter().filter(|m| !match_is_core(m)).count();
        if !filters.is_empty() {
            notes.push(format!("rule {} answers 500: {} not supported", index + 1, filters.join(", ")));
        }
        if dropped > 0 {
            notes.push(format!(
                "rule {} loses {dropped} of {} matches: only exact headers and plain paths are supported",
                index + 1,
                matches.len()
            ));
        }
        if !filters.is_empty() || (dropped > 0 && dropped == matches.len()) {
            lost += 1;
        }
    }
    (!notes.is_empty()).then(|| (format!("Dropped Rule: {}", notes.join("; ")), lost == rules.len()))
}

fn match_is_core(item: &HTTPRouteMatch) -> bool {
    if item.method.is_some() || item.query_params.is_some() {
        return false;
    }
    if let Some(path) = &item.path {
        if path.type_.as_deref() == Some("RegularExpression") {
            return false;
        }
    }
    item.headers.as_deref().unwrap_or(&[]).iter().all(|header| header.type_.as_deref().map(|kind| kind == "Exact").unwrap_or(true))
}

fn rule_redirect(rule: &HTTPRouteRule) -> Option<RequestRedirect> {
    let filter = rule.filters.as_deref().unwrap_or(&[]).iter().find(|filter| filter.type_ == "RequestRedirect")?;
    let spec = filter.request_redirect.as_ref()?;
    let path = spec.path.as_ref().and_then(|path| {
        let kind = path.type_.as_deref().unwrap_or("");
        if kind == "ReplaceFullPath" {
            path.replace_full_path.clone().map(RedirectPath::Full)
        } else if kind == "ReplacePrefixMatch" {
            path.replace_prefix_match.clone().map(RedirectPath::Prefix)
        } else {
            None
        }
    });
    let status = match spec.status_code.unwrap_or(302) {
        301 => 301,
        303 => 303,
        307 => 307,
        308 => 308,
        _ => 302,
    };
    Some(RequestRedirect {
        scheme: spec.scheme.clone(),
        hostname: spec.hostname.clone(),
        path,
        port: spec.port.and_then(|port| u16::try_from(port).ok()),
        status,
    })
}

fn rule_headers(rule: &HTTPRouteRule) -> HeaderMod {
    let mut out = HeaderMod::default();
    for filter in rule.filters.as_deref().unwrap_or(&[]) {
        if filter.type_ != "RequestHeaderModifier" {
            continue;
        }
        let Some(spec) = filter.request_header_modifier.as_ref() else {
            continue;
        };
        for header in spec.set.as_deref().unwrap_or(&[]) {
            out.set.push((header.name.clone(), header.value.clone()));
        }
        for header in spec.add.as_deref().unwrap_or(&[]) {
            out.add.push((header.name.clone(), header.value.clone()));
        }
        out.remove.extend(spec.remove.clone().unwrap_or_default());
    }
    out
}

fn resolve_listener_cert(
    view: &ClusterView<'_>,
    _gateway: &Gateway,
    listener: &Listener,
    gw_ns: &str,
) -> (bool, String, Option<std::sync::Arc<crate::plan::CertifiedKey>>) {
    if listener.protocol.eq_ignore_ascii_case("HTTP") {
        return (true, "ResolvedRefs".into(), None);
    }
    let mode = listener.tls.as_ref().and_then(|tls| tls.mode.as_deref()).unwrap_or("Terminate");
    if mode != "Terminate" {
        return (false, "Invalid".into(), None);
    }
    let Some(reference) = listener.tls.as_ref().and_then(|tls| tls.certificate_refs.as_ref()).and_then(|refs| refs.first()) else {
        return (false, "InvalidCertificateRef".into(), None);
    };
    let kind = reference.kind.as_deref().unwrap_or("Secret");
    if kind != "Secret" {
        return (false, "InvalidCertificateRef".into(), None);
    }
    let group = reference.group.as_deref().unwrap_or("");
    if !(group.is_empty() || group == "core") {
        return (false, "InvalidCertificateRef".into(), None);
    }
    let name = reference.name.clone().unwrap_or_default();
    let namespace = reference.namespace.clone().unwrap_or_else(|| gw_ns.to_string());
    if !grant_allows(view, gw_ns, "Gateway", &namespace, "Secret", &name) {
        return (false, "RefNotPermitted".into(), None);
    }
    let Some(secret) = view.secrets.iter().find(|secret| {
        secret.metadata.namespace.as_deref() == Some(namespace.as_str()) && secret.metadata.name.as_deref() == Some(name.as_str())
    }) else {
        return (false, "InvalidCertificateRef".into(), None);
    };
    match secret_cert(secret) {
        Some(cert) => (true, "ResolvedRefs".into(), Some(std::sync::Arc::new(cert))),
        None => (false, "InvalidCertificateRef".into(), None),
    }
}

fn listener_status(listener: &Listener, outcome: &ListenerOutcome, generation: i64) -> Value {
    json!({
        "name": listener.name,
        "supportedKinds": outcome.supported_kinds,
        "attachedRoutes": outcome.attached,
        "conditions": [
            condition(
                "Accepted",
                if outcome.accepted { "True" } else { "False" },
                &outcome.accepted_reason,
                "listener accepted",
                generation,
            ),
            condition(
                "ResolvedRefs",
                if outcome.resolved { "True" } else { "False" },
                &outcome.resolved_reason,
                "listener refs resolved",
                generation,
            ),
            condition(
                "Programmed",
                if outcome.programmed { "True" } else { "False" },
                if outcome.programmed { "Programmed" } else { "Invalid" },
                "listener programmed",
                generation,
            ),
        ],
    })
}

fn condition(kind: &str, status: &str, reason: &str, message: &str, generation: i64) -> Value {
    json!({
        "type": kind,
        "status": status,
        "reason": reason,
        "message": message,
        "lastTransitionTime": k8s_openapi::jiff::Timestamp::now().to_string(),
        "observedGeneration": generation,
    })
}

fn created(meta: &ObjectMeta) -> i64 {
    meta.creation_timestamp.as_ref().map(|time| time.0.as_second()).unwrap_or(0)
}

fn meta_name(meta: &ObjectMeta) -> (String, String) {
    (meta.namespace.clone().unwrap_or_default(), meta.name.clone().unwrap_or_default())
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayClass {
    #[serde(default)]
    pub metadata: ObjectMeta,
    #[serde(default)]
    pub spec: GatewayClassSpec,
    #[serde(default)]
    pub status: Option<serde_json::Value>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayClassSpec {
    #[serde(default)]
    pub controller_name: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Gateway {
    #[serde(default)]
    pub metadata: ObjectMeta,
    #[serde(default)]
    pub spec: GatewaySpec,
    #[serde(default)]
    pub status: Option<serde_json::Value>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewaySpec {
    #[serde(default)]
    pub gateway_class_name: String,
    #[serde(default)]
    pub listeners: Vec<Listener>,
    /// Labels and annotations for the objects provisioned for this Gateway.
    #[serde(default)]
    pub infrastructure: Option<GatewayInfrastructure>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayInfrastructure {
    #[serde(default)]
    pub labels: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub annotations: std::collections::BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Listener {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub port: i32,
    #[serde(default)]
    pub protocol: String,
    pub hostname: Option<String>,
    pub tls: Option<GatewayTls>,
    pub allowed_routes: Option<AllowedRoutes>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayTls {
    pub mode: Option<String>,
    pub certificate_refs: Option<Vec<ObjectRef>>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ObjectRef {
    pub group: Option<String>,
    pub kind: Option<String>,
    pub name: Option<String>,
    pub namespace: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AllowedRoutes {
    pub namespaces: Option<RouteNamespaces>,
    pub kinds: Option<Vec<RouteGroupKind>>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteNamespaces {
    pub from: Option<String>,
    pub selector: Option<LabelSelector>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LabelSelector {
    pub match_labels: Option<std::collections::BTreeMap<String, String>>,
    pub match_expressions: Option<Vec<LabelRequirement>>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", default)]
pub struct LabelRequirement {
    pub key: String,
    pub operator: String,
    pub values: Option<Vec<String>>,
}

impl LabelRequirement {
    /// Kubernetes label selector semantics. An unknown operator matches nothing.
    fn matches(&self, labels: Option<&std::collections::BTreeMap<String, String>>) -> bool {
        let have = labels.and_then(|labels| labels.get(&self.key));
        let listed = have.is_some_and(|value| self.values.iter().flatten().any(|want| want == value));
        match self.operator.as_str() {
            "In" => listed,
            "NotIn" => !listed,
            "Exists" => have.is_some(),
            "DoesNotExist" => have.is_none(),
            _ => false,
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteGroupKind {
    pub group: Option<String>,
    pub kind: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HTTPRoute {
    #[serde(default)]
    pub metadata: ObjectMeta,
    #[serde(default)]
    pub spec: HTTPRouteSpec,
    #[serde(default)]
    pub status: Option<serde_json::Value>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HTTPRouteSpec {
    pub parent_refs: Option<Vec<ParentRef>>,
    pub hostnames: Option<Vec<String>>,
    pub rules: Option<Vec<HTTPRouteRule>>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ParentRef {
    pub group: Option<String>,
    pub kind: Option<String>,
    pub namespace: Option<String>,
    pub name: Option<String>,
    pub section_name: Option<String>,
    pub port: Option<i32>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HTTPRouteRule {
    pub matches: Option<Vec<HTTPRouteMatch>>,
    pub filters: Option<Vec<HTTPRouteFilter>>,
    pub backend_refs: Option<Vec<HTTPBackendRef>>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HTTPRouteMatch {
    pub path: Option<HTTPPathMatch>,
    pub headers: Option<Vec<HTTPHeaderMatch>>,
    pub method: Option<String>,
    pub query_params: Option<Value>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HTTPPathMatch {
    #[serde(rename = "type")]
    pub type_: Option<String>,
    pub value: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HTTPHeaderMatch {
    #[serde(rename = "type")]
    pub type_: Option<String>,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub value: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HTTPRouteFilter {
    #[serde(rename = "type")]
    pub type_: String,
    pub request_header_modifier: Option<HTTPHeaderFilter>,
    pub request_redirect: Option<HTTPRequestRedirectFilter>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HTTPHeaderFilter {
    pub set: Option<Vec<HTTPHeader>>,
    pub add: Option<Vec<HTTPHeader>>,
    pub remove: Option<Vec<String>>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HTTPHeader {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub value: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HTTPRequestRedirectFilter {
    pub scheme: Option<String>,
    pub hostname: Option<String>,
    pub path: Option<HTTPPathModifier>,
    pub port: Option<i32>,
    pub status_code: Option<i32>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HTTPPathModifier {
    #[serde(rename = "type")]
    pub type_: Option<String>,
    pub replace_full_path: Option<String>,
    pub replace_prefix_match: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HTTPBackendRef {
    pub group: Option<String>,
    pub kind: Option<String>,
    pub name: Option<String>,
    pub namespace: Option<String>,
    pub port: Option<i32>,
    pub weight: Option<i32>,
    pub filters: Option<Vec<Value>>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReferenceGrant {
    #[serde(default)]
    pub metadata: ObjectMeta,
    #[serde(default)]
    pub spec: ReferenceGrantSpec,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReferenceGrantSpec {
    #[serde(default)]
    pub from: Vec<ReferenceGrantFrom>,
    #[serde(default)]
    pub to: Vec<ReferenceGrantTo>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReferenceGrantFrom {
    #[serde(default)]
    pub group: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub namespace: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReferenceGrantTo {
    pub group: Option<String>,
    #[serde(default)]
    pub kind: String,
    pub name: Option<String>,
}

macro_rules! resource_impl {
    ($ty:ty, $kind:expr, $plural:expr, $scope:ty) => {
        impl Resource for $ty {
            type DynamicType = ();
            type Scope = $scope;

            fn group(_: &()) -> std::borrow::Cow<'_, str> {
                GROUP.into()
            }
            fn version(_: &()) -> std::borrow::Cow<'_, str> {
                "v1".into()
            }
            fn kind(_: &()) -> std::borrow::Cow<'_, str> {
                $kind.into()
            }
            fn plural(_: &()) -> std::borrow::Cow<'_, str> {
                $plural.into()
            }
            fn meta(&self) -> &ObjectMeta {
                &self.metadata
            }
            fn meta_mut(&mut self) -> &mut ObjectMeta {
                &mut self.metadata
            }
        }
    };
}

resource_impl!(GatewayClass, "GatewayClass", "gatewayclasses", k8s_openapi::ClusterResourceScope);
resource_impl!(Gateway, "Gateway", "gateways", k8s_openapi::NamespaceResourceScope);
resource_impl!(HTTPRoute, "HTTPRoute", "httproutes", k8s_openapi::NamespaceResourceScope);
resource_impl!(ReferenceGrant, "ReferenceGrant", "referencegrants", k8s_openapi::NamespaceResourceScope);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::controller::compile::ClusterView;
    use crate::plan::Plan;
    use k8s_openapi::api::core::v1::Secret;

    fn view<'a>(classes: &'a [GatewayClass], gateways: &'a [Gateway], routes: &'a [HTTPRoute], secrets: &'a [Secret]) -> ClusterView<'a> {
        ClusterView {
            ingresses: &[],
            services: &[],
            slices: &[],
            secrets,
            config: None,
            default_secret: None,
            gateway_classes: classes,
            gateways,
            http_routes: routes,
            grants: &[],
            namespaces: &[],
        }
    }

    fn class() -> GatewayClass {
        serde_json::from_value(json!({
            "metadata": {"name": "hyperbyte", "generation": 1},
            "spec": {"controllerName": "hyperbyte.cloud/ingress"}
        }))
        .unwrap()
    }

    fn gateway(listeners: Value) -> Gateway {
        serde_json::from_value(json!({
            "metadata": {"name": "gw", "namespace": "ns", "generation": 2},
            "spec": {"gatewayClassName": "hyperbyte", "listeners": listeners}
        }))
        .unwrap()
    }

    fn report_for(listeners: Value, secrets: &[Secret]) -> GatewayReport {
        let classes = vec![class()];
        let gateways = vec![gateway(listeners)];
        let view = view(&classes, &gateways, &[], secrets);
        let mut plan = Plan::empty();
        merge(&mut plan, &WatchConfig::default(), &view)
    }

    fn listener<'a>(report: &'a GatewayReport, name: &str) -> &'a Value {
        report.gateways[0].status["listeners"].as_array().unwrap().iter().find(|item| item["name"] == name).unwrap()
    }

    fn condition<'a>(listener: &'a Value, kind: &str) -> &'a Value {
        listener["conditions"].as_array().unwrap().iter().find(|item| item["type"] == kind).unwrap()
    }

    #[test]
    fn invalid_route_kind_lists_only_supported_kinds() {
        let only = report_for(
            json!([{
                "name": "http", "port": 80, "protocol": "HTTP",
                "allowedRoutes": {"kinds": [{"kind": "InvalidRoute"}]}
            }]),
            &[],
        );
        let http = listener(&only, "http");
        assert!(http["supportedKinds"].as_array().unwrap().is_empty());
        let resolved = condition(http, "ResolvedRefs");
        assert_eq!(resolved["status"], "False");
        assert_eq!(resolved["reason"], "InvalidRouteKinds");

        let mixed = report_for(
            json!([{
                "name": "http", "port": 80, "protocol": "HTTP",
                "allowedRoutes": {"kinds": [{"kind": "InvalidRoute"}, {"kind": "HTTPRoute"}]}
            }]),
            &[],
        );
        let http = listener(&mixed, "http");
        assert_eq!(http["supportedKinds"], json!([{"group": GROUP, "kind": "HTTPRoute"}]));
        assert_eq!(condition(http, "ResolvedRefs")["reason"], "InvalidRouteKinds");
    }

    #[test]
    fn unsupported_protocol_clears_kinds_and_rejects_a_gateway_with_no_good_listener() {
        let only = report_for(json!([{"name": "invalid", "port": 90, "protocol": "UDP"}]), &[]);
        let accepted = &only.gateways[0].status["conditions"][0];
        assert_eq!(accepted["status"], "False");
        assert_eq!(accepted["reason"], "ListenersNotValid");
        let udp = listener(&only, "invalid");
        assert!(udp["supportedKinds"].as_array().unwrap().is_empty());
        assert_eq!(condition(udp, "Accepted")["reason"], "UnsupportedProtocol");

        let mixed = report_for(
            json!([
                {"name": "http", "port": 80, "protocol": "HTTP"},
                {"name": "invalid", "port": 90, "protocol": "UDP"}
            ]),
            &[],
        );
        let accepted = &mixed.gateways[0].status["conditions"][0];
        assert_eq!(accepted["status"], "True");
        assert_eq!(accepted["reason"], "ListenersNotValid");
        assert_eq!(listener(&mixed, "http")["supportedKinds"], json!([{"group": GROUP, "kind": "HTTPRoute"}]));
        assert!(listener(&mixed, "invalid")["supportedKinds"].as_array().unwrap().is_empty());
    }

    #[test]
    fn certificate_ref_in_another_group_is_invalid() {
        let secrets = vec![serde_json::from_value::<Secret>(json!({
            "metadata": {"name": "tls", "namespace": "ns"},
            "data": {"tls.crt": "aGVsbG8=", "tls.key": "aGVsbG8="}
        }))
        .unwrap()];
        let report = report_for(
            json!([{
                "name": "https", "port": 443, "protocol": "HTTPS",
                "tls": {"certificateRefs": [{"group": "wrong.group.company.io", "kind": "Secret", "name": "tls"}]}
            }]),
            &secrets,
        );
        let resolved = condition(listener(&report, "https"), "ResolvedRefs");
        assert_eq!(resolved["status"], "False");
        assert_eq!(resolved["reason"], "InvalidCertificateRef");
    }

    #[test]
    fn omitted_backend_refs_still_match_and_have_no_upstream() {
        let classes = vec![class()];
        let gateways = vec![gateway(json!([{"name": "http", "port": 80, "protocol": "HTTP"}]))];
        let routes = vec![serde_json::from_value::<HTTPRoute>(json!({
            "metadata": {"name": "app", "namespace": "ns", "generation": 1},
            "spec": {
                "parentRefs": [{"name": "gw", "sectionName": "http"}],
                "rules": [
                    {"matches": [{"path": {"type": "Exact", "value": "/omitted"}}]},
                    {"matches": [{"path": {"type": "Exact", "value": "/empty"}}], "backendRefs": []}
                ]
            }
        }))
        .unwrap()];
        let view = view(&classes, &gateways, &routes, &[]);
        let output = crate::controller::compile::compile(&WatchConfig::default(), &view);
        for path in ["/omitted", "/empty"] {
            let matched = crate::plan::match_request(&output.plan, "localhost", path).expect(path);
            assert!(matched.backend_id.is_empty(), "{path}");
        }
        let parents = &output.gateway.routes[0].status["parents"][0]["conditions"];
        let resolved = parents.as_array().unwrap().iter().find(|item| item["type"] == "ResolvedRefs").unwrap();
        assert_eq!(resolved["status"], "True");
    }

    #[test]
    fn wildcard_listener_accepts_more_than_one_label() {
        let classes = vec![class()];
        let gateways = vec![gateway(json!([{
            "name": "http", "port": 80, "protocol": "HTTP", "hostname": "*.wildcard.io"
        }]))];
        let routes = vec![serde_json::from_value::<HTTPRoute>(json!({
            "metadata": {"name": "wild", "namespace": "ns", "generation": 1},
            "spec": {
                "parentRefs": [{"name": "gw"}],
                "hostnames": ["foo.bar.wildcard.io"],
                "rules": [{"matches": [{"path": {"type": "Prefix", "value": "/s2"}}], "backendRefs": []}]
            }
        }))
        .unwrap()];
        let output = crate::controller::compile::compile(&WatchConfig::default(), &view(&classes, &gateways, &routes, &[]));
        assert!(crate::plan::match_request(&output.plan, "foo.bar.wildcard.io", "/s2").is_some());
        assert!(crate::plan::match_request(&output.plan, "wildcard.io", "/s2").is_none());
    }

    #[test]
    fn two_gateways_do_not_share_a_catch_all_in_shared_mode() {
        let classes = vec![class()];
        let gateways = vec![
            serde_json::from_value(json!({
                "metadata": {"name": "same-namespace", "namespace": "ns", "generation": 1},
                "spec": {"gatewayClassName": "hyperbyte", "listeners": [{"name": "http", "port": 80, "protocol": "HTTP"}]}
            }))
            .unwrap(),
            serde_json::from_value(json!({
                "metadata": {"name": "all-namespaces", "namespace": "ns", "generation": 1},
                "spec": {"gatewayClassName": "hyperbyte", "listeners": [{"name": "http", "port": 80, "protocol": "HTTP"}]}
            }))
            .unwrap(),
        ];
        let routes = vec![
            serde_json::from_value(json!({
                "metadata": {"name": "dedicated-a", "namespace": "ns", "generation": 1},
                "spec": {"parentRefs": [{"name": "same-namespace"}], "rules": [{"matches": [{"path": {"type": "Prefix", "value": "/"}}], "backendRefs": []}]}
            }))
            .unwrap(),
            serde_json::from_value(json!({
                "metadata": {"name": "dedicated-b", "namespace": "ns", "generation": 1},
                "spec": {"parentRefs": [{"name": "all-namespaces"}], "rules": [{"matches": [{"path": {"type": "Prefix", "value": "/"}}], "backendRefs": []}]}
            }))
            .unwrap(),
        ];
        let mut output = crate::controller::compile::compile(&WatchConfig::default(), &view(&classes, &gateways, &routes, &[]));
        let addresses = vec![k8s_openapi::api::networking::v1::IngressLoadBalancerIngress {
            ip: Some("10.0.0.10".into()),
            hostname: None,
            ports: None,
        }];
        bind_gateway_addresses(&mut output.plan, &mut output.gateway, &addresses);
        let left = crate::plan::match_on(&output.plan, Some("ns/same-namespace"), "any", "/", &[]).unwrap();
        let right = crate::plan::match_on(&output.plan, Some("ns/all-namespaces"), "any", "/", &[]).unwrap();
        assert_ne!(left.host_idx, right.host_idx);
        // Shared mode: both Gateways answer on the controller's one address. Provisioned
        // mode gives each its own Service and address.
        let ips: Vec<_> =
            output.gateway.gateways.iter().map(|gw| gw.status["addresses"][0]["value"].as_str().unwrap().to_string()).collect();
        assert_eq!(ips, vec!["10.0.0.10".to_string(), "10.0.0.10".to_string()]);
    }
}

#[cfg(test)]
mod selector_tests {
    use super::*;

    #[test]
    fn a_selector_needs_its_labels_and_its_expressions() {
        let allowed = |selector: Value, labels: Value| {
            let listener: Listener = serde_json::from_value(
                json!({"name": "l", "port": 80, "protocol": "HTTP", "allowedRoutes": {"namespaces": {"from": "Selector", "selector": selector}}}),
            )
            .unwrap();
            // Through the wire format data planes receive.
            let listener: Listener = serde_json::from_value(serde_json::to_value(&listener).unwrap()).unwrap();
            let ns = serde_json::from_value(json!({"metadata": {"name": "shop", "labels": labels}})).unwrap();
            let view = ClusterView {
                ingresses: &[],
                services: &[],
                slices: &[],
                secrets: &[],
                config: None,
                default_secret: None,
                gateway_classes: &[],
                gateways: &[],
                http_routes: &[],
                grants: &[],
                namespaces: &[ns],
            };
            namespace_allowed(&view, &listener, "gw", "shop")
        };
        let both = json!({"matchLabels": {"team": "a"}, "matchExpressions": [{"key": "env", "operator": "In", "values": ["prod"]}]});
        assert!(allowed(both.clone(), json!({"team": "a", "env": "prod"})));
        assert!(!allowed(both.clone(), json!({"team": "a", "env": "dev"})));
        assert!(!allowed(both, json!({"env": "prod"})));
        let one = |operator: &str| json!({"matchExpressions": [{"key": "env", "operator": operator, "values": ["prod"]}]});
        assert!(allowed(one("NotIn"), json!({})) && !allowed(one("NotIn"), json!({"env": "prod"})));
        assert!(allowed(one("Exists"), json!({"env": "x"})) && !allowed(one("Exists"), json!({})));
        assert!(allowed(one("DoesNotExist"), json!({})) && !allowed(one("DoesNotExist"), json!({"env": "x"})));
        assert!(!allowed(one("Near"), json!({"env": "prod"})), "an unknown operator allows nothing");
    }
}
