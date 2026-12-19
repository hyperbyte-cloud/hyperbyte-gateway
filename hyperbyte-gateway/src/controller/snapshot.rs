//! What the controller sends one data plane: only the objects its Gateway needs.
//!
//! The data plane compiles a snapshot with the same `compile` the controller uses, so
//! traffic behaves the same as when it read the API itself. TLS Secrets are included
//! only when one of the Gateway's listeners references them and a ReferenceGrant
//! allows it, so a data plane never holds another Gateway's certificates.

use std::collections::BTreeSet;

use k8s_openapi::api::core::v1::{Namespace, Secret, Service};
use k8s_openapi::api::discovery::v1::EndpointSlice;
use serde::{Deserialize, Serialize};

use crate::controller::compile::ClusterView;
use crate::controller::gateway::{grant_allows, parent_targets, Gateway, GatewayClass, HTTPRoute, ReferenceGrant};

/// The objects one data plane compiles. Field names match `ClusterView`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
// Missing lists read as empty, so controller and data-plane versions can differ.
#[serde(rename_all = "camelCase", default)]
pub struct Snapshot {
    pub gateway_classes: Vec<GatewayClass>,
    pub gateways: Vec<Gateway>,
    pub http_routes: Vec<HTTPRoute>,
    pub grants: Vec<ReferenceGrant>,
    pub namespaces: Vec<Namespace>,
    pub services: Vec<Service>,
    pub slices: Vec<EndpointSlice>,
    pub secrets: Vec<Secret>,
}

impl Snapshot {
    pub fn view(&self) -> ClusterView<'_> {
        ClusterView {
            ingresses: &[],
            services: &self.services,
            slices: &self.slices,
            secrets: &self.secrets,
            config: None,
            default_secret: None,
            gateway_classes: &self.gateway_classes,
            gateways: &self.gateways,
            http_routes: &self.http_routes,
            grants: &self.grants,
            namespaces: &self.namespaces,
        }
    }
}

const CORE: [&str; 2] = ["", "core"];
const LAST_APPLIED: &str = "kubectl.kubernetes.io/last-applied-configuration";

fn key<T: kube::Resource>(item: &T) -> (String, String) {
    (item.meta().namespace.clone().unwrap_or_default(), item.meta().name.clone().unwrap_or_default())
}

/// A copy without fields the data plane never reads and that only add bytes.
fn trimmed<T: kube::Resource + Clone>(item: &T) -> T {
    let mut out = item.clone();
    let meta = out.meta_mut();
    meta.managed_fields = None;
    if let Some(annotations) = meta.annotations.as_mut() {
        annotations.remove(LAST_APPLIED);
    }
    out
}

/// Everything `gw`'s data plane needs from `view`, and nothing more.
pub fn snapshot_for(view: &ClusterView<'_>, gw: &Gateway) -> Snapshot {
    let (gw_ns, gw_name) = key(gw);
    let routes: Vec<&HTTPRoute> = view
        .http_routes
        .iter()
        .filter(|route| route.spec.parent_refs.as_deref().unwrap_or(&[]).iter().any(|p| parent_targets(p, route, &gw_ns, &gw_name)))
        .collect();

    // References that leave their own namespace need a grant there, so those grants travel too.
    let mut ref_namespaces = BTreeSet::new();
    let mut services = BTreeSet::new();
    for route in &routes {
        let route_ns = route.metadata.namespace.clone().unwrap_or_default();
        for rule in route.spec.rules.as_deref().unwrap_or(&[]) {
            for backend in rule.backend_refs.as_deref().unwrap_or(&[]) {
                if backend.kind.as_deref().unwrap_or("Service") != "Service" || !CORE.contains(&backend.group.as_deref().unwrap_or("")) {
                    continue;
                }
                let name = backend.name.clone().unwrap_or_default();
                let ns = backend.namespace.clone().unwrap_or_else(|| route_ns.clone());
                ref_namespaces.insert(ns.clone());
                if grant_allows(view, &route_ns, "HTTPRoute", &ns, "Service", &name) {
                    services.insert((ns, name));
                }
            }
        }
    }
    let mut secrets = BTreeSet::new();
    for listener in &gw.spec.listeners {
        for cert in listener.tls.as_ref().and_then(|t| t.certificate_refs.as_deref()).unwrap_or(&[]) {
            if cert.kind.as_deref().unwrap_or("Secret") != "Secret" || !CORE.contains(&cert.group.as_deref().unwrap_or("")) {
                continue;
            }
            let name = cert.name.clone().unwrap_or_default();
            let ns = cert.namespace.clone().unwrap_or_else(|| gw_ns.clone());
            ref_namespaces.insert(ns.clone());
            if grant_allows(view, &gw_ns, "Gateway", &ns, "Secret", &name) {
                secrets.insert((ns, name));
            }
        }
    }
    ref_namespaces.remove(&gw_ns);
    for route in &routes {
        ref_namespaces.remove(route.metadata.namespace.as_deref().unwrap_or(""));
    }
    let mut namespaces: BTreeSet<String> = routes.iter().map(|r| r.metadata.namespace.clone().unwrap_or_default()).collect();
    namespaces.insert(gw_ns.clone());

    Snapshot {
        gateway_classes: view
            .gateway_classes
            .iter()
            .filter(|c| c.metadata.name.as_deref() == Some(gw.spec.gateway_class_name.as_str()))
            .map(trimmed)
            .collect(),
        gateways: vec![trimmed(gw)],
        http_routes: routes.into_iter().map(trimmed).collect(),
        grants: view
            .grants
            .iter()
            .filter(|g| ref_namespaces.contains(g.metadata.namespace.as_deref().unwrap_or("")))
            .map(trimmed)
            .collect(),
        namespaces: view.namespaces.iter().filter(|n| namespaces.contains(n.metadata.name.as_deref().unwrap_or(""))).map(trimmed).collect(),
        services: view.services.iter().filter(|s| services.contains(&key(*s))).map(trimmed).collect(),
        slices: view
            .slices
            .iter()
            .filter(|s| {
                let service = s.metadata.labels.as_ref().and_then(|l| l.get("kubernetes.io/service-name")).cloned().unwrap_or_default();
                services.contains(&(s.metadata.namespace.clone().unwrap_or_default(), service))
            })
            .map(trimmed)
            .collect(),
        secrets: view.secrets.iter().filter(|s| secrets.contains(&key(*s))).map(trimmed).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::controller::compile::{compile, ClusterView, WatchConfig};
    use crate::controller::gateway::{Gateway, GatewayClass, HTTPRoute, ReferenceGrant};
    use k8s_openapi::api::core::v1::{Namespace, Secret, Service};
    use k8s_openapi::api::discovery::v1::EndpointSlice;
    use serde_json::json;

    fn obj<T: serde::de::DeserializeOwned>(value: serde_json::Value) -> T {
        serde_json::from_value(value).unwrap()
    }

    struct World {
        classes: Vec<GatewayClass>,
        gateways: Vec<Gateway>,
        routes: Vec<HTTPRoute>,
        services: Vec<Service>,
        slices: Vec<EndpointSlice>,
        grants: Vec<ReferenceGrant>,
        secrets: Vec<Secret>,
        namespaces: Vec<Namespace>,
    }

    impl World {
        fn view(&self) -> ClusterView<'_> {
            ClusterView {
                ingresses: &[],
                services: &self.services,
                slices: &self.slices,
                secrets: &self.secrets,
                config: None,
                default_secret: None,
                gateway_classes: &self.classes,
                gateways: &self.gateways,
                http_routes: &self.routes,
                grants: &self.grants,
                namespaces: &self.namespaces,
            }
        }
    }

    fn secret(ns: &str, name: &str) -> Secret {
        obj(json!({"metadata": {"name": name, "namespace": ns, "managedFields": [{"manager": "kubectl"}]},
            "type": "kubernetes.io/tls", "data": {"tls.crt": "", "tls.key": ""}}))
    }

    fn service(ns: &str, name: &str) -> Service {
        obj(json!({"metadata": {"name": name, "namespace": ns}, "spec": {"ports": [{"port": 80}]}}))
    }

    fn slice(ns: &str, service: &str) -> EndpointSlice {
        obj(json!({"metadata": {"name": format!("{service}-1"), "namespace": ns, "labels": {"kubernetes.io/service-name": service}},
            "addressType": "IPv4", "endpoints": [{"addresses": ["10.0.0.1"]}], "ports": [{"port": 8080}]}))
    }

    /// Gateway gw/web (HTTPS listeners using gw/web-cert and certs/shared, the latter granted)
    /// and gw/other (using gw/other-cert). Routes in shop attach to each; shop grants web's
    /// route access to backend/api. Plus objects nothing references.
    fn world() -> World {
        let listener = |name: &str, cert: serde_json::Value| {
            json!({"name": name, "port": 443, "protocol": "HTTPS", "hostname": format!("{name}.example.com"),
                "tls": {"certificateRefs": [cert]}, "allowedRoutes": {"namespaces": {"from": "All"}}})
        };
        World {
            classes: vec![
                obj(json!({"metadata": {"name": "hyperbyte"}, "spec": {"controllerName": "hyperbyte.cloud/ingress"}})),
                obj(json!({"metadata": {"name": "foreign"}, "spec": {"controllerName": "example.com/other"}})),
            ],
            gateways: vec![
                obj(json!({"metadata": {"name": "web", "namespace": "gw"}, "spec": {"gatewayClassName": "hyperbyte", "listeners": [
                    {"name": "http", "port": 80, "protocol": "HTTP", "allowedRoutes": {"namespaces": {"from": "All"}}},
                    listener("a", json!({"name": "web-cert"})),
                    listener("b", json!({"name": "shared", "namespace": "certs"})),
                    listener("c", json!({"name": "ungranted", "namespace": "certs"})),
                ]}})),
                obj(json!({"metadata": {"name": "other", "namespace": "gw"}, "spec": {"gatewayClassName": "hyperbyte", "listeners": [
                    listener("d", json!({"name": "other-cert"})),
                ]}})),
            ],
            routes: vec![
                obj(json!({"metadata": {"name": "app", "namespace": "shop"}, "spec": {
                    "parentRefs": [{"name": "web", "namespace": "gw"}],
                    "rules": [{"backendRefs": [{"name": "app", "port": 80}, {"name": "api", "namespace": "backend", "port": 80},
                        {"name": "secret-api", "namespace": "private", "port": 80}]}]}})),
                obj(json!({"metadata": {"name": "elsewhere", "namespace": "shop"}, "spec": {
                    "parentRefs": [{"name": "other", "namespace": "gw"}],
                    "rules": [{"backendRefs": [{"name": "unrelated", "port": 80}]}]}})),
            ],
            services: vec![
                service("shop", "app"),
                service("backend", "api"),
                service("private", "secret-api"),
                service("shop", "unrelated"),
            ],
            slices: vec![slice("shop", "app"), slice("backend", "api"), slice("private", "secret-api"), slice("shop", "unrelated")],
            grants: vec![
                obj(json!({"metadata": {"name": "to-api", "namespace": "backend"}, "spec": {
                    "from": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "namespace": "shop"}],
                    "to": [{"group": "", "kind": "Service"}]}})),
                obj(json!({"metadata": {"name": "to-certs", "namespace": "certs"}, "spec": {
                    "from": [{"group": "gateway.networking.k8s.io", "kind": "Gateway", "namespace": "gw"}],
                    "to": [{"group": "", "kind": "Secret", "name": "shared"}]}})),
                obj(json!({"metadata": {"name": "unrelated", "namespace": "elsewhere"}, "spec": {
                    "from": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "namespace": "shop"}],
                    "to": [{"group": "", "kind": "Service"}]}})),
            ],
            secrets: vec![
                secret("gw", "web-cert"),
                secret("certs", "shared"),
                secret("certs", "ungranted"),
                secret("gw", "other-cert"),
                secret("shop", "db-password"),
            ],
            namespaces: ["gw", "shop", "backend", "private", "certs", "elsewhere"]
                .iter()
                .map(|n| obj(json!({"metadata": {"name": n, "labels": {"team": n}}})))
                .collect(),
        }
    }

    fn names<T: kube::Resource>(items: &[T]) -> Vec<String> {
        let mut out: Vec<String> = items
            .iter()
            .map(|i| format!("{}/{}", i.meta().namespace.clone().unwrap_or_default(), i.meta().name.clone().unwrap_or_default()))
            .collect();
        out.sort();
        out
    }

    fn snap(w: &World, gateway: &str) -> Snapshot {
        let gw = w.gateways.iter().find(|g| g.metadata.name.as_deref() == Some(gateway)).unwrap();
        snapshot_for(&w.view(), gw)
    }

    #[test]
    fn only_referenced_and_permitted_secrets_are_sent() {
        let w = world();
        assert_eq!(names(&snap(&w, "web").secrets), ["certs/shared", "gw/web-cert"]);
        assert_eq!(names(&snap(&w, "other").secrets), ["gw/other-cert"]);
    }

    #[test]
    fn only_this_gateways_objects_are_sent() {
        let w = world();
        let s = snap(&w, "web");
        assert_eq!(names(&s.gateways), ["gw/web"]);
        assert_eq!(names(&s.gateway_classes), ["/hyperbyte"]);
        assert_eq!(names(&s.http_routes), ["shop/app"]);
        assert_eq!(names(&s.services), ["backend/api", "shop/app"], "ungranted private/secret-api and unrelated services stay out");
        assert_eq!(names(&s.slices), ["backend/api-1", "shop/app-1"]);
        assert_eq!(names(&s.grants), ["backend/to-api", "certs/to-certs"]);
        assert_eq!(names(&s.namespaces), ["/gw", "/shop"]);
    }

    #[test]
    fn managed_fields_are_stripped() {
        let w = world();
        assert!(snap(&w, "web").secrets.iter().all(|s| s.metadata.managed_fields.is_none()));
    }

    #[test]
    fn a_snapshot_survives_the_wire_and_compiles_like_the_full_view() {
        let mut w = world();
        use base64::Engine;
        let (crt, key) = crate::controller::ca::Ca::generate().unwrap().issue_server(&["a.example.com".into()]).unwrap();
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        w.secrets[0] = obj(json!({"metadata": {"name": "web-cert", "namespace": "gw"}, "type": "kubernetes.io/tls",
            "data": {"tls.crt": b64(&crt), "tls.key": b64(&key)}}));
        let wire = serde_json::to_vec(&snap(&w, "web")).unwrap();
        let back: Snapshot = serde_json::from_slice(&wire).unwrap();
        let cfg = WatchConfig { only_gateway: Some("gw/web".into()), ..WatchConfig::default() };
        let full = compile(&cfg, &w.view());
        let pushed = compile(&cfg, &back.view());
        let times = regex::Regex::new(r#""lastTransitionTime": String\("[^"]*"\)"#).unwrap();
        let report = |r: &crate::controller::gateway::GatewayReport| times.replace_all(&format!("{r:?}"), "T").into_owned();
        assert_eq!(report(&pushed.gateway), report(&full.gateway));
        assert!(full.plan.certs.contains_key("a.example.com"));
        assert!(pushed.plan.certs.contains_key("a.example.com"), "the certificate survives the wire");
        assert_eq!(pushed.plan.hosts.len(), full.plan.hosts.len());
        assert!(!full.plan.hosts.is_empty());
    }
}
