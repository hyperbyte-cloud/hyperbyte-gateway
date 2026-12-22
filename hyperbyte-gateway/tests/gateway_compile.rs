use hyperbyte_gateway::controller::gateway::{Gateway, GatewayClass, HTTPRoute, ReferenceGrant};
use hyperbyte_gateway::controller::{compile, ClusterView, WatchConfig};
use hyperbyte_gateway::plan::{match_http, match_request};
use k8s_openapi::api::core::v1::{Namespace, Secret, Service};
use k8s_openapi::api::discovery::v1::EndpointSlice;
use serde_json::json;

fn obj<T: serde::de::DeserializeOwned>(value: serde_json::Value) -> T {
    serde_json::from_value(value).unwrap()
}

fn view<'a>(
    classes: &'a [GatewayClass],
    gateways: &'a [Gateway],
    routes: &'a [HTTPRoute],
    services: &'a [Service],
    slices: &'a [EndpointSlice],
    grants: &'a [ReferenceGrant],
    secrets: &'a [Secret],
    namespaces: &'a [Namespace],
) -> ClusterView<'a> {
    ClusterView {
        ingresses: &[],
        services,
        slices,
        secrets,
        config: None,
        default_secret: None,
        gateway_classes: classes,
        gateways,
        http_routes: routes,
        grants,
        namespaces,
    }
}

fn class() -> GatewayClass {
    obj(serde_json::json!({
        "metadata": {"name": "hyperbyte"},
        "spec": {"controllerName": "hyperbyte.cloud/ingress"}
    }))
}

fn gateway(listeners: serde_json::Value) -> Gateway {
    obj(serde_json::json!({
        "metadata": {"name": "edge", "namespace": "gw"},
        "spec": {"gatewayClassName": "hyperbyte", "listeners": listeners}
    }))
}

#[test]
fn core_path_header_weight_redirect_and_grant() {
    let class = class();
    let gw = gateway(serde_json::json!([
        {"name": "http", "port": 80, "protocol": "HTTP", "hostname": "*.example.com", "allowedRoutes": {"namespaces": {"from": "All"}}}
    ]));
    let routes: Vec<HTTPRoute> = obj(serde_json::json!([
        {
            "metadata": {"name": "app", "namespace": "shop", "creationTimestamp": "2026-01-01T00:00:00Z"},
            "spec": {
                "parentRefs": [{"name": "edge", "namespace": "gw", "sectionName": "http"}],
                "hostnames": ["app.example.com"],
                "rules": [
                    {"matches": [{"path": {"type": "PathPrefix", "value": "/"}}], "backendRefs": [{"name": "web", "port": 80}]},
                    {"matches": [{"path": {"type": "Exact", "value": "/exact"}}], "backendRefs": [{"name": "exact", "port": 80}]},
                    {"matches": [{"path": {"type": "Exact", "value": "/exact"}, "headers": [{"type": "Exact", "name": "version", "value": "one"}]}], "backendRefs": [{"name": "hdr", "port": 80}]},
                    {"matches": [{"path": {"type": "PathPrefix", "value": "/go"}}], "filters": [{"type": "RequestRedirect", "requestRedirect": {"scheme": "https", "hostname": "out.example", "statusCode": 301, "path": {"type": "ReplacePrefixMatch", "replacePrefixMatch": "/svc"}}}]},
                    {"matches": [{"path": {"type": "Exact", "value": "/mix"}}], "backendRefs": [{"name": "a", "port": 80, "weight": 1}, {"name": "b", "port": 80, "weight": 3}]}
                ]
            }
        },
        {
            "metadata": {"name": "other", "namespace": "shop"},
            "spec": {
                "parentRefs": [{"name": "edge", "namespace": "gw"}],
                "hostnames": ["other.test"],
                "rules": [{"backendRefs": [{"name": "web", "port": 80}]}]
            }
        },
        {
            "metadata": {"name": "cross", "namespace": "shop"},
            "spec": {
                "parentRefs": [{"name": "edge", "namespace": "gw", "sectionName": "http"}],
                "hostnames": ["cross.example.com"],
                "rules": [{"backendRefs": [{"name": "far", "namespace": "other", "port": 80}]}]
            }
        }
    ]));
    let services: Vec<Service> = obj(serde_json::json!([
        {"metadata": {"name": "web", "namespace": "shop"}, "spec": {"ports": [{"port": 80, "targetPort": 8080}]}},
        {"metadata": {"name": "exact", "namespace": "shop"}, "spec": {"ports": [{"port": 80, "targetPort": 8081}]}},
        {"metadata": {"name": "hdr", "namespace": "shop"}, "spec": {"ports": [{"port": 80, "targetPort": 8082}]}},
        {"metadata": {"name": "a", "namespace": "shop"}, "spec": {"ports": [{"port": 80, "targetPort": 9001}]}},
        {"metadata": {"name": "b", "namespace": "shop"}, "spec": {"ports": [{"port": 80, "targetPort": 9002}]}},
        {"metadata": {"name": "far", "namespace": "other"}, "spec": {"ports": [{"port": 80, "targetPort": 9003}]}}
    ]));
    let slices: Vec<EndpointSlice> = obj(serde_json::json!([
        {"metadata": {"name": "web", "namespace": "shop", "labels": {"kubernetes.io/service-name": "web"}}, "addressType": "IPv4", "endpoints": [{"addresses": ["10.0.0.1"], "conditions": {"ready": true}}], "ports": [{"port": 8080}]},
        {"metadata": {"name": "exact", "namespace": "shop", "labels": {"kubernetes.io/service-name": "exact"}}, "addressType": "IPv4", "endpoints": [{"addresses": ["10.0.0.2"], "conditions": {"ready": true}}], "ports": [{"port": 8081}]},
        {"metadata": {"name": "hdr", "namespace": "shop", "labels": {"kubernetes.io/service-name": "hdr"}}, "addressType": "IPv4", "endpoints": [{"addresses": ["10.0.0.3"], "conditions": {"ready": true}}], "ports": [{"port": 8082}]},
        {"metadata": {"name": "a", "namespace": "shop", "labels": {"kubernetes.io/service-name": "a"}}, "addressType": "IPv4", "endpoints": [{"addresses": ["10.0.0.4"], "conditions": {"ready": true}}], "ports": [{"port": 9001}]},
        {"metadata": {"name": "b", "namespace": "shop", "labels": {"kubernetes.io/service-name": "b"}}, "addressType": "IPv4", "endpoints": [{"addresses": ["10.0.0.5"], "conditions": {"ready": true}}], "ports": [{"port": 9002}]},
        {"metadata": {"name": "far", "namespace": "other", "labels": {"kubernetes.io/service-name": "far"}}, "addressType": "IPv4", "endpoints": [{"addresses": ["10.0.0.6"], "conditions": {"ready": true}}], "ports": [{"port": 9003}]}
    ]));
    let out = compile(
        &WatchConfig::default(),
        &view(std::slice::from_ref(&class), std::slice::from_ref(&gw), &routes, &services, &slices, &[], &[], &[]),
    );
    let prefix = match_request(&out.plan, "app.example.com", "/x").unwrap();
    assert_eq!(prefix.backend_id, "gw/shop/app/0/0");
    let exact = match_request(&out.plan, "app.example.com", "/exact").unwrap();
    assert_eq!(exact.backend_id, "gw/shop/app/1/0");
    let versioned = match_http(&out.plan, "app.example.com", "/exact", &[("Version", "one")]).unwrap();
    assert_eq!(versioned.backend_id, "gw/shop/app/2/0");
    assert!(match_request(&out.plan, "other.test", "/").is_none());
    let redirect = &out.plan.hosts[match_request(&out.plan, "app.example.com", "/go").unwrap().host_idx];
    let rule = redirect.paths.iter().find(|path| path.path_label == "/go").unwrap();
    let (status, loc) = hyperbyte_gateway::plan::redirect_location(rule.redirect.as_ref().unwrap(), "app.example.com", "/go/v1", "", "/go");
    assert_eq!(status, 301);
    assert_eq!(loc, "https://out.example/svc/v1");
    let mixed = match_request(&out.plan, "app.example.com", "/mix").unwrap();
    let set = out.plan.backends[&mixed.backend_id].set.load();
    assert_eq!(set.ring.iter().filter(|idx| set.endpoints[**idx as usize].addr.port() == 9001).count(), 1);
    assert_eq!(set.ring.iter().filter(|idx| set.endpoints[**idx as usize].addr.port() == 9002).count(), 3);
    let denied = match_request(&out.plan, "cross.example.com", "/").unwrap();
    assert!(denied.backend_id.is_empty(), "{}", denied.backend_id);
    let cross = out.gateway.routes.iter().find(|item| item.name == "cross").unwrap();
    let reasons = cross.status.to_string();
    assert!(reasons.contains("RefNotPermitted"), "{reasons}");

    let grant: ReferenceGrant = obj(serde_json::json!({
        "metadata": {"name": "allow", "namespace": "other"},
        "spec": {
            "from": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "namespace": "shop"}],
            "to": [{"group": "", "kind": "Service", "name": "far"}]
        }
    }));
    let allowed = compile(
        &WatchConfig::default(),
        &view(std::slice::from_ref(&class), std::slice::from_ref(&gw), &routes, &services, &slices, std::slice::from_ref(&grant), &[], &[]),
    );
    let hit = match_request(&allowed.plan, "cross.example.com", "/").unwrap();
    assert_eq!(allowed.plan.backends[&hit.backend_id].set.load().endpoints[0].addr, "10.0.0.6:9003".parse().unwrap());
    assert!(out.gateway.classes.iter().any(|item| item.name == "hyperbyte"));
    assert!(out.gateway.gateways.iter().any(|item| item.name == "edge"));
}

#[test]
fn https_listener_requires_a_secret() {
    let class = class();
    let gw = gateway(serde_json::json!([
        {"name": "https", "port": 443, "protocol": "HTTPS", "hostname": "app.example.com", "tls": {"mode": "Terminate", "certificateRefs": [{"name": "missing"}]}}
    ]));
    let out = compile(&WatchConfig::default(), &view(&[class], &[gw], &[], &[], &[], &[], &[], &[]));
    let status = out.gateway.gateways[0].status.to_string();
    assert!(status.contains("InvalidCertificateRef"), "{status}");
}

fn named_gateway(name: &str, host: &str) -> Gateway {
    obj(serde_json::json!({
        "metadata": {"name": name, "namespace": "gw"},
        "spec": {"gatewayClassName": "hyperbyte", "listeners": [
            {"name": "http", "port": 80, "protocol": "HTTP", "hostname": host}
        ]}
    }))
}

fn route_to(gw: &str, host: &str) -> HTTPRoute {
    obj(serde_json::json!({
        "metadata": {"name": format!("r-{gw}"), "namespace": "gw"},
        "spec": {"parentRefs": [{"name": gw}], "hostnames": [host],
                 "rules": [{"backendRefs": [{"name": "web", "port": 80}]}]}
    }))
}

fn web_service() -> Service {
    obj(serde_json::json!({"metadata": {"name": "web", "namespace": "gw"}, "spec": {"ports": [{"port": 80}]}}))
}

fn shop_ingress() -> k8s_openapi::api::networking::v1::Ingress {
    obj(serde_json::json!({
        "metadata": {"name": "shop", "namespace": "gw"},
        "spec": {"ingressClassName": "nginx", "rules": [{"host": "ingress.example", "http": {"paths": [
            {"path": "/", "pathType": "Prefix", "backend": {"service": {"name": "web", "port": {"number": 80}}}}
        ]}}]}
    }))
}

fn two_gateways_and_an_ingress(cfg: &WatchConfig) -> hyperbyte_gateway::controller::CompileOutput {
    let classes = [class()];
    let gateways = [named_gateway("a", "a.example"), named_gateway("b", "b.example")];
    let routes = [route_to("a", "a.example"), route_to("b", "b.example")];
    let services = [web_service()];
    let ingresses = [shop_ingress()];
    let mut v = view(&classes, &gateways, &routes, &services, &[], &[], &[], &[]);
    v.ingresses = &ingresses;
    compile(cfg, &v)
}

#[test]
fn only_gateway_compiles_one_gateway_and_no_ingress() {
    let cfg = WatchConfig { only_gateway: Some("gw/a".into()), ..WatchConfig::default() };
    let out = two_gateways_and_an_ingress(&cfg);
    assert!(match_request(&out.plan, "a.example", "/").is_some(), "a's route is served");
    assert!(match_request(&out.plan, "b.example", "/").is_none(), "b belongs to another data plane");
    assert!(match_request(&out.plan, "ingress.example", "/").is_none(), "data planes serve no Ingress");
}

#[test]
fn provisioned_controller_serves_ingress_only() {
    let cfg = WatchConfig { serve_gateways: false, ..WatchConfig::default() };
    let out = two_gateways_and_an_ingress(&cfg);
    assert!(match_request(&out.plan, "ingress.example", "/").is_some());
    assert!(match_request(&out.plan, "a.example", "/").is_none());
    assert!(match_request(&out.plan, "b.example", "/").is_none());
    assert_eq!(out.gateway.gateways.len(), 2, "status is still computed for every Gateway");
}

#[test]
fn extra_listener_port_is_port_unavailable_when_provisioned() {
    let classes = [class()];
    let gateways = [gateway(serde_json::json!([
        {"name": "http", "port": 80, "protocol": "HTTP"},
        {"name": "alt", "port": 8080, "protocol": "HTTP"}
    ]))];
    let cfg = WatchConfig { serve_gateways: false, ..WatchConfig::default() };
    let out = compile(&cfg, &view(&classes, &gateways, &[], &[], &[], &[], &[], &[]));
    let listeners = out.gateway.gateways[0].status["listeners"].as_array().unwrap().clone();
    let alt = listeners.iter().find(|l| l["name"] == "alt").unwrap();
    let accepted = alt["conditions"].as_array().unwrap().iter().find(|c| c["type"] == "Accepted").unwrap();
    assert_eq!((accepted["status"].as_str(), accepted["reason"].as_str()), (Some("False"), Some("PortUnavailable")));
}

#[test]
fn provisioned_addresses_come_from_each_gateways_service() {
    use k8s_openapi::api::networking::v1::IngressLoadBalancerIngress;
    let cfg = WatchConfig { serve_gateways: false, ..WatchConfig::default() };
    let mut out = two_gateways_and_an_ingress(&cfg);
    let lb = |ip: &str| vec![IngressLoadBalancerIngress { ip: Some(ip.into()), hostname: None, ports: None }];
    let addresses = std::collections::HashMap::from([("gw/a".to_string(), lb("10.0.0.1")), ("gw/b".to_string(), lb("10.0.0.2"))]);
    hyperbyte_gateway::controller::gateway::bind_provisioned_addresses(&mut out.gateway, &addresses);
    let addr = |name: &str| out.gateway.gateways.iter().find(|g| g.name == name).unwrap().status["addresses"][0]["value"].clone();
    assert_eq!(addr("a"), "10.0.0.1");
    assert_eq!(addr("b"), "10.0.0.2");
}

fn host_gateway(listener_host: Option<&str>) -> Gateway {
    let mut listener = serde_json::json!({"name": "http", "port": 80, "protocol": "HTTP"});
    if let Some(h) = listener_host {
        listener["hostname"] = serde_json::json!(h);
    }
    obj(
        serde_json::json!({"metadata": {"name": "edge", "namespace": "gw"}, "spec": {"gatewayClassName": "hyperbyte", "listeners": [listener]}}),
    )
}

fn host_route(name: &str, hostnames: serde_json::Value, backend: &str) -> HTTPRoute {
    obj(serde_json::json!({
        "metadata": {"name": name, "namespace": "gw"},
        "spec": {"parentRefs": [{"name": "edge"}], "hostnames": hostnames, "rules": [{"backendRefs": [{"name": backend, "port": 80}]}]}
    }))
}

fn svc(name: &str) -> Service {
    obj(serde_json::json!({"metadata": {"name": name, "namespace": "gw"}, "spec": {"ports": [{"port": 80}]}}))
}

fn slice(service: &str, ip: &str) -> EndpointSlice {
    obj(serde_json::json!({
        "metadata": {"name": service, "namespace": "gw", "labels": {"kubernetes.io/service-name": service}},
        "addressType": "IPv4",
        "endpoints": [{"addresses": [ip], "conditions": {"ready": true}}],
        "ports": [{"port": 80}]
    }))
}

fn compile_hosts(gw: Gateway, routes: Vec<HTTPRoute>) -> hyperbyte_gateway::controller::CompileOutput {
    let classes = [class()];
    let gateways = [gw];
    let services = [svc("web"), svc("api")];
    let slices = [slice("web", "10.0.0.1"), slice("api", "10.0.0.2")];
    compile(&WatchConfig::default(), &view(&classes, &gateways, &routes, &services, &slices, &[], &[], &[]))
}

#[test]
fn listener_wildcard_route_exact() {
    let out = compile_hosts(host_gateway(Some("*.wildcard.io")), vec![host_route("r", serde_json::json!(["very.wildcard.io"]), "web")]);
    assert!(match_request(&out.plan, "very.wildcard.io", "/").is_some());
    assert!(match_request(&out.plan, "other.wildcard.io", "/").is_none(), "the route only claims very.wildcard.io");
}

#[test]
fn exact_host_beats_wildcard_across_routes() {
    let out = compile_hosts(
        host_gateway(None),
        vec![
            host_route("wild", serde_json::json!(["*.example.com"]), "web"),
            host_route("exact", serde_json::json!(["foo.example.com"]), "api"),
        ],
    );
    // Gateway backends are named after the route rule: <ns>/<route ns>/<route>/<rule>/<ref>.
    let foo = match_request(&out.plan, "foo.example.com", "/").unwrap().backend_id;
    let bar = match_request(&out.plan, "bar.example.com", "/").unwrap().backend_id;
    assert!(foo.contains("/exact/"), "foo.example.com -> {foo}");
    assert!(bar.contains("/wild/"), "bar.example.com -> {bar}");
}

#[test]
fn no_intersection_does_not_attach() {
    let out = compile_hosts(host_gateway(Some("very.specific.com")), vec![host_route("r", serde_json::json!(["*.other.io"]), "web")]);
    assert!(match_request(&out.plan, "very.specific.com", "/").is_none());
    let parents = out.gateway.routes[0].status["parents"].as_array().unwrap().clone();
    let accepted = parents[0]["conditions"].as_array().unwrap().iter().find(|c| c["type"] == "Accepted").unwrap().clone();
    assert_eq!((accepted["status"].as_str(), accepted["reason"].as_str()), (Some("False"), Some("NoMatchingListenerHostname")));
}

#[test]
fn wildcard_matches_multiple_labels() {
    let out = compile_hosts(host_gateway(Some("*.example.com")), vec![host_route("r", serde_json::json!([]), "web")]);
    assert!(match_request(&out.plan, "a.b.example.com", "/").is_some());
    assert!(match_request(&out.plan, "example.com", "/").is_none(), "the wildcard needs at least one label");
}

fn route_with(rules: serde_json::Value, pods: usize) -> hyperbyte_gateway::controller::CompileOutput {
    let route = obj(json!({"metadata": {"name": "r", "namespace": "shop"}, "spec": {
        "parentRefs": [{"name": "web"}], "hostnames": ["app.example.com"], "rules": rules}}));
    let ips: Vec<_> = (1..=pods).map(|i| json!({"addresses": [format!("10.0.0.{i}")]})).collect();
    let slice = obj(json!({"metadata": {"name": "web-1", "namespace": "shop", "labels": {"kubernetes.io/service-name": "web"}},
        "addressType": "IPv4", "endpoints": ips, "ports": [{"name": "http", "port": 8080}]}));
    let service = obj(
        json!({"metadata": {"name": "web", "namespace": "shop"}, "spec": {"ports": [{"name": "http", "port": 80, "targetPort": 8080}]}}),
    );
    let gateway = obj(json!({"metadata": {"name": "web", "namespace": "shop"}, "spec": {"gatewayClassName": "hyperbyte",
        "listeners": [{"name": "http", "port": 80, "protocol": "HTTP"}]}}));
    let class = obj(json!({"metadata": {"name": "hyperbyte"}, "spec": {"controllerName": "hyperbyte.cloud/ingress"}}));
    let view = ClusterView {
        ingresses: &[],
        services: &[service],
        slices: &[slice],
        secrets: &[],
        config: None,
        default_secret: None,
        gateway_classes: &[class],
        gateways: &[gateway],
        http_routes: &[route],
        grants: &[],
        namespaces: &[],
    };
    compile(&WatchConfig::default(), &view)
}

fn route_conditions(out: &hyperbyte_gateway::controller::CompileOutput) -> Vec<(String, String, String, String)> {
    let text = |v: &serde_json::Value| v.as_str().unwrap().to_string();
    let conditions = out.gateway.routes[0].status["parents"][0]["conditions"].as_array().unwrap();
    conditions.iter().map(|c| (text(&c["type"]), text(&c["status"]), text(&c["reason"]), text(&c["message"]))).collect()
}

#[test]
fn a_route_uses_every_pod_of_its_service() {
    for backend in [json!({"name": "web", "port": 80}), json!({"name": "web", "port": 80, "weight": 100})] {
        let out = route_with(json!([{"backendRefs": [backend]}]), 3);
        let set = out.plan.backends.values().next().unwrap().set.load();
        let mut hits = [0; 3];
        for _ in 0..300 {
            hits[set.select(None, &[], None).unwrap()] += 1;
        }
        assert_eq!(hits, [100, 100, 100], "{backend}");
    }
}

#[test]
fn an_unresolved_backend_is_refused_its_share() {
    let refs = json!([{"name": "web", "port": 80, "weight": 3}, {"name": "missing", "port": 80, "weight": 1}]);
    let out = route_with(json!([{"backendRefs": refs}]), 2);
    let set = out.plan.backends.values().next().unwrap().set.load();
    assert_eq!((0..100).filter(|_| set.refuses()).count(), 25);
}

#[test]
fn what_a_route_loses_is_in_its_status() {
    let backend = json!([{"name": "web", "port": 80}]);
    let rewrite =
        json!({"filters": [{"type": "URLRewrite", "urlRewrite": {}}], "backendRefs": backend, "matches": [{"path": {"value": "/old"}}]});
    let post = json!({"matches": [{"method": "POST"}], "backendRefs": backend});
    let plain = json!({"backendRefs": backend});

    let out = route_with(json!([rewrite, post, plain]), 1);
    let conditions = route_conditions(&out);
    assert!(conditions.iter().any(|(t, s, ..)| t == "Accepted" && s == "True"), "{conditions:?}");
    let (_, _, reason, message) = conditions.iter().find(|(t, s, ..)| t == "PartiallyInvalid" && s == "True").expect("PartiallyInvalid");
    assert_eq!(reason, "UnsupportedValue");
    assert!(
        message.starts_with("Dropped Rule") && message.contains("rule 1") && message.contains("URLRewrite") && message.contains("rule 2"),
        "{message}"
    );
    let old = hyperbyte_gateway::plan::match_request(&out.plan, "app.example.com", "/old").unwrap();
    assert_eq!(old.backend_id, "", "answered 500, not proxied without its filter");

    let nothing_left = route_conditions(&route_with(json!([rewrite, post]), 1));
    assert!(nothing_left.iter().any(|(t, s, r, _)| t == "Accepted" && s == "False" && r == "UnsupportedValue"), "{nothing_left:?}");

    let fine = route_conditions(&route_with(json!([plain]), 1));
    assert!(!fine.iter().any(|(t, ..)| t == "PartiallyInvalid"), "{fine:?}");
}
